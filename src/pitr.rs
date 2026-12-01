//! Object-Storage WAL Streaming & Point-in-Time Recovery (PITR) (Litestream / SlateDB pattern).
//!
//! Enables enterprise 11-nines durability and exact-millisecond rollback without
//! expensive multi-AZ block storage replication:
//! - Base snapshots + continuous WAL segments uploaded to `ObjectStore` (S3/GCS/MinIO/Local)
//! - Every snapshot and WAL frame verified via CRC32C
//! - `restore_to_point_in_time` restores exact state as of `target_time_ms`

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::checksum::crc32c;
use crate::clock::Clock;
use crate::engine::{EngineConfig, StorageEngine};
use crate::error::{DbError, Result};
use crate::page::PAGE_SIZE;
use crate::storage::StorageBackend;
use crate::wal::{GroupCommitWal, WalEntry, WalOp};

const SNAP_MAGIC: [u8; 4] = *b"LSNP";
const SNAP_HEADER_LEN: usize = 4 + 8 + 8 + 8 + 4; // 32 bytes

/// Abstract object storage interface (S3 / GCS / MinIO / Local bucket).
pub trait ObjectStore: Send + Sync {
    fn put_object(&self, key: &str, data: &[u8]) -> Result<()>;
    fn get_object(&self, key: &str) -> Result<Vec<u8>>;
    fn list_prefix(&self, prefix: &str) -> Result<Vec<String>>;
}

/// Thread-safe in-memory object store for fast deterministic tests.
#[derive(Clone, Default)]
pub struct InMemoryObjectStore {
    objects: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
}

impl InMemoryObjectStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl ObjectStore for InMemoryObjectStore {
    fn put_object(&self, key: &str, data: &[u8]) -> Result<()> {
        let mut map = self.objects.lock().expect("object store mutex poisoned");
        map.insert(key.to_string(), data.to_vec());
        Ok(())
    }

    fn get_object(&self, key: &str) -> Result<Vec<u8>> {
        let map = self.objects.lock().expect("object store mutex poisoned");
        map.get(key).cloned().ok_or_else(|| {
            DbError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("object not found: {key}"),
            ))
        })
    }

    fn list_prefix(&self, prefix: &str) -> Result<Vec<String>> {
        let map = self.objects.lock().expect("object store mutex poisoned");
        Ok(map
            .keys()
            .filter(|k| k.starts_with(prefix))
            .cloned()
            .collect())
    }
}

/// Directory-backed object store (local disk / mounted S3-compatible bucket).
pub struct LocalObjectStore {
    root: PathBuf,
}

impl LocalObjectStore {
    pub fn open(root: impl AsRef<Path>) -> Result<Self> {
        let root = root.as_ref().to_path_buf();
        fs::create_dir_all(&root)?;
        Ok(Self { root })
    }

    fn resolve(&self, key: &str) -> PathBuf {
        self.root.join(key)
    }
}

impl ObjectStore for LocalObjectStore {
    fn put_object(&self, key: &str, data: &[u8]) -> Result<()> {
        let path = self.resolve(key);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        // Atomic write via temp file + rename so readers never observe partial objects.
        let tmp = path.with_extension("tmp");
        fs::write(&tmp, data)?;
        fs::rename(tmp, path)?;
        Ok(())
    }

    fn get_object(&self, key: &str) -> Result<Vec<u8>> {
        Ok(fs::read(self.resolve(key))?)
    }

    fn list_prefix(&self, prefix: &str) -> Result<Vec<String>> {
        let mut out = Vec::new();
        collect_files(&self.root, &self.root, prefix, &mut out)?;
        out.sort();
        Ok(out)
    }
}

fn collect_files(
    base: &Path,
    curr: &Path,
    prefix: &str,
    out: &mut Vec<String>,
) -> Result<()> {
    if !curr.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(curr)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            collect_files(base, &path, prefix, out)?;
        } else if let Ok(rel) = path.strip_prefix(base) {
            let key = rel.to_string_lossy().replace('\\', "/");
            if key.starts_with(prefix) && !key.ends_with(".tmp") {
                out.push(key);
            }
        }
    }
    Ok(())
}

/// Manages snapshot uploads and continuous WAL segment streaming to an `ObjectStore`.
pub struct PitrShipper {
    store: Arc<dyn ObjectStore>,
    next_wal_seq: u64,
}

impl PitrShipper {
    pub fn new(store: Arc<dyn ObjectStore>) -> Result<Self> {
        let existing = store.list_prefix("wal/seg_")?;
        let next_wal_seq = existing.len() as u64 + 1;
        Ok(Self {
            store,
            next_wal_seq,
        })
    }

    /// Exports a consistent checkpointed base snapshot and uploads it to `snapshots/`.
    pub fn upload_base_snapshot(&mut self, engine: &mut StorageEngine) -> Result<String> {
        let (commit_ts, wal_lsn, snap_ms, raw_pages) = engine.export_consistent_snapshot()?;
        let payload_crc = crc32c(&raw_pages);

        let mut blob = Vec::with_capacity(SNAP_HEADER_LEN + raw_pages.len());
        blob.extend_from_slice(&SNAP_MAGIC);
        blob.extend_from_slice(&snap_ms.to_le_bytes());
        blob.extend_from_slice(&commit_ts.to_le_bytes());
        blob.extend_from_slice(&wal_lsn.to_le_bytes());
        blob.extend_from_slice(&payload_crc.to_le_bytes());
        blob.extend_from_slice(&raw_pages);

        let key = format!("snapshots/snap_{snap_ms:020}_{commit_ts:016}.lsnap");
        self.store.put_object(&key, &blob)?;
        Ok(key)
    }

    /// Ships newly committed WAL bytes to `wal/` as an immutable numbered segment.
    /// Returns `Some(object_key)` if bytes were shipped, or `None` if nothing was pending.
    pub fn ship_pending_wal(&mut self, engine: &mut StorageEngine) -> Result<Option<String>> {
        let bytes = engine.drain_archive_wal();
        if bytes.is_empty() {
            return Ok(None);
        }
        let seq = self.next_wal_seq;
        self.next_wal_seq += 1;
        let key = format!("wal/seg_{seq:012}.lwal");
        self.store.put_object(&key, &bytes)?;
        Ok(Some(key))
    }
}

/// Restores a database to exact state as of `target_time_ms` (inclusive) into `target_storage`.
pub fn restore_to_point_in_time(
    store: &dyn ObjectStore,
    target_time_ms: u64,
    target_storage: Arc<dyn StorageBackend>,
    clock: Arc<dyn Clock>,
    config: EngineConfig,
) -> Result<StorageEngine> {
    // 1. Find latest valid base snapshot with snap_ms <= target_time_ms.
    let mut snap_keys = store.list_prefix("snapshots/snap_")?;
    snap_keys.sort();

    let mut chosen_snap: Option<(u64, u64, Vec<u8>)> = None; // (snap_ms, commit_ts, raw_pages)
    for key in snap_keys.into_iter().rev() {
        let blob = store.get_object(&key)?;
        if blob.len() < SNAP_HEADER_LEN || blob[0..4] != SNAP_MAGIC {
            continue;
        }
        let snap_ms = u64::from_le_bytes(blob[4..12].try_into().unwrap());
        if snap_ms > target_time_ms {
            continue;
        }
        let commit_ts = u64::from_le_bytes(blob[12..20].try_into().unwrap());
        let expected_crc = u32::from_le_bytes(blob[28..32].try_into().unwrap());
        let raw_pages = &blob[SNAP_HEADER_LEN..];
        let actual_crc = crc32c(raw_pages);
        if expected_crc != actual_crc {
            return Err(DbError::CorruptPage {
                page_id: 0,
                expected_crc,
                actual_crc,
            });
        }
        chosen_snap = Some((snap_ms, commit_ts, raw_pages.to_vec()));
        break;
    }

    let snap_commit_ts = if let Some((_snap_ms, commit_ts, raw_pages)) = chosen_snap {
        if raw_pages.len() % PAGE_SIZE != 0 {
            return Err(DbError::CorruptWal {
                offset: 0,
                reason: "snapshot page length not aligned to 4KB",
            });
        }
        let (chunks, _) = raw_pages.as_chunks::<PAGE_SIZE>();
        for (pid, page) in chunks.iter().enumerate() {
            target_storage.write_page(pid as u64, page)?;
        }
        target_storage.sync_pages()?;
        commit_ts
    } else {
        0
    };

    // 2. Replay all archived WAL segments up to `target_time_ms` (post-snapshot transactions).
    let mut wal_keys = store.list_prefix("wal/seg_")?;
    wal_keys.sort();

    let mut staged_wal = GroupCommitWal::new(target_storage.clone(), 1, snap_commit_ts + 1);
    for key in wal_keys {
        let seg_bytes = store.get_object(&key)?;
        let (records, _) = GroupCommitWal::parse_frames(&seg_bytes)?;
        for rec in records {
            if rec.tx_id <= snap_commit_ts {
                continue;
            }
            if rec.committed_at_ms > target_time_ms {
                // Stop cleanly once we pass the target recovery timestamp.
                return StorageEngine::open_with_clock(target_storage, clock, config);
            }
            let entry = match rec.op {
                WalOp::Put => WalEntry::put_with_expiry(rec.key, rec.value, rec.expires_at_ms),
                WalOp::Delete => WalEntry::delete(rec.key),
            };
            staged_wal.append_batch_with_tx(rec.tx_id, rec.committed_at_ms, &[entry])?;
        }
    }

    StorageEngine::open_with_clock(target_storage, clock, config)
}
