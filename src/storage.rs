//! Storage abstraction separating real POSIX disk I/O from our
//! deterministic fault-injecting simulator (DST).

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::error::{DbError, Result};
use crate::page::PAGE_SIZE;

/// Abstract storage backend for fixed 4KB data pages and an append-only WAL.
/// Both real disk and deterministic fault-injection simulators implement this.
pub trait StorageBackend: Send + Sync {
    fn read_page(&self, page_id: u64, buf: &mut [u8; PAGE_SIZE]) -> Result<()>;
    fn write_page(&self, page_id: u64, buf: &[u8; PAGE_SIZE]) -> Result<()>;
    fn num_pages(&self) -> Result<u64>;
    fn sync_pages(&self) -> Result<()>;

    fn append_wal(&self, data: &[u8]) -> Result<u64>;
    fn read_wal(&self) -> Result<Vec<u8>>;
    fn truncate_wal(&self, new_len: u64) -> Result<()>;
    fn sync_wal(&self) -> Result<()>;
}

/// Real filesystem storage backend using `data.pages` and `wal.log`.
pub struct DiskStorage {
    _dir: PathBuf,
    pages_file: Mutex<File>,
    wal_file: Mutex<File>,
}

impl DiskStorage {
    /// Opens or creates a database directory containing `data.pages` and `wal.log`.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;

        let pages_path = dir.join("data.pages");
        let wal_path = dir.join("wal.log");

        let pages_file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(pages_path)?;

        let wal_file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(wal_path)?;

        Ok(Self {
            _dir: dir,
            pages_file: Mutex::new(pages_file),
            wal_file: Mutex::new(wal_file),
        })
    }
}

impl StorageBackend for DiskStorage {
    fn read_page(&self, page_id: u64, buf: &mut [u8; PAGE_SIZE]) -> Result<()> {
        let mut file = self.pages_file.lock().expect("pages_file mutex poisoned");
        let offset = page_id * PAGE_SIZE as u64;
        let len = file.metadata()?.len();
        if offset + PAGE_SIZE as u64 > len {
            return Err(DbError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                format!("page {page_id} out of bounds (file len {len})"),
            )));
        }
        file.seek(SeekFrom::Start(offset))?;
        file.read_exact(buf)?;
        Ok(())
    }

    fn write_page(&self, page_id: u64, buf: &[u8; PAGE_SIZE]) -> Result<()> {
        let mut file = self.pages_file.lock().expect("pages_file mutex poisoned");
        let offset = page_id * PAGE_SIZE as u64;
        file.seek(SeekFrom::Start(offset))?;
        file.write_all(buf)?;
        Ok(())
    }

    fn num_pages(&self) -> Result<u64> {
        let file = self.pages_file.lock().expect("pages_file mutex poisoned");
        Ok(file.metadata()?.len() / PAGE_SIZE as u64)
    }

    fn sync_pages(&self) -> Result<()> {
        let file = self.pages_file.lock().expect("pages_file mutex poisoned");
        file.sync_all()?;
        Ok(())
    }

    fn append_wal(&self, data: &[u8]) -> Result<u64> {
        let mut file = self.wal_file.lock().expect("wal_file mutex poisoned");
        let pos = file.seek(SeekFrom::End(0))?;
        file.write_all(data)?;
        Ok(pos)
    }

    fn read_wal(&self) -> Result<Vec<u8>> {
        let mut file = self.wal_file.lock().expect("wal_file mutex poisoned");
        file.seek(SeekFrom::Start(0))?;
        let mut out = Vec::new();
        file.read_to_end(&mut out)?;
        Ok(out)
    }

    fn truncate_wal(&self, new_len: u64) -> Result<()> {
        let mut file = self.wal_file.lock().expect("wal_file mutex poisoned");
        file.set_len(new_len)?;
        file.seek(SeekFrom::Start(new_len))?;
        file.sync_all()?;
        Ok(())
    }

    fn sync_wal(&self) -> Result<()> {
        let file = self.wal_file.lock().expect("wal_file mutex poisoned");
        file.sync_all()?;
        Ok(())
    }
}

/// Fault-injection policy for `SimulatedStorage`.
#[derive(Debug, Clone, Default)]
pub struct FaultConfig {
    /// If `Some(n)`, fails every `n`-th I/O operation (deterministic).
    pub fail_after_ops: Option<u64>,
    /// Probability-like deterministic threshold (0..=100) for failing writes.
    pub write_fail_percent: u8,
}

#[derive(Default)]
struct SimState {
    // Pages flushed to OS cache but not yet fsynced.
    volatile_pages: BTreeMap<u64, [u8; PAGE_SIZE]>,
    // Pages guaranteed durable on physical media (post-fsync).
    durable_pages: BTreeMap<u64, [u8; PAGE_SIZE]>,
    // WAL bytes written to OS cache (pending fsync).
    volatile_wal: Vec<u8>,
    // WAL bytes durable on physical media (post-fsync).
    durable_wal: Vec<u8>,
    // Deterministic PRNG state (xorshift64).
    rng_state: u64,
    op_count: u64,
    faults: FaultConfig,
}

impl SimState {
    fn next_rand(&mut self) -> u64 {
        let mut x = self.rng_state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.rng_state = x;
        x
    }

    fn maybe_fail(&mut self, is_write: bool) -> Result<()> {
        self.op_count += 1;
        if let Some(limit) = self.faults.fail_after_ops {
            if self.op_count >= limit {
                return Err(DbError::FaultInjected("fail_after_ops threshold reached"));
            }
        }
        if is_write && self.faults.write_fail_percent > 0 {
            let roll = (self.next_rand() % 100) as u8;
            if roll < self.faults.write_fail_percent {
                return Err(DbError::FaultInjected("injected write I/O error"));
            }
        }
        Ok(())
    }
}

/// In-memory deterministic storage simulator with separate volatile (OS cache)
/// and durable (post-`fsync`) tiers for power-loss & corruption testing.
#[derive(Clone)]
pub struct SimulatedStorage {
    inner: Arc<Mutex<SimState>>,
}

impl SimulatedStorage {
    /// Creates a new deterministic simulator initialized with `seed`.
    pub fn new(seed: u64) -> Self {
        let seed = if seed == 0 { 0x9E37_79B9_7F4A_7C15 } else { seed };
        let state = SimState {
            rng_state: seed,
            ..Default::default()
        };
        Self {
            inner: Arc::new(Mutex::new(state)),
        }
    }

    pub fn set_fault_config(&self, faults: FaultConfig) {
        let mut s = self.inner.lock().expect("sim mutex poisoned");
        s.faults = faults;
    }

    /// Simulates an abrupt power cut:
    /// - All synced (`durable_*`) state survives.
    /// - Unsynced volatile page writes are lost.
    /// - Optionally leaves `torn_wal_bytes` of unsynced WAL tail to model partial sector writes.
    pub fn simulate_power_loss(&self, torn_wal_bytes: usize) {
        let mut s = self.inner.lock().expect("sim mutex poisoned");
        // Reset volatile pages back to durable snapshot.
        s.volatile_pages = s.durable_pages.clone();

        // Keep durable WAL + optional torn prefix of volatile tail.
        let durable_len = s.durable_wal.len();
        if torn_wal_bytes > 0 && s.volatile_wal.len() > durable_len {
            let extra = (s.volatile_wal.len() - durable_len).min(torn_wal_bytes);
            let torn_end = durable_len + extra;
            s.durable_wal = s.volatile_wal[..torn_end].to_vec();
        }
        s.volatile_wal = s.durable_wal.clone();
        s.faults = FaultConfig::default();
    }

    /// Flips one bit in a durable page to simulate silent disk bit-rot.
    pub fn inject_page_bit_flip(&self, page_id: u64, byte_offset: usize) -> bool {
        let mut s = self.inner.lock().expect("sim mutex poisoned");
        let corrupted = if let Some(page) = s.durable_pages.get_mut(&page_id) {
            let idx = byte_offset % PAGE_SIZE;
            page[idx] ^= 0x01;
            Some(*page)
        } else {
            None
        };
        if let Some(page) = corrupted {
            s.volatile_pages.insert(page_id, page);
            true
        } else {
            false
        }
    }

    /// Returns total durable WAL size in bytes (for observability/tests).
    pub fn durable_wal_len(&self) -> usize {
        let s = self.inner.lock().expect("sim mutex poisoned");
        s.durable_wal.len()
    }
}

impl StorageBackend for SimulatedStorage {
    fn read_page(&self, page_id: u64, buf: &mut [u8; PAGE_SIZE]) -> Result<()> {
        let mut s = self.inner.lock().expect("sim mutex poisoned");
        s.maybe_fail(false)?;
        match s.volatile_pages.get(&page_id) {
            Some(page) => {
                *buf = *page;
                Ok(())
            }
            None => Err(DbError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                format!("simulated page {page_id} does not exist"),
            ))),
        }
    }

    fn write_page(&self, page_id: u64, buf: &[u8; PAGE_SIZE]) -> Result<()> {
        let mut s = self.inner.lock().expect("sim mutex poisoned");
        s.maybe_fail(true)?;
        s.volatile_pages.insert(page_id, *buf);
        Ok(())
    }

    fn num_pages(&self) -> Result<u64> {
        let s = self.inner.lock().expect("sim mutex poisoned");
        Ok(s.volatile_pages.keys().next_back().map_or(0, |&id| id + 1))
    }

    fn sync_pages(&self) -> Result<()> {
        let mut s = self.inner.lock().expect("sim mutex poisoned");
        s.maybe_fail(true)?;
        s.durable_pages = s.volatile_pages.clone();
        Ok(())
    }

    fn append_wal(&self, data: &[u8]) -> Result<u64> {
        let mut s = self.inner.lock().expect("sim mutex poisoned");
        s.maybe_fail(true)?;
        let pos = s.volatile_wal.len() as u64;
        s.volatile_wal.extend_from_slice(data);
        Ok(pos)
    }

    fn read_wal(&self) -> Result<Vec<u8>> {
        let mut s = self.inner.lock().expect("sim mutex poisoned");
        s.maybe_fail(false)?;
        Ok(s.volatile_wal.clone())
    }

    fn truncate_wal(&self, new_len: u64) -> Result<()> {
        let mut s = self.inner.lock().expect("sim mutex poisoned");
        s.maybe_fail(true)?;
        s.volatile_wal.truncate(new_len as usize);
        s.durable_wal = s.volatile_wal.clone();
        Ok(())
    }

    fn sync_wal(&self) -> Result<()> {
        let mut s = self.inner.lock().expect("sim mutex poisoned");
        s.maybe_fail(true)?;
        s.durable_wal = s.volatile_wal.clone();
        Ok(())
    }
}
