//! Group-Commit Write-Ahead Log (WAL) with per-frame CRC32C checksums and TTL preservation.
//!
//! Frame binary layout:
//!   magic           (4B): "LWAL"
//!   lsn             (8B): monotonic Log Sequence Number
//!   tx_id           (8B): 64-bit Transaction ID / commit_ts
//!   op              (1B): 1 = Put, 2 = Delete
//!   committed_at_ms (8B): commit timestamp for Point-in-Time Recovery (PITR)
//!   expires_at_ms   (8B): 0 = no TTL, else epoch millis
//!   key_len         (2B): u16
//!   val_len         (4B): u32
//!   key             (key_len bytes)
//!   val             (val_len bytes)
//!   crc32c          (4B): CRC32C of everything from `magic` through `val`

use std::sync::Arc;

use crate::checksum::crc32c;
use crate::error::{DbError, Result};
use crate::storage::StorageBackend;

const WAL_MAGIC: [u8; 4] = *b"LWAL";
const HEADER_LEN: usize = 4 + 8 + 8 + 1 + 8 + 8 + 2 + 4; // 43 bytes
const TRAILER_LEN: usize = 4; // CRC32C

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum WalOp {
    Put = 1,
    Delete = 2,
}

impl WalOp {
    fn from_byte(b: u8) -> Option<Self> {
        match b {
            1 => Some(WalOp::Put),
            2 => Some(WalOp::Delete),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalEntry {
    pub op: WalOp,
    pub key: Vec<u8>,
    pub value: Vec<u8>,
    pub expires_at_ms: u64,
}

impl WalEntry {
    pub fn put(key: Vec<u8>, value: Vec<u8>) -> Self {
        Self {
            op: WalOp::Put,
            key,
            value,
            expires_at_ms: 0,
        }
    }

    pub fn put_with_expiry(key: Vec<u8>, value: Vec<u8>, expires_at_ms: u64) -> Self {
        Self {
            op: WalOp::Put,
            key,
            value,
            expires_at_ms,
        }
    }

    pub fn delete(key: Vec<u8>) -> Self {
        Self {
            op: WalOp::Delete,
            key,
            value: Vec::new(),
            expires_at_ms: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalRecord {
    pub lsn: u64,
    pub tx_id: u64,
    pub op: WalOp,
    pub committed_at_ms: u64,
    pub expires_at_ms: u64,
    pub key: Vec<u8>,
    pub value: Vec<u8>,
}

/// Group-Commit Write-Ahead Log backed by a `StorageBackend`.
pub struct GroupCommitWal {
    storage: Arc<dyn StorageBackend>,
    next_lsn: u64,
    next_tx_id: u64,
    sync_count: u64,
}

impl GroupCommitWal {
    pub fn new(storage: Arc<dyn StorageBackend>, initial_lsn: u64, initial_tx_id: u64) -> Self {
        Self {
            storage,
            next_lsn: initial_lsn.max(1),
            next_tx_id: initial_tx_id.max(1),
            sync_count: 0,
        }
    }

    pub fn current_lsn(&self) -> u64 {
        self.next_lsn - 1
    }

    pub fn advance_lsn_past(&mut self, min_lsn: u64) {
        if self.next_lsn <= min_lsn {
            self.next_lsn = min_lsn + 1;
        }
    }

    pub fn sync_count(&self) -> u64 {
        self.sync_count
    }

    fn encode_record(rec: &WalRecord, out: &mut Vec<u8>) -> Result<()> {
        if rec.key.len() > u16::MAX as usize {
            return Err(DbError::KeyTooLarge {
                len: rec.key.len(),
                max: u16::MAX as usize,
            });
        }
        let start = out.len();
        out.extend_from_slice(&WAL_MAGIC);
        out.extend_from_slice(&rec.lsn.to_le_bytes());
        out.extend_from_slice(&rec.tx_id.to_le_bytes());
        out.push(rec.op as u8);
        out.extend_from_slice(&rec.committed_at_ms.to_le_bytes());
        out.extend_from_slice(&rec.expires_at_ms.to_le_bytes());
        out.extend_from_slice(&(rec.key.len() as u16).to_le_bytes());
        out.extend_from_slice(&(rec.value.len() as u32).to_le_bytes());
        out.extend_from_slice(&rec.key);
        out.extend_from_slice(&rec.value);
        let crc = crc32c(&out[start..]);
        out.extend_from_slice(&crc.to_le_bytes());
        Ok(())
    }

    /// Appends a batch of entries with explicit `tx_id` & `committed_at_ms`, issuing a single `sync_wal()`.
    /// Returns `(first_lsn, last_lsn, encoded_frame_bytes)`.
    pub fn append_batch_with_tx(
        &mut self,
        tx_id: u64,
        committed_at_ms: u64,
        entries: &[WalEntry],
    ) -> Result<(u64, u64, Vec<u8>)> {
        if entries.is_empty() {
            return Ok((self.current_lsn(), self.current_lsn(), Vec::new()));
        }

        if tx_id >= self.next_tx_id {
            self.next_tx_id = tx_id + 1;
        }

        let first_lsn = self.next_lsn;
        let mut buf = Vec::with_capacity(entries.len() * 64);

        for entry in entries {
            let rec = WalRecord {
                lsn: self.next_lsn,
                tx_id,
                op: entry.op,
                committed_at_ms,
                expires_at_ms: entry.expires_at_ms,
                key: entry.key.clone(),
                value: entry.value.clone(),
            };
            Self::encode_record(&rec, &mut buf)?;
            self.next_lsn += 1;
        }

        let last_lsn = self.next_lsn - 1;
        self.storage.append_wal(&buf)?;
        self.storage.sync_wal()?;
        self.sync_count += 1;

        Ok((first_lsn, last_lsn, buf))
    }

    /// Convenience group-commit helper allocating the next monotonic `tx_id`.
    pub fn append_batch(&mut self, entries: &[WalEntry]) -> Result<(u64, u64, u64)> {
        let tx_id = self.next_tx_id;
        self.next_tx_id += 1;
        let (first, last, _) = self.append_batch_with_tx(tx_id, 0, entries)?;
        Ok((tx_id, first, last))
    }

    /// Parses valid WAL frames from an arbitrary byte slice (used both on startup recovery and PITR).
    pub fn parse_frames(raw: &[u8]) -> Result<(Vec<WalRecord>, usize)> {
        let mut cursor = 0usize;
        let mut records = Vec::new();

        while cursor < raw.len() {
            let remaining = raw.len() - cursor;
            if remaining < HEADER_LEN + TRAILER_LEN {
                break;
            }
            if raw[cursor..cursor + 4] != WAL_MAGIC {
                if cursor == 0 {
                    return Err(DbError::CorruptWal {
                        offset: 0,
                        reason: "invalid WAL magic header",
                    });
                }
                break;
            }

            let lsn = u64::from_le_bytes(raw[cursor + 4..cursor + 12].try_into().unwrap());
            let tx_id = u64::from_le_bytes(raw[cursor + 12..cursor + 20].try_into().unwrap());
            let Some(op) = WalOp::from_byte(raw[cursor + 20]) else {
                break;
            };
            let committed_at_ms =
                u64::from_le_bytes(raw[cursor + 21..cursor + 29].try_into().unwrap());
            let expires_at_ms =
                u64::from_le_bytes(raw[cursor + 29..cursor + 37].try_into().unwrap());
            let key_len =
                u16::from_le_bytes(raw[cursor + 37..cursor + 39].try_into().unwrap()) as usize;
            let val_len =
                u32::from_le_bytes(raw[cursor + 39..cursor + 43].try_into().unwrap()) as usize;

            let frame_len = HEADER_LEN + key_len + val_len + TRAILER_LEN;
            if remaining < frame_len {
                break;
            }

            let frame_end = cursor + frame_len;
            let payload_end = frame_end - TRAILER_LEN;
            let expected_crc = crc32c(&raw[cursor..payload_end]);
            let stored_crc = u32::from_le_bytes(raw[payload_end..frame_end].try_into().unwrap());
            if expected_crc != stored_crc {
                break;
            }

            let key_start = cursor + HEADER_LEN;
            let val_start = key_start + key_len;
            records.push(WalRecord {
                lsn,
                tx_id,
                op,
                committed_at_ms,
                expires_at_ms,
                key: raw[key_start..val_start].to_vec(),
                value: raw[val_start..payload_end].to_vec(),
            });

            cursor = frame_end;
        }

        Ok((records, cursor))
    }

    /// Reads and validates all durable WAL frames from the start of the log.
    /// Truncates any incomplete/corrupt tail left by an abrupt power cut.
    pub fn recover_valid_records(&mut self) -> Result<(Vec<WalRecord>, usize)> {
        let raw = self.storage.read_wal()?;
        let (records, valid_bytes) = Self::parse_frames(&raw)?;

        let mut max_lsn = 0u64;
        let mut max_tx = 0u64;
        for r in &records {
            max_lsn = max_lsn.max(r.lsn);
            max_tx = max_tx.max(r.tx_id);
        }

        let truncated_bytes = raw.len() - valid_bytes;
        if truncated_bytes > 0 {
            self.storage.truncate_wal(valid_bytes as u64)?;
        }

        if max_lsn > 0 {
            self.next_lsn = max_lsn + 1;
        }
        if max_tx > 0 {
            self.next_tx_id = max_tx + 1;
        }

        Ok((records, truncated_bytes))
    }

    /// Truncates the WAL after all dirty pages up to `checkpoint_lsn` have been synced.
    pub fn reset_after_checkpoint(&self) -> Result<()> {
        self.storage.truncate_wal(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::SimulatedStorage;

    #[test]
    fn wal_group_commit_and_torn_tail_recovery() {
        let sim = Arc::new(SimulatedStorage::new(1));
        let mut wal = GroupCommitWal::new(sim.clone(), 1, 1);

        let batch = vec![
            WalEntry::put(b"k1".to_vec(), b"v1".to_vec()),
            WalEntry::put_with_expiry(b"k2".to_vec(), b"v2".to_vec(), 9999),
        ];
        let (tx, first, last) = wal.append_batch(&batch).unwrap();
        assert_eq!((tx, first, last), (1, 1, 2));
        assert_eq!(wal.sync_count(), 1);

        sim.append_wal(b"LWAL_partial_corrupt_tail").unwrap();
        sim.sync_wal().unwrap();

        let mut recovered_wal = GroupCommitWal::new(sim.clone(), 1, 1);
        let (recs, truncated) = recovered_wal.recover_valid_records().unwrap();
        assert_eq!(recs.len(), 2);
        assert!(truncated > 0);
        assert_eq!(recs[0].key, b"k1");
        assert_eq!(recs[1].expires_at_ms, 9999);
    }
}
