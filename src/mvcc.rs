//! 64-bit MVCC (Snapshot Isolation) with Ring-Buffered Undo Log.
//!
//! Eliminates PostgreSQL-style table bloat and `VACUUM` storms:
//! - Latest version lives **in-place** in the B+ Tree leaf.
//! - Overwritten historical versions live in a fixed-capacity ring buffer.
//! - Once all active snapshots advance past `overwritten_at_ts`, undo slots recycle automatically.

use std::collections::BTreeMap;

use crate::btree::{LeafEntry, NO_UNDO_PTR};
use crate::error::{DbError, Result};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoricalVersion {
    pub commit_ts: u64,
    pub deleted: bool,
    pub expires_at_ms: u64,
    pub prev_undo_ptr: u64,
    pub value: Vec<u8>,
}

#[derive(Debug, Clone)]
struct UndoSlot {
    id: u64,
    overwritten_at_ts: u64,
    version: HistoricalVersion,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct UndoStats {
    pub capacity_slots: usize,
    pub total_pushed: u64,
    pub ring_wraps: u64,
}

/// Fixed-capacity Ring-Buffered Undo Log with exact generation-ID validation.
pub struct RingUndoLog {
    slots: Vec<Option<UndoSlot>>,
    next_id: u64,
    total_pushed: u64,
    ring_wraps: u64,
}

impl RingUndoLog {
    pub fn new(capacity_slots: usize) -> Self {
        let cap = capacity_slots.max(16);
        Self {
            slots: vec![None; cap],
            next_id: 1,
            total_pushed: 0,
            ring_wraps: 0,
        }
    }

    pub fn stats(&self) -> UndoStats {
        UndoStats {
            capacity_slots: self.slots.len(),
            total_pushed: self.total_pushed,
            ring_wraps: self.ring_wraps,
        }
    }

    /// Pushes an overwritten version into the ring buffer and returns its unique `undo_ptr`.
    pub fn push(&mut self, overwritten_at_ts: u64, version: HistoricalVersion) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        let idx = (id as usize) % self.slots.len();
        if self.slots[idx].is_some() {
            self.ring_wraps += 1;
        }
        self.slots[idx] = Some(UndoSlot {
            id,
            overwritten_at_ts,
            version,
        });
        self.total_pushed += 1;
        id
    }

    /// Resolves `undo_ptr`, returning `Err(UndoHistoryEvicted)` if the slot wrapped around.
    pub fn get(&self, undo_ptr: u64) -> Result<&HistoricalVersion> {
        if undo_ptr == NO_UNDO_PTR {
            return Err(DbError::UndoHistoryEvicted);
        }
        let idx = (undo_ptr as usize) % self.slots.len();
        match &self.slots[idx] {
            Some(slot) if slot.id == undo_ptr => Ok(&slot.version),
            _ => Err(DbError::UndoHistoryEvicted),
        }
    }

    /// Resolves the visible version for `snapshot_ts` starting from an in-place `LeafEntry`.
    pub fn resolve_visible(
        &self,
        in_place: &LeafEntry,
        snapshot_ts: u64,
    ) -> Result<Option<VisibleVersion>> {
        if in_place.commit_ts <= snapshot_ts {
            return Ok(Some(VisibleVersion {
                deleted: in_place.deleted,
                expires_at_ms: in_place.expires_at_ms,
                value: in_place.value.clone(),
            }));
        }

        let mut ptr = in_place.undo_ptr;
        while ptr != NO_UNDO_PTR {
            let ver = self.get(ptr)?;
            if ver.commit_ts <= snapshot_ts {
                return Ok(Some(VisibleVersion {
                    deleted: ver.deleted,
                    expires_at_ms: ver.expires_at_ms,
                    value: ver.value.clone(),
                }));
            }
            ptr = ver.prev_undo_ptr;
        }

        // Key was first created AFTER `snapshot_ts`.
        Ok(None)
    }

    /// Counts how many undo slots are still pinned by `min_active_snapshot`.
    pub fn pinned_undo_slots(&self, min_active_snapshot: u64) -> usize {
        self.slots
            .iter()
            .flatten()
            .filter(|slot| slot.overwritten_at_ts > min_active_snapshot)
            .count()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VisibleVersion {
    pub deleted: bool,
    pub expires_at_ms: u64,
    pub value: Vec<u8>,
}

#[derive(Debug, Clone)]
pub enum StagedOp {
    Put { value: Vec<u8>, expires_at_ms: u64 },
    Delete,
}

/// Interactive Snapshot-Isolation transaction handle.
#[derive(Debug, Clone)]
pub struct Transaction {
    pub tx_id: u64,
    pub snapshot_ts: u64,
    pub(crate) staged: BTreeMap<Vec<u8>, StagedOp>,
}

impl Transaction {
    pub fn put(&mut self, key: &[u8], value: &[u8]) {
        self.staged.insert(
            key.to_vec(),
            StagedOp::Put {
                value: value.to_vec(),
                expires_at_ms: 0,
            },
        );
    }

    pub fn put_with_ttl_at(&mut self, key: &[u8], value: &[u8], expires_at_ms: u64) {
        self.staged.insert(
            key.to_vec(),
            StagedOp::Put {
                value: value.to_vec(),
                expires_at_ms,
            },
        );
    }

    pub fn delete(&mut self, key: &[u8]) {
        self.staged.insert(key.to_vec(), StagedOp::Delete);
    }

    pub fn staged_get(&self, key: &[u8]) -> Option<&StagedOp> {
        self.staged.get(key)
    }
}

/// Coordinates 64-bit transaction timestamps and active snapshot bounds.
pub struct TxManager {
    last_commit_ts: u64,
    next_tx_id: u64,
    active_snapshots: BTreeMap<u64, u64>, // tx_id -> snapshot_ts
}

impl TxManager {
    pub fn new(initial_commit_ts: u64) -> Self {
        Self {
            last_commit_ts: initial_commit_ts,
            next_tx_id: initial_commit_ts + 1,
            active_snapshots: BTreeMap::new(),
        }
    }

    pub fn last_commit_ts(&self) -> u64 {
        self.last_commit_ts
    }

    pub fn active_count(&self) -> usize {
        self.active_snapshots.len()
    }

    pub fn min_active_snapshot(&self) -> u64 {
        self.active_snapshots
            .values()
            .copied()
            .min()
            .unwrap_or(self.last_commit_ts)
    }

    pub fn begin(&mut self) -> Transaction {
        let tx_id = self.next_tx_id;
        self.next_tx_id += 1;
        let snapshot_ts = self.last_commit_ts;
        self.active_snapshots.insert(tx_id, snapshot_ts);
        Transaction {
            tx_id,
            snapshot_ts,
            staged: BTreeMap::new(),
        }
    }

    pub fn ensure_active(&self, tx: &Transaction) -> Result<()> {
        if self.active_snapshots.contains_key(&tx.tx_id) {
            Ok(())
        } else {
            Err(DbError::TxNotActive { tx_id: tx.tx_id })
        }
    }

    pub fn allocate_commit_ts(&mut self, tx_id: u64) -> Result<u64> {
        if self.active_snapshots.remove(&tx_id).is_none() {
            return Err(DbError::TxNotActive { tx_id });
        }
        self.last_commit_ts += 1;
        Ok(self.last_commit_ts)
    }

    pub fn abort(&mut self, tx: Transaction) {
        self.active_snapshots.remove(&tx.tx_id);
    }
}
