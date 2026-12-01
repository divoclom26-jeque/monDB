//! Phase 2 Storage Engine combining:
//! - Disk-backed 4KB B+ Tree over a bounded-memory `BufferPool`
//! - 64-bit Optimistic Snapshot Isolation MVCC + Ring-Buffered `RingUndoLog`
//! - Native per-key TTL (`expires_at_ms`) via deterministic `Clock`
//! - Group-Commit WAL + incremental/rate-limited fuzzy checkpointing

use std::collections::HashMap;
use std::sync::Arc;

use crate::btree::{BTree, LeafEntry, MetaState, NO_UNDO_PTR};
use crate::buffer_pool::{BufferPool, BufferPoolStats};
use crate::clock::{Clock, SystemClock};
use crate::error::{DbError, Result};
use crate::metrics::{render_prometheus, OpMetrics};
use crate::mvcc::{HistoricalVersion, RingUndoLog, StagedOp, Transaction, TxManager, UndoStats};
use crate::page::PAGE_SIZE;
use crate::storage::StorageBackend;
use crate::wal::{GroupCommitWal, WalEntry, WalOp, WalRecord};

/// Configuration for `StorageEngine`.
#[derive(Debug, Clone, Copy)]
pub struct EngineConfig {
    /// Strict RAM ceiling for cached 4KB B+ Tree pages (minimum 2 frames).
    pub max_buffer_bytes: usize,
    /// Fixed number of historical MVCC version slots in the Undo ring buffer.
    pub undo_capacity_slots: usize,
    /// Optional automatic checkpoint threshold based on WAL records since last checkpoint.
    pub auto_checkpoint_ops: Option<u64>,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            max_buffer_bytes: 4 * 1024 * 1024, // 4 MiB default lightweight pool
            undo_capacity_slots: 4096,
            auto_checkpoint_ops: None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct EngineStats {
    pub btree_height: u16,
    pub total_pages: u64,
    pub last_commit_ts: u64,
    pub active_txs: usize,
    pub wal_lsn: u64,
    pub wal_syncs: u64,
    pub buffer_pool: BufferPoolStats,
    pub undo_log: UndoStats,
}

/// Phase 2 MVCC + B+ Tree + WAL storage engine.
pub struct StorageEngine {
    pool: BufferPool,
    wal: GroupCommitWal,
    meta: MetaState,
    tx_mgr: TxManager,
    undo: RingUndoLog,
    clock: Arc<dyn Clock>,
    ops_since_checkpoint: u64,
    archive_wal_buf: Vec<u8>,
    metrics: OpMetrics,
    config: EngineConfig,
}

impl StorageEngine {
    /// Opens the engine using the system wall-clock.
    pub fn open(storage: Arc<dyn StorageBackend>, config: EngineConfig) -> Result<Self> {
        Self::open_with_clock(storage, Arc::new(SystemClock), config)
    }

    /// Opens the engine with an explicit `Clock` (allows deterministic TTL testing).
    pub fn open_with_clock(
        storage: Arc<dyn StorageBackend>,
        clock: Arc<dyn Clock>,
        config: EngineConfig,
    ) -> Result<Self> {
        let capacity_frames = (config.max_buffer_bytes / PAGE_SIZE).max(2);
        let is_fresh = storage.num_pages()? == 0;
        let mut pool = BufferPool::new(storage.clone(), capacity_frames)?;
        let meta = BTree::init_or_load(&mut pool)?;

        if is_fresh {
            // Persist initial MetaPage (page 0) and empty root leaf (page 1) durably.
            pool.flush_all()?;
        }

        let mut wal = GroupCommitWal::new(storage, 1, meta.last_commit_ts + 1);
        let (records, _truncated) = wal.recover_valid_records()?;

        let mut max_lsn = 0u64;
        for r in &records {
            max_lsn = max_lsn.max(r.lsn);
        }

        let undo = RingUndoLog::new(config.undo_capacity_slots);
        let mut engine = Self {
            pool,
            wal,
            meta,
            tx_mgr: TxManager::new(meta.last_commit_ts),
            undo,
            clock,
            ops_since_checkpoint: 0,
            archive_wal_buf: Vec::new(),
            metrics: OpMetrics::default(),
            config,
        };

        if !records.is_empty() {
            engine.replay_wal_records(records)?;
            engine.tx_mgr = TxManager::new(engine.meta.last_commit_ts);
        } else if max_lsn > 0 {
            engine.wal.advance_lsn_past(max_lsn);
        }

        Ok(engine)
    }

    fn replay_wal_records(&mut self, records: Vec<WalRecord>) -> Result<()> {
        // Collapse per-key to latest WAL mutation (highest LSN) for fast idempotent recovery.
        let mut latest_by_key: HashMap<Vec<u8>, WalRecord> = HashMap::new();
        let mut max_tx_id = self.meta.last_commit_ts;

        for rec in records {
            max_tx_id = max_tx_id.max(rec.tx_id);
            latest_by_key
                .entry(rec.key.clone())
                .and_modify(|existing| {
                    if rec.lsn > existing.lsn {
                        *existing = rec.clone();
                    }
                })
                .or_insert(rec);
        }

        let mut sorted: Vec<WalRecord> = latest_by_key.into_values().collect();
        sorted.sort_by_key(|r| r.lsn);

        for rec in sorted {
            let deleted = matches!(rec.op, WalOp::Delete);
            BTree::upsert_with(&mut self.pool, &mut self.meta, &rec.key, rec.lsn, |_| {
                Ok(LeafEntry {
                    key: rec.key.clone(),
                    value: rec.value.clone(),
                    commit_ts: rec.tx_id,
                    deleted,
                    expires_at_ms: rec.expires_at_ms,
                    undo_ptr: NO_UNDO_PTR,
                })
            })?;
            self.ops_since_checkpoint += 1;
        }

        if max_tx_id > self.meta.last_commit_ts {
            self.meta.last_commit_ts = max_tx_id;
            BTree::update_meta(&mut self.pool, self.meta, self.wal.current_lsn())?;
        }
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Transactional MVCC API (Snapshot Isolation)
    // -------------------------------------------------------------------------

    /// Starts a new 64-bit Snapshot-Isolation transaction.
    pub fn begin_tx(&mut self) -> Transaction {
        self.tx_mgr.begin()
    }

    /// Aborts a transaction, discarding all staged writes with zero page bloat.
    pub fn abort_tx(&mut self, tx: Transaction) {
        self.metrics.tx_aborts_total += 1;
        self.tx_mgr.abort(tx);
    }

    /// Reads `key` within `tx`'s snapshot (checking read-your-own-writes, B+ Tree, and Undo Log).
    pub fn tx_get(&mut self, tx: &Transaction, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.tx_mgr.ensure_active(tx)?;
        self.metrics.gets_total += 1;
        let now_ms = self.clock.now_ms();

        // 1. Read-your-own-writes from staged set.
        if let Some(op) = tx.staged_get(key) {
            return Ok(match op {
                StagedOp::Put {
                    value,
                    expires_at_ms,
                } => {
                    if is_expired(*expires_at_ms, now_ms) {
                        None
                    } else {
                        Some(value.clone())
                    }
                }
                StagedOp::Delete => None,
            });
        }

        // 2. Lookup in disk-backed B+ Tree and traverse Undo Log if overwritten after snapshot_ts.
        let Some(entry) = BTree::get(&mut self.pool, self.meta.root_page_id, key)? else {
            return Ok(None);
        };
        let Some(visible) = self.undo.resolve_visible(&entry, tx.snapshot_ts)? else {
            return Ok(None);
        };

        if visible.deleted || is_expired(visible.expires_at_ms, now_ms) {
            Ok(None)
        } else {
            Ok(Some(visible.value))
        }
    }

    /// Range scan `[start_key, end_key)` within `tx`'s Snapshot Isolation view.
    pub fn tx_scan(
        &mut self,
        tx: &Transaction,
        start_key: &[u8],
        end_key_exclusive: Option<&[u8]>,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        self.tx_mgr.ensure_active(tx)?;
        self.metrics.scans_total += 1;
        if limit == 0 {
            return Ok(Vec::new());
        }

        let now_ms = self.clock.now_ms();
        // Collect raw entries from B+ Tree; merge staged writes cleanly.
        let raw_entries = BTree::scan_range(
            &mut self.pool,
            self.meta.root_page_id,
            start_key,
            end_key_exclusive,
            limit.saturating_mul(2).max(limit),
        )?;

        let mut merged: std::collections::BTreeMap<Vec<u8>, Option<Vec<u8>>> =
            std::collections::BTreeMap::new();

        for entry in raw_entries {
            if let Some(vis) = self.undo.resolve_visible(&entry, tx.snapshot_ts)? {
                let val = if vis.deleted || is_expired(vis.expires_at_ms, now_ms) {
                    None
                } else {
                    Some(vis.value)
                };
                merged.insert(entry.key, val);
            }
        }

        for (k, op) in &tx.staged {
            if k.as_slice() < start_key {
                continue;
            }
            if let Some(end) = end_key_exclusive {
                if k.as_slice() >= end {
                    continue;
                }
            }
            let val = match op {
                StagedOp::Put {
                    value,
                    expires_at_ms,
                } if !is_expired(*expires_at_ms, now_ms) => Some(value.clone()),
                _ => None,
            };
            merged.insert(k.clone(), val);
        }

        Ok(merged
            .into_iter()
            .filter_map(|(k, v_opt)| v_opt.map(|v| (k, v)))
            .take(limit)
            .collect())
    }

    /// Commits `tx` atomically with First-Committer-Wins conflict detection + Group-Commit WAL.
    pub fn commit_tx(&mut self, tx: Transaction) -> Result<u64> {
        self.tx_mgr.ensure_active(&tx)?;
        if tx.staged.is_empty() {
            self.tx_mgr.abort(tx);
            return Ok(self.meta.last_commit_ts);
        }

        // 1. Validate bounds and check First-Committer-Wins write-write conflicts.
        let mut wal_entries = Vec::with_capacity(tx.staged.len());
        for (key, op) in &tx.staged {
            match op {
                StagedOp::Put {
                    value,
                    expires_at_ms,
                } => {
                    BTree::validate_entry_bounds(key, value)?;
                    wal_entries.push(WalEntry::put_with_expiry(
                        key.clone(),
                        value.clone(),
                        *expires_at_ms,
                    ));
                }
                StagedOp::Delete => {
                    BTree::validate_entry_bounds(key, &[])?;
                    wal_entries.push(WalEntry::delete(key.clone()));
                }
            }

            if let Some(existing) = BTree::get(&mut self.pool, self.meta.root_page_id, key)? {
                if existing.commit_ts > tx.snapshot_ts {
                    let key_len = key.len();
                    self.metrics.tx_conflicts_total += 1;
                    self.tx_mgr.abort(tx);
                    return Err(DbError::SerializationConflict { key_len });
                }
            }
        }

        // 2. Allocate commit_ts and persist WAL batch BEFORE modifying pages.
        let now_ms = self.clock.now_ms();
        let commit_ts = self.tx_mgr.allocate_commit_ts(tx.tx_id)?;
        let (first_lsn, last_lsn, encoded_wal) =
            self.wal.append_batch_with_tx(commit_ts, now_ms, &wal_entries)?;
        self.archive_wal_buf.extend_from_slice(&encoded_wal);

        // 3. Apply updates in-place to B+ Tree, pushing overwritten versions into RingUndoLog.
        for (idx, (key, op)) in tx.staged.into_iter().enumerate() {
            let lsn = first_lsn + idx as u64;
            let undo = &mut self.undo;
            BTree::upsert_with(&mut self.pool, &mut self.meta, &key, lsn, |existing_opt| {
                let undo_ptr = if let Some(prev) = existing_opt {
                    undo.push(
                        commit_ts,
                        HistoricalVersion {
                            commit_ts: prev.commit_ts,
                            deleted: prev.deleted,
                            expires_at_ms: prev.expires_at_ms,
                            prev_undo_ptr: prev.undo_ptr,
                            value: prev.value.clone(),
                        },
                    )
                } else {
                    NO_UNDO_PTR
                };

                Ok(match op {
                    StagedOp::Put {
                        value,
                        expires_at_ms,
                    } => LeafEntry {
                        key: key.clone(),
                        value,
                        commit_ts,
                        deleted: false,
                        expires_at_ms,
                        undo_ptr,
                    },
                    StagedOp::Delete => LeafEntry {
                        key: key.clone(),
                        value: Vec::new(),
                        commit_ts,
                        deleted: true,
                        expires_at_ms: 0,
                        undo_ptr,
                    },
                })
            })?;
        }

        self.meta.last_commit_ts = commit_ts;
        BTree::update_meta(&mut self.pool, self.meta, last_lsn)?;
        self.metrics.tx_commits_total += 1;
        for entry in &wal_entries {
            match entry.op {
                WalOp::Put => self.metrics.puts_total += 1,
                WalOp::Delete => self.metrics.deletes_total += 1,
            }
        }

        self.ops_since_checkpoint += wal_entries.len() as u64;
        if let Some(limit) = self.config.auto_checkpoint_ops {
            if self.ops_since_checkpoint >= limit {
                self.checkpoint()?;
            }
        }

        Ok(commit_ts)
    }

    // -------------------------------------------------------------------------
    // Ergonomic Single-Op & Batch Auto-Commit API (Phase 1 compatible + TTL)
    // -------------------------------------------------------------------------

    pub fn put(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        let mut tx = self.begin_tx();
        tx.put(key, value);
        self.commit_tx(tx)?;
        Ok(())
    }

    pub fn put_with_ttl(&mut self, key: &[u8], value: &[u8], ttl_ms: u64) -> Result<()> {
        let expires_at_ms = self.clock.now_ms().saturating_add(ttl_ms.max(1));
        let mut tx = self.begin_tx();
        tx.put_with_ttl_at(key, value, expires_at_ms);
        self.commit_tx(tx)?;
        Ok(())
    }

    pub fn delete(&mut self, key: &[u8]) -> Result<bool> {
        let existed = self.get(key)?.is_some();
        if !existed {
            return Ok(false);
        }
        let mut tx = self.begin_tx();
        tx.delete(key);
        self.commit_tx(tx)?;
        Ok(true)
    }

    pub fn write_batch(&mut self, entries: &[WalEntry]) -> Result<()> {
        if entries.is_empty() {
            return Ok(());
        }
        let mut tx = self.begin_tx();
        for e in entries {
            match e.op {
                WalOp::Put => tx.put_with_ttl_at(&e.key, &e.value, e.expires_at_ms),
                WalOp::Delete => tx.delete(&e.key),
            }
        }
        self.commit_tx(tx)?;
        Ok(())
    }

    pub fn get(&mut self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.metrics.gets_total += 1;
        let now_ms = self.clock.now_ms();
        let Some(entry) = BTree::get(&mut self.pool, self.meta.root_page_id, key)? else {
            return Ok(None);
        };
        if entry.deleted || is_expired(entry.expires_at_ms, now_ms) {
            Ok(None)
        } else {
            Ok(Some(entry.value))
        }
    }

    pub fn scan(
        &mut self,
        start_key: &[u8],
        end_key_exclusive: Option<&[u8]>,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let tx = self.tx_mgr.begin();
        let res = self.tx_scan(&tx, start_key, end_key_exclusive, limit);
        self.tx_mgr.abort(tx);
        res
    }

    /// Fuzzy / rate-limited checkpointing: flushes up to `max_pages` dirty frames.
    /// Seals WAL only once every dirty page is clean (`all_clean == true`).
    pub fn checkpoint_incremental(&mut self, max_pages: usize) -> Result<(usize, bool)> {
        let (flushed, all_clean) = self.pool.flush_incremental(max_pages)?;
        if all_clean {
            self.wal.reset_after_checkpoint()?;
            self.ops_since_checkpoint = 0;
        }
        Ok((flushed, all_clean))
    }

    /// Full synchronous checkpoint: flushes all dirty 4KB pages and resets the WAL.
    pub fn checkpoint(&mut self) -> Result<usize> {
        let flushed = self.pool.flush_all()?;
        self.wal.reset_after_checkpoint()?;
        self.ops_since_checkpoint = 0;
        Ok(flushed)
    }

    pub fn stats(&self) -> EngineStats {
        EngineStats {
            btree_height: self.meta.height,
            total_pages: self.pool.num_pages(),
            last_commit_ts: self.meta.last_commit_ts,
            active_txs: self.tx_mgr.active_count(),
            wal_lsn: self.wal.current_lsn(),
            wal_syncs: self.wal.sync_count(),
            buffer_pool: self.pool.stats(),
            undo_log: self.undo.stats(),
        }
    }

    /// Returns count of undo slots still pinned by the oldest active transaction.
    pub fn pinned_undo_slots(&self) -> usize {
        self.undo
            .pinned_undo_slots(self.tx_mgr.min_active_snapshot())
    }

    pub fn op_metrics(&self) -> OpMetrics {
        self.metrics
    }

    pub fn record_index_updates_saved(&mut self, count: u64) {
        self.metrics.index_updates_saved_total += count;
    }

    /// Exports Golden Signals & engine counters in Prometheus exposition format.
    pub fn prometheus_metrics(&self) -> String {
        render_prometheus(&self.stats(), &self.metrics)
    }

    /// Drains newly committed WAL frame bytes queued for async object-storage shipping.
    pub fn drain_archive_wal(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.archive_wal_buf)
    }

    /// Flushes all pages cleanly and returns `(commit_ts, wal_lsn, clock_now_ms, all_4k_pages)`
    /// for consistent base snapshot upload to object storage.
    pub fn export_consistent_snapshot(&mut self) -> Result<(u64, u64, u64, Vec<u8>)> {
        self.checkpoint()?;
        let num_pages = self.pool.num_pages();
        let mut raw_pages = Vec::with_capacity(num_pages as usize * PAGE_SIZE);
        for pid in 0..num_pages {
            self.pool.with_page(pid, |page| {
                raw_pages.extend_from_slice(&page.data);
                Ok(())
            })?;
        }
        Ok((
            self.meta.last_commit_ts,
            self.wal.current_lsn(),
            self.clock.now_ms(),
            raw_pages,
        ))
    }
}

#[inline]
fn is_expired(expires_at_ms: u64, now_ms: u64) -> bool {
    expires_at_ms != 0 && now_ms >= expires_at_ms
}
