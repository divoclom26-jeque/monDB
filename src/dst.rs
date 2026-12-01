//! Multi-seed Deterministic Simulation Testing (DST) Harness (FoundationDB / TigerBeetle pattern).
//!
//! Runs interleaved MVCC transactions, TTL clock progression, incremental checkpoints,
//! torn WAL tails, random I/O faults, and abrupt power cuts against an exact Snapshot-Isolation
//! oracle. Any failure is 100% reproducible by re-running the reported `seed`.

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use crate::clock::{Clock, SimulatedClock};
use crate::engine::{EngineConfig, StorageEngine};
use crate::error::DbError;
use crate::mvcc::Transaction;
use crate::storage::{FaultConfig, SimulatedStorage, StorageBackend};

#[derive(Debug, Clone, Copy)]
pub struct DstConfig {
    pub steps_per_seed: u64,
    pub key_space: u64,
    pub crash_interval: u64,
    pub max_buffer_bytes: usize,
    pub undo_capacity_slots: usize,
}

impl Default for DstConfig {
    fn default() -> Self {
        Self {
            steps_per_seed: 250,
            key_space: 64,
            crash_interval: 37,
            max_buffer_bytes: 16 * 1024, // Force heavy page eviction!
            undo_capacity_slots: 128,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct DstReport {
    pub seed: u64,
    pub steps_executed: u64,
    pub commits: u64,
    pub conflicts: u64,
    pub aborts: u64,
    pub crashes_survived: u64,
    pub injected_io_faults: u64,
}

struct XorShift64(u64);

impl XorShift64 {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 { 0x9E37_79B9_7F4A_7C15 } else { seed })
    }

    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

#[derive(Clone)]
struct OracleEntry {
    value: Option<Vec<u8>>, // None = deleted
    expires_at_ms: u64,
    commit_ts: u64,
}

struct SimTx {
    handle: Transaction,
    snapshot_oracle: BTreeMap<Vec<u8>, OracleEntry>,
    staged_oracle: BTreeMap<Vec<u8>, (Option<Vec<u8>>, u64)>,
}

/// Runs a deterministic simulation for a single `seed`.
pub fn run_dst_seed(seed: u64, cfg: DstConfig) -> std::result::Result<DstReport, String> {
    let mut rng = XorShift64::new(seed);
    let sim = Arc::new(SimulatedStorage::new(seed ^ 0xA5A5_5A5A));
    let clock = Arc::new(SimulatedClock::new(100_000));
    let engine_cfg = EngineConfig {
        max_buffer_bytes: cfg.max_buffer_bytes,
        undo_capacity_slots: cfg.undo_capacity_slots,
        auto_checkpoint_ops: None,
    };

    let mut db = StorageEngine::open_with_clock(sim.clone(), clock.clone(), engine_cfg)
        .map_err(|e| format!("seed {seed}: initial open failed: {e}"))?;

    let mut committed_oracle: BTreeMap<Vec<u8>, OracleEntry> = BTreeMap::new();
    let mut open_txs: Vec<SimTx> = Vec::new();
    let mut report = DstReport {
        seed,
        steps_executed: 0,
        commits: 0,
        conflicts: 0,
        aborts: 0,
        crashes_survived: 0,
        injected_io_faults: 0,
    };

    for step in 0..cfg.steps_per_seed {
        report.steps_executed += 1;
        let action = rng.next() % 100;

        // 1. Occasionally advance simulated clock (testing deterministic TTL expiry).
        if action < 10 {
            clock.advance_ms(rng.next() % 400);
        }

        // 2. Open a concurrent snapshot transaction (up to 3 simultaneous snapshots).
        if (open_txs.is_empty() || action < 25) && open_txs.len() < 3 {
            let handle = db.begin_tx();
            open_txs.push(SimTx {
                handle,
                snapshot_oracle: committed_oracle.clone(),
                staged_oracle: BTreeMap::new(),
            });
        } else if action < 60 && !open_txs.is_empty() {
            // 3. Stage Put / PutWithTTL / Delete or Read inside an active tx and verify Snapshot Isolation!
            let idx = (rng.next() as usize) % open_txs.len();
            let key = format!("k-{:03}", rng.next() % cfg.key_space).into_bytes();
            let stx = &mut open_txs[idx];

            let op_roll = rng.next() % 4;
            if op_roll == 0 {
                let val = format!("v-{seed}-{step}").into_bytes();
                stx.handle.put(&key, &val);
                stx.staged_oracle.insert(key, (Some(val), 0));
            } else if op_roll == 1 {
                let ttl = 500 + (rng.next() % 2000);
                let exp = clock.now_ms() + ttl;
                let val = format!("ttl-{seed}-{step}").into_bytes();
                stx.handle.put_with_ttl_at(&key, &val, exp);
                stx.staged_oracle.insert(key, (Some(val), exp));
            } else if op_roll == 2 {
                stx.handle.delete(&key);
                stx.staged_oracle.insert(key, (None, 0));
            } else {
                // Verify read matches either staged write or exact snapshot oracle!
                let now = clock.now_ms();
                let expected = if let Some((v_opt, exp)) = stx.staged_oracle.get(&key) {
                    v_opt
                        .as_ref()
                        .filter(|_| *exp == 0 || now < *exp)
                        .cloned()
                } else if let Some(entry) = stx.snapshot_oracle.get(&key) {
                    entry
                        .value
                        .as_ref()
                        .filter(|_| entry.expires_at_ms == 0 || now < entry.expires_at_ms)
                        .cloned()
                } else {
                    None
                };

                match db.tx_get(&stx.handle, &key) {
                    Ok(got) => {
                        if got != expected {
                            return Err(format!(
                                "seed {seed} step {step}: Snapshot Isolation violation on {:?}: expected {:?}, got {:?}",
                                String::from_utf8_lossy(&key),
                                expected,
                                got
                            ));
                        }
                    }
                    Err(DbError::UndoHistoryEvicted) => {
                        // Expected if ring buffer wrapped past this old snapshot.
                    }
                    Err(e) => {
                        return Err(format!("seed {seed} step {step}: unexpected tx_get error: {e}"));
                    }
                }
            }
        } else if action < 85 && !open_txs.is_empty() {
            // 4. Commit or Abort an active transaction.
            let idx = (rng.next() as usize) % open_txs.len();
            let stx = open_txs.remove(idx);

            if rng.next().is_multiple_of(5) {
                db.abort_tx(stx.handle);
                report.aborts += 1;
                continue;
            }

            // Check whether our oracle expects a First-Committer-Wins conflict.
            let snap_ts = stx.handle.snapshot_ts;
            let expected_conflict = stx.staged_oracle.keys().any(|k| {
                committed_oracle
                    .get(k)
                    .is_some_and(|e| e.commit_ts > snap_ts)
            });

            // Optionally inject a transient I/O fault on ~5% of commits.
            let inject_fault = rng.next().is_multiple_of(20) && !stx.staged_oracle.is_empty();
            if inject_fault {
                sim.set_fault_config(FaultConfig {
                    fail_after_ops: Some(1),
                    write_fail_percent: 0,
                });
            }

            match db.commit_tx(stx.handle) {
                Ok(commit_ts) => {
                    if inject_fault {
                        sim.set_fault_config(FaultConfig::default());
                    }
                    if expected_conflict {
                        return Err(format!(
                            "seed {seed} step {step}: missed SerializationConflict!"
                        ));
                    }
                    for (k, (v_opt, exp)) in stx.staged_oracle {
                        committed_oracle.insert(
                            k,
                            OracleEntry {
                                value: v_opt,
                                expires_at_ms: exp,
                                commit_ts,
                            },
                        );
                    }
                    report.commits += 1;
                }
                Err(DbError::SerializationConflict { .. }) => {
                    sim.set_fault_config(FaultConfig::default());
                    if !expected_conflict {
                        return Err(format!(
                            "seed {seed} step {step}: spurious SerializationConflict!"
                        ));
                    }
                    report.conflicts += 1;
                }
                Err(DbError::FaultInjected(_)) => {
                    sim.set_fault_config(FaultConfig::default());
                    report.injected_io_faults += 1;
                }
                Err(e) => {
                    return Err(format!("seed {seed} step {step}: commit failed unexpectedly: {e}"));
                }
            }
        } else if action < 94 {
            let _ = db.checkpoint_incremental(2).map_err(|e| format!("seed {seed}: {e}"))?;
        } else {
            db.checkpoint().map_err(|e| format!("seed {seed}: {e}"))?;
        }

        // 5. Periodic abrupt power cut + torn WAL tail + full state verification!
        if cfg.crash_interval > 0 && step % cfg.crash_interval == cfg.crash_interval - 1 {
            // Drop uncommitted in-flight transactions (lost on power cut).
            open_txs.clear();
            drop(db);

            let _ = sim.append_wal(b"LWAL_TORN_DST_TAIL_BYTES");
            let torn = (rng.next() % 28) as usize;
            sim.simulate_power_loss(torn);
            report.crashes_survived += 1;

            db = StorageEngine::open_with_clock(sim.clone(), clock.clone(), engine_cfg)
                .map_err(|e| format!("seed {seed} step {step}: reopen after crash failed: {e}"))?;

            // Verify every committed key against live oracle at current simulated clock!
            let now = clock.now_ms();
            let mut expected_live = BTreeMap::new();
            for (k, entry) in &committed_oracle {
                if let Some(v) = &entry.value {
                    if entry.expires_at_ms == 0 || now < entry.expires_at_ms {
                        expected_live.insert(k.clone(), v.clone());
                    }
                }
            }

            let actual_live: BTreeMap<Vec<u8>, Vec<u8>> = db
                .scan(b"", None, usize::MAX)
                .map_err(|e| format!("seed {seed} step {step}: scan after crash failed: {e}"))?
                .into_iter()
                .collect();

            if actual_live != expected_live {
                let actual_keys: HashSet<_> = actual_live.keys().cloned().collect();
                let exp_keys: HashSet<_> = expected_live.keys().cloned().collect();
                return Err(format!(
                    "seed {seed} step {step}: post-crash state mismatch! missing={:?}, extra={:?}",
                    exp_keys.difference(&actual_keys).count(),
                    actual_keys.difference(&exp_keys).count()
                ));
            }
        }
    }

    Ok(report)
}
