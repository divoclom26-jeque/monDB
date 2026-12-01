use std::collections::BTreeMap;
use std::sync::Arc;

use litecore::{
    run_dst_seed, DbError, DiskStorage, DocValue, DocumentStore, DstConfig, EngineConfig,
    FaultConfig, SimulatedClock, SimulatedStorage, StorageBackend, StorageEngine, WalEntry,
};

struct XorShift64(u64);

impl XorShift64 {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 { 0xCAFE_BABE_DEAD_BEEF } else { seed })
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

#[test]
fn deterministic_simulation_crash_and_recovery_fuzz_btree() {
    let sim = Arc::new(SimulatedStorage::new(1337));
    let config = EngineConfig {
        max_buffer_bytes: 16 * 1024, // Tiny 4-frame pool forcing heavy B+ Tree eviction
        undo_capacity_slots: 256,
        auto_checkpoint_ops: None,
    };

    let mut rng = XorShift64::new(9999);
    let mut oracle: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    let mut db = StorageEngine::open(sim.clone(), config).unwrap();

    for step in 0..350u64 {
        let key = format!("key-{:03}", rng.next() % 120).into_bytes();
        let roll = rng.next() % 10;

        if roll < 6 {
            let val = format!("val-step-{step}-{}", rng.next() % 10_000).into_bytes();
            db.put(&key, &val).unwrap();
            oracle.insert(key, val);
        } else if roll < 8 {
            let deleted = db.delete(&key).unwrap();
            let oracle_existed = oracle.remove(&key).is_some();
            assert_eq!(deleted, oracle_existed);
        } else if roll == 8 {
            let k2 = format!("batch-{:03}", rng.next() % 60).into_bytes();
            let v1 = format!("bv1-{step}").into_bytes();
            let v2 = format!("bv2-{step}").into_bytes();
            db.write_batch(&[
                WalEntry::put(key.clone(), v1.clone()),
                WalEntry::put(k2.clone(), v2.clone()),
            ])
            .unwrap();
            oracle.insert(key, v1);
            oracle.insert(k2, v2);
        } else if step % 2 == 0 {
            db.checkpoint().unwrap();
        } else {
            let _ = db.checkpoint_incremental(2).unwrap();
        }

        if step % 29 == 14 {
            drop(db);
            let _ = sim.append_wal(b"LWAL_TORN_PARTIAL_RECORD_12345");
            let torn_bytes = (rng.next() % 24) as usize;
            sim.simulate_power_loss(torn_bytes);

            db = StorageEngine::open(sim.clone(), config).unwrap();

            // Verify every single key via B+ Tree point lookup AND range scan!
            let scanned = db.scan(b"", None, 1000).unwrap();
            let scanned_map: BTreeMap<Vec<u8>, Vec<u8>> = scanned.into_iter().collect();
            assert_eq!(
                scanned_map, oracle,
                "range scan mismatch after crash at step {step}"
            );

            for (k, expected_v) in &oracle {
                assert_eq!(db.get(k).unwrap().as_deref(), Some(expected_v.as_slice()));
            }
        }
    }
}

#[test]
fn mvcc_snapshot_isolation_conflicts_and_ring_undo_gc() {
    let sim = Arc::new(SimulatedStorage::new(2026));
    let config = EngineConfig {
        max_buffer_bytes: 32 * 1024,
        undo_capacity_slots: 16,
        auto_checkpoint_ops: None,
    };
    let mut db = StorageEngine::open(sim, config).unwrap();

    db.put(b"acct:a", b"100").unwrap();
    db.put(b"acct:b", b"200").unwrap();

    // Start two concurrent snapshot transactions at commit_ts = 2.
    let mut tx1 = db.begin_tx();
    let mut tx2 = db.begin_tx();

    // tx1 writes locally (read-your-own-writes), not yet visible to tx2 or auto-commit reads.
    tx1.put(b"acct:a", b"150");
    assert_eq!(db.tx_get(&tx1, b"acct:a").unwrap(), Some(b"150".to_vec()));
    assert_eq!(db.tx_get(&tx2, b"acct:a").unwrap(), Some(b"100".to_vec()));

    // tx1 commits first -> succeeds!
    let ts1 = db.commit_tx(tx1).unwrap();
    assert_eq!(ts1, 3);

    // tx2 still sees snapshot_ts = 2 via RingUndoLog even though acct:a is now 150 in B+ Tree!
    assert_eq!(db.tx_get(&tx2, b"acct:a").unwrap(), Some(b"100".to_vec()));
    assert_eq!(db.pinned_undo_slots(), 1);

    // tx2 tries to write acct:a -> First-Committer-Wins catches SerializationConflict!
    tx2.put(b"acct:a", b"999");
    let conflict = db.commit_tx(tx2);
    assert!(matches!(conflict, Err(DbError::SerializationConflict { .. })));

    // Once all snapshots are closed, zero undo slots remain pinned (no VACUUM needed).
    assert_eq!(db.pinned_undo_slots(), 0);
    assert_eq!(db.get(b"acct:a").unwrap(), Some(b"150".to_vec()));

    // Verify stale snapshot detects ring buffer wrap-around cleanly (never returns wrong data).
    let stale_tx = db.begin_tx();
    for i in 0..20 {
        db.put(b"acct:a", format!("v{i}").as_bytes()).unwrap();
    }
    let err = db.tx_get(&stale_tx, b"acct:a");
    assert!(matches!(err, Err(DbError::UndoHistoryEvicted)));
    db.abort_tx(stale_tx);
}

#[test]
fn deterministic_ttl_expiry_and_crash_survival() {
    let sim = Arc::new(SimulatedStorage::new(88));
    let clock = Arc::new(SimulatedClock::new(10_000));
    let config = EngineConfig::default();

    {
        let mut db = StorageEngine::open_with_clock(sim.clone(), clock.clone(), config).unwrap();
        db.put_with_ttl(b"otp:42", b"998877", 3_000).unwrap(); // expires at 13_000
        db.put(b"perm:key", b"forever").unwrap();

        clock.advance_ms(2_999); // 12_999
        assert_eq!(db.get(b"otp:42").unwrap(), Some(b"998877".to_vec()));
    }

    // Crash BEFORE checkpoint!
    sim.simulate_power_loss(0);

    // Reopen at t = 12_999 -> TTL entry recovered from WAL and still valid!
    let mut db = StorageEngine::open_with_clock(sim, clock.clone(), config).unwrap();
    assert_eq!(db.get(b"otp:42").unwrap(), Some(b"998877".to_vec()));

    // Advance 1ms -> expires at exactly 13_000!
    clock.advance_ms(1);
    assert_eq!(db.get(b"otp:42").unwrap(), None);
    assert_eq!(db.get(b"perm:key").unwrap(), Some(b"forever".to_vec()));
}

#[test]
fn detects_silent_bit_rot_on_disk_page() {
    let sim = Arc::new(SimulatedStorage::new(77));
    let config = EngineConfig {
        max_buffer_bytes: 8 * 1024,
        undo_capacity_slots: 64,
        auto_checkpoint_ops: None,
    };

    let mut db = StorageEngine::open(sim.clone(), config).unwrap();
    db.put(b"account:101", b"balance:50000").unwrap();
    db.checkpoint().unwrap();
    drop(db);

    // Flip 1 bit inside root leaf page 1 on durable storage.
    assert!(sim.inject_page_bit_flip(1, 128));

    let mut reopened = StorageEngine::open(sim, config).unwrap();
    let err = reopened.get(b"account:101").unwrap_err();
    assert!(matches!(err, DbError::CorruptPage { page_id: 1, .. }));
}

#[test]
fn injected_io_fault_does_not_corrupt_committed_state() {
    let sim = Arc::new(SimulatedStorage::new(55));
    let config = EngineConfig::default();

    let mut db = StorageEngine::open(sim.clone(), config).unwrap();
    db.put(b"safe", b"before-fault").unwrap();

    sim.set_fault_config(FaultConfig {
        fail_after_ops: Some(1),
        write_fail_percent: 0,
    });
    let res = db.put(b"unsafe", b"should-fail");
    assert!(matches!(res, Err(DbError::FaultInjected(_))));

    sim.set_fault_config(FaultConfig::default());
    assert_eq!(db.get(b"safe").unwrap(), Some(b"before-fault".to_vec()));
    assert_eq!(db.get(b"unsafe").unwrap(), None);
}

#[test]
fn real_disk_storage_persistence_and_out_of_ram_reopen() {
    let dir = std::env::temp_dir().join(format!("litecore_p2_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    let config = EngineConfig {
        max_buffer_bytes: 16 * 1024, // 4 frames
        undo_capacity_slots: 128,
        auto_checkpoint_ops: Some(40),
    };

    {
        let disk = Arc::new(DiskStorage::open(&dir).unwrap());
        let mut db = StorageEngine::open(disk, config).unwrap();
        for i in 0..120u32 {
            db.put(
                format!("k:{i:04}").as_bytes(),
                format!("payload-value-{i}-{}", "z".repeat(80)).as_bytes(),
            )
            .unwrap();
        }
        db.put(b"wal-only-key", b"still-durable").unwrap();
    }

    {
        let disk = Arc::new(DiskStorage::open(&dir).unwrap());
        let mut db = StorageEngine::open(disk, config).unwrap();
        assert!(db.stats().btree_height >= 2);
        assert!(db.get(b"k:0000").unwrap().is_some());
        assert!(db.get(b"k:0119").unwrap().is_some());
        assert_eq!(
            db.get(b"wal-only-key").unwrap(),
            Some(b"still-durable".to_vec())
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn multi_seed_deterministic_simulation_mvcc_ttl_crash() {
    let cfg = DstConfig {
        steps_per_seed: 250,
        key_space: 64,
        crash_interval: 37,
        max_buffer_bytes: 16 * 1024,
        undo_capacity_slots: 128,
    };

    for seed in 1..=25u64 {
        let rep = run_dst_seed(seed, cfg).unwrap_or_else(|err| panic!("{err}"));
        assert!(rep.crashes_survived >= 5);
    }
}

#[test]
fn document_store_secondary_indexes_and_diff_only_updates() {
    let sim = Arc::new(SimulatedStorage::new(404));
    let config = EngineConfig {
        max_buffer_bytes: 32 * 1024,
        undo_capacity_slots: 128,
        auto_checkpoint_ops: None,
    };

    {
        let mut db = StorageEngine::open(sim.clone(), config).unwrap();
        // Insert docs BEFORE creating indexes to verify backfill too.
        DocumentStore::put_doc(
            &mut db,
            "orders",
            "o1",
            &DocValue::from_json_str(r#"{"tenant":"acme","amount":-50,"status":"refund"}"#).unwrap(),
        )
        .unwrap();

        DocumentStore::create_index(&mut db, "orders", "tenant").unwrap();
        DocumentStore::create_index(&mut db, "orders", "amount").unwrap();

        DocumentStore::put_doc(
            &mut db,
            "orders",
            "o2",
            &DocValue::from_json_str(r#"{"tenant":"acme","amount":250,"status":"paid"}"#).unwrap(),
        )
        .unwrap();
        DocumentStore::put_doc(
            &mut db,
            "orders",
            "o3",
            &DocValue::from_json_str(r#"{"tenant":"beta","amount":900,"status":"paid"}"#).unwrap(),
        )
        .unwrap();

        // Update o2 changing ONLY status (neither tenant nor amount changed -> 2 index writes saved!)
        let before_saved = db.op_metrics().index_updates_saved_total;
        DocumentStore::put_doc(
            &mut db,
            "orders",
            "o2",
            &DocValue::from_json_str(r#"{"tenant":"acme","amount":250,"status":"shipped"}"#).unwrap(),
        )
        .unwrap();
        assert_eq!(db.op_metrics().index_updates_saved_total - before_saved, 2);

        // Update o2 amount from 250 -> 500 (tenant unchanged -> 1 saved, old amount deleted, new amount inserted)
        DocumentStore::put_doc(
            &mut db,
            "orders",
            "o2",
            &DocValue::from_json_str(r#"{"tenant":"acme","amount":500,"status":"shipped"}"#).unwrap(),
        )
        .unwrap();

        let acme = DocumentStore::query_eq(
            &mut db,
            "orders",
            "tenant",
            &DocValue::Text("acme".into()),
            10,
        )
        .unwrap();
        assert_eq!(acme.len(), 2);

        // Old indexed amount 250 must no longer match!
        let old_250 =
            DocumentStore::query_eq(&mut db, "orders", "amount", &DocValue::Int(250), 10).unwrap();
        assert!(old_250.is_empty());

        // Range scan across negative and positive i64 amounts in strict numeric order:
        let ranged = DocumentStore::query_range(
            &mut db,
            "orders",
            "amount",
            Some(&DocValue::Int(-100)),
            Some(&DocValue::Int(600)),
            10,
        )
        .unwrap();
        let ids: Vec<&str> = ranged.iter().map(|(id, _)| id.as_str()).collect();
        assert_eq!(ids, vec!["o1", "o2"]);

        // Delete o1 and verify secondary indexes stay clean.
        assert!(DocumentStore::delete_doc(&mut db, "orders", "o1").unwrap());
    }

    // Abrupt crash & reopen -> verify documents + secondary indexes recovered atomically from WAL!
    sim.simulate_power_loss(11);
    let mut reopened = StorageEngine::open(sim, config).unwrap();
    let acme_after = DocumentStore::query_eq(
        &mut reopened,
        "orders",
        "tenant",
        &DocValue::Text("acme".into()),
        10,
    )
    .unwrap();
    assert_eq!(acme_after.len(), 1);
    assert_eq!(acme_after[0].0, "o2");
    assert_eq!(
        acme_after[0].1.get_field("status"),
        Some(&DocValue::Text("shipped".into()))
    );
}

#[test]
fn prometheus_metrics_exposes_golden_signals() {
    let sim = Arc::new(SimulatedStorage::new(12));
    let mut db = StorageEngine::open(sim, EngineConfig::default()).unwrap();
    db.put(b"m1", b"v1").unwrap();
    let _ = db.get(b"m1").unwrap();

    let prom = db.prometheus_metrics();
    assert!(prom.contains("litecore_ops_total{op=\"put\"} 1"));
    assert!(prom.contains("litecore_ops_total{op=\"get\"} 1"));
    assert!(prom.contains("litecore_buffer_pool_hit_ratio"));
    assert!(prom.contains("litecore_wal_syncs_total 1"));
}
