use std::env;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use litecore::{
    restore_to_point_in_time, run_dst_seed, start_enterprise_http_server, start_pgwire_server,
    start_raft_peer_server, AuditLog, AuthRole, DiskStorage, DstConfig, EncryptedDiskStorage,
    EngineConfig, HttpRuntimeContext, HttpSecurityContext, Keyring, LocalObjectStore, PitrShipper,
    RaftNode, SecurityManager, SimulatedStorage, StorageBackend, StorageEngine, SystemClock,
    WalEntry,
};

fn main() -> litecore::Result<()> {
    let args: Vec<String> = env::args().collect();

    if args.iter().any(|a| a == "--demo") {
        return run_demo();
    }
    if args.iter().any(|a| a == "--bench") {
        return run_bench();
    }
    if args.get(1).map(String::as_str) == Some("restore") {
        return run_restore(&args);
    }

    let data_dir = flag_value(&args, "--data-dir").unwrap_or_else(|| "./litecore_data".to_string());
    let backup_dir = flag_value(&args, "--backup-dir");
    let http_addr = flag_value(&args, "--http").unwrap_or_else(|| "127.0.0.1:8080".to_string());
    let pg_addr = flag_value(&args, "--pg").unwrap_or_else(|| "127.0.0.1:5432".to_string());
    let max_buffer_mb: usize = flag_value(&args, "--max-mem-mb")
        .and_then(|s| s.parse().ok())
        .unwrap_or(16);
    let max_conns: usize = flag_value(&args, "--max-conns")
        .and_then(|s| s.parse().ok())
        .unwrap_or(128);

    // Optional ChaCha20-Poly1305 encryption-at-rest via 64-char hex key (or LITECORE_KEY_HEX env)
    let key_hex = flag_value(&args, "--encrypt-key-hex")
        .or_else(|| env::var("LITECORE_KEY_HEX").ok());

    let storage: Arc<dyn StorageBackend> = if let Some(ref hex) = key_hex {
        let key = parse_hex_32(hex)?;
        Arc::new(EncryptedDiskStorage::open(&data_dir, Keyring::new(1, key))?)
    } else {
        Arc::new(DiskStorage::open(&data_dir)?)
    };

    let engine = Arc::new(Mutex::new(StorageEngine::open(
        storage,
        EngineConfig {
            max_buffer_bytes: max_buffer_mb * 1024 * 1024,
            undo_capacity_slots: 4096,
            auto_checkpoint_ops: Some(1000),
        },
    )?));

    // Optional embedded Raft peer RPC server when --raft-id & --raft-addr are supplied
    let raft_id: Option<u64> = flag_value(&args, "--raft-id").and_then(|s| s.parse().ok());
    let raft_addr = flag_value(&args, "--raft-addr");
    let raft_peers: Vec<u64> = flag_value(&args, "--raft-peers")
        .map(|s| {
            s.split(',')
                .filter_map(|p| p.split('=').next()?.trim().parse::<u64>().ok())
                .collect()
        })
        .unwrap_or_default();

    let mut _raft_handle = None;
    let raft_node = if let (Some(rid), Some(raddr)) = (raft_id, raft_addr) {
        let raft_disk = Arc::new(DiskStorage::open(format!("{data_dir}/raft_log"))?);
        let raft_eng = StorageEngine::open(
            raft_disk,
            EngineConfig {
                max_buffer_bytes: 4 * 1024 * 1024,
                undo_capacity_slots: 1024,
                auto_checkpoint_ops: Some(500),
            },
        )?;
        let node = Arc::new(Mutex::new(RaftNode::new(rid, raft_peers, raft_eng)));
        _raft_handle = Some(start_raft_peer_server(&raddr, node.clone())?);
        Some(node)
    } else {
        None
    };

    if let Some(ref bdir) = backup_dir {
        let store = Arc::new(LocalObjectStore::open(bdir)?);
        let mut shipper = PitrShipper::new(store)?;
        {
            let mut eng = engine.lock().expect("engine mutex poisoned");
            shipper.upload_base_snapshot(&mut eng)?;
        }
        let eng_bg = engine.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_secs(1));
            let mut eng = eng_bg.lock().expect("engine mutex poisoned");
            let _ = shipper.ship_pending_wal(&mut eng);
        });
    }

    // Optional zero-trust RBAC + hash-chained Audit Log via --admin-token / LITECORE_ADMIN_TOKEN
    let admin_token = flag_value(&args, "--admin-token")
        .or_else(|| env::var("LITECORE_ADMIN_TOKEN").ok());

    let sec_ctx = if let Some(tok) = admin_token {
        let mut sec = SecurityManager::new();
        sec.register_token("admin", &tok, AuthRole::Admin, None);
        let audit_path = format!("{data_dir}/audit.jsonl");
        let audit = AuditLog::open_file(&audit_path)?;
        Some(Arc::new(Mutex::new(HttpSecurityContext::new(sec, audit))))
    } else {
        None
    };

    let runtime_ctx = HttpRuntimeContext {
        encrypted: key_hex.is_some(),
        backup_dir,
        raft_node,
    };

    let http = start_enterprise_http_server(&http_addr, engine.clone(), sec_ctx, runtime_ctx, max_conns)?;

    let pg = start_pgwire_server(&pg_addr, engine.clone(), max_conns)?;

    println!("LiteCore Enterprise server running:");
    println!("  Data dir   : {data_dir}");
    println!("  Encryption : {}", if key_hex.is_some() { "ChaCha20-Poly1305 AEAD ENABLED" } else { "disabled (dev mode)" });
    println!("  Memory     : {max_buffer_mb} MiB bounded buffer pool");
    println!(
        "  HTTP API   : http://{} (/health, /metrics, /kv/*, /doc/*, /sql)",
        http.local_addr
    );
    println!("  PGWire     : postgres://{} (psql compatible)", pg.local_addr);

    loop {
        std::thread::sleep(Duration::from_secs(60));
    }
}

fn parse_hex_32(hex: &str) -> litecore::Result<[u8; 32]> {
    let s = hex.trim();
    if s.len() != 64 {
        return Err(litecore::DbError::FaultInjected(
            "encryption key must be exactly 64 hex characters (256-bit)",
        ));
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(|_| {
            litecore::DbError::FaultInjected("invalid hex digit in encryption key")
        })?;
    }
    Ok(out)
}

fn run_restore(args: &[String]) -> litecore::Result<()> {
    let backup_dir = flag_value(args, "--backup-dir").unwrap_or_else(|| "./litecore_backup".to_string());
    let out_dir = flag_value(args, "--data-dir").unwrap_or_else(|| "./litecore_restored".to_string());
    let target_ms: u64 = flag_value(args, "--target-time-ms")
        .and_then(|s| s.parse().ok())
        .unwrap_or(u64::MAX);

    let store = LocalObjectStore::open(&backup_dir)?;
    let target_disk = Arc::new(DiskStorage::open(&out_dir)?);
    let mut restored = restore_to_point_in_time(
        &store,
        target_ms,
        target_disk,
        Arc::new(SystemClock),
        EngineConfig::default(),
    )?;
    restored.checkpoint()?;
    println!(
        "PITR restore complete into {out_dir} (target_time_ms={target_ms}, stats={:?})",
        restored.stats()
    );
    Ok(())
}

fn flag_value(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn run_demo() -> litecore::Result<()> {
    let mut crashes = 0;
    let cfg = DstConfig {
        steps_per_seed: 200,
        ..Default::default()
    };
    for seed in 1..=5 {
        let rep = run_dst_seed(seed, cfg).expect("DST failed");
        crashes += rep.crashes_survived;
    }
    println!("LiteCore demo passed 5-seed DST ({crashes} abrupt crashes survived).");
    Ok(())
}

fn run_bench() -> litecore::Result<()> {
    let sim = Arc::new(SimulatedStorage::new(777));
    let mut db = StorageEngine::open(
        sim,
        EngineConfig {
            max_buffer_bytes: 8 * 1024 * 1024,
            undo_capacity_slots: 4096,
            auto_checkpoint_ops: None,
        },
    )?;

    // Batch write benchmark (group commit: 50 ops/batch x 100 batches = 5,000 keys)
    let mut write_lat_us = Vec::with_capacity(100);
    let t0 = Instant::now();
    for b in 0..100u32 {
        let mut batch = Vec::with_capacity(50);
        for i in 0..50u32 {
            let k = format!("bench:{b:03}:{i:02}").into_bytes();
            let v = vec![b'a'; 128];
            batch.push(WalEntry::put(k, v));
        }
        let s = Instant::now();
        db.write_batch(&batch)?;
        write_lat_us.push(s.elapsed().as_micros() as u64);
    }
    let write_total = t0.elapsed();

    // Point read benchmark (5,000 B+ Tree lookups)
    let mut read_lat_us = Vec::with_capacity(5000);
    let r0 = Instant::now();
    for b in 0..100u32 {
        for i in 0..50u32 {
            let k = format!("bench:{b:03}:{i:02}").into_bytes();
            let s = Instant::now();
            let _ = db.get(&k)?;
            read_lat_us.push(s.elapsed().as_micros() as u64);
        }
    }
    let read_total = r0.elapsed();

    write_lat_us.sort_unstable();
    read_lat_us.sort_unstable();
    println!("LiteCore Benchmark (5,000 keys, 4KB B+ Tree + MVCC + Group-Commit WAL):");
    println!(
        "  Batch Writes : {:.0} ops/sec | batch p50={}us p99={}us",
        5000.0 / write_total.as_secs_f64(),
        write_lat_us[write_lat_us.len() / 2],
        write_lat_us[(write_lat_us.len() * 99) / 100]
    );
    println!(
        "  Point Reads  : {:.0} ops/sec | lookup p50={}us p99={}us",
        5000.0 / read_total.as_secs_f64(),
        read_lat_us[read_lat_us.len() / 2],
        read_lat_us[(read_lat_us.len() * 99) / 100]
    );
    Ok(())
}
