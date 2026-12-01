use std::env;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use litecore::{
    restore_to_point_in_time, run_dst_seed, start_http_server, start_pgwire_server, DiskStorage,
    DstConfig, EngineConfig, LocalObjectStore, PitrShipper, StorageEngine, SystemClock,
};

fn main() -> litecore::Result<()> {
    let args: Vec<String> = env::args().collect();

    if args.iter().any(|a| a == "--demo") {
        return run_demo();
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

    let disk = Arc::new(DiskStorage::open(&data_dir)?);
    let engine = Arc::new(Mutex::new(StorageEngine::open(
        disk,
        EngineConfig {
            max_buffer_bytes: max_buffer_mb * 1024 * 1024,
            undo_capacity_slots: 4096,
            auto_checkpoint_ops: Some(1000),
        },
    )?));

    // Optional continuous WAL shipping + base snapshot to local/S3-mounted object store.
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

    let http = start_http_server(&http_addr, engine.clone(), max_conns)?;
    let pg = start_pgwire_server(&pg_addr, engine.clone(), max_conns)?;

    println!("LiteCore server running:");
    println!("  Data dir : {data_dir}");
    if let Some(bdir) = backup_dir {
        println!("  PITR dir : {bdir} (continuous WAL streaming enabled)");
    }
    println!("  Memory   : {max_buffer_mb} MiB bounded buffer pool");
    println!(
        "  HTTP API : http://{} (/health, /metrics, /kv/*, /doc/*, /sql)",
        http.local_addr
    );
    println!("  PGWire   : postgres://{} (psql compatible)", pg.local_addr);
    println!("  Restore  : litecore restore --backup-dir <dir> --target-time-ms <epoch_ms> --data-dir <out>");

    loop {
        std::thread::sleep(Duration::from_secs(60));
    }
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
