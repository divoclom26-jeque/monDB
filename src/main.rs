use std::sync::Arc;

use litecore::{
    run_dst_seed, DocValue, DocumentStore, DstConfig, EngineConfig, SimulatedClock,
    SimulatedStorage, StorageEngine,
};

fn main() -> litecore::Result<()> {
    println!("LiteCore Phase 3 - Document Store, Diff-Only Indexes, DST & Observability\n");

    let sim = Arc::new(SimulatedStorage::new(2026));
    let clock = Arc::new(SimulatedClock::new(1_000_000));
    let config = EngineConfig {
        max_buffer_bytes: 64 * 1024,
        undo_capacity_slots: 256,
        auto_checkpoint_ops: None,
    };

    let mut db = StorageEngine::open_with_clock(sim, clock, config)?;

    // 1. Register secondary indexes on `users` collection
    DocumentStore::create_index(&mut db, "users", "plan")?;
    DocumentStore::create_index(&mut db, "users", "score")?;

    let u1 = DocValue::from_json_str(r#"{"name":"Alice","plan":"enterprise","score":950}"#)?;
    let u2 = DocValue::from_json_str(r#"{"name":"Bob","plan":"starter","score":-10}"#)?;
    let u3 = DocValue::from_json_str(r#"{"name":"Cara","plan":"enterprise","score":1200}"#)?;

    DocumentStore::put_doc(&mut db, "users", "u1", &u1)?;
    DocumentStore::put_doc(&mut db, "users", "u2", &u2)?;
    DocumentStore::put_doc(&mut db, "users", "u3", &u3)?;

    // Update u1's score ONLY (plan stays "enterprise" -> 1 index write saved!)
    let u1_updated =
        DocValue::from_json_str(r#"{"name":"Alice","plan":"enterprise","score":990}"#)?;
    DocumentStore::put_doc(&mut db, "users", "u1", &u1_updated)?;

    let ent_users = DocumentStore::query_eq(
        &mut db,
        "users",
        "plan",
        &DocValue::Text("enterprise".into()),
        10,
    )?;
    println!("Enterprise users found via secondary index: {}", ent_users.len());

    let top_users = DocumentStore::query_range(
        &mut db,
        "users",
        "score",
        Some(&DocValue::Int(0)),
        Some(&DocValue::Int(2000)),
        10,
    )?;
    println!("Users with score in [0, 2000): {}", top_users.len());

    // 2. Run a quick 5-seed Deterministic Simulation check
    let dst_cfg = DstConfig {
        steps_per_seed: 150,
        ..Default::default()
    };
    let mut total_crashes = 0;
    for seed in 1..=5 {
        let rep = run_dst_seed(seed, dst_cfg).expect("DST invariant failed");
        total_crashes += rep.crashes_survived;
    }
    println!("DST verified 5 seeds ({total_crashes} abrupt power cuts survived).");

    // 3. Print Prometheus Golden Signals snippet
    println!("\n--- Prometheus /metrics ---\n{}", db.prometheus_metrics());
    Ok(())
}
