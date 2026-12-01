# LiteCore (`monDB`)

Ultra-lightweight, zero-dependency Rust database engine built with deterministic simulation testing, 4KB CRC32C-verified pages, bounded buffer pool memory, 64-bit MVCC, diff-only secondary indexes, HTTP/1.1 API, and PostgreSQL Wire Protocol v3 (`pgwire`).

## Implemented Features (Phases 1–4)

- **4KB Slotted & B+ Tree Pages + CRC32C Checksums** (`src/page.rs`, `src/checksum.rs`, `src/btree.rs`)
  - Hardware-friendly 4096-byte page layout with Castagnoli CRC32C bit-rot detection on every read/flush.
  - Disk-backed B+ Tree supporting multi-level splits and linked-leaf range scans (`scan`, `tx_scan`).
- **Bounded Buffer Pool** (`src/buffer_pool.rs`)
  - Static frame capacity enforced by `max_buffer_bytes` with Clock-Sweep eviction and incremental fuzzy checkpointing (`checkpoint_incremental`).
- **Group-Commit WAL & Crash Recovery** (`src/wal.rs`)
  - Multi-operation atomic batching with single `fsync`, per-frame CRC32C verification, and crash-safe torn-tail truncation.
- **64-bit MVCC + Ring-Buffered Undo Log** (`src/mvcc.rs`)
  - Snapshot Isolation with First-Committer-Wins conflict detection (`SerializationConflict`), read-your-own-writes, and automatic ring-buffer slot reuse (no `VACUUM` storms).
- **Deterministic Per-Key TTL** (`src/clock.rs`)
  - `put_with_ttl` backed by a pluggable `Clock` trait (`SystemClock` / `SimulatedClock`) and WAL-persisted expiration timestamps.
- **Binary Document Store & Diff-Only Secondary Indexes** (`src/doc.rs`, `src/collection.rs`)
  - Varint-compressed `DocValue` binary codec with zero-dependency JSON conversion and sign-preserving numeric sort keys.
  - Secondary indexes (`create_index`, `query_eq`, `query_range`) that skip unchanged indexed fields on document updates.
- **SQL/KV Query Engine, HTTP/1.1 Server & PostgreSQL `pgwire` v3** (`src/sql.rs`, `src/server.rs`, `src/pgwire.rs`)
  - Transactional SQL/KV sessions (`BEGIN`, `COMMIT`, `ROLLBACK`, `PUT`, `GET`, `DEL`, `SCAN`, `CREATE INDEX`, `INSERT INTO`, `SELECT ... WHERE ... LIMIT`, `DELETE FROM`, `CHECKPOINT`).
  - Bounded-connection HTTP/1.1 server (`/health`, `/metrics`, `/kv/*`, `/doc/*`, `/sql`) and `psql`-compatible PostgreSQL Wire Protocol v3 listener.
- **Deterministic Simulation Testing (DST) & Prometheus Metrics** (`src/dst.rs`, `src/metrics.rs`)
  - Fault-injecting `SimulatedStorage` verified across multi-seed runs + live `/metrics` Prometheus exposition.

- **Object-Storage PITR & Embedded Raft HA** (`src/pitr.rs`, `src/raft.rs`)
  - Continuous WAL segment streaming + CRC32C-verified base snapshots with exact-millisecond `restore_to_point_in_time`.
  - Embedded Raft consensus state machine (majority quorum, §5.4.1/§5.4.2 safety, automatic failover) with TCP peer RPC transport.

## Build, Test & Run

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo run --release -- --demo
cargo run --release -- --data-dir ./litecore_data --backup-dir ./litecore_backup --http 127.0.0.1:8080 --pg 127.0.0.1:5432
cargo run --release -- restore --backup-dir ./litecore_backup --target-time-ms 1700000000000 --data-dir ./litecore_restored
```
