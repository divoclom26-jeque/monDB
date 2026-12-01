# LiteCore (`monDB`)

Ultra-lightweight, zero-dependency Rust storage engine built with deterministic simulation testing, 4KB CRC32C-verified pages, bounded buffer pool memory, 64-bit MVCC, and diff-only secondary indexes.

## Implemented Features (Phases 1–3)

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
- **Deterministic Simulation Testing (DST) & Prometheus Metrics** (`src/dst.rs`, `src/metrics.rs`)
  - Fault-injecting `SimulatedStorage` (abrupt power cuts, torn WAL tails, silent bit-flips, I/O faults) verified against an exact Snapshot-Isolation oracle across multi-seed runs.
  - Built-in Prometheus text exposition output via `engine.prometheus_metrics()`.

## Build & Test

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo run --release
```
