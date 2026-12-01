# LiteCore (`monDB`)

Ultra-lightweight, zero-dependency Enterprise Rust Database Engine built with deterministic simulation testing, 4KB CRC32C-verified pages, bounded buffer pool memory, 64-bit MVCC, diff-only secondary indexes, HTTP/1.1 API, PostgreSQL Wire Protocol v3 (`pgwire`), S3/object-storage PITR, embedded Raft HA, and enterprise security hardening.

## Implemented Architecture (Phases 1–6)

- **Deterministic Storage Core** (`src/page.rs`, `src/checksum.rs`, `src/btree.rs`, `src/buffer_pool.rs`)
  - 4KB Slotted & B+ Tree pages with Castagnoli CRC32C bit-rot checks.
  - Pre-allocated bounded-memory Buffer Pool with Clock-Sweep eviction and incremental fuzzy checkpointing.
- **Group-Commit WAL & Crash Recovery** (`src/wal.rs`)
  - Atomic multi-op WAL batching with single `fsync`, commit timestamps, TTL preservation, and torn-tail truncation.
- **64-bit MVCC + Ring-Buffered Undo Log + Deterministic TTL** (`src/mvcc.rs`, `src/clock.rs`)
  - Snapshot Isolation with First-Committer-Wins conflict detection and automatic ring-slot reuse (no `VACUUM` storms).
- **Compact Binary Document Store & Diff-Only Indexes** (`src/doc.rs`, `src/collection.rs`)
  - Varint-compressed `DocValue` codec with JSON bridge and secondary indexes that skip unchanged fields.
- **SQL/KV Engine, HTTP/1.1 API & PostgreSQL `pgwire` v3** (`src/sql.rs`, `src/server.rs`, `src/pgwire.rs`)
  - Transactional SQL/KV sessions, bounded-connection HTTP API (`/health`, `/metrics`, `/kv/*`, `/doc/*`, `/sql`, `/audit`), and `psql`-compatible PGWire v3 listener.
- **Object-Storage PITR & Embedded Raft HA** (`src/pitr.rs`, `src/raft.rs`)
  - Continuous WAL streaming + CRC32C-verified base snapshots with exact-millisecond `restore_to_point_in_time`.
  - Embedded Raft consensus state machine with TCP peer RPC transport and split-brain prevention.
- **Enterprise Security Hardening** (`src/crypto.rs`, `src/encrypted_storage.rs`, `src/security.rs`, `src/audit.rs`)
  - Constant-time pure-Rust **ChaCha20-Poly1305 AEAD** encryption-at-rest (`EncryptedDiskStorage`), BYOK KEK/DEK wrapping, and zero-downtime key rotation.
  - Salted SHA-256 **RBAC** (`Admin`, `ReadWrite`, `ReadOnly`, `Auditor`), **Tenant Row-Level Security (RLS)**, and **SHA-256 hash-chained tamper-evident JSON audit log**.
- **Deterministic Simulation Testing (DST) & Benchmarks** (`src/dst.rs`, `src/metrics.rs`, `Dockerfile`)

## Electron Desktop IDE (`LiteCore Studio`)

A VS Code-style Electron desktop workbench in `desktop/` that spawns the 800 KB `litecore` Rust binary as an authenticated sidecar:

```bash
cargo build --release
cd desktop
npm install
npm run test:smoke
npm start
```

## Build, Test, Benchmark & Run


```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo run --release -- --demo
cargo run --release -- --bench
```

### Run Enterprise Server (Encrypted Storage + RBAC + Audit + PITR)

```bash
cargo run --release -- \
  --data-dir ./litecore_data \
  --backup-dir ./litecore_backup \
  --encrypt-key-hex 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff \
  --admin-token my-secret-admin-token \
  --http 127.0.0.1:8080 \
  --pg 127.0.0.1:5432
```
