use std::io::{Read, Seek, SeekFrom, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};

use litecore::{
    start_secure_http_server, AuditLog, AuthRole, DbError, EncryptedDiskStorage, EngineConfig,
    HttpSecurityContext, Keyring, SecurityManager, SimulatedClock, SimulatedStorage,
    StorageEngine,
};

fn http_auth_req(addr: std::net::SocketAddr, req: &str) -> (u16, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.write_all(req.as_bytes()).unwrap();
    let mut raw = String::new();
    s.read_to_string(&mut raw).unwrap();
    let status = raw
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<u16>()
        .unwrap();
    let body = raw.split_once("\r\n\r\n").map_or("", |(_, b)| b).to_string();
    (status, body)
}

#[test]
fn encrypted_disk_byok_rotation_and_tamper_detection() {
    let dir = std::env::temp_dir().join(format!("litecore_enc_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    let kek = [0xAAu8; 32];
    let dek1 = [0x11u8; 32];
    let dek2 = [0x22u8; 32];

    // BYOK Envelope Wrap & Unwrap
    let wrapped = Keyring::wrap_dek(&kek, &dek1, 1);
    let (kid, unwrapped) = Keyring::unwrap_dek(&kek, &wrapped).unwrap();
    assert_eq!(kid, 1);
    assert_eq!(unwrapped, dek1);

    let mut keyring = Keyring::new(1, dek1);
    let cfg = EngineConfig {
        max_buffer_bytes: 16 * 1024,
        undo_capacity_slots: 64,
        auto_checkpoint_ops: None,
    };

    {
        let enc = Arc::new(EncryptedDiskStorage::open(&dir, keyring.clone()).unwrap());
        let mut db = StorageEngine::open(enc.clone(), cfg).unwrap();
        db.put(b"secret:v1", b"confidential-payload-1").unwrap();
        db.checkpoint().unwrap();

        // Zero-downtime key rotation to key_id = 2
        enc.rotate_key(2, dek2);
        keyring.rotate_dek(2, dek2);
        assert_eq!(enc.active_key_id(), 2);

        db.put(b"secret:v2", b"confidential-payload-2").unwrap();
        // Leave v2 in encrypted WAL (un-checkpointed) to test encrypted WAL recovery too!
    }

    // Verify ciphertext on disk does NOT contain plaintext!
    let raw_pages = std::fs::read(dir.join("data.pages.enc")).unwrap();
    assert!(!raw_pages.windows(22).any(|w| w == b"confidential-payload-1"));

    // Reopen with rotated keyring -> both key_id=1 pages and key_id=2 WAL decrypt cleanly!
    {
        let enc = Arc::new(EncryptedDiskStorage::open(&dir, keyring.clone()).unwrap());
        let mut db = StorageEngine::open(enc, cfg).unwrap();
        assert_eq!(
            db.get(b"secret:v1").unwrap(),
            Some(b"confidential-payload-1".to_vec())
        );
        assert_eq!(
            db.get(b"secret:v2").unwrap(),
            Some(b"confidential-payload-2".to_vec())
        );
        db.checkpoint().unwrap();
    }

    // Tamper 1 byte of ciphertext on disk -> Poly1305 AEAD must reject immediately!
    {
        let mut f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(dir.join("data.pages.enc"))
            .unwrap();
        // Flip a byte inside physical page 1 ciphertext (offset 4132 + 100)
        f.seek(SeekFrom::Start(4132 + 100)).unwrap();
        let mut b = [0u8; 1];
        f.read_exact(&mut b).unwrap();
        b[0] ^= 0xFF;
        f.seek(SeekFrom::Start(4132 + 100)).unwrap();
        f.write_all(&b).unwrap();
    }

    let enc = Arc::new(EncryptedDiskStorage::open(&dir, keyring).unwrap());
    let mut reopened = StorageEngine::open(enc, cfg).unwrap();
    assert!(matches!(
        reopened.get(b"secret:v1"),
        Err(DbError::CorruptPage { page_id: 1, .. })
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn secure_http_enforces_rbac_tenant_rls_and_tamper_evident_audit() {
    let sim = Arc::new(SimulatedStorage::new(606));
    let engine = Arc::new(Mutex::new(
        StorageEngine::open(sim, EngineConfig::default()).unwrap(),
    ));

    let mut sec = SecurityManager::new();
    sec.register_token("acme_rw", "tok-acme-secret", AuthRole::ReadWrite, Some("acme:".into()));
    sec.register_token("viewer", "tok-read-secret", AuthRole::ReadOnly, None);
    sec.register_token("sec_auditor", "tok-audit-secret", AuthRole::Auditor, None);

    let ctx = Arc::new(Mutex::new(HttpSecurityContext {
        security: sec,
        audit: AuditLog::new_in_memory(),
        clock: Arc::new(SimulatedClock::new(50_000)),
    }));

    let srv = start_secure_http_server("127.0.0.1:0", engine, ctx.clone(), 16).unwrap();
    let addr = srv.local_addr;

    // 1. Missing token -> 401
    let (st, _) = http_auth_req(addr, "GET /kv/acme:o1 HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert_eq!(st, 401);

    // 2. Tenant acme writes inside its own prefix -> 200 OK
    let body = "order-99";
    let req = format!(
        "PUT /kv/acme:o1 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer tok-acme-secret\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let (st, _) = http_auth_req(addr, &req);
    assert_eq!(st, 200);

    // 3. Tenant acme tries reading another tenant's key -> 403 Forbidden (RLS enforced!)
    let (st, _) = http_auth_req(
        addr,
        "GET /kv/beta:secret HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer tok-acme-secret\r\n\r\n",
    );
    assert_eq!(st, 403);

    // 4. ReadOnly viewer can read acme:o1 -> 200 OK, cannot write -> 403 Forbidden
    let (st, got) = http_auth_req(
        addr,
        "GET /kv/acme:o1 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer tok-read-secret\r\n\r\n",
    );
    assert_eq!(st, 200);
    assert_eq!(got, "order-99");

    let (st, _) = http_auth_req(
        addr,
        "PUT /kv/x HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer tok-read-secret\r\nContent-Length: 1\r\n\r\ny",
    );
    assert_eq!(st, 403);

    // 5. Auditor can verify & read tamper-evident audit chain, cannot read KV
    let (st, _) = http_auth_req(
        addr,
        "GET /kv/acme:o1 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer tok-audit-secret\r\n\r\n",
    );
    assert_eq!(st, 403);

    let (st, verify_json) = http_auth_req(
        addr,
        "GET /audit/verify HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer tok-audit-secret\r\n\r\n",
    );
    assert_eq!(st, 200);
    assert!(verify_json.contains("\"valid\":true"));

    srv.stop();

    // 6. Prove SHA-256 hash chain detects tampering with any historical entry!
    let mut guard = ctx.lock().unwrap();
    assert!(guard.audit.verify_chain());
    guard.audit.tamper_entry_for_test(1, "FORGED_ACTION");
    assert!(!guard.audit.verify_chain());
}

#[test]
fn audit_log_reloads_and_continues_hash_chain_across_restarts() {
    let dir = std::env::temp_dir().join(format!("litecore_audit_reload_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("audit.jsonl");
    let clock = SimulatedClock::new(1_000);

    {
        let mut log = AuditLog::open_file(&path).unwrap();
        log.record(&clock, "admin", "PUT", "/kv/k1", "OK").unwrap();
        log.record(&clock, "admin", "GET", "/kv/k1", "OK").unwrap();
        assert_eq!(log.entries().len(), 2);
    }

    {
        let mut reopened = AuditLog::open_file(&path).unwrap();
        assert_eq!(reopened.entries().len(), 2);
        reopened
            .record(&clock, "auditor", "AUDIT_READ", "/audit", "OK")
            .unwrap();
        assert_eq!(reopened.entries().len(), 3);
        assert_eq!(reopened.entries()[2].seq, 3);
        assert!(reopened.verify_chain());
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sql_session_rollback_update_and_show_work_transactionally() {
    let sim = Arc::new(SimulatedStorage::new(808));
    let mut db = StorageEngine::open(sim, EngineConfig::default()).unwrap();
    let mut session = litecore::Session::default();

    // Transactional rollback on INSERT INTO must leave collection empty!
    session.execute(&mut db, "BEGIN").unwrap();
    session
        .execute(
            &mut db,
            r#"INSERT INTO orders (id, doc) VALUES ('o1', '{"tenant":"acme","amount":100}')"#,
        )
        .unwrap();
    session.execute(&mut db, "ROLLBACK").unwrap();

    let res = session
        .execute(&mut db, "SELECT * FROM orders LIMIT 10")
        .unwrap();
    assert_eq!(
        res,
        litecore::QueryResult::Rows {
            columns: vec!["id".into(), "doc".into()],
            rows: vec![]
        }
    );

    // Commit + UPDATE + SHOW COLLECTIONS / SHOW INDEXES
    session.execute(&mut db, "CREATE INDEX orders(tenant)").unwrap();
    session
        .execute(
            &mut db,
            r#"INSERT INTO orders (id, doc) VALUES ('o1', '{"tenant":"acme","amount":100}')"#,
        )
        .unwrap();
    session
        .execute(
            &mut db,
            r#"UPDATE orders SET doc = '{"tenant":"acme","amount":250}' WHERE id = 'o1'"#,
        )
        .unwrap();

    let cols = session.execute(&mut db, "SHOW COLLECTIONS").unwrap();
    assert_eq!(
        cols,
        litecore::QueryResult::Rows {
            columns: vec!["collection".into()],
            rows: vec![vec!["orders".into()]]
        }
    );
    let idxs = session.execute(&mut db, "SHOW INDEXES ON orders").unwrap();
    assert_eq!(
        idxs,
        litecore::QueryResult::Rows {
            columns: vec!["collection".into(), "field".into()],
            rows: vec![vec!["orders".into(), "tenant".into()]]
        }
    );
}
