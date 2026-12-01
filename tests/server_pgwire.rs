use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};

use litecore::{
    start_http_server, start_pgwire_server, EngineConfig, SimulatedStorage, StorageEngine,
};

fn http_request(addr: std::net::SocketAddr, req: &str) -> (u16, String) {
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
fn http_server_kv_doc_sql_health_and_metrics() {
    let sim = Arc::new(SimulatedStorage::new(300));
    let engine = Arc::new(Mutex::new(
        StorageEngine::open(sim, EngineConfig::default()).unwrap(),
    ));
    let srv = start_http_server("127.0.0.1:0", engine, 16).unwrap();
    let addr = srv.local_addr;

    // 1. Health check
    let (st, body) = http_request(addr, "GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert_eq!(st, 200);
    assert!(body.contains("\"status\":\"ok\""));

    // 2. KV PUT & GET
    let val = "hello-http";
    let put_req = format!(
        "PUT /kv/greeting HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{val}",
        val.len()
    );
    let (st, _) = http_request(addr, &put_req);
    assert_eq!(st, 200);

    let (st, body) = http_request(addr, "GET /kv/greeting HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert_eq!(st, 200);
    assert_eq!(body, "hello-http");

    // 3. Document + SQL Index + Query via /sql
    let create_idx = "CREATE INDEX users(plan)";
    let (st, _) = http_request(
        addr,
        &format!(
            "POST /sql HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{create_idx}",
            create_idx.len()
        ),
    );
    assert_eq!(st, 200);

    let doc_json = r#"{"name":"Alice","plan":"enterprise","score":42}"#;
    let (st, _) = http_request(
        addr,
        &format!(
            "PUT /doc/users/u1 HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{doc_json}",
            doc_json.len()
        ),
    );
    assert_eq!(st, 200);

    let sql_sel = "SELECT * FROM users WHERE plan = 'enterprise' LIMIT 5";
    let (st, body) = http_request(
        addr,
        &format!(
            "POST /sql HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{sql_sel}",
            sql_sel.len()
        ),
    );
    assert_eq!(st, 200);
    assert!(body.contains("Alice"));
    assert!(body.contains("u1"));

    // 4. Prometheus /metrics
    let (st, metrics) = http_request(addr, "GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert_eq!(st, 200);
    assert!(metrics.contains("litecore_ops_total{op=\"put\"}"));

    srv.stop();
}

fn pg_read_msg(s: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut hdr = [0u8; 5];
    s.read_exact(&mut hdr).unwrap();
    let len = u32::from_be_bytes(hdr[1..5].try_into().unwrap()) as usize;
    let mut body = vec![0u8; len - 4];
    s.read_exact(&mut body).unwrap();
    (hdr[0], body)
}

#[test]
fn pgwire_v3_handshake_transactions_and_queries() {
    let sim = Arc::new(SimulatedStorage::new(301));
    let engine = Arc::new(Mutex::new(
        StorageEngine::open(sim, EngineConfig::default()).unwrap(),
    ));
    let pg = start_pgwire_server("127.0.0.1:0", engine, 16).unwrap();

    let mut s = TcpStream::connect(pg.local_addr).unwrap();

    // 1. Send SSLRequest -> expect 'N'
    s.write_all(&8u32.to_be_bytes()).unwrap();
    s.write_all(&80_877_103u32.to_be_bytes()).unwrap();
    let mut ssl_reply = [0u8; 1];
    s.read_exact(&mut ssl_reply).unwrap();
    assert_eq!(ssl_reply[0], b'N');

    // 2. Send StartupMessage (protocol 3.0 = 196608, user=postgres)
    let mut startup = Vec::new();
    startup.extend_from_slice(&196_608u32.to_be_bytes());
    startup.extend_from_slice(b"user\0postgres\0\0");
    s.write_all(&((4 + startup.len()) as u32).to_be_bytes())
        .unwrap();
    s.write_all(&startup).unwrap();

    // Read until ReadyForQuery ('Z')
    loop {
        let (t, b) = pg_read_msg(&mut s);
        if t == b'Z' {
            assert_eq!(b[0], b'I');
            break;
        }
    }

    // 3. Execute BEGIN -> PUT -> COMMIT -> GET over PGWire Simple Query ('Q')
    for (sql, expected_status) in [
        ("BEGIN", b'T'),
        ("PUT 'pg_k' 'pg_val'", b'T'),
        ("COMMIT", b'I'),
    ] {
        let len = 4 + sql.len() + 1;
        s.write_all(b"Q").unwrap();
        s.write_all(&(len as u32).to_be_bytes()).unwrap();
        s.write_all(sql.as_bytes()).unwrap();
        s.write_all(&[0]).unwrap();

        loop {
            let (t, b) = pg_read_msg(&mut s);
            assert_ne!(t, b'E', "unexpected PG error for `{sql}`");
            if t == b'Z' {
                assert_eq!(b[0], expected_status);
                break;
            }
        }
    }

    // 4. Query GET 'pg_k' and verify DataRow ('D') returns "pg_val"
    let q = "GET 'pg_k'";
    s.write_all(b"Q").unwrap();
    s.write_all(&((4 + q.len() + 1) as u32).to_be_bytes())
        .unwrap();
    s.write_all(q.as_bytes()).unwrap();
    s.write_all(&[0]).unwrap();

    let mut saw_row = false;
    loop {
        let (t, b) = pg_read_msg(&mut s);
        if t == b'D' {
            let text = String::from_utf8_lossy(&b);
            assert!(text.contains("pg_val"));
            saw_row = true;
        } else if t == b'Z' {
            assert_eq!(b[0], b'I');
            break;
        }
    }
    assert!(saw_row);

    // 5. Send Terminate ('X')
    s.write_all(b"X").unwrap();
    s.write_all(&4u32.to_be_bytes()).unwrap();
    drop(s);

    pg.stop();
}
