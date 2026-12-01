//! Lightweight bounded-connection HTTP/1.1 API, Prometheus `/metrics`, RBAC Auth & Audit endpoints.
//! Zero external HTTP crate dependencies; enforces connection caps and socket timeouts.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::audit::AuditLog;
use crate::clock::{Clock, SystemClock};
use crate::collection::DocumentStore;
use crate::doc::DocValue;
use crate::engine::StorageEngine;
use crate::error::Result;
use crate::pitr::{LocalObjectStore, ObjectStore, PitrShipper};
use crate::raft::RaftNode;
use crate::security::{Permission, SecurityManager};
use crate::sql::{QueryResult, Session};

pub struct ServerHandle {
    pub local_addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl ServerHandle {
    pub(crate) fn new(
        local_addr: SocketAddr,
        shutdown: Arc<AtomicBool>,
        join: JoinHandle<()>,
    ) -> Self {
        Self {
            local_addr,
            shutdown,
            join: Some(join),
        }
    }

    pub fn stop(mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.local_addr);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

/// Optional enterprise security + audit context attached to the HTTP server.
pub struct HttpSecurityContext {
    pub security: SecurityManager,
    pub audit: AuditLog,
    pub clock: Arc<dyn Clock>,
}

/// Optional runtime metadata (encryption flag, PITR backup dir, embedded Raft node).
#[derive(Clone, Default)]
pub struct HttpRuntimeContext {
    pub encrypted: bool,
    pub backup_dir: Option<String>,
    pub raft_node: Option<Arc<Mutex<RaftNode>>>,
}

/// Starts a bounded open HTTP/1.1 server (no auth enforced; ideal for local dev/tests).
pub fn start_http_server(
    bind_addr: &str,
    engine: Arc<Mutex<StorageEngine>>,
    max_connections: usize,
) -> Result<ServerHandle> {
    start_http_with_security(bind_addr, engine, None, HttpRuntimeContext::default(), max_connections)
}

/// Starts a zero-trust HTTP/1.1 server enforcing Bearer Auth, RBAC, Tenant RLS, and Audit Logging.
pub fn start_secure_http_server(
    bind_addr: &str,
    engine: Arc<Mutex<StorageEngine>>,
    security: Arc<Mutex<HttpSecurityContext>>,
    max_connections: usize,
) -> Result<ServerHandle> {
    start_http_with_security(
        bind_addr,
        engine,
        Some(security),
        HttpRuntimeContext::default(),
        max_connections,
    )
}

/// Starts a full-featured enterprise HTTP/1.1 server with optional security and runtime context.
pub fn start_enterprise_http_server(
    bind_addr: &str,
    engine: Arc<Mutex<StorageEngine>>,
    security: Option<Arc<Mutex<HttpSecurityContext>>>,
    runtime: HttpRuntimeContext,
    max_connections: usize,
) -> Result<ServerHandle> {
    start_http_with_security(bind_addr, engine, security, runtime, max_connections)
}

fn start_http_with_security(
    bind_addr: &str,
    engine: Arc<Mutex<StorageEngine>>,
    sec_ctx: Option<Arc<Mutex<HttpSecurityContext>>>,
    runtime: HttpRuntimeContext,
    max_connections: usize,
) -> Result<ServerHandle> {
    let listener = TcpListener::bind(bind_addr)?;
    let local_addr = listener.local_addr()?;
    let shutdown = Arc::new(AtomicBool::new(false));
    let active = Arc::new(AtomicUsize::new(0));

    let sd = shutdown.clone();
    let join = thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            if sd.load(Ordering::SeqCst) {
                break;
            }
            let curr = active.load(Ordering::SeqCst);
            if curr >= max_connections {
                let mut s = stream;
                let _ = write_http_response(
                    &mut s,
                    503,
                    "Service Unavailable",
                    "application/json",
                    br#"{"error":"max_connections reached"}"#,
                );
                continue;
            }
            active.fetch_add(1, Ordering::SeqCst);
            let eng = engine.clone();
            let act = active.clone();
            let sec = sec_ctx.clone();
            let rt = runtime.clone();
            thread::spawn(move || {
                let _ = handle_http_conn(stream, eng, sec, rt);
                act.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });

    Ok(ServerHandle::new(local_addr, shutdown, join))
}

fn handle_http_conn(
    mut stream: TcpStream,
    engine: Arc<Mutex<StorageEngine>>,
    sec_ctx: Option<Arc<Mutex<HttpSecurityContext>>>,
    runtime: HttpRuntimeContext,
) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;

    let mut reader = BufReader::new(stream.try_clone()?);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line)? == 0 {
        return Ok(());
    }
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        return write_http_response(&mut stream, 400, "Bad Request", "text/plain", b"bad request");
    }
    let method = parts[0];
    let target = parts[1];

    let mut content_len = 0usize;
    let mut bearer_token: Option<String> = None;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            if key.eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0).min(1024 * 1024);
            } else if key.eq_ignore_ascii_case("authorization") {
                let val = v.trim();
                if let Some(tok) = val.strip_prefix("Bearer ").or_else(|| val.strip_prefix("bearer ")) {
                    bearer_token = Some(tok.trim().to_string());
                }
            }
        }
    }

    let mut body = vec![0u8; content_len];
    if content_len > 0 {
        reader.read_exact(&mut body)?;
    }

    let (path, query) = target.split_once('?').unwrap_or((target, ""));

    // Enforce authentication, RBAC, Tenant RLS, and audit logging when security context is enabled.
    let actor_label = if let Some(ref sec_arc) = sec_ctx {
        if method == "GET" && path == "/health" {
            "anonymous".to_string()
        } else {
            let (required_perm, resource_opt) = required_permission(method, path);
            let mut sec = sec_arc.lock().expect("security mutex poisoned");
            let clock = sec.clock.clone();

            let Some(ref tok) = bearer_token else {
                let _ = sec.audit.record(clock.as_ref(), "anonymous", "AUTH", path, "MISSING_TOKEN");
                return write_http_response(
                    &mut stream,
                    401,
                    "Unauthorized",
                    "application/json",
                    br#"{"error":"missing bearer token"}"#,
                );
            };
            let Some(principal) = sec.security.authenticate(tok) else {
                let _ = sec.audit.record(clock.as_ref(), "unknown", "AUTH", path, "INVALID_TOKEN");
                return write_http_response(
                    &mut stream,
                    401,
                    "Unauthorized",
                    "application/json",
                    br#"{"error":"invalid token"}"#,
                );
            };
            if !sec.security.authorize(&principal, required_perm, resource_opt.as_deref()) {
                let _ = sec.audit.record(
                    clock.as_ref(),
                    &principal.id,
                    method,
                    path,
                    "FORBIDDEN",
                );
                return write_http_response(
                    &mut stream,
                    403,
                    "Forbidden",
                    "application/json",
                    br#"{"error":"insufficient permissions or tenant mismatch"}"#,
                );
            }

            if method == "GET" && path == "/audit" {
                let _ = sec.audit.record(clock.as_ref(), &principal.id, "AUDIT_READ", "/audit", "OK");
                return write_http_response(
                    &mut stream,
                    200,
                    "OK",
                    "application/json",
                    sec.audit.export_json().as_bytes(),
                );
            }
            if method == "GET" && path == "/audit/verify" {
                let valid = sec.audit.verify_chain();
                let count = sec.audit.entries().len();
                let payload = format!("{{\"valid\":{valid},\"entries\":{count}}}");
                return write_http_response(&mut stream, 200, "OK", "application/json", payload.as_bytes());
            }

            let _ = sec.audit.record(clock.as_ref(), &principal.id, method, path, "ALLOWED");
            principal.id
        }
    } else {
        "local".to_string()
    };
    let _ = actor_label;

    let (status, reason, ctype, resp_body) =
        route_request(method, path, query, &body, &engine, &runtime);
    write_http_response(&mut stream, status, reason, ctype, &resp_body)
}

fn required_permission(method: &str, path: &str) -> (Permission, Option<String>) {
    if path == "/metrics" || path == "/raft/status" {
        return (Permission::ViewMetrics, None);
    }
    if path == "/audit" || path == "/audit/verify" {
        return (Permission::ViewAudit, None);
    }
    if path == "/pitr/snapshot" {
        return (Permission::Checkpoint, None);
    }
    if path == "/pitr/list" || path == "/collections" {
        return (Permission::Read, None);
    }
    if let Some(key) = path.strip_prefix("/kv/") {
        let perm = match method {
            "GET" => Permission::Read,
            _ => Permission::Write,
        };
        return (perm, Some(key.to_string()));
    }
    if let Some(rest) = path.strip_prefix("/doc/") {
        let col = rest.split_once('/').map_or(rest, |(c, _)| c);
        let perm = match method {
            "GET" => Permission::Read,
            _ => Permission::Write,
        };
        return (perm, Some(col.to_string()));
    }
    if path == "/sql" {
        return (Permission::Write, None);
    }
    (Permission::Read, None)
}

fn route_request(
    method: &str,
    path: &str,
    query: &str,
    body: &[u8],
    engine: &Arc<Mutex<StorageEngine>>,
    runtime: &HttpRuntimeContext,
) -> (u16, &'static str, &'static str, Vec<u8>) {
    if method == "GET" && path == "/raft/status" {
        if let Some(ref raft_arc) = runtime.raft_node {
            let n = raft_arc.lock().expect("raft mutex poisoned");
            let peers_json: Vec<String> = n.peers.iter().map(u64::to_string).collect();
            let payload = format!(
                "{{\"enabled\":true,\"id\":{},\"role\":\"{:?}\",\"term\":{},\"commit_index\":{},\"last_applied\":{},\"peers\":[{}]}}",
                n.id, n.role, n.current_term, n.commit_index, n.last_applied, peers_json.join(",")
            );
            return (200, "OK", "application/json", payload.into_bytes());
        }
        return (
            200,
            "OK",
            "application/json",
            br#"{"enabled":false,"role":"Standalone"}"#.to_vec(),
        );
    }

    if method == "GET" && path == "/pitr/list" {
        let Some(ref bdir) = runtime.backup_dir else {
            return (
                200,
                "OK",
                "application/json",
                br#"{"enabled":false,"snapshots":[],"wal_segments":[]}"#.to_vec(),
            );
        };
        match LocalObjectStore::open(bdir).and_then(|store| {
            let snaps = store.list_prefix("snapshots/snap_")?;
            let wals = store.list_prefix("wal/seg_")?;
            Ok((snaps, wals))
        }) {
            Ok((snaps, wals)) => {
                let s_json: Vec<String> = snaps.iter().map(|s| format!("\"{}\"", escape_json(s))).collect();
                let w_json: Vec<String> = wals.iter().map(|w| format!("\"{}\"", escape_json(w))).collect();
                let payload = format!(
                    "{{\"enabled\":true,\"backup_dir\":\"{}\",\"snapshots\":[{}],\"wal_segments\":[{}]}}",
                    escape_json(bdir),
                    s_json.join(","),
                    w_json.join(",")
                );
                return (200, "OK", "application/json", payload.into_bytes());
            }
            Err(e) => return err_500(&e),
        }
    }

    let mut eng = engine.lock().expect("engine mutex poisoned");

    match (method, path) {
        ("GET", "/health") => {
            let s = eng.stats();
            let payload = format!(
                "{{\"status\":\"ok\",\"encrypted\":{},\"btree_height\":{},\"total_pages\":{},\"last_commit_ts\":{}}}",
                runtime.encrypted, s.btree_height, s.total_pages, s.last_commit_ts
            );
            (200, "OK", "application/json", payload.into_bytes())
        }
        ("GET", "/collections") => match DocumentStore::list_collections(&mut eng) {
            Ok(cols) => {
                let mut items = Vec::with_capacity(cols.len());
                for c in cols {
                    let idxs = DocumentStore::list_indexes(&mut eng, &c).unwrap_or_default();
                    let idx_json: Vec<String> = idxs.iter().map(|i| format!("\"{}\"", escape_json(i))).collect();
                    items.push(format!(
                        "{{\"name\":\"{}\",\"indexes\":[{}]}}",
                        escape_json(&c),
                        idx_json.join(",")
                    ));
                }
                (200, "OK", "application/json", format!("[{}]", items.join(",")).into_bytes())
            }
            Err(e) => err_500(&e),
        },
        ("POST", "/pitr/snapshot") => {
            let Some(ref bdir) = runtime.backup_dir else {
                return (400, "Bad Request", "application/json", br#"{"error":"backup-dir not configured"}"#.to_vec());
            };
            match LocalObjectStore::open(bdir).and_then(|store| {
                let mut shipper = PitrShipper::new(Arc::new(store))?;
                let wal_key = shipper.ship_pending_wal(&mut eng)?;
                let snap_key = shipper.upload_base_snapshot(&mut eng)?;
                Ok((snap_key, wal_key))
            }) {
                Ok((snap_key, wal_key)) => {
                    let payload = format!(
                        "{{\"snapshot\":\"{}\",\"shipped_wal\":{}}}",
                        escape_json(&snap_key),
                        wal_key.map_or("null".to_string(), |w| format!("\"{}\"", escape_json(&w)))
                    );
                    (200, "OK", "application/json", payload.into_bytes())
                }
                Err(e) => err_500(&e),
            }
        }
        ("GET", "/metrics") => (
            200,
            "OK",
            "text/plain; version=0.0.4",
            eng.prometheus_metrics().into_bytes(),
        ),
        ("POST", "/sql") => {
            let sql = String::from_utf8_lossy(body);
            let mut session = Session::default();
            let stmts = split_sql_statements(&sql);
            let mut last_res = Ok(QueryResult::Ok("EMPTY".to_string()));
            let mut last_data_res: Option<QueryResult> = None;
            for stmt in stmts {
                last_res = session.execute(&mut eng, &stmt);
                match &last_res {
                    Ok(qr @ (QueryResult::Rows { .. } | QueryResult::Value(_))) => {
                        last_data_res = Some(qr.clone());
                    }
                    Err(_) => break,
                    _ => {}
                }
            }
            session.close(&mut eng);
            match last_res {
                Ok(final_qr) => {
                    let display_qr = last_data_res.unwrap_or(final_qr);
                    (200, "OK", "application/json", query_result_to_json(&display_qr).into_bytes())
                }
                Err(e) => (
                    400,
                    "Bad Request",
                    "application/json",
                    format!("{{\"error\":\"{}\"}}", escape_json(&e.to_string())).into_bytes(),
                ),
            }
        }
        _ if path.starts_with("/kv/") => {
            let key = &path[4..];
            match method {
                "GET" => match eng.get(key.as_bytes()) {
                    Ok(Some(v)) => (200, "OK", "application/octet-stream", v),
                    Ok(None) => (404, "Not Found", "application/json", b"{\"error\":\"not found\"}".to_vec()),
                    Err(e) => err_500(&e),
                },
                "PUT" | "POST" => {
                    let ttl_ms = parse_query_u64(query, "ttl_ms");
                    let res = match ttl_ms {
                        Some(ttl) => eng.put_with_ttl(key.as_bytes(), body, ttl),
                        None => eng.put(key.as_bytes(), body),
                    };
                    match res {
                        Ok(()) => (200, "OK", "application/json", b"{\"ok\":true}".to_vec()),
                        Err(e) => err_400(&e),
                    }
                }
                "DELETE" => match eng.delete(key.as_bytes()) {
                    Ok(true) => (200, "OK", "application/json", b"{\"deleted\":true}".to_vec()),
                    Ok(false) => (404, "Not Found", "application/json", b"{\"deleted\":false}".to_vec()),
                    Err(e) => err_500(&e),
                },
                _ => (405, "Method Not Allowed", "application/json", b"{\"error\":\"method not allowed\"}".to_vec()),
            }
        }
        _ if path.starts_with("/doc/") => {
            let rest = &path[5..];
            let Some((col, id)) = rest.split_once('/') else {
                return (400, "Bad Request", "application/json", b"{\"error\":\"expected /doc/<collection>/<id>\"}".to_vec());
            };
            match method {
                "GET" => match DocumentStore::get_doc(&mut eng, col, id) {
                    Ok(Some(doc)) => (200, "OK", "application/json", doc.to_json_string().into_bytes()),
                    Ok(None) => (404, "Not Found", "application/json", b"{\"error\":\"not found\"}".to_vec()),
                    Err(e) => err_500(&e),
                },
                "PUT" | "POST" => {
                    let json_str = String::from_utf8_lossy(body);
                    match DocValue::from_json_str(&json_str)
                        .and_then(|doc| DocumentStore::put_doc(&mut eng, col, id, &doc))
                    {
                        Ok(()) => (200, "OK", "application/json", b"{\"ok\":true}".to_vec()),
                        Err(e) => err_400(&e),
                    }
                }
                "DELETE" => match DocumentStore::delete_doc(&mut eng, col, id) {
                    Ok(true) => (200, "OK", "application/json", b"{\"deleted\":true}".to_vec()),
                    Ok(false) => (404, "Not Found", "application/json", b"{\"deleted\":false}".to_vec()),
                    Err(e) => err_500(&e),
                },
                _ => (405, "Method Not Allowed", "application/json", b"{\"error\":\"method not allowed\"}".to_vec()),
            }
        }
        _ => (404, "Not Found", "application/json", b"{\"error\":\"route not found\"}".to_vec()),
    }
}

impl HttpSecurityContext {
    pub fn new(security: SecurityManager, audit: AuditLog) -> Self {
        Self {
            security,
            audit,
            clock: Arc::new(SystemClock),
        }
    }
}

fn split_sql_statements(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut curr = String::new();
    let mut in_single_quote = false;
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        if !in_single_quote && c == '-' && chars.peek() == Some(&'-') {
            // Skip `--` single-line SQL comment
            for ch in chars.by_ref() {
                if ch == '\n' {
                    break;
                }
            }
            continue;
        }
        if c == '\'' {
            in_single_quote = !in_single_quote;
            curr.push(c);
        } else if c == ';' && !in_single_quote {
            let trimmed = curr.trim();
            if !trimmed.is_empty() {
                out.push(trimmed.to_string());
            }
            curr.clear();
        } else {
            curr.push(c);
        }
    }
    let trimmed = curr.trim();
    if !trimmed.is_empty() {
        out.push(trimmed.to_string());
    }
    out
}

fn parse_query_u64(query: &str, key: &str) -> Option<u64> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return v.parse::<u64>().ok();
            }
        }
    }
    None
}

fn err_400(e: &impl std::fmt::Display) -> (u16, &'static str, &'static str, Vec<u8>) {
    (
        400,
        "Bad Request",
        "application/json",
        format!("{{\"error\":\"{}\"}}", escape_json(&e.to_string())).into_bytes(),
    )
}

fn err_500(e: &impl std::fmt::Display) -> (u16, &'static str, &'static str, Vec<u8>) {
    (
        500,
        "Internal Server Error",
        "application/json",
        format!("{{\"error\":\"{}\"}}", escape_json(&e.to_string())).into_bytes(),
    )
}

fn query_result_to_json(qr: &QueryResult) -> String {
    match qr {
        QueryResult::Ok(msg) => format!("{{\"ok\":\"{}\"}}", escape_json(msg)),
        QueryResult::Count(c) => format!("{{\"count\":{c}}}"),
        QueryResult::Value(None) => "{\"value\":null}".to_string(),
        QueryResult::Value(Some(v)) => format!("{{\"value\":\"{}\"}}", escape_json(v)),
        QueryResult::Rows { columns, rows } => {
            let cols: Vec<String> = columns.iter().map(|c| format!("\"{}\"", escape_json(c))).collect();
            let rws: Vec<String> = rows
                .iter()
                .map(|r| {
                    let cells: Vec<String> =
                        r.iter().map(|c| format!("\"{}\"", escape_json(c))).collect();
                    format!("[{}]", cells.join(","))
                })
                .collect();
            format!(
                "{{\"columns\":[{}],\"rows\":[{}]}}",
                cols.join(","),
                rws.join(",")
            )
        }
    }
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(c),
        }
    }
    out
}

fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}
