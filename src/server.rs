//! Lightweight bounded-connection HTTP/1.1 API & Prometheus `/metrics` server.
//! Zero external HTTP crate dependencies; enforces connection caps and socket timeouts.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::collection::DocumentStore;
use crate::doc::DocValue;
use crate::engine::StorageEngine;
use crate::error::Result;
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
        // Nudge blocking accept() with a quick local connect.
        let _ = TcpStream::connect(self.local_addr);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

/// Starts a bounded HTTP/1.1 server on `bind_addr`.
pub fn start_http_server(
    bind_addr: &str,
    engine: Arc<Mutex<StorageEngine>>,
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
            thread::spawn(move || {
                let _ = handle_http_conn(stream, eng);
                act.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });

    Ok(ServerHandle {
        local_addr,
        shutdown,
        join: Some(join),
    })
}

fn handle_http_conn(mut stream: TcpStream, engine: Arc<Mutex<StorageEngine>>) -> std::io::Result<()> {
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
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0).min(1024 * 1024);
            }
        }
    }

    let mut body = vec![0u8; content_len];
    if content_len > 0 {
        reader.read_exact(&mut body)?;
    }

    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let (status, reason, ctype, resp_body) = route_request(method, path, query, &body, &engine);
    write_http_response(&mut stream, status, reason, ctype, &resp_body)
}

fn route_request(
    method: &str,
    path: &str,
    query: &str,
    body: &[u8],
    engine: &Arc<Mutex<StorageEngine>>,
) -> (u16, &'static str, &'static str, Vec<u8>) {
    let mut eng = engine.lock().expect("engine mutex poisoned");

    match (method, path) {
        ("GET", "/health") => {
            let s = eng.stats();
            let payload = format!(
                "{{\"status\":\"ok\",\"btree_height\":{},\"total_pages\":{},\"last_commit_ts\":{}}}",
                s.btree_height, s.total_pages, s.last_commit_ts
            );
            (200, "OK", "application/json", payload.into_bytes())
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
            let res = session.execute(&mut eng, &sql);
            session.close(&mut eng);
            match res {
                Ok(qr) => (200, "OK", "application/json", query_result_to_json(&qr).into_bytes()),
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
