//! Lightweight PostgreSQL Wire Protocol v3 (`pgwire`) server.
//!
//! Allows standard PostgreSQL clients (`psql`, `psycopg`, `node-postgres`, raw TCP)
//! to connect directly and run transactions + KV/Document SQL queries without custom drivers.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use crate::engine::StorageEngine;
use crate::error::{DbError, Result};
use crate::server::ServerHandle;
use crate::sql::{QueryResult, Session};

const SSL_REQUEST_CODE: u32 = 80_877_103;
const PG_TEXT_OID: u32 = 25; // TEXT OID

/// Starts a bounded PostgreSQL Wire Protocol v3 listener on `bind_addr`.
pub fn start_pgwire_server(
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
            if active.load(Ordering::SeqCst) >= max_connections {
                let mut s = stream;
                let _ = send_error_response(&mut s, "53300", "too many connections");
                continue;
            }
            active.fetch_add(1, Ordering::SeqCst);
            let eng = engine.clone();
            let act = active.clone();
            thread::spawn(move || {
                let _ = handle_pg_conn(stream, eng);
                act.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });

    Ok(ServerHandle::new(local_addr, shutdown, join))
}

fn handle_pg_conn(mut stream: TcpStream, engine: Arc<Mutex<StorageEngine>>) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;

    // 1. Handle optional SSLRequest followed by StartupMessage.
    loop {
        let mut len_buf = [0u8; 4];
        if stream.read_exact(&mut len_buf).is_err() {
            return Ok(());
        }
        let len = u32::from_be_bytes(len_buf) as usize;
        if !(8..=65536).contains(&len) {
            return Ok(());
        }
        let mut body = vec![0u8; len - 4];
        stream.read_exact(&mut body)?;
        let code = u32::from_be_bytes(body[0..4].try_into().unwrap());
        if code == SSL_REQUEST_CODE {
            stream.write_all(b"N")?; // Decline TLS in Phase 4 plain-TCP mode
            continue;
        }
        break;
    }

    // 2. Send AuthenticationOk, ParameterStatus, BackendKeyData, ReadyForQuery.
    send_auth_ok(&mut stream)?;
    send_param_status(&mut stream, "server_version", "16.0-litecore")?;
    send_param_status(&mut stream, "client_encoding", "UTF8")?;
    send_backend_key_data(&mut stream, std::process::id(), 1)?;
    send_ready_for_query(&mut stream, b'I')?;
    stream.flush()?;

    // 3. Simple Query message loop.
    let mut session = Session::default();
    loop {
        let mut hdr = [0u8; 5];
        if stream.read_exact(&mut hdr).is_err() {
            break;
        }
        let msg_type = hdr[0];
        let msg_len = u32::from_be_bytes(hdr[1..5].try_into().unwrap()) as usize;
        if !(4..=4 * 1024 * 1024).contains(&msg_len) {
            break;
        }
        let mut payload = vec![0u8; msg_len - 4];
        if stream.read_exact(&mut payload).is_err() {
            break;
        }

        match msg_type {
            b'X' => break, // Terminate
            b'Q' => {
                let query_str = String::from_utf8_lossy(&payload)
                    .trim_end_matches('\0')
                    .to_string();
                let mut eng = engine.lock().expect("engine mutex poisoned");
                handle_pg_query(&mut stream, &mut session, &mut eng, &query_str)?;
                let status = if session.active_tx.is_some() { b'T' } else { b'I' };
                send_ready_for_query(&mut stream, status)?;
                stream.flush()?;
            }
            _ => {
                send_error_response(&mut stream, "0A000", "only simple query protocol supported")?;
                let status = if session.active_tx.is_some() { b'T' } else { b'I' };
                send_ready_for_query(&mut stream, status)?;
                stream.flush()?;
            }
        }
    }

    let mut eng = engine.lock().expect("engine mutex poisoned");
    session.close(&mut eng);
    Ok(())
}

fn handle_pg_query(
    stream: &mut TcpStream,
    session: &mut Session,
    engine: &mut StorageEngine,
    query: &str,
) -> std::io::Result<()> {
    let trimmed = query.trim().trim_end_matches(';').trim();
    if trimmed.is_empty() {
        return send_empty_query(stream);
    }

    // Standard client handshake probes (`SELECT version()`, `SET ...`, `SHOW ...`).
    let upper = trimmed.to_ascii_uppercase();
    if upper.starts_with("SET ") || upper.starts_with("DISCARD ") {
        return send_command_complete(stream, "SET");
    }
    if upper == "SELECT VERSION()" {
        send_row_description(stream, &["version".to_string()])?;
        send_data_row(stream, &["LiteCore 0.1 (PostgreSQL-compatible)".to_string()])?;
        return send_command_complete(stream, "SELECT 1");
    }

    match session.execute(engine, trimmed) {
        Ok(QueryResult::Ok(tag)) => send_command_complete(stream, &tag),
        Ok(QueryResult::Count(c)) => send_command_complete(stream, &format!("OK {c}")),
        Ok(QueryResult::Value(v_opt)) => {
            send_row_description(stream, &["value".to_string()])?;
            let count = if let Some(v) = v_opt {
                send_data_row(stream, &[v])?;
                1
            } else {
                0
            };
            send_command_complete(stream, &format!("SELECT {count}"))
        }
        Ok(QueryResult::Rows { columns, rows }) => {
            send_row_description(stream, &columns)?;
            let count = rows.len();
            for row in rows {
                send_data_row(stream, &row)?;
            }
            send_command_complete(stream, &format!("SELECT {count}"))
        }
        Err(DbError::SerializationConflict { .. }) => {
            send_error_response(stream, "40001", "could not serialize access due to concurrent update")
        }
        Err(e) => send_error_response(stream, "XX000", &e.to_string()),
    }
}

fn send_auth_ok(s: &mut TcpStream) -> std::io::Result<()> {
    s.write_all(b"R")?;
    s.write_all(&8u32.to_be_bytes())?;
    s.write_all(&0u32.to_be_bytes())
}

fn send_param_status(s: &mut TcpStream, k: &str, v: &str) -> std::io::Result<()> {
    let len = 4 + k.len() + 1 + v.len() + 1;
    s.write_all(b"S")?;
    s.write_all(&(len as u32).to_be_bytes())?;
    s.write_all(k.as_bytes())?;
    s.write_all(&[0])?;
    s.write_all(v.as_bytes())?;
    s.write_all(&[0])
}

fn send_backend_key_data(s: &mut TcpStream, pid: u32, secret: u32) -> std::io::Result<()> {
    s.write_all(b"K")?;
    s.write_all(&12u32.to_be_bytes())?;
    s.write_all(&pid.to_be_bytes())?;
    s.write_all(&secret.to_be_bytes())
}

fn send_ready_for_query(s: &mut TcpStream, status: u8) -> std::io::Result<()> {
    s.write_all(b"Z")?;
    s.write_all(&5u32.to_be_bytes())?;
    s.write_all(&[status])
}

fn send_empty_query(s: &mut TcpStream) -> std::io::Result<()> {
    s.write_all(b"I")?;
    s.write_all(&4u32.to_be_bytes())
}

fn send_command_complete(s: &mut TcpStream, tag: &str) -> std::io::Result<()> {
    let len = 4 + tag.len() + 1;
    s.write_all(b"C")?;
    s.write_all(&(len as u32).to_be_bytes())?;
    s.write_all(tag.as_bytes())?;
    s.write_all(&[0])
}

fn send_row_description(s: &mut TcpStream, cols: &[String]) -> std::io::Result<()> {
    let mut body = Vec::new();
    body.extend_from_slice(&(cols.len() as u16).to_be_bytes());
    for col in cols {
        body.extend_from_slice(col.as_bytes());
        body.push(0);
        body.extend_from_slice(&0u32.to_be_bytes()); // table OID
        body.extend_from_slice(&0u16.to_be_bytes()); // attr num
        body.extend_from_slice(&PG_TEXT_OID.to_be_bytes()); // type OID
        body.extend_from_slice(&(-1i16).to_be_bytes()); // type size
        body.extend_from_slice(&(-1i32).to_be_bytes()); // type mod
        body.extend_from_slice(&0u16.to_be_bytes()); // text format
    }
    s.write_all(b"T")?;
    s.write_all(&((4 + body.len()) as u32).to_be_bytes())?;
    s.write_all(&body)
}

fn send_data_row(s: &mut TcpStream, vals: &[String]) -> std::io::Result<()> {
    let mut body = Vec::new();
    body.extend_from_slice(&(vals.len() as u16).to_be_bytes());
    for v in vals {
        body.extend_from_slice(&(v.len() as u32).to_be_bytes());
        body.extend_from_slice(v.as_bytes());
    }
    s.write_all(b"D")?;
    s.write_all(&((4 + body.len()) as u32).to_be_bytes())?;
    s.write_all(&body)
}

fn send_error_response(s: &mut TcpStream, sqlstate: &str, msg: &str) -> std::io::Result<()> {
    let mut body = Vec::new();
    body.push(b'S');
    body.extend_from_slice(b"ERROR\0");
    body.push(b'C');
    body.extend_from_slice(sqlstate.as_bytes());
    body.push(0);
    body.push(b'M');
    body.extend_from_slice(msg.as_bytes());
    body.push(0);
    body.push(0); // terminator

    s.write_all(b"E")?;
    s.write_all(&((4 + body.len()) as u32).to_be_bytes())?;
    s.write_all(&body)
}
