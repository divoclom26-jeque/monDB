//! Tamper-Evident SHA-256 Hash-Chained JSON Audit Log (SIEM / Compliance ready).
//!
//! Every event embeds `prev_hash` and `hash = SHA256(prev_hash|seq|ts_ms|actor|action|resource|outcome)`.
//! Modifying, deleting, or reordering any historical record immediately breaks `verify_chain()`.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;

use crate::clock::Clock;
use crate::crypto::sha256_hex;
use crate::error::{DbError, Result};

const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    pub seq: u64,
    pub ts_ms: u64,
    pub actor: String,
    pub action: String,
    pub resource: String,
    pub outcome: String,
    pub prev_hash: String,
    pub hash: String,
}

impl AuditEntry {
    pub fn to_json_line(&self) -> String {
        format!(
            "{{\"seq\":{},\"ts_ms\":{},\"actor\":\"{}\",\"action\":\"{}\",\"resource\":\"{}\",\"outcome\":\"{}\",\"prev_hash\":\"{}\",\"hash\":\"{}\"}}",
            self.seq,
            self.ts_ms,
            escape(&self.actor),
            escape(&self.action),
            escape(&self.resource),
            escape(&self.outcome),
            self.prev_hash,
            self.hash,
        )
    }
}

fn escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn compute_entry_hash(
    prev_hash: &str,
    seq: u64,
    ts_ms: u64,
    actor: &str,
    action: &str,
    resource: &str,
    outcome: &str,
) -> String {
    let preimage = format!("{prev_hash}|{seq}|{ts_ms}|{actor}|{action}|{resource}|{outcome}");
    sha256_hex(preimage.as_bytes())
}

pub struct AuditLog {
    entries: Vec<AuditEntry>,
    last_hash: String,
    file: Option<File>,
}

impl Default for AuditLog {
    fn default() -> Self {
        Self::new_in_memory()
    }
}

impl AuditLog {
    pub fn new_in_memory() -> Self {
        Self {
            entries: Vec::new(),
            last_hash: GENESIS_HASH.to_string(),
            file: None,
        }
    }

    pub fn open_file(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let mut entries = Vec::new();
        let mut last_hash = GENESIS_HASH.to_string();

        if path.exists() {
            let read_file = File::open(path)?;
            let reader = BufReader::new(read_file);
            for (line_no, line_res) in reader.lines().enumerate() {
                let line = line_res?;
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let parsed = parse_audit_json_line(trimmed).ok_or(DbError::CorruptWal {
                    offset: line_no as u64,
                    reason: "corrupt JSON line in audit log",
                })?;
                last_hash = parsed.hash.clone();
                entries.push(parsed);
            }
        }

        let file = OpenOptions::new().create(true).append(true).open(path)?;
        let log = Self {
            entries,
            last_hash,
            file: Some(file),
        };
        if !log.verify_chain() {
            return Err(DbError::CorruptWal {
                offset: 0,
                reason: "audit log hash chain verification failed on startup",
            });
        }
        Ok(log)
    }

    /// Appends an immutable, hash-chained audit record (never logs raw values/secrets).
    pub fn record(
        &mut self,
        clock: &dyn Clock,
        actor: &str,
        action: &str,
        resource: &str,
        outcome: &str,
    ) -> Result<&AuditEntry> {
        let seq = self.entries.len() as u64 + 1;
        let ts_ms = clock.now_ms();
        let prev_hash = self.last_hash.clone();
        let hash = compute_entry_hash(&prev_hash, seq, ts_ms, actor, action, resource, outcome);

        let entry = AuditEntry {
            seq,
            ts_ms,
            actor: actor.to_string(),
            action: action.to_string(),
            resource: resource.to_string(),
            outcome: outcome.to_string(),
            prev_hash,
            hash: hash.clone(),
        };

        if let Some(f) = self.file.as_mut() {
            writeln!(f, "{}", entry.to_json_line())?;
            f.sync_all()?;
        }

        self.last_hash = hash;
        self.entries.push(entry);
        Ok(self.entries.last().unwrap())
    }

    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }

    /// Test helper / tamper check: verifies every hash link from genesis to tail.
    pub fn verify_chain(&self) -> bool {
        let mut expected_prev = GENESIS_HASH.to_string();
        for (idx, e) in self.entries.iter().enumerate() {
            if e.seq != (idx as u64 + 1) || e.prev_hash != expected_prev {
                return false;
            }
            let recomputed = compute_entry_hash(
                &e.prev_hash,
                e.seq,
                e.ts_ms,
                &e.actor,
                &e.action,
                &e.resource,
                &e.outcome,
            );
            if recomputed != e.hash {
                return false;
            }
            expected_prev = e.hash.clone();
        }
        true
    }

    /// Exposes audit log as JSON array for `/audit` SIEM export.
    pub fn export_json(&self) -> String {
        let lines: Vec<String> = self.entries.iter().map(AuditEntry::to_json_line).collect();
        format!("[{}]", lines.join(","))
    }

    /// Allows mutating an entry in tests to prove tamper detection catches edits.
    pub fn tamper_entry_for_test(&mut self, idx: usize, new_action: &str) {
        if let Some(e) = self.entries.get_mut(idx) {
            e.action = new_action.to_string();
        }
    }
}

fn parse_audit_json_line(line: &str) -> Option<AuditEntry> {
    let seq = extract_json_u64(line, "\"seq\":")?;
    let ts_ms = extract_json_u64(line, "\"ts_ms\":")?;
    let actor = extract_json_str(line, "\"actor\":\"")?;
    let action = extract_json_str(line, "\"action\":\"")?;
    let resource = extract_json_str(line, "\"resource\":\"")?;
    let outcome = extract_json_str(line, "\"outcome\":\"")?;
    let prev_hash = extract_json_str(line, "\"prev_hash\":\"")?;
    let hash = extract_json_str(line, "\"hash\":\"")?;
    Some(AuditEntry {
        seq,
        ts_ms,
        actor,
        action,
        resource,
        outcome,
        prev_hash,
        hash,
    })
}

fn extract_json_u64(line: &str, key: &str) -> Option<u64> {
    let start = line.find(key)? + key.len();
    let rest = &line[start..];
    let end = rest.find([',', '}']).unwrap_or(rest.len());
    rest[..end].trim().parse().ok()
}

fn extract_json_str(line: &str, key: &str) -> Option<String> {
    let start = line.find(key)? + key.len();
    let bytes = line.as_bytes();
    let mut i = start;
    let mut out = String::new();
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            out.push(bytes[i + 1] as char);
            i += 2;
            continue;
        }
        if bytes[i] == b'"' {
            return Some(out);
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    None
}
