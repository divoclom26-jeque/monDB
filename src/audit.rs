//! Tamper-Evident SHA-256 Hash-Chained JSON Audit Log (SIEM / Compliance ready).
//!
//! Every event embeds `prev_hash` and `hash = SHA256(prev_hash|seq|ts_ms|actor|action|resource|outcome)`.
//! Modifying, deleting, or reordering any historical record immediately breaks `verify_chain()`.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;

use crate::clock::Clock;
use crate::crypto::sha256_hex;
use crate::error::Result;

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
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?;
        Ok(Self {
            entries: Vec::new(),
            last_hash: GENESIS_HASH.to_string(),
            file: Some(file),
        })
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
