//! Zero-Trust RBAC, Salted SHA-256 Token Authentication, and Tenant Row-Level Security (RLS).

use std::collections::BTreeMap;

use crate::crypto::{constant_time_eq, sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Admin,
    ReadWrite,
    ReadOnly,
    Auditor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Permission {
    Read,
    Write,
    CreateIndex,
    Checkpoint,
    ViewMetrics,
    ViewAudit,
    ManageSecurity,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal {
    pub id: String,
    pub role: Role,
    /// Optional tenant namespace prefix enforcing Row/Collection-Level isolation.
    pub tenant_prefix: Option<String>,
}

impl Role {
    pub fn allows(self, perm: Permission) -> bool {
        match self {
            Role::Admin => true,
            Role::ReadWrite => matches!(
                perm,
                Permission::Read | Permission::Write | Permission::CreateIndex | Permission::ViewMetrics
            ),
            Role::ReadOnly => matches!(perm, Permission::Read | Permission::ViewMetrics),
            Role::Auditor => matches!(perm, Permission::ViewMetrics | Permission::ViewAudit),
        }
    }
}

struct StoredCredential {
    salt: [u8; 16],
    token_hash: [u8; 32],
    principal: Principal,
}

/// Manages authenticated principals, RBAC permissions, and tenant isolation.
#[derive(Default)]
pub struct SecurityManager {
    credentials: BTreeMap<String, StoredCredential>,
    salt_seq: u64,
}

impl SecurityManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a principal using salted SHA-256 (never stores the plaintext token).
    pub fn register_token(
        &mut self,
        principal_id: &str,
        raw_token: &str,
        role: Role,
        tenant_prefix: Option<String>,
    ) {
        self.salt_seq += 1;
        let mut salt = [0u8; 16];
        salt[0..8].copy_from_slice(&self.salt_seq.to_le_bytes());
        salt[8..16].copy_from_slice(&sha256(principal_id.as_bytes())[0..8]);

        let token_hash = hash_with_salt(&salt, raw_token.as_bytes());
        self.credentials.insert(
            principal_id.to_string(),
            StoredCredential {
                salt,
                token_hash,
                principal: Principal {
                    id: principal_id.to_string(),
                    role,
                    tenant_prefix,
                },
            },
        );
    }

    /// Authenticates a bearer token in constant time across registered credentials.
    pub fn authenticate(&self, raw_token: &str) -> Option<Principal> {
        let mut matched: Option<Principal> = None;
        for cred in self.credentials.values() {
            let candidate = hash_with_salt(&cred.salt, raw_token.as_bytes());
            if constant_time_eq(&candidate, &cred.token_hash) {
                matched = Some(cred.principal.clone());
            }
        }
        matched
    }

    /// Enforces both Role-Based Access Control and Tenant Row-Level Security.
    pub fn authorize(
        &self,
        principal: &Principal,
        perm: Permission,
        resource: Option<&str>,
    ) -> bool {
        if !principal.role.allows(perm) {
            return false;
        }
        if let (Some(prefix), Some(res)) = (&principal.tenant_prefix, resource) {
            if !res.starts_with(prefix.as_str()) {
                return false;
            }
        }
        true
    }
}

fn hash_with_salt(salt: &[u8; 16], token: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(16 + token.len());
    buf.extend_from_slice(salt);
    buf.extend_from_slice(token);
    sha256(&buf)
}
