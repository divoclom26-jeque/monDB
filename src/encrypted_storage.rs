//! Authenticated Encryption-at-Rest (`ChaCha20-Poly1305`) with BYOK Envelope Key Rotation.
//!
//! Wraps disk pages (4KB plaintext -> 4132B AEAD-sealed block) and WAL batches:
//! - Unique 96-bit nonce per write `(seq_id, counter)` — never reuses a nonce
//! - Page ID bound via AAD — detects page-swap and silent ciphertext tampering
//! - Multi-version `Keyring` supports zero-downtime key rotation + KMS/BYOK key wrapping

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::crypto::{chacha20_poly1305_decrypt, chacha20_poly1305_encrypt};
use crate::error::{DbError, Result};
use crate::page::PAGE_SIZE;
use crate::storage::StorageBackend;

const ENC_PAGE_MAGIC: [u8; 4] = *b"LEPG";
const ENC_WAL_MAGIC: [u8; 4] = *b"LEWL";
// 4B magic + 4B key_id + 12B nonce + 4096B ciphertext + 16B Poly1305 tag
const PHYS_PAGE_SIZE: usize = 4 + 4 + 12 + PAGE_SIZE + 16; // 4132 bytes

/// Envelope Keyring supporting BYOK master KEK wrapping and multi-key rotation.
#[derive(Clone)]
pub struct Keyring {
    deks: BTreeMap<u32, [u8; 32]>,
    active_key_id: u32,
    nonce_counter: u64,
}

impl Keyring {
    pub fn new(initial_key_id: u32, dek: [u8; 32]) -> Self {
        let mut deks = BTreeMap::new();
        deks.insert(initial_key_id, dek);
        // Seed nonce counter from high-resolution epoch nanos so restarts never reuse a nonce.
        let boot_seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(1u64, |d| (d.as_nanos() as u64) | 1);
        Self {
            deks,
            active_key_id: initial_key_id,
            nonce_counter: boot_seed,
        }
    }

    pub fn active_key_id(&self) -> u32 {
        self.active_key_id
    }

    /// Adds a new Data Encryption Key and makes it active for subsequent writes.
    /// Older keys remain in the keyring so existing pages/WALs continue decrypting seamlessly.
    pub fn rotate_dek(&mut self, new_key_id: u32, new_dek: [u8; 32]) {
        self.deks.insert(new_key_id, new_dek);
        self.active_key_id = new_key_id;
    }

    pub fn get_dek(&self, key_id: u32) -> Result<&[u8; 32]> {
        self.deks.get(&key_id).ok_or(DbError::CorruptPage {
            page_id: key_id as u64,
            expected_crc: self.active_key_id,
            actual_crc: key_id,
        })
    }

    fn next_nonce(&mut self, domain_id: u64) -> [u8; 12] {
        let ctr = self.nonce_counter;
        self.nonce_counter = self.nonce_counter.wrapping_add(1);
        let mut nonce = [0u8; 12];
        // Mix domain_id (low 32 bits) + monotonic 64-bit boot-seeded counter (8 bytes) -> unique 96-bit nonce.
        nonce[0..4].copy_from_slice(&(domain_id as u32).to_le_bytes());
        nonce[4..12].copy_from_slice(&ctr.to_le_bytes());
        nonce
    }

    /// BYOK Envelope Wrapping: encrypts a DEK using a Master Key Encryption Key (KEK).
    pub fn wrap_dek(kek: &[u8; 32], dek: &[u8; 32], key_id: u32) -> Vec<u8> {
        let mut nonce = [0u8; 12];
        nonce[0..4].copy_from_slice(&key_id.to_le_bytes());
        nonce[4..8].copy_from_slice(b"WRAP");
        let mut buf = dek.to_vec();
        let tag = chacha20_poly1305_encrypt(kek, &nonce, &key_id.to_le_bytes(), &mut buf);
        let mut out = Vec::with_capacity(4 + 12 + 32 + 16);
        out.extend_from_slice(&key_id.to_le_bytes());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&buf);
        out.extend_from_slice(&tag);
        out
    }

    /// Unwraps an envelope-encrypted DEK using the Master KEK.
    pub fn unwrap_dek(kek: &[u8; 32], wrapped: &[u8]) -> Result<(u32, [u8; 32])> {
        if wrapped.len() != 4 + 12 + 32 + 16 {
            return Err(DbError::CorruptWal {
                offset: 0,
                reason: "invalid wrapped DEK envelope length",
            });
        }
        let key_id = u32::from_le_bytes(wrapped[0..4].try_into().unwrap());
        let nonce: [u8; 12] = wrapped[4..16].try_into().unwrap();
        let mut buf = wrapped[16..48].to_vec();
        let tag: [u8; 16] = wrapped[48..64].try_into().unwrap();
        chacha20_poly1305_decrypt(kek, &nonce, &key_id.to_le_bytes(), &mut buf, &tag)?;
        let dek: [u8; 32] = buf.try_into().unwrap();
        Ok((key_id, dek))
    }
}

struct EncState {
    keyring: Keyring,
    pages_file: File,
    wal_file: File,
    // Maps decoded plaintext WAL prefix length -> physical encrypted byte offset.
    wal_pt_to_phys: Vec<(usize, u64)>,
}

/// Encrypted disk `StorageBackend` sealing every 4KB page and WAL batch with ChaCha20-Poly1305.
pub struct EncryptedDiskStorage {
    _dir: PathBuf,
    inner: Arc<Mutex<EncState>>,
}

impl EncryptedDiskStorage {
    pub fn open(dir: impl AsRef<Path>, keyring: Keyring) -> Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;

        let pages_file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(dir.join("data.pages.enc"))?;

        let wal_file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(dir.join("wal.log.enc"))?;

        Ok(Self {
            _dir: dir,
            inner: Arc::new(Mutex::new(EncState {
                keyring,
                pages_file,
                wal_file,
                wal_pt_to_phys: Vec::new(),
            })),
        })
    }

    /// Rotates the active Data Encryption Key at runtime without stopping the database.
    pub fn rotate_key(&self, new_key_id: u32, new_dek: [u8; 32]) {
        let mut s = self.inner.lock().expect("enc mutex poisoned");
        s.keyring.rotate_dek(new_key_id, new_dek);
    }

    pub fn active_key_id(&self) -> u32 {
        self.inner.lock().expect("enc mutex poisoned").keyring.active_key_id()
    }
}

impl StorageBackend for EncryptedDiskStorage {
    fn read_page(&self, page_id: u64, buf: &mut [u8; PAGE_SIZE]) -> Result<()> {
        let mut s = self.inner.lock().expect("enc mutex poisoned");
        let offset = page_id * PHYS_PAGE_SIZE as u64;
        let len = s.pages_file.metadata()?.len();
        if offset + PHYS_PAGE_SIZE as u64 > len {
            return Err(DbError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                format!("encrypted page {page_id} out of bounds"),
            )));
        }

        let mut phys = [0u8; PHYS_PAGE_SIZE];
        s.pages_file.seek(SeekFrom::Start(offset))?;
        s.pages_file.read_exact(&mut phys)?;

        if phys[0..4] != ENC_PAGE_MAGIC {
            return Err(DbError::CorruptPage {
                page_id,
                expected_crc: u32::from_le_bytes(ENC_PAGE_MAGIC),
                actual_crc: u32::from_le_bytes(phys[0..4].try_into().unwrap()),
            });
        }
        let key_id = u32::from_le_bytes(phys[4..8].try_into().unwrap());
        let nonce: [u8; 12] = phys[8..20].try_into().unwrap();
        buf.copy_from_slice(&phys[20..20 + PAGE_SIZE]);
        let tag: [u8; 16] = phys[20 + PAGE_SIZE..PHYS_PAGE_SIZE].try_into().unwrap();

        let mut aad = [0u8; 12];
        aad[0..8].copy_from_slice(&page_id.to_le_bytes());
        aad[8..12].copy_from_slice(&key_id.to_le_bytes());

        let dek = *s.keyring.get_dek(key_id)?;
        chacha20_poly1305_decrypt(&dek, &nonce, &aad, buf, &tag).map_err(|_| DbError::CorruptPage {
            page_id,
            expected_crc: 1,
            actual_crc: 0,
        })
    }

    fn write_page(&self, page_id: u64, buf: &[u8; PAGE_SIZE]) -> Result<()> {
        let mut s = self.inner.lock().expect("enc mutex poisoned");
        let key_id = s.keyring.active_key_id();
        let dek = *s.keyring.get_dek(key_id)?;
        let nonce = s.keyring.next_nonce(page_id);

        let mut aad = [0u8; 12];
        aad[0..8].copy_from_slice(&page_id.to_le_bytes());
        aad[8..12].copy_from_slice(&key_id.to_le_bytes());

        let mut ct = *buf;
        let tag = chacha20_poly1305_encrypt(&dek, &nonce, &aad, &mut ct);

        let mut phys = [0u8; PHYS_PAGE_SIZE];
        phys[0..4].copy_from_slice(&ENC_PAGE_MAGIC);
        phys[4..8].copy_from_slice(&key_id.to_le_bytes());
        phys[8..20].copy_from_slice(&nonce);
        phys[20..20 + PAGE_SIZE].copy_from_slice(&ct);
        phys[20 + PAGE_SIZE..PHYS_PAGE_SIZE].copy_from_slice(&tag);

        let offset = page_id * PHYS_PAGE_SIZE as u64;
        s.pages_file.seek(SeekFrom::Start(offset))?;
        s.pages_file.write_all(&phys)?;
        Ok(())
    }

    fn num_pages(&self) -> Result<u64> {
        let s = self.inner.lock().expect("enc mutex poisoned");
        Ok(s.pages_file.metadata()?.len() / PHYS_PAGE_SIZE as u64)
    }

    fn sync_pages(&self) -> Result<()> {
        let s = self.inner.lock().expect("enc mutex poisoned");
        s.pages_file.sync_all()?;
        Ok(())
    }

    fn append_wal(&self, data: &[u8]) -> Result<u64> {
        let mut s = self.inner.lock().expect("enc mutex poisoned");
        let key_id = s.keyring.active_key_id();
        let dek = *s.keyring.get_dek(key_id)?;
        let nonce = s.keyring.next_nonce(0xFFFF_FFFF_0000_0001);

        let mut ct = data.to_vec();
        let aad = key_id.to_le_bytes();
        let tag = chacha20_poly1305_encrypt(&dek, &nonce, &aad, &mut ct);

        let mut frame = Vec::with_capacity(24 + ct.len() + 16);
        frame.extend_from_slice(&ENC_WAL_MAGIC);
        frame.extend_from_slice(&key_id.to_le_bytes());
        frame.extend_from_slice(&nonce);
        frame.extend_from_slice(&(ct.len() as u32).to_le_bytes());
        frame.extend_from_slice(&ct);
        frame.extend_from_slice(&tag);

        let pos = s.wal_file.seek(SeekFrom::End(0))?;
        s.wal_file.write_all(&frame)?;
        Ok(pos)
    }

    fn read_wal(&self) -> Result<Vec<u8>> {
        let mut s = self.inner.lock().expect("enc mutex poisoned");
        s.wal_file.seek(SeekFrom::Start(0))?;
        let mut raw = Vec::new();
        s.wal_file.read_to_end(&mut raw)?;

        s.wal_pt_to_phys.clear();
        let mut pt_out = Vec::new();
        let mut cursor = 0usize;

        while cursor + 24 + 16 <= raw.len() {
            if raw[cursor..cursor + 4] != ENC_WAL_MAGIC {
                break;
            }
            let key_id = u32::from_le_bytes(raw[cursor + 4..cursor + 8].try_into().unwrap());
            let nonce: [u8; 12] = raw[cursor + 8..cursor + 20].try_into().unwrap();
            let pt_len = u32::from_le_bytes(raw[cursor + 20..cursor + 24].try_into().unwrap()) as usize;
            let frame_end = cursor + 24 + pt_len + 16;
            if frame_end > raw.len() {
                break;
            }
            let Ok(&dek) = s.keyring.get_dek(key_id) else {
                break;
            };
            let mut buf = raw[cursor + 24..cursor + 24 + pt_len].to_vec();
            let tag: [u8; 16] = raw[cursor + 24 + pt_len..frame_end].try_into().unwrap();
            if chacha20_poly1305_decrypt(&dek, &nonce, &key_id.to_le_bytes(), &mut buf, &tag).is_err() {
                break;
            }
            pt_out.extend_from_slice(&buf);
            s.wal_pt_to_phys.push((pt_out.len(), frame_end as u64));
            cursor = frame_end;
        }

        Ok(pt_out)
    }

    fn truncate_wal(&self, new_len: u64) -> Result<()> {
        let mut s = self.inner.lock().expect("enc mutex poisoned");
        let phys_len = if new_len == 0 {
            0
        } else {
            s.wal_pt_to_phys
                .iter()
                .find(|(pt, _)| *pt as u64 == new_len)
                .map_or(0, |(_, phys)| *phys)
        };
        s.wal_file.set_len(phys_len)?;
        s.wal_file.seek(SeekFrom::Start(phys_len))?;
        s.wal_file.sync_all()?;
        Ok(())
    }

    fn sync_wal(&self) -> Result<()> {
        let s = self.inner.lock().expect("enc mutex poisoned");
        s.wal_file.sync_all()?;
        Ok(())
    }
}
