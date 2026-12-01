//! Fixed 4KB Slotted Page implementation with hardware-friendly layout and CRC32C integrity.
//!
//! Layout inside a 4096-byte page:
//! ```text
//! +-------------------------------------------------------------------+
//! | Header (28 bytes):                                                |
//! |   page_id (8B) | lsn (8B) | crc32c (4B) | flags (2B) |            |
//! |   slot_count (2B) | free_start (2B) | free_end (2B)               |
//! +-------------------------------------------------------------------+
//! | Slot Array (4 bytes each, grows forward ->)                       |
//! |   [offset: u16, len: u16] (len == 0 marks deleted/dead slot)      |
//! +-------------------------------------------------------------------+
//! |                        Free Space                                 |
//! +-------------------------------------------------------------------+
//! | Record Payloads (grows backward <- from byte 4096)                |
//! +-------------------------------------------------------------------+
//! ```

use crate::checksum::crc32c;
use crate::error::{DbError, Result};

pub const PAGE_SIZE: usize = 4096;
pub const HEADER_SIZE: usize = 28;
const SLOT_SIZE: usize = 4;
const CRC_OFFSET: usize = 16;

/// Logical page kinds sharing the unified 28-byte header + CRC32C checksum.
pub const PAGE_TYPE_SLOTTED: u16 = 0;
pub const PAGE_TYPE_META: u16 = 1;
pub const PAGE_TYPE_BTREE_LEAF: u16 = 2;
pub const PAGE_TYPE_BTREE_INTERNAL: u16 = 3;

/// Wraps an aligned 4096-byte page buffer and provides safe slotted-page operations.
#[derive(Clone)]
pub struct SlottedPage {
    pub data: [u8; PAGE_SIZE],
}

impl SlottedPage {
    /// Initializes a brand-new empty 4KB slotted page.
    pub fn new(page_id: u64) -> Self {
        let mut page = Self {
            data: [0u8; PAGE_SIZE],
        };
        page.set_page_id(page_id);
        page.set_lsn(0);
        page.set_flags(0);
        page.set_slot_count(0);
        page.set_free_start(HEADER_SIZE as u16);
        page.set_free_end(PAGE_SIZE as u16);
        page.recompute_checksum();
        page
    }

    /// Wraps raw bytes loaded from disk and verifies the page's CRC32C checksum.
    pub fn from_bytes_verified(expected_page_id: u64, raw: [u8; PAGE_SIZE]) -> Result<Self> {
        let page = Self { data: raw };
        let stored_crc = page.stored_checksum();
        let actual_crc = page.compute_checksum();
        if stored_crc != actual_crc {
            return Err(DbError::CorruptPage {
                page_id: expected_page_id,
                expected_crc: stored_crc,
                actual_crc,
            });
        }
        if page.page_id() != expected_page_id {
            return Err(DbError::CorruptPage {
                page_id: expected_page_id,
                expected_crc: expected_page_id as u32,
                actual_crc: page.page_id() as u32,
            });
        }
        Ok(page)
    }

    #[inline]
    pub fn page_id(&self) -> u64 {
        u64::from_le_bytes(self.data[0..8].try_into().unwrap())
    }

    #[inline]
    pub fn set_page_id(&mut self, id: u64) {
        self.data[0..8].copy_from_slice(&id.to_le_bytes());
    }

    #[inline]
    pub fn lsn(&self) -> u64 {
        u64::from_le_bytes(self.data[8..16].try_into().unwrap())
    }

    #[inline]
    pub fn set_lsn(&mut self, lsn: u64) {
        self.data[8..16].copy_from_slice(&lsn.to_le_bytes());
    }

    #[inline]
    pub fn stored_checksum(&self) -> u32 {
        u32::from_le_bytes(self.data[CRC_OFFSET..CRC_OFFSET + 4].try_into().unwrap())
    }

    #[inline]
    pub fn flags(&self) -> u16 {
        u16::from_le_bytes(self.data[20..22].try_into().unwrap())
    }

    #[inline]
    pub fn set_flags(&mut self, flags: u16) {
        self.data[20..22].copy_from_slice(&flags.to_le_bytes());
    }

    #[inline]
    pub fn slot_count(&self) -> u16 {
        u16::from_le_bytes(self.data[22..24].try_into().unwrap())
    }

    #[inline]
    fn set_slot_count(&mut self, count: u16) {
        self.data[22..24].copy_from_slice(&count.to_le_bytes());
    }

    #[inline]
    fn free_start(&self) -> u16 {
        u16::from_le_bytes(self.data[24..26].try_into().unwrap())
    }

    #[inline]
    fn set_free_start(&mut self, offset: u16) {
        self.data[24..26].copy_from_slice(&offset.to_le_bytes());
    }

    #[inline]
    fn free_end(&self) -> u16 {
        u16::from_le_bytes(self.data[26..28].try_into().unwrap())
    }

    #[inline]
    fn set_free_end(&mut self, offset: u16) {
        self.data[26..28].copy_from_slice(&offset.to_le_bytes());
    }

    /// Computes CRC32C across the entire 4KB page while treating the 4-byte CRC field as 0.
    pub fn compute_checksum(&self) -> u32 {
        let mut copy = self.data;
        copy[CRC_OFFSET..CRC_OFFSET + 4].fill(0);
        crc32c(&copy)
    }

    /// Updates the stored CRC32C header field before writing to disk.
    pub fn recompute_checksum(&mut self) {
        let crc = self.compute_checksum();
        self.data[CRC_OFFSET..CRC_OFFSET + 4].copy_from_slice(&crc.to_le_bytes());
    }

    /// Contiguous free space available between slot array and record region.
    pub fn contiguous_free_space(&self) -> usize {
        self.free_end().saturating_sub(self.free_start()) as usize
    }

    /// Maximum payload bytes that can fit on a fresh page (header + 1 slot).
    pub const fn max_record_size() -> usize {
        PAGE_SIZE - HEADER_SIZE - SLOT_SIZE
    }

    fn read_slot(&self, slot_id: u16) -> Result<(u16, u16)> {
        if slot_id >= self.slot_count() {
            return Err(DbError::InvalidSlot {
                page_id: self.page_id(),
                slot_id,
            });
        }
        let pos = HEADER_SIZE + (slot_id as usize) * SLOT_SIZE;
        let offset = u16::from_le_bytes(self.data[pos..pos + 2].try_into().unwrap());
        let len = u16::from_le_bytes(self.data[pos + 2..pos + 4].try_into().unwrap());
        Ok((offset, len))
    }

    fn write_slot(&mut self, slot_id: u16, offset: u16, len: u16) {
        let pos = HEADER_SIZE + (slot_id as usize) * SLOT_SIZE;
        self.data[pos..pos + 2].copy_from_slice(&offset.to_le_bytes());
        self.data[pos + 2..pos + 4].copy_from_slice(&len.to_le_bytes());
    }

    /// Inserts a record into the page, compacting fragmented space if needed.
    /// Returns the assigned `slot_id`.
    pub fn insert(&mut self, record: &[u8], lsn: u64) -> Result<u16> {
        if record.is_empty() || record.len() > Self::max_record_size() {
            return Err(DbError::ValueTooLarge {
                len: record.len(),
                max: Self::max_record_size(),
            });
        }

        // Reuse a deleted slot if one exists to avoid growing the slot array unnecessarily.
        let reusable_slot = (0..self.slot_count()).find(|&sid| {
            self.read_slot(sid).is_ok_and(|(_, len)| len == 0)
        });

        let slot_overhead = if reusable_slot.is_some() { 0 } else { SLOT_SIZE };
        let needed = record.len() + slot_overhead;

        if self.contiguous_free_space() < needed {
            self.compact();
            if self.contiguous_free_space() < needed {
                return Err(DbError::PageFull {
                    page_id: self.page_id(),
                });
            }
        }

        let old_free_end = self.free_end();
        let new_free_end = old_free_end - record.len() as u16;
        self.data[new_free_end as usize..old_free_end as usize].copy_from_slice(record);
        self.set_free_end(new_free_end);

        let slot_id = match reusable_slot {
            Some(sid) => {
                self.write_slot(sid, new_free_end, record.len() as u16);
                sid
            }
            None => {
                let sid = self.slot_count();
                self.write_slot(sid, new_free_end, record.len() as u16);
                self.set_slot_count(sid + 1);
                self.set_free_start(self.free_start() + SLOT_SIZE as u16);
                sid
            }
        };

        if lsn > self.lsn() {
            self.set_lsn(lsn);
        }
        Ok(slot_id)
    }

    /// Reads a record by `slot_id`. Returns `None` if the slot was deleted.
    pub fn get(&self, slot_id: u16) -> Result<Option<&[u8]>> {
        let (offset, len) = self.read_slot(slot_id)?;
        if len == 0 {
            return Ok(None);
        }
        let start = offset as usize;
        let end = start + len as usize;
        Ok(Some(&self.data[start..end]))
    }

    /// Marks a slot as deleted (`len = 0`). Space is reclaimed lazily on `compact()`.
    pub fn delete(&mut self, slot_id: u16, lsn: u64) -> Result<bool> {
        let (_, len) = self.read_slot(slot_id)?;
        if len == 0 {
            return Ok(false);
        }
        self.write_slot(slot_id, 0, 0);
        if lsn > self.lsn() {
            self.set_lsn(lsn);
        }
        Ok(true)
    }

    /// Updates a slot in-place if the new payload fits inside the old slice,
    /// otherwise allocates fresh space (and compacts if needed).
    pub fn update(&mut self, slot_id: u16, record: &[u8], lsn: u64) -> Result<()> {
        let (old_off, old_len) = self.read_slot(slot_id)?;
        if old_len == 0 {
            return Err(DbError::InvalidSlot {
                page_id: self.page_id(),
                slot_id,
            });
        }
        if record.len() <= old_len as usize {
            let start = old_off as usize;
            self.data[start..start + record.len()].copy_from_slice(record);
            self.write_slot(slot_id, old_off, record.len() as u16);
            if lsn > self.lsn() {
                self.set_lsn(lsn);
            }
            return Ok(());
        }

        // Temporarily mark dead, check space, compact if needed.
        self.write_slot(slot_id, 0, 0);
        if self.contiguous_free_space() < record.len() {
            self.compact();
            if self.contiguous_free_space() < record.len() {
                // Restore old slot metadata before returning PageFull.
                self.write_slot(slot_id, old_off, old_len);
                return Err(DbError::PageFull {
                    page_id: self.page_id(),
                });
            }
        }

        let old_free_end = self.free_end();
        let new_free_end = old_free_end - record.len() as u16;
        self.data[new_free_end as usize..old_free_end as usize].copy_from_slice(record);
        self.set_free_end(new_free_end);
        self.write_slot(slot_id, new_free_end, record.len() as u16);
        if lsn > self.lsn() {
            self.set_lsn(lsn);
        }
        Ok(())
    }

    /// Defragments dead space inside the page while preserving existing `slot_id` indices.
    pub fn compact(&mut self) {
        let mut live: Vec<(u16, Vec<u8>)> = Vec::with_capacity(self.slot_count() as usize);
        for sid in 0..self.slot_count() {
            if let Ok((off, len)) = self.read_slot(sid) {
                if len > 0 {
                    let start = off as usize;
                    live.push((sid, self.data[start..start + len as usize].to_vec()));
                }
            }
        }

        // Clear payload area and rewrite live records tightly from PAGE_SIZE downward.
        let free_start = self.free_start() as usize;
        self.data[free_start..PAGE_SIZE].fill(0);
        let mut cursor = PAGE_SIZE;

        for (sid, bytes) in live {
            cursor -= bytes.len();
            self.data[cursor..cursor + bytes.len()].copy_from_slice(&bytes);
            self.write_slot(sid, cursor as u16, bytes.len() as u16);
        }
        self.set_free_end(cursor as u16);
    }

    /// Iterates over all live `(slot_id, payload)` pairs on this page.
    pub fn iter_live(&self) -> impl Iterator<Item = (u16, &[u8])> {
        (0..self.slot_count()).filter_map(move |sid| {
            self.get(sid).ok().flatten().map(|bytes| (sid, bytes))
        })
    }

    /// Direct read-only slice of the 4068-byte body after the 28-byte page header.
    /// Used by structured pages (Meta, B+ Tree Leaf/Internal).
    #[inline]
    pub fn body(&self) -> &[u8] {
        &self.data[HEADER_SIZE..PAGE_SIZE]
    }

    /// Direct mutable slice of the 4068-byte body after the 28-byte page header.
    #[inline]
    pub fn body_mut(&mut self) -> &mut [u8] {
        &mut self.data[HEADER_SIZE..PAGE_SIZE]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slotted_page_insert_get_delete_compact() {
        let mut page = SlottedPage::new(7);
        let s0 = page.insert(b"hello", 1).unwrap();
        let s1 = page.insert(b"world-record", 2).unwrap();
        assert_eq!(page.get(s0).unwrap(), Some(b"hello".as_slice()));
        assert_eq!(page.get(s1).unwrap(), Some(b"world-record".as_slice()));

        assert!(page.delete(s0, 3).unwrap());
        assert_eq!(page.get(s0).unwrap(), None);

        page.compact();
        assert_eq!(page.get(s1).unwrap(), Some(b"world-record".as_slice()));

        page.recompute_checksum();
        let verified = SlottedPage::from_bytes_verified(7, page.data).unwrap();
        assert_eq!(verified.lsn(), 3);
    }

    #[test]
    fn slotted_page_detects_bit_flip() {
        let mut page = SlottedPage::new(1);
        page.insert(b"critical-data", 10).unwrap();
        page.recompute_checksum();

        let mut corrupted = page.data;
        corrupted[4000] ^= 0x04;
        assert!(matches!(
            SlottedPage::from_bytes_verified(1, corrupted),
            Err(DbError::CorruptPage { page_id: 1, .. })
        ));
    }
}
