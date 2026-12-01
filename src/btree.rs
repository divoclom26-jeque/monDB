//! Disk-backed 4KB B+ Tree index operating directly over the bounded `BufferPool`.
//!
//! Page 0 is reserved as `MetaPage` (root pointer + latest commit timestamp).
//! Every node fits cleanly in a 4096-byte page with a 28-byte header + CRC32C checksum.

use crate::buffer_pool::BufferPool;
use crate::error::{DbError, Result};
use crate::page::{
    SlottedPage, HEADER_SIZE, PAGE_SIZE, PAGE_TYPE_BTREE_INTERNAL, PAGE_TYPE_BTREE_LEAF,
    PAGE_TYPE_META,
};

pub const META_PAGE_ID: u64 = 0;
pub const MAX_KEY_LEN: usize = 256;
pub const MAX_VAL_LEN: usize = 1536;

const BODY_SIZE: usize = PAGE_SIZE - HEADER_SIZE; // 4068 bytes
const META_MAGIC: [u8; 4] = *b"LMET";
const LEAF_HEADER_LEN: usize = 10; // next_leaf (8B) + num_entries (2B)
const LEAF_MAX_BODY: usize = BODY_SIZE - LEAF_HEADER_LEN; // 4058 bytes

pub const NO_UNDO_PTR: u64 = u64::MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetaState {
    pub root_page_id: u64,
    pub last_commit_ts: u64,
    pub height: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeafEntry {
    pub key: Vec<u8>,
    pub value: Vec<u8>,
    pub commit_ts: u64,
    pub deleted: bool,
    pub expires_at_ms: u64, // 0 = no expiration
    pub undo_ptr: u64,      // NO_UNDO_PTR if none
}

impl LeafEntry {
    fn encoded_len(&self) -> usize {
        31 + self.key.len() + self.value.len()
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&(self.key.len() as u16).to_le_bytes());
        out.extend_from_slice(&(self.value.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.commit_ts.to_le_bytes());
        out.push(u8::from(self.deleted));
        out.extend_from_slice(&self.expires_at_ms.to_le_bytes());
        out.extend_from_slice(&self.undo_ptr.to_le_bytes());
        out.extend_from_slice(&self.key);
        out.extend_from_slice(&self.value);
    }

    fn decode_from(buf: &[u8], offset: &mut usize) -> Result<Self> {
        if *offset + 31 > buf.len() {
            return Err(DbError::CorruptWal {
                offset: *offset as u64,
                reason: "truncated B+ Tree leaf entry header",
            });
        }
        let klen = u16::from_le_bytes(buf[*offset..*offset + 2].try_into().unwrap()) as usize;
        let vlen = u32::from_le_bytes(buf[*offset + 2..*offset + 6].try_into().unwrap()) as usize;
        let commit_ts = u64::from_le_bytes(buf[*offset + 6..*offset + 14].try_into().unwrap());
        let deleted = buf[*offset + 14] != 0;
        let expires_at_ms = u64::from_le_bytes(buf[*offset + 15..*offset + 23].try_into().unwrap());
        let undo_ptr = u64::from_le_bytes(buf[*offset + 23..*offset + 31].try_into().unwrap());
        *offset += 31;

        if *offset + klen + vlen > buf.len() {
            return Err(DbError::CorruptWal {
                offset: *offset as u64,
                reason: "truncated B+ Tree leaf entry payload",
            });
        }
        let key = buf[*offset..*offset + klen].to_vec();
        *offset += klen;
        let value = buf[*offset..*offset + vlen].to_vec();
        *offset += vlen;

        Ok(Self {
            key,
            value,
            commit_ts,
            deleted,
            expires_at_ms,
            undo_ptr,
        })
    }
}

#[derive(Debug, Clone)]
struct LeafNode {
    next_leaf: u64,
    entries: Vec<LeafEntry>,
}

impl LeafNode {
    fn from_page(page: &SlottedPage) -> Result<Self> {
        if page.flags() != PAGE_TYPE_BTREE_LEAF {
            return Err(DbError::CorruptWal {
                offset: page.page_id(),
                reason: "expected B+ Tree leaf page",
            });
        }
        let body = page.body();
        let next_leaf = u64::from_le_bytes(body[0..8].try_into().unwrap());
        let num_entries = u16::from_le_bytes(body[8..10].try_into().unwrap()) as usize;

        let mut offset = 10;
        let mut entries = Vec::with_capacity(num_entries);
        for _ in 0..num_entries {
            entries.push(LeafEntry::decode_from(body, &mut offset)?);
        }
        Ok(Self { next_leaf, entries })
    }

    fn payload_bytes(&self) -> usize {
        self.entries.iter().map(|e| e.encoded_len()).sum()
    }

    fn fits_in_page(&self) -> bool {
        self.payload_bytes() <= LEAF_MAX_BODY
    }

    fn write_to_page(&self, page: &mut SlottedPage, lsn: u64) {
        page.set_flags(PAGE_TYPE_BTREE_LEAF);
        if lsn > page.lsn() {
            page.set_lsn(lsn);
        }
        let mut buf = Vec::with_capacity(LEAF_HEADER_LEN + self.payload_bytes());
        buf.extend_from_slice(&self.next_leaf.to_le_bytes());
        buf.extend_from_slice(&(self.entries.len() as u16).to_le_bytes());
        for e in &self.entries {
            e.encode_into(&mut buf);
        }
        debug_assert!(buf.len() <= BODY_SIZE);
        let body = page.body_mut();
        body.fill(0);
        body[..buf.len()].copy_from_slice(&buf);
    }
}

#[derive(Debug, Clone)]
struct InternalNode {
    keys: Vec<Vec<u8>>,
    children: Vec<u64>,
}

impl InternalNode {
    fn from_page(page: &SlottedPage) -> Result<Self> {
        if page.flags() != PAGE_TYPE_BTREE_INTERNAL {
            return Err(DbError::CorruptWal {
                offset: page.page_id(),
                reason: "expected B+ Tree internal page",
            });
        }
        let body = page.body();
        let num_keys = u16::from_le_bytes(body[0..2].try_into().unwrap()) as usize;
        let mut offset = 2;
        let first_child = u64::from_le_bytes(body[offset..offset + 8].try_into().unwrap());
        offset += 8;

        let mut keys = Vec::with_capacity(num_keys);
        let mut children = Vec::with_capacity(num_keys + 1);
        children.push(first_child);

        for _ in 0..num_keys {
            let klen = u16::from_le_bytes(body[offset..offset + 2].try_into().unwrap()) as usize;
            offset += 2;
            let key = body[offset..offset + klen].to_vec();
            offset += klen;
            let child = u64::from_le_bytes(body[offset..offset + 8].try_into().unwrap());
            offset += 8;
            keys.push(key);
            children.push(child);
        }

        Ok(Self { keys, children })
    }

    fn encoded_bytes(&self) -> usize {
        2 + 8 + self.keys.iter().map(|k| 2 + k.len() + 8).sum::<usize>()
    }

    fn fits_in_page(&self) -> bool {
        self.encoded_bytes() <= BODY_SIZE
    }

    fn write_to_page(&self, page: &mut SlottedPage, lsn: u64) {
        page.set_flags(PAGE_TYPE_BTREE_INTERNAL);
        if lsn > page.lsn() {
            page.set_lsn(lsn);
        }
        let mut buf = Vec::with_capacity(self.encoded_bytes());
        buf.extend_from_slice(&(self.keys.len() as u16).to_le_bytes());
        buf.extend_from_slice(&self.children[0].to_le_bytes());
        for (i, k) in self.keys.iter().enumerate() {
            buf.extend_from_slice(&(k.len() as u16).to_le_bytes());
            buf.extend_from_slice(k);
            buf.extend_from_slice(&self.children[i + 1].to_le_bytes());
        }
        debug_assert!(buf.len() <= BODY_SIZE);
        let body = page.body_mut();
        body.fill(0);
        body[..buf.len()].copy_from_slice(&buf);
    }

    fn child_index_for(&self, key: &[u8]) -> usize {
        match self.keys.binary_search_by(|k| k.as_slice().cmp(key)) {
            Ok(idx) => idx + 1,
            Err(idx) => idx,
        }
    }
}

fn write_meta_page(page: &mut SlottedPage, meta: MetaState, lsn: u64) {
    page.set_flags(PAGE_TYPE_META);
    if lsn > page.lsn() {
        page.set_lsn(lsn);
    }
    let body = page.body_mut();
    body.fill(0);
    body[0..4].copy_from_slice(&META_MAGIC);
    body[4..12].copy_from_slice(&meta.root_page_id.to_le_bytes());
    body[12..20].copy_from_slice(&meta.last_commit_ts.to_le_bytes());
    body[20..22].copy_from_slice(&meta.height.to_le_bytes());
}

fn read_meta_page(page: &SlottedPage) -> Result<MetaState> {
    if page.flags() != PAGE_TYPE_META {
        return Err(DbError::CorruptWal {
            offset: page.page_id(),
            reason: "invalid meta page type",
        });
    }
    let body = page.body();
    if body[0..4] != META_MAGIC {
        return Err(DbError::CorruptWal {
            offset: 0,
            reason: "invalid meta page magic",
        });
    }
    Ok(MetaState {
        root_page_id: u64::from_le_bytes(body[4..12].try_into().unwrap()),
        last_commit_ts: u64::from_le_bytes(body[12..20].try_into().unwrap()),
        height: u16::from_le_bytes(body[20..22].try_into().unwrap()),
    })
}

/// Stateless disk-backed B+ Tree operations over a `BufferPool`.
pub struct BTree;

impl BTree {
    /// Initializes page 0 (`MetaPage`) and page 1 (root leaf) on an empty DB,
    /// or loads the existing `MetaState` from page 0.
    pub fn init_or_load(pool: &mut BufferPool) -> Result<MetaState> {
        if pool.num_pages() == 0 {
            let initial_meta = MetaState {
                root_page_id: 1,
                last_commit_ts: 0,
                height: 1,
            };
            let (meta_pid, _) = pool.new_page(|page| {
                write_meta_page(page, initial_meta, 0);
                Ok(())
            })?;
            debug_assert_eq!(meta_pid, META_PAGE_ID);

            let (root_pid, _) = pool.new_page(|page| {
                let empty_leaf = LeafNode {
                    next_leaf: 0,
                    entries: Vec::new(),
                };
                empty_leaf.write_to_page(page, 0);
                Ok(())
            })?;
            debug_assert_eq!(root_pid, 1);
            return Ok(initial_meta);
        }

        pool.with_page(META_PAGE_ID, read_meta_page)
    }

    pub fn update_meta(pool: &mut BufferPool, meta: MetaState, lsn: u64) -> Result<()> {
        pool.with_page_mut(META_PAGE_ID, true, |page| {
            write_meta_page(page, meta, lsn);
            Ok(())
        })
    }

    /// Validates key and value limits guaranteed to allow clean 4KB B+ Tree splits.
    pub fn validate_entry_bounds(key: &[u8], value: &[u8]) -> Result<()> {
        if key.is_empty() || key.len() > MAX_KEY_LEN {
            return Err(DbError::KeyTooLarge {
                len: key.len(),
                max: MAX_KEY_LEN,
            });
        }
        if value.len() > MAX_VAL_LEN {
            return Err(DbError::ValueTooLarge {
                len: value.len(),
                max: MAX_VAL_LEN,
            });
        }
        Ok(())
    }

    /// Finds the leaf `page_id` and traversal path `[(internal_pid, child_idx)]` for `key`.
    fn find_leaf_with_path(
        pool: &mut BufferPool,
        root_page_id: u64,
        key: &[u8],
    ) -> Result<(u64, Vec<(u64, usize)>)> {
        let mut curr = root_page_id;
        let mut path = Vec::new();

        loop {
            let next = pool.with_page(curr, |page| match page.flags() {
                PAGE_TYPE_BTREE_LEAF => Ok(None),
                PAGE_TYPE_BTREE_INTERNAL => {
                    let node = InternalNode::from_page(page)?;
                    let cidx = node.child_index_for(key);
                    Ok(Some((node.children[cidx], cidx)))
                }
                _ => Err(DbError::CorruptWal {
                    offset: curr,
                    reason: "unexpected page type in B+ Tree traversal",
                }),
            })?;

            match next {
                None => return Ok((curr, path)),
                Some((child_pid, cidx)) => {
                    path.push((curr, cidx));
                    curr = child_pid;
                }
            }
        }
    }

    /// Point lookup for `key` in the B+ Tree.
    pub fn get(pool: &mut BufferPool, root_page_id: u64, key: &[u8]) -> Result<Option<LeafEntry>> {
        let (leaf_pid, _) = Self::find_leaf_with_path(pool, root_page_id, key)?;
        pool.with_page(leaf_pid, |page| {
            let leaf = LeafNode::from_page(page)?;
            match leaf.entries.binary_search_by(|e| e.key.as_slice().cmp(key)) {
                Ok(idx) => Ok(Some(leaf.entries[idx].clone())),
                Err(_) => Ok(None),
            }
        })
    }

    /// Scans entries in `[start_key, end_key)` up to `limit` items across linked leaf pages.
    pub fn scan_range(
        pool: &mut BufferPool,
        root_page_id: u64,
        start_key: &[u8],
        end_key_exclusive: Option<&[u8]>,
        limit: usize,
    ) -> Result<Vec<LeafEntry>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let (mut curr_leaf, _) = Self::find_leaf_with_path(pool, root_page_id, start_key)?;
        let mut results = Vec::new();

        while curr_leaf != 0 && results.len() < limit {
            let (entries, next_leaf) = pool.with_page(curr_leaf, |page| {
                let leaf = LeafNode::from_page(page)?;
                Ok((leaf.entries, leaf.next_leaf))
            })?;

            for entry in entries {
                if entry.key.as_slice() < start_key {
                    continue;
                }
                if let Some(end) = end_key_exclusive {
                    if entry.key.as_slice() >= end {
                        return Ok(results);
                    }
                }
                results.push(entry);
                if results.len() >= limit {
                    return Ok(results);
                }
            }
            curr_leaf = next_leaf;
        }
        Ok(results)
    }

    /// Inserts or updates `key` in-place via `build_entry(existing_opt) -> new_entry`,
    /// splitting leaf and internal pages upward as required and updating `meta` if root splits.
    pub fn upsert_with(
        pool: &mut BufferPool,
        meta: &mut MetaState,
        key: &[u8],
        lsn: u64,
        build_entry: impl FnOnce(Option<&LeafEntry>) -> Result<LeafEntry>,
    ) -> Result<()> {
        let (leaf_pid, mut path) = Self::find_leaf_with_path(pool, meta.root_page_id, key)?;

        let mut leaf = pool.with_page(leaf_pid, LeafNode::from_page)?;
        match leaf.entries.binary_search_by(|e| e.key.as_slice().cmp(key)) {
            Ok(idx) => {
                let new_entry = build_entry(Some(&leaf.entries[idx]))?;
                Self::validate_entry_bounds(&new_entry.key, &new_entry.value)?;
                leaf.entries[idx] = new_entry;
            }
            Err(idx) => {
                let new_entry = build_entry(None)?;
                Self::validate_entry_bounds(&new_entry.key, &new_entry.value)?;
                leaf.entries.insert(idx, new_entry);
            }
        }

        if leaf.fits_in_page() {
            pool.with_page_mut(leaf_pid, true, |page| {
                leaf.write_to_page(page, lsn);
                Ok(())
            })?;
            return Ok(());
        }

        // Split leaf near byte midpoint so both halves are guaranteed <= LEAF_MAX_BODY.
        let split_idx = choose_leaf_split(&leaf.entries);
        let right_entries = leaf.entries.split_off(split_idx);
        let promoted_key = right_entries[0].key.clone();

        let old_next = leaf.next_leaf;
        let (right_pid, _) = pool.new_page(|page| {
            let right_leaf = LeafNode {
                next_leaf: old_next,
                entries: right_entries,
            };
            right_leaf.write_to_page(page, lsn);
            Ok(())
        })?;

        leaf.next_leaf = right_pid;
        pool.with_page_mut(leaf_pid, true, |page| {
            leaf.write_to_page(page, lsn);
            Ok(())
        })?;

        // Propagate split up through parent internal nodes.
        let mut sep_key = promoted_key;
        let mut left_child = leaf_pid;
        let mut right_child = right_pid;

        while let Some((parent_pid, child_idx)) = path.pop() {
            let mut parent = pool.with_page(parent_pid, InternalNode::from_page)?;
            parent.keys.insert(child_idx, sep_key);
            parent.children.insert(child_idx + 1, right_child);

            if parent.fits_in_page() {
                pool.with_page_mut(parent_pid, true, |page| {
                    parent.write_to_page(page, lsn);
                    Ok(())
                })?;
                return Ok(());
            }

            // Split internal node at midpoint.
            let mid = parent.keys.len() / 2;
            let up_key = parent.keys[mid].clone();
            let right_keys = parent.keys.split_off(mid + 1);
            parent.keys.pop(); // remove promoted up_key from left node
            let right_children = parent.children.split_off(mid + 1);

            let (new_right_pid, _) = pool.new_page(|page| {
                let right_internal = InternalNode {
                    keys: right_keys,
                    children: right_children,
                };
                right_internal.write_to_page(page, lsn);
                Ok(())
            })?;

            pool.with_page_mut(parent_pid, true, |page| {
                parent.write_to_page(page, lsn);
                Ok(())
            })?;

            sep_key = up_key;
            left_child = parent_pid;
            right_child = new_right_pid;
        }

        // Root split: create a new root internal node and update MetaPage.
        let (new_root_pid, _) = pool.new_page(|page| {
            let new_root = InternalNode {
                keys: vec![sep_key],
                children: vec![left_child, right_child],
            };
            new_root.write_to_page(page, lsn);
            Ok(())
        })?;

        meta.root_page_id = new_root_pid;
        meta.height += 1;
        Self::update_meta(pool, *meta, lsn)?;
        Ok(())
    }
}

fn choose_leaf_split(entries: &[LeafEntry]) -> usize {
    let total_bytes: usize = entries.iter().map(|e| e.encoded_len()).sum();
    let half = total_bytes / 2;
    let mut acc = 0usize;
    for (i, e) in entries.iter().enumerate() {
        acc += e.encoded_len();
        if acc >= half && i > 0 {
            return i;
        }
    }
    (entries.len() / 2).max(1)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::storage::SimulatedStorage;

    #[test]
    fn btree_handles_out_of_ram_splits_and_range_scans() {
        let sim = Arc::new(SimulatedStorage::new(101));
        // Tiny 4-frame buffer pool (16 KB) while inserting > 100 KB of B+ Tree pages!
        let mut pool = BufferPool::new(sim, 4).unwrap();
        let mut meta = BTree::init_or_load(&mut pool).unwrap();

        for i in 0..400u32 {
            let key = format!("user:{i:04}").into_bytes();
            let val = vec![b'x'; 220];
            BTree::upsert_with(&mut pool, &mut meta, &key, i as u64 + 1, |_| {
                Ok(LeafEntry {
                    key: key.clone(),
                    value: val.clone(),
                    commit_ts: i as u64 + 1,
                    deleted: false,
                    expires_at_ms: 0,
                    undo_ptr: NO_UNDO_PTR,
                })
            })
            .unwrap();
        }

        assert!(meta.height >= 2, "expected multi-level B+ Tree split");
        assert!(pool.stats().evictions > 10);

        let found = BTree::get(&mut pool, meta.root_page_id, b"user:0275")
            .unwrap()
            .unwrap();
        assert_eq!(found.value.len(), 220);
        assert_eq!(found.commit_ts, 276);

        let range = BTree::scan_range(
            &mut pool,
            meta.root_page_id,
            b"user:0195",
            Some(b"user:0205"),
            20,
        )
        .unwrap();
        assert_eq!(range.len(), 10);
        assert_eq!(range[0].key, b"user:0195");
        assert_eq!(range[9].key, b"user:0204");
    }
}
