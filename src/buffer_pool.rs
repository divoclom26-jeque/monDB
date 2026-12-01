//! Bounded-memory Buffer Pool Manager with pre-allocated static frames and Clock-Sweep eviction.
//! Prevents OOM crashes by enforcing a strict upper bound on cached 4KB pages.

use std::collections::HashMap;
use std::sync::Arc;

use crate::error::{DbError, Result};
use crate::page::{SlottedPage, PAGE_SIZE};
use crate::storage::StorageBackend;

/// Runtime observability metrics for the Buffer Pool.
#[derive(Debug, Default, Clone, Copy)]
pub struct BufferPoolStats {
    pub capacity_frames: usize,
    pub used_frames: usize,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub evictions: u64,
    pub flushes: u64,
}

struct Frame {
    page_id: Option<u64>,
    page: SlottedPage,
    pin_count: usize,
    dirty: bool,
    ref_bit: bool,
}

impl Frame {
    fn empty() -> Self {
        Self {
            page_id: None,
            page: SlottedPage::new(0),
            pin_count: 0,
            dirty: false,
            ref_bit: false,
        }
    }
}

/// Fixed-capacity buffer pool managing 4KB `SlottedPage` frames over a `StorageBackend`.
pub struct BufferPool {
    storage: Arc<dyn StorageBackend>,
    frames: Vec<Frame>,
    page_table: HashMap<u64, usize>,
    clock_hand: usize,
    next_page_id: u64,
    stats: BufferPoolStats,
}

impl BufferPool {
    /// Pre-allocates `capacity_frames` frames upfront (static memory ceiling).
    pub fn new(storage: Arc<dyn StorageBackend>, capacity_frames: usize) -> Result<Self> {
        let capacity_frames = capacity_frames.max(2);
        let next_page_id = storage.num_pages()?;

        let mut frames = Vec::with_capacity(capacity_frames);
        for _ in 0..capacity_frames {
            frames.push(Frame::empty());
        }

        Ok(Self {
            storage,
            frames,
            page_table: HashMap::with_capacity(capacity_frames),
            clock_hand: 0,
            next_page_id,
            stats: BufferPoolStats {
                capacity_frames,
                ..Default::default()
            },
        })
    }

    pub fn num_pages(&self) -> u64 {
        self.next_page_id
    }

    pub fn stats(&self) -> BufferPoolStats {
        let mut s = self.stats;
        s.used_frames = self.page_table.len();
        s
    }

    /// Finds a free frame or evicts an unpinned frame using Clock-Sweep.
    fn acquire_frame(&mut self) -> Result<usize> {
        let cap = self.frames.len();
        if self.page_table.len() < cap {
            if let Some((idx, _)) = self
                .frames
                .iter()
                .enumerate()
                .find(|(_, f)| f.page_id.is_none())
            {
                return Ok(idx);
            }
        }

        // Up to 2 full sweeps of the clock hand to clear ref_bits and pick a victim.
        for _ in 0..(cap * 2) {
            let idx = self.clock_hand;
            self.clock_hand = (self.clock_hand + 1) % cap;

            if self.frames[idx].pin_count > 0 {
                continue;
            }
            if self.frames[idx].ref_bit {
                self.frames[idx].ref_bit = false;
                continue;
            }

            // Victim found; flush if dirty before evicting.
            if let Some(old_id) = self.frames[idx].page_id {
                if self.frames[idx].dirty {
                    self.frames[idx].page.recompute_checksum();
                    self.storage
                        .write_page(old_id, &self.frames[idx].page.data)?;
                    self.stats.flushes += 1;
                }
                self.page_table.remove(&old_id);
                self.frames[idx].page_id = None;
                self.frames[idx].dirty = false;
                self.stats.evictions += 1;
            }
            return Ok(idx);
        }

        Err(DbError::OutOfMemoryBudget {
            capacity_frames: cap,
        })
    }

    fn load_into_pool(&mut self, page_id: u64) -> Result<usize> {
        if let Some(&idx) = self.page_table.get(&page_id) {
            self.stats.cache_hits += 1;
            self.frames[idx].ref_bit = true;
            return Ok(idx);
        }

        self.stats.cache_misses += 1;
        let idx = self.acquire_frame()?;

        let mut raw = [0u8; PAGE_SIZE];
        self.storage.read_page(page_id, &mut raw)?;
        let verified = SlottedPage::from_bytes_verified(page_id, raw)?;

        self.frames[idx] = Frame {
            page_id: Some(page_id),
            page: verified,
            pin_count: 0,
            dirty: false,
            ref_bit: true,
        };
        self.page_table.insert(page_id, idx);
        Ok(idx)
    }

    /// Allocates a brand-new 4KB page, initializes it via `f`, and pins it in the pool.
    pub fn new_page<R>(&mut self, f: impl FnOnce(&mut SlottedPage) -> Result<R>) -> Result<(u64, R)> {
        let page_id = self.next_page_id;
        let idx = self.acquire_frame()?;

        let mut page = SlottedPage::new(page_id);
        page.recompute_checksum();

        self.frames[idx] = Frame {
            page_id: Some(page_id),
            page,
            pin_count: 1,
            dirty: true,
            ref_bit: true,
        };
        self.page_table.insert(page_id, idx);
        self.next_page_id += 1;

        let res = f(&mut self.frames[idx].page);
        self.frames[idx].pin_count -= 1;
        res.map(|v| (page_id, v))
    }

    /// Executes a read-only closure against `page_id` while pinned in the buffer pool.
    pub fn with_page<R>(
        &mut self,
        page_id: u64,
        f: impl FnOnce(&SlottedPage) -> Result<R>,
    ) -> Result<R> {
        let idx = self.load_into_pool(page_id)?;
        self.frames[idx].pin_count += 1;
        let res = f(&self.frames[idx].page);
        self.frames[idx].pin_count -= 1;
        res
    }

    /// Executes a mutating closure against `page_id`, marking the frame dirty on success.
    pub fn with_page_mut<R>(
        &mut self,
        page_id: u64,
        mark_dirty: bool,
        f: impl FnOnce(&mut SlottedPage) -> Result<R>,
    ) -> Result<R> {
        let idx = self.load_into_pool(page_id)?;
        self.frames[idx].pin_count += 1;
        let res = f(&mut self.frames[idx].page);
        if res.is_ok() && mark_dirty {
            self.frames[idx].dirty = true;
        }
        self.frames[idx].pin_count -= 1;
        res
    }

    /// Flushes all dirty frames to storage and issues `sync_pages()`.
    pub fn flush_all(&mut self) -> Result<usize> {
        self.flush_budget(usize::MAX)
    }

    /// Fuzzy / rate-limited checkpointer: flushes at most `max_pages` dirty frames
    /// to prevent MongoDB-style 60s checkpoint I/O storms.
    /// Returns `(flushed_count, all_clean)`.
    pub fn flush_incremental(&mut self, max_pages: usize) -> Result<(usize, bool)> {
        let mut flushed = 0usize;
        let mut remaining_dirty = false;
        for frame in &mut self.frames {
            if let Some(page_id) = frame.page_id {
                if frame.dirty {
                    if flushed < max_pages {
                        frame.page.recompute_checksum();
                        self.storage.write_page(page_id, &frame.page.data)?;
                        frame.dirty = false;
                        flushed += 1;
                        self.stats.flushes += 1;
                    } else {
                        remaining_dirty = true;
                    }
                }
            }
        }
        // Only issue fsync once ALL dirty pages have been written so durable storage
        // never observes a half-flushed B+ Tree split (parent pointing to missing child).
        if !remaining_dirty {
            self.storage.sync_pages()?;
        }
        Ok((flushed, !remaining_dirty))
    }

    fn flush_budget(&mut self, max_pages: usize) -> Result<usize> {
        let (flushed, _) = self.flush_incremental(max_pages)?;
        Ok(flushed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::SimulatedStorage;

    #[test]
    fn buffer_pool_evicts_and_reloads_cleanly() {
        let sim = Arc::new(SimulatedStorage::new(42));
        // Tiny 2-frame pool to force immediate Clock-Sweep evictions.
        let mut pool = BufferPool::new(sim.clone(), 2).unwrap();

        let (p0, _) = pool.new_page(|p| p.insert(b"page-0", 1)).unwrap();
        let (p1, _) = pool.new_page(|p| p.insert(b"page-1", 2)).unwrap();
        let (p2, _) = pool.new_page(|p| p.insert(b"page-2", 3)).unwrap();

        assert_eq!(pool.stats().evictions, 1);

        // Reading p0 reloads it from storage and verifies its CRC32C.
        let got = pool
            .with_page(p0, |p| Ok(p.get(0)?.unwrap().to_vec()))
            .unwrap();
        assert_eq!(got, b"page-0");

        let got2 = pool
            .with_page(p2, |p| Ok(p.get(0)?.unwrap().to_vec()))
            .unwrap();
        assert_eq!(got2, b"page-2");
        assert!(pool.with_page(p1, |p| Ok(p.get(0)?.unwrap().to_vec())).is_ok());
    }
}
