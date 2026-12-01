//! Lightweight Prometheus-compatible observability counters (The Four Golden Signals).

use crate::engine::EngineStats;

#[derive(Debug, Default, Clone, Copy)]
pub struct OpMetrics {
    pub gets_total: u64,
    pub puts_total: u64,
    pub deletes_total: u64,
    pub scans_total: u64,
    pub tx_commits_total: u64,
    pub tx_aborts_total: u64,
    pub tx_conflicts_total: u64,
    pub index_updates_saved_total: u64,
}

/// Formats engine & operation counters in Prometheus text exposition format (`text/plain; version=0.0.4`).
pub fn render_prometheus(stats: &EngineStats, ops: &OpMetrics) -> String {
    let bp = &stats.buffer_pool;
    let total_lookups = bp.cache_hits + bp.cache_misses;
    let hit_ratio = if total_lookups == 0 {
        1.0
    } else {
        bp.cache_hits as f64 / total_lookups as f64
    };

    format!(
        "# HELP litecore_ops_total Total storage engine operations by kind\n\
         # TYPE litecore_ops_total counter\n\
         litecore_ops_total{{op=\"get\"}} {}\n\
         litecore_ops_total{{op=\"put\"}} {}\n\
         litecore_ops_total{{op=\"delete\"}} {}\n\
         litecore_ops_total{{op=\"scan\"}} {}\n\
         # HELP litecore_tx_total MVCC transaction outcomes\n\
         # TYPE litecore_tx_total counter\n\
         litecore_tx_total{{outcome=\"commit\"}} {}\n\
         litecore_tx_total{{outcome=\"abort\"}} {}\n\
         litecore_tx_total{{outcome=\"conflict\"}} {}\n\
         # HELP litecore_index_updates_saved_total Secondary index writes skipped by in-place diffing\n\
         # TYPE litecore_index_updates_saved_total counter\n\
         litecore_index_updates_saved_total {}\n\
         # HELP litecore_buffer_pool_hit_ratio Buffer pool cache hit ratio\n\
         # TYPE litecore_buffer_pool_hit_ratio gauge\n\
         litecore_buffer_pool_hit_ratio {:.6}\n\
         # HELP litecore_buffer_pool_frames_used Current occupied 4KB frames\n\
         # TYPE litecore_buffer_pool_frames_used gauge\n\
         litecore_buffer_pool_frames_used {}\n\
         # HELP litecore_buffer_pool_frames_capacity Configured max 4KB frames\n\
         # TYPE litecore_buffer_pool_frames_capacity gauge\n\
         litecore_buffer_pool_frames_capacity {}\n\
         # HELP litecore_wal_syncs_total Total WAL fsync calls\n\
         # TYPE litecore_wal_syncs_total counter\n\
         litecore_wal_syncs_total {}\n\
         # HELP litecore_btree_height Current B+ Tree height\n\
         # TYPE litecore_btree_height gauge\n\
         litecore_btree_height {}\n",
        ops.gets_total,
        ops.puts_total,
        ops.deletes_total,
        ops.scans_total,
        ops.tx_commits_total,
        ops.tx_aborts_total,
        ops.tx_conflicts_total,
        ops.index_updates_saved_total,
        hit_ratio,
        bp.used_frames,
        bp.capacity_frames,
        stats.wal_syncs,
        stats.btree_height,
    )
}
