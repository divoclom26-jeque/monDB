//! Document Collection API with Atomic, Diff-Only Secondary Indexes.
//!
//! Solves PostgreSQL's secondary index write amplification:
//! On document update, only secondary index fields whose values actually changed
//! are updated in the B+ Tree & WAL; unchanged indexes incur zero writes.

use crate::doc::DocValue;
use crate::engine::StorageEngine;
use crate::error::Result;

fn meta_prefix(collection: &str) -> Vec<u8> {
    let mut k = Vec::with_capacity(3 + collection.len());
    k.extend_from_slice(b"m/");
    k.extend_from_slice(collection.as_bytes());
    k.push(0);
    k
}

fn meta_key(collection: &str, field: &str) -> Vec<u8> {
    let mut k = meta_prefix(collection);
    k.extend_from_slice(field.as_bytes());
    k
}

fn doc_prefix(collection: &str) -> Vec<u8> {
    let mut k = Vec::with_capacity(3 + collection.len());
    k.extend_from_slice(b"d/");
    k.extend_from_slice(collection.as_bytes());
    k.push(0);
    k
}

fn doc_key(collection: &str, doc_id: &str) -> Vec<u8> {
    let mut k = doc_prefix(collection);
    k.extend_from_slice(doc_id.as_bytes());
    k
}

fn idx_prefix(collection: &str, field: &str) -> Vec<u8> {
    let mut k = Vec::with_capacity(4 + collection.len() + field.len());
    k.extend_from_slice(b"i/");
    k.extend_from_slice(collection.as_bytes());
    k.push(0);
    k.extend_from_slice(field.as_bytes());
    k.push(0);
    k
}

fn idx_entry_key(collection: &str, field: &str, sort_key: &[u8], doc_id: &str) -> Vec<u8> {
    let mut k = idx_prefix(collection, field);
    k.extend_from_slice(sort_key);
    k.extend_from_slice(doc_id.as_bytes());
    k
}

fn prefix_upper_bound(prefix: &[u8]) -> Option<Vec<u8>> {
    let mut out = prefix.to_vec();
    while let Some(last) = out.pop() {
        if last < 0xFF {
            out.push(last + 1);
            return Some(out);
        }
    }
    None
}

/// High-level Document + Secondary Index operations running atomically on `StorageEngine`.
pub struct DocumentStore;

impl DocumentStore {
    /// Registers a secondary index on `collection.field` and backfills existing documents.
    pub fn create_index(engine: &mut StorageEngine, collection: &str, field: &str) -> Result<()> {
        let mut tx = engine.begin_tx();
        let mkey = meta_key(collection, field);
        tx.put(&mkey, b"1");

        let d_start = doc_prefix(collection);
        let d_end = prefix_upper_bound(&d_start);
        let docs = engine.tx_scan(&tx, &d_start, d_end.as_deref(), usize::MAX)?;

        for (raw_key, raw_val) in docs {
            let doc_id = std::str::from_utf8(&raw_key[d_start.len()..]).unwrap_or("");
            let doc = DocValue::decode(&raw_val)?;
            if let Some(sort_key) = doc.get_field(field).and_then(DocValue::encode_sort_key) {
                let ikey = idx_entry_key(collection, field, &sort_key, doc_id);
                tx.put(&ikey, doc_id.as_bytes());
            }
        }

        engine.commit_tx(tx)?;
        Ok(())
    }

    /// Lists all indexed fields registered for `collection`.
    pub fn list_indexes(engine: &mut StorageEngine, collection: &str) -> Result<Vec<String>> {
        let tx = engine.begin_tx();
        let m_start = meta_prefix(collection);
        let m_end = prefix_upper_bound(&m_start);
        let rows = engine.tx_scan(&tx, &m_start, m_end.as_deref(), 256)?;
        engine.abort_tx(tx);

        Ok(rows
            .into_iter()
            .filter_map(|(k, _)| {
                std::str::from_utf8(&k[m_start.len()..])
                    .ok()
                    .map(str::to_string)
            })
            .collect())
    }

    /// Inserts or updates a document and atomically updates ONLY changed secondary indexes.
    pub fn put_doc(
        engine: &mut StorageEngine,
        collection: &str,
        doc_id: &str,
        doc: &DocValue,
    ) -> Result<()> {
        let indexes = Self::list_indexes(engine, collection)?;
        let mut tx = engine.begin_tx();
        let dkey = doc_key(collection, doc_id);

        let old_doc = match engine.tx_get(&tx, &dkey)? {
            Some(bytes) => Some(DocValue::decode(&bytes)?),
            None => None,
        };

        tx.put(&dkey, &doc.encode());

        let mut saved_updates = 0u64;
        for field in &indexes {
            let old_sk = old_doc
                .as_ref()
                .and_then(|d| d.get_field(field))
                .and_then(DocValue::encode_sort_key);
            let new_sk = doc.get_field(field).and_then(DocValue::encode_sort_key);

            if old_sk == new_sk {
                // Zero write amplification for unchanged indexed fields!
                if old_sk.is_some() {
                    saved_updates += 1;
                }
                continue;
            }
            if let Some(sk) = old_sk {
                tx.delete(&idx_entry_key(collection, field, &sk, doc_id));
            }
            if let Some(sk) = new_sk {
                tx.put(
                    &idx_entry_key(collection, field, &sk, doc_id),
                    doc_id.as_bytes(),
                );
            }
        }

        engine.commit_tx(tx)?;
        if saved_updates > 0 {
            engine.record_index_updates_saved(saved_updates);
        }
        Ok(())
    }

    pub fn get_doc(
        engine: &mut StorageEngine,
        collection: &str,
        doc_id: &str,
    ) -> Result<Option<DocValue>> {
        let Some(bytes) = engine.get(&doc_key(collection, doc_id))? else {
            return Ok(None);
        };
        Ok(Some(DocValue::decode(&bytes)?))
    }

    pub fn delete_doc(
        engine: &mut StorageEngine,
        collection: &str,
        doc_id: &str,
    ) -> Result<bool> {
        let indexes = Self::list_indexes(engine, collection)?;
        let mut tx = engine.begin_tx();
        let dkey = doc_key(collection, doc_id);

        let Some(old_bytes) = engine.tx_get(&tx, &dkey)? else {
            engine.abort_tx(tx);
            return Ok(false);
        };
        let old_doc = DocValue::decode(&old_bytes)?;
        tx.delete(&dkey);

        for field in &indexes {
            if let Some(sk) = old_doc.get_field(field).and_then(DocValue::encode_sort_key) {
                tx.delete(&idx_entry_key(collection, field, &sk, doc_id));
            }
        }

        engine.commit_tx(tx)?;
        Ok(true)
    }

    /// Exact secondary-index lookup returning `(doc_id, DocValue)` pairs.
    pub fn query_eq(
        engine: &mut StorageEngine,
        collection: &str,
        field: &str,
        value: &DocValue,
        limit: usize,
    ) -> Result<Vec<(String, DocValue)>> {
        let Some(sk) = value.encode_sort_key() else {
            return Ok(Vec::new());
        };
        let mut start = idx_prefix(collection, field);
        start.extend_from_slice(&sk);
        let end = prefix_upper_bound(&start);

        let tx = engine.begin_tx();
        let idx_rows = engine.tx_scan(&tx, &start, end.as_deref(), limit)?;
        let mut out = Vec::with_capacity(idx_rows.len());
        for (_, id_bytes) in idx_rows {
            if let Ok(doc_id) = std::str::from_utf8(&id_bytes) {
                if let Some(raw_doc) = engine.tx_get(&tx, &doc_key(collection, doc_id))? {
                    out.push((doc_id.to_string(), DocValue::decode(&raw_doc)?));
                }
            }
        }
        engine.abort_tx(tx);
        Ok(out)
    }

    /// Ordered secondary-index range scan `[min_inclusive, max_exclusive)`.
    pub fn query_range(
        engine: &mut StorageEngine,
        collection: &str,
        field: &str,
        min_inclusive: Option<&DocValue>,
        max_exclusive: Option<&DocValue>,
        limit: usize,
    ) -> Result<Vec<(String, DocValue)>> {
        let base = idx_prefix(collection, field);
        let start = match min_inclusive.and_then(DocValue::encode_sort_key) {
            Some(sk) => {
                let mut k = base.clone();
                k.extend_from_slice(&sk);
                k
            }
            None => base.clone(),
        };
        let end = match max_exclusive.and_then(DocValue::encode_sort_key) {
            Some(sk) => {
                let mut k = base;
                k.extend_from_slice(&sk);
                Some(k)
            }
            None => prefix_upper_bound(&base),
        };

        let tx = engine.begin_tx();
        let idx_rows = engine.tx_scan(&tx, &start, end.as_deref(), limit)?;
        let mut out = Vec::with_capacity(idx_rows.len());
        for (_, id_bytes) in idx_rows {
            if let Ok(doc_id) = std::str::from_utf8(&id_bytes) {
                if let Some(raw_doc) = engine.tx_get(&tx, &doc_key(collection, doc_id))? {
                    out.push((doc_id.to_string(), DocValue::decode(&raw_doc)?));
                }
            }
        }
        engine.abort_tx(tx);
        Ok(out)
    }
}
