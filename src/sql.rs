//! Lightweight SQL & KV query parser and executor over `StorageEngine` + `DocumentStore`.
//!
//! Supports both session transactions (`BEGIN`, `COMMIT`, `ROLLBACK`),
//! KV primitives (`PUT`, `GET`, `DEL`, `SCAN`), and Document/Index SQL
//! (`CREATE INDEX`, `INSERT INTO`, `SELECT ... WHERE ... LIMIT`, `DELETE FROM`, `CHECKPOINT`).

use crate::collection::DocumentStore;
use crate::doc::DocValue;
use crate::engine::StorageEngine;
use crate::error::{DbError, Result};
use crate::mvcc::Transaction;

#[derive(Debug, Clone, PartialEq)]
pub enum QueryResult {
    Ok(String),
    Value(Option<String>),
    Rows {
        columns: Vec<String>,
        rows: Vec<Vec<String>>,
    },
    Count(usize),
}

#[derive(Debug, Clone, PartialEq)]
enum WhereClause {
    None,
    ById(String),
    Eq { field: String, value: DocValue },
    Range {
        field: String,
        min_inc: Option<DocValue>,
        max_exc: Option<DocValue>,
    },
}

#[derive(Debug, Clone, PartialEq)]
enum Statement {
    Begin,
    Commit,
    Rollback,
    Checkpoint,
    Put {
        key: String,
        value: String,
        ttl_ms: Option<u64>,
    },
    Get {
        key: String,
    },
    Del {
        key: String,
    },
    Scan {
        start: String,
        end: Option<String>,
        limit: usize,
    },
    CreateCollection {
        name: String,
    },
    CreateIndex {
        collection: String,
        field: String,
    },
    InsertDoc {
        collection: String,
        doc_id: String,
        doc: DocValue,
    },
    UpdateDoc {
        collection: String,
        doc_id: String,
        doc: DocValue,
    },
    Select {
        collection: String,
        where_clause: WhereClause,
        limit: usize,
    },
    DeleteDoc {
        collection: String,
        doc_id: String,
    },
    ShowCollections,
    ShowIndexes {
        collection: Option<String>,
    },
}

/// Per-connection session state holding an optional active MVCC `Transaction`.
#[derive(Default)]
pub struct Session {
    pub active_tx: Option<Transaction>,
}

impl Session {
    pub fn execute(
        &mut self,
        engine: &mut StorageEngine,
        sql: &str,
    ) -> Result<QueryResult> {
        let trimmed = sql.trim().trim_end_matches(';').trim();
        if trimmed.is_empty() {
            return Ok(QueryResult::Ok("EMPTY".to_string()));
        }
        let stmt = parse_statement(trimmed)?;
        self.exec_stmt(engine, stmt)
    }

    pub fn close(self, engine: &mut StorageEngine) {
        if let Some(tx) = self.active_tx {
            engine.abort_tx(tx);
        }
    }

    fn exec_stmt(
        &mut self,
        engine: &mut StorageEngine,
        stmt: Statement,
    ) -> Result<QueryResult> {
        match stmt {
            Statement::Begin => {
                if self.active_tx.is_some() {
                    return Err(DbError::FaultInjected("transaction already active in session"));
                }
                let tx = engine.begin_tx();
                let id = tx.tx_id;
                self.active_tx = Some(tx);
                Ok(QueryResult::Ok(format!("BEGIN {id}")))
            }
            Statement::Commit => {
                let tx = self.active_tx.take().ok_or(DbError::TxNotActive { tx_id: 0 })?;
                let commit_ts = engine.commit_tx(tx)?;
                Ok(QueryResult::Ok(format!("COMMIT {commit_ts}")))
            }
            Statement::Rollback => {
                let tx = self.active_tx.take().ok_or(DbError::TxNotActive { tx_id: 0 })?;
                engine.abort_tx(tx);
                Ok(QueryResult::Ok("ROLLBACK".to_string()))
            }
            Statement::Checkpoint => {
                let flushed = engine.checkpoint()?;
                Ok(QueryResult::Count(flushed))
            }
            Statement::Put { key, value, ttl_ms } => {
                if let Some(tx) = self.active_tx.as_mut() {
                    if ttl_ms.is_some() {
                        return Err(DbError::FaultInjected(
                            "TTL puts inside explicit BEGIN/COMMIT not supported via SQL",
                        ));
                    }
                    tx.put(key.as_bytes(), value.as_bytes());
                } else if let Some(ttl) = ttl_ms {
                    engine.put_with_ttl(key.as_bytes(), value.as_bytes(), ttl)?;
                } else {
                    engine.put(key.as_bytes(), value.as_bytes())?;
                }
                Ok(QueryResult::Count(1))
            }
            Statement::Get { key } => {
                let val = if let Some(tx) = self.active_tx.as_ref() {
                    engine.tx_get(tx, key.as_bytes())?
                } else {
                    engine.get(key.as_bytes())?
                };
                Ok(QueryResult::Value(
                    val.map(|b| String::from_utf8_lossy(&b).into_owned()),
                ))
            }
            Statement::Del { key } => {
                if let Some(tx) = self.active_tx.as_mut() {
                    tx.delete(key.as_bytes());
                    Ok(QueryResult::Count(1))
                } else {
                    let existed = engine.delete(key.as_bytes())?;
                    Ok(QueryResult::Count(usize::from(existed)))
                }
            }
            Statement::Scan { start, end, limit } => {
                let pairs = if let Some(tx) = self.active_tx.as_ref() {
                    engine.tx_scan(tx, start.as_bytes(), end.as_deref().map(str::as_bytes), limit)?
                } else {
                    engine.scan(start.as_bytes(), end.as_deref().map(str::as_bytes), limit)?
                };
                let rows = pairs
                    .into_iter()
                    .map(|(k, v)| {
                        vec![
                            String::from_utf8_lossy(&k).into_owned(),
                            String::from_utf8_lossy(&v).into_owned(),
                        ]
                    })
                    .collect();
                Ok(QueryResult::Rows {
                    columns: vec!["key".into(), "value".into()],
                    rows,
                })
            }
            Statement::CreateCollection { name } => Ok(QueryResult::Ok(format!("CREATE {name}"))),
            Statement::CreateIndex { collection, field } => {
                if let Some(tx) = self.active_tx.as_mut() {
                    DocumentStore::create_index_in_tx(engine, tx, &collection, &field)?;
                } else {
                    DocumentStore::create_index(engine, &collection, &field)?;
                }
                Ok(QueryResult::Ok(format!("INDEX {collection}.{field}")))
            }
            Statement::InsertDoc {
                collection,
                doc_id,
                doc,
            }
            | Statement::UpdateDoc {
                collection,
                doc_id,
                doc,
            } => {
                if let Some(tx) = self.active_tx.as_mut() {
                    let saved =
                        DocumentStore::put_doc_in_tx(engine, tx, &collection, &doc_id, &doc)?;
                    if saved > 0 {
                        engine.record_index_updates_saved(saved);
                    }
                } else {
                    DocumentStore::put_doc(engine, &collection, &doc_id, &doc)?;
                }
                Ok(QueryResult::Count(1))
            }
            Statement::DeleteDoc { collection, doc_id } => {
                let deleted = if let Some(tx) = self.active_tx.as_mut() {
                    DocumentStore::delete_doc_in_tx(engine, tx, &collection, &doc_id)?
                } else {
                    DocumentStore::delete_doc(engine, &collection, &doc_id)?
                };
                Ok(QueryResult::Count(usize::from(deleted)))
            }
            Statement::ShowCollections => {
                let cols = DocumentStore::list_collections(engine)?;
                let rows = cols.into_iter().map(|c| vec![c]).collect();
                Ok(QueryResult::Rows {
                    columns: vec!["collection".into()],
                    rows,
                })
            }
            Statement::ShowIndexes { collection } => {
                let target_cols = match collection {
                    Some(c) => vec![c],
                    None => DocumentStore::list_collections(engine)?,
                };
                let mut rows = Vec::new();
                for col in target_cols {
                    for field in DocumentStore::list_indexes(engine, &col)? {
                        rows.push(vec![col.clone(), field]);
                    }
                }
                Ok(QueryResult::Rows {
                    columns: vec!["collection".into(), "field".into()],
                    rows,
                })
            }
            Statement::Select {
                collection,
                where_clause,
                limit,
            } => {
                let docs: Vec<(String, DocValue)> = match where_clause {
                    WhereClause::ById(id) => {
                        let got = if let Some(tx) = self.active_tx.as_ref() {
                            DocumentStore::get_doc_in_tx(engine, tx, &collection, &id)?
                        } else {
                            DocumentStore::get_doc(engine, &collection, &id)?
                        };
                        match got {
                            Some(d) => vec![(id, d)],
                            None => Vec::new(),
                        }
                    }
                    WhereClause::Eq { field, value } => {
                        if let Some(tx) = self.active_tx.as_ref() {
                            DocumentStore::query_eq_in_tx(engine, tx, &collection, &field, &value, limit)?
                        } else {
                            DocumentStore::query_eq(engine, &collection, &field, &value, limit)?
                        }
                    }
                    WhereClause::Range {
                        field,
                        min_inc,
                        max_exc,
                    } => {
                        if let Some(tx) = self.active_tx.as_ref() {
                            DocumentStore::query_range_in_tx(
                                engine,
                                tx,
                                &collection,
                                &field,
                                min_inc.as_ref(),
                                max_exc.as_ref(),
                                limit,
                            )?
                        } else {
                            DocumentStore::query_range(
                                engine,
                                &collection,
                                &field,
                                min_inc.as_ref(),
                                max_exc.as_ref(),
                                limit,
                            )?
                        }
                    }
                    WhereClause::None => {
                        let prefix = format!("d/{collection}\0");
                        let mut upper = prefix.as_bytes().to_vec();
                        *upper.last_mut().unwrap() += 1;
                        let raw = if let Some(tx) = self.active_tx.as_ref() {
                            engine.tx_scan(tx, prefix.as_bytes(), Some(&upper), limit)?
                        } else {
                            engine.scan(prefix.as_bytes(), Some(&upper), limit)?
                        };
                        let mut out = Vec::with_capacity(raw.len());
                        for (k, v) in raw {
                            let id = String::from_utf8_lossy(&k[prefix.len()..]).into_owned();
                            let doc = DocValue::decode(&v)?;
                            out.push((id, doc));
                        }
                        out
                    }
                };
                let rows = docs
                    .into_iter()
                    .map(|(id, doc)| vec![id, doc.to_json_string()])
                    .collect();
                Ok(QueryResult::Rows {
                    columns: vec!["id".into(), "doc".into()],
                    rows,
                })
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Ident(String),
    Str(String),
    Num(i64),
    Sym(char),
    Op(String), // >=, <=, =, <, >
}

fn tokenize(input: &str) -> Result<Vec<Token>> {
    let bytes = input.as_bytes();
    let mut i = 0usize;
    let mut tokens = Vec::new();

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'\'' {
            i += 1;
            let mut s = String::new();
            let mut closed = false;
            while i < bytes.len() {
                if bytes[i] == b'\'' {
                    if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                        s.push('\'');
                        i += 2;
                        continue;
                    }
                    i += 1;
                    closed = true;
                    break;
                }
                s.push(bytes[i] as char);
                i += 1;
            }
            if !closed {
                return Err(DbError::CorruptWal {
                    offset: i as u64,
                    reason: "unterminated SQL string literal",
                });
            }
            tokens.push(Token::Str(s));
            continue;
        }
        if (b == b'>' || b == b'<') && i + 1 < bytes.len() && bytes[i + 1] == b'=' {
            tokens.push(Token::Op(
                std::str::from_utf8(&bytes[i..i + 2]).unwrap().to_string(),
            ));
            i += 2;
            continue;
        }
        if b == b'=' || b == b'<' || b == b'>' {
            tokens.push(Token::Op((b as char).to_string()));
            i += 1;
            continue;
        }
        if b == b'(' || b == b')' || b == b',' || b == b'*' || b == b'.' {
            tokens.push(Token::Sym(b as char));
            i += 1;
            continue;
        }
        if b == b'-' || b.is_ascii_digit() {
            let start = i;
            if b == b'-' {
                i += 1;
            }
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            let num_s = std::str::from_utf8(&bytes[start..i]).unwrap();
            let num: i64 = num_s.parse().map_err(|_| DbError::CorruptWal {
                offset: start as u64,
                reason: "invalid integer literal",
            })?;
            tokens.push(Token::Num(num));
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'.')
            {
                i += 1;
            }
            let ident = std::str::from_utf8(&bytes[start..i]).unwrap().to_string();
            tokens.push(Token::Ident(ident));
            continue;
        }
        return Err(DbError::CorruptWal {
            offset: i as u64,
            reason: "unexpected character in SQL statement",
        });
    }

    Ok(tokens)
}

fn parse_statement(input: &str) -> Result<Statement> {
    let toks = tokenize(input)?;
    if toks.is_empty() {
        return Err(DbError::CorruptWal {
            offset: 0,
            reason: "empty SQL statement",
        });
    }
    let kw = expect_ident_upper(&toks, 0)?;
    match kw.as_str() {
        "BEGIN" => Ok(Statement::Begin),
        "COMMIT" => Ok(Statement::Commit),
        "ROLLBACK" => Ok(Statement::Rollback),
        "CHECKPOINT" => Ok(Statement::Checkpoint),
        "PUT" => parse_put(&toks),
        "GET" => Ok(Statement::Get {
            key: expect_str_or_ident(&toks, 1)?,
        }),
        "DEL" => Ok(Statement::Del {
            key: expect_str_or_ident(&toks, 1)?,
        }),
        "SCAN" => parse_scan(&toks),
        "CREATE" => parse_create(&toks),
        "INSERT" => parse_insert(&toks),
        "UPDATE" => parse_update(&toks),
        "SELECT" => parse_select(&toks),
        "DELETE" => parse_delete(&toks),
        "SHOW" => parse_show(&toks),
        _ => Err(DbError::CorruptWal {
            offset: 0,
            reason: "unsupported SQL/KV keyword",
        }),
    }
}

fn parse_put(toks: &[Token]) -> Result<Statement> {
    let key = expect_str_or_ident(toks, 1)?;
    let value = expect_str_or_ident(toks, 2)?;
    let mut ttl_ms = None;
    if toks.len() >= 5 && expect_ident_upper(toks, 3)? == "TTL" {
        ttl_ms = Some(expect_num(toks, 4)? as u64);
    }
    Ok(Statement::Put { key, value, ttl_ms })
}

fn parse_scan(toks: &[Token]) -> Result<Statement> {
    let mut idx = 1;
    let mut start = String::new();
    let mut end = None;
    let mut limit = 100usize;

    if idx < toks.len() && !is_kw(toks, idx, "LIMIT") {
        start = expect_str_or_ident(toks, idx)?;
        idx += 1;
    }
    if idx < toks.len() && !is_kw(toks, idx, "LIMIT") {
        end = Some(expect_str_or_ident(toks, idx)?);
        idx += 1;
    }
    if idx < toks.len() && is_kw(toks, idx, "LIMIT") {
        limit = expect_num(toks, idx + 1)? as usize;
    }
    Ok(Statement::Scan { start, end, limit })
}

fn parse_create(toks: &[Token]) -> Result<Statement> {
    let target = expect_ident_upper(toks, 1)?;
    match target.as_str() {
        "TABLE" | "COLLECTION" => Ok(Statement::CreateCollection {
            name: expect_str_or_ident(toks, 2)?,
        }),
        "INDEX" => {
            // CREATE INDEX col(field) OR CREATE INDEX ON col(field)
            let col_idx = if is_kw(toks, 2, "ON") { 3 } else { 2 };
            let collection = expect_str_or_ident(toks, col_idx)?;
            expect_sym(toks, col_idx + 1, '(')?;
            let field = expect_str_or_ident(toks, col_idx + 2)?;
            expect_sym(toks, col_idx + 3, ')')?;
            Ok(Statement::CreateIndex { collection, field })
        }
        _ => Err(DbError::CorruptWal {
            offset: 1,
            reason: "expected TABLE, COLLECTION, or INDEX after CREATE",
        }),
    }
}

fn parse_insert(toks: &[Token]) -> Result<Statement> {
    if !is_kw(toks, 1, "INTO") {
        return Err(DbError::CorruptWal {
            offset: 1,
            reason: "expected INTO after INSERT",
        });
    }
    let collection = expect_str_or_ident(toks, 2)?;
    let mut pos = 3;
    if toks.get(pos) == Some(&Token::Sym('(')) {
        while pos < toks.len() && toks[pos] != Token::Sym(')') {
            pos += 1;
        }
        pos += 1;
    }
    if !is_kw(toks, pos, "VALUES") {
        return Err(DbError::CorruptWal {
            offset: pos as u64,
            reason: "expected VALUES in INSERT",
        });
    }
    expect_sym(toks, pos + 1, '(')?;
    let doc_id = expect_str_or_ident(toks, pos + 2)?;
    expect_sym(toks, pos + 3, ',')?;
    let json_str = expect_str_or_ident(toks, pos + 4)?;
    expect_sym(toks, pos + 5, ')')?;
    let doc = DocValue::from_json_str(&json_str)?;
    Ok(Statement::InsertDoc {
        collection,
        doc_id,
        doc,
    })
}

fn parse_update(toks: &[Token]) -> Result<Statement> {
    // UPDATE <collection> SET doc = '<json>' WHERE id = '<id>'
    let collection = expect_str_or_ident(toks, 1)?;
    if !is_kw(toks, 2, "SET") {
        return Err(DbError::CorruptWal {
            offset: 2,
            reason: "expected SET after UPDATE <collection>",
        });
    }
    let mut pos = 3;
    if toks.get(pos + 1) == Some(&Token::Op("=".to_string())) {
        pos += 2;
    }
    let json_str = expect_str_or_ident(toks, pos)?;
    pos += 1;
    if !is_kw(toks, pos, "WHERE") {
        return Err(DbError::CorruptWal {
            offset: pos as u64,
            reason: "expected WHERE id = '...' in UPDATE",
        });
    }
    let field = expect_str_or_ident(toks, pos + 1)?;
    let op = expect_op(toks, pos + 2)?;
    if !field.eq_ignore_ascii_case("id") || op != "=" {
        return Err(DbError::CorruptWal {
            offset: (pos + 1) as u64,
            reason: "UPDATE requires WHERE id = '...'",
        });
    }
    let doc_id = expect_str_or_ident(toks, pos + 3)?;
    let doc = DocValue::from_json_str(&json_str)?;
    Ok(Statement::UpdateDoc {
        collection,
        doc_id,
        doc,
    })
}

fn parse_show(toks: &[Token]) -> Result<Statement> {
    let what = expect_ident_upper(toks, 1)?;
    match what.as_str() {
        "COLLECTIONS" | "TABLES" => Ok(Statement::ShowCollections),
        "INDEXES" => {
            let collection = if toks.len() >= 4 && is_kw(toks, 2, "ON") {
                Some(expect_str_or_ident(toks, 3)?)
            } else {
                None
            };
            Ok(Statement::ShowIndexes { collection })
        }
        _ => Err(DbError::CorruptWal {
            offset: 1,
            reason: "expected COLLECTIONS or INDEXES after SHOW",
        }),
    }
}

fn parse_select(toks: &[Token]) -> Result<Statement> {
    let mut pos = 1;
    // Skip column list until FROM
    while pos < toks.len() && !is_kw(toks, pos, "FROM") {
        pos += 1;
    }
    if !is_kw(toks, pos, "FROM") {
        return Err(DbError::CorruptWal {
            offset: pos as u64,
            reason: "expected FROM in SELECT",
        });
    }
    let collection = expect_str_or_ident(toks, pos + 1)?;
    pos += 2;

    let mut where_clause = WhereClause::None;
    let mut limit = 100usize;

    if pos < toks.len() && is_kw(toks, pos, "WHERE") {
        pos += 1;
        let field = expect_str_or_ident(toks, pos)?;
        let op = expect_op(toks, pos + 1)?;
        let val = expect_doc_literal(toks, pos + 2)?;
        pos += 3;

        if field.eq_ignore_ascii_case("id") && op == "=" {
            let id = match val {
                DocValue::Text(s) => s,
                DocValue::Int(i) => i.to_string(),
                _ => String::new(),
            };
            where_clause = WhereClause::ById(id);
        } else if op == "=" {
            where_clause = WhereClause::Eq { field, value: val };
        } else {
            let (mut min_inc, mut max_exc) = match op.as_str() {
                ">=" => (Some(val), None),
                "<" => (None, Some(val)),
                _ => {
                    return Err(DbError::CorruptWal {
                        offset: pos as u64,
                        reason: "range queries support >= and < operators",
                    })
                }
            };

            if pos < toks.len() && is_kw(toks, pos, "AND") {
                let f2 = expect_str_or_ident(toks, pos + 1)?;
                if f2 != field {
                    return Err(DbError::CorruptWal {
                        offset: pos as u64,
                        reason: "AND range bound must reference same indexed field",
                    });
                }
                let op2 = expect_op(toks, pos + 2)?;
                let val2 = expect_doc_literal(toks, pos + 3)?;
                match op2.as_str() {
                    ">=" => min_inc = Some(val2),
                    "<" => max_exc = Some(val2),
                    _ => {
                        return Err(DbError::CorruptWal {
                            offset: pos as u64,
                            reason: "range queries support >= and < operators",
                        })
                    }
                }
                pos += 4;
            }
            where_clause = WhereClause::Range {
                field,
                min_inc,
                max_exc,
            };
        }
    }

    if pos < toks.len() && is_kw(toks, pos, "LIMIT") {
        limit = expect_num(toks, pos + 1)? as usize;
    }

    Ok(Statement::Select {
        collection,
        where_clause,
        limit,
    })
}

fn parse_delete(toks: &[Token]) -> Result<Statement> {
    if !is_kw(toks, 1, "FROM") {
        return Err(DbError::CorruptWal {
            offset: 1,
            reason: "expected FROM after DELETE",
        });
    }
    let collection = expect_str_or_ident(toks, 2)?;
    if !is_kw(toks, 3, "WHERE") {
        return Err(DbError::CorruptWal {
            offset: 3,
            reason: "expected WHERE id = '...' in DELETE",
        });
    }
    let field = expect_str_or_ident(toks, 4)?;
    let op = expect_op(toks, 5)?;
    if !field.eq_ignore_ascii_case("id") || op != "=" {
        return Err(DbError::CorruptWal {
            offset: 4,
            reason: "DELETE requires WHERE id = '...'",
        });
    }
    let doc_id = expect_str_or_ident(toks, 6)?;
    Ok(Statement::DeleteDoc { collection, doc_id })
}

fn is_kw(toks: &[Token], idx: usize, expected: &str) -> bool {
    matches!(toks.get(idx), Some(Token::Ident(s)) if s.eq_ignore_ascii_case(expected))
}

fn expect_ident_upper(toks: &[Token], idx: usize) -> Result<String> {
    match toks.get(idx) {
        Some(Token::Ident(s)) => Ok(s.to_ascii_uppercase()),
        _ => Err(DbError::CorruptWal {
            offset: idx as u64,
            reason: "expected SQL keyword/identifier",
        }),
    }
}

fn expect_str_or_ident(toks: &[Token], idx: usize) -> Result<String> {
    match toks.get(idx) {
        Some(Token::Str(s)) | Some(Token::Ident(s)) => Ok(s.clone()),
        Some(Token::Num(n)) => Ok(n.to_string()),
        _ => Err(DbError::CorruptWal {
            offset: idx as u64,
            reason: "expected string or identifier",
        }),
    }
}

fn expect_num(toks: &[Token], idx: usize) -> Result<i64> {
    match toks.get(idx) {
        Some(Token::Num(n)) => Ok(*n),
        _ => Err(DbError::CorruptWal {
            offset: idx as u64,
            reason: "expected integer literal",
        }),
    }
}

fn expect_sym(toks: &[Token], idx: usize, ch: char) -> Result<()> {
    if toks.get(idx) == Some(&Token::Sym(ch)) {
        Ok(())
    } else {
        Err(DbError::CorruptWal {
            offset: idx as u64,
            reason: "unexpected SQL punctuation",
        })
    }
}

fn expect_op(toks: &[Token], idx: usize) -> Result<String> {
    match toks.get(idx) {
        Some(Token::Op(s)) => Ok(s.clone()),
        _ => Err(DbError::CorruptWal {
            offset: idx as u64,
            reason: "expected comparison operator",
        }),
    }
}

fn expect_doc_literal(toks: &[Token], idx: usize) -> Result<DocValue> {
    match toks.get(idx) {
        Some(Token::Str(s)) => Ok(DocValue::Text(s.clone())),
        Some(Token::Num(n)) => Ok(DocValue::Int(*n)),
        Some(Token::Ident(s)) if s.eq_ignore_ascii_case("true") => Ok(DocValue::Bool(true)),
        Some(Token::Ident(s)) if s.eq_ignore_ascii_case("false") => Ok(DocValue::Bool(false)),
        Some(Token::Ident(s)) if s.eq_ignore_ascii_case("null") => Ok(DocValue::Null),
        _ => Err(DbError::CorruptWal {
            offset: idx as u64,
            reason: "expected literal value",
        }),
    }
}
