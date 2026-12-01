//! Compact deterministic binary Document codec + zero-dependency JSON bridge.
//!
//! Eliminates MongoDB-style BSON bloat by storing sorted compact binary maps
//! with fixed-type tags and varint-friendly lengths, while remaining 100% zero-dep.

use std::collections::BTreeMap;

use crate::error::{DbError, Result};

#[derive(Debug, Clone, PartialEq)]
pub enum DocValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Text(String),
    Bytes(Vec<u8>),
    Array(Vec<DocValue>),
    Map(BTreeMap<String, DocValue>),
}

const TAG_NULL: u8 = 0;
const TAG_FALSE: u8 = 1;
const TAG_TRUE: u8 = 2;
const TAG_INT: u8 = 3;
const TAG_FLOAT: u8 = 4;
const TAG_TEXT: u8 = 5;
const TAG_BYTES: u8 = 6;
const TAG_ARRAY: u8 = 7;
const TAG_MAP: u8 = 8;

impl DocValue {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_into(&mut out);
        out
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            DocValue::Null => out.push(TAG_NULL),
            DocValue::Bool(false) => out.push(TAG_FALSE),
            DocValue::Bool(true) => out.push(TAG_TRUE),
            DocValue::Int(v) => {
                out.push(TAG_INT);
                out.extend_from_slice(&v.to_le_bytes());
            }
            DocValue::Float(v) => {
                out.push(TAG_FLOAT);
                out.extend_from_slice(&v.to_le_bytes());
            }
            DocValue::Text(s) => {
                out.push(TAG_TEXT);
                write_varint(s.len() as u64, out);
                out.extend_from_slice(s.as_bytes());
            }
            DocValue::Bytes(b) => {
                out.push(TAG_BYTES);
                write_varint(b.len() as u64, out);
                out.extend_from_slice(b);
            }
            DocValue::Array(items) => {
                out.push(TAG_ARRAY);
                write_varint(items.len() as u64, out);
                for item in items {
                    item.encode_into(out);
                }
            }
            DocValue::Map(map) => {
                out.push(TAG_MAP);
                write_varint(map.len() as u64, out);
                for (k, v) in map {
                    write_varint(k.len() as u64, out);
                    out.extend_from_slice(k.as_bytes());
                    v.encode_into(out);
                }
            }
        }
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut pos = 0usize;
        let val = Self::decode_at(bytes, &mut pos)?;
        if pos != bytes.len() {
            return Err(DbError::CorruptWal {
                offset: pos as u64,
                reason: "trailing bytes in binary DocValue",
            });
        }
        Ok(val)
    }

    fn decode_at(buf: &[u8], pos: &mut usize) -> Result<Self> {
        let tag = *buf.get(*pos).ok_or(DbError::CorruptWal {
            offset: *pos as u64,
            reason: "unexpected EOF in DocValue tag",
        })?;
        *pos += 1;

        match tag {
            TAG_NULL => Ok(DocValue::Null),
            TAG_FALSE => Ok(DocValue::Bool(false)),
            TAG_TRUE => Ok(DocValue::Bool(true)),
            TAG_INT => {
                let raw = read_slice(buf, pos, 8)?;
                Ok(DocValue::Int(i64::from_le_bytes(raw.try_into().unwrap())))
            }
            TAG_FLOAT => {
                let raw = read_slice(buf, pos, 8)?;
                Ok(DocValue::Float(f64::from_le_bytes(raw.try_into().unwrap())))
            }
            TAG_TEXT => {
                let len = read_varint(buf, pos)? as usize;
                let raw = read_slice(buf, pos, len)?;
                let s = std::str::from_utf8(raw)
                    .map_err(|_| DbError::CorruptWal {
                        offset: *pos as u64,
                        reason: "invalid UTF-8 in DocValue::Text",
                    })?
                    .to_string();
                Ok(DocValue::Text(s))
            }
            TAG_BYTES => {
                let len = read_varint(buf, pos)? as usize;
                let raw = read_slice(buf, pos, len)?;
                Ok(DocValue::Bytes(raw.to_vec()))
            }
            TAG_ARRAY => {
                let len = read_varint(buf, pos)? as usize;
                let mut items = Vec::with_capacity(len.min(1024));
                for _ in 0..len {
                    items.push(Self::decode_at(buf, pos)?);
                }
                Ok(DocValue::Array(items))
            }
            TAG_MAP => {
                let len = read_varint(buf, pos)? as usize;
                let mut map = BTreeMap::new();
                for _ in 0..len {
                    let klen = read_varint(buf, pos)? as usize;
                    let kraw = read_slice(buf, pos, klen)?;
                    let k = std::str::from_utf8(kraw)
                        .map_err(|_| DbError::CorruptWal {
                            offset: *pos as u64,
                            reason: "invalid UTF-8 in DocValue::Map key",
                        })?
                        .to_string();
                    let v = Self::decode_at(buf, pos)?;
                    map.insert(k, v);
                }
                Ok(DocValue::Map(map))
            }
            _ => Err(DbError::CorruptWal {
                offset: (*pos - 1) as u64,
                reason: "unknown DocValue type tag",
            }),
        }
    }

    /// Extracts a field from a `DocValue::Map` (supports dot paths like `"user.tier"`).
    pub fn get_field(&self, path: &str) -> Option<&DocValue> {
        let mut curr = self;
        for part in path.split('.') {
            match curr {
                DocValue::Map(m) => curr = m.get(part)?,
                _ => return None,
            }
        }
        Some(curr)
    }

    /// Encodes scalar values into a **lexicographically sortable** index key segment.
    /// Negative and positive `i64`s sort strictly in numeric order!
    pub fn encode_sort_key(&self) -> Option<Vec<u8>> {
        match self {
            DocValue::Null => Some(vec![0x00]),
            DocValue::Bool(false) => Some(vec![0x01, 0x00]),
            DocValue::Bool(true) => Some(vec![0x01, 0x01]),
            DocValue::Int(v) => {
                // Flip sign bit so signed i64 sorts lexicographically as big-endian u64.
                let ordered = (*v as u64) ^ (1u64 << 63);
                let mut out = Vec::with_capacity(9);
                out.push(0x02);
                out.extend_from_slice(&ordered.to_be_bytes());
                Some(out)
            }
            DocValue::Text(s) => {
                let mut out = Vec::with_capacity(2 + s.len());
                out.push(0x03);
                // Escape null bytes for unambiguous composite index boundaries.
                for &b in s.as_bytes() {
                    if b == 0 {
                        out.push(0x00);
                        out.push(0x01);
                    } else {
                        out.push(b);
                    }
                }
                out.push(0x00);
                out.push(0x00);
                Some(out)
            }
            _ => None,
        }
    }

    /// Parses a JSON string into `DocValue` (zero external dependencies).
    pub fn from_json_str(input: &str) -> Result<Self> {
        let mut p = JsonParser {
            bytes: input.as_bytes(),
            pos: 0,
        };
        p.skip_ws();
        let v = p.parse_value()?;
        p.skip_ws();
        if p.pos != p.bytes.len() {
            return Err(DbError::CorruptWal {
                offset: p.pos as u64,
                reason: "trailing characters after JSON value",
            });
        }
        Ok(v)
    }

    /// Formats `DocValue` as compact JSON.
    pub fn to_json_string(&self) -> String {
        let mut out = String::new();
        self.write_json(&mut out);
        out
    }

    fn write_json(&self, out: &mut String) {
        match self {
            DocValue::Null => out.push_str("null"),
            DocValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            DocValue::Int(i) => out.push_str(&i.to_string()),
            DocValue::Float(f) => {
                if f.is_finite() {
                    out.push_str(&f.to_string());
                } else {
                    out.push_str("null");
                }
            }
            DocValue::Text(s) => write_json_str(s, out),
            DocValue::Bytes(b) => {
                out.push('"');
                for byte in b {
                    out.push_str(&format!("{byte:02x}"));
                }
                out.push('"');
            }
            DocValue::Array(arr) => {
                out.push('[');
                for (i, item) in arr.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write_json(out);
                }
                out.push(']');
            }
            DocValue::Map(map) => {
                out.push('{');
                for (i, (k, v)) in map.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_json_str(k, out);
                    out.push(':');
                    v.write_json(out);
                }
                out.push('}');
            }
        }
    }
}

fn write_json_str(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

fn read_slice<'a>(buf: &'a [u8], pos: &mut usize, len: usize) -> Result<&'a [u8]> {
    if *pos + len > buf.len() {
        return Err(DbError::CorruptWal {
            offset: *pos as u64,
            reason: "unexpected EOF in DocValue payload",
        });
    }
    let slice = &buf[*pos..*pos + len];
    *pos += len;
    Ok(slice)
}

fn write_varint(mut v: u64, out: &mut Vec<u8>) {
    while v >= 0x80 {
        out.push(((v as u8) & 0x7F) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn read_varint(buf: &[u8], pos: &mut usize) -> Result<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    loop {
        let b = *buf.get(*pos).ok_or(DbError::CorruptWal {
            offset: *pos as u64,
            reason: "unexpected EOF in varint",
        })?;
        *pos += 1;
        val |= ((b & 0x7F) as u64) << shift;
        if b & 0x80 == 0 {
            return Ok(val);
        }
        shift += 7;
        if shift >= 64 {
            return Err(DbError::CorruptWal {
                offset: *pos as u64,
                reason: "varint overflow",
            });
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<DocValue> {
        self.skip_ws();
        match self.peek() {
            Some(b'n') => self.parse_lit(b"null", DocValue::Null),
            Some(b't') => self.parse_lit(b"true", DocValue::Bool(true)),
            Some(b'f') => self.parse_lit(b"false", DocValue::Bool(false)),
            Some(b'"') => Ok(DocValue::Text(self.parse_string()?)),
            Some(b'[') => self.parse_array(),
            Some(b'{') => self.parse_object(),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            _ => Err(DbError::CorruptWal {
                offset: self.pos as u64,
                reason: "invalid JSON token",
            }),
        }
    }

    fn parse_lit(&mut self, lit: &[u8], val: DocValue) -> Result<DocValue> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(DbError::CorruptWal {
                offset: self.pos as u64,
                reason: "invalid JSON literal",
            })
        }
    }

    fn parse_string(&mut self) -> Result<String> {
        self.pos += 1; // skip '"'
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'"' {
                return Ok(out);
            }
            if b == b'\\' {
                let esc = *self.bytes.get(self.pos).ok_or(DbError::CorruptWal {
                    offset: self.pos as u64,
                    reason: "unterminated JSON escape",
                })?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    _ => {
                        return Err(DbError::CorruptWal {
                            offset: self.pos as u64,
                            reason: "unsupported JSON escape sequence",
                        })
                    }
                }
            } else if b < 0x80 {
                out.push(b as char);
            } else {
                // Decode multi-byte UTF-8 sequence cleanly.
                let start = self.pos - 1;
                let rest = std::str::from_utf8(&self.bytes[start..]).map_err(|_| DbError::CorruptWal {
                    offset: start as u64,
                    reason: "invalid UTF-8 in JSON string",
                })?;
                let ch = rest.chars().next().unwrap();
                out.push(ch);
                self.pos = start + ch.len_utf8();
            }
        }
        Err(DbError::CorruptWal {
            offset: self.pos as u64,
            reason: "unterminated JSON string",
        })
    }

    fn parse_number(&mut self) -> Result<DocValue> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let mut is_float = false;
        while let Some(b) = self.peek() {
            match b {
                b'0'..=b'9' => self.pos += 1,
                b'.' | b'e' | b'E' | b'+' | b'-' if self.pos > start => {
                    is_float = true;
                    self.pos += 1;
                }
                _ => break,
            }
        }
        let num_str = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| DbError::CorruptWal {
            offset: start as u64,
            reason: "invalid UTF-8 number",
        })?;
        if is_float {
            let f: f64 = num_str.parse().map_err(|_| DbError::CorruptWal {
                offset: start as u64,
                reason: "invalid JSON float",
            })?;
            Ok(DocValue::Float(f))
        } else {
            let i: i64 = num_str.parse().map_err(|_| DbError::CorruptWal {
                offset: start as u64,
                reason: "invalid JSON integer",
            })?;
            Ok(DocValue::Int(i))
        }
    }

    fn parse_array(&mut self) -> Result<DocValue> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(DocValue::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(DocValue::Array(items));
                }
                _ => {
                    return Err(DbError::CorruptWal {
                        offset: self.pos as u64,
                        reason: "expected ',' or ']' in JSON array",
                    })
                }
            }
        }
    }

    fn parse_object(&mut self) -> Result<DocValue> {
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(DocValue::Map(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(DbError::CorruptWal {
                    offset: self.pos as u64,
                    reason: "expected string key in JSON object",
                });
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(DbError::CorruptWal {
                    offset: self.pos as u64,
                    reason: "expected ':' after JSON key",
                });
            }
            self.pos += 1;
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(DocValue::Map(map));
                }
                _ => {
                    return Err(DbError::CorruptWal {
                        offset: self.pos as u64,
                        reason: "expected ',' or '}' in JSON object",
                    })
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn docvalue_roundtrip_json_and_binary() {
        let json = r#"{"user":{"age":29,"plan":"enterprise"},"tags":["fast","acid"],"active":true}"#;
        let doc = DocValue::from_json_str(json).unwrap();
        let bytes = doc.encode();
        let decoded = DocValue::decode(&bytes).unwrap();
        assert_eq!(doc, decoded);
        assert_eq!(
            decoded.get_field("user.plan"),
            Some(&DocValue::Text("enterprise".to_string()))
        );
        // Binary encoding is more compact than raw JSON!
        assert!(bytes.len() < json.len());
    }

    #[test]
    fn sort_key_orders_signed_integers_correctly() {
        let neg = DocValue::Int(-100).encode_sort_key().unwrap();
        let zero = DocValue::Int(0).encode_sort_key().unwrap();
        let pos = DocValue::Int(42).encode_sort_key().unwrap();
        assert!(neg < zero);
        assert!(zero < pos);
    }
}
