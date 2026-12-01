use std::fmt;
use std::io;

/// Unified error type for LiteCore storage engine.
#[derive(Debug)]
pub enum DbError {
    Io(io::Error),
    CorruptPage { page_id: u64, expected_crc: u32, actual_crc: u32 },
    CorruptWal { offset: u64, reason: &'static str },
    OutOfMemoryBudget { capacity_frames: usize },
    KeyTooLarge { len: usize, max: usize },
    ValueTooLarge { len: usize, max: usize },
    PageFull { page_id: u64 },
    InvalidSlot { page_id: u64, slot_id: u16 },
    FaultInjected(&'static str),
    SerializationConflict { key_len: usize },
    TxNotActive { tx_id: u64 },
    UndoHistoryEvicted,
}

impl fmt::Display for DbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DbError::Io(e) => write!(f, "I/O error: {e}"),
            DbError::CorruptPage { page_id, expected_crc, actual_crc } => write!(
                f,
                "corrupt page {page_id}: expected CRC32C 0x{expected_crc:08x}, got 0x{actual_crc:08x}"
            ),
            DbError::CorruptWal { offset, reason } => {
                write!(f, "corrupt WAL at byte offset {offset}: {reason}")
            }
            DbError::OutOfMemoryBudget { capacity_frames } => write!(
                f,
                "buffer pool exhausted: all {capacity_frames} frames are currently pinned"
            ),
            DbError::KeyTooLarge { len, max } => {
                write!(f, "key length {len} exceeds max {max} bytes")
            }
            DbError::ValueTooLarge { len, max } => {
                write!(f, "value length {len} exceeds max {max} bytes")
            }
            DbError::PageFull { page_id } => write!(f, "page {page_id} has insufficient free space"),
            DbError::InvalidSlot { page_id, slot_id } => {
                write!(f, "invalid slot {slot_id} on page {page_id}")
            }
            DbError::FaultInjected(msg) => write!(f, "simulated fault injected: {msg}"),
            DbError::SerializationConflict { key_len } => {
                write!(f, "write-write serialization conflict on {key_len}-byte key")
            }
            DbError::TxNotActive { tx_id } => write!(f, "transaction {tx_id} is not active"),
            DbError::UndoHistoryEvicted => {
                write!(f, "requested historical MVCC version was overwritten in ring buffer")
            }
        }
    }
}

impl std::error::Error for DbError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            DbError::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for DbError {
    fn from(value: io::Error) -> Self {
        DbError::Io(value)
    }
}

pub type Result<T> = std::result::Result<T, DbError>;
