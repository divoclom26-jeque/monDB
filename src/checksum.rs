//! Pure-Rust CRC32C (Castagnoli) checksum implementation.
//! Used to detect silent disk corruption (bit-rot) in 4KB pages and WAL frames.

const CRC32C_POLY_REFLECTED: u32 = 0x82F6_3B78;

const fn build_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ CRC32C_POLY_REFLECTED;
            } else {
                crc >>= 1;
            }
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

static CRC32C_TABLE: [u32; 256] = build_table();

/// Computes the CRC32C (Castagnoli) checksum for a byte slice.
pub fn crc32c(data: &[u8]) -> u32 {
    crc32c_append(0, data)
}

/// Extends an existing CRC32C checksum with additional bytes.
pub fn crc32c_append(init: u32, data: &[u8]) -> u32 {
    let mut crc = !init;
    for &byte in data {
        let idx = ((crc ^ byte as u32) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32C_TABLE[idx];
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32c_known_vectors() {
        assert_eq!(crc32c(b""), 0x0000_0000);
        // Standard RFC 3720 / Castagnoli check value for "123456789"
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
    }

    #[test]
    fn crc32c_incremental_matches_oneshot() {
        let full = crc32c(b"litecore-enterprise-db");
        let part1 = crc32c(b"litecore-");
        let combined = crc32c_append(part1, b"enterprise-db");
        assert_eq!(full, combined);
    }
}
