//! Pure-Rust constant-time cryptography primitives (zero external dependencies):
//! - SHA-256 (FIPS 180-4) for tamper-evident audit hash chaining & credential hashing
//! - ChaCha20-Poly1305 AEAD (RFC 8439) for authenticated encryption-at-rest
//! - Constant-time byte comparison to prevent timing side-channels

use crate::error::{DbError, Result};

/// Constant-time equality check (prevents timing attacks on tokens & Poly1305 MACs).
#[inline]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

// -----------------------------------------------------------------------------
// SHA-256 (FIPS 180-4)
// -----------------------------------------------------------------------------

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let (blocks, _) = padded.as_chunks::<64>();
    for block in blocks {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(block[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn sha256_hex(data: &[u8]) -> String {
    let digest = sha256(data);
    let mut s = String::with_capacity(64);
    for b in digest {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

// -----------------------------------------------------------------------------
// ChaCha20-Poly1305 AEAD (RFC 8439)
// -----------------------------------------------------------------------------

#[inline]
fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(16);

    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(12);

    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(8);

    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(7);
}

fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut state = [0u32; 16];
    state[0] = 0x6170_7865;
    state[1] = 0x3320_646e;
    state[2] = 0x7962_2d32;
    state[3] = 0x6b20_6574;

    for i in 0..8 {
        state[4 + i] = u32::from_le_bytes(key[i * 4..i * 4 + 4].try_into().unwrap());
    }
    state[12] = counter;
    state[13] = u32::from_le_bytes(nonce[0..4].try_into().unwrap());
    state[14] = u32::from_le_bytes(nonce[4..8].try_into().unwrap());
    state[15] = u32::from_le_bytes(nonce[8..12].try_into().unwrap());

    let mut working = state;
    for _ in 0..10 {
        quarter_round(&mut working, 0, 4, 8, 12);
        quarter_round(&mut working, 1, 5, 9, 13);
        quarter_round(&mut working, 2, 6, 10, 14);
        quarter_round(&mut working, 3, 7, 11, 15);
        quarter_round(&mut working, 0, 5, 10, 15);
        quarter_round(&mut working, 1, 6, 11, 12);
        quarter_round(&mut working, 2, 7, 8, 13);
        quarter_round(&mut working, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for i in 0..16 {
        let word = working[i].wrapping_add(state[i]);
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

fn chacha20_xor(key: &[u8; 32], init_counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
    let mut counter = init_counter;
    for chunk in data.chunks_mut(64) {
        let block = chacha20_block(key, counter, nonce);
        for (dst, &ks) in chunk.iter_mut().zip(block.iter()) {
            *dst ^= ks;
        }
        counter = counter.wrapping_add(1);
    }
}

/// Poly1305 one-time MAC using 32-bit-limb-friendly u128 arithmetic mod (2^130 - 5).
fn poly1305_mac(one_time_key: &[u8; 32], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let mut r_bytes = [0u8; 16];
    r_bytes.copy_from_slice(&one_time_key[0..16]);
    // Clamp r per RFC 8439 Section 2.5
    r_bytes[3] &= 15;
    r_bytes[7] &= 15;
    r_bytes[11] &= 15;
    r_bytes[15] &= 15;
    r_bytes[4] &= 252;
    r_bytes[8] &= 252;
    r_bytes[12] &= 252;

    let r0 = u64::from_le_bytes(r_bytes[0..8].try_into().unwrap()) as u128;
    let r1 = u64::from_le_bytes(r_bytes[8..16].try_into().unwrap()) as u128;
    // Split r into 26-bit limbs? Using 5 x 26-bit limbs prevents u128 overflow cleanly!
    let r = [
        (r0 & 0x3ff_ffff) as u64,
        ((r0 >> 26) & 0x3ff_ffff) as u64,
        (((r0 >> 52) | (r1 << 12)) & 0x3ff_ffff) as u64,
        ((r1 >> 14) & 0x3ff_ffff) as u64,
        ((r1 >> 40) & 0x3ff_ffff) as u64,
    ];
    let s1 = r[1] * 5;
    let s2 = r[2] * 5;
    let s3 = r[3] * 5;
    let s4 = r[4] * 5;

    let mut h = [0u64; 5];

    let mut feed_blocks = |input: &[u8], pad16: bool| {
        let mut offset = 0usize;
        while offset < input.len() {
            let mut block = [0u8; 17];
            let take = (input.len() - offset).min(16);
            block[..take].copy_from_slice(&input[offset..offset + take]);
            if take < 16 && !pad16 {
                block[take] = 1;
            } else {
                // AEAD pad16: zero-pad to 16 bytes, then append 2^128 bit.
                block[16] = 1;
            }
            offset += take;
            let lo = u64::from_le_bytes(block[0..8].try_into().unwrap());
            let hi = u64::from_le_bytes(block[8..16].try_into().unwrap());
            let top = block[16] as u64;

            h[0] += lo & 0x3ff_ffff;
            h[1] += (lo >> 26) & 0x3ff_ffff;
            h[2] += ((lo >> 52) | (hi << 12)) & 0x3ff_ffff;
            h[3] += (hi >> 14) & 0x3ff_ffff;
            h[4] += (hi >> 40) | (top << 24);

            // Multiply h * r mod (2^130 - 5) in u128
            let d0 = (h[0] as u128 * r[0] as u128)
                + (h[1] as u128 * s4 as u128)
                + (h[2] as u128 * s3 as u128)
                + (h[3] as u128 * s2 as u128)
                + (h[4] as u128 * s1 as u128);
            let d1 = (h[0] as u128 * r[1] as u128)
                + (h[1] as u128 * r[0] as u128)
                + (h[2] as u128 * s4 as u128)
                + (h[3] as u128 * s3 as u128)
                + (h[4] as u128 * s2 as u128);
            let d2 = (h[0] as u128 * r[2] as u128)
                + (h[1] as u128 * r[1] as u128)
                + (h[2] as u128 * r[0] as u128)
                + (h[3] as u128 * s4 as u128)
                + (h[4] as u128 * s3 as u128);
            let d3 = (h[0] as u128 * r[3] as u128)
                + (h[1] as u128 * r[2] as u128)
                + (h[2] as u128 * r[1] as u128)
                + (h[3] as u128 * r[0] as u128)
                + (h[4] as u128 * s4 as u128);
            let d4 = (h[0] as u128 * r[4] as u128)
                + (h[1] as u128 * r[3] as u128)
                + (h[2] as u128 * r[2] as u128)
                + (h[3] as u128 * r[1] as u128)
                + (h[4] as u128 * r[0] as u128);

            let mut c = (d0 >> 26) as u64;
            h[0] = (d0 as u64) & 0x3ff_ffff;
            let d1 = d1 + c as u128;
            c = (d1 >> 26) as u64;
            h[1] = (d1 as u64) & 0x3ff_ffff;
            let d2 = d2 + c as u128;
            c = (d2 >> 26) as u64;
            h[2] = (d2 as u64) & 0x3ff_ffff;
            let d3 = d3 + c as u128;
            c = (d3 >> 26) as u64;
            h[3] = (d3 as u64) & 0x3ff_ffff;
            let d4 = d4 + c as u128;
            c = (d4 >> 26) as u64;
            h[4] = (d4 as u64) & 0x3ff_ffff;
            h[0] += c * 5;
            c = h[0] >> 26;
            h[0] &= 0x3ff_ffff;
            h[1] += c;
        }
    };

    feed_blocks(aad, true);
    feed_blocks(ciphertext, true);

    let mut len_block = [0u8; 16];
    len_block[0..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    len_block[8..16].copy_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    feed_blocks(&len_block, false);

    // Final carry propagation + conditional subtract (2^130 - 5)
    let mut c = h[1] >> 26;
    h[1] &= 0x3ff_ffff;
    h[2] += c;
    c = h[2] >> 26;
    h[2] &= 0x3ff_ffff;
    h[3] += c;
    c = h[3] >> 26;
    h[3] &= 0x3ff_ffff;
    h[4] += c;
    c = h[4] >> 26;
    h[4] &= 0x3ff_ffff;
    h[0] += c * 5;
    c = h[0] >> 26;
    h[0] &= 0x3ff_ffff;
    h[1] += c;

    let mut g = [0u64; 5];
    g[0] = h[0].wrapping_add(5);
    c = g[0] >> 26;
    g[0] &= 0x3ff_ffff;
    g[1] = h[1].wrapping_add(c);
    c = g[1] >> 26;
    g[1] &= 0x3ff_ffff;
    g[2] = h[2].wrapping_add(c);
    c = g[2] >> 26;
    g[2] &= 0x3ff_ffff;
    g[3] = h[3].wrapping_add(c);
    c = g[3] >> 26;
    g[3] &= 0x3ff_ffff;
    g[4] = h[4].wrapping_add(c).wrapping_sub(1 << 26);

    let mask = (g[4] >> 63).wrapping_sub(1); // all 1s if h >= p, else 0
    for i in 0..5 {
        h[i] = (h[i] & !mask) | (g[i] & mask);
    }

    let f0 = h[0] | (h[1] << 26) | (h[2] << 52);
    let f1 = (h[2] >> 12) | (h[3] << 14) | (h[4] << 40);

    let s_lo = u64::from_le_bytes(one_time_key[16..24].try_into().unwrap());
    let s_hi = u64::from_le_bytes(one_time_key[24..32].try_into().unwrap());

    let res_lo = (f0 as u128) + (s_lo as u128);
    let res_hi = (f1 as u128) + (s_hi as u128) + (res_lo >> 64);

    let mut tag = [0u8; 16];
    tag[0..8].copy_from_slice(&(res_lo as u64).to_le_bytes());
    tag[8..16].copy_from_slice(&(res_hi as u64).to_le_bytes());
    tag
}

/// Encrypts `plaintext` in-place and returns the 16-byte Poly1305 authentication tag.
pub fn chacha20_poly1305_encrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
) -> [u8; 16] {
    let otk_block = chacha20_block(key, 0, nonce);
    let otk: &[u8; 32] = otk_block[0..32].try_into().unwrap();
    chacha20_xor(key, 1, nonce, buf);
    poly1305_mac(otk, aad, buf)
}

/// Verifies the 16-byte Poly1305 tag in constant time and decrypts `buf` in-place.
pub fn chacha20_poly1305_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8; 16],
) -> Result<()> {
    let otk_block = chacha20_block(key, 0, nonce);
    let otk: &[u8; 32] = otk_block[0..32].try_into().unwrap();
    let computed = poly1305_mac(otk, aad, buf);
    if !constant_time_eq(&computed, tag) {
        return Err(DbError::CorruptPage {
            page_id: 0,
            expected_crc: u32::from_le_bytes(tag[0..4].try_into().unwrap()),
            actual_crc: u32::from_le_bytes(computed[0..4].try_into().unwrap()),
        });
    }
    chacha20_xor(key, 1, nonce, buf);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_fips_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn chacha20_poly1305_matches_rfc8439_section_2_8_2() {
        // Official RFC 8439 Section 2.8.2 test vector
        let key: [u8; 32] = [
            0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d,
            0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b,
            0x9c, 0x9d, 0x9e, 0x9f,
        ];
        let nonce: [u8; 12] = [
            0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
        ];
        let aad: [u8; 12] = [
            0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
        ];
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let expected_ct: [u8; 114] = [
            0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb, 0x7b, 0x86, 0xaf, 0xbc, 0x53, 0xef,
            0x7e, 0xc2, 0xa4, 0xad, 0xed, 0x51, 0x29, 0x6e, 0x08, 0xfe, 0xa9, 0xe2, 0xb5, 0xa7,
            0x36, 0xee, 0x62, 0xd6, 0x3d, 0xbe, 0xa4, 0x5e, 0x8c, 0xa9, 0x67, 0x12, 0x82, 0xfa,
            0xfb, 0x69, 0xda, 0x92, 0x72, 0x8b, 0x1a, 0x71, 0xde, 0x0a, 0x9e, 0x06, 0x0b, 0x29,
            0x05, 0xd6, 0xa5, 0xb6, 0x7e, 0xcd, 0x3b, 0x36, 0x92, 0xdd, 0xbd, 0x7f, 0x2d, 0x77,
            0x8b, 0x8c, 0x98, 0x03, 0xae, 0xe3, 0x28, 0x09, 0x1b, 0x58, 0xfa, 0xb3, 0x24, 0xe4,
            0xfa, 0xd6, 0x75, 0x94, 0x55, 0x85, 0x80, 0x8b, 0x48, 0x31, 0xd7, 0xbc, 0x3f, 0xf4,
            0xde, 0xf0, 0x8e, 0x4b, 0x7a, 0x9d, 0xe5, 0x76, 0xd2, 0x65, 0x86, 0xce, 0xc6, 0x4b,
            0x61, 0x16,
        ];
        let expected_tag: [u8; 16] = [
            0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60,
            0x06, 0x91,
        ];

        let mut buf = pt.to_vec();
        let tag = chacha20_poly1305_encrypt(&key, &nonce, &aad, &mut buf);
        assert_eq!(buf.as_slice(), expected_ct.as_slice());
        assert_eq!(tag, expected_tag);

        chacha20_poly1305_decrypt(&key, &nonce, &aad, &mut buf, &tag).unwrap();
        assert_eq!(buf.as_slice(), pt.as_slice());

        // Tamper detection
        let mut tampered = expected_ct;
        tampered[10] ^= 0x01;
        assert!(chacha20_poly1305_decrypt(&key, &nonce, &aad, &mut tampered, &tag).is_err());
    }
}
