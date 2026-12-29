//! HackiOS /private/var persistence engine (hacki-oss-distributions).
//!
//! Provides slicing-by-8 IEEE CRC-32 checksums, `RDWVAR` slot header encoding
//! and verification, 4 KiB block-diff acceleration, and `var_store_skip` glob
//! matching in both `std` hosts/tests and `#![no_std]` libmini static binaries.

#![cfg_attr(not(feature = "std"), no_std)]

use core::ffi::c_int;
use core::slice;

#[cfg(not(feature = "std"))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}

pub const HEAD_MAGIC: [u8; 8] = *b"RDWVAR\0\0";
pub const HEAD_VERSION: u32 = 1;
pub const HEAD_SIZE: usize = 48;

const fn build_crc32_tables() -> [[u32; 256]; 8] {
    let mut t = [[0u32; 256]; 8];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if (c & 1) != 0 {
                (c >> 1) ^ 0xedb8_8320
            } else {
                c >> 1
            };
            k += 1;
        }
        t[0][i] = c;
        i += 1;
    }
    let mut row = 1usize;
    while row < 8 {
        let mut j = 0usize;
        while j < 256 {
            let prev = t[row - 1][j];
            t[row][j] = (prev >> 8) ^ t[0][(prev & 0xff) as usize];
            j += 1;
        }
        row += 1;
    }
    t
}

static CRC_TABLES: [[u32; 256]; 8] = build_crc32_tables();

/// Computes streaming IEEE CRC-32 (`0xedb88320`) using slicing-by-8 throughput.
#[must_use]
pub fn crc32_update(mut crc: u32, mut data: &[u8]) -> u32 {
    while data.len() >= 8 {
        let lo = u32::from_le_bytes([data[0], data[1], data[2], data[3]]) ^ crc;
        let hi = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
        crc = CRC_TABLES[7][(lo & 0xff) as usize]
            ^ CRC_TABLES[6][((lo >> 8) & 0xff) as usize]
            ^ CRC_TABLES[5][((lo >> 16) & 0xff) as usize]
            ^ CRC_TABLES[4][((lo >> 24) & 0xff) as usize]
            ^ CRC_TABLES[3][(hi & 0xff) as usize]
            ^ CRC_TABLES[2][((hi >> 8) & 0xff) as usize]
            ^ CRC_TABLES[1][((hi >> 16) & 0xff) as usize]
            ^ CRC_TABLES[0][((hi >> 24) & 0xff) as usize];
        data = &data[8..];
    }
    for &b in data {
        crc = CRC_TABLES[0][((crc ^ (b as u32)) & 0xff) as usize] ^ (crc >> 8);
    }
    crc
}

/// Computes complete finalized IEEE CRC-32 (`init = 0xffffffff`, XOR out).
#[must_use]
pub fn crc32_ieee(data: &[u8]) -> u32 {
    crc32_update(0xffff_ffff, data) ^ 0xffff_ffff
}

/// Checks whether two byte slices differ using word-sized comparisons.
#[must_use]
pub fn blocks_differ(a: &[u8], b: &[u8]) -> bool {
    a != b
}

/// Iterative glob matcher supporting `*` (spanning `/`) and `[A-B]` byte ranges,
/// equivalent to `var_store.c`'s `glob_n()` without stack recursion.
#[must_use]
pub fn glob_match(pattern: &[u8], text: &[u8]) -> bool {
    let mut pi = 0usize;
    let mut ti = 0usize;
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < text.len() {
        if pi < pattern.len() && pattern[pi] == b'*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
            continue;
        }
        if pi + 4 < pattern.len() && pattern[pi] == b'[' && pattern[pi + 2] == b'-' && pattern[pi + 4] == b']' {
            let lo = pattern[pi + 1];
            let hi = pattern[pi + 3];
            if text[ti] >= lo && text[ti] <= hi {
                pi += 5;
                ti += 1;
                continue;
            }
        } else if pi < pattern.len() && pattern[pi] == text[ti] {
            pi += 1;
            ti += 1;
            continue;
        }
        if let Some(sp) = star_pi {
            star_ti += 1;
            ti = star_ti;
            pi = sp + 1;
        } else {
            return false;
        }
    }
    while pi < pattern.len() && pattern[pi] == b'*' {
        pi += 1;
    }
    pi == pattern.len()
}

/// Computes `head_crc` over a 48-byte serialized `struct head` with its trailing
/// 4-byte `head_crc` field zeroed, matching `var_store.c:head_checksum()`.
#[must_use]
pub fn compute_head_crc(raw48: &[u8; HEAD_SIZE]) -> u32 {
    let mut copy = *raw48;
    copy[44..48].fill(0);
    crc32_ieee(&copy)
}

/// Validates magic, version, and header CRC of a 48-byte `RDWVAR` slot header.
#[must_use]
pub fn validate_head(raw48: &[u8; HEAD_SIZE]) -> bool {
    if raw48[0..8] != HEAD_MAGIC {
        return false;
    }
    let version = u32::from_le_bytes([raw48[8], raw48[9], raw48[10], raw48[11]]);
    if version != HEAD_VERSION {
        return false;
    }
    let stored = u32::from_le_bytes([raw48[44], raw48[45], raw48[46], raw48[47]]);
    compute_head_crc(raw48) == stored
}

/// C-ABI fast slicing-by-8 CRC-32 update (`c` starts at `0xffffffff` and caller XORs `0xffffffff` on finalize).
/// # Safety
/// `ptr` must be valid for `len` readable bytes when non-null and `len > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hakios_crc32_fast(crc: u32, ptr: *const u8, len: usize) -> u32 {
    if ptr.is_null() || len == 0 {
        return crc;
    }
    let data = unsafe { slice::from_raw_parts(ptr, len) };
    crc32_update(crc, data)
}

/// C-ABI glob matching for `var_store_skip` patterns.
/// # Safety
/// `pattern`/`text` must be readable for their respective byte lengths when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hakios_varstore_glob(
    pattern: *const u8,
    pattern_len: usize,
    text: *const u8,
    text_len: usize,
) -> c_int {
    let pat = if pattern.is_null() || pattern_len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(pattern, pattern_len) }
    };
    let txt = if text.is_null() || text_len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(text, text_len) }
    };
    c_int::from(glob_match(pat, txt))
}

/// C-ABI slot header CRC calculation matching `struct head` (48 bytes).
/// # Safety
/// `head` must point to `HEAD_SIZE` readable bytes when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hakios_varstore_head_crc(head: *const u8, len: usize) -> u32 {
    if head.is_null() || len != HEAD_SIZE {
        return 0;
    }
    let raw = unsafe { &*(head.cast::<[u8; HEAD_SIZE]>()) };
    compute_head_crc(raw)
}

/// C-ABI block comparison returning 1 if blocks differ, 0 if identical.
/// # Safety
/// `a` and `b` must each be readable for `len` bytes when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hakios_blocks_differ(a: *const u8, b: *const u8, len: usize) -> c_int {
    if a.is_null() || b.is_null() || len == 0 {
        return 1;
    }
    let sa = unsafe { slice::from_raw_parts(a, len) };
    let sb = unsafe { slice::from_raw_parts(b, len) };
    c_int::from(blocks_differ(sa, sb))
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;

    #[test]
    fn crc32_standard_vector() {
        assert_eq!(crc32_ieee(b"123456789"), 0xcbf4_3926);
        // Test unaligned tails & multi-chunk slicing
        let buf: Vec<u8> = (0..1027).map(|i| ((i * 31) ^ (i >> 3)) as u8).collect();
        let incremental = crc32_update(crc32_update(0xffff_ffff, &buf[..17]), &buf[17..]) ^ 0xffff_ffff;
        assert_eq!(crc32_ieee(&buf), incremental);
    }

    #[test]
    fn header_checksum_roundtrip() {
        let mut h = [0u8; HEAD_SIZE];
        h[0..8].copy_from_slice(&HEAD_MAGIC);
        h[8..12].copy_from_slice(&HEAD_VERSION.to_le_bytes());
        h[16..24].copy_from_slice(&55u64.to_le_bytes());
        h[44..48].copy_from_slice(&999u32.to_le_bytes()); // garbage must be ignored when computing
        let crc = compute_head_crc(&h);
        h[44..48].copy_from_slice(&crc.to_le_bytes());
        assert!(validate_head(&h));
        h[20] ^= 1;
        assert!(!validate_head(&h));
    }

    #[test]
    fn glob_matches_patterns() {
        assert!(glob_match(b"mobile/Library/[A-M]*", b"mobile/Library/Caches/foo"));
        assert!(!glob_match(b"mobile/Library/[A-M]*", b"mobile/Library/Preferences/foo"));
        assert!(glob_match(b"*", b""));
        assert!(glob_match(b"foo/*/bar", b"foo/a/b/bar"));
    }
}
