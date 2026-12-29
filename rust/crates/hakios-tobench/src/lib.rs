//! HackiOS `RWF1` benchmark output archiver core (hacki-oss-distributions).
//!
//! Computes deterministic FNV-1a file fingerprints and formats `RWF1` headers
//! for both `#![no_std]` libmini firmware builds and native host utilities.

#![cfg_attr(not(feature = "std"), no_std)]

use core::ffi::c_int;
use core::slice;

#[cfg(not(feature = "std"))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}

pub const RWF1_MAGIC: [u8; 4] = *b"RWF1";

/// Computes non-zero FNV-1a-64 fingerprint across path + `(size, mtime_sec, mtime_nsec)`.
#[must_use]
pub fn fingerprint(path: &[u8], size: u64, mtime_sec: i64, mtime_nsec: i64) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in path {
        h = (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3);
    }
    for word in [size, mtime_sec as u64, mtime_nsec as u64] {
        for b in word.to_le_bytes() {
            h = (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    h | 1
}

/// Encodes the 16-byte `RWF1` record header: `"RWF1"` + `u32 name_len` + `u64 file_size`.
#[must_use]
pub fn encode_header(name_len: u32, file_size: u64) -> [u8; 16] {
    let mut head = [0u8; 16];
    head[0..4].copy_from_slice(&RWF1_MAGIC);
    head[4..8].copy_from_slice(&name_len.to_le_bytes());
    head[8..16].copy_from_slice(&file_size.to_le_bytes());
    head
}

/// Returns true when a filename is a temporary staging file that `--watch` skips.
#[must_use]
pub fn is_tmp_file(name: &[u8]) -> bool {
    name.len() > 4 && name.ends_with(b".tmp")
}

/// C-ABI `RWF1` header writer.
/// # Safety
/// `out16` must point to 16 writable bytes when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hakios_rwf1_header(name_len: u32, file_size: u64, out16: *mut u8) -> c_int {
    if out16.is_null() {
        return -1;
    }
    let out = unsafe { slice::from_raw_parts_mut(out16, 16) };
    out.copy_from_slice(&encode_header(name_len, file_size));
    0
}

/// C-ABI FNV-1a-64 `(path, size, mtime)` fingerprint helper.
/// # Safety
/// `path` must point to `path_len` readable bytes when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hakios_tobench_fingerprint(
    path: *const u8,
    path_len: usize,
    size: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
) -> u64 {
    let bytes = if path.is_null() || path_len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(path, path_len) }
    };
    fingerprint(bytes, size, mtime_sec, mtime_nsec)
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;

    #[test]
    fn encodes_rwf1_header() {
        let h = encode_header(12, 4096);
        assert_eq!(&h[0..4], b"RWF1");
        assert_eq!(u32::from_le_bytes(h[4..8].try_into().unwrap()), 12);
        assert_eq!(u64::from_le_bytes(h[8..16].try_into().unwrap()), 4096);
    }

    #[test]
    fn fingerprint_distinguishes_mtime_and_size() {
        let f1 = fingerprint(b"/tmp/shader.metallib", 100, 10, 0);
        let f2 = fingerprint(b"/tmp/shader.metallib", 101, 10, 0);
        let f3 = fingerprint(b"/tmp/shader.metallib", 100, 10, 1);
        assert_ne!(f1, 0);
        assert_ne!(f1, f2);
        assert_ne!(f1, f3);
        assert!(is_tmp_file(b"cache.bin.tmp"));
        assert!(!is_tmp_file(b".tmp"));
    }
}
