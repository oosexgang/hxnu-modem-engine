//! HackiOS iOS userland cellular runtime core (hacki-oss-distributions).
//!
//! Reads live `kern.darwin.cellular_*` sysctls, translates them into
//! CoreTelephony / SpringBoard StatusKit snapshots, and enforces strict
//! arm64e ABI safety (value structs + plain integer/string C FFI only,
//! zero function pointers exchanged across Rust and Objective-C).

use core::ffi::{CStr, c_char, c_int, c_void};
use hakios_cell_core::RadioTech;

#[cfg(target_vendor = "apple")]
unsafe extern "C" {
    fn sysctlbyname(
        name: *const c_char,
        oldp: *mut c_void,
        oldlenp: *mut usize,
        newp: *const c_void,
        newlen: usize,
    ) -> c_int;
}

/// Pure data snapshot consumed by ObjC hooks in `libdarwin-cellular.dylib`.
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct CellularSnapshot {
    pub valid: u8,
    pub registered: u8,
    pub sim_ready: u8,
    pub airplane: u8,
    pub data_active: u8,
    pub bars: u8,
    pub radio: u8,
    pub _pad: u8,
    pub dbm: i32,
    pub mcc: u32,
    pub mnc: u32,
    pub mtu: u32,
    pub operator_name: [u8; 40],
    pub radio_badge: [u8; 16],
    pub ct_rat: [u8; 40],
    pub ip: [u8; 24],
    pub gateway: [u8; 24],
    pub dns: [u8; 48],
    pub imei: [u8; 24],
    pub iccid: [u8; 24],
    pub phone_number: [u8; 24],
}

impl Default for CellularSnapshot {
    fn default() -> Self {
        Self::zeroed()
    }
}

impl CellularSnapshot {
    #[must_use]
    pub const fn zeroed() -> Self {
        Self {
            valid: 0,
            registered: 0,
            sim_ready: 0,
            airplane: 0,
            data_active: 0,
            bars: 0,
            radio: 0,
            _pad: 0,
            dbm: 0,
            mcc: 0,
            mnc: 0,
            mtu: 0,
            operator_name: [0; 40],
            radio_badge: [0; 16],
            ct_rat: [0; 40],
            ip: [0; 24],
            gateway: [0; 24],
            dns: [0; 48],
            imei: [0; 24],
            iccid: [0; 24],
            phone_number: [0; 24],
        }
    }

    pub fn normalize_derived(&mut self) {
        self.bars = self.bars.min(4);
        let tech = RadioTech::from_raw(self.radio);
        copy_ascii(&mut self.radio_badge, tech.label());
        copy_ascii(&mut self.ct_rat, tech.core_telephony_rat());
        if self.registered != 0 && self.operator_name[0] == 0 {
            copy_ascii(&mut self.operator_name, "HackiOS");
        }
    }
}

fn copy_ascii(dst: &mut [u8], s: &str) {
    dst.fill(0);
    let b = s.as_bytes();
    let n = b.len().min(dst.len().saturating_sub(1));
    dst[..n].copy_from_slice(&b[..n]);
}

#[cfg(target_vendor = "apple")]
fn sysctl_i32(name: &CStr) -> Option<i32> {
    let mut val: i32 = 0;
    let mut sz = core::mem::size_of::<i32>();
    let rc = unsafe {
        sysctlbyname(
            name.as_ptr(),
            (&raw mut val).cast::<c_void>(),
            &raw mut sz,
            core::ptr::null(),
            0,
        )
    };
    (rc == 0 && sz == core::mem::size_of::<i32>()).then_some(val)
}

#[cfg(target_vendor = "apple")]
fn sysctl_str(name: &CStr, dst: &mut [u8]) {
    dst.fill(0);
    let mut sz = dst.len().saturating_sub(1);
    let rc = unsafe {
        sysctlbyname(
            name.as_ptr(),
            dst.as_mut_ptr().cast::<c_void>(),
            &raw mut sz,
            core::ptr::null(),
            0,
        )
    };
    if rc != 0 {
        dst.fill(0);
    } else if let Some(last) = dst.last_mut() {
        *last = 0;
    }
}

/// Reads current kernel cellular state cleanly into a `CellularSnapshot`.
#[must_use]
pub fn read_snapshot() -> CellularSnapshot {
    let mut s = CellularSnapshot::zeroed();
    #[cfg(target_vendor = "apple")]
    {
        let up = sysctl_i32(c"kern.darwin.cellular_up").unwrap_or(0);
        s.valid = u8::from(up != 0);
        s.registered = u8::from(sysctl_i32(c"kern.darwin.cellular_registered").unwrap_or(0) != 0);
        let sim_default = i32::from(s.registered != 0);
        s.sim_ready = u8::from(sysctl_i32(c"kern.darwin.cellular_sim").unwrap_or(sim_default) != 0);
        s.airplane = u8::from(sysctl_i32(c"kern.darwin.cellular_airplane").unwrap_or(0) != 0);
        s.data_active = u8::from(sysctl_i32(c"kern.darwin.cellular_data").unwrap_or(0) != 0);
        s.bars = sysctl_i32(c"kern.darwin.cellular_bars").unwrap_or(0).clamp(0, 4) as u8;
        s.radio = sysctl_i32(c"kern.darwin.cellular_radio").unwrap_or(0).clamp(0, 255) as u8;
        s.dbm = sysctl_i32(c"kern.darwin.cellular_dbm").unwrap_or(0);
        s.mcc = sysctl_i32(c"kern.darwin.cellular_mcc").unwrap_or(0).max(0) as u32;
        s.mnc = sysctl_i32(c"kern.darwin.cellular_mnc").unwrap_or(0).max(0) as u32;
        s.mtu = sysctl_i32(c"kern.darwin.cellular_mtu").unwrap_or(0).max(0) as u32;
        sysctl_str(c"kern.darwin.cellular_operator", &mut s.operator_name);
        sysctl_str(c"kern.darwin.cellular_ip", &mut s.ip);
        sysctl_str(c"kern.darwin.cellular_gateway", &mut s.gateway);
        sysctl_str(c"kern.darwin.cellular_dns", &mut s.dns);
        sysctl_str(c"kern.darwin.cellular_imei", &mut s.imei);
        sysctl_str(c"kern.darwin.cellular_iccid", &mut s.iccid);
        sysctl_str(c"kern.darwin.cellular_number", &mut s.phone_number);
    }
    s.normalize_derived();
    s
}

/// C-ABI snapshot reader returning 1 when kernel modem telemetry is up.
/// # Safety
/// `out` must either be null or point to writable `CellularSnapshot` storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hakios_cellular_snapshot(out: *mut CellularSnapshot) -> c_int {
    let snap = read_snapshot();
    if !out.is_null() {
        unsafe { *out = snap };
    }
    c_int::from(snap.valid != 0)
}

/// C-ABI helper sending control commands (`"data=1"`, `"airplane=1"`, `"refresh=1"`) to kernel.
/// # Safety
/// `cmd` must point to a valid NUL-terminated C string when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hakios_cellular_control(cmd: *const c_char) -> c_int {
    if cmd.is_null() {
        return -1;
    }
    #[cfg(target_vendor = "apple")]
    {
        let cstr = unsafe { CStr::from_ptr(cmd) };
        let bytes = cstr.to_bytes_with_nul();
        unsafe {
            sysctlbyname(
                c"kern.darwin.cellular_ctrl".as_ptr(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                bytes.as_ptr().cast::<c_void>(),
                bytes.len(),
            )
        }
    }
    #[cfg(not(target_vendor = "apple"))]
    {
        let _ = unsafe { CStr::from_ptr(cmd) };
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_derives_rat_and_badge() {
        let mut s = CellularSnapshot::zeroed();
        s.valid = 1;
        s.registered = 1;
        s.radio = RadioTech::Nr as u8;
        s.bars = 9;
        s.normalize_derived();
        assert_eq!(s.bars, 4);
        assert_eq!(&s.radio_badge[..2], b"5G");
        assert!(s.ct_rat.starts_with(b"CTRadioAccessTechnologyNR"));
        assert_eq!(&s.operator_name[..7], b"HackiOS");
    }
}
