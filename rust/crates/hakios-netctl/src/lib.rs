//! HackiOS network & cellular control engine (hacki-oss-distributions).
//!
//! Reads `kern.darwin.cellular_*` sysctls, monitors modem/WWAN readiness, and
//! dispatches control updates (`data=`, `airplane=`, `refresh=`) cleanly from Rust
//! into `net_test` and userland utilities.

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
    fn usleep(usec: u32) -> c_int;
}

/// Snapshot of kernel cellular state read from `kern.darwin.cellular_*` sysctls.
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct NetctlCellular {
    pub up: i32,
    pub registered: i32,
    pub sim_ready: i32,
    pub bars: i32,
    pub dbm: i32,
    pub radio: i32,
    pub data_active: i32,
    pub mtu: i32,
    pub airplane: i32,
    pub mcc: i32,
    pub mnc: i32,
    pub operator_name: [u8; 40],
    pub ip: [u8; 24],
    pub gateway: [u8; 24],
    pub dns: [u8; 48],
}

impl Default for NetctlCellular {
    fn default() -> Self {
        Self::zeroed()
    }
}

impl NetctlCellular {
    #[must_use]
    pub const fn zeroed() -> Self {
        Self {
            up: 0,
            registered: 0,
            sim_ready: 0,
            bars: 0,
            dbm: 0,
            radio: 0,
            data_active: 0,
            mtu: 0,
            airplane: 0,
            mcc: 0,
            mnc: 0,
            operator_name: [0; 40],
            ip: [0; 24],
            gateway: [0; 24],
            dns: [0; 48],
        }
    }

    #[must_use]
    pub fn format_summary(&self) -> String {
        let op = cstr_slice(&self.operator_name);
        let ip = cstr_slice(&self.ip);
        let gw = cstr_slice(&self.gateway);
        let dns = cstr_slice(&self.dns);
        let tech = RadioTech::from_raw(self.radio.clamp(0, 255) as u8).label();
        format!(
            "up={} reg={} sim={} airplane={} bars={}/4 radio={} dbm={} mcc={:03} mnc={:02} op=\"{}\" data={} mtu={} ip={} gw={} dns={}",
            self.up,
            self.registered,
            self.sim_ready,
            self.airplane,
            self.bars,
            tech,
            self.dbm,
            self.mcc,
            self.mnc,
            op,
            self.data_active,
            self.mtu,
            if ip.is_empty() { "-" } else { ip },
            if gw.is_empty() { "-" } else { gw },
            if dns.is_empty() { "-" } else { dns }
        )
    }
}

fn cstr_slice(buf: &[u8]) -> &str {
    let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    core::str::from_utf8(&buf[..len]).unwrap_or("")
}

#[cfg(target_vendor = "apple")]
fn read_sysctl_i32(name: &CStr) -> Option<i32> {
    let mut val: i32 = 0;
    let mut size = core::mem::size_of::<i32>();
    let rc = unsafe {
        sysctlbyname(
            name.as_ptr(),
            (&raw mut val).cast::<c_void>(),
            &raw mut size,
            core::ptr::null(),
            0,
        )
    };
    (rc == 0 && size == core::mem::size_of::<i32>()).then_some(val)
}

#[cfg(target_vendor = "apple")]
fn read_sysctl_bytes(name: &CStr, dst: &mut [u8]) {
    dst.fill(0);
    let mut size = dst.len().saturating_sub(1);
    let rc = unsafe {
        sysctlbyname(
            name.as_ptr(),
            dst.as_mut_ptr().cast::<c_void>(),
            &raw mut size,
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

#[cfg(target_vendor = "apple")]
pub fn poll_kernel_cellular() -> NetctlCellular {
    let mut st = NetctlCellular::zeroed();
    st.up = read_sysctl_i32(c"kern.darwin.cellular_up").unwrap_or(0);
    st.registered = read_sysctl_i32(c"kern.darwin.cellular_registered").unwrap_or(0);
    st.sim_ready = read_sysctl_i32(c"kern.darwin.cellular_sim").unwrap_or(st.registered);
    st.bars = read_sysctl_i32(c"kern.darwin.cellular_bars").unwrap_or(0);
    st.dbm = read_sysctl_i32(c"kern.darwin.cellular_dbm").unwrap_or(0);
    st.radio = read_sysctl_i32(c"kern.darwin.cellular_radio").unwrap_or(0);
    st.data_active = read_sysctl_i32(c"kern.darwin.cellular_data").unwrap_or(0);
    st.mtu = read_sysctl_i32(c"kern.darwin.cellular_mtu").unwrap_or(0);
    st.airplane = read_sysctl_i32(c"kern.darwin.cellular_airplane").unwrap_or(0);
    st.mcc = read_sysctl_i32(c"kern.darwin.cellular_mcc").unwrap_or(0);
    st.mnc = read_sysctl_i32(c"kern.darwin.cellular_mnc").unwrap_or(0);
    read_sysctl_bytes(c"kern.darwin.cellular_operator", &mut st.operator_name);
    read_sysctl_bytes(c"kern.darwin.cellular_ip", &mut st.ip);
    read_sysctl_bytes(c"kern.darwin.cellular_gateway", &mut st.gateway);
    read_sysctl_bytes(c"kern.darwin.cellular_dns", &mut st.dns);
    st
}

#[cfg(not(target_vendor = "apple"))]
pub fn poll_kernel_cellular() -> NetctlCellular {
    NetctlCellular::zeroed()
}

/// C-ABI snapshot query returning 1 if `cellular_up != 0`, 0 otherwise.
/// # Safety
/// `out` must either be null or point to writable `NetctlCellular` storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hakios_netctl_query_cellular(out: *mut NetctlCellular) -> c_int {
    let st = poll_kernel_cellular();
    if !out.is_null() {
        unsafe { *out = st };
    }
    c_int::from(st.up != 0)
}

/// C-ABI wait loop for `cellular_data != 0` and non-empty `cellular_ip` up to `timeout_s`.
/// Returns 1 when cellular packet session is up, 0 on timeout.
/// # Safety
/// `out` must either be null or point to writable `NetctlCellular` storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hakios_netctl_wait_cellular(timeout_s: u32, out: *mut NetctlCellular) -> c_int {
    let steps = (timeout_s as u64).saturating_mul(10).max(1);
    for step in 0..steps {
        let st = poll_kernel_cellular();
        if st.up != 0 && st.data_active != 0 && !cstr_slice(&st.ip).is_empty() {
            if !out.is_null() {
                unsafe { *out = st };
            }
            return 1;
        }
        if step + 1 < steps {
            #[cfg(target_vendor = "apple")]
            unsafe {
                usleep(100_000);
            }
        }
    }
    let last = poll_kernel_cellular();
    if !out.is_null() {
        unsafe { *out = last };
    }
    0
}

/// C-ABI writes control string (e.g. `"data=1"`, `"airplane=0"`, `"refresh=1"`) to `kern.darwin.cellular_ctrl`.
/// # Safety
/// `cmd` must point to a valid NUL-terminated UTF-8 control string when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hakios_netctl_send_ctrl(cmd: *const c_char) -> c_int {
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

/// C-ABI prints single-line cellular diagnostic summary to stdout.
/// # Safety
/// `st` must either be null or point to valid `NetctlCellular` storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hakios_netctl_print_cellular(st: *const NetctlCellular) {
    let snap = if st.is_null() {
        poll_kernel_cellular()
    } else {
        unsafe { *st }
    };
    println!("net_test: cellular: {}", snap.format_summary());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_formats_cleanly() {
        let mut st = NetctlCellular::zeroed();
        st.up = 1;
        st.registered = 1;
        st.sim_ready = 1;
        st.bars = 3;
        st.radio = RadioTech::Lte as u8 as i32;
        st.dbm = -98;
        st.mcc = 255;
        st.mnc = 1;
        st.data_active = 1;
        st.mtu = 1420;
        let op = b"Vodafone UA";
        st.operator_name[..op.len()].copy_from_slice(op);
        let ip = b"10.64.0.2";
        st.ip[..ip.len()].copy_from_slice(ip);
        let msg = st.format_summary();
        assert!(msg.contains("radio=LTE"));
        assert!(msg.contains("bars=3/4"));
        assert!(msg.contains("Vodafone UA"));
        assert!(msg.contains("10.64.0.2"));
    }
}
