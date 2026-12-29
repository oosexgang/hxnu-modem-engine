//! HackiOS cellular core (hacki-oss-distributions).
//!
//! Shared zero-dependency cellular protocol, telemetry normalization, SIM/radio
//! state codecs, and raw-IP/Ethernet helpers shared across HackiOS GSI daemons,
//! host tools, and iOS userland components.

use core::ffi::{CStr, c_char};

/// Magic tag `"GSM1"` in little-endian u32 matching `GSI_MODEM_MAGIC`.
pub const GSI_MODEM_MAGIC: u32 = 0x314d_5347;

/// Maximum serialized payload body bytes attached to a `GsiModemMsg`.
pub const GSI_MODEM_BODY_MOST: usize = 1024;

/// Radio access technologies matching `bsd/dev/board/modem/cellular.c`.
#[repr(u8)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum RadioTech {
    Unknown = 0,
    Gsm = 4,
    Umts = 5,
    Lte = 8,
    Nr = 12,
}

impl RadioTech {
    #[must_use]
    pub const fn from_raw(raw: u8) -> Self {
        match raw {
            4 => Self::Gsm,
            5 => Self::Umts,
            8 => Self::Lte,
            12 => Self::Nr,
            _ => Self::Unknown,
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Unknown => "Unknown",
            Self::Gsm => "E",
            Self::Umts => "3G",
            Self::Lte => "LTE",
            Self::Nr => "5G",
        }
    }

    #[must_use]
    pub const fn core_telephony_rat(self) -> &'static str {
        match self {
            Self::Gsm => "CTRadioAccessTechnologyEdge",
            Self::Umts => "CTRadioAccessTechnologyHSDPA",
            Self::Lte => "CTRadioAccessTechnologyLTE",
            Self::Nr => "CTRadioAccessTechnologyNR",
            Self::Unknown => "",
        }
    }
}

/// Control & event opcodes matching `osfmk/gsi/gsi_modem.h`.
#[repr(u32)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ModemOp {
    // Kernel -> daemon
    SetData = 1,
    SetAirplane = 2,
    Refresh = 3,
    // Daemon -> kernel
    Ready = 16,
    State = 17,
    Gone = 18,
    Done = 19,
}

impl ModemOp {
    #[must_use]
    pub const fn from_u32(v: u32) -> Option<Self> {
        match v {
            1 => Some(Self::SetData),
            2 => Some(Self::SetAirplane),
            3 => Some(Self::Refresh),
            16 => Some(Self::Ready),
            17 => Some(Self::State),
            18 => Some(Self::Gone),
            19 => Some(Self::Done),
            _ => None,
        }
    }
}

/// Fixed wire header matching `struct gsi_modem_msg` in `osfmk/gsi/gsi_modem.h`.
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct GsiModemMsg {
    pub magic: u32,
    pub op: u32,
    pub seq: u32,
    pub length: u32,
    pub a: [i32; 4],
}

impl GsiModemMsg {
    pub const SIZE: usize = core::mem::size_of::<Self>();

    #[must_use]
    pub const fn new(op: ModemOp, seq: u32, length: u32, a0: i32) -> Self {
        Self {
            magic: GSI_MODEM_MAGIC,
            op: op as u32,
            seq,
            length,
            a: [a0, 0, 0, 0],
        }
    }

    #[must_use]
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..4].copy_from_slice(&self.magic.to_le_bytes());
        out[4..8].copy_from_slice(&self.op.to_le_bytes());
        out[8..12].copy_from_slice(&self.seq.to_le_bytes());
        out[12..16].copy_from_slice(&self.length.to_le_bytes());
        for (i, val) in self.a.iter().enumerate() {
            let off = 16 + i * 4;
            out[off..off + 4].copy_from_slice(&val.to_le_bytes());
        }
        out
    }

    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::SIZE {
            return None;
        }
        let magic = u32::from_le_bytes(bytes[0..4].try_into().ok()?);
        let op = u32::from_le_bytes(bytes[4..8].try_into().ok()?);
        let seq = u32::from_le_bytes(bytes[8..12].try_into().ok()?);
        let length = u32::from_le_bytes(bytes[12..16].try_into().ok()?);
        if magic != GSI_MODEM_MAGIC || length as usize > GSI_MODEM_BODY_MOST {
            return None;
        }
        let mut a = [0i32; 4];
        for (i, slot) in a.iter_mut().enumerate() {
            let off = 16 + i * 4;
            *slot = i32::from_le_bytes(bytes[off..off + 4].try_into().ok()?);
        }
        Some(Self {
            magic,
            op,
            seq,
            length,
            a,
        })
    }
}

/// Binary snapshot matching `struct gsi_modem_state` in `osfmk/gsi/gsi_modem.h`.
/// All IPv4 addresses are stored in network byte order (`u32::to_be()`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct GsiModemState {
    pub up: u8,
    pub registered: u8,
    pub sim_ready: u8,
    pub airplane: u8,
    pub data_active: u8,
    pub bars: u8,
    pub radio: u8,
    pub raw_ip: u8,
    pub dbm: i32,
    pub mcc: u16,
    pub mnc: u16,
    pub mtu: u32,
    pub ifindex: i32,
    pub ipv4: u32,
    pub netmask: u32,
    pub gateway: u32,
    pub dns1: u32,
    pub dns2: u32,
    pub ifname: [u8; 16],
    pub operator_name: [u8; 40],
    pub imei: [u8; 24],
    pub iccid: [u8; 24],
    pub phone_number: [u8; 24],
}

impl Default for GsiModemState {
    fn default() -> Self {
        Self::zeroed()
    }
}

impl GsiModemState {
    pub const SIZE: usize = core::mem::size_of::<Self>();

    #[must_use]
    pub const fn zeroed() -> Self {
        Self {
            up: 0,
            registered: 0,
            sim_ready: 0,
            airplane: 0,
            data_active: 0,
            bars: 0,
            radio: 0,
            raw_ip: 0,
            dbm: 0,
            mcc: 0,
            mnc: 0,
            mtu: 0,
            ifindex: 0,
            ipv4: 0,
            netmask: 0,
            gateway: 0,
            dns1: 0,
            dns2: 0,
            ifname: [0; 16],
            operator_name: [0; 40],
            imei: [0; 24],
            iccid: [0; 24],
            phone_number: [0; 24],
        }
    }

    pub fn set_cstr_field(dst: &mut [u8], val: &str) {
        dst.fill(0);
        let bytes = val.as_bytes();
        let n = bytes.len().min(dst.len().saturating_sub(1));
        dst[..n].copy_from_slice(&bytes[..n]);
    }

    #[must_use]
    pub fn read_cstr_field(src: &[u8]) -> &str {
        let len = src.iter().position(|&b| b == 0).unwrap_or(src.len());
        core::str::from_utf8(&src[..len]).unwrap_or("")
    }

    #[must_use]
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0] = self.up;
        out[1] = self.registered;
        out[2] = self.sim_ready;
        out[3] = self.airplane;
        out[4] = self.data_active;
        out[5] = self.bars;
        out[6] = self.radio;
        out[7] = self.raw_ip;
        out[8..12].copy_from_slice(&self.dbm.to_le_bytes());
        out[12..14].copy_from_slice(&self.mcc.to_le_bytes());
        out[14..16].copy_from_slice(&self.mnc.to_le_bytes());
        out[16..20].copy_from_slice(&self.mtu.to_le_bytes());
        out[20..24].copy_from_slice(&self.ifindex.to_le_bytes());
        out[24..28].copy_from_slice(&self.ipv4.to_le_bytes());
        out[28..32].copy_from_slice(&self.netmask.to_le_bytes());
        out[32..36].copy_from_slice(&self.gateway.to_le_bytes());
        out[36..40].copy_from_slice(&self.dns1.to_le_bytes());
        out[40..44].copy_from_slice(&self.dns2.to_le_bytes());
        out[44..60].copy_from_slice(&self.ifname);
        out[60..100].copy_from_slice(&self.operator_name);
        out[100..124].copy_from_slice(&self.imei);
        out[124..148].copy_from_slice(&self.iccid);
        out[148..172].copy_from_slice(&self.phone_number);
        out
    }

    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::SIZE {
            return None;
        }
        let mut s = Self::zeroed();
        s.up = bytes[0];
        s.registered = bytes[1];
        s.sim_ready = bytes[2];
        s.airplane = bytes[3];
        s.data_active = bytes[4];
        s.bars = bytes[5].min(4);
        s.radio = bytes[6];
        s.raw_ip = bytes[7];
        s.dbm = i32::from_le_bytes(bytes[8..12].try_into().ok()?);
        s.mcc = u16::from_le_bytes(bytes[12..14].try_into().ok()?);
        s.mnc = u16::from_le_bytes(bytes[14..16].try_into().ok()?);
        s.mtu = u32::from_le_bytes(bytes[16..20].try_into().ok()?);
        s.ifindex = i32::from_le_bytes(bytes[20..24].try_into().ok()?);
        s.ipv4 = u32::from_le_bytes(bytes[24..28].try_into().ok()?);
        s.netmask = u32::from_le_bytes(bytes[28..32].try_into().ok()?);
        s.gateway = u32::from_le_bytes(bytes[32..36].try_into().ok()?);
        s.dns1 = u32::from_le_bytes(bytes[36..40].try_into().ok()?);
        s.dns2 = u32::from_le_bytes(bytes[40..44].try_into().ok()?);
        s.ifname.copy_from_slice(&bytes[44..60]);
        s.operator_name.copy_from_slice(&bytes[60..100]);
        s.imei.copy_from_slice(&bytes[100..124]);
        s.iccid.copy_from_slice(&bytes[124..148]);
        s.phone_number.copy_from_slice(&bytes[148..172]);
        Some(s)
    }
}

/// Converts signal strength (dBm) to 0..=4 cellular bars matching iOS StatusBar metrics.
#[must_use]
pub const fn dbm_to_bars(dbm: i32, radio: RadioTech) -> u8 {
    if dbm == 0 || dbm > -30 || dbm < -150 {
        return 0;
    }
    match radio {
        RadioTech::Lte | RadioTech::Nr => {
            if dbm >= -95 {
                4
            } else if dbm >= -105 {
                3
            } else if dbm >= -115 {
                2
            } else if dbm >= -125 {
                1
            } else {
                0
            }
        }
        _ => {
            if dbm >= -85 {
                4
            } else if dbm >= -95 {
                3
            } else if dbm >= -105 {
                2
            } else if dbm >= -115 {
                1
            } else {
                0
            }
        }
    }
}

/// Maps Android `NETWORK_TYPE_*` constants or string labels into HackiOS `RadioTech`.
#[must_use]
pub fn radio_from_android_type(ty: i32) -> RadioTech {
    match ty {
        // GPRS(1), EDGE(2), CDMA(4), 1xRTT(7), IDEN(11), GSM(16)
        1 | 2 | 4 | 7 | 11 | 16 => RadioTech::Gsm,
        // UMTS(3), EVDO_0(5), EVDO_A(6), HSDPA(8), HSUPA(9), HSPA(10), EVDO_B(12), EHRPD(14), HSPAP(15), TD_SCDMA(17)
        3 | 5 | 6 | 8 | 9 | 10 | 12 | 14 | 15 | 17 => RadioTech::Umts,
        // LTE(13), IWLAN(18), LTE_CA(19)
        13 | 18 | 19 => RadioTech::Lte,
        // NR(20)
        20 => RadioTech::Nr,
        _ => RadioTech::Unknown,
    }
}

/// Maps Android radio/network label strings into `RadioTech`.
#[must_use]
pub fn radio_from_name(s: &str) -> RadioTech {
    let trimmed = s.trim();
    if trimmed.contains("NR") || trimmed.eq_ignore_ascii_case("5G") {
        RadioTech::Nr
    } else if trimmed.contains("LTE") || trimmed.eq_ignore_ascii_case("4G") {
        RadioTech::Lte
    } else if trimmed.contains("UMTS")
        || trimmed.contains("HSPA")
        || trimmed.contains("HSDPA")
        || trimmed.contains("WCDMA")
        || trimmed.contains("EVDO")
        || trimmed.eq_ignore_ascii_case("3G")
    {
        RadioTech::Umts
    } else if trimmed.contains("GSM")
        || trimmed.contains("EDGE")
        || trimmed.contains("GPRS")
        || trimmed.contains("CDMA")
        || trimmed.eq_ignore_ascii_case("2G")
    {
        RadioTech::Gsm
    } else {
        RadioTech::Unknown
    }
}

/// Parses dotted IPv4 address `"a.b.c.d"` into network-order `u32` (big-endian stored as native u32 via `from_be_bytes`).
#[must_use]
pub fn parse_ipv4_nbo(s: &str) -> Option<u32> {
    let mut parts = s.trim().split('.');
    let a: u8 = parts.next()?.parse().ok()?;
    let b: u8 = parts.next()?.parse().ok()?;
    let c: u8 = parts.next()?.parse().ok()?;
    let d: u8 = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some(u32::from_ne_bytes([a, b, c, d]))
}

/// Formats network-order `u32` IPv4 address into `"a.b.c.d"`.
#[must_use]
pub fn format_ipv4_nbo(ip_nbo: u32) -> String {
    let [a, b, c, d] = ip_nbo.to_ne_bytes();
    format!("{a}.{b}.{c}.{d}")
}

/// Converts prefix length `0..=32` into network-order subnet mask.
#[must_use]
pub const fn netmask_from_prefix(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else if prefix >= 32 {
        u32::MAX
    } else {
        let host = (!0u32) << (32 - prefix as u32);
        host.to_be()
    }
}

/// Parses `"MCCMNC"` numeric PLMN string (`5` or `6` ASCII digits) into `(mcc, mnc)`.
#[must_use]
pub fn parse_plmn(plmn: &str) -> Option<(u16, u16)> {
    let bytes = plmn.trim().as_bytes();
    if bytes.len() < 5 || bytes.len() > 6 || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mcc: u16 = core::str::from_utf8(&bytes[..3]).ok()?.parse().ok()?;
    let mnc: u16 = core::str::from_utf8(&bytes[3..]).ok()?.parse().ok()?;
    Some((mcc, mnc))
}

/// C-ABI helper exported for C drivers/tools to map dBm + radio into 0..4 bars.
#[unsafe(no_mangle)]
pub extern "C" fn hakios_cell_dbm_to_bars(dbm: i32, radio: u8) -> u8 {
    dbm_to_bars(dbm, RadioTech::from_raw(radio))
}

/// C-ABI helper returning CoreTelephony RAT string pointer (static NUL-terminated ASCII).
#[unsafe(no_mangle)]
pub extern "C" fn hakios_cell_rat_cstr(radio: u8) -> *const c_char {
    const RAT_UNKNOWN: &[u8] = b"\0";
    const RAT_EDGE: &[u8] = b"CTRadioAccessTechnologyEdge\0";
    const RAT_HSDPA: &[u8] = b"CTRadioAccessTechnologyHSDPA\0";
    const RAT_LTE: &[u8] = b"CTRadioAccessTechnologyLTE\0";
    const RAT_NR: &[u8] = b"CTRadioAccessTechnologyNR\0";

    let bytes = match RadioTech::from_raw(radio) {
        RadioTech::Gsm => RAT_EDGE,
        RadioTech::Umts => RAT_HSDPA,
        RadioTech::Lte => RAT_LTE,
        RadioTech::Nr => RAT_NR,
        RadioTech::Unknown => RAT_UNKNOWN,
    };
    bytes.as_ptr().cast::<c_char>()
}

/// Validates and copies a C string safely into a bounded slice (always NUL-terminated if len > 0).
///
/// # Safety
/// `src` must either be null or point to a valid NUL-terminated C string.
pub unsafe fn copy_c_opt(src: *const c_char) -> String {
    if src.is_null() {
        return String::new();
    }
    unsafe { CStr::from_ptr(src) }
        .to_string_lossy()
        .into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_msg_roundtrip() {
        let mut msg = GsiModemMsg::new(ModemOp::SetData, 42, 0, 1);
        msg.a[1] = -7;
        let enc = msg.encode();
        let dec = GsiModemMsg::decode(&enc).expect("valid header");
        assert_eq!(dec, msg);
        assert_eq!(ModemOp::from_u32(dec.op), Some(ModemOp::SetData));
    }

    #[test]
    fn wire_state_roundtrip() {
        assert_eq!(GsiModemState::SIZE, 172);
        let mut st = GsiModemState::zeroed();
        st.up = 1;
        st.registered = 1;
        st.sim_ready = 1;
        st.data_active = 1;
        st.bars = 4;
        st.radio = RadioTech::Nr as u8;
        st.raw_ip = 1;
        st.dbm = -84;
        st.mcc = 255;
        st.mnc = 3;
        st.mtu = 1420;
        st.ifindex = 9;
        st.ipv4 = parse_ipv4_nbo("10.123.45.67").unwrap();
        st.netmask = netmask_from_prefix(24);
        st.gateway = parse_ipv4_nbo("10.123.45.1").unwrap();
        st.dns1 = parse_ipv4_nbo("1.1.1.1").unwrap();
        GsiModemState::set_cstr_field(&mut st.ifname, "rmnet_data0");
        GsiModemState::set_cstr_field(&mut st.operator_name, "Kyivstar");
        GsiModemState::set_cstr_field(&mut st.imei, "351234567890123");

        let enc = st.encode();
        let dec = GsiModemState::decode(&enc).expect("valid state");
        assert_eq!(dec, st);
        assert_eq!(GsiModemState::read_cstr_field(&dec.operator_name), "Kyivstar");
        assert_eq!(format_ipv4_nbo(dec.ipv4), "10.123.45.67");
    }

    #[test]
    fn radio_and_bars() {
        assert_eq!(dbm_to_bars(-80, RadioTech::Lte), 4);
        assert_eq!(dbm_to_bars(-110, RadioTech::Lte), 2);
        assert_eq!(dbm_to_bars(0, RadioTech::Nr), 0);
        assert_eq!(radio_from_android_type(20), RadioTech::Nr);
        assert_eq!(radio_from_name("LTE_CA"), RadioTech::Lte);
        assert_eq!(parse_plmn("25503"), Some((255, 3)));
        assert_eq!(parse_plmn("310260"), Some((310, 260)));
        assert_eq!(parse_plmn("bad"), None);
    }
}
