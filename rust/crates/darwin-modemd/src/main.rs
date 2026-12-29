//! HackiOS GSI cellular modem host daemon (`darwin-modemd`) (hacki-oss-distributions).
//!
//! Bridges Android cellular telemetry (properties, `/sys/class/net`, `/proc/net/route`,
//! and optional `telephony.registry`) over `SOCK_SEQPACKET` (`GSI_MODEM_FD = 3`) to
//! XNU `bsd/dev/gsi/gsi_modem.c` and `bsd/dev/board/modem/cellular.c`.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io;
use std::path::Path;
use std::process::{Command, Stdio};

use hakios_cell_core::{
    GsiModemMsg, GsiModemState, ModemOp, RadioTech, dbm_to_bars, format_ipv4_nbo,
    netmask_from_prefix, parse_ipv4_nbo, parse_plmn, radio_from_android_type, radio_from_name,
};

const GSI_MODEM_FD: i32 = 3;
const POLL_INTERVAL_MS: i32 = 2000;
const POLLIN: i16 = 0x0001;
const POLLERR: i16 = 0x0008;
const POLLHUP: i16 = 0x0010;
const POLLNVAL: i16 = 0x0020;

#[repr(C)]
#[derive(Copy, Clone)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

unsafe extern "C" {
    fn poll(fds: *mut PollFd, nfds: u64, timeout: i32) -> i32;
    fn recv(fd: i32, buf: *mut u8, len: usize, flags: i32) -> isize;
    fn send(fd: i32, buf: *const u8, len: usize, flags: i32) -> isize;
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct NetdevInfo {
    pub name: String,
    pub ifindex: i32,
    pub mtu: u32,
    pub arp_type: u32,
    pub oper_up: bool,
    pub ipv4_nbo: u32,
    pub netmask_nbo: u32,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TelephonyDumpsys {
    pub registered: Option<bool>,
    pub roaming: bool,
    pub operator_name: String,
    pub numeric_plmn: String,
    pub radio: Option<RadioTech>,
    pub dbm: Option<i32>,
    pub data_connected: Option<bool>,
    pub data_iface: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ProbeSnapshot {
    pub props: BTreeMap<String, String>,
    pub netdevs: Vec<NetdevInfo>,
    pub default_routes: BTreeMap<String, u32>,
    pub dumpsys: Option<TelephonyDumpsys>,
    pub modem_nodes_present: bool,
}

/// Returns true if `name` matches an Android cellular packet netdev.
#[must_use]
pub fn is_cellular_ifname(name: &str) -> bool {
    name.starts_with("rmnet_data")
        || name.starts_with("rmnet_ipa")
        || name.starts_with("rmnet")
        || name.starts_with("ccmni")
        || name.starts_with("wwan")
        || name.starts_with("pdp")
        || name.starts_with("seth_lte")
        || name.starts_with("seth_nr")
        || name.starts_with("seth")
}

/// Returns true when Linux `if_arp.h` `type` indicates raw-IP without Ethernet header.
#[must_use]
pub const fn is_raw_ip_arp_type(arp_type: u32) -> bool {
    // ARPHRD_ETHER == 1 carries Ethernet frames; ARPHRD_NONE (65534),
    // ARPHRD_RAWIP (519/530), ARPHRD_PPP (512) carry raw IP/cell packets.
    arp_type != 1
}

/// Parses `getprop` output lines (`[key]: [value]`) into a lookup map.
#[must_use]
pub fn parse_getprop_lines(text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix('[') else {
            continue;
        };
        let Some((key, after_key)) = rest.split_once("]: [") else {
            continue;
        };
        let Some(val) = after_key.strip_suffix(']') else {
            continue;
        };
        map.insert(key.to_string(), val.to_string());
    }
    map
}

/// Picks the first active comma-separated SIM slot value (Android stores dual-SIM as `"A,B"`).
#[must_use]
pub fn first_slot_value(raw: &str) -> &str {
    for part in raw.split(',') {
        let trimmed = part.trim();
        if !trimmed.is_empty()
            && !trimmed.eq_ignore_ascii_case("ABSENT")
            && !trimmed.eq_ignore_ascii_case("UNKNOWN")
            && !trimmed.eq_ignore_ascii_case("NOT_AVAILABLE")
        {
            return trimmed;
        }
    }
    raw.split(',').next().map_or("", str::trim)
}

fn prop_first<'a>(props: &'a BTreeMap<String, String>, keys: &[&str]) -> &'a str {
    for k in keys {
        if let Some(v) = props.get(*k) {
            let slot = first_slot_value(v);
            if !slot.is_empty() {
                return slot;
            }
        }
    }
    ""
}

fn prop_raw<'a>(props: &'a BTreeMap<String, String>, keys: &[&str]) -> &'a str {
    for k in keys {
        if let Some(v) = props.get(*k) {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                return trimmed;
            }
        }
    }
    ""
}

/// Parses Linux `/proc/net/route` into `iface -> default_gateway_nbo`.
#[must_use]
pub fn parse_proc_net_route(text: &str) -> BTreeMap<String, u32> {
    let mut routes = BTreeMap::new();
    for (idx, line) in text.lines().enumerate() {
        if idx == 0 {
            continue;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let iface = cols[0];
        let dest = cols[1];
        let gw_hex = cols[2];
        let flags = u32::from_str_radix(cols[3], 16).unwrap_or(0);
        // RTF_UP (0x1) & default destination 00000000
        if (flags & 0x1) != 0 && dest == "00000000" && gw_hex.len() == 8 {
            if let Ok(raw) = u32::from_str_radix(gw_hex, 16) {
                // On little-endian ARM64 Linux, /proc/net/route prints the __be32 word in host hex.
                let gw_nbo = u32::from_be_bytes(raw.to_be_bytes());
                if gw_nbo != 0 {
                    routes.insert(iface.to_string(), gw_nbo);
                }
            }
        }
    }
    routes
}

/// Parses `"a.b.c.d/prefix"` from `ip -o -4 addr show` into `(ipv4_nbo, netmask_nbo)`.
#[must_use]
pub fn parse_ip_cidr(cidr: &str) -> Option<(u32, u32)> {
    let (ip_str, prefix_str) = cidr.trim().split_once('/')?;
    let ip_nbo = parse_ipv4_nbo(ip_str)?;
    let prefix: u8 = prefix_str.parse().ok()?;
    Some((ip_nbo, netmask_from_prefix(prefix)))
}

/// Extracts `(ipv4_nbo, netmask_nbo)` from `ip -o -4 addr show` output text.
#[must_use]
pub fn parse_ip_addr_text(text: &str) -> Option<(u32, u32)> {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    for pair in tokens.windows(2) {
        if pair[0] == "inet" {
            if let Some(parsed) = parse_ip_cidr(pair[1]) {
                return Some(parsed);
            }
        }
    }
    None
}

fn extract_key_val<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let pos = line.find(key)?;
    let rest = &line[pos + key.len()..];
    let end = rest.find([',', ' ', '}', ')']).unwrap_or(rest.len());
    let val = rest[..end].trim();
    if val.is_empty() { None } else { Some(val) }
}

/// Parses key fields from Android `dumpsys telephony.registry` output.
#[must_use]
pub fn parse_dumpsys_telephony(text: &str) -> Option<TelephonyDumpsys> {
    if text.trim().is_empty() {
        return None;
    }
    let mut ds = TelephonyDumpsys::default();
    let mut saw_any = false;

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.contains("mServiceState=") {
            saw_any = true;
            if trimmed.contains("IN_SERVICE") {
                ds.registered = Some(true);
            } else if trimmed.contains("OUT_OF_SERVICE") || trimmed.contains("POWER_OFF") {
                ds.registered = Some(false);
            }
            if trimmed.contains("mRoaming=true") {
                ds.roaming = true;
            }
            if let Some(alpha) = extract_key_val(trimmed, "mOperatorAlphaLong=") {
                if alpha != "null" {
                    ds.operator_name = alpha.trim_matches('"').to_string();
                }
            }
            if let Some(num) = extract_key_val(trimmed, "mOperatorNumeric=") {
                if num != "null" {
                    ds.numeric_plmn = num.trim_matches('"').to_string();
                }
            }
            if let Some(rat) = extract_key_val(trimmed, "mRilDataRadioTechnology=") {
                let parsed = rat
                    .parse::<i32>()
                    .map(radio_from_android_type)
                    .unwrap_or_else(|_| radio_from_name(rat));
                if parsed != RadioTech::Unknown {
                    ds.radio = Some(parsed);
                }
            } else if trimmed.contains("LTE") {
                ds.radio = Some(RadioTech::Lte);
            } else if trimmed.contains("NR") {
                ds.radio = Some(RadioTech::Nr);
            }
        } else if trimmed.contains("mSignalStrength=") {
            saw_any = true;
            for key in ["rsrp=", "ssRsrp=", "rscp=", "rssi="] {
                if let Some(v) = extract_key_val(trimmed, key) {
                    if let Ok(dbm) = v.parse::<i32>() {
                        if (-150..=-30).contains(&dbm) {
                            ds.dbm = Some(dbm);
                            break;
                        }
                    }
                }
            }
        } else if trimmed.starts_with("mDataConnectionState=") {
            saw_any = true;
            if trimmed.contains("=2") || trimmed.contains("CONNECTED") {
                ds.data_connected = Some(true);
            } else if trimmed.contains("=0") || trimmed.contains("DISCONNECTED") {
                ds.data_connected = Some(false);
            }
        } else if let Some(iface) = trimmed.strip_prefix("mInterfaceName=") {
            let name = iface.trim();
            if !name.is_empty() && name != "null" {
                ds.data_iface = name.to_string();
                saw_any = true;
            }
        }
    }

    if saw_any { Some(ds) } else { None }
}

/// Selects the best active cellular netdev from discovered Linux interfaces.
#[must_use]
pub fn select_cellular_iface<'a>(
    netdevs: &'a [NetdevInfo],
    preferred_iface: &str,
) -> Option<&'a NetdevInfo> {
    if !preferred_iface.is_empty() {
        if let Some(hit) = netdevs
            .iter()
            .find(|n| n.name == preferred_iface && n.ifindex > 0 && n.oper_up)
        {
            return Some(hit);
        }
    }
    netdevs
        .iter()
        .filter(|n| n.ifindex > 0)
        .max_by_key(|n| {
            let has_ip = u8::from(n.ipv4_nbo != 0);
            let is_up = u8::from(n.oper_up);
            let traffic = n.rx_bytes.saturating_add(n.tx_bytes);
            (is_up, has_ip, traffic > 0, n.mtu)
        })
}

/// Combines Android properties, netdevs, routes, and dumpsys into a canonical `GsiModemState`.
#[must_use]
pub fn build_modem_state(snap: &ProbeSnapshot) -> GsiModemState {
    let mut state = GsiModemState::zeroed();

    let sim_raw = prop_raw(&snap.props, &["gsm.sim.state", "vendor.gsm.sim.state"]);
    let sim_ready = sim_raw
        .split(',')
        .any(|s| matches!(s.trim(), "READY" | "LOADED"));
    state.sim_ready = u8::from(sim_ready);

    let airplane_raw = prop_first(
        &snap.props,
        &[
            "persist.radio.airplane_mode_on",
            "settings.global.airplane_mode_on",
        ],
    );
    state.airplane = u8::from(matches!(airplane_raw, "1" | "true"));

    let mut op_name = prop_first(
        &snap.props,
        &["gsm.operator.alpha", "gsm.sim.operator.alpha", "ro.carrier"],
    )
    .to_string();
    let mut plmn = prop_first(
        &snap.props,
        &["gsm.operator.numeric", "gsm.sim.operator.numeric"],
    )
    .to_string();
    let mut radio = radio_from_name(prop_first(
        &snap.props,
        &["gsm.network.type", "vendor.gsm.network.type"],
    ));

    let mut preferred_iface = String::new();
    let mut dbm = prop_first(
        &snap.props,
        &[
            "vendor.gsm.rssi",
            "vendor.ril.rssi",
            "gsm.rssi",
            "persist.radio.rssi",
        ],
    )
    .parse::<i32>()
    .unwrap_or(0);

    if let Some(ds) = &snap.dumpsys {
        if !ds.operator_name.is_empty() {
            op_name.clone_from(&ds.operator_name);
        }
        if !ds.numeric_plmn.is_empty() {
            plmn.clone_from(&ds.numeric_plmn);
        }
        if let Some(r) = ds.radio {
            if r != RadioTech::Unknown {
                radio = r;
            }
        }
        if let Some(d) = ds.dbm {
            dbm = d;
        }
        if !ds.data_iface.is_empty() {
            preferred_iface.clone_from(&ds.data_iface);
        }
    }

    if let Some((mcc, mnc)) = parse_plmn(&plmn) {
        state.mcc = mcc;
        state.mnc = mnc;
    }

    let iface = select_cellular_iface(&snap.netdevs, &preferred_iface);
    if let Some(nd) = iface {
        state.ifindex = nd.ifindex;
        state.mtu = if nd.mtu > 0 { nd.mtu } else { 1500 };
        state.raw_ip = u8::from(is_raw_ip_arp_type(nd.arp_type));
        state.ipv4 = nd.ipv4_nbo;
        state.netmask = if nd.netmask_nbo != 0 {
            nd.netmask_nbo
        } else if nd.ipv4_nbo != 0 {
            netmask_from_prefix(24)
        } else {
            0
        };
        if let Some(&gw) = snap.default_routes.get(&nd.name) {
            state.gateway = gw;
        }
        GsiModemState::set_cstr_field(&mut state.ifname, &nd.name);
        state.data_active = u8::from(nd.oper_up && nd.ipv4_nbo != 0 && state.airplane == 0);
    }

    let dumpsys_reg = snap.dumpsys.as_ref().and_then(|d| d.registered);
    let registered = if state.airplane != 0 {
        false
    } else if let Some(reg) = dumpsys_reg {
        reg
    } else {
        state.data_active != 0
            || (!plmn.is_empty() && state.mcc != 0)
            || (!op_name.is_empty()
                && !op_name.eq_ignore_ascii_case("No service")
                && !op_name.eq_ignore_ascii_case("Emergency calls only"))
    };
    state.registered = u8::from(registered);

    if radio == RadioTech::Unknown && state.data_active != 0 {
        radio = RadioTech::Lte;
    }
    state.radio = radio as u8;
    state.dbm = dbm;
    state.bars = if state.registered != 0 {
        if dbm != 0 {
            dbm_to_bars(dbm, radio)
        } else if state.data_active != 0 {
            4
        } else {
            3
        }
    } else {
        0
    };

    let ifname_str = GsiModemState::read_cstr_field(&state.ifname).to_string();
    let dns1_if_key = format!("net.{ifname_str}.dns1");
    let dns2_if_key = format!("net.{ifname_str}.dns2");
    let dhcp_dns1_key = format!("dhcp.{ifname_str}.dns1");
    let dhcp_dns2_key = format!("dhcp.{ifname_str}.dns2");
    let dns1_str = if !ifname_str.is_empty() {
        prop_first(
            &snap.props,
            &[
                dns1_if_key.as_str(),
                dhcp_dns1_key.as_str(),
                "net.dns1",
                "gsm.net.dns1",
            ],
        )
    } else {
        prop_first(&snap.props, &["net.dns1", "gsm.net.dns1"])
    };
    let dns2_str = if !ifname_str.is_empty() {
        prop_first(
            &snap.props,
            &[
                dns2_if_key.as_str(),
                dhcp_dns2_key.as_str(),
                "net.dns2",
                "gsm.net.dns2",
            ],
        )
    } else {
        prop_first(&snap.props, &["net.dns2", "gsm.net.dns2"])
    };
    if let Some(ip) = parse_ipv4_nbo(dns1_str) {
        state.dns1 = ip;
    }
    if let Some(ip) = parse_ipv4_nbo(dns2_str) {
        state.dns2 = ip;
    }

    GsiModemState::set_cstr_field(&mut state.operator_name, &op_name);
    let imei = prop_first(
        &snap.props,
        &[
            "ro.ril.imei",
            "persist.radio.imei",
            "vendor.ril.imei",
            "gsm.imei",
        ],
    );
    GsiModemState::set_cstr_field(&mut state.imei, imei);
    let iccid = prop_first(
        &snap.props,
        &[
            "ril.icc.iccid",
            "gsm.sim.iccid",
            "vendor.ril.iccid",
            "persist.vendor.radio.iccid",
        ],
    );
    GsiModemState::set_cstr_field(&mut state.iccid, iccid);
    let phone_num = prop_first(&snap.props, &["gsm.sim.msisdn", "gsm.line1.number"]);
    GsiModemState::set_cstr_field(&mut state.phone_number, phone_num);

    let has_baseband_prop = snap.props.contains_key("gsm.version.baseband")
        || snap.props.contains_key("gsm.sim.state")
        || snap.props.contains_key("ro.boot.radio");
    state.up = u8::from(
        snap.modem_nodes_present || !snap.netdevs.is_empty() || has_baseband_prop || sim_ready,
    );
    state
}

fn read_trimmed(path: &Path) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}

#[cfg(target_os = "linux")]
mod linux_ioctl {
    use std::ffi::CString;

    const AF_INET: i32 = 2;
    const SOCK_DGRAM: i32 = 2;
    const SIOCGIFADDR: i32 = 0x8915;
    const SIOCGIFNETMASK: i32 = 0x891b;
    const SIOCGIFFLAGS: i32 = 0x8913;
    const IFF_UP: u16 = 0x1;

    unsafe extern "C" {
        fn socket(domain: i32, ty: i32, proto: i32) -> i32;
        fn close(fd: i32) -> i32;
        fn ioctl(fd: i32, req: i32, arg: *mut u8) -> i32;
    }

    fn make_ifreq(name: &str) -> Option<[u8; 40]> {
        let c = CString::new(name).ok()?;
        let bytes = c.as_bytes_with_nul();
        if bytes.len() > 16 {
            return None;
        }
        let mut req = [0u8; 40];
        req[..bytes.len()].copy_from_slice(bytes);
        Some(req)
    }

    pub fn query_iface_ipv4(name: &str) -> (bool, u32, u32) {
        let Some(mut req) = make_ifreq(name) else {
            return (false, 0, 0);
        };
        let sock = unsafe { socket(AF_INET, SOCK_DGRAM, 0) };
        if sock < 0 {
            return (false, 0, 0);
        }

        let mut up = false;
        if unsafe { ioctl(sock, SIOCGIFFLAGS, req.as_mut_ptr()) } == 0 {
            let flags = u16::from_ne_bytes([req[16], req[17]]);
            up = (flags & IFF_UP) != 0;
        }

        let mut ipv4_nbo = 0u32;
        if let Some(mut addr_req) = make_ifreq(name) {
            if unsafe { ioctl(sock, SIOCGIFADDR, addr_req.as_mut_ptr()) } == 0 {
                // struct sockaddr_in.sin_addr is at bytes 20..24 inside ifreq.
                ipv4_nbo = u32::from_ne_bytes([addr_req[20], addr_req[21], addr_req[22], addr_req[23]]);
            }
        }

        let mut mask_nbo = 0u32;
        if let Some(mut mask_req) = make_ifreq(name) {
            if unsafe { ioctl(sock, SIOCGIFNETMASK, mask_req.as_mut_ptr()) } == 0 {
                mask_nbo = u32::from_ne_bytes([mask_req[20], mask_req[21], mask_req[22], mask_req[23]]);
            }
        }

        unsafe {
            close(sock);
        }
        (up, ipv4_nbo, mask_nbo)
    }
}

#[cfg(not(target_os = "linux"))]
mod linux_ioctl {
    pub fn query_iface_ipv4(_name: &str) -> (bool, u32, u32) {
        (false, 0, 0)
    }
}

fn run_cmd_capture(bin: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() && out.stdout.is_empty() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn collect_netdevs() -> Vec<NetdevInfo> {
    let mut devs = Vec::new();
    let Ok(entries) = fs::read_dir("/sys/class/net") else {
        return devs;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !is_cellular_ifname(&name) {
            continue;
        }
        let dir = entry.path();
        let ifindex = read_trimmed(&dir.join("ifindex"))
            .and_then(|s| s.parse::<i32>().ok())
            .unwrap_or(0);
        let mtu = read_trimmed(&dir.join("mtu"))
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(1500);
        let arp_type = read_trimmed(&dir.join("type"))
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(65534);
        let operstate = read_trimmed(&dir.join("operstate")).unwrap_or_default();
        let tx_bytes = read_trimmed(&dir.join("statistics/tx_bytes"))
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let rx_bytes = read_trimmed(&dir.join("statistics/rx_bytes"))
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);

        let (iff_up, mut ipv4_nbo, mut netmask_nbo) = linux_ioctl::query_iface_ipv4(&name);
        if ipv4_nbo == 0 {
            if let Some(out) = run_cmd_capture("ip", &["-o", "-4", "addr", "show", "dev", &name]) {
                if let Some((ip, mask)) = parse_ip_addr_text(&out) {
                    ipv4_nbo = ip;
                    netmask_nbo = mask;
                }
            }
        }
        let oper_up = iff_up || matches!(operstate.as_str(), "up" | "unknown");

        devs.push(NetdevInfo {
            name,
            ifindex,
            mtu,
            arp_type,
            oper_up,
            ipv4_nbo,
            netmask_nbo,
            tx_bytes,
            rx_bytes,
        });
    }
    devs
}

fn check_modem_nodes_present() -> bool {
    let candidates = [
        "/dev/smd0",
        "/dev/smd7",
        "/dev/smd8",
        "/dev/smd11",
        "/dev/rmnet_ctrl",
        "/dev/wwan0at0",
        "/dev/ccci_md_log",
        "/sys/class/net/rmnet_ipa0",
        "/sys/class/net/ccmni0",
    ];
    if candidates.iter().any(|p| Path::new(p).exists()) {
        return true;
    }
    if let Ok(entries) = fs::read_dir("/sys/bus/msm_subsys/devices") {
        for entry in entries.flatten() {
            if let Some(name) = read_trimmed(&entry.path().join("name")) {
                if name.contains("modem") || name.contains("mpss") {
                    return true;
                }
            }
        }
    }
    false
}

fn probe_environment(allow_dumpsys: bool) -> ProbeSnapshot {
    let props = run_cmd_capture("getprop", &[])
        .map(|s| parse_getprop_lines(&s))
        .unwrap_or_default();
    let netdevs = collect_netdevs();
    let default_routes = fs::read_to_string("/proc/net/route")
        .map(|s| parse_proc_net_route(&s))
        .unwrap_or_default();

    let dumpsys = if allow_dumpsys {
        run_cmd_capture("dumpsys", &["-t", "1", "telephony.registry"])
            .and_then(|s| parse_dumpsys_telephony(&s))
    } else {
        None
    };

    let modem_nodes_present = check_modem_nodes_present();

    ProbeSnapshot {
        props,
        netdevs,
        default_routes,
        dumpsys,
        modem_nodes_present,
    }
}

fn handle_control(op: ModemOp, arg0: i32, current_state: &GsiModemState) -> i32 {
    match op {
        ModemOp::SetData => {
            let enable = arg0 != 0;
            let verb = if enable { "enable" } else { "disable" };
            let _ = run_cmd_capture("svc", &["data", verb]);
            let _ = run_cmd_capture("cmd", &["phone", "data", verb]);
            let ifname = GsiModemState::read_cstr_field(&current_state.ifname);
            if !ifname.is_empty() {
                let state_arg = if enable { "up" } else { "down" };
                let _ = run_cmd_capture("ip", &["link", "set", "dev", ifname, state_arg]);
            }
            0
        }
        ModemOp::SetAirplane => {
            let on = arg0 != 0;
            let val = if on { "1" } else { "0" };
            let verb = if on { "enable" } else { "disable" };
            let _ = run_cmd_capture("setprop", &["persist.radio.airplane_mode_on", val]);
            let _ = run_cmd_capture("settings", &["put", "global", "airplane_mode_on", val]);
            let _ = run_cmd_capture("cmd", &["connectivity", "airplane-mode", verb]);
            0
        }
        ModemOp::Refresh => 0,
        _ => -22,
    }
}

fn send_modem_packet(fd: i32, msg: &GsiModemMsg, body: Option<&GsiModemState>) -> io::Result<()> {
    let mut buf = [0u8; GsiModemMsg::SIZE + GsiModemState::SIZE];
    buf[..GsiModemMsg::SIZE].copy_from_slice(&msg.encode());
    let total = match body {
        Some(st) => {
            buf[GsiModemMsg::SIZE..].copy_from_slice(&st.encode());
            GsiModemMsg::SIZE + GsiModemState::SIZE
        }
        None => GsiModemMsg::SIZE,
    };
    let sent = unsafe { send(fd, buf.as_ptr(), total, 0) };
    if sent != total as isize {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn run_selftest() -> i32 {
    let snap = probe_environment(true);
    let st = build_modem_state(&snap);
    let ifname = GsiModemState::read_cstr_field(&st.ifname);
    let op = GsiModemState::read_cstr_field(&st.operator_name);
    let rat = RadioTech::from_raw(st.radio).label();
    eprintln!(
        "darwin-modemd: up={} sim={} reg={} data={} airplane={} bars={} rat={} dbm={} plmn={:03}-{:02} iface='{}'({}) mtu={} raw_ip={} ip={} gw={} dns1={} op='{}'",
        st.up,
        st.sim_ready,
        st.registered,
        st.data_active,
        st.airplane,
        st.bars,
        rat,
        st.dbm,
        st.mcc,
        st.mnc,
        ifname,
        st.ifindex,
        st.mtu,
        st.raw_ip,
        format_ipv4_nbo(st.ipv4),
        format_ipv4_nbo(st.gateway),
        format_ipv4_nbo(st.dns1),
        op
    );
    0
}

fn framework_telephony_running() -> bool {
    let zygote = run_cmd_capture("getprop", &["init.svc.zygote"]).unwrap_or_default();
    if zygote.trim() != "running" {
        return false;
    }
    run_cmd_capture("service", &["check", "telephony.registry"])
        .is_some_and(|s| !s.contains("not found"))
}

fn run_daemon() -> i32 {
    let has_framework = framework_telephony_running();
    let mut last_state = build_modem_state(&probe_environment(has_framework));

    let ready_op = if last_state.up != 0 {
        ModemOp::Ready
    } else {
        ModemOp::Ready
    };
    let ready_msg = GsiModemMsg::new(ready_op, 0, GsiModemState::SIZE as u32, 0);
    if let Err(err) = send_modem_packet(GSI_MODEM_FD, &ready_msg, Some(&last_state)) {
        eprintln!("darwin-modemd: initial send failed: {err}");
        return 1;
    }

    let mut pfd = PollFd {
        fd: GSI_MODEM_FD,
        events: POLLIN,
        revents: 0,
    };

    loop {
        pfd.revents = 0;
        let ready = unsafe { poll(&raw mut pfd, 1, POLL_INTERVAL_MS) };
        if ready < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }

        if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 {
            break;
        }

        if (pfd.revents & POLLIN) != 0 {
            let mut rx = [0u8; 64];
            let n = unsafe { recv(GSI_MODEM_FD, rx.as_mut_ptr(), rx.len(), 0) };
            if n <= 0 {
                break;
            }
            if let Some(req) = GsiModemMsg::decode(&rx[..n as usize]) {
                if let Some(op) = ModemOp::from_u32(req.op) {
                    let rc = handle_control(op, req.a[0], &last_state);
                    let updated = build_modem_state(&probe_environment(has_framework));
                    let done = GsiModemMsg::new(ModemOp::Done, req.seq, 0, rc);
                    if send_modem_packet(GSI_MODEM_FD, &done, None).is_err() {
                        break;
                    }
                    if updated != last_state || op == ModemOp::Refresh {
                        let st_msg =
                            GsiModemMsg::new(ModemOp::State, 0, GsiModemState::SIZE as u32, 0);
                        if send_modem_packet(GSI_MODEM_FD, &st_msg, Some(&updated)).is_err() {
                            break;
                        }
                        last_state = updated;
                    }
                    continue;
                }
            }
        }

        let updated = build_modem_state(&probe_environment(has_framework));
        if updated != last_state {
            let msg = if updated.up == 0 && last_state.up != 0 {
                GsiModemMsg::new(ModemOp::Gone, 0, 0, 0)
            } else {
                GsiModemMsg::new(ModemOp::State, 0, GsiModemState::SIZE as u32, 0)
            };
            let body = if msg.op == ModemOp::Gone as u32 {
                None
            } else {
                Some(&updated)
            };
            if send_modem_packet(GSI_MODEM_FD, &msg, body).is_err() {
                break;
            }
            last_state = updated;
        }
    }

    0
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.iter().skip(1).any(|a| a == "-t") {
        std::process::exit(run_selftest());
    }
    if args.iter().skip(1).any(|a| a == "-h" || a == "--help") {
        eprintln!("usage: darwin-modemd [-t]");
        std::process::exit(0);
    }
    std::process::exit(run_daemon());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_getprop_and_multi_sim_slots() {
        let raw = "\
[gsm.sim.state]: [ABSENT,READY]
[gsm.operator.alpha]: [,Carrier5G]
[gsm.operator.numeric]: [,25501]
[gsm.network.type]: [Unknown,NR_NSA]
[net.rmnet_data0.dns1]: [1.1.1.1]
[persist.radio.airplane_mode_on]: [0]
";
        let props = parse_getprop_lines(raw);
        assert_eq!(prop_first(&props, &["gsm.operator.alpha"]), "Carrier5G");
        assert_eq!(prop_first(&props, &["gsm.operator.numeric"]), "25501");
        assert_eq!(
            radio_from_name(prop_first(&props, &["gsm.network.type"])),
            RadioTech::Nr
        );
        assert_eq!(prop_first(&props, &["net.rmnet_data0.dns1"]), "1.1.1.1");
    }

    #[test]
    fn parse_route_and_ip_cidr() {
        let route_table = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
rmnet_data0\t00000000\t0101A8C0\t0003\t0\t0\t0\t00000000\t1420\t0\t0
wlan0\t0001A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0
";
        let routes = parse_proc_net_route(route_table);
        let gw = *routes.get("rmnet_data0").expect("default route missing");
        assert_eq!(format_ipv4_nbo(gw), "192.168.1.1");
        assert!(!routes.contains_key("wlan0"));

        let (ip, mask) =
            parse_ip_addr_text("12: rmnet_data0    inet 10.42.8.15/24 scope global rmnet_data0")
                .expect("inet cidr");
        assert_eq!(format_ipv4_nbo(ip), "10.42.8.15");
        assert_eq!(format_ipv4_nbo(mask), "255.255.255.0");
    }

    #[test]
    fn parse_dumpsys_and_build_full_modem_state() {
        let ds_raw = "\
mServiceState={mVoiceRegState=0(IN_SERVICE), mDataRegState=0(IN_SERVICE), mRoaming=false, mOperatorAlphaLong=HackiTel, mOperatorNumeric=25506, mRilDataRadioTechnology=13}
mSignalStrength=SignalStrength:{mLte=CellSignalStrengthLte: rssi=-61 rsrp=-92 rsrq=-9}
mDataConnectionState=2
mInterfaceName=rmnet_data1
";
        let ds = parse_dumpsys_telephony(ds_raw).expect("dumpsys parsed");
        assert_eq!(ds.registered, Some(true));
        assert_eq!(ds.operator_name, "HackiTel");
        assert_eq!(ds.numeric_plmn, "25506");
        assert_eq!(ds.radio, Some(RadioTech::Lte));
        assert_eq!(ds.dbm, Some(-92));
        assert_eq!(ds.data_iface, "rmnet_data1");

        let props = parse_getprop_lines(
            "[gsm.sim.state]: [READY]\n\
             [gsm.version.baseband]: [MPSS.HI.4.3]\n\
             [ro.ril.imei]: [359012345678901]\n\
             [ril.icc.iccid]: [8938001000000000123]\n\
             [net.rmnet_data1.dns1]: [8.8.8.8]\n\
             [net.rmnet_data1.dns2]: [8.8.4.4]\n",
        );
        let snap = ProbeSnapshot {
            props,
            netdevs: vec![
                NetdevInfo {
                    name: "rmnet_ipa0".into(),
                    ifindex: 5,
                    mtu: 2000,
                    arp_type: 530,
                    oper_up: true,
                    ipv4_nbo: 0,
                    netmask_nbo: 0,
                    tx_bytes: 0,
                    rx_bytes: 0,
                },
                NetdevInfo {
                    name: "rmnet_data1".into(),
                    ifindex: 9,
                    mtu: 1420,
                    arp_type: 530,
                    oper_up: true,
                    ipv4_nbo: parse_ipv4_nbo("10.120.5.42").unwrap(),
                    netmask_nbo: netmask_from_prefix(24),
                    tx_bytes: 4096,
                    rx_bytes: 16384,
                },
            ],
            default_routes: BTreeMap::from([(
                "rmnet_data1".into(),
                parse_ipv4_nbo("10.120.5.1").unwrap(),
            )]),
            dumpsys: Some(ds),
            modem_nodes_present: true,
        };

        let st = build_modem_state(&snap);
        assert_eq!(st.up, 1);
        assert_eq!(st.sim_ready, 1);
        assert_eq!(st.registered, 1);
        assert_eq!(st.data_active, 1);
        assert_eq!(st.airplane, 0);
        assert_eq!(st.bars, 4);
        assert_eq!(st.radio, RadioTech::Lte as u8);
        assert_eq!(st.raw_ip, 1);
        assert_eq!(st.dbm, -92);
        assert_eq!(st.mcc, 255);
        assert_eq!(st.mnc, 6);
        assert_eq!(st.ifindex, 9);
        assert_eq!(st.mtu, 1420);
        assert_eq!(GsiModemState::read_cstr_field(&st.ifname), "rmnet_data1");
        assert_eq!(GsiModemState::read_cstr_field(&st.operator_name), "HackiTel");
        assert_eq!(GsiModemState::read_cstr_field(&st.imei), "359012345678901");
        assert_eq!(GsiModemState::read_cstr_field(&st.iccid), "8938001000000000123");
        assert_eq!(format_ipv4_nbo(st.ipv4), "10.120.5.42");
        assert_eq!(format_ipv4_nbo(st.gateway), "10.120.5.1");
        assert_eq!(format_ipv4_nbo(st.dns1), "8.8.8.8");
        assert_eq!(format_ipv4_nbo(st.dns2), "8.8.4.4");
    }

    #[test]
    fn airplane_mode_clears_registration_and_data() {
        let mut snap = ProbeSnapshot::default();
        snap.props = parse_getprop_lines(
            "[gsm.sim.state]: [READY]\n\
             [gsm.operator.alpha]: [HackiTel]\n\
             [gsm.operator.numeric]: [25501]\n\
             [persist.radio.airplane_mode_on]: [1]\n",
        );
        snap.netdevs.push(NetdevInfo {
            name: "ccmni0".into(),
            ifindex: 7,
            mtu: 1500,
            arp_type: 1,
            oper_up: true,
            ipv4_nbo: parse_ipv4_nbo("10.0.0.2").unwrap(),
            netmask_nbo: netmask_from_prefix(24),
            tx_bytes: 0,
            rx_bytes: 0,
        });

        let st = build_modem_state(&snap);
        assert_eq!(st.up, 1);
        assert_eq!(st.airplane, 1);
        assert_eq!(st.registered, 0);
        assert_eq!(st.data_active, 0);
        assert_eq!(st.bars, 0);
        assert_eq!(st.raw_ip, 0);
    }
}
