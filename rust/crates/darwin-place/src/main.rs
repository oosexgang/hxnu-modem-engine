//! HackiOS GSI fast-core and priority scheduler (`darwin-place`) in Rust
//! (hacki-oss-distributions).
//!
//! Keeps frame-critical iOS processes (SpringBoard, backboardd, foreground apps)
//! and Android graphics daemons (darwin-gpud, darwin-sfshow, surfaceflinger,
//! composer HALs) scheduled on high-frequency cores with elevated priority while
//! preserving thermal/display threads' nice `-10` and moving `darwin-launcher` to
//! fast cores once SpringBoard has stabilized.

#[cfg(target_os = "linux")]
use std::ffi::c_int;
#[cfg(target_os = "linux")]
use std::fs;
use std::io::Write;
use std::process;
use std::thread;
use std::time::Duration;

#[cfg(any(target_os = "linux", test))]
const FRAME_PROCS: &[&str] = &[
    "backboardd",
    "SpringBoard",
    "darwin-gpud",
    "darwin-sfshow",
    "surfaceflinger",
    "Preferences",
    "AppStore",
    "Camera",
    "MobileSafari",
    "MobileSlideShow",
    "MobileCal",
    "MobileNotes",
    "MobileMail",
    "MobileSMS",
    "MobilePhone",
    "MobileTimer",
    "Music",
    "Maps",
    "Weather",
    "InputUI",
];

const KERNEL_COMM: &str = "darwin-launcher";
const BOOTED_AFTER_SECS: u32 = 90;

#[cfg(target_os = "linux")]
const PRIO_PROCESS: c_int = 0;

#[cfg(target_os = "linux")]
const CPU_SETSIZE_BYTES: usize = 128; // matches Linux cpu_set_t (1024 bits)

#[cfg(target_os = "linux")]
unsafe extern "C" {
    fn sysconf(name: c_int) -> libc_long;
    fn sched_setaffinity(pid: i32, cpusetsize: usize, mask: *const u8) -> c_int;
    fn sched_getaffinity(pid: i32, cpusetsize: usize, mask: *mut u8) -> c_int;
    fn getpriority(which: c_int, who: u32) -> c_int;
    fn setpriority(which: c_int, who: u32, prio: c_int) -> c_int;
}

#[cfg(target_os = "linux")]
#[allow(non_camel_case_types)]
type libc_long = std::ffi::c_long;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum PlaceMode {
    Big,
    Split,
    Off,
}

impl PlaceMode {
    fn parse(s: &str) -> Option<Self> {
        match s {
            "big" => Some(Self::Big),
            "split" => Some(Self::Split),
            "off" => Some(Self::Off),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Big => "big",
            Self::Split => "split",
            Self::Off => "off",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct CpuTopology {
    ncpus: usize,
    every_mask: [u8; 128],
    fast_mask: [u8; 128],
    slow_mask: [u8; 128],
    fast_count: usize,
}

impl CpuTopology {
    #[cfg(any(target_os = "linux", test))]
    fn from_freqs(freqs: &[u64]) -> Option<Self> {
        let ncpus = freqs.len().min(1024);
        if ncpus == 0 || freqs.iter().take(ncpus).any(|&f| f == 0) {
            return None;
        }
        let least = *freqs.iter().take(ncpus).min()?;
        let threshold = least + least / 10;
        let mut every_mask = [0u8; 128];
        let mut fast_mask = [0u8; 128];
        let mut slow_mask = [0u8; 128];
        let mut fast_count = 0usize;

        for (cpu, &freq) in freqs.iter().take(ncpus).enumerate() {
            let byte = cpu / 8;
            let bit = 1u8 << (cpu % 8);
            every_mask[byte] |= bit;
            if freq > threshold {
                fast_mask[byte] |= bit;
                fast_count += 1;
            } else {
                slow_mask[byte] |= bit;
            }
        }
        (fast_count >= 4).then_some(Self {
            ncpus,
            every_mask,
            fast_mask,
            slow_mask,
            fast_count,
        })
    }

    #[cfg(target_os = "linux")]
    fn detect() -> Option<Self> {
        // _SC_NPROCESSORS_CONF is 83 on Linux ARM64/x86_64 glibc and Bionic.
        let conf = unsafe { sysconf(83) };
        let n = usize::try_from(conf).unwrap_or(0).min(1024);
        let mut freqs = Vec::with_capacity(n);
        for cpu in 0..n {
            let path = format!("/sys/devices/system/cpu/cpu{cpu}/cpufreq/cpuinfo_max_freq");
            let freq = fs::read_to_string(path)
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(0);
            freqs.push(freq);
        }
        Self::from_freqs(&freqs)
    }

    #[cfg(not(target_os = "linux"))]
    fn detect() -> Option<Self> {
        None
    }
}

#[cfg(any(target_os = "linux", test))]
fn is_frame_proc(comm: &str, cmdline: &str) -> bool {
    let comm_prefix = &comm[..comm.len().min(15)];
    if FRAME_PROCS
        .iter()
        .any(|&name| comm_prefix == &name[..name.len().min(15)])
    {
        return true;
    }
    comm.contains("composer") || cmdline.contains("composer") || cmdline.contains("hwcomposer")
}

#[cfg(target_os = "linux")]
fn read_proc_line(pid_dir: &str, file: &str) -> String {
    let path = format!("/proc/{pid_dir}/{file}");
    let Ok(bytes) = fs::read(path) else {
        return String::new();
    };
    let end = bytes
        .iter()
        .position(|&b| b == 0 || b == b'\n')
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

#[cfg(target_os = "linux")]
fn apply_to_threads(pid_dir: &str, target_mask: &[u8; 128], nice: i32, keep_higher: bool) {
    let task_path = format!("/proc/{pid_dir}/task");
    let Ok(entries) = fs::read_dir(task_path) else {
        return;
    };
    for ent in entries.flatten() {
        let Ok(name) = ent.file_name().into_string() else {
            continue;
        };
        let Ok(tid) = name.parse::<i32>() else {
            continue;
        };
        if tid <= 0 {
            continue;
        }
        let mut current = [0u8; CPU_SETSIZE_BYTES];
        let got = unsafe { sched_getaffinity(tid, current.len(), current.as_mut_ptr()) };
        if got == 0 && &current != target_mask {
            unsafe {
                let _ = sched_setaffinity(tid, target_mask.len(), target_mask.as_ptr());
            }
        }
        let cur_prio = unsafe { getpriority(PRIO_PROCESS, tid as u32) };
        if cur_prio != nice && !(keep_higher && cur_prio < nice) {
            unsafe {
                let _ = setpriority(PRIO_PROCESS, tid as u32, nice);
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn pass(topo: &CpuTopology, mode: PlaceMode, boost: i32, booted: bool) -> bool {
    let Ok(entries) = fs::read_dir("/proc") else {
        return false;
    };
    let mut springboard = false;
    for ent in entries.flatten() {
        let Ok(pid_str) = ent.file_name().into_string() else {
            continue;
        };
        if !pid_str.bytes().next().is_some_and(|b| b.is_ascii_digit()) {
            continue;
        }
        let comm = read_proc_line(&pid_str, "comm");
        if comm.is_empty() {
            continue;
        }
        let cmdline = read_proc_line(&pid_str, "cmdline");
        if comm == KERNEL_COMM {
            let (mask, nice) = if booted && mode != PlaceMode::Off {
                (&topo.fast_mask, boost / 2)
            } else {
                (&topo.every_mask, 0)
            };
            apply_to_threads(&pid_str, mask, nice, true);
            continue;
        }
        if comm == "SpringBoard" {
            springboard = true;
        }
        let in_frame = is_frame_proc(&comm, &cmdline);
        let is_ios = cmdline.starts_with("darwin-stub");
        if !in_frame && !is_ios {
            continue;
        }
        if mode == PlaceMode::Off {
            apply_to_threads(&pid_str, &topo.every_mask, 0, false);
        } else if in_frame {
            apply_to_threads(&pid_str, &topo.fast_mask, boost, false);
        } else {
            let mask = if mode == PlaceMode::Split {
                &topo.slow_mask
            } else {
                &topo.every_mask
            };
            apply_to_threads(&pid_str, mask, 0, false);
        }
    }
    springboard
}

#[cfg(not(target_os = "linux"))]
fn pass(_topo: &CpuTopology, _mode: PlaceMode, _boost: i32, _booted: bool) -> bool {
    false
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mode_arg = args.get(1).map(String::as_str).unwrap_or("big");
    let Some(mode) = PlaceMode::parse(mode_arg) else {
        eprintln!("usage: darwin-place [big|split|off] [nice]");
        process::exit(2);
    };
    let boost: i32 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(-8);

    let Some(topo) = CpuTopology::detect() else {
        println!("darwin-place: the cores are all alike here: nothing to place");
        return;
    };
    println!(
        "darwin-place: {}, {} fast cores of {}",
        mode.as_str(),
        topo.fast_count,
        topo.ncpus
    );
    let _ = std::io::stdout().flush();

    if mode == PlaceMode::Off {
        let _ = pass(&topo, mode, boost, false);
        return;
    }

    let mut seen = 0u32;
    let mut announced = false;
    loop {
        let booted = seen >= BOOTED_AFTER_SECS;
        if booted && !announced {
            announced = true;
            println!("darwin-place: {KERNEL_COMM} onto the fast cores now");
            let _ = std::io::stdout().flush();
        }
        let sb = pass(&topo, mode, boost, booted);
        if sb {
            seen = seen.saturating_add(1);
        }
        thread::sleep(Duration::from_secs(1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_big_little_topology() {
        let redwood = [1_804_800, 1_804_800, 1_804_800, 1_804_800, 2_208_000, 2_208_000, 2_208_000, 2_400_000];
        let topo = CpuTopology::from_freqs(&redwood).expect("4 fast + 4 slow");
        assert_eq!(topo.ncpus, 8);
        assert_eq!(topo.fast_count, 4);
        assert_eq!(topo.fast_mask[0], 0xf0);
        assert_eq!(topo.slow_mask[0], 0x0f);
    }

    #[test]
    fn rejects_uniform_or_small_fast_clusters() {
        let uniform = [2_000_000; 8];
        assert!(CpuTopology::from_freqs(&uniform).is_none());
        let two_big = [1_800_000, 1_800_000, 1_800_000, 1_800_000, 1_800_000, 1_800_000, 2_800_000, 2_800_000];
        assert!(CpuTopology::from_freqs(&two_big).is_none());
    }

    #[test]
    fn identifies_frame_and_composer_processes() {
        assert!(is_frame_proc("SpringBoard", ""));
        assert!(is_frame_proc("backboardd", ""));
        assert!(is_frame_proc("MobileSlideShow", ""));
        assert!(is_frame_proc("android.hardwar", "/vendor/bin/hw/android.hardware.graphics.composer@2.4-service"));
        assert!(!is_frame_proc("mediaserverd", ""));
    }
}
