# HackiOS Modem & Rust Userland Engine (`hxnu-modem-engine`)

Modular cellular baseband, GSI modem transport, and zero-dependency Rust userland
runtime for [HackiOS XNU](https://github.com/oosexgang/hakios-xnu-kernel)
(`hacki-oss-distributions`).

## Repository Layout

| Path | Role |
| --- | --- |
| `kernel/protocol/gsi_modem.h` | Fixed-layout `SOCK_SEQPACKET` wire contract (`"GSM1"`) between `darwin-modemd` and XNU |
| `kernel/gsi/gsi_modem.c` | XNU GSI cellular bridge (`/gsi-modem`, `AF_PACKET` `en1` data plane, control sysctl RPC) |
| `kernel/iokit/BoardBaseband.cpp` | IOKit `IOCellularController`, `DarwinCellularInterface`, and `DarwinIPAppender` nubs |
| `kernel/board/` | Native Qualcomm MPSS / QMI (`DMS`, `UIM`, `NAS`, `WDS`, `LOC`, `WMS`, `VOICE`) / IPA / `en1` drivers |
| `ios/cellular/` | `libdarwin-cellular.dylib` runtime bridge (`MGCopyAnswer`, `SBTelephonyManager`, `CoreTelephony`) |
| `ios/phone/` | `libdarwin-phone.dylib`: text messages in Messages, and calls (no sound yet), through the kernel's `kern.darwin.sms_*` and `kern.darwin.calls` |
| `rust/crates/hakios-cell-core/` | Zero-dep wire codec, `RadioTech`, `dBm`->bars, PLMN, and IPv4 helpers |
| `rust/crates/hakios-cellular/` | `arm64e-apple-ios` C-ABI snapshot & control bridge (`libhakios_cellular.a`) |
| `rust/crates/hakios-netctl/` | `net_test` cellular telemetry & control static library |
| `rust/crates/hakios-varstore/` | `#![no_std]` CRC-32, `RDWVAR` header, and glob engine |
| `rust/crates/hakios-tobench/` | `#![no_std]` `RWF1` framing and FNV-1a delta fingerprint engine |
| `rust/crates/darwin-modemd/` | Android GSI host daemon bridging `getprop` / netdevs / `dumpsys` / route state |
| `rust/crates/darwin-place/` | Android GSI latency-sensitive scheduler / core placement daemon |
| `tests/` | Standalone host C + Rust FFI integration tests |

## Quick Checks

```sh
make test
```

- All Rust crates compile strictly `--offline` with zero external `crates.io` dependencies.
- iOS binaries/libraries compile cleanly for `arm64e-apple-ios` / `#![no_std]` `aarch64-apple-ios` using `-Z build-std` and vendored `rust-src`, preserving strict C struct/integer ABI across Rust and Objective-C (`no` function pointers across PAC boundaries).
- Main kernel repositories link cleanly into `modem-engine/` via symlinks without duplicating sources.
