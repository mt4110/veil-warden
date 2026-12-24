// SPDX-License-Identifier: MIT
//! Pure-Rust PTY and Linux VM acceptance harness for veil-warden.
#![allow(dead_code)]

mod pty;
mod vm_cases;

use std::{env, path::Path, process::ExitCode};

fn main() -> ExitCode {
    match run(env::args().skip(1).collect()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{err}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: Vec<String>) -> pty::Result {
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    match refs.as_slice() {
        ["test-dry-run", binary] => pty::run_test_dry_run(Path::new(binary)),
        ["record-dry-run", binary, out_cast] => {
            pty::run_record_dry_run(Path::new(binary), Path::new(out_cast))
        }
        #[cfg(target_os = "linux")]
        ["vm-preflight"] => vm_cases::linux::run_preflight(),
        #[cfg(target_os = "linux")]
        ["packet-counter", bin, obj] => {
            vm_cases::linux::run_packet_counter(Path::new(bin), Path::new(obj))
        }
        #[cfg(target_os = "linux")]
        ["connect-monitor", bin, obj, partial] => {
            vm_cases::linux::run_connect_monitor(Path::new(bin), Path::new(obj), Path::new(partial))
        }
        #[cfg(target_os = "linux")]
        ["connect-policy", bin, obj, partial] => {
            vm_cases::linux::run_connect_policy(Path::new(bin), Path::new(obj), Path::new(partial))
        }
        #[cfg(target_os = "linux")]
        ["connect-demo", bin, obj] => {
            vm_cases::linux::run_connect_demo(Path::new(bin), Path::new(obj))
        }
        #[cfg(target_os = "linux")]
        ["tui-monitor", bin, obj, partial, fixture] => vm_cases::linux::run_tui_monitor(
            Path::new(bin),
            Path::new(obj),
            Path::new(partial),
            Path::new(fixture),
        ),
        #[cfg(target_os = "linux")]
        ["secret-warning", bin, obj] => {
            vm_cases::linux::run_secret_warning(Path::new(bin), Path::new(obj))
        }
        #[cfg(target_os = "linux")]
        ["__client-preflight", p4, p6] => {
            vm_cases::linux::client_preflight(p4.parse()?, p6.parse()?)
        }
        #[cfg(target_os = "linux")]
        ["__client-m1-udp", inside, addr] => {
            vm_cases::linux::client_m1_udp(*inside == "inside", addr)
        }
        #[cfg(target_os = "linux")]
        ["__client-m2", inside, addr, kind, count, linger] => vm_cases::linux::client_m2(
            *inside == "inside",
            addr,
            kind,
            count.parse()?,
            linger.parse()?,
        ),
        #[cfg(target_os = "linux")]
        ["__client-m3", addr, kind] => vm_cases::linux::client_m3(addr, kind),
        #[cfg(target_os = "linux")]
        ["__client-m3-persist", port] => vm_cases::linux::client_m3_persist(port.parse()?),
        #[cfg(target_os = "linux")]
        ["__client-m3-overload", port] => vm_cases::linux::client_m3_overload(port.parse()?),
        #[cfg(target_os = "linux")]
        ["__client-m5-argv", ..] => vm_cases::linux::client_m5_argv(),
        #[cfg(target_os = "linux")]
        ["__client-fake-server"] => vm_cases::linux::client_fake_policy_server(),
        _ => Err(
            "Usage: warden-vm-qa <test-dry-run|record-dry-run|vm-preflight|packet-counter|connect-monitor|connect-policy|connect-demo|tui-monitor|secret-warning> ..."
                .into(),
        ),
    }
}
