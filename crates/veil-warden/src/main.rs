// SPDX-License-Identifier: MIT
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod btf_layout;
mod cli;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod decode;
mod diagnose;
mod dry_run;
#[cfg(target_os = "linux")]
mod events;
#[cfg(kani)]
mod kani_proofs;
mod lan_lateral;
#[cfg(target_os = "linux")]
mod loader;
#[cfg(target_os = "linux")]
mod loopback_test;
#[cfg(target_os = "linux")]
mod lsm;
#[cfg(target_os = "linux")]
mod lsm_enforce;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod output;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod policy;
mod policy_bundle;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod process;
#[cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports))]
mod scan;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod scope;
mod service_identity;
mod terminal_session;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod tui;
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|arg| arg == "diagnose") {
        std::process::exit(diagnose::run(&args[1..]));
    }
    if args.first().is_some_and(|arg| arg == "policy-bundle") {
        return policy_bundle::run(&args[1..]);
    }
    if args.first().is_some_and(|arg| arg == "lan-guard") {
        return lan_lateral::run(&args[1..]);
    }
    if args.first().is_some_and(|arg| arg == "test-loopback") {
        #[cfg(target_os = "linux")]
        return loopback_test::run(&args[1..]);
        #[cfg(not(target_os = "linux"))]
        return Err("test-loopback requires Linux".into());
    }
    if args.first().is_some_and(|arg| arg == "lsm") {
        if args.get(1).is_some_and(|arg| arg == "enforce") {
            #[cfg(target_os = "linux")]
            return lsm_enforce::run_lsm_enforce(&args[2..]);
            #[cfg(not(target_os = "linux"))]
            return Err("lsm enforce requires Linux with CONFIG_BPF_LSM=y".into());
        }
        return Err(
            "usage: veil-warden lsm enforce --object PATH --cgroup CGROUP_DIR [...]".into(),
        );
    }
    if args.first().is_some_and(|arg| arg == "lsm-bench") {
        #[cfg(target_os = "linux")]
        return lsm::run_lsm_bench(&args[1..]);
        #[cfg(not(target_os = "linux"))]
        return Err("lsm-bench requires Linux with CONFIG_BPF_LSM=y".into());
    }
    if args.first().is_some_and(|arg| arg == "__lsm-probe-worker") {
        #[cfg(target_os = "linux")]
        return lsm::run_probe_worker(&args[1..]);
        #[cfg(not(target_os = "linux"))]
        return Err("__lsm-probe-worker requires Linux".into());
    }
    if args == ["--dry-run"] {
        return dry_run::run();
    }
    if args.iter().any(|arg| arg == "--dry-run") {
        return Err(
            "--dry-run must be used alone; it cannot load BPF or enforce real rules".into(),
        );
    }
    if args.first().is_some_and(|s| s == "__scan-argv") {
        #[cfg(target_os = "linux")]
        {
            let (target, cgroup, allow_any_host) = match args.as_slice() {
                [_, target] => (
                    scan::Target::parse(target)?,
                    scope::TEST_SCOPE.to_owned(),
                    false,
                ),
                [_, target, cgroup] => {
                    scope::validate_scope(cgroup)?;
                    (scan::Target::parse(target)?, cgroup.clone(), false)
                }
                [_, target, cgroup, flag] if flag == "--allow-any-host" => {
                    scope::validate_scope(cgroup)?;
                    (scan::Target::parse(target)?, cgroup.clone(), true)
                }
                _ => return Err("invalid scan worker request".into()),
            };
            return Ok(scan::child(target, &cgroup, allow_any_host)?);
        }
        #[cfg(not(target_os = "linux"))]
        return Err("argv scan requires the dedicated Linux VM".into());
    }
    if args.first().is_some_and(|s| s == "policy") {
        #[cfg(target_os = "linux")]
        return policy::control::client(&args[1..]);
        #[cfg(not(target_os = "linux"))]
        return Err("policy control requires the dedicated Linux VM".into());
    }
    let Some(options) = cli::parse(args.into_iter())? else {
        return Ok(());
    };
    #[cfg(target_os = "linux")]
    return loader::run(options);
    #[cfg(not(target_os = "linux"))]
    {
        let cli::Options {
            object,
            interval,
            samples,
            mode,
            duration,
            reader_delay,
            enforce,
            tui,
            scan_argv,
            initial_rule,
            initial_udp_rules,
            pin_dir,
            keep_pinned_on_exit,
            cgroup,
            allow_any_host,
            log_format,
        } = options;
        let _ = (
            object,
            interval,
            samples,
            mode,
            duration,
            reader_delay,
            enforce,
            tui,
            scan_argv,
            initial_rule,
            initial_udp_rules,
            pin_dir,
            keep_pinned_on_exit,
            cgroup,
            allow_any_host,
            log_format,
        );
        Err("eBPF loading requires the dedicated Linux VM".into())
    }
}
