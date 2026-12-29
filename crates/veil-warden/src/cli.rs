// SPDX-License-Identifier: MIT
use std::{
    ffi::OsStr,
    path::{Path, PathBuf},
    time::Duration,
};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Counter,
    Connect,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFormat {
    Text,
    Json,
}
#[derive(Debug)]
pub struct Options {
    pub object: PathBuf,
    pub enforce: bool,
    pub tui: bool,
    pub scan_argv: Option<crate::scan::Target>,
    pub initial_rule: Option<veil_warden_common::RuleKey>,
    pub initial_udp_rules: Vec<veil_warden_common::RuleKey>,
    pub pin_dir: Option<PathBuf>,
    pub keep_pinned_on_exit: bool,
    pub cgroup: String,
    pub allow_any_host: bool,
    pub log_format: LogFormat,
    pub mode: Mode,
    pub duration: Duration,
    pub reader_delay: Duration,
    pub interval: Duration,
    /// Zero means run until SIGINT/SIGTERM.
    pub samples: u64,
}
pub fn parse(
    args: impl Iterator<Item = String>,
) -> Result<Option<Options>, Box<dyn std::error::Error>> {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|path| path.parent().map(Path::to_path_buf));
    parse_with_exe(args, exe_dir.as_deref())
}

pub(crate) fn is_regular_non_symlink(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file() && !meta.is_symlink())
}

#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn unix_open_nofollow_flags() -> i32 {
    #[cfg(target_os = "linux")]
    {
        rustix::fs::OFlags::NOFOLLOW.bits() as i32
    }
    #[cfg(target_os = "macos")]
    {
        // macOS <sys/fcntl.h>: O_NOFOLLOW = 0x0100
        0x0100
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        0
    }
}

#[cfg(unix)]
pub(crate) fn unix_open_nofollow_nonblock_flags() -> i32 {
    #[cfg(target_os = "linux")]
    {
        (rustix::fs::OFlags::NOFOLLOW.bits() | rustix::fs::OFlags::NONBLOCK.bits()) as i32
    }
    #[cfg(target_os = "macos")]
    {
        // macOS <sys/fcntl.h>: O_NONBLOCK = 0x0004, O_NOFOLLOW = 0x0100
        0x0004 | 0x0100
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        0
    }
}

/// Open a regular non-symlink file read-only with `O_NOFOLLOW | O_NONBLOCK` on Unix
/// followed by `fstat` (`is_file()`) verification to prevent symlink/FIFO swap races.
pub(crate) fn open_regular_readonly(
    path: &Path,
    label: &str,
) -> Result<std::fs::File, Box<dyn std::error::Error>> {
    if !is_regular_non_symlink(path) {
        return Err(format!(
            "{label} must be a regular non-symlink file: {}",
            path.display()
        )
        .into());
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(unix_open_nofollow_nonblock_flags());
    }
    let file = opts.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(format!(
            "{label} must be a regular non-symlink file: {}",
            path.display()
        )
        .into());
    }
    Ok(file)
}

fn is_dir_non_symlink(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir() && !meta.is_symlink())
}

fn resolve_bundled_object(exe_dir: &Path) -> Option<PathBuf> {
    let same_dir = exe_dir.join("veil-warden-ebpf");
    if is_regular_non_symlink(&same_dir) {
        return Some(same_dir);
    }
    if exe_dir.file_name() == Some(OsStr::new("bin"))
        && let Some(prefix) = exe_dir.parent()
    {
        let lib = prefix.join("lib");
        let pkg_dir = lib.join("veil-warden");
        let bundled = pkg_dir.join("veil-warden-ebpf");
        if is_dir_non_symlink(&lib)
            && is_dir_non_symlink(&pkg_dir)
            && is_regular_non_symlink(&bundled)
        {
            return Some(bundled);
        }
    }
    None
}

fn parse_with_exe(
    args: impl Iterator<Item = String>,
    exe_dir: Option<&Path>,
) -> Result<Option<Options>, Box<dyn std::error::Error>> {
    let mut args = args;
    let mut object = None;
    let mut enforce = false;
    let mut tui = false;
    let mut scan_argv = None;
    let mut initial_rule = None;
    let mut initial_udp_rules: Vec<veil_warden_common::RuleKey> = Vec::new();
    let mut pin_dir = None;
    let mut keep_pinned_on_exit = false;
    let mut cgroup = None;
    let mut allow_any_host = false;
    let mut log_format = None;
    let mut interval = 1000;
    let mut samples = 0;
    let mut mode = Mode::Counter;
    let mut duration = 0;
    let mut reader_delay = 0;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--tui" => tui = true,
            "--scan-argv" if scan_argv.is_none() => {
                scan_argv = Some(crate::scan::Target::parse(
                    &args.next().ok_or("missing scan target")?,
                )?)
            }
            "--enforce" => enforce = true,
            "--allow-any-host" => allow_any_host = true,
            "--log-format" if log_format.is_none() => {
                log_format = Some(match args.next().ok_or("missing log format")?.as_str() {
                    "text" => LogFormat::Text,
                    "json" => LogFormat::Json,
                    _ => return Err("log format must be text or json".into()),
                });
            }
            "--cgroup" if cgroup.is_none() => {
                let value = args.next().ok_or("missing cgroup path")?;
                crate::scope::validate_scope(&value)?;
                cgroup = Some(value);
            }
            "--deny" if initial_rule.is_none() => {
                let ip = args.next().ok_or("missing deny IP")?;
                let port = args.next().ok_or("missing deny port")?;
                initial_rule = Some(crate::policy::key(&ip, &port)?);
            }
            "--deny-udp" => {
                let ip = args.next().ok_or("missing deny-udp IP")?;
                let port = args.next().ok_or("missing deny-udp port")?;
                let k = crate::policy::key_with_protocol(&ip, &port, veil_warden_common::UDP)?;
                if initial_udp_rules.contains(&k) {
                    return Err("duplicate --deny-udp rule".into());
                }
                if initial_udp_rules.len() >= veil_warden_common::POLICY_CAPACITY as usize {
                    return Err("too many --deny-udp rules (max 16)".into());
                }
                initial_udp_rules.push(k);
            }
            "--pin-dir" if pin_dir.is_none() => {
                let value = PathBuf::from(args.next().ok_or("missing pin-dir path")?);
                crate::scope::validate_pin_dir(&value)?;
                pin_dir = Some(value);
            }
            "--keep-pinned-on-exit" => keep_pinned_on_exit = true,
            "connect" if mode == Mode::Counter => mode = Mode::Connect,
            "--duration-ms" => duration = args.next().ok_or("missing duration")?.parse()?,
            "--reader-delay-ms" => {
                reader_delay = args.next().ok_or("missing reader delay")?.parse()?
            }
            "--version" | "-V" => {
                println!(
                    "veil-warden {} (commit {})",
                    env!("CARGO_PKG_VERSION"),
                    env!("VEIL_GIT_SHA")
                );
                return Ok(None);
            }
            "--help" | "-h" => {
                println!("Read-only preflight / 読み取り専用診断: veil-warden diagnose --help");
                println!(
                    "veil-warden [--object PATH] [--cgroup /slice/app.service] [--allow-any-host] [--log-format text|json] [--interval-ms 10..60000] [--samples N]\nStandalone --dry-run: in-memory TUI tutorial (no BPF, sockets, or real rules).\nOmitted --object auto-detects a non-symlink veil-warden-ebpf next to the binary or in ../lib/veil-warden/.\nDefault: egress SKB counter. Add connect for TCP/UDP connect & UDP sendmsg attempts.\nconnect: [--duration-ms 0..600000] [--reader-delay-ms 0..1000 diagnostic]\nDefault observe; connect [--tui] [--enforce] [--deny IP PORT] [--deny-udp IP PORT] [--pin-dir /sys/fs/bpf/... [--keep-pinned-on-exit]].\nconnect: [--scan-argv PID:START_TICKS] one explicit target-process snapshot; warning only.\nRuntime: policy [--allow-any-host] list | add IP PORT [tcp|udp] | remove IP PORT [tcp|udp] | add-udp IP PORT | remove-udp IP PORT | replace IP PORT [IP PORT ...].\nSigned bundle: policy-bundle verify --bundle PATH --envelope PATH --public-key PATH [--min-epoch N] [--presign-bin BIN] [--now-unix TS] [--allow-any-host] [--json].\nLAN lateral guard: lan-guard eval [--mode enforce|observe] [--ports 22,445,2049,6443] [--allow IP:PORT[/tcp|/udp]]... [--probe IP:PORT[/tcp|/udp]]... [--probe-file PATH] [--json]."
                );
                return Ok(None);
            }
            "--object" => object = Some(PathBuf::from(args.next().ok_or("missing object path")?)),
            "--interval-ms" => interval = args.next().ok_or("missing interval")?.parse()?,
            "--samples" => samples = args.next().ok_or("missing samples")?.parse()?,
            _ => return Err(format!("unknown argument: {arg}").into()),
        }
    }
    if !(10..=60000).contains(&interval) {
        return Err("interval must be 10..60000 ms".into());
    }
    if duration > 600000 || reader_delay > 1000 {
        return Err("duration/delay exceeds limit".into());
    }
    if (mode == Mode::Connect && samples != 0)
        || (mode == Mode::Counter && (duration != 0 || reader_delay != 0))
    {
        return Err("--samples is for the counter; duration/delay are for connect".into());
    }
    if (tui
        || enforce
        || initial_rule.is_some()
        || !initial_udp_rules.is_empty()
        || pin_dir.is_some()
        || keep_pinned_on_exit
        || scan_argv.is_some())
        && mode != Mode::Connect
    {
        return Err("policy requires connect mode".into());
    }
    if (initial_rule.is_some() || !initial_udp_rules.is_empty()) && !enforce {
        return Err("--deny / --deny-udp requires --enforce".into());
    }
    if usize::from(initial_rule.is_some()) + initial_udp_rules.len()
        > veil_warden_common::POLICY_CAPACITY as usize
    {
        return Err("initial deny rules exceed capacity (max 16)".into());
    }
    if pin_dir.is_some() && !enforce {
        return Err("--pin-dir requires --enforce".into());
    }
    if keep_pinned_on_exit && pin_dir.is_none() {
        return Err("--keep-pinned-on-exit requires --pin-dir".into());
    }
    if allow_any_host && cgroup.is_none() {
        return Err("--allow-any-host requires an explicit --cgroup /slice/app.service".into());
    }
    let log_format = log_format.unwrap_or(LogFormat::Text);
    if tui && log_format == LogFormat::Json {
        return Err("--log-format json cannot be combined with --tui".into());
    }
    let object = match object {
        Some(path) => path,
        None => exe_dir
            .and_then(resolve_bundled_object)
            .ok_or("--object is required when no bundled veil-warden-ebpf is found")?,
    };
    Ok(Some(Options {
        enforce,
        tui,
        scan_argv,
        initial_rule,
        initial_udp_rules,
        pin_dir,
        keep_pinned_on_exit,
        cgroup: cgroup.unwrap_or_else(|| crate::scope::TEST_SCOPE.to_owned()),
        allow_any_host,
        log_format,
        mode,
        duration: Duration::from_millis(duration),
        reader_delay: Duration::from_millis(reader_delay),
        object,
        interval: Duration::from_millis(interval),
        samples,
    }))
}
#[cfg(test)]
mod tests {
    use super::*;
    fn args(s: &str) -> impl Iterator<Item = String> {
        s.split_whitespace().map(str::to_owned)
    }
    #[test]
    fn rejects_invalid_or_expanded_scope() {
        for s in [
            "",
            "--object x --interval-ms 0",
            "--object x --interval-ms 60001",
            "--object x --samples -1",
            "--object x --cgroup /",
            "--object x --tui",
            "--object x --scan-argv 1:1",
            "connect --object x --scan-argv all",
            "connect --object x --scan-argv 1:1 --scan-argv 2:2",
            "--object",
        ] {
            assert!(parse(args(s)).is_err(), "{s}");
        }
    }
    #[test]
    fn connect_options_are_bounded() {
        let v = parse(args(
            "connect --object bpf --duration-ms 2000 --reader-delay-ms 500",
        ))
        .unwrap()
        .unwrap();
        assert_eq!(v.mode, Mode::Connect);
        for s in [
            "connect --object bpf --samples 1",
            "connect --object bpf --duration-ms 600001",
            "connect --object bpf --reader-delay-ms 1001",
            "--object bpf --reader-delay-ms 1",
        ] {
            assert!(parse(args(s)).is_err());
        }
    }
    #[test]
    fn enforcement_requires_explicit_connect_mode() {
        for s in [
            "--object bpf --enforce",
            "connect --object bpf --deny 127.0.0.1 443",
            "connect --object bpf --enforce --deny ::1 0",
            "connect --object bpf --enforce --deny ::1 443 --deny ::1 444",
        ] {
            assert!(parse(args(s)).is_err(), "{s}");
        }
        let observed = parse(args("connect --object bpf")).unwrap().unwrap();
        assert!(!observed.enforce && observed.initial_rule.is_none());
        let enforced = parse(args("connect --object bpf --enforce --deny ::1 443"))
            .unwrap()
            .unwrap();
        assert!(enforced.enforce && enforced.initial_rule.is_some() && enforced.pin_dir.is_none());
        let enforced_udp = parse(args(
            "connect --object bpf --enforce --deny ::1 443 --deny-udp 127.0.0.1 443 --deny-udp 127.0.0.1 53",
        ))
        .unwrap()
        .unwrap();
        assert_eq!(enforced_udp.initial_udp_rules.len(), 2);
        assert!(parse(args("connect --object bpf --deny-udp 127.0.0.1 443")).is_err());
        assert!(
            parse(args(
                "connect --object bpf --enforce --deny-udp 127.0.0.1 443 --deny-udp 127.0.0.1 443"
            ))
            .is_err()
        );
        let pinned = parse(args(
            "connect --object bpf --enforce --pin-dir /sys/fs/bpf/veil-warden-test",
        ))
        .unwrap()
        .unwrap();
        assert_eq!(
            pinned.pin_dir.as_deref(),
            Some(Path::new("/sys/fs/bpf/veil-warden-test"))
        );
        assert!(!pinned.keep_pinned_on_exit);
        let pinned_keep = parse(args(
            "connect --object bpf --enforce --pin-dir /sys/fs/bpf/veil-warden-test --keep-pinned-on-exit",
        ))
        .unwrap()
        .unwrap();
        assert!(pinned_keep.keep_pinned_on_exit);
        for bad in [
            "connect --object bpf --pin-dir /sys/fs/bpf/veil-warden-test",
            "connect --object bpf --enforce --pin-dir /tmp/not-bpf",
            "connect --object bpf --enforce --keep-pinned-on-exit",
            "--object bpf --pin-dir /sys/fs/bpf/veil-warden-test",
            "--object bpf --keep-pinned-on-exit",
        ] {
            assert!(parse(args(bad)).is_err(), "{bad}");
        }
    }
    #[test]
    fn finite_run_and_help() {
        let v = parse(args("--object counter --samples 3 --interval-ms 10"))
            .unwrap()
            .unwrap();
        assert_eq!(v.samples, 3);
        assert_eq!(v.interval, Duration::from_millis(10));
        assert_eq!(v.cgroup, crate::scope::TEST_SCOPE);
        assert!(!v.allow_any_host);
        assert!(parse(args("--help")).unwrap().is_none());
    }
    #[test]
    fn custom_cgroup_and_non_sandbox_opt_in() {
        let v = parse(args(
            "connect --object bpf --cgroup /system.slice/app.service --allow-any-host",
        ))
        .unwrap()
        .unwrap();
        assert_eq!(v.cgroup, "/system.slice/app.service");
        assert!(v.allow_any_host);
        for s in [
            "connect --object bpf --allow-any-host",
            "connect --object bpf --cgroup /system.slice",
            "connect --object bpf --cgroup /system.slice/ssh.service",
            "connect --object bpf --cgroup /system.slice/app.service --cgroup /system.slice/other.service",
        ] {
            assert!(parse(args(s)).is_err(), "{s}");
        }
    }
    #[test]
    fn log_format_defaults_to_text_and_rejects_tui_combo() {
        let default = parse(args("connect --object bpf")).unwrap().unwrap();
        assert_eq!(default.log_format, LogFormat::Text);
        let json = parse(args("connect --object bpf --log-format json"))
            .unwrap()
            .unwrap();
        assert_eq!(json.log_format, LogFormat::Json);
        for s in [
            "connect --object bpf --log-format yaml",
            "connect --object bpf --log-format json --log-format text",
            "connect --object bpf --log-format json --tui",
            "connect --object bpf --log-format",
        ] {
            assert!(parse(args(s)).is_err(), "{s}");
        }
    }
    #[test]
    fn auto_detects_bundled_object_and_rejects_symlinks() {
        let base = std::env::temp_dir().join(format!(
            "warden-cli-obj-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let build_dir = base.join("artifacts-build");
        let pkg_bin = base.join("pkg/bin");
        let pkg_lib = base.join("pkg/lib/veil-warden");
        std::fs::create_dir_all(&build_dir).unwrap();
        std::fs::create_dir_all(&pkg_bin).unwrap();
        std::fs::create_dir_all(&pkg_lib).unwrap();

        assert!(parse_with_exe(args("connect"), None).is_err());
        assert!(parse_with_exe(args("connect"), Some(&build_dir)).is_err());

        let same_dir_obj = build_dir.join("veil-warden-ebpf");
        std::fs::write(&same_dir_obj, b"elf").unwrap();
        let detected = parse_with_exe(args("connect"), Some(&build_dir))
            .unwrap()
            .unwrap();
        assert_eq!(detected.object, same_dir_obj);

        let explicit = parse_with_exe(args("connect --object /custom/obj"), Some(&build_dir))
            .unwrap()
            .unwrap();
        assert_eq!(explicit.object, PathBuf::from("/custom/obj"));

        let nix_obj = pkg_lib.join("veil-warden-ebpf");
        std::fs::write(&nix_obj, b"elf").unwrap();
        let detected_nix = parse_with_exe(args("connect"), Some(&pkg_bin))
            .unwrap()
            .unwrap();
        assert_eq!(detected_nix.object, nix_obj);

        let dir_not_file = base.join("dir-obj");
        std::fs::create_dir_all(dir_not_file.join("veil-warden-ebpf")).unwrap();
        assert!(parse_with_exe(args("connect"), Some(&dir_not_file)).is_err());

        #[cfg(unix)]
        {
            let sym_dir = base.join("sym-obj");
            std::fs::create_dir_all(&sym_dir).unwrap();
            std::os::unix::fs::symlink(&same_dir_obj, sym_dir.join("veil-warden-ebpf")).unwrap();
            assert!(parse_with_exe(args("connect"), Some(&sym_dir)).is_err());

            let sym_pkg_bin = base.join("sym-pkg/bin");
            let sym_pkg_lib = base.join("sym-pkg/lib");
            std::fs::create_dir_all(&sym_pkg_bin).unwrap();
            std::os::unix::fs::symlink(base.join("pkg/lib"), &sym_pkg_lib).unwrap();
            assert!(parse_with_exe(args("connect"), Some(&sym_pkg_bin)).is_err());

            let sym_file_bin = base.join("sym-file-pkg/bin");
            let sym_file_lib = base.join("sym-file-pkg/lib/veil-warden");
            std::fs::create_dir_all(&sym_file_bin).unwrap();
            std::fs::create_dir_all(&sym_file_lib).unwrap();
            std::os::unix::fs::symlink(&nix_obj, sym_file_lib.join("veil-warden-ebpf")).unwrap();
            assert!(parse_with_exe(args("connect"), Some(&sym_file_bin)).is_err());
        }

        let _ = std::fs::remove_dir_all(&base);
    }
}
