// SPDX-License-Identifier: MIT
//! Production eBPF LSM enforcement subcommand (`veil-warden lsm enforce`) (`C-1`, `H-1`).
//!
//! Attaches all 5 Pure-Rust Aya eBPF LSM hooks synchronously inside the kernel:
//! 1. `bprm_check_security` (inode-keyed execution allowlist, fail-closed on read/layout error)
//! 2. `file_open` (inode-keyed sensitive file denylist, fail-closed on read/layout error)
//! 3. `socket_connect` (TCP destination allowlist/denylist, fail-closed on read error)
//! 4. `socket_sendmsg` (unconnected UDP/DNS/QUIC destination allowlist/denylist, fail-closed)
//! 5. `ptrace_access_check` (blocks `ptrace` / cross-process memory inspection in scoped cgroup)

use crate::btf_layout::load_kernel_lsm_offsets;
use crate::lsm::{
    attach_lsm_hook, cgroup_id_of_dir, check_bpf_lsm_preflight, file_inode_key, populate_layout,
};
use aya::{
    Btf,
    maps::{Array, HashMap, MapInfo, MapType, PerCpuArray},
    programs::links::{FdLink, PinnedLink},
};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, OnceLock,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use veil_warden_common::*;

const MAX_PRESIGN_LIST_BYTES: usize = 256 * 1024;

type Error = Box<dyn std::error::Error>;

pub const LSM_ENFORCE_USAGE: &str = "\
Usage:
  veil-warden lsm enforce --object PATH --cgroup CGROUP_DIR [OPTIONS]

Options:
  --net-mode allowlist|denylist   Network policy mode (default: allowlist)
  --allow-exec PATH               Allow ELF executable by (dev, ino) (repeatable)
  --deny-file PATH                Deny file open by (dev, ino) (repeatable)
  --net-rule IP:PORT[/tcp|/udp]   Allowlist or denylist endpoint rule (repeatable)
  --lan-lateral-guard             Block unauthorized LAN lateral movement (RFC1918/link-local/CGNAT/ULA ports 22,445,2049,6443)
  --lan-allow IP:PORT[/tcp|/udp]  Explicitly allowlist an authorized LAN hub/management endpoint (repeatable; also synced into net allowlist when --net-mode allowlist)
  --presign-list PATH             Newline-delimited verified executable list (from veil-presign)
  --kill-flag-file PATH           If this file exists, immediately revoke cgroup in kernel
  --duration-secs N               Run for N seconds then cleanly detach (omit to run until SIGINT/SIGTERM)
  --ready-file PATH               Write JSON readiness metadata once all 5 LSM hooks are attached
  --pin-dir PATH                  Pin all 5 LSM links under bpffs (/sys/fs/bpf/...) for zero-window handoff
                                  (recommended: start new instance with same --pin-dir, wait for its --ready-file,
                                   then SIGTERM old instance so Kill-Switch stays monitored with zero orphan risk)
  --keep-pinned-on-exit           Keep pinned LSM links active in kernel on exit (emergency stop/start mode; requires --pin-dir)
  --unpin-only                    Remove pinned LSM links under --pin-dir and exit cleanly";

#[derive(Debug, Clone)]
pub struct LsmEnforceConfig {
    pub object: PathBuf,
    pub cgroup_dir: PathBuf,
    pub net_mode: u32,
    pub allow_exec_paths: Vec<PathBuf>,
    pub deny_file_paths: Vec<PathBuf>,
    pub net_rules: Vec<RuleKey>,
    pub lan_lateral_guard: bool,
    pub lan_allow_rules: Vec<RuleKey>,
    pub kill_flag_file: Option<PathBuf>,
    pub duration_secs: Option<u64>,
    pub ready_file: Option<PathBuf>,
    pub pin_dir: Option<PathBuf>,
    pub keep_pinned_on_exit: bool,
    pub unpin_only: bool,
}

pub fn parse_net_rule(spec: &str) -> Result<RuleKey, Error> {
    let (addr_port, proto) = match spec.rsplit_once('/') {
        Some((lhs, "udp" | "UDP")) => (lhs, UDP),
        Some((lhs, "tcp" | "TCP")) => (lhs, TCP),
        Some((_, other)) => {
            return Err(format!("unsupported protocol `{other}` (expected tcp or udp)").into());
        }
        None => (spec, TCP),
    };
    let (ip_str, port_str) = addr_port
        .rsplit_once(':')
        .ok_or_else(|| format!("invalid net rule `{spec}` (expected IP:PORT[/tcp|/udp])"))?;
    let ip_clean = ip_str.trim_start_matches('[').trim_end_matches(']');
    crate::policy::key_with_protocol(ip_clean, port_str, proto)
}

fn read_presign_list(path: &Path) -> Result<Vec<PathBuf>, Error> {
    let file = crate::cli::open_regular_readonly(path, "presign-list")?;
    let mut bytes = Vec::new();
    file.take((MAX_PRESIGN_LIST_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_PRESIGN_LIST_BYTES {
        return Err(format!(
            "presign-list exceeds maximum size of {MAX_PRESIGN_LIST_BYTES} bytes: {}",
            path.display()
        )
        .into());
    }
    let text = std::str::from_utf8(&bytes)?;
    let mut paths = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            paths.push(PathBuf::from(trimmed));
        }
    }
    Ok(paths)
}

fn effective_net_map_rules(cfg: &LsmEnforceConfig) -> Result<Vec<RuleKey>, Error> {
    let mut rules = Vec::with_capacity(cfg.net_rules.len() + cfg.lan_allow_rules.len());
    for &k in &cfg.net_rules {
        if !rules.contains(&k) {
            rules.push(k);
        }
    }
    if cfg.net_mode == LSM_NET_MODE_ALLOWLIST {
        for &k in &cfg.lan_allow_rules {
            if !rules.contains(&k) {
                rules.push(k);
            }
        }
    }
    if rules.len() > LSM_POLICY_CAPACITY as usize {
        return Err(
            format!("combined network rules exceed capacity ({LSM_POLICY_CAPACITY})").into(),
        );
    }
    Ok(rules)
}

pub fn parse_enforce_args(args: &[String]) -> Result<Option<LsmEnforceConfig>, Error> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        println!("{LSM_ENFORCE_USAGE}");
        return Ok(None);
    }
    let mut object: Option<PathBuf> = None;
    let mut cgroup_dir: Option<PathBuf> = None;
    let mut net_mode = LSM_NET_MODE_ALLOWLIST;
    let mut allow_exec_paths = Vec::new();
    let mut deny_file_paths = Vec::new();
    let mut net_rules = Vec::new();
    let mut lan_lateral_guard = false;
    let mut lan_allow_rules = Vec::new();
    let mut kill_flag_file = None;
    let mut duration_secs = None;
    let mut ready_file = None;
    let mut pin_dir = None;
    let mut keep_pinned_on_exit = false;
    let mut unpin_only = false;

    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--object" => object = Some(PathBuf::from(iter.next().ok_or("missing --object")?)),
            "--cgroup" => cgroup_dir = Some(PathBuf::from(iter.next().ok_or("missing --cgroup")?)),
            "--net-mode" => match iter.next().ok_or("missing --net-mode")?.as_str() {
                "allowlist" => net_mode = LSM_NET_MODE_ALLOWLIST,
                "denylist" => net_mode = LSM_NET_MODE_DENYLIST,
                other => {
                    return Err(format!(
                        "invalid --net-mode `{other}` (expected allowlist|denylist)"
                    )
                    .into());
                }
            },
            "--allow-exec" => {
                allow_exec_paths.push(PathBuf::from(iter.next().ok_or("missing --allow-exec")?));
            }
            "--deny-file" => {
                deny_file_paths.push(PathBuf::from(iter.next().ok_or("missing --deny-file")?));
            }
            "--net-rule" => {
                net_rules.push(parse_net_rule(iter.next().ok_or("missing --net-rule")?)?);
            }
            "--lan-lateral-guard" => {
                lan_lateral_guard = true;
            }
            "--lan-allow" => {
                let k = parse_net_rule(iter.next().ok_or("missing --lan-allow")?)?;
                if lan_allow_rules.contains(&k) {
                    return Err("duplicate --lan-allow rule".into());
                }
                if lan_allow_rules.len() >= LSM_POLICY_CAPACITY as usize {
                    return Err(format!(
                        "--lan-allow rules exceed capacity ({LSM_POLICY_CAPACITY})"
                    )
                    .into());
                }
                lan_allow_rules.push(k);
                lan_lateral_guard = true;
            }
            "--presign-list" => {
                let list_path = PathBuf::from(iter.next().ok_or("missing --presign-list")?);
                allow_exec_paths.extend(read_presign_list(&list_path)?);
            }
            "--kill-flag-file" => {
                kill_flag_file = Some(PathBuf::from(
                    iter.next().ok_or("missing --kill-flag-file")?,
                ));
            }
            "--duration-secs" => {
                duration_secs = Some(iter.next().ok_or("missing --duration-secs")?.parse()?);
            }
            "--ready-file" => {
                ready_file = Some(PathBuf::from(iter.next().ok_or("missing --ready-file")?));
            }
            "--pin-dir" => {
                pin_dir = Some(PathBuf::from(iter.next().ok_or("missing --pin-dir")?));
            }
            "--keep-pinned-on-exit" => {
                keep_pinned_on_exit = true;
            }
            "--unpin-only" => {
                unpin_only = true;
            }
            other => return Err(format!("unknown lsm enforce flag `{other}`").into()),
        }
    }

    if keep_pinned_on_exit && pin_dir.is_none() {
        return Err("--keep-pinned-on-exit requires --pin-dir PATH".into());
    }
    if unpin_only {
        if pin_dir.is_none() {
            return Err("--unpin-only requires --pin-dir PATH".into());
        }
        return Ok(Some(LsmEnforceConfig {
            object: object.unwrap_or_default(),
            cgroup_dir: cgroup_dir.unwrap_or_default(),
            net_mode,
            allow_exec_paths,
            deny_file_paths,
            net_rules,
            lan_lateral_guard,
            lan_allow_rules,
            kill_flag_file,
            duration_secs,
            ready_file,
            pin_dir,
            keep_pinned_on_exit: false,
            unpin_only: true,
        }));
    }

    let object = object.ok_or("lsm enforce requires --object PATH")?;
    let cgroup_dir = cgroup_dir.ok_or("lsm enforce requires --cgroup CGROUP_DIR")?;
    let cfg = LsmEnforceConfig {
        object,
        cgroup_dir,
        net_mode,
        allow_exec_paths,
        deny_file_paths,
        net_rules,
        lan_lateral_guard,
        lan_allow_rules,
        kill_flag_file,
        duration_secs,
        ready_file,
        pin_dir,
        keep_pinned_on_exit,
        unpin_only: false,
    };
    let _ = effective_net_map_rules(&cfg)?;
    Ok(Some(cfg))
}

const LSM_PIN_PREFIXES: [&str; 5] = [
    "lsm_bprm",
    "lsm_file",
    "lsm_connect",
    "lsm_sendmsg",
    "lsm_ptrace",
];

/// Stateful eBPF maps shared across overlapping `veil-warden` generations via bpffs pins
/// when `--pin-dir` is enabled. Sharing `LSM_APPROVED_SOCKETS` eliminates `EPERM` races on
/// already-connected sockets during overlap handoff, and sharing `LSM_REVOKED_CGROUPS` keeps
/// Kill-Switch revocations active without any window across restarts.
const LSM_SHARED_MAP_PINS: [(&str, &str); 2] = [
    ("LSM_APPROVED_SOCKETS", "lsm_approved_sockets"),
    ("LSM_REVOKED_CGROUPS", "lsm_revoked_cgroups"),
];

enum OwnedLsmLink {
    Unpinned(FdLink),
    Pinned { path: PathBuf, link: PinnedLink },
}

impl OwnedLsmLink {
    /// Finalize this link on shutdown. Returns `true` when the pin had already been
    /// retired by a newer overlapping `veil-warden` generation (clean overlap handoff).
    fn finish(self, keep_pinned: bool) -> bool {
        match self {
            Self::Unpinned(link) => {
                drop(link);
                false
            }
            Self::Pinned { path, link } => {
                if keep_pinned {
                    // Leave bpffs link pinned for emergency stop/start restart;
                    // dropping PinnedLink does not unlink the bpffs entry.
                    drop(link);
                    false
                } else if !path.exists() {
                    // Already superseded and unlinked by a newer overlapping generation;
                    // dropping PinnedLink closes our FD cleanly without touching the new pins.
                    drop(link);
                    true
                } else if let Err(err) = link.unpin() {
                    if !path.exists() {
                        true
                    } else {
                        eprintln!(
                            "veil-warden: failed to unpin lsm link {}: {err}",
                            path.display()
                        );
                        false
                    }
                } else {
                    false
                }
            }
        }
    }
}

fn is_lsm_pin_name(name: &str) -> bool {
    LSM_PIN_PREFIXES
        .iter()
        .any(|p| name == *p || name.starts_with(&format!("{p}_")))
}

fn is_lsm_shared_map_pin_name(name: &str) -> bool {
    LSM_SHARED_MAP_PINS
        .iter()
        .any(|(_, pin_name)| name == *pin_name)
}

fn validate_existing_shared_map_pin(path: &Path, expected_map_name: &str) -> Result<(), Error> {
    let info = MapInfo::from_pin(path).map_err(|e| {
        format!(
            "failed to inspect existing pinned map {} ({expected_map_name}): {e}",
            path.display()
        )
    })?;
    let map_type = info.map_type().map_err(|e| {
        format!(
            "unsupported map type for existing pinned map {} ({expected_map_name}): {e}",
            path.display()
        )
    })?;
    if !matches!(map_type, MapType::Hash | MapType::LruHash)
        || info.key_size() != 8
        || info.value_size() != 4
    {
        return Err(format!(
            "incompatible existing pinned map at {} ({expected_map_name}): type={map_type:?}, key_size={}, value_size={}",
            path.display(),
            info.key_size(),
            info.value_size()
        )
        .into());
    }
    Ok(())
}

fn has_remaining_lsm_link_pins(pin_dir: &Path) -> bool {
    fs::read_dir(pin_dir).ok().is_some_and(|entries| {
        entries
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .any(|name| is_lsm_pin_name(&name))
    })
}

fn remove_shared_map_pins(pin_dir: &Path) -> usize {
    let mut removed = 0usize;
    for (_, pin_name) in LSM_SHARED_MAP_PINS {
        let p = pin_dir.join(pin_name);
        if p.exists() {
            if let Err(err) = fs::remove_file(&p) {
                eprintln!(
                    "veil-warden: failed to remove shared lsm map pin {}: {err}",
                    p.display()
                );
            } else {
                removed += 1;
            }
        }
    }
    removed
}

fn pin_lsm_links_with_handoff(
    pin_dir: &Path,
    links: [(&str, FdLink); 5],
) -> Result<[OwnedLsmLink; 5], Error> {
    let _dir_fd = crate::scope::open_or_create_pin_dir(pin_dir)?;
    let pid = std::process::id();
    let mut pinned: Vec<(PathBuf, PinnedLink)> = Vec::with_capacity(5);
    let mut current_names: Vec<String> = Vec::with_capacity(5);

    // Pin all 5 newly attached LSM links with generation suffix BEFORE retiring
    // any stale pins from a prior instance (zero unprotected window).
    for (prefix, link) in links {
        let name = format!("{prefix}_{pid}");
        let path = pin_dir.join(&name);
        match link.pin(&path) {
            Ok(p) => {
                pinned.push((path, p));
                current_names.push(name);
            }
            Err(e) => {
                for (rollback_path, p) in pinned {
                    if let Err(unpin_err) = p.unpin() {
                        eprintln!(
                            "veil-warden: rollback unpin failed for {}: {unpin_err}",
                            rollback_path.display()
                        );
                    }
                }
                return Err(e.into());
            }
        }
    }

    // All 5 new links are attached and pinned; safely retire stale pins.
    if let Ok(entries) = fs::read_dir(pin_dir) {
        for entry in entries.flatten() {
            let fname = entry.file_name();
            let Some(s) = fname.to_str() else {
                continue;
            };
            if is_lsm_pin_name(s)
                && !current_names.iter().any(|cur| cur == s)
                && let Err(err) = fs::remove_file(entry.path())
            {
                eprintln!(
                    "veil-warden: failed to remove stale lsm pin {}: {err}",
                    entry.path().display()
                );
            }
        }
    }

    let mut iter = pinned
        .into_iter()
        .map(|(path, link)| OwnedLsmLink::Pinned { path, link });
    Ok([
        iter.next().unwrap(),
        iter.next().unwrap(),
        iter.next().unwrap(),
        iter.next().unwrap(),
        iter.next().unwrap(),
    ])
}

fn unpin_lsm_dir(pin_dir: &Path) -> Result<usize, Error> {
    crate::scope::validate_pin_dir(pin_dir)?;
    if !pin_dir.exists() {
        return Ok(0);
    }
    let mut removed = 0usize;
    for entry in fs::read_dir(pin_dir)?.flatten() {
        let fname = entry.file_name();
        let Some(s) = fname.to_str() else {
            continue;
        };
        if is_lsm_pin_name(s) || is_lsm_shared_map_pin_name(s) {
            fs::remove_file(entry.path())?;
            removed += 1;
        }
    }
    let _ = fs::remove_dir(pin_dir);
    Ok(removed)
}

pub fn run_lsm_enforce(args: &[String]) -> Result<(), Error> {
    let Some(cfg) = parse_enforce_args(args)? else {
        return Ok(());
    };
    if cfg.unpin_only {
        let dir = cfg.pin_dir.as_ref().ok_or("missing --pin-dir")?;
        let removed = unpin_lsm_dir(dir)?;
        println!(
            "{{\"event\":\"lsm_unpin_only\",\"pin_dir\":\"{}\",\"removed_links\":{removed}}}",
            dir.display()
        );
        return Ok(());
    }
    let active_lsm = check_bpf_lsm_preflight()?;
    let offsets = load_kernel_lsm_offsets()?;
    let cg_id = cgroup_id_of_dir(&cfg.cgroup_dir)?;

    let btf = Btf::from_sys_fs()?;
    let mut created_map_pins: Vec<PathBuf> = Vec::new();
    let mut bpf = if let Some(pin_dir) = &cfg.pin_dir {
        let _dir_fd = crate::scope::open_or_create_pin_dir(pin_dir)?;
        let pin_paths: Vec<(&str, PathBuf)> = LSM_SHARED_MAP_PINS
            .iter()
            .map(|&(map_name, pin_name)| (map_name, pin_dir.join(pin_name)))
            .collect();
        for (map_name, pin_path) in &pin_paths {
            if pin_path.exists() {
                validate_existing_shared_map_pin(pin_path, map_name)?;
            } else {
                created_map_pins.push(pin_path.clone());
            }
        }
        let pin_refs: Vec<(&str, &Path)> = pin_paths
            .iter()
            .map(|(name, p)| (*name, p.as_path()))
            .collect();
        match crate::loader::load_ebpf_with_pinned_maps(&cfg.object, &pin_refs) {
            Ok(loaded) => loaded,
            Err(err) => {
                for p in &created_map_pins {
                    let _ = fs::remove_file(p);
                }
                return Err(err);
            }
        }
    } else {
        crate::loader::load_ebpf(&cfg.object)?
    };
    let rollback_created_maps = |pins: &[PathBuf]| {
        for p in pins {
            let _ = fs::remove_file(p);
        }
    };
    let setup_and_attach_res: Result<[OwnedLsmLink; 5], Error> = (|| {
        populate_layout(&mut bpf, offsets)?;

        {
            let mut mode: Array<_, u32> =
                Array::try_from(bpf.map_mut("LSM_MODE").ok_or("LSM_MODE")?)?;
            mode.set(0, LSM_MODE_ENFORCE, 0)?;
            let mut net_mode: Array<_, u32> =
                Array::try_from(bpf.map_mut("LSM_NET_MODE").ok_or("LSM_NET_MODE")?)?;
            net_mode.set(0, cfg.net_mode, 0)?;
            let mut bank: Array<_, u32> =
                Array::try_from(bpf.map_mut("LSM_ACTIVE_BANK").ok_or("LSM_ACTIVE_BANK")?)?;
            bank.set(0, 0, 0)?;
            let mut scoped: HashMap<_, u64, u32> = HashMap::try_from(
                bpf.map_mut("LSM_SCOPED_CGROUPS")
                    .ok_or("LSM_SCOPED_CGROUPS")?,
            )?;
            scoped.insert(cg_id, 1, 0)?;

            for exec_path in &cfg.allow_exec_paths {
                let key = file_inode_key(exec_path)?;
                for name in ["LSM_EXEC_ALLOW_0", "LSM_EXEC_ALLOW_1"] {
                    let mut m: HashMap<_, InodeKey, u32> =
                        HashMap::try_from(bpf.map_mut(name).ok_or(name)?)?;
                    m.insert(key, 1, 0)?;
                }
            }
            for deny_path in &cfg.deny_file_paths {
                let key = file_inode_key(deny_path)?;
                for name in ["LSM_FILE_DENY_0", "LSM_FILE_DENY_1"] {
                    let mut m: HashMap<_, InodeKey, u32> =
                        HashMap::try_from(bpf.map_mut(name).ok_or(name)?)?;
                    m.insert(key, 1, 0)?;
                }
            }
            let effective_net_rules = effective_net_map_rules(&cfg)?;
            for &net_key in &effective_net_rules {
                for name in ["LSM_NET_DENY_0", "LSM_NET_DENY_1"] {
                    let mut m: HashMap<_, RuleKey, u32> =
                        HashMap::try_from(bpf.map_mut(name).ok_or(name)?)?;
                    m.insert(net_key, 1, 0)?;
                }
            }
            let lan_cfg = if cfg.lan_lateral_guard {
                LanLateralConfig::hardened_default()
            } else {
                LanLateralConfig::disabled()
            };
            let mut lan_cfg_map: Array<_, u32> = Array::try_from(
                bpf.map_mut("LSM_LAN_GUARD_CFG")
                    .ok_or("LSM_LAN_GUARD_CFG")?,
            )?;
            lan_cfg_map.set(LAN_CFG_ENABLED, lan_cfg.enabled, 0)?;
            lan_cfg_map.set(LAN_CFG_PORT_MASK, lan_cfg.port_mask, 0)?;
            lan_cfg_map.set(LAN_CFG_SCOPE_MASK, lan_cfg.scope_mask, 0)?;
            for &allow_key in &cfg.lan_allow_rules {
                for name in ["LSM_LAN_ALLOW_0", "LSM_LAN_ALLOW_1"] {
                    let mut m: HashMap<_, RuleKey, u32> =
                        HashMap::try_from(bpf.map_mut(name).ok_or(name)?)?;
                    m.insert(allow_key, 1, 0)?;
                }
            }
        }

        let link_bprm = attach_lsm_hook(&mut bpf, &btf, "lsm_bprm_check", "bprm_check_security")?;
        let link_file = attach_lsm_hook(&mut bpf, &btf, "lsm_file_open", "file_open")?;
        let link_conn = attach_lsm_hook(&mut bpf, &btf, "lsm_socket_connect", "socket_connect")?;
        let link_send = attach_lsm_hook(&mut bpf, &btf, "lsm_socket_sendmsg", "socket_sendmsg")?;
        let link_ptrace = attach_lsm_hook(
            &mut bpf,
            &btf,
            "lsm_ptrace_access_check",
            "ptrace_access_check",
        )?;

        if let Some(pin_dir) = &cfg.pin_dir {
            pin_lsm_links_with_handoff(
                pin_dir,
                [
                    ("lsm_bprm", link_bprm),
                    ("lsm_file", link_file),
                    ("lsm_connect", link_conn),
                    ("lsm_sendmsg", link_send),
                    ("lsm_ptrace", link_ptrace),
                ],
            )
        } else {
            Ok([
                OwnedLsmLink::Unpinned(link_bprm),
                OwnedLsmLink::Unpinned(link_file),
                OwnedLsmLink::Unpinned(link_conn),
                OwnedLsmLink::Unpinned(link_send),
                OwnedLsmLink::Unpinned(link_ptrace),
            ])
        }
    })();
    let owned_links = match setup_and_attach_res {
        Ok(links) => links,
        Err(err) => {
            rollback_created_maps(&created_map_pins);
            return Err(err);
        }
    };

    let ready_json = format!(
        "{{\"mode\":\"enforce\",\"fail_closed\":true,\"active_lsm\":\"{active_lsm}\",\"cgroup_id\":{cg_id},\"hooks\":5,\"net_mode\":\"{}\",\"allow_exec_count\":{},\"deny_file_count\":{},\"net_rule_count\":{},\"lan_lateral_guard\":{},\"lan_allow_count\":{},\"pinned\":{},\"shared_maps_pinned\":{},\"keep_pinned_on_exit\":{}}}\n",
        if cfg.net_mode == LSM_NET_MODE_ALLOWLIST {
            "allowlist"
        } else {
            "denylist"
        },
        cfg.allow_exec_paths.len(),
        cfg.deny_file_paths.len(),
        cfg.net_rules.len(),
        cfg.lan_lateral_guard,
        cfg.lan_allow_rules.len(),
        cfg.pin_dir.is_some(),
        cfg.pin_dir.is_some(),
        cfg.keep_pinned_on_exit,
    );
    if let Some(rf) = &cfg.ready_file {
        write_atomic_ready(rf, &ready_json)?;
    }
    print!("{ready_json}");

    let stop = Arc::new(AtomicBool::new(false));
    let _ = signal_hook::flag::register(signal_hook::consts::SIGINT, stop.clone());
    let _ = signal_hook::flag::register(signal_hook::consts::SIGTERM, stop.clone());

    let start = Instant::now();
    let mut revoked_applied = false;
    while !stop.load(Ordering::Relaxed) {
        if let Some(dur) = cfg.duration_secs
            && start.elapsed() >= Duration::from_secs(dur)
        {
            break;
        }
        if !revoked_applied
            && let Some(kf) = &cfg.kill_flag_file
            && kf.exists()
        {
            let mut revoked: HashMap<_, u64, u32> = HashMap::try_from(
                bpf.map_mut("LSM_REVOKED_CGROUPS")
                    .ok_or("LSM_REVOKED_CGROUPS")?,
            )?;
            revoked.insert(cg_id, 1, 0)?;
            revoked_applied = true;
        }
        std::thread::sleep(Duration::from_millis(25));
    }

    let stats_map: PerCpuArray<_, u64> =
        PerCpuArray::try_from(bpf.map("LSM_STATS").ok_or("LSM_STATS")?)?;
    let denied_total: u64 = stats_map.get(&LSM_STAT_DENIED, 0)?.iter().copied().sum();
    let attempts_total: u64 = stats_map.get(&LSM_STAT_ATTEMPTS, 0)?.iter().copied().sum();

    let mut handed_off = false;
    for link in owned_links {
        if link.finish(cfg.keep_pinned_on_exit) {
            handed_off = true;
        }
    }
    if !cfg.keep_pinned_on_exit
        && !handed_off
        && let Some(pin_dir) = &cfg.pin_dir
        && !has_remaining_lsm_link_pins(pin_dir)
    {
        let _ = remove_shared_map_pins(pin_dir);
        let _ = fs::remove_dir(pin_dir);
    }
    drop(bpf);

    println!(
        "{{\"event\":\"lsm_enforce_shutdown\",\"cgroup_id\":{cg_id},\"attempts_total\":{attempts_total},\"denied_total\":{denied_total},\"killswitch_revoked\":{revoked_applied},\"kept_pinned\":{},\"handed_off\":{handed_off}}}",
        cfg.keep_pinned_on_exit
    );
    Ok(())
}

static READY_TMP_SEQ: AtomicU64 = AtomicU64::new(0);
static READY_MONOTONIC_EPOCH: OnceLock<Instant> = OnceLock::new();

fn write_atomic_ready(path: &Path, content: &str) -> Result<(), Error> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if let Ok(meta) = fs::symlink_metadata(parent) {
        if meta.is_symlink() || !meta.is_dir() {
            return Err(format!(
                "ready-file parent must be a non-symlink directory: {}",
                parent.display()
            )
            .into());
        }
    } else {
        fs::create_dir_all(parent)?;
        let meta = fs::symlink_metadata(parent)?;
        if meta.is_symlink() || !meta.is_dir() {
            return Err(format!(
                "ready-file parent must be a non-symlink directory: {}",
                parent.display()
            )
            .into());
        }
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.is_symlink() || !meta.is_file())
    {
        return Err(format!(
            "ready-file destination must be a non-symlink regular file: {}",
            path.display()
        )
        .into());
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("ready-file path must end with a valid UTF-8 file name")?;
    let seq = READY_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let mono_nanos = READY_MONOTONIC_EPOCH
        .get_or_init(Instant::now)
        .elapsed()
        .as_nanos();
    let wall_nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let tmp = parent.join(format!(
        ".{file_name}.pid{}.{seq}.{mono_nanos}.{wall_nanos}.ready.tmp",
        std::process::id()
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(crate::cli::unix_open_nofollow_flags())
        .open(&tmp)?;
    if let Err(err) = file
        .write_all(content.as_bytes())
        .and_then(|()| file.sync_all())
    {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(err.into());
    }
    drop(file);
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.is_symlink() || !meta.is_file())
    {
        let _ = fs::remove_file(&tmp);
        return Err(format!(
            "ready-file destination must be a non-symlink regular file: {}",
            path.display()
        )
        .into());
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_net_rule_handles_ipv4_ipv6_tcp_and_udp() {
        let k_tcp = parse_net_rule("127.0.0.1:8080/tcp").unwrap();
        assert_eq!(k_tcp[18], 4);
        assert_eq!(k_tcp[19], TCP);

        let k_udp = parse_net_rule("1.1.1.1:53/udp").unwrap();
        assert_eq!(k_udp[18], 4);
        assert_eq!(k_udp[19], UDP);

        let k_v6 = parse_net_rule("[::1]:443/udp").unwrap();
        assert_eq!(k_v6[18], 6);
        assert_eq!(k_v6[19], UDP);

        // Reject port 0 matching policy::key_with_protocol
        for bad in [
            "127.0.0.1:0/tcp",
            "127.0.0.1:0/udp",
            "127.0.0.1:0",
            "[::1]:0/tcp",
        ] {
            assert!(parse_net_rule(bad).is_err(), "port 0 must fail: {bad}");
        }
    }

    #[test]
    fn lan_allow_syncs_into_net_allowlist_only_in_allowlist_mode() {
        let args: Vec<String> = [
            "--object",
            "/tmp/ebpf.o",
            "--cgroup",
            "/sys/fs/cgroup/agent",
            "--net-rule",
            "127.0.0.1:18080/tcp",
            "--lan-allow",
            "10.0.0.1:6443/tcp",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let allow_cfg = parse_enforce_args(&args).unwrap().unwrap();
        let effective = effective_net_map_rules(&allow_cfg).unwrap();
        assert_eq!(effective.len(), 2);
        assert!(effective.contains(&parse_net_rule("127.0.0.1:18080/tcp").unwrap()));
        assert!(effective.contains(&parse_net_rule("10.0.0.1:6443/tcp").unwrap()));

        let deny_args: Vec<String> = [
            "--object",
            "/tmp/ebpf.o",
            "--cgroup",
            "/sys/fs/cgroup/agent",
            "--net-mode",
            "denylist",
            "--net-rule",
            "198.51.100.1:443/tcp",
            "--lan-allow",
            "10.0.0.1:6443/tcp",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let deny_cfg = parse_enforce_args(&deny_args).unwrap().unwrap();
        let deny_effective = effective_net_map_rules(&deny_cfg).unwrap();
        assert_eq!(deny_effective.len(), 1);
        assert!(deny_effective.contains(&parse_net_rule("198.51.100.1:443/tcp").unwrap()));
    }

    #[test]
    fn write_atomic_ready_and_read_presign_list_reject_symlinks_and_oversized_inputs() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "warden-lsm-enforce-hardening-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let ready = dir.join("ready.json");
        write_atomic_ready(&ready, "{\"ok\":true}\n").unwrap();
        assert_eq!(fs::read_to_string(&ready).unwrap(), "{\"ok\":true}\n");
        let mode = fs::symlink_metadata(&ready).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        // Symlink destination and symlink parent must be rejected.
        let sym_dest = dir.join("ready-sym.json");
        std::os::unix::fs::symlink(&ready, &sym_dest).unwrap();
        assert!(write_atomic_ready(&sym_dest, "{}").is_err());

        let real_sub = dir.join("real-sub");
        fs::create_dir_all(&real_sub).unwrap();
        let sym_dir = dir.join("sym-sub");
        std::os::unix::fs::symlink(&real_sub, &sym_dir).unwrap();
        assert!(write_atomic_ready(&sym_dir.join("out.json"), "{}").is_err());

        // Presign list reader: accepts regular file, rejects symlink & oversized file.
        let list = dir.join("presign.txt");
        fs::write(&list, "# comment\n/usr/bin/true\n\n/usr/bin/false\n").unwrap();
        let parsed = read_presign_list(&list).unwrap();
        assert_eq!(
            parsed,
            vec![
                PathBuf::from("/usr/bin/true"),
                PathBuf::from("/usr/bin/false")
            ]
        );
        let sym_list = dir.join("presign-sym.txt");
        std::os::unix::fs::symlink(&list, &sym_list).unwrap();
        assert!(read_presign_list(&sym_list).is_err());

        let big_list = dir.join("presign-big.txt");
        fs::write(&big_list, vec![b'a'; MAX_PRESIGN_LIST_BYTES + 1]).unwrap();
        assert!(read_presign_list(&big_list).is_err());

        let fifo_list = dir.join("presign.fifo");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo_list)
                .status()
                .unwrap()
                .success()
        );
        assert!(read_presign_list(&fifo_list).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_enforce_args_defaults_to_allowlist_mode() {
        let args: Vec<String> = [
            "--object",
            "/tmp/ebpf.o",
            "--cgroup",
            "/sys/fs/cgroup/agent",
            "--net-rule",
            "127.0.0.1:18080/tcp",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let cfg = parse_enforce_args(&args).unwrap().unwrap();
        assert_eq!(cfg.net_mode, LSM_NET_MODE_ALLOWLIST);
        assert_eq!(cfg.net_rules.len(), 1);
        assert!(!cfg.lan_lateral_guard);
        assert!(cfg.lan_allow_rules.is_empty());
        assert!(cfg.pin_dir.is_none());
        assert!(!cfg.keep_pinned_on_exit);

        let lan_args: Vec<String> = [
            "--object",
            "/tmp/ebpf.o",
            "--cgroup",
            "/sys/fs/cgroup/agent",
            "--lan-lateral-guard",
            "--lan-allow",
            "10.0.0.1:6443/tcp",
            "--lan-allow",
            "[fd00::1]:22/tcp",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let lan_cfg = parse_enforce_args(&lan_args).unwrap().unwrap();
        assert!(lan_cfg.lan_lateral_guard);
        assert_eq!(lan_cfg.lan_allow_rules.len(), 2);
    }

    #[test]
    fn parse_enforce_args_supports_pin_handoff_and_rejects_keep_without_pin_dir() {
        let bad: Vec<String> = [
            "--object",
            "/tmp/ebpf.o",
            "--cgroup",
            "/sys/fs/cgroup/agent",
            "--keep-pinned-on-exit",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        assert!(parse_enforce_args(&bad).is_err());

        let ok: Vec<String> = [
            "--object",
            "/tmp/ebpf.o",
            "--cgroup",
            "/sys/fs/cgroup/agent",
            "--pin-dir",
            "/sys/fs/bpf/veil-warden-lsm",
            "--keep-pinned-on-exit",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let cfg = parse_enforce_args(&ok).unwrap().unwrap();
        assert_eq!(
            cfg.pin_dir.as_deref(),
            Some(Path::new("/sys/fs/bpf/veil-warden-lsm"))
        );
        assert!(cfg.keep_pinned_on_exit);
        assert!(!cfg.unpin_only);

        let unpin: Vec<String> = ["--unpin-only", "--pin-dir", "/sys/fs/bpf/veil-warden-lsm"]
            .into_iter()
            .map(String::from)
            .collect();
        let cfg_u = parse_enforce_args(&unpin).unwrap().unwrap();
        assert!(cfg_u.unpin_only);
    }

    #[test]
    fn shared_map_pin_names_are_disjoint_from_link_pin_names() {
        for (_, map_pin) in LSM_SHARED_MAP_PINS {
            assert!(is_lsm_shared_map_pin_name(map_pin));
            assert!(
                !is_lsm_pin_name(map_pin),
                "shared map pin `{map_pin}` must not be treated as a retireable link pin"
            );
        }
        for prefix in LSM_PIN_PREFIXES {
            assert!(is_lsm_pin_name(prefix));
            assert!(is_lsm_pin_name(&format!("{prefix}_12345")));
            assert!(!is_lsm_shared_map_pin_name(prefix));
            assert!(!is_lsm_shared_map_pin_name(&format!("{prefix}_12345")));
        }
    }
}
