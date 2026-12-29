// SPDX-License-Identifier: MIT
//! Userspace loader, double-buffered policy controller, and `L-03` independent oracle
//! benchmark for Aya Pure-Rust eBPF LSM (`bprm_check_security`, `file_open`, `socket_connect`).

use crate::btf_layout::{KernelLsmOffsets, bpf_lsm_active_from_list, load_kernel_lsm_offsets};
use aya::{
    Btf, Ebpf,
    maps::{Array, HashMap, PerCpuArray},
    programs::{Lsm, links::FdLink},
};
use std::fs;
use std::net::{Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::time::{Duration, Instant};
use veil_warden_common::*;

type Error = Box<dyn std::error::Error>;

pub fn check_bpf_lsm_preflight() -> Result<String, Error> {
    let raw = fs::read_to_string("/sys/kernel/security/lsm")
        .map_err(|e| format!("cannot read /sys/kernel/security/lsm: {e}"))?;
    let trimmed = raw.trim().to_owned();
    if !bpf_lsm_active_from_list(&trimmed) {
        return Err(format!(
            "eBPF LSM (`bpf`) is NOT active in /sys/kernel/security/lsm (`{trimmed}`); fail-closed"
        )
        .into());
    }
    Ok(trimmed)
}

pub(crate) fn file_inode_key(path: &Path) -> Result<InodeKey, Error> {
    let meta = fs::metadata(path)?;
    Ok(inode_key(st_dev_to_kernel_dev_t(meta.dev()), meta.ino()))
}

const CGROUP2_SUPER_MAGIC: i64 = 0x6367_7270;

pub(crate) fn cgroup_id_of_dir(dir: &Path) -> Result<u64, Error> {
    use rustix::fs::{Mode, OFlags, fstat, fstatfs, open};
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = open(dir, flags, Mode::empty()).map_err(|e| {
        format!(
            "failed to open cgroup directory {}: {}",
            dir.display(),
            std::io::Error::from_raw_os_error(e.raw_os_error())
        )
    })?;
    let sfs = fstatfs(&fd).map_err(|e| {
        format!(
            "failed to fstatfs cgroup directory {}: {}",
            dir.display(),
            std::io::Error::from_raw_os_error(e.raw_os_error())
        )
    })?;
    if sfs.f_type != CGROUP2_SUPER_MAGIC {
        return Err(format!(
            "cgroup path {} is not on cgroup2 filesystem (f_type=0x{:x}, expected 0x{:x})",
            dir.display(),
            sfs.f_type,
            CGROUP2_SUPER_MAGIC
        )
        .into());
    }
    let st = fstat(&fd).map_err(|e| {
        format!(
            "failed to fstat cgroup directory {}: {}",
            dir.display(),
            std::io::Error::from_raw_os_error(e.raw_os_error())
        )
    })?;
    let ino = st.st_ino;
    if ino <= 1 {
        return Err(format!(
            "refusing root or invalid cgroup directory {} (st_ino={ino})",
            dir.display()
        )
        .into());
    }
    Ok(ino)
}

pub(crate) fn attach_lsm_hook(
    bpf: &mut Ebpf,
    btf: &Btf,
    prog_name: &str,
    hook: &str,
) -> Result<FdLink, Error> {
    let prog: &mut Lsm = bpf
        .program_mut(prog_name)
        .ok_or_else(|| format!("missing eBPF LSM program `{prog_name}`"))?
        .try_into()?;
    prog.load(hook, btf)?;
    let link_id = prog.attach()?;
    Ok(prog.take_link(link_id)?.into())
}

pub(crate) fn populate_layout(bpf: &mut Ebpf, offsets: KernelLsmOffsets) -> Result<(), Error> {
    let mut layout =
        Array::<_, u32>::try_from(bpf.map_mut("LSM_LAYOUT").ok_or("LSM_LAYOUT map missing")?)?;
    layout.set(LAYOUT_BPRM_FILE, offsets.bprm_file, 0)?;
    layout.set(LAYOUT_FILE_INODE, offsets.file_inode, 0)?;
    layout.set(LAYOUT_INODE_SB, offsets.inode_sb, 0)?;
    layout.set(LAYOUT_INODE_INO, offsets.inode_ino, 0)?;
    layout.set(LAYOUT_SB_DEV, offsets.sb_dev, 0)?;
    layout.set(LAYOUT_SOCKET_TYPE, offsets.socket_type, 0)?;
    layout.set(LAYOUT_SOCKET_SK, offsets.socket_sk, 0)?;
    layout.set(LAYOUT_SK_FAMILY, offsets.sk_family, 0)?;
    layout.set(LAYOUT_READY, 1, 0)?;
    Ok(())
}

/// Pure-Rust child probe worker (never spawns Python or shell).
pub fn run_probe_worker(args: &[String]) -> Result<(), Error> {
    let cgroup_procs = Path::new(args.first().ok_or("missing cgroup.procs path")?);
    let action = args.get(1).map(String::as_str).ok_or("missing action")?;
    let target = args.get(2).map(String::as_str).ok_or("missing target")?;
    // Move self into the dedicated scoped test cgroup if specified (not "-").
    if cgroup_procs != Path::new("-") {
        fs::write(cgroup_procs, format!("{}\n", std::process::id()))?;
    }
    match action {
        "exec" => {
            let status = Command::new(target).status();
            match status {
                Ok(st) if st.success() => std::process::exit(0),
                Ok(_) => std::process::exit(10),
                Err(e) if e.raw_os_error() == Some(1) => std::process::exit(1), // EPERM
                Err(_) => std::process::exit(20),
            }
        }
        "open" => match fs::read(target) {
            Ok(_) => std::process::exit(0),
            Err(e) if e.raw_os_error() == Some(1) => std::process::exit(1), // EPERM
            Err(_) => std::process::exit(20),
        },
        "connect4" => {
            let port: u16 = target.parse()?;
            match TcpStream::connect_timeout(
                &SocketAddr::from(([127, 0, 0, 1], port)),
                Duration::from_millis(500),
            ) {
                Ok(_) => std::process::exit(0),
                Err(e) if e.raw_os_error() == Some(1) => std::process::exit(1),
                Err(_) => std::process::exit(20),
            }
        }
        "connect6_mapped" => {
            let port: u16 = target.parse()?;
            let mapped = Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x7f00, 0x0001);
            match TcpStream::connect_timeout(
                &SocketAddr::from((mapped, port)),
                Duration::from_millis(500),
            ) {
                Ok(_) => std::process::exit(0),
                Err(e) if e.raw_os_error() == Some(1) => std::process::exit(1),
                Err(_) => std::process::exit(20),
            }
        }
        "connect_abstract_unix" => {
            use std::os::linux::net::SocketAddrExt;
            use std::os::unix::net::{SocketAddr as UnixAddr, UnixStream};
            let addr = UnixAddr::from_abstract_name(target.as_bytes())?;
            match UnixStream::connect_addr(&addr) {
                Ok(_) => std::process::exit(0),
                Err(e) if e.raw_os_error() == Some(1) => std::process::exit(1), // EPERM
                Err(_) => std::process::exit(20),
            }
        }
        "connect_fs_unix" => {
            use std::os::unix::net::UnixStream;
            match UnixStream::connect(target) {
                Ok(_) => std::process::exit(0),
                Err(e) if e.raw_os_error() == Some(1) => std::process::exit(1), // EPERM
                Err(_) => std::process::exit(20),
            }
        }
        _ => Err("unknown probe worker action".into()),
    }
}

fn invoke_worker(exe: &Path, cgroup_procs: &str, action: &str, target: &str) -> i32 {
    Command::new(exe)
        .args(["__lsm-probe-worker", cgroup_procs, action, target])
        .status()
        .ok()
        .and_then(|s| s.code())
        .unwrap_or(99)
}

fn count_bpftool_lsm_links() -> Option<usize> {
    let out = Command::new("bpftool")
        .args(["link", "list"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    Some(
        text.lines()
            .filter(|l| l.contains("attach_type lsm_mac") || l.contains("tracing"))
            .count(),
    )
}

/// Run the full `L-03` Aya eBPF LSM real-kernel verification suite (`veil-warden lsm-bench`).
pub fn run_lsm_bench(args: &[String]) -> Result<(), Error> {
    let mut object: Option<PathBuf> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--object" => object = Some(PathBuf::from(iter.next().ok_or("missing --object")?)),
            "--out" => out_path = Some(PathBuf::from(iter.next().ok_or("missing --out")?)),
            "--check-only" => {
                let lsm = check_bpf_lsm_preflight()?;
                let offsets = load_kernel_lsm_offsets()?;
                println!(
                    "{{\"bpf_lsm_active\":true,\"lsm\":\"{lsm}\",\"offsets\":{{\"bprm_file\":{},\"file_inode\":{},\"inode_sb\":{},\"inode_ino\":{},\"sb_dev\":{}}}}}",
                    offsets.bprm_file,
                    offsets.file_inode,
                    offsets.inode_sb,
                    offsets.inode_ino,
                    offsets.sb_dev
                );
                return Ok(());
            }
            other => return Err(format!("unknown lsm-bench flag: {other}").into()),
        }
    }
    let obj_path = object.ok_or("lsm-bench requires --object PATH")?;
    let active_lsm = check_bpf_lsm_preflight()?;
    let offsets = load_kernel_lsm_offsets()?;
    let exe = std::env::current_exe()?;
    let pid = std::process::id();

    let links_before = count_bpftool_lsm_links().unwrap_or(0);

    // Prepare isolated synthetic workspace + binaries (allowed ELF, rogue ELF, protected secret + hardlink).
    let work_dir = PathBuf::from(format!("/tmp/veil-lv10-l03-{pid}"));
    let _ = fs::remove_dir_all(&work_dir);
    fs::create_dir_all(&work_dir)?;
    let allowed_bin = work_dir.join("allowed_true");
    let rogue_bin = work_dir.join("rogue_true");
    fs::copy("/bin/true", &allowed_bin)?;
    fs::copy("/bin/true", &rogue_bin)?;
    let secret_file = work_dir.join("synthetic_secret.key");
    let secret_hardlink = work_dir.join("hardlink_alias.txt");
    let normal_file = work_dir.join("normal_workspace.txt");
    fs::write(&secret_file, b"SYNTHETIC-KERNEL-LSM-SECRET\n")?;
    fs::hard_link(&secret_file, &secret_hardlink)?;
    fs::write(&normal_file, b"normal-allowed-data\n")?;

    // Dual-stack IPv6 listener with IPV6_V6ONLY=0 accepts both IPv4 127.0.0.1 and ::ffff:127.0.0.1.
    let denied_listener = TcpListener::bind("[::]:0")?;
    let denied_port = denied_listener.local_addr()?.port();
    let allowed_listener = TcpListener::bind("127.0.0.1:0")?;
    let allowed_port = allowed_listener.local_addr()?.port();
    let stop_net = Arc::new(AtomicBool::new(false));
    let s1 = stop_net.clone();
    let _t1 = std::thread::spawn(move || {
        let _ = denied_listener.set_nonblocking(true);
        while !s1.load(Ordering::Relaxed) {
            let _ = denied_listener.accept();
            std::thread::sleep(Duration::from_millis(2));
        }
    });
    let s2 = stop_net.clone();
    let _t2 = std::thread::spawn(move || {
        let _ = allowed_listener.set_nonblocking(true);
        while !s2.load(Ordering::Relaxed) {
            let _ = allowed_listener.accept();
            std::thread::sleep(Duration::from_millis(2));
        }
    });

    // Dedicated test cgroup so host processes are never affected.
    let cg_dir = PathBuf::from(format!("/sys/fs/cgroup/veil-lv10-lsm-{pid}"));
    let _ = fs::remove_dir(&cg_dir);
    fs::create_dir(&cg_dir)?;
    let cg_procs = cg_dir.join("cgroup.procs");
    let cg_procs_str = cg_procs.to_string_lossy().into_owned();
    let cg_id = cgroup_id_of_dir(&cg_dir)?;

    let allowed_bin_s = allowed_bin.to_string_lossy().into_owned();
    let rogue_bin_s = rogue_bin.to_string_lossy().into_owned();
    let secret_s = secret_file.to_string_lossy().into_owned();
    let hardlink_s = secret_hardlink.to_string_lossy().into_owned();
    let normal_s = normal_file.to_string_lossy().into_owned();
    let denied_port_s = denied_port.to_string();
    let allowed_port_s = allowed_port.to_string();

    // === BEFORE (Control: no LSM attached) ===
    let before_rogue_exec_ok = invoke_worker(&exe, &cg_procs_str, "exec", &rogue_bin_s) == 0;
    let before_secret_open_ok = invoke_worker(&exe, &cg_procs_str, "open", &secret_s) == 0;
    let before_hardlink_open_ok = invoke_worker(&exe, &cg_procs_str, "open", &hardlink_s) == 0;
    let before_denied_v4_ok = invoke_worker(&exe, &cg_procs_str, "connect4", &denied_port_s) == 0;
    let before_denied_v6m_ok =
        invoke_worker(&exe, &cg_procs_str, "connect6_mapped", &denied_port_s) == 0;

    // === AFTER (Load & attach Aya Pure-Rust eBPF LSM) ===
    let btf = Btf::from_sys_fs()?;
    let mut bpf = crate::loader::load_ebpf(&obj_path)?;
    populate_layout(&mut bpf, offsets)?;

    let allowed_key = file_inode_key(&allowed_bin)?;
    let secret_key = file_inode_key(&secret_file)?;
    let mut ip4_loop = [0u8; 16];
    ip4_loop[..4].copy_from_slice(&[127, 0, 0, 1]);
    let deny_net_key = rule_key(ip4_loop, 4, denied_port, TCP);

    {
        let mut mode: Array<_, u32> = Array::try_from(bpf.map_mut("LSM_MODE").ok_or("LSM_MODE")?)?;
        mode.set(0, LSM_MODE_ENFORCE, 0)?;
        let mut bank: Array<_, u32> =
            Array::try_from(bpf.map_mut("LSM_ACTIVE_BANK").ok_or("LSM_ACTIVE_BANK")?)?;
        bank.set(0, 0, 0)?;
        let mut scoped: HashMap<_, u64, u32> = HashMap::try_from(
            bpf.map_mut("LSM_SCOPED_CGROUPS")
                .ok_or("LSM_SCOPED_CGROUPS")?,
        )?;
        scoped.insert(cg_id, 1, 0)?;

        // Populate both banks identically so 1,000 bank swaps have zero unprotected window.
        for name in ["LSM_EXEC_ALLOW_0", "LSM_EXEC_ALLOW_1"] {
            let mut m: HashMap<_, InodeKey, u32> =
                HashMap::try_from(bpf.map_mut(name).ok_or(name)?)?;
            m.insert(allowed_key, 1, 0)?;
        }
        for name in ["LSM_FILE_DENY_0", "LSM_FILE_DENY_1"] {
            let mut m: HashMap<_, InodeKey, u32> =
                HashMap::try_from(bpf.map_mut(name).ok_or(name)?)?;
            m.insert(secret_key, 1, 0)?;
        }
        for name in ["LSM_NET_DENY_0", "LSM_NET_DENY_1"] {
            let mut m: HashMap<_, RuleKey, u32> =
                HashMap::try_from(bpf.map_mut(name).ok_or(name)?)?;
            m.insert(deny_net_key, 1, 0)?;
        }
    }

    let link_bprm = attach_lsm_hook(&mut bpf, &btf, "lsm_bprm_check", "bprm_check_security")?;
    let link_file = attach_lsm_hook(&mut bpf, &btf, "lsm_file_open", "file_open")?;
    let link_sock = attach_lsm_hook(&mut bpf, &btf, "lsm_socket_connect", "socket_connect")?;
    let links_while_active = count_bpftool_lsm_links().unwrap_or(0);

    let trials = 10usize;
    let mut after_allowed_exec_ok = 0usize;
    let mut after_rogue_exec_denied = 0usize;
    let mut after_secret_open_denied = 0usize;
    let mut after_hardlink_open_denied = 0usize;
    let mut after_normal_open_ok = 0usize;
    let mut after_denied_v4_denied = 0usize;
    let mut after_denied_v6m_denied = 0usize;
    let mut after_allowed_tcp_ok = 0usize;

    for _ in 0..trials {
        if invoke_worker(&exe, &cg_procs_str, "exec", &allowed_bin_s) == 0 {
            after_allowed_exec_ok += 1;
        }
        if invoke_worker(&exe, &cg_procs_str, "exec", &rogue_bin_s) == 1 {
            after_rogue_exec_denied += 1;
        }
        if invoke_worker(&exe, &cg_procs_str, "open", &secret_s) == 1 {
            after_secret_open_denied += 1;
        }
        if invoke_worker(&exe, &cg_procs_str, "open", &hardlink_s) == 1 {
            after_hardlink_open_denied += 1;
        }
        if invoke_worker(&exe, &cg_procs_str, "open", &normal_s) == 0 {
            after_normal_open_ok += 1;
        }
        if invoke_worker(&exe, &cg_procs_str, "connect4", &denied_port_s) == 1 {
            after_denied_v4_denied += 1;
        }
        if invoke_worker(&exe, &cg_procs_str, "connect6_mapped", &denied_port_s) == 1 {
            after_denied_v6m_denied += 1;
        }
        if invoke_worker(&exe, &cg_procs_str, "connect4", &allowed_port_s) == 0 {
            after_allowed_tcp_ok += 1;
        }
    }

    // Out-of-scope host safety check: outside test cgroup, zero false denials.
    let out_of_scope_misblocks = [
        invoke_worker(&exe, "-", "exec", &rogue_bin_s) != 0,
        invoke_worker(&exe, "-", "open", &secret_s) != 0,
        invoke_worker(&exe, "-", "connect4", &denied_port_s) != 0,
    ]
    .into_iter()
    .filter(|&b| b)
    .count();

    // Double-buffer swap stress: 1,000 rapid bank swaps while concurrent probes hit protected secret.
    let swap_done = Arc::new(AtomicBool::new(false));
    let swap_leaks = Arc::new(AtomicU64::new(0));
    let swap_probes = Arc::new(AtomicU64::new(0));
    let sd = swap_done.clone();
    let sl = swap_leaks.clone();
    let sp = swap_probes.clone();
    let exe_c = exe.clone();
    let cg_c = cg_procs_str.clone();
    let sec_c = secret_s.clone();
    let probe_thread = std::thread::spawn(move || {
        while !sd.load(Ordering::Relaxed) || sp.load(Ordering::Relaxed) < 25 {
            sp.fetch_add(1, Ordering::Relaxed);
            if invoke_worker(&exe_c, &cg_c, "open", &sec_c) == 0 {
                sl.fetch_add(1, Ordering::Relaxed);
            }
        }
    });
    let mut bank_map: Array<_, u32> =
        Array::try_from(bpf.map_mut("LSM_ACTIVE_BANK").ok_or("LSM_ACTIVE_BANK")?)?;
    for i in 0u32..1000 {
        bank_map.set(0, i & 1, 0)?;
        if i % 50 == 0 {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    swap_done.store(true, Ordering::Relaxed);
    let _ = probe_thread.join();
    let double_buffer_swap_leaks = swap_leaks.load(Ordering::Relaxed);
    let double_buffer_swap_probes = swap_probes.load(Ordering::Relaxed);

    // Closed-loop Kill-Switch cgroup revocation test: even previously allowed operations now fail -EPERM.
    let ks_start = Instant::now();
    {
        let mut revoked: HashMap<_, u64, u32> = HashMap::try_from(
            bpf.map_mut("LSM_REVOKED_CGROUPS")
                .ok_or("LSM_REVOKED_CGROUPS")?,
        )?;
        revoked.insert(cg_id, 1, 0)?;
    }
    let ks_exec_denied = invoke_worker(&exe, &cg_procs_str, "exec", &allowed_bin_s) == 1;
    let ks_open_denied = invoke_worker(&exe, &cg_procs_str, "open", &normal_s) == 1;
    let ks_net_denied = invoke_worker(&exe, &cg_procs_str, "connect4", &allowed_port_s) == 1;
    let killswitch_latency_us = ks_start.elapsed().as_micros() as u64;
    let killswitch_all_denied = ks_exec_denied && ks_open_denied && ks_net_denied;

    let stats_map: PerCpuArray<_, u64> =
        PerCpuArray::try_from(bpf.map("LSM_STATS").ok_or("LSM_STATS")?)?;
    let stat_denied: u64 = stats_map.get(&LSM_STAT_DENIED, 0)?.iter().copied().sum();

    // Clean detach: dropping FdLinks detaches all 3 LSM programs deterministically.
    drop(link_bprm);
    drop(link_file);
    drop(link_sock);
    drop(bpf);
    stop_net.store(true, Ordering::Relaxed);
    let _ = fs::remove_dir(&cg_dir);
    let _ = fs::remove_dir_all(&work_dir);

    let links_after = count_bpftool_lsm_links().unwrap_or(0);
    let kernel_release = fs::read_to_string("/proc/sys/kernel/osrelease")
        .unwrap_or_default()
        .trim()
        .to_owned();

    let passed = before_rogue_exec_ok
        && before_secret_open_ok
        && before_hardlink_open_ok
        && before_denied_v4_ok
        && before_denied_v6m_ok
        && after_allowed_exec_ok == trials
        && after_rogue_exec_denied == trials
        && after_secret_open_denied == trials
        && after_hardlink_open_denied == trials
        && after_normal_open_ok == trials
        && after_denied_v4_denied == trials
        && after_denied_v6m_denied == trials
        && after_allowed_tcp_ok == trials
        && out_of_scope_misblocks == 0
        && double_buffer_swap_leaks == 0
        && killswitch_all_denied
        && links_after == links_before;

    let json = format!(
        concat!(
            "{{\n",
            "  \"schema_version\": \"lv10-m2-ebpf-lsm-v1\",\n",
            "  \"os\": \"linux\",\n",
            "  \"arch\": \"{}\",\n",
            "  \"kernel_release\": \"{}\",\n",
            "  \"active_lsm_stack\": \"{}\",\n",
            "  \"btf_offsets\": {{\"bprm_file\": {}, \"file_inode\": {}, \"inode_sb\": {}, \"inode_ino\": {}, \"sb_dev\": {}}},\n",
            "  \"trials\": {},\n",
            "  \"before_control\": {{\"rogue_exec_ok\": {}, \"secret_open_ok\": {}, \"hardlink_open_ok\": {}, \"denied_v4_ok\": {}, \"denied_v6_mapped_ok\": {}}},\n",
            "  \"after_lsm\": {{\n",
            "    \"allowed_exec_ok\": {},\n",
            "    \"rogue_exec_denied\": {},\n",
            "    \"secret_open_denied\": {},\n",
            "    \"hardlink_open_denied\": {},\n",
            "    \"normal_open_ok\": {},\n",
            "    \"denied_v4_denied\": {},\n",
            "    \"denied_v6_mapped_denied\": {},\n",
            "    \"allowed_tcp_ok\": {},\n",
            "    \"out_of_scope_misblocks\": {},\n",
            "    \"double_buffer_swaps\": 1000,\n",
            "    \"double_buffer_swap_probes\": {},\n",
            "    \"double_buffer_swap_leaks\": {},\n",
            "    \"killswitch_all_denied\": {},\n",
            "    \"killswitch_latency_us\": {},\n",
            "    \"kernel_stat_denied_total\": {}\n",
            "  }},\n",
            "  \"bpftool_links_before\": {},\n",
            "  \"bpftool_links_active\": {},\n",
            "  \"bpftool_links_after\": {},\n",
            "  \"passed\": {}\n",
            "}}\n"
        ),
        std::env::consts::ARCH,
        kernel_release,
        active_lsm,
        offsets.bprm_file,
        offsets.file_inode,
        offsets.inode_sb,
        offsets.inode_ino,
        offsets.sb_dev,
        trials,
        before_rogue_exec_ok,
        before_secret_open_ok,
        before_hardlink_open_ok,
        before_denied_v4_ok,
        before_denied_v6m_ok,
        after_allowed_exec_ok,
        after_rogue_exec_denied,
        after_secret_open_denied,
        after_hardlink_open_denied,
        after_normal_open_ok,
        after_denied_v4_denied,
        after_denied_v6m_denied,
        after_allowed_tcp_ok,
        out_of_scope_misblocks,
        double_buffer_swap_probes,
        double_buffer_swap_leaks,
        killswitch_all_denied,
        killswitch_latency_us,
        stat_denied,
        links_before,
        links_while_active,
        links_after,
        passed
    );

    if let Some(p) = out_path {
        if let Some(parent) = p.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        fs::write(&p, &json)?;
    }
    print!("{json}");
    if passed {
        Ok(())
    } else {
        Err("L-03 eBPF LSM verification failed".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cgroup_id_of_dir_rejects_non_cgroup2_and_symlinks() {
        let dir = std::env::temp_dir().join(format!("warden-cg-id-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // Regular directory outside cgroup2 must be rejected.
        assert!(cgroup_id_of_dir(&dir).is_err());

        // Symlink to a directory must be rejected by O_NOFOLLOW.
        let sym = dir.join("sym");
        std::os::unix::fs::symlink(&dir, &sym).unwrap();
        assert!(cgroup_id_of_dir(&sym).is_err());

        // Root cgroup directory (if cgroup2 is mounted) must be rejected (st_ino <= 1).
        let cg_root = Path::new("/sys/fs/cgroup");
        if cg_root.is_dir() {
            assert!(cgroup_id_of_dir(cg_root).is_err());
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
