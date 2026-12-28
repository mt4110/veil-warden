// SPDX-License-Identifier: MIT
use crate::cli::{Mode, Options};
use crate::scope;
use aya::{
    Ebpf, EbpfLoader,
    maps::PerCpuArray,
    programs::{CgroupAttachMode, CgroupSkb, CgroupSkbAttachType, links::FdLink},
};
use std::{
    fs::{self, File},
    io::{self, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};
use veil_warden_common::COUNTER_INDEX;

pub fn run(options: Options) -> Result<(), Box<dyn std::error::Error>> {
    let hostname = fs::read_to_string("/etc/hostname").ok();
    if !scope::host_allowed(hostname.as_deref(), options.allow_any_host) {
        return Err(
            "loader is restricted to veil-warden-sandbox unless --allow-any-host and --cgroup are set"
                .into(),
        );
    }
    scope::validate_scope(&options.cgroup)?;
    let release = fs::read_to_string("/proc/sys/kernel/osrelease")?;
    let mut parts = release.trim().split('.');
    let version = (
        parts.next().ok_or("kernel major missing")?.parse::<u32>()?,
        parts.next().ok_or("kernel minor missing")?.parse::<u32>()?,
    );
    if version
        < if options.mode == Mode::Connect {
            (5, 8)
        } else {
            (5, 7)
        }
    {
        return Err("counter requires Linux >=5.7; connect RingBuf requires >=5.8".into());
    }
    let cgroup = scope::open_cgroup_dir(&options.cgroup)?;
    // Install handlers before attaching. SIGKILL relies on kernel FD closure.
    let stop = Arc::new(AtomicBool::new(false));
    let int = signal_hook::flag::register(signal_hook::consts::SIGINT, stop.clone())?;
    let term = signal_hook::flag::register(signal_hook::consts::SIGTERM, stop.clone())?;
    let result = match options.mode {
        Mode::Counter => observe(options, &stop, cgroup),
        Mode::Connect => crate::events::run(options, &stop, cgroup),
    };
    signal_hook::low_level::unregister(int);
    signal_hook::low_level::unregister(term);
    result
}
pub(crate) fn load_ebpf(path: &std::path::Path) -> Result<Ebpf, Box<dyn std::error::Error>> {
    if !crate::cli::is_regular_non_symlink(path) {
        return Err("eBPF object must exist as a non-symlink regular file".into());
    }
    Ok(Ebpf::load_file(path)?)
}

pub(crate) fn load_ebpf_with_pinned_maps(
    path: &std::path::Path,
    pinned_maps: &[(&str, &std::path::Path)],
) -> Result<Ebpf, Box<dyn std::error::Error>> {
    if !crate::cli::is_regular_non_symlink(path) {
        return Err("eBPF object must exist as a non-symlink regular file".into());
    }
    let mut loader = EbpfLoader::new();
    for &(name, pin_path) in pinned_maps {
        loader.map_pin_path(name, pin_path);
    }
    Ok(loader.load_file(path)?)
}

fn observe(
    options: Options,
    stop: &AtomicBool,
    cgroup: File,
) -> Result<(), Box<dyn std::error::Error>> {
    let instance = File::create("/run/veil-warden-counter.lock")?;
    instance.try_lock()?;
    let cgroup_path = scope::cgroup_path(&options.cgroup);
    let mut bpf = load_ebpf(&options.object)?;
    let program: &mut CgroupSkb = bpf
        .program_mut("count_egress")
        .ok_or("count_egress program missing")?
        .try_into()?;
    program.load()?;
    // Aya 0.14 maps Single to flags=0. For BPF_LINK_CREATE the kernel
    // itself adds ALLOW_MULTI; passing that flag here would be EINVAL.
    // Linux >= 5.7 was checked above: never use legacy PROG_ATTACH.
    let id = program.attach(
        &cgroup,
        CgroupSkbAttachType::Egress,
        CgroupAttachMode::Single,
    )?;
    // Conversion fails for legacy PROG_ATTACH: fail closed rather than leave a persistent attachment.
    let link: FdLink = program.take_link(id)?.try_into()?;
    let counters: PerCpuArray<_, u64> =
        PerCpuArray::try_from(bpf.take_map("COUNTERS").ok_or("COUNTERS missing")?)?;
    let mut stdout = io::stdout().lock();
    writeln!(
        stdout,
        "{}",
        crate::output::format_attached(
            options.log_format,
            "counter",
            &cgroup_path.display().to_string(),
            1,
            "egress_skb",
            "observe",
            options.allow_any_host,
        )
    )?;
    stdout.flush()?;
    let mut emitted = 0;
    let mut previous = 0;
    while !stop.load(Ordering::Relaxed) {
        let values = counters.get(&COUNTER_INDEX, 0)?;
        let total: u128 = values.iter().map(|v| u128::from(*v)).sum();
        writeln!(
            stdout,
            "{}",
            crate::output::format_counter(
                options.log_format,
                &options.cgroup,
                total,
                total.saturating_sub(previous),
            )
        )?;
        stdout.flush()?;
        previous = total;
        emitted += 1;
        if options.samples != 0 && emitted >= options.samples {
            break;
        }
        let deadline = Instant::now() + options.interval;
        while !stop.load(Ordering::Relaxed) && Instant::now() < deadline {
            std::thread::sleep(
                deadline
                    .saturating_duration_since(Instant::now())
                    .min(std::time::Duration::from_millis(20)),
            );
        }
    }
    drop(link);
    writeln!(
        stdout,
        "{}",
        crate::output::format_detached(options.log_format, "counter")
    )?;
    Ok(())
}
