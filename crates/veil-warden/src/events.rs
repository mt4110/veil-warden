// SPDX-License-Identifier: MIT
use crate::{
    cli::Options,
    decode,
    output::{self, Message, QUEUE_CAPACITY, Snapshot},
};
use aya::{
    Ebpf,
    maps::{Array, HashMap, MapData, PerCpuArray, RingBuf},
    programs::{
        CgroupAttachMode, CgroupSockAddr,
        links::{FdLink, PinnedLink},
    },
};
use std::{
    fs::{self, File},
    io::{self, Write},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::mpsc;
use veil_warden_common::{ENFORCE, STAT_ATTEMPTS, STAT_DENIED, STAT_EMITTED, STAT_RING_DROPPED};
type Error = Box<dyn std::error::Error>;
type StatsMap = PerCpuArray<MapData, u64>;

pub fn run(options: Options, stop: &Arc<AtomicBool>, cgroup: File) -> Result<(), Error> {
    let (mut ui, mut commands) = if options.tui {
        let (ui, commands) =
            crate::tui::runtime::Ui::start(options.enforce, options.cgroup.clone(), stop.clone())?;
        (Some(ui), Some(commands))
    } else {
        (None, None)
    };
    let result = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()?
        .block_on(observe(options, stop, cgroup, ui.as_ref(), &mut commands));
    let frontend = if let Some(ui) = ui.as_mut() {
        if let Err(error) = &result {
            ui.state(|s| s.error = Some(error.to_string()))?;
        }
        ui.finish()
    } else {
        Ok(())
    };
    match (result, frontend) {
        (Err(backend), Err(frontend)) => Err(format!("{backend}; TUI: {frontend}").into()),
        (Err(error), _) => Err(error),
        (_, Err(error)) => Err(error.into()),
        _ => Ok(()),
    }
}
pub(crate) fn attach(bpf: &mut Ebpf, cgroup: &File, name: &str) -> Result<FdLink, Error> {
    let p: &mut CgroupSockAddr = bpf
        .program_mut(name)
        .ok_or("connect program missing")?
        .try_into()?;
    p.load()?;
    // flags=0: the Linux link-create path adds ALLOW_MULTI itself, as in M1.
    let id = p.attach(cgroup, CgroupAttachMode::Single)?;
    Ok(p.take_link(id)?.try_into()?)
}
fn snapshot(map: &StatsMap, mut s: Snapshot) -> Result<Snapshot, Error> {
    let sum = |index| -> Result<u128, Error> {
        Ok(map.get(&index, 0)?.iter().map(|v| u128::from(*v)).sum())
    };
    s.attempted = sum(STAT_ATTEMPTS)?;
    s.denied = sum(STAT_DENIED)?;
    s.emitted = sum(STAT_EMITTED)?;
    s.ring_dropped = sum(STAT_RING_DROPPED)?;
    Ok(s)
}
fn drain(
    ring: &mut RingBuf<MapData>,
    tx: &mpsc::Sender<Message>,
    stats: &mut Snapshot,
) -> Result<bool, Error> {
    // Yield between batches even under a continuous producer load.
    for _ in 0..128 {
        let Some(item) = ring.next() else {
            return Ok(true);
        };
        match decode::decode(&item) {
            Ok(event) => {
                stats.decoded += 1;
                queue_event(tx, event, stats)?;
            }
            Err(_) => stats.decode_errors += 1,
        }
    }
    Ok(false)
}
fn queue_event(
    tx: &mpsc::Sender<Message>,
    event: veil_warden_common::ConnectEvent,
    stats: &mut Snapshot,
) -> Result<(), Error> {
    match tx.try_send(Message::Event(event)) {
        Ok(()) => Ok(()),
        Err(mpsc::error::TrySendError::Full(_)) => {
            stats.queue_dropped += 1;
            Ok(())
        }
        Err(mpsc::error::TrySendError::Closed(_)) => Err("output worker stopped".into()),
    }
}
enum OwnedLink {
    Unpinned(FdLink),
    Pinned(PinnedLink),
}

impl OwnedLink {
    fn finish(self, keep_pinned: bool) {
        match self {
            Self::Unpinned(link) => drop(link),
            Self::Pinned(pinned) => {
                if keep_pinned {
                    // Intentionally leave the bpffs entry pinned for zero-downtime
                    // graceful restart; dropping PinnedLink does not unlink it.
                    drop(pinned);
                } else if let Err(err) = pinned.unpin() {
                    eprintln!("veil-warden: failed to unpin bpffs link on exit: {err}");
                }
            }
        }
    }
}

fn pin_links_with_handoff(
    pin_dir: &Path,
    links: [(&str, FdLink); 4],
) -> Result<[OwnedLink; 4], Error> {
    let _dir_fd = crate::scope::open_or_create_pin_dir(pin_dir)?;
    let pid = std::process::id();
    // Linux bpffs rejects '.' in pinned object names with EPERM (kernel/bpf/inode.c),
    // so use '_' as the generation separator.
    let mut pinned: Vec<(std::path::PathBuf, PinnedLink)> = Vec::with_capacity(4);
    let mut current_names: Vec<String> = Vec::with_capacity(4);

    // Pin all new (already attached, ALLOW_MULTI) links to generation-specific
    // names BEFORE removing any stale pins from a previous instance. If any
    // pin fails, roll back newly pinned links so prior pinned links remain active.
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

    // All new links are now attached AND pinned; safely retire stale pins
    // left behind by a prior SIGKILL'd or --keep-pinned-on-exit instance.
    if let Ok(entries) = fs::read_dir(pin_dir) {
        for entry in entries.flatten() {
            let fname = entry.file_name();
            let Some(s) = fname.to_str() else {
                continue;
            };
            let is_known_prefix = ["connect4", "connect6", "sendmsg4", "sendmsg6"]
                .iter()
                .any(|p| s == *p || s.starts_with(&format!("{p}_")));
            if is_known_prefix
                && !current_names.iter().any(|cur| cur == s)
                && let Err(err) = fs::remove_file(entry.path())
            {
                eprintln!(
                    "veil-warden: failed to remove stale pin {}: {err}",
                    entry.path().display()
                );
            }
        }
    }
    let mut iter = pinned.into_iter().map(|(_, p)| OwnedLink::Pinned(p));
    Ok([
        iter.next().unwrap(),
        iter.next().unwrap(),
        iter.next().unwrap(),
        iter.next().unwrap(),
    ])
}

async fn observe(
    options: Options,
    stop: &AtomicBool,
    cgroup: File,
    ui: Option<&crate::tui::runtime::Ui>,
    commands: &mut Option<mpsc::Receiver<crate::tui::Command>>,
) -> Result<(), Error> {
    let instance = File::create("/run/veil-warden-connect.lock")?;
    instance.try_lock()?;
    if let Some(target) = options.scan_argv {
        let summary = crate::scan::run(target, &options.cgroup, options.allow_any_host);
        if let Some(ui) = ui {
            ui.state(|s| s.scan = Some(summary))?;
        } else {
            writeln!(
                io::stdout(),
                "{}",
                output::format_scan(options.log_format, target, summary)
            )?;
        }
    }
    let mut bpf = crate::loader::load_ebpf(&options.object)?;
    // All maps and both programs must succeed before reporting ready.
    let stats_map = StatsMap::try_from(bpf.take_map("STATS").ok_or("STATS missing")?)?;
    let mut ring = RingBuf::try_from(bpf.take_map("EVENTS").ok_or("EVENTS missing")?)?;
    let mut mode = Array::<_, u32>::try_from(bpf.take_map("MODE").ok_or("MODE missing")?)?;
    let active_bank =
        Array::<_, u32>::try_from(bpf.take_map("ACTIVE_BANK").ok_or("ACTIVE_BANK missing")?)?;
    let rules = HashMap::try_from(
        bpf.take_map("DENY_DESTINATIONS")
            .ok_or("DENY_DESTINATIONS missing")?,
    )?;
    let rules_alt = HashMap::try_from(
        bpf.take_map("DENY_DESTINATIONS_ALT")
            .ok_or("DENY_DESTINATIONS_ALT missing")?,
    )?;
    let mut initial_rules = Vec::new();
    if let Some(k) = options.initial_rule {
        initial_rules.push(k);
    }
    initial_rules.extend(options.initial_udp_rules.iter().copied());
    let mut policy = crate::policy::control::Controller::new(
        rules,
        rules_alt,
        active_bank,
        options.enforce,
        initial_rules,
    )?;
    mode.set(0, if options.enforce { ENFORCE } else { 0 }, 0)?;
    let raw_link4 = attach(&mut bpf, &cgroup, "monitor_connect4")?;
    let raw_link6 = attach(&mut bpf, &cgroup, "monitor_connect6")?;
    let raw_send4 = attach(&mut bpf, &cgroup, "monitor_sendmsg4")?;
    let raw_send6 = attach(&mut bpf, &cgroup, "monitor_sendmsg6")?;
    let links = if let Some(ref pin_dir) = options.pin_dir {
        pin_links_with_handoff(
            pin_dir,
            [
                ("connect4", raw_link4),
                ("connect6", raw_link6),
                ("sendmsg4", raw_send4),
                ("sendmsg6", raw_send6),
            ],
        )?
    } else {
        [
            OwnedLink::Unpinned(raw_link4),
            OwnedLink::Unpinned(raw_link6),
            OwnedLink::Unpinned(raw_send4),
            OwnedLink::Unpinned(raw_send6),
        ]
    };
    let (tx, rx) = mpsc::channel(QUEUE_CAPACITY);
    let worker = if let Some(ui) = ui {
        let rows = ui.rows.clone();
        let dropped = ui.dropped.clone();
        std::thread::Builder::new()
            .name("connect-names".into())
            .spawn(move || crate::tui::runtime::worker(rx, rows, dropped))?
    } else {
        let log_format = options.log_format;
        std::thread::Builder::new()
            .name("connect-output".into())
            .spawn(move || output::worker(rx, log_format))?
    };
    let result = async {
        if let Some(ui)=ui {let rules=policy.rules()?;ui.state(|s|{s.ready=true;s.rules=rules;})?;} else {
        writeln!(
            io::stdout(),
            "{}",
            output::format_attached(
                options.log_format,
                "connect",
                &options.cgroup,
                4,
                "attempt_only",
                if options.enforce { "enforce" } else { "observe" },
                options.allow_any_host,
            )
        )?;
        io::stdout().flush()?; }
        let start=Instant::now(); let mut last_stats=start;
        let mut tick=tokio::time::interval(Duration::from_millis(20));
        let mut stats=Snapshot::default();
        while !stop.load(Ordering::Relaxed) && (options.duration.is_zero() || start.elapsed()<options.duration) {
            tokio::select! {
                accepted=policy.listener.accept()=>{let (stream,_)=accepted?;policy.serve(stream).await?;},
                _=tick.tick() => {
                    if !options.reader_delay.is_zero() { tokio::time::sleep(options.reader_delay).await; }
                    // Drain bounded batches without AsyncFd::new (deprecated for I/O safety in tokio 1.53.3).
                    for _ in 0..4 {
                        if drain(&mut ring, &tx, &mut stats)? {
                            break;
                        }
                    }
                    if let (Some(ui),Some(commands))=(ui,commands.as_mut()) {
                        if commands.is_closed(){return Err::<Snapshot,Error>("TUI input stopped".into());}
                        if let Ok(command)=commands.try_recv() {
                            let result=match command {
                                crate::tui::Command::Add(key)=>policy.add(key).map(|id|format!("拒否 ID={id} {} {}",crate::policy::destination(&key),crate::policy::protocol_label(&key))),
                                crate::tui::Command::Remove(key)=>policy.remove(key).map(|()|format!("解除 {} {}",crate::policy::destination(&key),crate::policy::protocol_label(&key))),
                            };
                            let reply=result.map_err(|e|format!("{e:?}"));
                            let rules=policy.rules()?;ui.state(|s|{s.reply=Some(reply);s.rules=rules;})?;
                        }
                    }

                    if last_stats.elapsed() >= options.interval {
                        let current=snapshot(&stats_map,stats)?;
                        if let Some(ui)=ui {let rules=policy.rules()?;ui.state(|s|{s.stats=current;s.rules=rules;})?;}
                        let message=Message::Stats(current,false);
                        match tx.try_send(message) {
                            Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => {},
                            Err(mpsc::error::TrySendError::Closed(_)) => return Err::<Snapshot,Error>("output worker stopped".into()),
                        }
                        last_stats=Instant::now();
                    }
                },
            }
        }
        Ok(stats)
    }.await;
    // On clean exit (SIGTERM/SIGINT/duration), detach and unpin all owned links
    // unless --keep-pinned-on-exit was explicitly requested for zero-downtime restart.
    // On SIGKILL, pinned links always remain active in bpffs until replaced or unpinned.
    for link in links.into_iter().rev() {
        link.finish(options.keep_pinned_on_exit);
    }
    if !options.keep_pinned_on_exit
        && let Some(ref pin_dir) = options.pin_dir
        && let Err(err) = fs::remove_dir(pin_dir)
        && err.kind() != io::ErrorKind::NotFound
    {
        eprintln!(
            "veil-warden: failed to remove pin-dir {}: {err}",
            pin_dir.display()
        );
    }
    let result = match result {
        Ok(mut stats) => {
            async {
                while !drain(&mut ring, &tx, &mut stats)? {
                    tokio::task::yield_now().await;
                }
                let final_stats = snapshot(&stats_map, stats)?;
                if let Some(ui) = ui {
                    ui.state(|s| s.stats = final_stats)?;
                }
                tx.send(Message::Stats(final_stats, true))
                    .await
                    .map_err(|_| "output worker stopped")?;
                Ok::<(), Error>(())
            }
            .await
        }
        Err(error) => Err(error),
    };
    drop(tx);
    let output_result = worker.join().map_err(|_| "output worker panicked")?;
    result?;
    output_result?;
    if ui.is_none() {
        writeln!(
            io::stdout(),
            "{}",
            output::format_detached(options.log_format, "connect")
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn full_queue_is_counted_and_closed_queue_is_an_error() {
        let (tx, rx) = mpsc::channel(1);
        let mut s = Snapshot::default();
        let e = veil_warden_common::ConnectEvent {
            timestamp_ns: 0,
            cgroup_id: 1,
            tgid: 1,
            tid: 1,
            address: [0; 16],
            port: 0,
            abi_version: 1,
            family: 4,
            protocol: 6,
            action: 0,
            hook: 4,
            policy_id: 0,
            reserved: 0,
        };
        queue_event(&tx, e, &mut s).unwrap();
        queue_event(&tx, e, &mut s).unwrap();
        assert_eq!(s.queue_dropped, 1);
        assert_eq!(tx.capacity(), 0);
        drop(rx);
        assert!(queue_event(&tx, e, &mut s).is_err());
        assert_eq!(s.queue_dropped, 1);
    }
}
