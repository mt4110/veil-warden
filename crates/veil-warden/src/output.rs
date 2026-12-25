// SPDX-License-Identifier: MIT
use crate::cli::LogFormat;
#[cfg(target_os = "linux")]
use crate::process;
#[cfg(target_os = "linux")]
use std::io::{self, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
#[cfg(target_os = "linux")]
use tokio::sync::mpsc::Receiver;
use veil_warden_common::{ACTION_DENIED, ConnectEvent, RING_BYTES};

pub const QUEUE_CAPACITY: usize = 128;
pub const JSON_SCHEMA_VERSION: &str = "veil-warden-events-v1";

#[derive(Default, Clone, Copy)]
pub struct Snapshot {
    pub attempted: u128,
    pub denied: u128,
    pub emitted: u128,
    pub ring_dropped: u128,
    pub decoded: u64,
    pub decode_errors: u64,
    pub queue_dropped: u64,
}

#[cfg(target_os = "linux")]
pub enum Message {
    Event(ConnectEvent),
    Stats(Snapshot, bool),
}

pub fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

pub fn format_destination(e: &ConnectEvent) -> String {
    if e.family == 4 {
        format!(
            "{}:{}",
            Ipv4Addr::new(e.address[0], e.address[1], e.address[2], e.address[3]),
            e.port
        )
    } else {
        format!("[{}]:{}", Ipv6Addr::from(e.address), e.port)
    }
}

pub fn format_attached(
    format: LogFormat,
    mode: &str,
    scope: &str,
    links: u32,
    observation: &str,
    policy_mode: &str,
    allow_any_host: bool,
) -> String {
    match format {
        LogFormat::Text => {
            if mode == "counter" {
                format!("attached scope={scope} mode=observe link=fd")
            } else {
                format!(
                    "attached mode={mode} scope={scope} links={links} observation={observation} policy_mode={policy_mode}"
                )
            }
        }
        LogFormat::Json => format!(
            "{{\"schema_version\":\"{JSON_SCHEMA_VERSION}\",\"event_type\":\"attached\",\"mode\":\"{}\",\"scope\":\"{}\",\"links\":{links},\"observation\":\"{}\",\"policy_mode\":\"{}\",\"allow_any_host\":{allow_any_host}}}",
            json_escape(mode),
            json_escape(scope),
            json_escape(observation),
            json_escape(policy_mode)
        ),
    }
}

pub fn format_detached(format: LogFormat, mode: &str) -> String {
    match format {
        LogFormat::Text => {
            if mode == "counter" {
                "detached".to_owned()
            } else {
                format!("detached mode={mode}")
            }
        }
        LogFormat::Json => format!(
            "{{\"schema_version\":\"{JSON_SCHEMA_VERSION}\",\"event_type\":\"detached\",\"mode\":\"{}\"}}",
            json_escape(mode)
        ),
    }
}

pub fn format_counter(format: LogFormat, scope: &str, total: u128, delta: u128) -> String {
    match format {
        LogFormat::Text => format!("packets={total} delta={delta}"),
        LogFormat::Json => format!(
            "{{\"schema_version\":\"{JSON_SCHEMA_VERSION}\",\"event_type\":\"counter\",\"scope\":\"{}\",\"packets\":\"{total}\",\"delta\":\"{delta}\"}}",
            json_escape(scope)
        ),
    }
}

pub fn format_scan(
    format: LogFormat,
    target: crate::scan::Target,
    summary: crate::scan::Summary,
) -> String {
    match format {
        LogFormat::Text => format!(
            "scan pid={} start_ticks={} {summary}",
            target.pid, target.start_ticks
        ),
        LogFormat::Json => {
            let mut rules = Vec::new();
            for (i, count) in summary.counts.iter().enumerate().filter(|(_, n)| **n != 0) {
                rules.push(format!(
                    "\"{}\":{count}",
                    json_escape(crate::scan::RULE_IDS[i])
                ));
            }
            format!(
                "{{\"schema_version\":\"{JSON_SCHEMA_VERSION}\",\"event_type\":\"scan\",\"pid\":{},\"start_ticks\":{},\"status\":\"{}\",\"count\":{},\"rules\":{{{}}},\"warning\":\"{}\",\"transmission\":\"unknown\",\"auto_deny\":false}}",
                target.pid,
                target.start_ticks,
                json_escape(summary.status.code()),
                summary.total(),
                rules.join(","),
                json_escape(summary.warning()),
            )
        }
    }
}

pub fn format_event(format: LogFormat, e: &ConnectEvent, comm: &str, comm_status: &str) -> String {
    let destination = format_destination(e);
    let decision = if e.action == ACTION_DENIED {
        "deny"
    } else {
        "allow"
    };
    let protocol = if e.protocol == veil_warden_common::UDP {
        "udp"
    } else {
        "tcp"
    };
    match format {
        LogFormat::Text => format!(
            "attempt family={} tgid={} tid={} cgroup={} timestamp_ns={} destination={} protocol={protocol} decision={} policy_id={} connection_result=unknown comm={} comm_status={}",
            e.family,
            e.tgid,
            e.tid,
            e.cgroup_id,
            e.timestamp_ns,
            destination,
            decision,
            e.policy_id,
            comm,
            comm_status
        ),
        LogFormat::Json => format!(
            "{{\"schema_version\":\"{JSON_SCHEMA_VERSION}\",\"event_type\":\"attempt\",\"family\":{},\"tgid\":{},\"tid\":{},\"cgroup_id\":{},\"timestamp_ns\":{},\"destination\":\"{}\",\"protocol\":\"{protocol}\",\"decision\":\"{decision}\",\"policy_id\":{},\"connection_result\":\"unknown\",\"comm\":\"{}\",\"comm_status\":\"{}\"}}",
            e.family,
            e.tgid,
            e.tid,
            e.cgroup_id,
            e.timestamp_ns,
            json_escape(&destination),
            e.policy_id,
            json_escape(comm),
            json_escape(comm_status),
        ),
    }
}

pub fn format_stats(format: LogFormat, s: Snapshot, final_stats: bool, displayed: u64) -> String {
    match format {
        LogFormat::Text => format!(
            "stats final={final_stats} attempted={} denied={} emitted={} ring_dropped={} decoded={} decode_errors={} queue_dropped={} displayed={} queue_capacity={} ring_bytes={}",
            s.attempted,
            s.denied,
            s.emitted,
            s.ring_dropped,
            s.decoded,
            s.decode_errors,
            s.queue_dropped,
            displayed,
            QUEUE_CAPACITY,
            RING_BYTES
        ),
        LogFormat::Json => format!(
            "{{\"schema_version\":\"{JSON_SCHEMA_VERSION}\",\"event_type\":\"stats\",\"final\":{final_stats},\"attempted\":\"{}\",\"denied\":\"{}\",\"emitted\":\"{}\",\"ring_dropped\":\"{}\",\"decoded\":{},\"decode_errors\":{},\"queue_dropped\":{},\"displayed\":{},\"queue_capacity\":{},\"ring_bytes\":{}}}",
            s.attempted,
            s.denied,
            s.emitted,
            s.ring_dropped,
            s.decoded,
            s.decode_errors,
            s.queue_dropped,
            displayed,
            QUEUE_CAPACITY,
            RING_BYTES
        ),
    }
}

#[cfg(target_os = "linux")]
pub fn worker(mut rx: Receiver<Message>, format: LogFormat) -> io::Result<()> {
    let mut displayed = 0u64;
    while let Some(message) = rx.blocking_recv() {
        // Do not hold stdout while waiting: startup/final control messages share it.
        let mut stdout = io::stdout().lock();
        match message {
            Message::Event(e) => {
                let (comm, status) = process::comm(e.tgid);
                writeln!(stdout, "{}", format_event(format, &e, &comm, status))?;
                displayed += 1;
            }
            Message::Stats(s, final_stats) => writeln!(
                stdout,
                "{}",
                format_stats(format, s, final_stats, displayed)
            )?,
        }
        stdout.flush()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_escape_handles_quotes_slashes_and_controls() {
        assert_eq!(
            json_escape("a\"b\\c\n\r\t\u{01}\u{08}\u{0c}"),
            "a\\\"b\\\\c\\n\\r\\t\\u0001\\b\\f"
        );
    }

    #[test]
    fn json_lines_match_schema_and_preserve_u128_counters() {
        let e = ConnectEvent {
            timestamp_ns: 42,
            cgroup_id: 99,
            tgid: 100,
            tid: 101,
            address: [127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            port: 8443,
            abi_version: veil_warden_common::ABI_VERSION,
            family: 4,
            protocol: veil_warden_common::TCP,
            action: ACTION_DENIED,
            hook: 4,
            policy_id: 7,
            reserved: 0,
        };
        let event_line = format_event(LogFormat::Json, &e, "curl\"bad\n", "ok");
        assert!(event_line.starts_with('{') && event_line.ends_with('}'));
        assert!(!event_line.contains('\n'));
        assert!(event_line.contains("\"schema_version\":\"veil-warden-events-v1\""));
        assert!(event_line.contains("\"event_type\":\"attempt\""));
        assert!(event_line.contains("\"decision\":\"deny\""));
        assert!(event_line.contains("\"policy_id\":7"));
        assert!(event_line.contains("\"comm\":\"curl\\\"bad\\n\""));
        assert!(event_line.contains("\"connection_result\":\"unknown\""));

        let stats_line = format_stats(
            LogFormat::Json,
            Snapshot {
                attempted: u128::MAX,
                denied: 3,
                emitted: 2,
                ring_dropped: 1,
                decoded: 2,
                decode_errors: 0,
                queue_dropped: 0,
            },
            true,
            2,
        );
        assert!(stats_line.contains(&format!("\"attempted\":\"{}\"", u128::MAX)));
        assert!(stats_line.contains("\"event_type\":\"stats\",\"final\":true"));

        let attached = format_attached(
            LogFormat::Json,
            "connect",
            "/system.slice/app.service",
            2,
            "attempt_only",
            "observe",
            true,
        );
        assert!(attached.contains("\"event_type\":\"attached\""));
        assert!(attached.contains("\"allow_any_host\":true"));
        assert_eq!(
            format_detached(LogFormat::Json, "connect"),
            "{\"schema_version\":\"veil-warden-events-v1\",\"event_type\":\"detached\",\"mode\":\"connect\"}"
        );
        assert!(
            format_counter(LogFormat::Json, "/system.slice/app.service", 10, 4)
                .contains("\"packets\":\"10\",\"delta\":\"4\"")
        );
    }

    #[test]
    fn json_scan_line_reports_rule_counts_without_secret_text() {
        let summary = crate::scan::Summary {
            status: crate::scan::Status::Evaluated,
            counts: [0, 0, 2, 0, 0, 0],
        };
        let line = format_scan(
            LogFormat::Json,
            crate::scan::Target {
                pid: 55,
                start_ticks: 999,
            },
            summary,
        );
        assert!(line.contains("\"event_type\":\"scan\""));
        assert!(line.contains("\"rules\":{\"creds.github.pat.ghp\":2}"));
        assert!(line.contains("\"warning\":\"possible_secret\""));
        assert!(line.contains("\"transmission\":\"unknown\",\"auto_deny\":false"));
    }

    #[test]
    fn text_format_stays_backward_compatible() {
        assert_eq!(
            format_attached(
                LogFormat::Text,
                "connect",
                "/warden.slice/warden-test.slice",
                2,
                "attempt_only",
                "observe",
                false
            ),
            "attached mode=connect scope=/warden.slice/warden-test.slice links=2 observation=attempt_only policy_mode=observe"
        );
        assert_eq!(
            format_detached(LogFormat::Text, "connect"),
            "detached mode=connect"
        );
        assert_eq!(format_detached(LogFormat::Text, "counter"), "detached");
        assert_eq!(
            format_counter(LogFormat::Text, "/warden.slice/warden-test.slice", 5, 2),
            "packets=5 delta=2"
        );
    }
}
