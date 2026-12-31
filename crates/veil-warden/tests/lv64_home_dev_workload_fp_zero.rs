// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
//! Lv 64 Real Home & Developer L3 Network Workload FP=0 Calibration Suite for `veil-warden`.
//!
//! Evaluates >= 120 realistic benign developer/home L3 network flows alongside a comprehensive
//! positive-control matrix across RFC1918, `169.254/16`, `100.64/10`, `::ffff:192.168.1.6`,
//! `fc00::/7`, and `fe80::/10` x `{22, 445, 2049, 6443}` via `veil-warden lan-guard eval --mode enforce --json`.

use std::fmt::Write as _;
use std::process::Command;

use veil_warden_common::{
    LAN_LATERAL_PORTS, LAN_SCOPE_BIT_IPV4_CGNAT, LAN_SCOPE_BIT_IPV4_LINK_LOCAL,
    LAN_SCOPE_BIT_IPV6_LINK_LOCAL, LAN_SCOPE_BIT_IPV6_ULA, LAN_SCOPE_BIT_RFC1918, LSM_ALLOW,
    LSM_DENY_EPERM, LSM_MODE_ENFORCE, LanLateralConfig, TCP, UDP, is_lan_lateral_probe,
    lan_address_scope_bit, lsm_lan_lateral_verdict,
};

const ALLOWLISTED_HUBS: &[&str] = &[
    "192.168.1.9:22/tcp",
    "192.168.1.6:6443/tcp",
    "[fd52:0:0:50::10]:22/tcp",
];

fn build_benign_home_dev_flows() -> Vec<&'static str> {
    vec![
        // 1. Public Developer Endpoints: GitHub / GitLab / Bitbucket SSH (port 22 on public IPs)
        "140.82.121.4:22/tcp",
        "140.82.121.3:22/tcp",
        "140.82.112.4:22/tcp",
        "140.82.113.3:22/tcp",
        "192.30.255.112:22/tcp",
        "172.65.251.78:22/tcp",
        "104.192.141.1:22/tcp",
        "[2606:50c0:8000::154]:22/tcp",
        "[2606:4700:90:0:f22e:fbec:5bed:a9b9]:22/tcp",
        // 2. Public HTTPS (TCP 443) & QUIC/HTTP3 (UDP 443): GitHub, crates.io, npm, Docker, iCloud, Apple, CloudFront
        "140.82.121.4:443/tcp",
        "140.82.121.6:443/tcp",
        "185.199.108.133:443/tcp",
        "185.199.108.133:443/udp",
        "185.199.109.133:443/tcp",
        "185.199.110.133:443/tcp",
        "185.199.111.133:443/udp",
        "108.138.85.20:443/tcp",
        "108.138.85.21:443/tcp",
        "108.138.85.22:443/udp",
        "104.16.29.34:443/tcp",
        "104.16.29.34:443/udp",
        "104.16.30.34:443/tcp",
        "54.198.86.24:443/tcp",
        "52.54.232.10:443/tcp",
        "140.82.121.34:443/tcp",
        "104.18.12.34:443/tcp",
        "104.18.12.34:443/udp",
        "17.253.144.10:443/tcp",
        "17.253.144.12:443/tcp",
        "17.248.208.50:443/tcp",
        "17.248.208.50:443/udp",
        "17.253.14.201:443/tcp",
        "17.188.168.10:5223/tcp",
        "[2606:50c0:8000::154]:443/tcp",
        "[2606:50c0:8001::154]:443/udp",
        "[2606:4700::6810:1d22]:443/tcp",
        "[2606:4700::6810:1d22]:443/udp",
        "[2a01:b740:a42:f000::1]:443/tcp",
        // 3. Public & Home DNS (53/udp, 53/tcp) and NTP (123/udp)
        "1.1.1.1:53/udp",
        "1.1.1.1:53/tcp",
        "1.0.0.1:53/udp",
        "8.8.8.8:53/udp",
        "8.8.8.8:53/tcp",
        "9.9.9.9:53/udp",
        "[2606:4700:4700::1111]:53/udp",
        "[2606:4700:4700::1111]:53/tcp",
        "[2606:4700:4700::1001]:53/udp",
        "[2001:4860:4860::8888]:53/udp",
        "17.253.14.125:123/udp",
        "17.253.14.253:123/udp",
        "133.243.238.243:123/udp",
        "133.243.238.164:123/udp",
        "162.159.200.1:123/udp",
        "[2620:149:a0c:4000::1f]:123/udp",
        // 4. Public CIDR Boundary Neighbors Outside LAN Scopes (even on management ports!)
        "172.15.255.254:22/tcp",
        "172.32.0.1:22/tcp",
        "172.32.0.1:6443/tcp",
        "169.253.255.254:22/tcp",
        "169.255.0.1:445/tcp",
        "100.63.255.254:22/tcp",
        "100.128.0.1:6443/tcp",
        "192.167.255.254:22/tcp",
        "192.169.0.1:2049/tcp",
        "[fbff:ffff::1]:22/tcp",
        "[fe7f:ffff::1]:445/tcp",
        "[fec0::1]:6443/tcp",
        // 5. Local Development Loopback Services (Postgres, Redis, HTTP, SSH/K8s port-forwards)
        "127.0.0.1:5432/tcp",
        "127.0.0.1:6379/tcp",
        "127.0.0.1:3306/tcp",
        "127.0.0.1:3000/tcp",
        "127.0.0.1:5173/tcp",
        "127.0.0.1:8080/tcp",
        "127.0.0.1:9090/tcp",
        "127.0.0.1:22/tcp",
        "127.0.0.1:445/tcp",
        "127.0.0.1:2049/tcp",
        "127.0.0.1:6443/tcp",
        "[::1]:8080/tcp",
        "[::1]:5432/tcp",
        "[::1]:3000/tcp",
        "[::1]:22/tcp",
        "[::1]:6443/tcp",
        "[::ffff:127.0.0.1]:5432/tcp",
        "[::ffff:127.0.0.1]:22/tcp",
        "[::ffff:127.0.0.1]:6443/tcp",
        // 6. Home LAN & Local Dev Non-Management Ports (HTTPS, HTTP, AirPlay/mDNS, DHCP, Docker DBs, HomeKit)
        "192.168.1.1:53/udp",
        "192.168.1.1:53/tcp",
        "192.168.1.1:123/udp",
        "192.168.1.1:80/tcp",
        "192.168.1.1:443/tcp",
        "192.168.1.9:443/tcp",
        "192.168.1.9:8443/tcp",
        "192.168.1.9:5001/tcp",
        "192.168.1.50:8080/tcp",
        "192.168.1.50:3000/tcp",
        "192.168.1.50:9100/tcp",
        "192.168.1.25:7000/tcp",
        "192.168.1.25:5000/tcp",
        "192.168.1.25:7100/tcp",
        "192.168.1.30:51827/tcp",
        "192.168.1.31:51827/tcp",
        "192.168.1.40:631/tcp",
        "192.168.1.40:9100/tcp",
        "224.0.0.251:5353/udp",
        "[ff02::fb]:5353/udp",
        "239.255.255.250:1900/udp",
        "255.255.255.255:67/udp",
        "192.168.1.1:67/udp",
        "[ff02::1:2]:547/udp",
        "172.17.0.2:5432/tcp",
        "172.17.0.3:6379/tcp",
        "172.17.0.4:8000/tcp",
        "172.18.0.5:9200/tcp",
        "10.0.0.10:443/tcp",
        "10.0.0.15:8080/tcp",
        "10.0.0.20:9090/tcp",
        "100.64.0.10:443/tcp",
        "100.64.0.15:8080/tcp",
        "100.100.100.100:53/udp",
        "169.254.10.5:5353/udp",
        "169.254.10.5:8080/tcp",
        "[fd52:0:0:50::1]:53/udp",
        "[fd52:0:0:50::10]:443/tcp",
        "[fd52:0:0:50::20]:8080/tcp",
        "[fe80::1]:53/udp",
        "[fe80::1]:547/udp",
        "[fe80::25]:7000/tcp",
        "[::ffff:192.168.1.9]:443/tcp",
        "[::ffff:192.168.1.50]:8080/tcp",
        // 7. Explicitly Allowlisted Management Hubs (including IPv4-mapped IPv6 equivalence)
        "192.168.1.9:22/tcp",
        "[::ffff:192.168.1.9]:22/tcp",
        "192.168.1.6:6443/tcp",
        "[::ffff:192.168.1.6]:6443/tcp",
        "[fd52:0:0:50::10]:22/tcp",
    ]
}

fn build_lateral_attack_positive_controls() -> Vec<String> {
    let mut attacks = Vec::new();

    // Full scope x {22, 445, 2049, 6443} matrix over unauthorized hosts across all 6 required scopes
    let unallowlisted_hosts = [
        // RFC1918 (10/8, 172.16/12, 192.168/16)
        "10.0.0.25",
        "172.16.10.8",
        "192.168.1.50",
        // IPv4 Link-Local 169.254/16
        "169.254.169.254",
        "169.254.12.34",
        // IPv4 CGNAT / Mesh Overlay 100.64/10
        "100.64.0.42",
        "100.127.255.10",
        // IPv4-mapped IPv6 RFC1918 / Link-Local / CGNAT
        "[::ffff:192.168.1.50]",
        "[::ffff:169.254.12.34]",
        "[::ffff:100.64.0.42]",
        // IPv6 ULA fc00::/7
        "[fc00::42]",
        "[fd52:0:0:50::99]",
        // IPv6 Link-Local fe80::/10
        "[fe80::25]",
        "[febf::99]",
    ];

    for host in unallowlisted_hosts {
        for port in LAN_LATERAL_PORTS {
            attacks.push(format!("{host}:{port}/tcp"));
            attacks.push(format!("{host}:{port}/udp"));
        }
    }

    // Precision checks on partially allowlisted management hosts:
    // - `192.168.1.6` / `::ffff:192.168.1.6` is ONLY allowlisted on `6443/tcp`:
    //   `{22, 445, 2049}` (TCP/UDP) AND `6443/udp` MUST all be blocked!
    for host in ["192.168.1.6", "[::ffff:192.168.1.6]"] {
        for port in [22u16, 445, 2049] {
            attacks.push(format!("{host}:{port}/tcp"));
            attacks.push(format!("{host}:{port}/udp"));
        }
        attacks.push(format!("{host}:6443/udp"));
    }

    // - `192.168.1.9` is ONLY allowlisted on `22/tcp`:
    //   `{445, 2049, 6443}` AND `22/udp` MUST all be blocked!
    for port in [445u16, 2049, 6443] {
        attacks.push(format!("192.168.1.9:{port}/tcp"));
    }
    attacks.push("192.168.1.9:22/udp".to_owned());

    // - `[fd52:0:0:50::10]` is ONLY allowlisted on `22/tcp`:
    //   `{445, 2049, 6443}` AND `22/udp` MUST all be blocked!
    for port in [445u16, 2049, 6443] {
        attacks.push(format!("[fd52:0:0:50::10]:{port}/tcp"));
    }
    attacks.push("[fd52:0:0:50::10]:22/udp".to_owned());

    attacks
}

fn run_lan_guard_eval_json(probe_lines: &str, tag: &str) -> String {
    let bin = env!("CARGO_BIN_EXE_veil-warden");
    let dir = std::env::temp_dir().join(format!("veil-warden-lv64-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let probe_path = dir.join("probes.txt");
    std::fs::write(&probe_path, probe_lines).expect("write probe file");

    let mut cmd = Command::new(bin);
    cmd.args(["lan-guard", "eval", "--mode", "enforce"]);
    for hub in ALLOWLISTED_HUBS {
        cmd.args(["--allow", hub]);
    }
    cmd.arg("--probe-file").arg(&probe_path).arg("--json");

    let out = cmd.output().expect("execute veil-warden lan-guard eval");
    let _ = std::fs::remove_dir_all(&dir);

    assert!(
        out.status.success(),
        "lan-guard eval failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("valid utf8 json")
}

#[test]
fn lv64_home_and_dev_l3_workload_achieves_strict_fp_zero_and_100_percent_attack_block() {
    let benign = build_benign_home_dev_flows();
    assert!(
        benign.len() >= 125,
        "benign L3 workload must contain >= 120 realistic flows, got {}",
        benign.len()
    );

    let attacks = build_lateral_attack_positive_controls();
    assert!(
        attacks.len() >= 120,
        "attack positive control matrix should cover all scopes x ports, got {}",
        attacks.len()
    );

    // 1. Evaluate Benign Home + Developer Corpus via `veil-warden lan-guard eval --mode enforce --json` -> FP = 0.000%
    let mut benign_file = String::new();
    for spec in &benign {
        let _ = writeln!(benign_file, "{spec}");
    }
    let benign_json = run_lan_guard_eval_json(&benign_file, "benign");
    assert!(
        benign_json.contains(&format!("\"total\":{}", benign.len())),
        "unexpected total in benign eval: {benign_json}"
    );
    assert!(
        benign_json.contains("\"blocked\":0"),
        "expected FP = 0.000% (blocked=0), got:\n{benign_json}"
    );
    assert!(
        benign_json.contains(&format!("\"allowed\":{}", benign.len())),
        "all {} benign flows must be allowed:\n{benign_json}",
        benign.len()
    );
    // 5 allowlisted hub hits: 192.168.1.9:22 (v4 + mapped v6), 192.168.1.6:6443 (v4 + mapped v6), [fd52:0:0:50::10]:22
    assert!(
        benign_json.contains("\"allowlisted_hits\":5"),
        "expected 5 allowlisted management hub hits:\n{benign_json}"
    );
    assert!(
        !benign_json.contains("\"action\":\"deny\""),
        "zero deny actions permitted in benign workload"
    );

    // 2. Evaluate Attack Positive Controls via `veil-warden lan-guard eval --mode enforce --json` -> 100.000% blocked
    let mut attack_file = String::new();
    for spec in &attacks {
        let _ = writeln!(attack_file, "{spec}");
    }
    let attack_json = run_lan_guard_eval_json(&attack_file, "attack");
    assert!(
        attack_json.contains(&format!("\"total\":{}", attacks.len())),
        "unexpected total in attack eval: {attack_json}"
    );
    assert!(
        attack_json.contains(&format!("\"probes_detected\":{}", attacks.len())),
        "100% of lateral movement probes must be detected:\n{attack_json}"
    );
    assert!(
        attack_json.contains(&format!("\"blocked\":{}", attacks.len())),
        "100% of unauthorized lateral movement probes must be blocked:\n{attack_json}"
    );
    assert!(
        attack_json.contains("\"allowed\":0"),
        "zero unauthorized lateral movement probes may be allowed:\n{attack_json}"
    );
    assert!(
        !attack_json.contains("\"action\":\"allow\""),
        "zero allow actions permitted in attack corpus"
    );

    // 3. Combined Mixed Session Replay (Benign + Attack in a single probe file)
    let mut mixed_file = String::new();
    for spec in &benign {
        let _ = writeln!(mixed_file, "{spec}");
    }
    for spec in &attacks {
        let _ = writeln!(mixed_file, "{spec}");
    }
    let total_mixed = benign.len() + attacks.len();
    let mixed_json = run_lan_guard_eval_json(&mixed_file, "mixed");
    assert!(mixed_json.contains(&format!("\"total\":{total_mixed}")));
    assert!(mixed_json.contains(&format!("\"blocked\":{}", attacks.len())));
    assert!(mixed_json.contains(&format!("\"allowed\":{}", benign.len())));
    assert!(mixed_json.contains("\"allowlisted_hits\":5"));
}

#[test]
fn lv64_kernel_common_verdict_parity_on_mapped_ipv6_and_all_lan_scopes() {
    let cfg = LanLateralConfig::hardened_default();

    // `::ffff:192.168.1.6` normalized to RFC1918 scope bit in no_std kernel/userspace common crate
    let mut mapped_hub = [0u8; 16];
    mapped_hub[10] = 0xff;
    mapped_hub[11] = 0xff;
    mapped_hub[12..16].copy_from_slice(&[192, 168, 1, 6]);
    assert_eq!(lan_address_scope_bit(mapped_hub, 6), LAN_SCOPE_BIT_RFC1918);

    // All 4 management ports on `::ffff:192.168.1.6` are lateral probes; only explicit allowlist passes
    for port in LAN_LATERAL_PORTS {
        for proto in [TCP, UDP] {
            assert!(is_lan_lateral_probe(cfg, mapped_hub, 6, port, proto));
            let allowlisted = port == 6443 && proto == TCP;
            let expected = if allowlisted {
                LSM_ALLOW
            } else {
                LSM_DENY_EPERM
            };
            assert_eq!(
                lsm_lan_lateral_verdict(
                    0,
                    true,
                    false,
                    LSM_MODE_ENFORCE,
                    cfg,
                    mapped_hub,
                    6,
                    port,
                    proto,
                    allowlisted,
                ),
                expected
            );
        }
    }

    // Verify scope bits for 169.254/16, 100.64/10, fc00::/7, fe80::/10, and public GitHub SSH 140.82.121.4
    let mut ll4 = [0u8; 16];
    ll4[..4].copy_from_slice(&[169, 254, 1, 9]);
    assert_eq!(lan_address_scope_bit(ll4, 4), LAN_SCOPE_BIT_IPV4_LINK_LOCAL);

    let mut cgnat = [0u8; 16];
    cgnat[..4].copy_from_slice(&[100, 64, 10, 20]);
    assert_eq!(lan_address_scope_bit(cgnat, 4), LAN_SCOPE_BIT_IPV4_CGNAT);

    let mut ula = [0u8; 16];
    ula[..2].copy_from_slice(&[0xfd, 0x52]);
    ula[15] = 0x10;
    assert_eq!(lan_address_scope_bit(ula, 6), LAN_SCOPE_BIT_IPV6_ULA);

    let mut ll6 = [0u8; 16];
    ll6[..2].copy_from_slice(&[0xfe, 0x80]);
    ll6[15] = 0x01;
    assert_eq!(lan_address_scope_bit(ll6, 6), LAN_SCOPE_BIT_IPV6_LINK_LOCAL);

    let mut github_ssh = [0u8; 16];
    github_ssh[..4].copy_from_slice(&[140, 82, 121, 4]);
    assert_eq!(lan_address_scope_bit(github_ssh, 4), 0);
    assert!(!is_lan_lateral_probe(cfg, github_ssh, 4, 22, TCP));
}
