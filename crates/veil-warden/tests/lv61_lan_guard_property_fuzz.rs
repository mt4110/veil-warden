// SPDX-License-Identifier: MIT
//! Lv 61 zero-dependency deterministic Property/Fuzz test suite for `veil-warden` LAN lateral guard.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::process::Command;

use veil_warden_common::{
    LAN_LATERAL_PORTS, LAN_SCOPE_BIT_IPV4_CGNAT, LAN_SCOPE_BIT_IPV4_LINK_LOCAL,
    LAN_SCOPE_BIT_IPV6_LINK_LOCAL, LAN_SCOPE_BIT_IPV6_ULA, LAN_SCOPE_BIT_RFC1918, LSM_ALLOW,
    LSM_DENY_EPERM, LSM_MODE_ENFORCE, LSM_MODE_OBSERVE, LanLateralConfig, RuleKey, TCP, UDP,
    is_lan_lateral_probe, lan_address_scope_bit, lsm_lan_lateral_verdict, rule_key,
};

struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_u16(&mut self) -> u16 {
        (self.next_u64() >> 48) as u16
    }

    fn next_u8(&mut self) -> u8 {
        (self.next_u64() >> 56) as u8
    }

    fn next_bool(&mut self) -> bool {
        (self.next_u64() & 1) != 0
    }

    fn next_addr16(&mut self) -> [u8; 16] {
        let mut out = [0u8; 16];
        let lo = self.next_u64().to_le_bytes();
        let hi = self.next_u64().to_le_bytes();
        out[..8].copy_from_slice(&lo);
        out[8..].copy_from_slice(&hi);
        out
    }
}

fn oracle_ipv4_scope_bit(o: [u8; 4]) -> u32 {
    if o[0] == 10 || (o[0] == 172 && (16..=31).contains(&o[1])) || (o[0] == 192 && o[1] == 168) {
        LAN_SCOPE_BIT_RFC1918
    } else if o[0] == 169 && o[1] == 254 {
        LAN_SCOPE_BIT_IPV4_LINK_LOCAL
    } else if o[0] == 100 && (64..=127).contains(&o[1]) {
        LAN_SCOPE_BIT_IPV4_CGNAT
    } else {
        0
    }
}

fn oracle_scope_bit(addr: [u8; 16], family: u8) -> u32 {
    match family {
        4 => oracle_ipv4_scope_bit([addr[0], addr[1], addr[2], addr[3]]),
        6 => {
            if addr[..10] == [0u8; 10] && addr[10..12] == [0xff, 0xff] {
                oracle_ipv4_scope_bit([addr[12], addr[13], addr[14], addr[15]])
            } else if addr[0] == 0xfc || addr[0] == 0xfd {
                LAN_SCOPE_BIT_IPV6_ULA
            } else if addr[0] == 0xfe && (0x80..=0xbf).contains(&addr[1]) {
                LAN_SCOPE_BIT_IPV6_LINK_LOCAL
            } else {
                0
            }
        }
        _ => 0,
    }
}

fn sample_structured_address(rng: &mut SplitMix64, idx: usize) -> ([u8; 16], u8) {
    let mut addr = rng.next_addr16();
    match idx % 16 {
        // RFC1918 10/8
        0 => {
            addr[0] = 10;
            (addr, 4)
        }
        // RFC1918 172.16/12 + boundary neighbors 172.15 and 172.32
        1 => {
            addr[0] = 172;
            addr[1] = match rng.next_u8() % 4 {
                0 => 15,
                1 => 16 + (rng.next_u8() % 16),
                2 => 31,
                _ => 32,
            };
            (addr, 4)
        }
        // RFC1918 192.168/16 + neighbor 192.169
        2 => {
            addr[0] = 192;
            addr[1] = if rng.next_bool() { 168 } else { 169 };
            (addr, 4)
        }
        // IPv4 Link-Local 169.254/16 + neighbors 169.253 / 169.255
        3 => {
            addr[0] = 169;
            addr[1] = [253, 254, 254, 255][(rng.next_u8() & 3) as usize];
            (addr, 4)
        }
        // IPv4 CGNAT 100.64/10 + neighbors 100.63 / 100.128
        4 => {
            addr[0] = 100;
            addr[1] = match rng.next_u8() % 4 {
                0 => 63,
                1 | 2 => 64 + (rng.next_u8() % 64),
                _ => 128,
            };
            (addr, 4)
        }
        // IPv4-mapped IPv6 across LAN, loopback, and public IPv4
        5 | 6 => {
            let (v4, _) = sample_structured_address(rng, idx / 16);
            let mut mapped = [0u8; 16];
            mapped[10] = 0xff;
            mapped[11] = 0xff;
            mapped[12..16].copy_from_slice(&v4[..4]);
            (mapped, 6)
        }
        // IPv6 ULA fc00::/7 + boundary neighbors fb00:: / fe00::
        7 => {
            addr[0] = [0xfb, 0xfc, 0xfd, 0xfe][(rng.next_u8() & 3) as usize];
            if addr[0] == 0xfe {
                addr[1] = 0x00;
            }
            (addr, 6)
        }
        // IPv6 Link-Local fe80::/10 + boundary neighbors fe7f:: / fec0::
        8 => {
            addr[0] = 0xfe;
            addr[1] = match rng.next_u8() % 4 {
                0 => 0x7f,
                1 | 2 => 0x80 + (rng.next_u8() % 0x40),
                _ => 0xc0,
            };
            (addr, 6)
        }
        // Loopback & well-known public addresses (127.0.0.1, ::1, 1.1.1.1, 8.8.8.8, 2001:db8::1)
        9 => {
            let mut z = [0u8; 16];
            match rng.next_u8() % 5 {
                0 => {
                    z[..4].copy_from_slice(&[127, 0, 0, 1]);
                    (z, 4)
                }
                1 => {
                    z[15] = 1;
                    (z, 6)
                }
                2 => {
                    z[..4].copy_from_slice(&[1, 1, 1, 1]);
                    (z, 4)
                }
                3 => {
                    z[..4].copy_from_slice(&[8, 8, 8, 8]);
                    (z, 4)
                }
                _ => {
                    z[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
                    z[15] = 1;
                    (z, 6)
                }
            }
        }
        // Uniform random IPv4
        10 | 11 => (addr, 4),
        // Uniform random IPv6
        12..=14 => (addr, 6),
        // Arbitrary non-IP family
        _ => {
            let fam = rng.next_u8();
            (addr, if fam == 4 || fam == 6 { 0 } else { fam })
        }
    }
}

#[test]
fn lv61_property_fuzz_common_verdict_and_rule_key_mapped_ipv6_parity() {
    let mut rng = SplitMix64::new(0x5645_494c_5744_0061);
    let cfg = LanLateralConfig::hardened_default();

    // 16,000 deterministic property-fuzz cases over lsm_lan_lateral_verdict, is_lan_lateral_probe,
    // lan_address_scope_bit, and rule_key IPv4-mapped IPv6 equivalence.
    for idx in 0..16_000usize {
        let (addr, family) = sample_structured_address(&mut rng, idx);
        let port = if idx % 3 != 0 {
            LAN_LATERAL_PORTS[idx % LAN_LATERAL_PORTS.len()]
        } else {
            rng.next_u16()
        };
        let protocol = match idx % 5 {
            0 | 1 => TCP,
            2 | 3 => UDP,
            _ => {
                let p = rng.next_u8();
                if p == TCP || p == UDP { 1 } else { p }
            }
        };
        let allowlisted = rng.next_bool();
        let cgroup_revoked = (idx % 11) == 0;
        let in_scope = (idx % 13) != 0;
        let mode = if (idx % 7) == 0 {
            LSM_MODE_OBSERVE
        } else {
            LSM_MODE_ENFORCE
        };
        let prior_retval = if (idx % 29) == 0 { -13 } else { 0 };

        let expected_bit = oracle_scope_bit(addr, family);
        assert_eq!(lan_address_scope_bit(addr, family), expected_bit);

        let expected_probe = expected_bit != 0
            && LAN_LATERAL_PORTS.contains(&port)
            && (protocol == TCP || protocol == UDP);
        assert_eq!(
            is_lan_lateral_probe(cfg, addr, family, port, protocol),
            expected_probe
        );

        let verdict = lsm_lan_lateral_verdict(
            prior_retval,
            in_scope,
            cgroup_revoked,
            mode,
            cfg,
            addr,
            family,
            port,
            protocol,
            allowlisted,
        );

        let expected_verdict = if prior_retval != 0 {
            prior_retval
        } else if !in_scope {
            LSM_ALLOW
        } else if cgroup_revoked {
            LSM_DENY_EPERM
        } else if mode != LSM_MODE_ENFORCE {
            LSM_ALLOW
        } else if expected_probe && !allowlisted {
            LSM_DENY_EPERM
        } else {
            LSM_ALLOW
        };
        assert_eq!(verdict, expected_verdict, "case {idx} failed");

        // Verify IPv4 <-> IPv4-mapped IPv6 parity across rule_key and verdict
        if family == 4 {
            let mut clean_v4 = [0u8; 16];
            clean_v4[..4].copy_from_slice(&addr[..4]);
            let mut mapped_v6 = [0u8; 16];
            mapped_v6[10] = 0xff;
            mapped_v6[11] = 0xff;
            mapped_v6[12..16].copy_from_slice(&addr[..4]);

            assert_eq!(
                rule_key(clean_v4, 4, port, protocol),
                rule_key(mapped_v6, 6, port, protocol)
            );
            assert_eq!(
                lan_address_scope_bit(clean_v4, 4),
                lan_address_scope_bit(mapped_v6, 6)
            );
            assert_eq!(
                lsm_lan_lateral_verdict(
                    prior_retval,
                    in_scope,
                    cgroup_revoked,
                    mode,
                    cfg,
                    clean_v4,
                    4,
                    port,
                    protocol,
                    allowlisted
                ),
                lsm_lan_lateral_verdict(
                    prior_retval,
                    in_scope,
                    cgroup_revoked,
                    mode,
                    cfg,
                    mapped_v6,
                    6,
                    port,
                    protocol,
                    allowlisted
                )
            );
        }
    }
}

#[test]
fn lv61_property_fuzz_lan_lateral_policy_cli_mapped_ipv6_parity_zero_leak_zero_fp() {
    let mut rng = SplitMix64::new(0x5645_494c_434c_4961);
    let bin = env!("CARGO_BIN_EXE_veil-warden");

    let mut allow_specs: Vec<String> = Vec::new();
    let mut allow_keys: BTreeSet<RuleKey> = BTreeSet::new();

    // Register 24 allowlisted LAN hubs, alternating plain IPv4 and IPv4-mapped IPv6 notation
    // to prove cross-family canonicalization inside LanLateralPolicy.
    while allow_keys.len() < 24 {
        let v4 = [
            [10u8, 172, 192, 100, 169][(rng.next_u8() % 5) as usize],
            match rng.next_u8() % 3 {
                0 => 20,  // 172.20 / 10.20
                1 => 168, // 192.168
                _ => 64,  // 100.64
            },
            rng.next_u8(),
            (rng.next_u8() % 250) + 1,
        ];
        // Force valid LAN second octet for chosen prefix
        let octets = match v4[0] {
            10 => [10, v4[1], v4[2], v4[3]],
            172 => [172, 16 + (v4[2] % 16), v4[2], v4[3]],
            192 => [192, 168, v4[2], v4[3]],
            100 => [100, 64 + (v4[2] % 64), v4[2], v4[3]],
            _ => [169, 254, v4[2], v4[3]],
        };
        let port = LAN_LATERAL_PORTS[(rng.next_u8() as usize) % LAN_LATERAL_PORTS.len()];
        let proto = if rng.next_bool() { TCP } else { UDP };
        let proto_str = if proto == TCP { "tcp" } else { "udp" };
        let mut addr16 = [0u8; 16];
        addr16[..4].copy_from_slice(&octets);
        let rk = rule_key(addr16, 4, port, proto);
        if allow_keys.insert(rk) {
            if allow_keys.len().is_multiple_of(2) {
                allow_specs.push(format!(
                    "{}.{}.{}.{}:{port}/{proto_str}",
                    octets[0], octets[1], octets[2], octets[3]
                ));
            } else {
                allow_specs.push(format!(
                    "[::ffff:{}.{}.{}.{}]:{port}/{proto_str}",
                    octets[0], octets[1], octets[2], octets[3]
                ));
            }
        }
    }

    // Generate 2,000 probes covering allowlisted twins, unauthorized LAN IPv4 + mapped-IPv6 + ULA + LL,
    // benign LAN non-management ports, and public/loopback management ports.
    let mut probe_lines = String::new();
    let mut expected_blocked = 0usize;
    let mut expected_allowed = 0usize;
    let mut expected_allowlisted_hits = 0usize;
    let cfg = LanLateralConfig::hardened_default();

    for idx in 0..2_000usize {
        let proto = if rng.next_bool() { TCP } else { UDP };
        let proto_str = if proto == TCP { "tcp" } else { "udp" };

        let (spec, rk) = if idx < 240 {
            // Probe allowlisted hubs using the OPPOSITE address family syntax (IPv4 vs ::ffff:IPv4)
            let target_rk = *allow_keys.iter().nth(idx % allow_keys.len()).unwrap();
            let o = [target_rk[0], target_rk[1], target_rk[2], target_rk[3]];
            let p = u16::from_le_bytes([target_rk[16], target_rk[17]]);
            let pr = if target_rk[19] == TCP { "tcp" } else { "udp" };
            let s = if idx % 2 == 0 {
                format!("[::ffff:{}.{}.{}.{}]:{p}/{pr}", o[0], o[1], o[2], o[3])
            } else {
                format!("{}.{}.{}.{}:{p}/{pr}", o[0], o[1], o[2], o[3])
            };
            (s, target_rk)
        } else {
            let (mut addr, fam) = sample_structured_address(&mut rng, idx);
            let actual_fam = if fam == 4 || fam == 6 { fam } else { 4 };
            if actual_fam == 4 {
                addr[4..16].fill(0);
            }
            let port = if idx % 3 != 0 {
                LAN_LATERAL_PORTS[idx % LAN_LATERAL_PORTS.len()]
            } else {
                (rng.next_u16() % 64000) + 1
            };
            let rk = rule_key(addr, actual_fam, port, proto);
            let s = if actual_fam == 4 {
                if idx % 4 == 0 {
                    format!(
                        "[::ffff:{}.{}.{}.{}]:{port}/{proto_str}",
                        addr[0], addr[1], addr[2], addr[3]
                    )
                } else {
                    format!(
                        "{}.{}.{}.{}:{port}/{proto_str}",
                        addr[0], addr[1], addr[2], addr[3]
                    )
                }
            } else {
                let v6 = std::net::Ipv6Addr::from(addr);
                format!("[{v6}]:{port}/{proto_str}")
            };
            (s, rk)
        };

        let _ = writeln!(probe_lines, "{spec}");

        let mut rk_addr = [0u8; 16];
        rk_addr.copy_from_slice(&rk[..16]);
        let rk_port = u16::from_le_bytes([rk[16], rk[17]]);
        let rk_fam = rk[18];
        let rk_proto = rk[19];
        let is_probe = is_lan_lateral_probe(cfg, rk_addr, rk_fam, rk_port, rk_proto);
        let is_allowlisted = allow_keys.contains(&rk);
        if is_probe && is_allowlisted {
            expected_allowlisted_hits += 1;
        }
        if is_probe && !is_allowlisted {
            expected_blocked += 1;
        } else {
            expected_allowed += 1;
        }
    }

    let dir = std::env::temp_dir().join(format!("veil-warden-lv61-fuzz-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let probe_file = dir.join("lv61_probes.txt");
    std::fs::write(&probe_file, &probe_lines).expect("write probe file");

    let mut cmd = Command::new(bin);
    cmd.args(["lan-guard", "eval", "--mode", "enforce"]);
    for allow in &allow_specs {
        cmd.args(["--allow", allow]);
    }
    cmd.arg("--probe-file").arg(&probe_file).arg("--json");

    let output = cmd.output().expect("execute veil-warden lan-guard eval");
    let _ = std::fs::remove_dir_all(&dir);

    assert!(
        output.status.success(),
        "lan-guard eval failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8 json");
    assert!(
        stdout.contains("\"total\":2000"),
        "unexpected total: {stdout}"
    );
    assert!(
        stdout.contains(&format!("\"probes_detected\":{expected_blocked}")),
        "expected probes_detected={expected_blocked}"
    );
    assert!(
        stdout.contains(&format!("\"blocked\":{expected_blocked}")),
        "expected blocked={expected_blocked} (0 leaks)"
    );
    assert!(
        stdout.contains(&format!("\"allowed\":{expected_allowed}")),
        "expected allowed={expected_allowed} (0 FP)"
    );
    assert!(
        stdout.contains(&format!("\"allowlisted_hits\":{expected_allowlisted_hits}")),
        "expected allowlisted_hits={expected_allowlisted_hits}"
    );
}
