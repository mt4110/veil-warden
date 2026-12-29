// SPDX-License-Identifier: MIT
//! Declarative LAN lateral-movement detection & blocking policy (`lan_lateral_guard`).
//!
//! Protects RFC 1918 IPv4 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), IPv4 link-local
//! (`169.254.0.0/16`), IPv4 CGNAT/overlay (`100.64.0.0/10`), IPv6 ULA (`fc00::/7`), and IPv6
//! link-local (`fe80::/10`) destinations on high-risk lateral management ports (`22` SSH, `445`
//! SMB, `2049` NFS, `6443` K3s API) over both TCP and UDP, with explicit per-endpoint allowlisting
//! for authorized hub/management traffic.

use std::{
    collections::BTreeSet,
    error::Error,
    io::Read,
    net::IpAddr,
    path::{Path, PathBuf},
};
use veil_warden_common::{
    LAN_PORT_BIT_K3S_API, LAN_PORT_BIT_NFS, LAN_PORT_BIT_SMB, LAN_PORT_BIT_SSH, LAN_PORT_K3S_API,
    LAN_PORT_MASK_ALL, LAN_PORT_NFS, LAN_PORT_SMB, LAN_PORT_SSH, LAN_SCOPE_BIT_IPV4_CGNAT,
    LAN_SCOPE_BIT_IPV4_LINK_LOCAL, LAN_SCOPE_BIT_IPV6_LINK_LOCAL, LAN_SCOPE_BIT_IPV6_ULA,
    LAN_SCOPE_BIT_RFC1918, LAN_SCOPE_MASK_ALL, LSM_ALLOW, LSM_LAN_LATERAL_POLICY_ID,
    LSM_MODE_ENFORCE, LSM_MODE_OBSERVE, LSM_POLICY_CAPACITY, LanLateralConfig, RuleKey, TCP, UDP,
    is_lan_lateral_probe, lan_address_scope_bit, lan_management_port_bit, lsm_lan_lateral_verdict,
    rule_key,
};

const MAX_PROBE_FILE_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LanLateralAction {
    Allow,
    DetectOnly,
    Deny,
}

impl LanLateralAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::DetectOnly => "detect_only",
            Self::Deny => "deny",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanLateralVerdict {
    pub action: LanLateralAction,
    pub is_lateral_probe: bool,
    pub allowlisted: bool,
    pub scope: Option<&'static str>,
    pub service: Option<&'static str>,
    pub policy_id: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanLateralPolicy {
    pub enabled: bool,
    pub enforce: bool,
    pub port_mask: u32,
    pub scope_mask: u32,
    pub allowed_endpoints: Vec<RuleKey>,
}

impl LanLateralPolicy {
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            enforce: false,
            port_mask: 0,
            scope_mask: 0,
            allowed_endpoints: Vec::new(),
        }
    }

    /// Hardened default protecting SSH (`22`), SMB (`445`), NFS (`2049`), and K3s API (`6443`)
    /// across RFC 1918 IPv4, IPv6 ULA (`fc00::/7`), and IPv6 link-local (`fe80::/10`).
    pub fn default_hardened() -> Self {
        Self {
            enabled: true,
            enforce: true,
            port_mask: LAN_PORT_MASK_ALL,
            scope_mask: LAN_SCOPE_MASK_ALL,
            allowed_endpoints: Vec::new(),
        }
    }

    pub fn to_ebpf_config(&self) -> LanLateralConfig {
        LanLateralConfig {
            enabled: u32::from(self.enabled),
            port_mask: self.port_mask,
            scope_mask: self.scope_mask,
            reserved: 0,
        }
    }

    pub fn add_allowed_endpoint(&mut self, key: RuleKey) -> Result<(), Box<dyn Error>> {
        if self.allowed_endpoints.contains(&key) {
            return Err(format!(
                "duplicate lan_lateral_guard allow endpoint: {} ({})",
                crate::policy::destination(&key),
                crate::policy::protocol_name(&key)
            )
            .into());
        }
        if self.allowed_endpoints.len() >= LSM_POLICY_CAPACITY as usize {
            return Err(format!(
                "lan_lateral_guard allow endpoints exceed capacity ({LSM_POLICY_CAPACITY})"
            )
            .into());
        }
        self.allowed_endpoints.push(key);
        Ok(())
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn evaluate(&self, ip: IpAddr, port: u16, protocol: u8) -> LanLateralVerdict {
        let mut address = [0u8; 16];
        let family = match ip {
            IpAddr::V4(v4) => {
                address[..4].copy_from_slice(&v4.octets());
                4u8
            }
            IpAddr::V6(v6) => {
                address = v6.octets();
                6u8
            }
        };
        let key = rule_key(address, family, port, protocol);
        self.evaluate_key(key)
    }

    pub fn evaluate_key(&self, key: RuleKey) -> LanLateralVerdict {
        let mut address = [0u8; 16];
        address.copy_from_slice(&key[..16]);
        let port = u16::from_le_bytes([key[16], key[17]]);
        let family = key[18];
        let protocol = key[19];

        let cfg = self.to_ebpf_config();
        let scope_bit = lan_address_scope_bit(address, family);
        let scope = match scope_bit {
            LAN_SCOPE_BIT_RFC1918 => Some("rfc1918_ipv4"),
            LAN_SCOPE_BIT_IPV6_ULA => Some("ipv6_ula"),
            LAN_SCOPE_BIT_IPV6_LINK_LOCAL => Some("ipv6_link_local"),
            LAN_SCOPE_BIT_IPV4_LINK_LOCAL => Some("ipv4_link_local"),
            LAN_SCOPE_BIT_IPV4_CGNAT => Some("ipv4_cgnat"),
            _ => None,
        };
        let service = match port {
            LAN_PORT_SSH => Some("ssh"),
            LAN_PORT_SMB => Some("smb"),
            LAN_PORT_NFS => Some("nfs"),
            LAN_PORT_K3S_API => Some("k3s_api"),
            _ => None,
        };

        let is_probe = is_lan_lateral_probe(cfg, address, family, port, protocol);
        let allowlisted = self.allowed_endpoints.contains(&key);
        let mode = if self.enforce {
            LSM_MODE_ENFORCE
        } else {
            LSM_MODE_OBSERVE
        };
        let kernel_verdict = lsm_lan_lateral_verdict(
            0,
            true,
            false,
            mode,
            cfg,
            address,
            family,
            port,
            protocol,
            allowlisted,
        );

        let (action, policy_id) = if !is_probe || allowlisted {
            (LanLateralAction::Allow, 0)
        } else if kernel_verdict != LSM_ALLOW {
            (LanLateralAction::Deny, LSM_LAN_LATERAL_POLICY_ID)
        } else {
            (LanLateralAction::DetectOnly, LSM_LAN_LATERAL_POLICY_ID)
        };

        LanLateralVerdict {
            action,
            is_lateral_probe: is_probe,
            allowlisted,
            scope,
            service,
            policy_id,
        }
    }
}

/// Convert a slice of management port numbers into the canonical `LanLateralConfig::port_mask`.
pub fn ports_to_mask(ports: &[u16]) -> Result<u32, Box<dyn Error>> {
    if ports.is_empty() {
        return Err("lan_lateral_guard ports must not be empty".into());
    }
    let mut seen = BTreeSet::new();
    let mut mask = 0u32;
    for &port in ports {
        let bit = lan_management_port_bit(port);
        if bit == 0 {
            return Err(format!(
                "unsupported lan_lateral_guard port {port} (supported: 22, 445, 2049, 6443)"
            )
            .into());
        }
        if !seen.insert(port) {
            return Err(format!("duplicate lan_lateral_guard port {port}").into());
        }
        mask |= bit;
    }
    Ok(mask)
}

pub fn port_mask_list(mask: u32) -> Vec<u16> {
    let mut out = Vec::new();
    for &(port, bit) in &[
        (LAN_PORT_SSH, LAN_PORT_BIT_SSH),
        (LAN_PORT_SMB, LAN_PORT_BIT_SMB),
        (LAN_PORT_NFS, LAN_PORT_BIT_NFS),
        (LAN_PORT_K3S_API, LAN_PORT_BIT_K3S_API),
    ] {
        if (mask & bit) != 0 {
            out.push(port);
        }
    }
    out
}

/// Parse an endpoint specification of the form `IP:PORT[/tcp|/udp]` or `[IPv6]:PORT[/tcp|/udp]`.
pub fn parse_endpoint_spec(spec: &str) -> Result<RuleKey, Box<dyn Error>> {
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
        .ok_or_else(|| format!("invalid endpoint `{spec}` (expected IP:PORT[/tcp|/udp])"))?;
    let ip_clean = ip_str.trim_start_matches('[').trim_end_matches(']');
    crate::policy::key_with_protocol(ip_clean, port_str, proto)
}

const USAGE: &str = "\
usage: veil-warden lan-guard eval [--mode enforce|observe]
                                  [--ports 22,445,2049,6443]
                                  [--allow IP:PORT[/tcp|/udp]]...
                                  [--probe IP:PORT[/tcp|/udp]]...
                                  [--probe-file PATH]
                                  [--json]";

#[derive(Debug)]
struct EvalOptions {
    policy: LanLateralPolicy,
    probes: Vec<RuleKey>,
    json: bool,
}

fn read_probe_file(path: &Path) -> Result<Vec<RuleKey>, Box<dyn Error>> {
    let file = crate::cli::open_regular_readonly(path, "probe file")?;
    let mut text = String::new();
    file.take((MAX_PROBE_FILE_BYTES + 1) as u64)
        .read_to_string(&mut text)?;
    if text.len() > MAX_PROBE_FILE_BYTES {
        return Err(format!("probe file exceeds {MAX_PROBE_FILE_BYTES} bytes").into());
    }
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        out.push(parse_endpoint_spec(trimmed)?);
    }
    Ok(out)
}

fn parse_eval_args(args: &[String]) -> Result<Option<EvalOptions>, Box<dyn Error>> {
    let mut iter = args.iter();
    let Some(sub) = iter.next() else {
        return Err(USAGE.into());
    };
    if matches!(sub.as_str(), "--help" | "-h") {
        println!("{USAGE}");
        return Ok(None);
    }
    if sub != "eval" {
        return Err(USAGE.into());
    }

    let mut policy = LanLateralPolicy::default_hardened();
    let mut probes = Vec::new();
    let mut probe_file: Option<PathBuf> = None;
    let mut json = false;

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(None);
            }
            "--mode" => match iter.next().ok_or("missing --mode")?.as_str() {
                "enforce" => policy.enforce = true,
                "observe" => policy.enforce = false,
                other => {
                    return Err(
                        format!("invalid --mode `{other}` (expected enforce|observe)").into(),
                    );
                }
            },
            "--ports" => {
                let raw = iter.next().ok_or("missing --ports value")?;
                let mut parsed = Vec::new();
                for part in raw.split(',') {
                    let p: u16 = part.trim().parse()?;
                    parsed.push(p);
                }
                policy.port_mask = ports_to_mask(&parsed)?;
            }
            "--allow" => {
                let spec = iter.next().ok_or("missing --allow value")?;
                policy.add_allowed_endpoint(parse_endpoint_spec(spec)?)?;
            }
            "--probe" => {
                let spec = iter.next().ok_or("missing --probe value")?;
                probes.push(parse_endpoint_spec(spec)?);
            }
            "--probe-file" if probe_file.is_none() => {
                probe_file = Some(PathBuf::from(
                    iter.next().ok_or("missing --probe-file path")?,
                ));
            }
            "--json" => json = true,
            other => return Err(format!("unknown or duplicate argument: {other}").into()),
        }
    }

    if let Some(path) = probe_file {
        probes.extend(read_probe_file(&path)?);
    }
    if probes.is_empty() {
        return Err("lan-guard eval requires at least one --probe or --probe-file entry".into());
    }
    Ok(Some(EvalOptions {
        policy,
        probes,
        json,
    }))
}

pub fn format_eval_json(policy: &LanLateralPolicy, probes: &[RuleKey]) -> String {
    let mut detected = 0usize;
    let mut blocked = 0usize;
    let mut allowed = 0usize;
    let mut allowlisted_hits = 0usize;
    let mut rows = Vec::with_capacity(probes.len());

    for &key in probes {
        let v = policy.evaluate_key(key);
        if v.is_lateral_probe && !v.allowlisted {
            detected += 1;
        }
        if v.allowlisted && v.is_lateral_probe {
            allowlisted_hits += 1;
        }
        match v.action {
            LanLateralAction::Deny => blocked += 1,
            LanLateralAction::Allow | LanLateralAction::DetectOnly => allowed += 1,
        }
        let scope_json = match v.scope {
            Some(s) => format!("\"{s}\""),
            None => "null".to_owned(),
        };
        let service_json = match v.service {
            Some(s) => format!("\"{s}\""),
            None => "null".to_owned(),
        };
        rows.push(format!(
            "{{\"destination\":\"{}\",\"protocol\":\"{}\",\"action\":\"{}\",\"is_lateral_probe\":{},\"allowlisted\":{},\"scope\":{scope_json},\"service\":{service_json},\"policy_id\":{}}}",
            crate::policy::destination(&key),
            crate::policy::protocol_name(&key),
            v.action.as_str(),
            v.is_lateral_probe,
            v.allowlisted,
            v.policy_id,
        ));
    }
    let ports: Vec<String> = port_mask_list(policy.port_mask)
        .into_iter()
        .map(|p| p.to_string())
        .collect();
    format!(
        "{{\"profile\":\"lan_lateral_guard\",\"mode\":\"{}\",\"protected_ports\":[{}],\"total\":{},\"probes_detected\":{},\"blocked\":{},\"allowed\":{},\"allowlisted_hits\":{},\"results\":[{}]}}",
        if policy.enforce { "enforce" } else { "observe" },
        ports.join(","),
        probes.len(),
        detected,
        blocked,
        allowed,
        allowlisted_hits,
        rows.join(","),
    )
}

pub fn format_eval_text(policy: &LanLateralPolicy, probes: &[RuleKey]) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let mut blocked = 0usize;
    let mut detected = 0usize;
    let mut allowed = 0usize;
    for &key in probes {
        let v = policy.evaluate_key(key);
        if v.is_lateral_probe && !v.allowlisted {
            detected += 1;
        }
        if v.action == LanLateralAction::Deny {
            blocked += 1;
        } else {
            allowed += 1;
        }
        let _ = writeln!(
            out,
            "probe destination={} protocol={} action={} lateral_probe={} allowlisted={} scope={} service={} policy_id={}",
            crate::policy::destination(&key),
            crate::policy::protocol_name(&key),
            v.action.as_str(),
            v.is_lateral_probe,
            v.allowlisted,
            v.scope.unwrap_or("none"),
            v.service.unwrap_or("none"),
            v.policy_id,
        );
    }
    let _ = writeln!(
        out,
        "profile=lan_lateral_guard mode={} protected_ports={:?} total={} probes_detected={} blocked={} allowed={}",
        if policy.enforce { "enforce" } else { "observe" },
        port_mask_list(policy.port_mask),
        probes.len(),
        detected,
        blocked,
        allowed,
    );
    out
}

pub fn run(args: &[String]) -> Result<(), Box<dyn Error>> {
    let Some(opts) = parse_eval_args(args)? else {
        return Ok(());
    };
    if opts.json {
        println!("{}", format_eval_json(&opts.policy, &opts.probes));
    } else {
        print!("{}", format_eval_text(&opts.policy, &opts.probes));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn enforces_all_four_management_ports_over_rfc1918_ula_and_link_local_with_zero_fp() {
        let mut policy = LanLateralPolicy::default_hardened();
        // Explicitly allowlist the authorized hub K3s API & SSH endpoints
        policy
            .add_allowed_endpoint(parse_endpoint_spec("10.0.0.1:6443/tcp").unwrap())
            .unwrap();
        policy
            .add_allowed_endpoint(parse_endpoint_spec("[fd00::1]:22/tcp").unwrap())
            .unwrap();

        // Unauthorized lateral probes across RFC1918, IPv4-mapped IPv6, ULA, and link-local -> 100% blocked
        let unauthorized_probes = [
            "10.0.0.2:22/tcp",
            "10.0.0.2:6443/tcp",
            "172.16.5.9:2049/tcp",
            "172.31.255.1:2049/udp",
            "192.168.1.50:445/tcp",
            "192.168.1.50:445/udp",
            "169.254.169.254:22/tcp",
            "[::ffff:169.254.1.2]:6443/tcp",
            "100.64.0.10:22/tcp",
            "100.127.255.200:445/tcp",
            "[::ffff:100.64.5.6]:2049/udp",
            "[::ffff:10.0.0.2]:22/tcp",
            "[::ffff:192.168.1.50]:6443/tcp",
            "[fc00::5]:22/tcp",
            "[fd12:3456::9]:6443/tcp",
            "[fe80::1]:445/tcp",
            "[febf::42]:2049/udp",
        ];
        for spec in unauthorized_probes {
            let key = parse_endpoint_spec(spec).unwrap();
            let v = policy.evaluate_key(key);
            assert_eq!(
                v.action,
                LanLateralAction::Deny,
                "expected Deny for lateral probe {spec}: {v:?}"
            );
            assert!(v.is_lateral_probe);
            assert!(!v.allowlisted);
            assert_eq!(v.policy_id, LSM_LAN_LATERAL_POLICY_ID);
        }

        // Authorized hub endpoints (including IPv4-mapped IPv6 equivalence) -> 0% FP
        for allowed_spec in [
            "10.0.0.1:6443/tcp",
            "[::ffff:10.0.0.1]:6443/tcp",
            "[fd00::1]:22/tcp",
        ] {
            let key = parse_endpoint_spec(allowed_spec).unwrap();
            let v = policy.evaluate_key(key);
            assert_eq!(
                v.action,
                LanLateralAction::Allow,
                "expected Allow for allowlisted hub {allowed_spec}: {v:?}"
            );
            assert!(v.allowlisted);
        }

        // Benign LAN non-management ports and non-LAN public/loopback endpoints -> 0% FP
        for benign in [
            "10.0.0.2:443/tcp",
            "192.168.1.1:53/udp",
            "172.16.0.10:8080/tcp",
            "[fd00::2]:443/tcp",
            "[fe80::1]:5353/udp",
            "127.0.0.1:22/tcp",
            "[::1]:6443/tcp",
            "172.15.255.254:22/tcp",
            "172.32.0.1:445/tcp",
            "169.253.255.254:22/tcp",
            "169.255.0.1:22/tcp",
            "100.63.255.254:22/tcp",
            "100.128.0.1:22/tcp",
            "198.51.100.10:22/tcp",
            "[2001:db8::1]:6443/tcp",
        ] {
            let key = parse_endpoint_spec(benign).unwrap();
            let v = policy.evaluate_key(key);
            assert_eq!(
                v.action,
                LanLateralAction::Allow,
                "unexpected FP on benign endpoint {benign}: {v:?}"
            );
            assert!(!v.is_lateral_probe);
        }
    }

    #[test]
    fn observe_mode_detects_without_blocking_and_json_output_parses_strictly() {
        let mut policy = LanLateralPolicy::default_hardened();
        policy.enforce = false;
        let v = policy.evaluate(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)), 22, TCP);
        assert_eq!(v.action, LanLateralAction::DetectOnly);
        assert!(v.is_lateral_probe);
        assert_eq!(v.scope, Some("rfc1918_ipv4"));
        assert_eq!(v.service, Some("ssh"));

        policy.enforce = true;
        policy
            .add_allowed_endpoint(parse_endpoint_spec("10.0.0.1:6443/tcp").unwrap())
            .unwrap();
        let probes = vec![
            parse_endpoint_spec("10.0.0.1:6443/tcp").unwrap(),
            parse_endpoint_spec("10.0.0.9:22/tcp").unwrap(),
            parse_endpoint_spec("192.168.1.20:445/tcp").unwrap(),
            parse_endpoint_spec("10.0.0.2:443/tcp").unwrap(),
        ];
        let json = format_eval_json(&policy, &probes);
        let parsed = crate::policy_bundle::parse_json(&json).unwrap();
        let crate::policy_bundle::JsonValue::Obj(obj) = parsed else {
            panic!("expected JSON object");
        };
        assert_eq!(
            obj.get("total"),
            Some(&crate::policy_bundle::JsonValue::Uint(4))
        );
        assert_eq!(
            obj.get("probes_detected"),
            Some(&crate::policy_bundle::JsonValue::Uint(2))
        );
        assert_eq!(
            obj.get("blocked"),
            Some(&crate::policy_bundle::JsonValue::Uint(2))
        );
        assert_eq!(
            obj.get("allowed"),
            Some(&crate::policy_bundle::JsonValue::Uint(2))
        );
        assert_eq!(
            obj.get("allowlisted_hits"),
            Some(&crate::policy_bundle::JsonValue::Uint(1))
        );

        // Verify IPv6 ULA evaluation via IpAddr API
        let v6 = policy.evaluate(
            IpAddr::V6("fd00::99".parse::<Ipv6Addr>().unwrap()),
            2049,
            UDP,
        );
        assert_eq!(v6.action, LanLateralAction::Deny);
        assert_eq!(v6.scope, Some("ipv6_ula"));
        assert_eq!(v6.service, Some("nfs"));
    }

    #[test]
    fn duplicate_allow_endpoint_and_unsupported_ports_are_rejected() {
        let mut policy = LanLateralPolicy::default_hardened();
        policy
            .add_allowed_endpoint(parse_endpoint_spec("10.0.0.1:6443/tcp").unwrap())
            .unwrap();
        assert!(
            policy
                .add_allowed_endpoint(parse_endpoint_spec("[::ffff:10.0.0.1]:6443/tcp").unwrap())
                .is_err()
        );
        assert!(ports_to_mask(&[]).is_err());
        assert!(ports_to_mask(&[80]).is_err());
        assert!(ports_to_mask(&[22, 22]).is_err());
        assert_eq!(
            ports_to_mask(&[22, 6443]).unwrap(),
            LAN_PORT_BIT_SSH | LAN_PORT_BIT_K3S_API
        );
    }

    #[test]
    fn cli_eval_supports_probe_file_allowlist_and_rejects_symlinks() {
        let dir =
            std::env::temp_dir().join(format!("veil-warden-lan-guard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let probe_file = dir.join("probes.txt");
        std::fs::write(
            &probe_file,
            "# mixed LAN probes and benign endpoints\n\
             10.0.0.1:6443/tcp\n\
             10.0.0.2:6443/tcp\n\
             192.168.1.10:22/tcp\n\
             [fd00::5]:445/tcp\n\
             [fe80::1]:2049/udp\n\
             10.0.0.9:443/tcp\n",
        )
        .unwrap();

        let args: Vec<String> = [
            "eval",
            "--mode",
            "enforce",
            "--allow",
            "10.0.0.1:6443/tcp",
            "--probe-file",
            probe_file.to_str().unwrap(),
            "--json",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let opts = parse_eval_args(&args).unwrap().unwrap();
        assert_eq!(opts.probes.len(), 6);
        let json = format_eval_json(&opts.policy, &opts.probes);
        let parsed = crate::policy_bundle::parse_json(&json).unwrap();
        let crate::policy_bundle::JsonValue::Obj(obj) = parsed else {
            panic!("expected JSON object");
        };
        assert_eq!(
            obj.get("total"),
            Some(&crate::policy_bundle::JsonValue::Uint(6))
        );
        assert_eq!(
            obj.get("probes_detected"),
            Some(&crate::policy_bundle::JsonValue::Uint(4))
        );
        assert_eq!(
            obj.get("blocked"),
            Some(&crate::policy_bundle::JsonValue::Uint(4))
        );
        assert_eq!(
            obj.get("allowed"),
            Some(&crate::policy_bundle::JsonValue::Uint(2))
        );
        assert_eq!(
            obj.get("allowlisted_hits"),
            Some(&crate::policy_bundle::JsonValue::Uint(1))
        );

        #[cfg(unix)]
        {
            let sym = dir.join("sym-probes.txt");
            std::os::unix::fs::symlink(&probe_file, &sym).unwrap();
            let sym_args: Vec<String> = ["eval", "--probe-file", sym.to_str().unwrap()]
                .into_iter()
                .map(String::from)
                .collect();
            assert!(parse_eval_args(&sym_args).is_err());

            let fifo = dir.join("fifo-probes.txt");
            assert!(
                std::process::Command::new("mkfifo")
                    .arg(&fifo)
                    .status()
                    .unwrap()
                    .success()
            );
            assert!(read_probe_file(&fifo).is_err());
        }

        // Verify text output prints the configured port subset rather than hardcoded defaults.
        let subset_args: Vec<String> = [
            "eval",
            "--ports",
            "22,6443",
            "--probe",
            "10.0.0.2:22/tcp",
            "--probe",
            "10.0.0.2:445/tcp",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let subset_opts = parse_eval_args(&subset_args).unwrap().unwrap();
        let text = format_eval_text(&subset_opts.policy, &subset_opts.probes);
        assert!(
            text.contains("protected_ports=[22, 6443]"),
            "text output must reflect configured port mask: {text}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
