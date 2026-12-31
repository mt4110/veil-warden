// SPDX-License-Identifier: MIT
#![no_std]
#![forbid(unsafe_code)]
/// One per-CPU u64 slot. No packet contents or identifying data cross the boundary.
pub const COUNTER_INDEX: u32 = 0;
pub const COUNTER_ENTRIES: u32 = 1;
pub const ALLOW: i32 = 1;

/// ABI v2 metadata is little endian (the build target is bpfel).
/// Address octets are in network order; port is host-valued, encoded little endian.
pub const ABI_VERSION: u16 = 2;
pub const EVENT_SIZE: usize = 56;
pub const TCP: u8 = 6;
pub const UDP: u8 = 17;
pub const ACTION_ALLOWED: u8 = 0;
pub const HOOK_CONNECT4: u8 = 4;
pub const HOOK_CONNECT6: u8 = 6;
pub const HOOK_SENDMSG4: u8 = 14;
pub const HOOK_SENDMSG6: u8 = 16;
pub const RING_BYTES: u32 = 16 * 1024;
pub const STAT_ATTEMPTS: u32 = 0;
pub const STAT_EMITTED: u32 = 1;
pub const STAT_RING_DROPPED: u32 = 2;
pub const STAT_ENTRIES: u32 = 4;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectEvent {
    pub timestamp_ns: u64,
    pub cgroup_id: u64,
    pub tgid: u32,
    pub tid: u32,
    pub address: [u8; 16],
    pub port: u16,
    pub abi_version: u16,
    pub family: u8,
    pub protocol: u8,
    pub action: u8,
    pub hook: u8,
    pub policy_id: u32,
    pub reserved: u32,
}
// Both compilers check these; no hidden padding can be copied to userspace.
const _: () = {
    assert!(core::mem::size_of::<ConnectEvent>() == EVENT_SIZE);
    assert!(core::mem::align_of::<ConnectEvent>() == 8);
    assert!(core::mem::offset_of!(ConnectEvent, timestamp_ns) == 0);
    assert!(core::mem::offset_of!(ConnectEvent, cgroup_id) == 8);
    assert!(core::mem::offset_of!(ConnectEvent, tgid) == 16);
    assert!(core::mem::offset_of!(ConnectEvent, tid) == 20);
    assert!(core::mem::offset_of!(ConnectEvent, address) == 24);
    assert!(core::mem::offset_of!(ConnectEvent, port) == 40);
    assert!(core::mem::offset_of!(ConnectEvent, abi_version) == 42);
    assert!(core::mem::offset_of!(ConnectEvent, family) == 44);
    assert!(core::mem::offset_of!(ConnectEvent, protocol) == 45);
    assert!(core::mem::offset_of!(ConnectEvent, action) == 46);
    assert!(core::mem::offset_of!(ConnectEvent, hook) == 47);
    assert!(core::mem::offset_of!(ConnectEvent, policy_id) == 48);
    assert!(core::mem::offset_of!(ConnectEvent, reserved) == 52);
};

/// Fixed byte key: network address octets, little-endian port, family, protocol.
pub type RuleKey = [u8; 20];
pub const POLICY_CAPACITY: u32 = 16;
pub const ACTION_DENIED: u8 = 1;
pub const STAT_DENIED: u32 = 3;
pub const ENFORCE: u32 = 1;
pub const DENY: i32 = 0;
/// Normalize mapped IPv6 destinations so an IPv4 rule cannot be bypassed.
pub fn rule_key(mut address: [u8; 16], mut family: u8, port: u16, protocol: u8) -> RuleKey {
    if family == 6 && address[..10] == [0; 10] && address[10..12] == [255; 2] {
        address = [
            address[12],
            address[13],
            address[14],
            address[15],
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        family = 4;
    }
    let mut key = [0; 20];
    key[..16].copy_from_slice(&address);
    key[16..18].copy_from_slice(&port.to_le_bytes());
    key[18] = family;
    key[19] = protocol;
    key
}
/// Observe, unmatched destinations, and non-TCP/UDP traffic always pass.
pub fn verdict(mode: u32, protocol: u8, policy_id: u32) -> i32 {
    if mode == ENFORCE && (protocol == TCP || protocol == UDP) && policy_id != 0 {
        DENY
    } else {
        ALLOW
    }
}

// === eBPF LSM (KRSI) shared ABI & pure policy decision (`L-03`, `INV-10.3`) ===

pub const LSM_ALLOW: i32 = 0;
pub const LSM_DENY_EPERM: i32 = -1;
pub const LSM_MODE_OBSERVE: u32 = 0;
pub const LSM_MODE_ENFORCE: u32 = 1;
pub const LSM_POLICY_CAPACITY: u32 = 256;
pub const LSM_CGROUP_CAPACITY: u32 = 64;

pub const HOOK_LSM_BPRM: u8 = 21;
pub const HOOK_LSM_FILE_OPEN: u8 = 22;
pub const HOOK_LSM_SOCKET_CONNECT: u8 = 23;
pub const HOOK_LSM_SOCKET_SENDMSG: u8 = 24;
pub const HOOK_LSM_PTRACE_ACCESS_CHECK: u8 = 25;

pub const LSM_NET_MODE_DENYLIST: u32 = 0;
pub const LSM_NET_MODE_ALLOWLIST: u32 = 1;

pub const LSM_FAIL_CLOSED_REASON_LAYOUT: u32 = 0xfffe;
pub const LSM_FAIL_CLOSED_REASON_READ_ERR: u32 = 0xfffd;
pub const LSM_PTRACE_POLICY_ID: u32 = 0xfffc;
pub const LSM_ABSTRACT_UNIX_POLICY_ID: u32 = 0xfffb;
pub const LSM_LAN_LATERAL_POLICY_ID: u32 = 0xfffa;

/// Indices into `LSM_LAN_GUARD_CFG` array (`Array<u32>` so userspace needs zero `unsafe` Pod impls).
pub const LAN_CFG_ENABLED: u32 = 0;
pub const LAN_CFG_PORT_MASK: u32 = 1;
pub const LAN_CFG_SCOPE_MASK: u32 = 2;
pub const LAN_CFG_ENTRIES: u32 = 3;

pub const LAN_PORT_SSH: u16 = 22;
pub const LAN_PORT_SMB: u16 = 445;
pub const LAN_PORT_NFS: u16 = 2049;
pub const LAN_PORT_K3S_API: u16 = 6443;
pub const LAN_LATERAL_PORTS: [u16; 4] =
    [LAN_PORT_SSH, LAN_PORT_SMB, LAN_PORT_NFS, LAN_PORT_K3S_API];

pub const LAN_PORT_BIT_SSH: u32 = 1 << 0;
pub const LAN_PORT_BIT_SMB: u32 = 1 << 1;
pub const LAN_PORT_BIT_NFS: u32 = 1 << 2;
pub const LAN_PORT_BIT_K3S_API: u32 = 1 << 3;
pub const LAN_PORT_MASK_ALL: u32 =
    LAN_PORT_BIT_SSH | LAN_PORT_BIT_SMB | LAN_PORT_BIT_NFS | LAN_PORT_BIT_K3S_API;

pub const LAN_SCOPE_BIT_RFC1918: u32 = 1 << 0;
pub const LAN_SCOPE_BIT_IPV6_ULA: u32 = 1 << 1;
pub const LAN_SCOPE_BIT_IPV6_LINK_LOCAL: u32 = 1 << 2;
pub const LAN_SCOPE_BIT_IPV4_LINK_LOCAL: u32 = 1 << 3;
pub const LAN_SCOPE_BIT_IPV4_CGNAT: u32 = 1 << 4;
pub const LAN_SCOPE_MASK_ALL: u32 = LAN_SCOPE_BIT_RFC1918
    | LAN_SCOPE_BIT_IPV6_ULA
    | LAN_SCOPE_BIT_IPV6_LINK_LOCAL
    | LAN_SCOPE_BIT_IPV4_LINK_LOCAL
    | LAN_SCOPE_BIT_IPV4_CGNAT;

/// Zero-padding 16-byte `#[repr(C)]` LAN lateral-movement guard configuration shared across
/// eBPF LSM hooks, userspace policy evaluators, and Kani proofs.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LanLateralConfig {
    pub enabled: u32,
    pub port_mask: u32,
    pub scope_mask: u32,
    pub reserved: u32,
}

impl LanLateralConfig {
    pub const fn disabled() -> Self {
        Self {
            enabled: 0,
            port_mask: 0,
            scope_mask: 0,
            reserved: 0,
        }
    }

    pub const fn hardened_default() -> Self {
        Self {
            enabled: 1,
            port_mask: LAN_PORT_MASK_ALL,
            scope_mask: LAN_SCOPE_MASK_ALL,
            reserved: 0,
        }
    }
}

const _: () = {
    assert!(core::mem::size_of::<LanLateralConfig>() == 16);
    assert!(core::mem::align_of::<LanLateralConfig>() == 4);
    assert!(core::mem::offset_of!(LanLateralConfig, enabled) == 0);
    assert!(core::mem::offset_of!(LanLateralConfig, port_mask) == 4);
    assert!(core::mem::offset_of!(LanLateralConfig, scope_mask) == 8);
    assert!(core::mem::offset_of!(LanLateralConfig, reserved) == 12);
};

/// Returns `true` if `octets` is inside RFC 1918 private IPv4 ranges:
/// `10.0.0.0/8`, `172.16.0.0/12`, or `192.168.0.0/16`.
pub const fn is_rfc1918_ipv4(octets: [u8; 4]) -> bool {
    octets[0] == 10
        || (octets[0] == 172 && (octets[1] & 0xf0) == 16)
        || (octets[0] == 192 && octets[1] == 168)
}

/// Returns `true` if `octets` is inside IPv4 Link-Local range `169.254.0.0/16` (RFC 3927).
pub const fn is_ipv4_link_local(octets: [u8; 4]) -> bool {
    octets[0] == 169 && octets[1] == 254
}

/// Returns `true` if `octets` is inside IPv4 Shared Address Space / CGNAT / overlay
/// range `100.64.0.0/10` (RFC 6598).
pub const fn is_ipv4_cgnat(octets: [u8; 4]) -> bool {
    octets[0] == 100 && (octets[1] & 0xc0) == 64
}

const fn ipv4_lan_scope_bit(octets: [u8; 4]) -> u32 {
    if is_rfc1918_ipv4(octets) {
        LAN_SCOPE_BIT_RFC1918
    } else if is_ipv4_link_local(octets) {
        LAN_SCOPE_BIT_IPV4_LINK_LOCAL
    } else if is_ipv4_cgnat(octets) {
        LAN_SCOPE_BIT_IPV4_CGNAT
    } else {
        0
    }
}

/// Returns `true` if `octets` is inside IPv6 Unique Local Address range `fc00::/7`.
pub const fn is_ipv6_ula(octets: [u8; 16]) -> bool {
    (octets[0] & 0xfe) == 0xfc
}

/// Returns `true` if `octets` is inside IPv6 Link-Local range `fe80::/10`.
pub const fn is_ipv6_link_local(octets: [u8; 16]) -> bool {
    octets[0] == 0xfe && (octets[1] & 0xc0) == 0x80
}

const fn is_ipv4_mapped_v6(octets: [u8; 16]) -> bool {
    octets[0] == 0
        && octets[1] == 0
        && octets[2] == 0
        && octets[3] == 0
        && octets[4] == 0
        && octets[5] == 0
        && octets[6] == 0
        && octets[7] == 0
        && octets[8] == 0
        && octets[9] == 0
        && octets[10] == 0xff
        && octets[11] == 0xff
}

/// Classify a destination address into a LAN lateral scope bit (`0` if public or loopback).
/// Normalizes IPv4-mapped IPv6 (`::ffff:a.b.c.d`) so RFC 1918, IPv4 link-local (`169.254.0.0/16`),
/// and CGNAT/overlay (`100.64.0.0/10`) rules cannot be bypassed.
pub const fn lan_address_scope_bit(address: [u8; 16], family: u8) -> u32 {
    if family == 4 {
        ipv4_lan_scope_bit([address[0], address[1], address[2], address[3]])
    } else if family == 6 {
        if is_ipv4_mapped_v6(address) {
            ipv4_lan_scope_bit([address[12], address[13], address[14], address[15]])
        } else if is_ipv6_ula(address) {
            LAN_SCOPE_BIT_IPV6_ULA
        } else if is_ipv6_link_local(address) {
            LAN_SCOPE_BIT_IPV6_LINK_LOCAL
        } else {
            0
        }
    } else {
        0
    }
}

/// Map a management port (`22` SSH, `445` SMB, `2049` NFS, `6443` K3s API) to its bitmask bit.
pub const fn lan_management_port_bit(port: u16) -> u32 {
    match port {
        LAN_PORT_SSH => LAN_PORT_BIT_SSH,
        LAN_PORT_SMB => LAN_PORT_BIT_SMB,
        LAN_PORT_NFS => LAN_PORT_BIT_NFS,
        LAN_PORT_K3S_API => LAN_PORT_BIT_K3S_API,
        _ => 0,
    }
}

/// Returns `true` when `(address, family, port, protocol)` targets a protected LAN lateral
/// management port under `config`.
pub const fn is_lan_lateral_probe(
    config: LanLateralConfig,
    address: [u8; 16],
    family: u8,
    port: u16,
    protocol: u8,
) -> bool {
    if config.enabled == 0 {
        return false;
    }
    if protocol != TCP && protocol != UDP {
        return false;
    }
    (lan_management_port_bit(port) & config.port_mask) != 0
        && (lan_address_scope_bit(address, family) & config.scope_mask) != 0
}

/// Pure LAN lateral-movement LSM verdict shared between eBPF hooks, userspace, and Kani proofs.
/// Explicitly allowlisted management/hub endpoints return `LSM_ALLOW` (0% FP); unauthorized
/// lateral probes to protected LAN management ports return `LSM_DENY_EPERM` in enforce mode.
#[allow(clippy::too_many_arguments)]
pub const fn lsm_lan_lateral_verdict(
    prior_retval: i32,
    in_scope: bool,
    cgroup_revoked: bool,
    mode: u32,
    config: LanLateralConfig,
    address: [u8; 16],
    family: u8,
    port: u16,
    protocol: u8,
    allowlisted: bool,
) -> i32 {
    if prior_retval != 0 {
        return prior_retval;
    }
    if !in_scope {
        return LSM_ALLOW;
    }
    if cgroup_revoked {
        return LSM_DENY_EPERM;
    }
    if mode != LSM_MODE_ENFORCE {
        return LSM_ALLOW;
    }
    if is_lan_lateral_probe(config, address, family, port, protocol) && !allowlisted {
        LSM_DENY_EPERM
    } else {
        LSM_ALLOW
    }
}

pub const LSM_STAT_ATTEMPTS: u32 = 0;
pub const LSM_STAT_DENIED: u32 = 1;
pub const LSM_STAT_EMITTED: u32 = 2;
pub const LSM_STAT_RING_DROPPED: u32 = 3;
pub const LSM_STAT_ENTRIES: u32 = 4;

/// Indices into `LSM_LAYOUT` array populated from kernel BTF at load time.
pub const LAYOUT_BPRM_FILE: u32 = 0;
pub const LAYOUT_FILE_INODE: u32 = 1;
pub const LAYOUT_INODE_SB: u32 = 2;
pub const LAYOUT_INODE_INO: u32 = 3;
pub const LAYOUT_SB_DEV: u32 = 4;
pub const LAYOUT_READY: u32 = 5;
pub const LAYOUT_SOCKET_TYPE: u32 = 6;
pub const LAYOUT_SOCKET_SK: u32 = 7;
pub const LAYOUT_SK_FAMILY: u32 = 8;
pub const LAYOUT_ENTRIES: u32 = 9;

/// Kernel `dev_t` encoding (`MKDEV(major, minor) = (major << 20) | minor`).
pub const fn kernel_dev_t(major: u32, minor: u32) -> u32 {
    (major << 20) | (minor & 0x000f_ffff)
}

/// Convert Linux glibc/stat `st_dev` encoding into kernel `super_block->s_dev`.
pub const fn st_dev_to_kernel_dev_t(st_dev: u64) -> u32 {
    let major = (((st_dev >> 8) & 0xfff) | ((st_dev >> 32) & !0xfff)) as u32;
    let minor = ((st_dev & 0xff) | ((st_dev >> 12) & !0xff)) as u32;
    kernel_dev_t(major, minor)
}

/// Fixed 16-byte inode key `(kernel s_dev LE, 4B zero pad, i_ino LE)` immune to hardlink/symlink aliasing.
/// Using `[u8; 16]` directly satisfies `aya::Pod` without any `unsafe` in userspace.
pub type InodeKey = [u8; 16];

pub const fn inode_key(kernel_dev: u32, ino: u64) -> InodeKey {
    let d = kernel_dev.to_le_bytes();
    let i = ino.to_le_bytes();
    [
        d[0], d[1], d[2], d[3], 0, 0, 0, 0, i[0], i[1], i[2], i[3], i[4], i[5], i[6], i[7],
    ]
}

pub const fn inode_key_dev(key: &InodeKey) -> u32 {
    u32::from_le_bytes([key[0], key[1], key[2], key[3]])
}

pub const fn inode_key_ino(key: &InodeKey) -> u64 {
    u64::from_le_bytes([
        key[8], key[9], key[10], key[11], key[12], key[13], key[14], key[15],
    ])
}

pub const LSM_EVENT_SIZE: usize = 48;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LsmEvent {
    pub timestamp_ns: u64,
    pub cgroup_id: u64,
    pub ino: u64,
    pub tgid: u32,
    pub tid: u32,
    pub dev: u32,
    pub policy_id: u32,
    pub port: u16,
    pub abi_version: u16,
    pub hook: u8,
    pub action: u8,
    pub family: u8,
    pub protocol: u8,
}

const _: () = {
    assert!(core::mem::size_of::<InodeKey>() == 16);
    assert!(core::mem::size_of::<LsmEvent>() == LSM_EVENT_SIZE);
    assert!(core::mem::align_of::<LsmEvent>() == 8);
};

/// Pure LSM decision function shared between eBPF hooks, unit tests, and Kani proofs.
///
/// - If `prior_retval != 0`, preserves the upstream LSM denial.
/// - If `!in_scope`, returns `LSM_ALLOW` (host processes outside scoped cgroups are untouched).
/// - If `cgroup_revoked`, returns `LSM_DENY_EPERM` (closed-loop Kill-Switch).
/// - In `LSM_MODE_ENFORCE`:
///   - `HOOK_LSM_BPRM`: allowlist semantics (`matched_policy_id != 0` => allow, else deny).
///   - `HOOK_LSM_FILE_OPEN` / `HOOK_LSM_SOCKET_CONNECT`: denylist semantics (`matched_policy_id != 0` => deny).
pub const fn lsm_verdict(
    prior_retval: i32,
    in_scope: bool,
    cgroup_revoked: bool,
    mode: u32,
    hook: u8,
    matched_policy_id: u32,
) -> i32 {
    if prior_retval != 0 {
        return prior_retval;
    }
    if !in_scope {
        return LSM_ALLOW;
    }
    if cgroup_revoked {
        return LSM_DENY_EPERM;
    }
    if mode != LSM_MODE_ENFORCE {
        return LSM_ALLOW;
    }
    match hook {
        HOOK_LSM_BPRM => {
            if matched_policy_id != 0 {
                LSM_ALLOW
            } else {
                LSM_DENY_EPERM
            }
        }
        HOOK_LSM_FILE_OPEN | HOOK_LSM_SOCKET_CONNECT | HOOK_LSM_SOCKET_SENDMSG => {
            if matched_policy_id != 0 {
                LSM_DENY_EPERM
            } else {
                LSM_ALLOW
            }
        }
        HOOK_LSM_PTRACE_ACCESS_CHECK => LSM_DENY_EPERM,
        _ => LSM_DENY_EPERM,
    }
}

/// Fail-closed verdict for kernel read errors or unready BTF layout inside a scoped cgroup.
pub const fn lsm_fail_closed_on_error(mode: u32) -> i32 {
    if mode == LSM_MODE_ENFORCE {
        LSM_DENY_EPERM
    } else {
        LSM_ALLOW
    }
}

/// Network LSM verdict supporting both denylist (`0`) and strict allowlist (`1`) policies
/// across `socket_connect` (TCP/connected UDP) and `socket_sendmsg` (unconnected UDP/QUIC).
pub const fn lsm_net_verdict(
    prior_retval: i32,
    in_scope: bool,
    cgroup_revoked: bool,
    mode: u32,
    net_mode: u32,
    matched_policy_id: u32,
) -> i32 {
    if prior_retval != 0 {
        return prior_retval;
    }
    if !in_scope {
        return LSM_ALLOW;
    }
    if cgroup_revoked {
        return LSM_DENY_EPERM;
    }
    if mode != LSM_MODE_ENFORCE {
        return LSM_ALLOW;
    }
    if net_mode == LSM_NET_MODE_ALLOWLIST {
        if matched_policy_id != 0 {
            LSM_ALLOW
        } else {
            LSM_DENY_EPERM
        }
    } else if matched_policy_id != 0 {
        LSM_DENY_EPERM
    } else {
        LSM_ALLOW
    }
}

#[cfg(test)]
mod lsm_policy_tests {
    use super::*;

    #[test]
    fn kernel_dev_conversion_matches_linux_mkdev() {
        // major=8, minor=2 => glibc st_dev = (8 << 8) | 2 = 0x802; kernel dev_t = (8 << 20) | 2
        assert_eq!(st_dev_to_kernel_dev_t(0x802), kernel_dev_t(8, 2));
        // major=259, minor=300 (extended minor > 255)
        let st_dev: u64 = (259 << 8) | (300 & 0xff) | (((300 >> 8) as u64) << 20);
        assert_eq!(st_dev_to_kernel_dev_t(st_dev), kernel_dev_t(259, 300));
    }

    #[test]
    fn lsm_verdict_enforces_scope_revocation_and_allow_deny_modes() {
        // Out of scope is always allowed unless prior LSM already denied.
        assert_eq!(
            lsm_verdict(0, false, true, LSM_MODE_ENFORCE, HOOK_LSM_BPRM, 0),
            LSM_ALLOW
        );
        assert_eq!(
            lsm_verdict(-13, false, false, LSM_MODE_ENFORCE, HOOK_LSM_BPRM, 1),
            -13
        );
        // Revoked cgroup in scope denies everything even when allowlisted.
        assert_eq!(
            lsm_verdict(0, true, true, LSM_MODE_OBSERVE, HOOK_LSM_BPRM, 1),
            LSM_DENY_EPERM
        );
        // BPRM uses allowlist; FILE_OPEN and SOCKET_CONNECT use denylist.
        assert_eq!(
            lsm_verdict(0, true, false, LSM_MODE_ENFORCE, HOOK_LSM_BPRM, 1),
            LSM_ALLOW
        );
        assert_eq!(
            lsm_verdict(0, true, false, LSM_MODE_ENFORCE, HOOK_LSM_BPRM, 0),
            LSM_DENY_EPERM
        );
        assert_eq!(
            lsm_verdict(0, true, false, LSM_MODE_ENFORCE, HOOK_LSM_FILE_OPEN, 1),
            LSM_DENY_EPERM
        );
        assert_eq!(
            lsm_verdict(0, true, false, LSM_MODE_ENFORCE, HOOK_LSM_FILE_OPEN, 0),
            LSM_ALLOW
        );
        assert_eq!(
            lsm_verdict(0, true, false, LSM_MODE_ENFORCE, HOOK_LSM_SOCKET_CONNECT, 1),
            LSM_DENY_EPERM
        );
        // PTRACE_ACCESS_CHECK is always denied in enforce mode inside scoped cgroup.
        assert_eq!(
            lsm_verdict(
                0,
                true,
                false,
                LSM_MODE_ENFORCE,
                HOOK_LSM_PTRACE_ACCESS_CHECK,
                0
            ),
            LSM_DENY_EPERM
        );
        // Fail-closed error helper denies in enforce mode and allows in observe mode.
        assert_eq!(lsm_fail_closed_on_error(LSM_MODE_ENFORCE), LSM_DENY_EPERM);
        assert_eq!(lsm_fail_closed_on_error(LSM_MODE_OBSERVE), LSM_ALLOW);
        // Allowlist network verdict allows matched rules and denies unmatched rules.
        assert_eq!(
            lsm_net_verdict(0, true, false, LSM_MODE_ENFORCE, LSM_NET_MODE_ALLOWLIST, 1),
            LSM_ALLOW
        );
        assert_eq!(
            lsm_net_verdict(0, true, false, LSM_MODE_ENFORCE, LSM_NET_MODE_ALLOWLIST, 0),
            LSM_DENY_EPERM
        );
        assert_eq!(
            lsm_net_verdict(0, true, false, LSM_MODE_ENFORCE, LSM_NET_MODE_DENYLIST, 1),
            LSM_DENY_EPERM
        );
        assert_eq!(
            lsm_net_verdict(0, true, false, LSM_MODE_ENFORCE, LSM_NET_MODE_DENYLIST, 0),
            LSM_ALLOW
        );
    }

    #[test]
    fn lan_lateral_guard_blocks_unauthorized_lan_management_ports_and_allows_explicit_hub() {
        let cfg = LanLateralConfig::hardened_default();

        // RFC1918 IPv4 boundaries
        assert!(is_rfc1918_ipv4([10, 0, 0, 1]));
        assert!(is_rfc1918_ipv4([172, 16, 0, 1]));
        assert!(is_rfc1918_ipv4([172, 31, 255, 254]));
        assert!(is_rfc1918_ipv4([192, 168, 1, 10]));
        assert!(!is_rfc1918_ipv4([172, 15, 255, 255]));
        assert!(!is_rfc1918_ipv4([172, 32, 0, 1]));
        assert!(!is_rfc1918_ipv4([127, 0, 0, 1]));
        assert!(!is_rfc1918_ipv4([8, 8, 8, 8]));

        // IPv4 link-local (169.254.0.0/16) and CGNAT/overlay (100.64.0.0/10) boundaries
        assert!(is_ipv4_link_local([169, 254, 0, 1]));
        assert!(is_ipv4_link_local([169, 254, 169, 254]));
        assert!(!is_ipv4_link_local([169, 253, 255, 255]));
        assert!(!is_ipv4_link_local([169, 255, 0, 1]));
        assert!(is_ipv4_cgnat([100, 64, 0, 1]));
        assert!(is_ipv4_cgnat([100, 127, 255, 254]));
        assert!(!is_ipv4_cgnat([100, 63, 255, 255]));
        assert!(!is_ipv4_cgnat([100, 128, 0, 1]));

        let mut ll4 = [0u8; 16];
        ll4[..4].copy_from_slice(&[169, 254, 10, 20]);
        assert_eq!(lan_address_scope_bit(ll4, 4), LAN_SCOPE_BIT_IPV4_LINK_LOCAL);
        let mut mapped_ll4 = [0u8; 16];
        mapped_ll4[10] = 0xff;
        mapped_ll4[11] = 0xff;
        mapped_ll4[12..16].copy_from_slice(&[169, 254, 10, 20]);
        assert_eq!(
            lan_address_scope_bit(mapped_ll4, 6),
            LAN_SCOPE_BIT_IPV4_LINK_LOCAL
        );

        let mut cgnat = [0u8; 16];
        cgnat[..4].copy_from_slice(&[100, 64, 1, 5]);
        assert_eq!(lan_address_scope_bit(cgnat, 4), LAN_SCOPE_BIT_IPV4_CGNAT);
        let mut mapped_cgnat = [0u8; 16];
        mapped_cgnat[10] = 0xff;
        mapped_cgnat[11] = 0xff;
        mapped_cgnat[12..16].copy_from_slice(&[100, 127, 0, 9]);
        assert_eq!(
            lan_address_scope_bit(mapped_cgnat, 6),
            LAN_SCOPE_BIT_IPV4_CGNAT
        );
        assert_eq!(
            lsm_lan_lateral_verdict(
                0,
                true,
                false,
                LSM_MODE_ENFORCE,
                cfg,
                ll4,
                4,
                LAN_PORT_SSH,
                TCP,
                false
            ),
            LSM_DENY_EPERM
        );
        assert_eq!(
            lsm_lan_lateral_verdict(
                0,
                true,
                false,
                LSM_MODE_ENFORCE,
                cfg,
                cgnat,
                4,
                LAN_PORT_K3S_API,
                TCP,
                false
            ),
            LSM_DENY_EPERM
        );

        // IPv6 ULA (fc00::/7) and link-local (fe80::/10) boundaries
        let mut ula = [0u8; 16];
        ula[0] = 0xfd;
        ula[15] = 1;
        assert!(is_ipv6_ula(ula));
        let mut not_ula = [0u8; 16];
        not_ula[0] = 0xfb;
        assert!(!is_ipv6_ula(not_ula));

        let mut ll = [0u8; 16];
        ll[0] = 0xfe;
        ll[1] = 0x80;
        ll[15] = 2;
        assert!(is_ipv6_link_local(ll));
        let mut not_ll = [0u8; 16];
        not_ll[0] = 0xfe;
        not_ll[1] = 0xc0;
        assert!(!is_ipv6_link_local(not_ll));

        // IPv4-mapped IPv6 RFC1918 address cannot bypass guard
        let mut mapped_10 = [0u8; 16];
        mapped_10[10] = 0xff;
        mapped_10[11] = 0xff;
        mapped_10[12..16].copy_from_slice(&[10, 1, 2, 3]);
        assert_eq!(lan_address_scope_bit(mapped_10, 6), LAN_SCOPE_BIT_RFC1918);

        // All 4 management ports over TCP/UDP denied when not allowlisted
        for port in LAN_LATERAL_PORTS {
            for proto in [TCP, UDP] {
                assert_eq!(
                    lsm_lan_lateral_verdict(
                        0,
                        true,
                        false,
                        LSM_MODE_ENFORCE,
                        cfg,
                        mapped_10,
                        6,
                        port,
                        proto,
                        false
                    ),
                    LSM_DENY_EPERM
                );
                assert_eq!(
                    lsm_lan_lateral_verdict(
                        0,
                        true,
                        false,
                        LSM_MODE_ENFORCE,
                        cfg,
                        ula,
                        6,
                        port,
                        proto,
                        false
                    ),
                    LSM_DENY_EPERM
                );
                assert_eq!(
                    lsm_lan_lateral_verdict(
                        0,
                        true,
                        false,
                        LSM_MODE_ENFORCE,
                        cfg,
                        ll,
                        6,
                        port,
                        proto,
                        false
                    ),
                    LSM_DENY_EPERM
                );
                // Explicitly allowlisted hub passes with 0 FP
                assert_eq!(
                    lsm_lan_lateral_verdict(
                        0,
                        true,
                        false,
                        LSM_MODE_ENFORCE,
                        cfg,
                        mapped_10,
                        6,
                        port,
                        proto,
                        true
                    ),
                    LSM_ALLOW
                );
            }
        }

        // Non-management port (443) on LAN passes; management port on loopback/public passes
        assert_eq!(
            lsm_lan_lateral_verdict(
                0,
                true,
                false,
                LSM_MODE_ENFORCE,
                cfg,
                ula,
                6,
                443,
                TCP,
                false
            ),
            LSM_ALLOW
        );
        let mut pub_ip = [0u8; 16];
        pub_ip[..4].copy_from_slice(&[198, 51, 100, 10]);
        assert_eq!(
            lsm_lan_lateral_verdict(
                0,
                true,
                false,
                LSM_MODE_ENFORCE,
                cfg,
                pub_ip,
                4,
                LAN_PORT_SSH,
                TCP,
                false
            ),
            LSM_ALLOW
        );
    }
}
#[cfg(test)]
mod policy_tests {
    use super::*;
    #[test]
    fn exact_key_and_mapped_address() {
        let mut a = [0; 16];
        a[..4].copy_from_slice(&[127, 0, 0, 1]);
        let k = rule_key(a, 4, 443, TCP);
        assert_eq!(&k[16..], &[187, 1, 4, 6]);
        assert_ne!(k, rule_key(a, 4, 444, TCP));
        assert_ne!(k, rule_key(a, 4, 443, UDP));
        let mut mapped = [0; 16];
        mapped[10..12].copy_from_slice(&[255; 2]);
        mapped[12..].copy_from_slice(&a[..4]);
        assert_eq!(k, rule_key(mapped, 6, 443, TCP));
        assert_eq!(rule_key(a, 4, 443, UDP), rule_key(mapped, 6, 443, UDP));
    }
    #[test]
    fn only_explicit_enforce_tcp_or_udp_match_denies() {
        for mode in [0, 1, 2] {
            for protocol in [1, TCP, UDP] {
                for id in [0, 1] {
                    assert_eq!(
                        verdict(mode, protocol, id),
                        if mode == 1 && (protocol == TCP || protocol == UDP) && id == 1 {
                            DENY
                        } else {
                            ALLOW
                        }
                    );
                }
            }
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_rule_key_roundtrip_and_layout() {
        let addr: [u8; 16] = kani::any();
        let family: u8 = kani::any();
        let port: u16 = kani::any();
        let protocol: u8 = kani::any();

        let key = rule_key(addr, family, port, protocol);

        // Port little-endian bytes and protocol byte never alias or corrupt each other.
        let port_bytes = port.to_le_bytes();
        assert!(key[16] == port_bytes[0]);
        assert!(key[17] == port_bytes[1]);
        assert!(key[19] == protocol);

        let is_v4_mapped_v6 = family == 6
            && addr[0] == 0
            && addr[1] == 0
            && addr[2] == 0
            && addr[3] == 0
            && addr[4] == 0
            && addr[5] == 0
            && addr[6] == 0
            && addr[7] == 0
            && addr[8] == 0
            && addr[9] == 0
            && addr[10] == 255
            && addr[11] == 255;

        if is_v4_mapped_v6 {
            assert!(key[18] == 4);
            assert!(key[0] == addr[12]);
            assert!(key[1] == addr[13]);
            assert!(key[2] == addr[14]);
            assert!(key[3] == addr[15]);
            let mut i = 4;
            while i < 16 {
                assert!(key[i] == 0);
                i += 1;
            }
            let mut v4 = [0u8; 16];
            v4[0] = addr[12];
            v4[1] = addr[13];
            v4[2] = addr[14];
            v4[3] = addr[15];
            assert!(key == rule_key(v4, 4, port, protocol));
        } else {
            assert!(key[18] == family);
            let mut i = 0;
            while i < 16 {
                assert!(key[i] == addr[i]);
                i += 1;
            }
        }
    }

    #[kani::proof]
    fn kani_dev_encoding_and_lsm_verdict_invariants() {
        // Inode key roundtrip and zero-padding invariant.
        let dev: u32 = kani::any();
        let ino: u64 = kani::any();
        let ikey = inode_key(dev, ino);
        assert!(inode_key_dev(&ikey) == dev);
        assert!(inode_key_ino(&ikey) == ino);
        assert!(ikey[4] == 0 && ikey[5] == 0 && ikey[6] == 0 && ikey[7] == 0);

        // kernel_dev_t bit packing preserves minor in low 20 bits and major in high 12 bits.
        let major: u32 = kani::any();
        let minor: u32 = kani::any();
        kani::assume(major <= 0xfff);
        kani::assume(minor <= 0x000f_ffff);
        let packed = kernel_dev_t(major, minor);
        assert!((packed >> 20) == major);
        assert!((packed & 0x000f_ffff) == minor);

        // Core cgroup egress verdict invariants.
        let mode: u32 = kani::any();
        let protocol: u8 = kani::any();
        let policy_id: u32 = kani::any();
        let v = verdict(mode, protocol, policy_id);
        assert!(ALLOW == 1 && DENY == 0);
        if mode == ENFORCE && (protocol == TCP || protocol == UDP) && policy_id != 0 {
            assert!(v == DENY);
        } else {
            assert!(v == ALLOW);
        }

        // Core LSM verdict invariants: prior denial preserved, out-of-scope untouched,
        // revoked cgroup always denied, ptrace denied in enforce mode.
        let prior: i32 = kani::any();
        let in_scope: bool = kani::any();
        let revoked: bool = kani::any();
        let lsm_mode: u32 = kani::any();
        let hook: u8 = kani::any();
        let matched: u32 = kani::any();
        let lv = lsm_verdict(prior, in_scope, revoked, lsm_mode, hook, matched);
        if prior != 0 {
            assert!(lv == prior);
        } else if !in_scope {
            assert!(lv == LSM_ALLOW);
        } else if revoked {
            assert!(lv == LSM_DENY_EPERM);
        } else if lsm_mode != LSM_MODE_ENFORCE {
            assert!(lv == LSM_ALLOW);
        } else if hook == HOOK_LSM_PTRACE_ACCESS_CHECK {
            assert!(lv == LSM_DENY_EPERM);
        }

        // Fail-closed error helper denies in enforce mode.
        assert!(lsm_fail_closed_on_error(LSM_MODE_ENFORCE) == LSM_DENY_EPERM);
        assert!(lsm_fail_closed_on_error(LSM_MODE_OBSERVE) == LSM_ALLOW);

        // LAN lateral-movement guard invariants:
        // out-of-scope untouched, allowlisted endpoints pass, unauthorized RFC1918/ULA/LL
        // probes to protected ports denied in enforce mode.
        let lan_addr: [u8; 16] = kani::any();
        let lan_fam: u8 = kani::any();
        let lan_port: u16 = kani::any();
        let lan_proto: u8 = kani::any();
        let lan_allowlisted: bool = kani::any();
        let lan_cfg = LanLateralConfig::hardened_default();
        let lan_v = lsm_lan_lateral_verdict(
            prior,
            in_scope,
            revoked,
            lsm_mode,
            lan_cfg,
            lan_addr,
            lan_fam,
            lan_port,
            lan_proto,
            lan_allowlisted,
        );
        if prior != 0 {
            assert!(lan_v == prior);
        } else if !in_scope {
            assert!(lan_v == LSM_ALLOW);
        } else if revoked {
            assert!(lan_v == LSM_DENY_EPERM);
        } else if lsm_mode != LSM_MODE_ENFORCE {
            assert!(lan_v == LSM_ALLOW);
        } else if lan_allowlisted {
            assert!(lan_v == LSM_ALLOW);
        } else if is_lan_lateral_probe(lan_cfg, lan_addr, lan_fam, lan_port, lan_proto) {
            assert!(lan_v == LSM_DENY_EPERM);
        } else {
            assert!(lan_v == LSM_ALLOW);
        }
    }

    const fn independent_ipv4_scope_bit(a: u8, b: u8) -> u32 {
        if a == 10 || (a == 172 && b >= 16 && b <= 31) || (a == 192 && b == 168) {
            LAN_SCOPE_BIT_RFC1918
        } else if a == 169 && b == 254 {
            LAN_SCOPE_BIT_IPV4_LINK_LOCAL
        } else if a == 100 && b >= 64 && b <= 127 {
            LAN_SCOPE_BIT_IPV4_CGNAT
        } else {
            0
        }
    }

    const fn independent_lan_scope_bit(addr: [u8; 16], family: u8) -> u32 {
        if family == 4 {
            independent_ipv4_scope_bit(addr[0], addr[1])
        } else if family == 6 {
            let mapped = addr[0] == 0
                && addr[1] == 0
                && addr[2] == 0
                && addr[3] == 0
                && addr[4] == 0
                && addr[5] == 0
                && addr[6] == 0
                && addr[7] == 0
                && addr[8] == 0
                && addr[9] == 0
                && addr[10] == 0xff
                && addr[11] == 0xff;
            if mapped {
                independent_ipv4_scope_bit(addr[12], addr[13])
            } else if addr[0] == 0xfc || addr[0] == 0xfd {
                LAN_SCOPE_BIT_IPV6_ULA
            } else if addr[0] == 0xfe && addr[1] >= 0x80 && addr[1] <= 0xbf {
                LAN_SCOPE_BIT_IPV6_LINK_LOCAL
            } else {
                0
            }
        } else {
            0
        }
    }

    #[kani::proof]
    fn kani_lan_address_scope_bit_exhaustive_and_mapped_parity() {
        let addr: [u8; 16] = kani::any();
        let family: u8 = kani::any();

        let bit = lan_address_scope_bit(addr, family);
        let expected = independent_lan_scope_bit(addr, family);
        assert!(bit == expected);
        assert!((bit & !LAN_SCOPE_MASK_ALL) == 0);
        // At most one scope bit is ever set.
        assert!(bit == 0 || (bit & (bit - 1)) == 0);

        // Exhaustive IPv4 <-> IPv4-mapped IPv6 equivalence across all 2^32 IPv4 addresses.
        let v4_octets: [u8; 4] = kani::any();
        let mut v4_buf: [u8; 16] = kani::any();
        v4_buf[0] = v4_octets[0];
        v4_buf[1] = v4_octets[1];
        v4_buf[2] = v4_octets[2];
        v4_buf[3] = v4_octets[3];
        let mapped_v6 = [
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0xff,
            0xff,
            v4_octets[0],
            v4_octets[1],
            v4_octets[2],
            v4_octets[3],
        ];
        assert!(lan_address_scope_bit(v4_buf, 4) == lan_address_scope_bit(mapped_v6, 6));

        // Zero false classification on loopback and public DNS/documentation addresses.
        let lo4 = [127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let lo4_mapped = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1];
        let lo6 = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let cf4 = [1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let cf4_mapped = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 1, 1, 1, 1];
        let gg4 = [8, 8, 8, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let gg4_mapped = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 8, 8, 8, 8];
        let doc6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        assert!(lan_address_scope_bit(lo4, 4) == 0);
        assert!(lan_address_scope_bit(lo4_mapped, 6) == 0);
        assert!(lan_address_scope_bit(lo6, 6) == 0);
        assert!(lan_address_scope_bit(cf4, 4) == 0);
        assert!(lan_address_scope_bit(cf4_mapped, 6) == 0);
        assert!(lan_address_scope_bit(gg4, 4) == 0);
        assert!(lan_address_scope_bit(gg4_mapped, 6) == 0);
        assert!(lan_address_scope_bit(doc6, 6) == 0);
    }

    #[kani::proof]
    fn kani_lan_lateral_verdict_zero_leak_zero_fp_and_revocation() {
        let addr: [u8; 16] = kani::any();
        let family: u8 = kani::any();
        let port: u16 = kani::any();
        let protocol: u8 = kani::any();
        let allowlisted: bool = kani::any();
        let cgroup_revoked: bool = kani::any();
        let in_scope: bool = kani::any();
        let mode: u32 = kani::any();
        let prior_retval: i32 = kani::any();

        let cfg = LanLateralConfig::hardened_default();
        let probe = is_lan_lateral_probe(cfg, addr, family, port, protocol);
        let verdict_out = lsm_lan_lateral_verdict(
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

        let is_prohibited_lan = independent_lan_scope_bit(addr, family) != 0;
        let is_mgmt_port = port == 22 || port == 445 || port == 2049 || port == 6443;
        let is_tcp_or_udp = protocol == TCP || protocol == UDP;

        assert!(probe == (is_prohibited_lan && is_mgmt_port && is_tcp_or_udp));

        if prior_retval != 0 {
            assert!(verdict_out == prior_retval);
        } else if !in_scope {
            assert!(verdict_out == LSM_ALLOW);
        } else if cgroup_revoked {
            // Closed-loop cgroup revocation overrides allowlisted == true in every mode.
            assert!(verdict_out == LSM_DENY_EPERM);
        } else if mode != LSM_MODE_ENFORCE {
            assert!(verdict_out == LSM_ALLOW);
        } else if is_prohibited_lan && is_mgmt_port && is_tcp_or_udp {
            if allowlisted {
                // Authorized allowlisted hub passes with zero false positives.
                assert!(verdict_out == LSM_ALLOW);
            } else {
                // Unauthorized LAN management probe is denied with zero leaks.
                assert!(verdict_out == LSM_DENY_EPERM);
            }
        } else {
            // Non-LAN destinations, non-management ports, and non-TCP/UDP pass with zero FP.
            assert!(verdict_out == LSM_ALLOW);
        }

        // IPv4 <-> IPv4-mapped IPv6 full verdict and RuleKey equivalence.
        let v4_octets: [u8; 4] = kani::any();
        let v4_addr = [
            v4_octets[0],
            v4_octets[1],
            v4_octets[2],
            v4_octets[3],
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        let mapped_addr = [
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0xff,
            0xff,
            v4_octets[0],
            v4_octets[1],
            v4_octets[2],
            v4_octets[3],
        ];
        assert!(rule_key(v4_addr, 4, port, protocol) == rule_key(mapped_addr, 6, port, protocol));
        assert!(
            is_lan_lateral_probe(cfg, v4_addr, 4, port, protocol)
                == is_lan_lateral_probe(cfg, mapped_addr, 6, port, protocol)
        );
        assert!(
            lsm_lan_lateral_verdict(
                prior_retval,
                in_scope,
                cgroup_revoked,
                mode,
                cfg,
                v4_addr,
                4,
                port,
                protocol,
                allowlisted,
            ) == lsm_lan_lateral_verdict(
                prior_retval,
                in_scope,
                cgroup_revoked,
                mode,
                cfg,
                mapped_addr,
                6,
                port,
                protocol,
                allowlisted,
            )
        );
    }
}
