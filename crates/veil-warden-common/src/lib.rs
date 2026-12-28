// SPDX-License-Identifier: MIT
#![no_std]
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
    }
}
