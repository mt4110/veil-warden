// SPDX-License-Identifier: MIT
//! In-kernel Pure-Rust eBPF LSM (KRSI) enforcement hooks (`L-03`, `INV-10.3`).
//!
//! Enforces three mandatory access control hooks synchronously inside the kernel
//! (zero userspace round-trip, zero TOCTOU window, strict cgroup-scoped containment):
//! 1. `lsm/bprm_check_security`: Inode-keyed ELF execution allowlist (double-buffered).
//! 2. `lsm/file_open`: Inode-keyed sensitive file protection (immune to hardlink aliasing).
//! 3. `lsm/socket_connect`: Normalized IPv4/IPv6/IPv4-mapped-IPv6 destination denylist.

use aya_ebpf::{
    helpers::{
        bpf_get_current_cgroup_id, bpf_get_current_pid_tgid, bpf_ktime_get_ns,
        bpf_probe_read_kernel,
    },
    macros::{lsm, map},
    maps::{Array, HashMap, LruHashMap, PerCpuArray, RingBuf},
    programs::LsmContext,
};
use veil_warden_common::*;

const AF_UNIX: u16 = 1;
const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;
const SOCK_STREAM: u16 = 1;
const SOCK_DGRAM: u16 = 2;

#[map]
static LSM_EVENTS: RingBuf = RingBuf::with_byte_size(RING_BYTES, 0);
#[map]
static LSM_STATS: PerCpuArray<u64> = PerCpuArray::with_max_entries(LSM_STAT_ENTRIES, 0);
#[map]
static LSM_MODE: Array<u32> = Array::with_max_entries(1, 0);
#[map]
static LSM_NET_MODE: Array<u32> = Array::with_max_entries(1, 0);
#[map]
static LSM_ACTIVE_BANK: Array<u32> = Array::with_max_entries(1, 0);
#[map]
static LSM_LAYOUT: Array<u32> = Array::with_max_entries(LAYOUT_ENTRIES, 0);

/// Only processes whose `cgroup_id` is explicitly registered here are subject to LSM enforcement.
#[map]
static LSM_SCOPED_CGROUPS: HashMap<u64, u32> = HashMap::with_max_entries(LSM_CGROUP_CAPACITY, 0);
/// Closed-loop Kill-Switch map: any registered `cgroup_id` is unconditionally denied `-EPERM`.
#[map]
static LSM_REVOKED_CGROUPS: HashMap<u64, u32> = HashMap::with_max_entries(LSM_CGROUP_CAPACITY, 0);
/// Tracks IP `struct socket *` pointers explicitly approved by `lsm_socket_connect`, preventing
/// inherited or pre-connected sockets from bypassing allowlist enforcement in `lsm_socket_sendmsg`.
/// Uses an LRU hash map so long-running or bpffs-shared instances never saturate on closed sockets.
#[map]
static LSM_APPROVED_SOCKETS: LruHashMap<u64, u32> = LruHashMap::with_max_entries(16384, 0);

// Double-buffered policy banks (zero unprotected swap window).
#[map]
static LSM_EXEC_ALLOW_0: HashMap<InodeKey, u32> = HashMap::with_max_entries(LSM_POLICY_CAPACITY, 0);
#[map]
static LSM_EXEC_ALLOW_1: HashMap<InodeKey, u32> = HashMap::with_max_entries(LSM_POLICY_CAPACITY, 0);
#[map]
static LSM_FILE_DENY_0: HashMap<InodeKey, u32> = HashMap::with_max_entries(LSM_POLICY_CAPACITY, 0);
#[map]
static LSM_FILE_DENY_1: HashMap<InodeKey, u32> = HashMap::with_max_entries(LSM_POLICY_CAPACITY, 0);
#[map]
static LSM_NET_DENY_0: HashMap<RuleKey, u32> = HashMap::with_max_entries(LSM_POLICY_CAPACITY, 0);
#[map]
static LSM_NET_DENY_1: HashMap<RuleKey, u32> = HashMap::with_max_entries(LSM_POLICY_CAPACITY, 0);
#[map]
static LSM_LAN_GUARD_CFG: Array<u32> = Array::with_max_entries(LAN_CFG_ENTRIES, 0);
#[map]
static LSM_LAN_ALLOW_0: HashMap<RuleKey, u32> = HashMap::with_max_entries(LSM_POLICY_CAPACITY, 0);
#[map]
static LSM_LAN_ALLOW_1: HashMap<RuleKey, u32> = HashMap::with_max_entries(LSM_POLICY_CAPACITY, 0);

#[inline(always)]
fn read_lan_lateral_config() -> LanLateralConfig {
    LanLateralConfig {
        enabled: LSM_LAN_GUARD_CFG.get(LAN_CFG_ENABLED).copied().unwrap_or(0),
        port_mask: LSM_LAN_GUARD_CFG
            .get(LAN_CFG_PORT_MASK)
            .copied()
            .unwrap_or(0),
        scope_mask: LSM_LAN_GUARD_CFG
            .get(LAN_CFG_SCOPE_MASK)
            .copied()
            .unwrap_or(0),
        reserved: 0,
    }
}

#[inline(always)]
fn bump_stat(index: u32) {
    if let Some(ptr) = LSM_STATS.get_ptr_mut(index) {
        // SAFETY: PerCpuArray lookup yields this CPU's exclusive aligned slot.
        unsafe {
            *ptr = (*ptr).wrapping_add(1);
        }
    }
}

#[inline(always)]
fn emit_event(
    cgroup_id: u64,
    dev: u32,
    ino: u64,
    hook: u8,
    decision: i32,
    policy_id: u32,
    port: u16,
    family: u8,
    protocol: u8,
) {
    if decision != LSM_ALLOW {
        bump_stat(LSM_STAT_DENIED);
    }
    let Some(mut slot) = LSM_EVENTS.reserve::<LsmEvent>(0) else {
        bump_stat(LSM_STAT_RING_DROPPED);
        return;
    };
    let pid_tgid = bpf_get_current_pid_tgid();
    slot.write(LsmEvent {
        timestamp_ns: unsafe { bpf_ktime_get_ns() },
        cgroup_id,
        ino,
        tgid: (pid_tgid >> 32) as u32,
        tid: pid_tgid as u32,
        dev,
        policy_id,
        port,
        abi_version: ABI_VERSION,
        hook,
        action: if decision != LSM_ALLOW {
            ACTION_DENIED
        } else {
            ACTION_ALLOWED
        },
        family,
        protocol,
    });
    slot.submit(0);
    bump_stat(LSM_STAT_EMITTED);
}

/// Resolve `(super_block->s_dev, inode->i_ino)` from a `struct file *` using BTF-populated offsets.
#[inline(always)]
fn read_inode_key_from_file(file_ptr: *const u8) -> Option<InodeKey> {
    if file_ptr.is_null() {
        return None;
    }
    if LSM_LAYOUT.get(LAYOUT_READY).copied().unwrap_or(0) == 0 {
        return None;
    }
    let off_file_inode =
        (LSM_LAYOUT.get(LAYOUT_FILE_INODE).copied().unwrap_or(0) & 0x0fff) as usize;
    let off_inode_sb = (LSM_LAYOUT.get(LAYOUT_INODE_SB).copied().unwrap_or(0) & 0x0fff) as usize;
    let off_inode_ino = (LSM_LAYOUT.get(LAYOUT_INODE_INO).copied().unwrap_or(0) & 0x0fff) as usize;
    let off_sb_dev = (LSM_LAYOUT.get(LAYOUT_SB_DEV).copied().unwrap_or(0) & 0x0fff) as usize;

    // SAFETY: `file_ptr` is a kernel BTF pointer supplied by the LSM hook; offsets are
    // verified against `/sys/kernel/btf/vmlinux` by the userspace loader and bounded to 4 KiB.
    let inode_ptr =
        unsafe { bpf_probe_read_kernel(file_ptr.add(off_file_inode) as *const *const u8).ok()? };
    if inode_ptr.is_null() {
        return None;
    }
    let sb_ptr =
        unsafe { bpf_probe_read_kernel(inode_ptr.add(off_inode_sb) as *const *const u8).ok()? };
    if sb_ptr.is_null() {
        return None;
    }
    let ino = unsafe { bpf_probe_read_kernel(inode_ptr.add(off_inode_ino) as *const u64).ok()? };
    let dev = unsafe { bpf_probe_read_kernel(sb_ptr.add(off_sb_dev) as *const u32).ok()? };
    Some(inode_key(dev, ino))
}

#[inline(always)]
fn scope_and_revoked(cgroup_id: u64) -> (bool, bool) {
    // SAFETY: HashMap lookups copy immediate u32 values without leaking references.
    let in_scope = unsafe { LSM_SCOPED_CGROUPS.get(&cgroup_id).copied().unwrap_or(0) } != 0;
    if !in_scope {
        return (false, false);
    }
    let revoked = unsafe { LSM_REVOKED_CGROUPS.get(&cgroup_id).copied().unwrap_or(0) } != 0;
    (true, revoked)
}

#[inline(always)]
fn emit_and_return(
    cgroup_id: u64,
    dev: u32,
    ino: u64,
    hook: u8,
    decision: i32,
    policy_id: u32,
    port: u16,
    family: u8,
    protocol: u8,
) -> i32 {
    // Keep allow (0) and deny (-1) in distinct control-flow paths through `emit_event`
    // so LLVM emits literal 64-bit `0` / `-1` constants in `R0` instead of branchless
    // 32-bit `w7 = -w7` zero-extension (required by Linux 6.x LTS BPF verifiers).
    if decision == LSM_ALLOW {
        emit_event(
            cgroup_id, dev, ino, hook, LSM_ALLOW, policy_id, port, family, protocol,
        );
        LSM_ALLOW
    } else {
        emit_event(
            cgroup_id,
            dev,
            ino,
            hook,
            LSM_DENY_EPERM,
            policy_id,
            port,
            family,
            protocol,
        );
        LSM_DENY_EPERM
    }
}

#[inline(always)]
fn fail_closed_error(cgroup_id: u64, hook: u8, reason: u32, protocol: u8) -> i32 {
    let mode = LSM_MODE.get(0).copied().unwrap_or(LSM_MODE_ENFORCE);
    let decision = lsm_fail_closed_on_error(mode);
    if decision != LSM_ALLOW {
        emit_event(
            cgroup_id,
            0,
            0,
            hook,
            LSM_DENY_EPERM,
            reason,
            0,
            0,
            protocol,
        );
        return LSM_DENY_EPERM;
    }
    LSM_ALLOW
}

#[lsm(hook = "bprm_check_security")]
pub fn lsm_bprm_check(ctx: LsmContext) -> i32 {
    let retval: i32 = ctx.arg(1);
    if retval != 0 {
        return retval;
    }
    let cgroup_id = unsafe { bpf_get_current_cgroup_id() };
    let (in_scope, revoked) = scope_and_revoked(cgroup_id);
    if !in_scope {
        return LSM_ALLOW;
    }
    bump_stat(LSM_STAT_ATTEMPTS);
    if revoked {
        emit_event(
            cgroup_id,
            0,
            0,
            HOOK_LSM_BPRM,
            LSM_DENY_EPERM,
            0xffff,
            0,
            0,
            0,
        );
        return LSM_DENY_EPERM;
    }
    let bprm_ptr: *const u8 = ctx.arg(0);
    if bprm_ptr.is_null() || LSM_LAYOUT.get(LAYOUT_READY).copied().unwrap_or(0) == 0 {
        return fail_closed_error(cgroup_id, HOOK_LSM_BPRM, LSM_FAIL_CLOSED_REASON_LAYOUT, 0);
    }
    let off_bprm_file = (LSM_LAYOUT.get(LAYOUT_BPRM_FILE).copied().unwrap_or(0) & 0x0fff) as usize;
    // SAFETY: `bprm_ptr` is `struct linux_binprm *` from the kernel LSM hook.
    let Ok(file_ptr) =
        (unsafe { bpf_probe_read_kernel(bprm_ptr.add(off_bprm_file) as *const *const u8) })
    else {
        return fail_closed_error(cgroup_id, HOOK_LSM_BPRM, LSM_FAIL_CLOSED_REASON_READ_ERR, 0);
    };
    let Some(key) = read_inode_key_from_file(file_ptr) else {
        return fail_closed_error(cgroup_id, HOOK_LSM_BPRM, LSM_FAIL_CLOSED_REASON_READ_ERR, 0);
    };
    let mode = LSM_MODE.get(0).copied().unwrap_or(LSM_MODE_ENFORCE);
    let bank = LSM_ACTIVE_BANK.get(0).copied().unwrap_or(0);
    let matched = if bank == 0 {
        unsafe { LSM_EXEC_ALLOW_0.get(&key).copied().unwrap_or(0) }
    } else {
        unsafe { LSM_EXEC_ALLOW_1.get(&key).copied().unwrap_or(0) }
    };
    let decision = lsm_verdict(0, true, false, mode, HOOK_LSM_BPRM, matched);
    emit_and_return(
        cgroup_id,
        inode_key_dev(&key),
        inode_key_ino(&key),
        HOOK_LSM_BPRM,
        decision,
        matched,
        0,
        0,
        0,
    )
}

#[lsm(hook = "file_open")]
pub fn lsm_file_open(ctx: LsmContext) -> i32 {
    let retval: i32 = ctx.arg(1);
    if retval != 0 {
        return retval;
    }
    let cgroup_id = unsafe { bpf_get_current_cgroup_id() };
    let (in_scope, revoked) = scope_and_revoked(cgroup_id);
    if !in_scope {
        return LSM_ALLOW;
    }
    if revoked {
        bump_stat(LSM_STAT_ATTEMPTS);
        emit_event(
            cgroup_id,
            0,
            0,
            HOOK_LSM_FILE_OPEN,
            LSM_DENY_EPERM,
            0xffff,
            0,
            0,
            0,
        );
        return LSM_DENY_EPERM;
    }
    let file_ptr: *const u8 = ctx.arg(0);
    let Some(key) = read_inode_key_from_file(file_ptr) else {
        bump_stat(LSM_STAT_ATTEMPTS);
        return fail_closed_error(
            cgroup_id,
            HOOK_LSM_FILE_OPEN,
            LSM_FAIL_CLOSED_REASON_READ_ERR,
            0,
        );
    };
    let mode = LSM_MODE.get(0).copied().unwrap_or(LSM_MODE_ENFORCE);
    let bank = LSM_ACTIVE_BANK.get(0).copied().unwrap_or(0);
    let matched = if bank == 0 {
        unsafe { LSM_FILE_DENY_0.get(&key).copied().unwrap_or(0) }
    } else {
        unsafe { LSM_FILE_DENY_1.get(&key).copied().unwrap_or(0) }
    };
    if matched == 0 {
        return LSM_ALLOW;
    }
    bump_stat(LSM_STAT_ATTEMPTS);
    let decision = lsm_verdict(0, true, false, mode, HOOK_LSM_FILE_OPEN, matched);
    emit_and_return(
        cgroup_id,
        inode_key_dev(&key),
        inode_key_ino(&key),
        HOOK_LSM_FILE_OPEN,
        decision,
        matched,
        0,
        0,
        0,
    )
}

/// Zero-padding 20-byte representation of a parsed kernel `struct sockaddr`.
///
/// Using a densely packed `#[repr(C)]` struct instead of `Result<Option<([u8; 16], u8, u16)>, ()>`
/// prevents LLVM BPF codegen from emitting `IMPLICIT_DEF` uninitialized register spills
/// (`R1 !read_ok`) across `bpf_probe_read_kernel` calls under the Linux 7.0+ BPF verifier.
#[repr(C)]
struct ParsedSockAddr {
    address: [u8; 16],
    port: u16,
    family: u8,
    /// `0` = non-IP family (allow), `1` = parsed IPv4/IPv6, `2` = read/bounds error (fail-closed),
    /// `3` = abstract `AF_UNIX` socket (`sun_path[0] == 0`, outside filesystem/Landlock scope)
    state: u8,
}

const PARSE_SOCKADDR_NON_IP: u8 = 0;
const PARSE_SOCKADDR_OK: u8 = 1;
const PARSE_SOCKADDR_ERR: u8 = 2;
const PARSE_SOCKADDR_ABSTRACT_UNIX: u8 = 3;

#[inline(always)]
fn parse_sockaddr(addr_ptr: *const u8, addrlen: i32) -> ParsedSockAddr {
    let mut out = ParsedSockAddr {
        address: [0u8; 16],
        port: 0,
        family: 0,
        state: PARSE_SOCKADDR_NON_IP,
    };
    if addr_ptr.is_null() && addrlen == 0 {
        return out;
    }
    if addr_ptr.is_null() || addrlen < 2 {
        out.state = PARSE_SOCKADDR_ERR;
        return out;
    }
    // SAFETY: `addr_ptr` is a kernel `struct sockaddr *` from an LSM socket hook.
    let Ok(sa_family) = (unsafe { bpf_probe_read_kernel(addr_ptr as *const u16) }) else {
        out.state = PARSE_SOCKADDR_ERR;
        return out;
    };
    if sa_family == AF_INET {
        if addrlen < 16 {
            out.state = PARSE_SOCKADDR_ERR;
            return out;
        }
        let Ok(raw_port) = (unsafe { bpf_probe_read_kernel(addr_ptr.add(2) as *const u16) }) else {
            out.state = PARSE_SOCKADDR_ERR;
            return out;
        };
        let Ok(ip4) = (unsafe { bpf_probe_read_kernel(addr_ptr.add(4) as *const [u8; 4]) }) else {
            out.state = PARSE_SOCKADDR_ERR;
            return out;
        };
        out.address[0] = ip4[0];
        out.address[1] = ip4[1];
        out.address[2] = ip4[2];
        out.address[3] = ip4[3];
        out.port = u16::from_be(raw_port);
        out.family = 4u8;
        out.state = PARSE_SOCKADDR_OK;
        out
    } else if sa_family == AF_INET6 {
        if addrlen < 28 {
            out.state = PARSE_SOCKADDR_ERR;
            return out;
        }
        let Ok(raw_port) = (unsafe { bpf_probe_read_kernel(addr_ptr.add(2) as *const u16) }) else {
            out.state = PARSE_SOCKADDR_ERR;
            return out;
        };
        let Ok(ip6) = (unsafe { bpf_probe_read_kernel(addr_ptr.add(8) as *const [u8; 16]) }) else {
            out.state = PARSE_SOCKADDR_ERR;
            return out;
        };
        out.address = ip6;
        out.port = u16::from_be(raw_port);
        out.family = 6u8;
        out.state = PARSE_SOCKADDR_OK;
        out
    } else if sa_family == AF_UNIX {
        // Filesystem-backed AF_UNIX (`sun_path[0] != 0`) is governed by filesystem/Landlock rules.
        // Abstract AF_UNIX (`addrlen > 2 && sun_path[0] == 0`) lives in the network namespace and
        // bypasses filesystem ACLs, so classify it explicitly for allowlist enforcement.
        if addrlen > 2 {
            let Ok(first_byte) = (unsafe { bpf_probe_read_kernel(addr_ptr.add(2)) }) else {
                out.state = PARSE_SOCKADDR_ERR;
                return out;
            };
            if first_byte == 0 {
                out.family = 1u8;
                out.state = PARSE_SOCKADDR_ABSTRACT_UNIX;
            }
        }
        out
    } else {
        // Other non-IP socket family (e.g. AF_NETLINK) — outside IP/abstract-UNIX network policy.
        out
    }
}

#[inline(always)]
fn read_socket_protocol(sock_ptr: *const u8) -> Option<u8> {
    if sock_ptr.is_null() || LSM_LAYOUT.get(LAYOUT_READY).copied().unwrap_or(0) == 0 {
        return None;
    }
    let off_type = (LSM_LAYOUT.get(LAYOUT_SOCKET_TYPE).copied().unwrap_or(0) & 0x0fff) as usize;
    let sock_type = unsafe { bpf_probe_read_kernel(sock_ptr.add(off_type) as *const u16).ok()? };
    match sock_type {
        SOCK_STREAM => Some(TCP),
        SOCK_DGRAM => Some(UDP),
        _ => None,
    }
}

#[inline(always)]
fn read_socket_family(sock_ptr: *const u8) -> Option<u16> {
    if sock_ptr.is_null() || LSM_LAYOUT.get(LAYOUT_READY).copied().unwrap_or(0) == 0 {
        return None;
    }
    let off_sk = (LSM_LAYOUT.get(LAYOUT_SOCKET_SK).copied().unwrap_or(0) & 0x0fff) as usize;
    let off_fam = (LSM_LAYOUT.get(LAYOUT_SK_FAMILY).copied().unwrap_or(0) & 0x0fff) as usize;
    let sk_ptr = unsafe { bpf_probe_read_kernel(sock_ptr.add(off_sk) as *const *const u8).ok()? };
    if sk_ptr.is_null() {
        return None;
    }
    unsafe { bpf_probe_read_kernel(sk_ptr.add(off_fam) as *const u16).ok() }
}

#[lsm(hook = "socket_connect")]
pub fn lsm_socket_connect(ctx: LsmContext) -> i32 {
    let retval: i32 = ctx.arg(3);
    if retval != 0 {
        return retval;
    }
    let cgroup_id = unsafe { bpf_get_current_cgroup_id() };
    let sock_ptr: *const u8 = ctx.arg(0);
    let sock_key = sock_ptr as u64;
    let (in_scope, revoked) = scope_and_revoked(cgroup_id);
    if !in_scope {
        // Evict any stale approval for a recycled `struct socket *` slab address so an
        // out-of-scope connected socket inherited into a scoped cgroup cannot bypass sendmsg.
        let _ = LSM_APPROVED_SOCKETS.remove(&sock_key);
        return LSM_ALLOW;
    }
    bump_stat(LSM_STAT_ATTEMPTS);
    if revoked {
        let _ = LSM_APPROVED_SOCKETS.remove(&sock_key);
        emit_event(
            cgroup_id,
            0,
            0,
            HOOK_LSM_SOCKET_CONNECT,
            LSM_DENY_EPERM,
            0xffff,
            0,
            0,
            TCP,
        );
        return LSM_DENY_EPERM;
    }
    let addr_ptr: *const u8 = ctx.arg(1);
    let addrlen: i32 = ctx.arg(2);
    let parsed = parse_sockaddr(addr_ptr, addrlen);
    if parsed.state == PARSE_SOCKADDR_NON_IP {
        // Evict stale IP approval on non-IP / AF_UNSPEC (UDP disconnect) connect calls.
        let _ = LSM_APPROVED_SOCKETS.remove(&sock_key);
        return LSM_ALLOW;
    }
    if parsed.state == PARSE_SOCKADDR_ABSTRACT_UNIX {
        let mode = LSM_MODE.get(0).copied().unwrap_or(LSM_MODE_ENFORCE);
        let net_mode = LSM_NET_MODE
            .get(0)
            .copied()
            .unwrap_or(LSM_NET_MODE_DENYLIST);
        if mode == LSM_MODE_ENFORCE && net_mode == LSM_NET_MODE_ALLOWLIST {
            emit_event(
                cgroup_id,
                0,
                0,
                HOOK_LSM_SOCKET_CONNECT,
                LSM_DENY_EPERM,
                LSM_ABSTRACT_UNIX_POLICY_ID,
                0,
                1,
                0,
            );
            return LSM_DENY_EPERM;
        }
        return LSM_ALLOW;
    }
    if parsed.state == PARSE_SOCKADDR_ERR {
        let _ = LSM_APPROVED_SOCKETS.remove(&sock_key);
        return fail_closed_error(
            cgroup_id,
            HOOK_LSM_SOCKET_CONNECT,
            LSM_FAIL_CLOSED_REASON_READ_ERR,
            TCP,
        );
    }
    let Some(protocol) = read_socket_protocol(sock_ptr) else {
        let _ = LSM_APPROVED_SOCKETS.remove(&sock_key);
        return fail_closed_error(
            cgroup_id,
            HOOK_LSM_SOCKET_CONNECT,
            LSM_FAIL_CLOSED_REASON_READ_ERR,
            0,
        );
    };
    let (address, family, port) = (parsed.address, parsed.family, parsed.port);
    let key = rule_key(address, family, port, protocol);
    let mode = LSM_MODE.get(0).copied().unwrap_or(LSM_MODE_ENFORCE);
    let net_mode = LSM_NET_MODE
        .get(0)
        .copied()
        .unwrap_or(LSM_NET_MODE_DENYLIST);
    let bank = LSM_ACTIVE_BANK.get(0).copied().unwrap_or(0);
    let matched = if bank == 0 {
        unsafe { LSM_NET_DENY_0.get(&key).copied().unwrap_or(0) }
    } else {
        unsafe { LSM_NET_DENY_1.get(&key).copied().unwrap_or(0) }
    };
    let mut policy_id = matched;
    let mut decision = lsm_net_verdict(0, true, false, mode, net_mode, matched);
    if decision == LSM_ALLOW {
        let lan_cfg = read_lan_lateral_config();
        if is_lan_lateral_probe(lan_cfg, address, family, port, protocol) {
            let lan_allowed = if bank == 0 {
                unsafe { LSM_LAN_ALLOW_0.get(&key).copied().unwrap_or(0) }
            } else {
                unsafe { LSM_LAN_ALLOW_1.get(&key).copied().unwrap_or(0) }
            };
            let lan_decision = lsm_lan_lateral_verdict(
                0,
                true,
                false,
                mode,
                lan_cfg,
                address,
                family,
                port,
                protocol,
                lan_allowed != 0,
            );
            if lan_decision != LSM_ALLOW {
                decision = LSM_DENY_EPERM;
                policy_id = LSM_LAN_LATERAL_POLICY_ID;
            } else if lan_allowed == 0 {
                policy_id = LSM_LAN_LATERAL_POLICY_ID;
            }
        }
    }
    if decision == LSM_ALLOW {
        let _ = LSM_APPROVED_SOCKETS.insert(&sock_key, &1, 0);
    } else {
        let _ = LSM_APPROVED_SOCKETS.remove(&sock_key);
    }
    emit_and_return(
        cgroup_id,
        0,
        0,
        HOOK_LSM_SOCKET_CONNECT,
        decision,
        policy_id,
        port,
        family,
        protocol,
    )
}

/// Enforces destination policy on both unconnected datagrams (UDP/DNS:53/QUIC:443) and
/// destination-less sends on inherited/pre-connected IP sockets in allowlist mode.
#[lsm(hook = "socket_sendmsg")]
pub fn lsm_socket_sendmsg(ctx: LsmContext) -> i32 {
    let retval: i32 = ctx.arg(3);
    if retval != 0 {
        return retval;
    }
    let cgroup_id = unsafe { bpf_get_current_cgroup_id() };
    let (in_scope, revoked) = scope_and_revoked(cgroup_id);
    if !in_scope {
        return LSM_ALLOW;
    }
    let sock_ptr: *const u8 = ctx.arg(0);
    let sock_key = sock_ptr as u64;
    if revoked {
        let _ = LSM_APPROVED_SOCKETS.remove(&sock_key);
        bump_stat(LSM_STAT_ATTEMPTS);
        emit_event(
            cgroup_id,
            0,
            0,
            HOOK_LSM_SOCKET_SENDMSG,
            LSM_DENY_EPERM,
            0xffff,
            0,
            0,
            UDP,
        );
        return LSM_DENY_EPERM;
    }
    // Read socket family upfront so IP sockets cannot bypass policy by passing a non-IP
    // `msg_name` (such as `AF_UNSPEC = 0`) or forged `msg_name` on inherited TCP sockets.
    let Some(sa_family) = read_socket_family(sock_ptr) else {
        return fail_closed_error(
            cgroup_id,
            HOOK_LSM_SOCKET_SENDMSG,
            LSM_FAIL_CLOSED_REASON_READ_ERR,
            0,
        );
    };
    let is_ip_sock = sa_family == AF_INET || sa_family == AF_INET6;
    let mode = LSM_MODE.get(0).copied().unwrap_or(LSM_MODE_ENFORCE);
    let Some(net_mode) = LSM_NET_MODE.get(0).copied() else {
        return fail_closed_error(
            cgroup_id,
            HOOK_LSM_SOCKET_SENDMSG,
            LSM_FAIL_CLOSED_REASON_READ_ERR,
            0,
        );
    };

    // For AF_INET/AF_INET6 TCP (`SOCK_STREAM`) sockets in enforce+allowlist mode, ALWAYS
    // require explicit approval from `lsm_socket_connect` regardless of `msg_name`, because
    // connected TCP sockets ignore `msg_name` and would otherwise allow forged destinations.
    if is_ip_sock && mode == LSM_MODE_ENFORCE && net_mode == LSM_NET_MODE_ALLOWLIST {
        let Some(sock_proto) = read_socket_protocol(sock_ptr) else {
            return fail_closed_error(
                cgroup_id,
                HOOK_LSM_SOCKET_SENDMSG,
                LSM_FAIL_CLOSED_REASON_READ_ERR,
                0,
            );
        };
        if sock_proto == TCP {
            let approved = unsafe { LSM_APPROVED_SOCKETS.get(&sock_key).copied().unwrap_or(0) };
            if approved == 0 {
                bump_stat(LSM_STAT_ATTEMPTS);
                let fam = if sa_family == AF_INET { 4u8 } else { 6u8 };
                return emit_and_return(
                    cgroup_id,
                    0,
                    0,
                    HOOK_LSM_SOCKET_SENDMSG,
                    LSM_DENY_EPERM,
                    0,
                    0,
                    fam,
                    TCP,
                );
            }
        }
    }

    // `struct msghdr { void *msg_name (offset 0); int msg_namelen (offset 8); ... }` on 64-bit Linux.
    let msg_ptr: *const u8 = ctx.arg(1);
    if msg_ptr.is_null() {
        return fail_closed_error(
            cgroup_id,
            HOOK_LSM_SOCKET_SENDMSG,
            LSM_FAIL_CLOSED_REASON_READ_ERR,
            UDP,
        );
    }
    let Ok(msg_name) = (unsafe { bpf_probe_read_kernel(msg_ptr as *const *const u8) }) else {
        return fail_closed_error(
            cgroup_id,
            HOOK_LSM_SOCKET_SENDMSG,
            LSM_FAIL_CLOSED_REASON_READ_ERR,
            UDP,
        );
    };
    let Ok(msg_namelen) = (unsafe { bpf_probe_read_kernel(msg_ptr.add(8) as *const i32) }) else {
        return fail_closed_error(
            cgroup_id,
            HOOK_LSM_SOCKET_SENDMSG,
            LSM_FAIL_CLOSED_REASON_READ_ERR,
            UDP,
        );
    };
    if msg_name.is_null() || msg_namelen <= 0 {
        // Connected/destination-less send: in allowlist mode, IP sockets MUST have been
        // explicitly approved by `lsm_socket_connect` (blocks pre-connected/inherited sockets).
        if mode != LSM_MODE_ENFORCE || net_mode != LSM_NET_MODE_ALLOWLIST {
            return LSM_ALLOW;
        }
        if is_ip_sock {
            let approved = unsafe { LSM_APPROVED_SOCKETS.get(&sock_key).copied().unwrap_or(0) };
            if approved == 0 {
                bump_stat(LSM_STAT_ATTEMPTS);
                let proto = read_socket_protocol(sock_ptr).unwrap_or(0);
                let fam = if sa_family == AF_INET { 4u8 } else { 6u8 };
                return emit_and_return(
                    cgroup_id,
                    0,
                    0,
                    HOOK_LSM_SOCKET_SENDMSG,
                    LSM_DENY_EPERM,
                    0,
                    0,
                    fam,
                    proto,
                );
            }
        }
        return LSM_ALLOW;
    }
    let parsed = parse_sockaddr(msg_name, msg_namelen);
    if parsed.state == PARSE_SOCKADDR_NON_IP {
        // An AF_INET/AF_INET6 socket passing a non-IP `msg_name` (including `AF_UNSPEC = 0`)
        // MUST fail-closed in enforce mode rather than bypassing destination enforcement.
        if is_ip_sock && mode == LSM_MODE_ENFORCE {
            bump_stat(LSM_STAT_ATTEMPTS);
            let proto = read_socket_protocol(sock_ptr).unwrap_or(0);
            let fam = if sa_family == AF_INET { 4u8 } else { 6u8 };
            return emit_and_return(
                cgroup_id,
                0,
                0,
                HOOK_LSM_SOCKET_SENDMSG,
                LSM_DENY_EPERM,
                LSM_FAIL_CLOSED_REASON_READ_ERR,
                0,
                fam,
                proto,
            );
        }
        return LSM_ALLOW;
    }
    if parsed.state == PARSE_SOCKADDR_ABSTRACT_UNIX {
        if mode != LSM_MODE_ENFORCE {
            return LSM_ALLOW;
        }
        if is_ip_sock {
            bump_stat(LSM_STAT_ATTEMPTS);
            let proto = read_socket_protocol(sock_ptr).unwrap_or(0);
            let fam = if sa_family == AF_INET { 4u8 } else { 6u8 };
            return emit_and_return(
                cgroup_id,
                0,
                0,
                HOOK_LSM_SOCKET_SENDMSG,
                LSM_DENY_EPERM,
                LSM_FAIL_CLOSED_REASON_READ_ERR,
                0,
                fam,
                proto,
            );
        }
        if net_mode != LSM_NET_MODE_ALLOWLIST {
            return LSM_ALLOW;
        }
        bump_stat(LSM_STAT_ATTEMPTS);
        return emit_and_return(
            cgroup_id,
            0,
            0,
            HOOK_LSM_SOCKET_SENDMSG,
            LSM_DENY_EPERM,
            LSM_ABSTRACT_UNIX_POLICY_ID,
            0,
            1,
            0,
        );
    }
    if parsed.state == PARSE_SOCKADDR_ERR {
        return fail_closed_error(
            cgroup_id,
            HOOK_LSM_SOCKET_SENDMSG,
            LSM_FAIL_CLOSED_REASON_READ_ERR,
            UDP,
        );
    }
    let Some(protocol) = read_socket_protocol(sock_ptr) else {
        return fail_closed_error(
            cgroup_id,
            HOOK_LSM_SOCKET_SENDMSG,
            LSM_FAIL_CLOSED_REASON_READ_ERR,
            0,
        );
    };
    let (address, family, port) = (parsed.address, parsed.family, parsed.port);
    bump_stat(LSM_STAT_ATTEMPTS);
    let key = rule_key(address, family, port, protocol);
    let bank = LSM_ACTIVE_BANK.get(0).copied().unwrap_or(0);
    let matched = if bank == 0 {
        unsafe { LSM_NET_DENY_0.get(&key).copied().unwrap_or(0) }
    } else {
        unsafe { LSM_NET_DENY_1.get(&key).copied().unwrap_or(0) }
    };
    let mut policy_id = matched;
    let mut decision = lsm_net_verdict(0, true, false, mode, net_mode, matched);
    if decision == LSM_ALLOW {
        let lan_cfg = read_lan_lateral_config();
        if is_lan_lateral_probe(lan_cfg, address, family, port, protocol) {
            let lan_allowed = if bank == 0 {
                unsafe { LSM_LAN_ALLOW_0.get(&key).copied().unwrap_or(0) }
            } else {
                unsafe { LSM_LAN_ALLOW_1.get(&key).copied().unwrap_or(0) }
            };
            let lan_decision = lsm_lan_lateral_verdict(
                0,
                true,
                false,
                mode,
                lan_cfg,
                address,
                family,
                port,
                protocol,
                lan_allowed != 0,
            );
            if lan_decision != LSM_ALLOW {
                decision = LSM_DENY_EPERM;
                policy_id = LSM_LAN_LATERAL_POLICY_ID;
            } else if lan_allowed == 0 {
                policy_id = LSM_LAN_LATERAL_POLICY_ID;
            }
        }
    }
    emit_and_return(
        cgroup_id,
        0,
        0,
        HOOK_LSM_SOCKET_SENDMSG,
        decision,
        policy_id,
        port,
        family,
        protocol,
    )
}

/// Blocks `ptrace` attach and `/proc/<pid>/mem` cross-process inspection from scoped cgroups.
#[lsm(hook = "ptrace_access_check")]
pub fn lsm_ptrace_access_check(ctx: LsmContext) -> i32 {
    let retval: i32 = ctx.arg(2);
    if retval != 0 {
        return retval;
    }
    let cgroup_id = unsafe { bpf_get_current_cgroup_id() };
    let (in_scope, revoked) = scope_and_revoked(cgroup_id);
    if !in_scope {
        return LSM_ALLOW;
    }
    bump_stat(LSM_STAT_ATTEMPTS);
    let mode = LSM_MODE.get(0).copied().unwrap_or(LSM_MODE_ENFORCE);
    let decision = lsm_verdict(
        0,
        true,
        revoked,
        mode,
        HOOK_LSM_PTRACE_ACCESS_CHECK,
        LSM_PTRACE_POLICY_ID,
    );
    emit_and_return(
        cgroup_id,
        0,
        0,
        HOOK_LSM_PTRACE_ACCESS_CHECK,
        decision,
        LSM_PTRACE_POLICY_ID,
        0,
        0,
        0,
    )
}
