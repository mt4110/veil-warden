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
    maps::{Array, HashMap, PerCpuArray, RingBuf},
    programs::LsmContext,
};
use veil_warden_common::*;

const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;

#[map]
static LSM_EVENTS: RingBuf = RingBuf::with_byte_size(RING_BYTES, 0);
#[map]
static LSM_STATS: PerCpuArray<u64> = PerCpuArray::with_max_entries(LSM_STAT_ENTRIES, 0);
#[map]
static LSM_MODE: Array<u32> = Array::with_max_entries(1, 0);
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
        return LSM_ALLOW;
    }
    let off_bprm_file = (LSM_LAYOUT.get(LAYOUT_BPRM_FILE).copied().unwrap_or(0) & 0x0fff) as usize;
    // SAFETY: `bprm_ptr` is `struct linux_binprm *` from the kernel LSM hook.
    let Ok(file_ptr) =
        (unsafe { bpf_probe_read_kernel(bprm_ptr.add(off_bprm_file) as *const *const u8) })
    else {
        return LSM_ALLOW;
    };
    let Some(key) = read_inode_key_from_file(file_ptr) else {
        return LSM_ALLOW;
    };
    let mode = LSM_MODE.get(0).copied().unwrap_or(LSM_MODE_OBSERVE);
    let bank = LSM_ACTIVE_BANK.get(0).copied().unwrap_or(0);
    let matched = if bank == 0 {
        unsafe { LSM_EXEC_ALLOW_0.get(&key).copied().unwrap_or(0) }
    } else {
        unsafe { LSM_EXEC_ALLOW_1.get(&key).copied().unwrap_or(0) }
    };
    let decision = lsm_verdict(0, true, false, mode, HOOK_LSM_BPRM, matched);
    emit_event(
        cgroup_id,
        inode_key_dev(&key),
        inode_key_ino(&key),
        HOOK_LSM_BPRM,
        decision,
        matched,
        0,
        0,
        0,
    );
    decision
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
    let file_ptr: *const u8 = ctx.arg(0);
    let Some(key) = read_inode_key_from_file(file_ptr) else {
        return LSM_ALLOW;
    };
    if revoked {
        bump_stat(LSM_STAT_ATTEMPTS);
        emit_event(
            cgroup_id,
            inode_key_dev(&key),
            inode_key_ino(&key),
            HOOK_LSM_FILE_OPEN,
            LSM_DENY_EPERM,
            0xffff,
            0,
            0,
            0,
        );
        return LSM_DENY_EPERM;
    }
    let mode = LSM_MODE.get(0).copied().unwrap_or(LSM_MODE_OBSERVE);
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
    emit_event(
        cgroup_id,
        inode_key_dev(&key),
        inode_key_ino(&key),
        HOOK_LSM_FILE_OPEN,
        decision,
        matched,
        0,
        0,
        0,
    );
    decision
}

#[lsm(hook = "socket_connect")]
pub fn lsm_socket_connect(ctx: LsmContext) -> i32 {
    let retval: i32 = ctx.arg(3);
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
    if addr_ptr.is_null() || addrlen < 16 {
        return LSM_ALLOW;
    }
    // SAFETY: `addr_ptr` is kernel-copied `struct sockaddr *` in `security_socket_connect`.
    let Ok(sa_family) = (unsafe { bpf_probe_read_kernel(addr_ptr as *const u16) }) else {
        return LSM_ALLOW;
    };
    let mut address = [0u8; 16];
    let (family, port) = if sa_family == AF_INET {
        let Ok(raw_port) = (unsafe { bpf_probe_read_kernel(addr_ptr.add(2) as *const u16) }) else {
            return LSM_ALLOW;
        };
        let Ok(ip4) = (unsafe { bpf_probe_read_kernel(addr_ptr.add(4) as *const [u8; 4]) }) else {
            return LSM_ALLOW;
        };
        address[0] = ip4[0];
        address[1] = ip4[1];
        address[2] = ip4[2];
        address[3] = ip4[3];
        (4u8, u16::from_be(raw_port))
    } else if sa_family == AF_INET6 && addrlen >= 28 {
        let Ok(raw_port) = (unsafe { bpf_probe_read_kernel(addr_ptr.add(2) as *const u16) }) else {
            return LSM_ALLOW;
        };
        let Ok(ip6) = (unsafe { bpf_probe_read_kernel(addr_ptr.add(8) as *const [u8; 16]) }) else {
            return LSM_ALLOW;
        };
        address = ip6;
        (6u8, u16::from_be(raw_port))
    } else {
        return LSM_ALLOW;
    };

    let key = rule_key(address, family, port, TCP);
    let mode = LSM_MODE.get(0).copied().unwrap_or(LSM_MODE_OBSERVE);
    let bank = LSM_ACTIVE_BANK.get(0).copied().unwrap_or(0);
    let matched = if bank == 0 {
        unsafe { LSM_NET_DENY_0.get(&key).copied().unwrap_or(0) }
    } else {
        unsafe { LSM_NET_DENY_1.get(&key).copied().unwrap_or(0) }
    };
    let decision = lsm_verdict(0, true, false, mode, HOOK_LSM_SOCKET_CONNECT, matched);
    emit_event(
        cgroup_id,
        0,
        0,
        HOOK_LSM_SOCKET_CONNECT,
        decision,
        matched,
        port,
        family,
        TCP,
    );
    decision
}
