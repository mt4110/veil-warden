// SPDX-License-Identifier: MIT
//! Production-direct Kani formal verification harnesses for `veil-warden`.

use crate::btf_layout::parse_btf_sections;
use crate::policy::parse_protocol_bytes;
use crate::scope::validate_scope_bytes;
use veil_warden_common::{TCP, UDP};

fn bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

#[kani::proof]
fn kani_btf_header_validation_fail_closed() {
    let buf: [u8; 32] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 32);

    let data = &buf[..len];
    let res = parse_btf_sections(data);

    if len < 24 {
        assert!(res.is_err());
        return;
    }

    let magic = u16::from_le_bytes([buf[0], buf[1]]);
    let hdr_len = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]) as usize;
    let type_off = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]) as usize;
    let type_len = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]) as usize;
    let str_off = u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]) as usize;
    let str_len = u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]) as usize;

    if magic != 0xeb9f || hdr_len < 24 {
        assert!(res.is_err());
        return;
    }

    let type_ok = hdr_len
        .checked_add(type_off)
        .and_then(|s| s.checked_add(type_len))
        .is_some_and(|e| e <= len);
    let str_ok = hdr_len
        .checked_add(str_off)
        .and_then(|s| s.checked_add(str_len))
        .is_some_and(|e| e <= len);

    if type_ok && str_ok {
        match res {
            Ok((types, strs)) => {
                assert!(types.len() == type_len);
                assert!(strs.len() == str_len);
                assert!(types.len() <= len);
                assert!(strs.len() <= len);
            }
            Err(_) => panic!("valid BTF header bounds must succeed"),
        }
    } else {
        assert!(res.is_err());
    }
}

#[kani::proof]
#[kani::unwind(40)]
fn kani_scope_and_protocol_fail_closed() {
    // 1. Protocol parser: only exact tcp/TCP/udp/UDP succeed on bounded symbolic ASCII.
    let p_buf: [u8; 4] = kani::any();
    let p_len: usize = kani::any();
    kani::assume(p_len <= 4);
    let mut i = 0;
    while i < p_len {
        kani::assume(p_buf[i].is_ascii());
        i += 1;
    }
    let proto_slice = &p_buf[..p_len];
    let proto_res = parse_protocol_bytes(proto_slice);
    if bytes_eq(proto_slice, b"tcp") || bytes_eq(proto_slice, b"TCP") {
        assert!(matches!(proto_res, Ok(TCP)));
    } else if bytes_eq(proto_slice, b"udp") || bytes_eq(proto_slice, b"UDP") {
        assert!(matches!(proto_res, Ok(UDP)));
    } else {
        assert!(proto_res.is_err());
    }

    // 2. Scope validator: bounded symbolic ASCII path must reject empty, root "/",
    //    trailing slash, non-leading slash, and ".." traversal.
    let s_buf: [u8; 8] = kani::any();
    let s_len: usize = kani::any();
    kani::assume(s_len <= 8);
    let mut j = 0;
    while j < s_len {
        kani::assume(s_buf[j].is_ascii());
        j += 1;
    }
    let scope_slice = &s_buf[..s_len];
    let scope_res = validate_scope_bytes(scope_slice);
    if s_len == 0 || s_buf[0] != b'/' || s_buf[s_len - 1] == b'/' {
        assert!(scope_res.is_err());
    }
    // Every valid scope must end with ".service" (len >= 9 for "/x.service") or equal TEST_SCOPE (len 31),
    // so any scope of length <= 8 MUST fail closed.
    assert!(scope_res.is_err());

    // Explicit concrete boundary checks for traversal, root, management exclusion, and valid service.
    assert!(validate_scope_bytes(b"").is_err());
    assert!(validate_scope_bytes(b"/").is_err());
    assert!(validate_scope_bytes(b"/../app.service").is_err());
    assert!(validate_scope_bytes(b"/system.slice/sshd.service").is_err());
    assert!(validate_scope_bytes(b"/system.slice/veil-warden.service").is_err());
    assert!(validate_scope_bytes(b"/system.slice/app.service").is_ok());
}
