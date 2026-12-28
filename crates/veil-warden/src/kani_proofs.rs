// SPDX-License-Identifier: MIT
//! Production-direct Kani formal verification harnesses for `veil-warden`.

use crate::btf_layout::parse_btf_sections;
use crate::policy::parse_protocol;
use crate::scope::validate_scope;
use veil_warden_common::{TCP, UDP};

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
    let proto_str = core::str::from_utf8(&p_buf[..p_len]).unwrap();
    let proto_res = parse_protocol(proto_str);
    if proto_str == "tcp" || proto_str == "TCP" {
        assert!(matches!(proto_res, Ok(TCP)));
    } else if proto_str == "udp" || proto_str == "UDP" {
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
    let scope_str = core::str::from_utf8(&s_buf[..s_len]).unwrap();
    let scope_res = validate_scope(scope_str);
    if s_len == 0 || s_buf[0] != b'/' || s_buf[s_len - 1] == b'/' {
        assert!(scope_res.is_err());
    }
    // Every valid scope must end with ".service" (len >= 9 for "/x.service") or equal TEST_SCOPE (len 31),
    // so any scope of length <= 8 MUST fail closed.
    assert!(scope_res.is_err());

    // Explicit concrete boundary checks for traversal, root, management exclusion, and valid service.
    assert!(validate_scope("").is_err());
    assert!(validate_scope("/").is_err());
    assert!(validate_scope("/../app.service").is_err());
    assert!(validate_scope("/system.slice/sshd.service").is_err());
    assert!(validate_scope("/system.slice/veil-warden.service").is_err());
    assert!(validate_scope("/system.slice/app.service").is_ok());
}
