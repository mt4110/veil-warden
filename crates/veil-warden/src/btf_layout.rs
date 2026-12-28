// SPDX-License-Identifier: MIT
//! Pure-Rust, zero-unsafe parser for `/sys/kernel/btf/vmlinux` struct field byte offsets.
//!
//! Resolves the running kernel's exact byte offsets for `linux_binprm.file`, `file.f_inode`,
//! `inode.i_sb`, `inode.i_ino`, and `super_block.s_dev` so the eBPF LSM bytecode stays
//! portable across Linux 6.x / 7.x kernels without hardcoding kernel-specific struct layouts.

use std::fs;
use std::path::Path;

const BTF_MAGIC: u16 = 0xeb9f;
const BTF_KIND_INT: u32 = 1;
const BTF_KIND_ARRAY: u32 = 3;
const BTF_KIND_STRUCT: u32 = 4;
const BTF_KIND_UNION: u32 = 5;
const BTF_KIND_ENUM: u32 = 6;
const BTF_KIND_FUNC_PROTO: u32 = 13;
const BTF_KIND_VAR: u32 = 14;
const BTF_KIND_DATASEC: u32 = 15;
const BTF_KIND_DECL_TAG: u32 = 17;
const BTF_KIND_ENUM64: u32 = 19;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KernelLsmOffsets {
    pub bprm_file: u32,
    pub file_inode: u32,
    pub inode_sb: u32,
    pub inode_ino: u32,
    pub sb_dev: u32,
    pub socket_type: u32,
    pub socket_sk: u32,
    pub sk_family: u32,
}

fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let slice: [u8; 2] = buf.get(off..off + 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(slice))
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let slice: [u8; 4] = buf.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(slice))
}

fn read_btf_str(str_sec: &[u8], off: u32) -> &str {
    let start = off as usize;
    if start >= str_sec.len() {
        return "";
    }
    let tail = &str_sec[start..];
    let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
    std::str::from_utf8(&tail[..end]).unwrap_or("")
}

/// Pure fail-closed BTF header and section-bounds validation.
/// Returns `(type_section, string_section)` without panicking or overflowing.
pub fn parse_btf_sections(data: &[u8]) -> Result<(&[u8], &[u8]), &'static str> {
    if data.len() < 24 {
        return Err("BTF blob truncated (< 24 bytes)");
    }
    let magic = read_u16_le(data, 0).ok_or("missing BTF magic")?;
    if magic != BTF_MAGIC {
        return Err("unexpected BTF magic");
    }
    let hdr_len = read_u32_le(data, 4).ok_or("missing hdr_len")? as usize;
    if hdr_len < 24 {
        return Err("BTF header length < 24 bytes");
    }
    let type_off = read_u32_le(data, 8).ok_or("missing type_off")? as usize;
    let type_len = read_u32_le(data, 12).ok_or("missing type_len")? as usize;
    let str_off = read_u32_le(data, 16).ok_or("missing str_off")? as usize;
    let str_len = read_u32_le(data, 20).ok_or("missing str_len")? as usize;

    let type_start = hdr_len
        .checked_add(type_off)
        .ok_or("BTF type section offset overflow")?;
    let type_end = type_start
        .checked_add(type_len)
        .ok_or("BTF type section end overflow")?;
    let types = data
        .get(type_start..type_end)
        .ok_or("BTF type section out of range")?;

    let str_start = hdr_len
        .checked_add(str_off)
        .ok_or("BTF string section offset overflow")?;
    let str_end = str_start
        .checked_add(str_len)
        .ok_or("BTF string section end overflow")?;
    let strs = data
        .get(str_start..str_end)
        .ok_or("BTF string section out of range")?;

    Ok((types, strs))
}

pub fn parse_lsm_offsets_from_btf(data: &[u8]) -> Result<KernelLsmOffsets, String> {
    let (types, strs) = parse_btf_sections(data)?;

    let mut bprm_file = None;
    let mut file_inode = None;
    let mut inode_sb = None;
    let mut inode_ino = None;
    let mut sb_dev = None;
    let mut socket_type = None;
    let mut socket_sk = None;
    let mut sk_family = None;

    let mut pos = 0usize;
    while pos + 12 <= types.len() {
        let name_off = read_u32_le(types, pos).ok_or("btf_type name_off")?;
        let info = read_u32_le(types, pos + 4).ok_or("btf_type info")?;
        let kind = (info >> 24) & 0x1f;
        let vlen = (info & 0xffff) as usize;
        let kflag = (info >> 31) & 1;
        pos += 12;

        match kind {
            BTF_KIND_INT => pos += 4,
            BTF_KIND_ARRAY => pos += 12,
            BTF_KIND_STRUCT | BTF_KIND_UNION => {
                let struct_name = read_btf_str(strs, name_off);
                let members_bytes = vlen.checked_mul(12).ok_or("struct vlen overflow")?;
                if pos + members_bytes > types.len() {
                    return Err("BTF struct members truncated".into());
                }
                if kind == BTF_KIND_STRUCT
                    && matches!(
                        struct_name,
                        "linux_binprm"
                            | "file"
                            | "inode"
                            | "super_block"
                            | "socket"
                            | "sock_common"
                    )
                {
                    for i in 0..vlen {
                        let moff = pos + i * 12;
                        let m_name_off = read_u32_le(types, moff).unwrap_or(0);
                        let raw_offset = read_u32_le(types, moff + 8).unwrap_or(0);
                        let bit_offset = if kflag != 0 {
                            raw_offset & 0x00ff_ffff
                        } else {
                            raw_offset
                        };
                        if bit_offset % 8 != 0 {
                            continue;
                        }
                        let byte_offset = bit_offset / 8;
                        let field_name = read_btf_str(strs, m_name_off);
                        match (struct_name, field_name) {
                            ("linux_binprm", "file") => bprm_file = Some(byte_offset),
                            ("file", "f_inode") => file_inode = Some(byte_offset),
                            ("inode", "i_sb") => inode_sb = Some(byte_offset),
                            ("inode", "i_ino") => inode_ino = Some(byte_offset),
                            ("super_block", "s_dev") => sb_dev = Some(byte_offset),
                            ("socket", "type") => socket_type = Some(byte_offset),
                            ("socket", "sk") => socket_sk = Some(byte_offset),
                            ("sock_common", "skc_family") => sk_family = Some(byte_offset),
                            _ => {}
                        }
                    }
                }
                pos += members_bytes;
            }
            BTF_KIND_ENUM => pos += vlen * 8,
            BTF_KIND_FUNC_PROTO => pos += vlen * 8,
            BTF_KIND_VAR => pos += 4,
            BTF_KIND_DATASEC => pos += vlen * 12,
            BTF_KIND_DECL_TAG => pos += 4,
            BTF_KIND_ENUM64 => pos += vlen * 12,
            _ => {}
        }
        if bprm_file.is_some()
            && file_inode.is_some()
            && inode_sb.is_some()
            && inode_ino.is_some()
            && sb_dev.is_some()
            && socket_type.is_some()
            && socket_sk.is_some()
            && sk_family.is_some()
        {
            break;
        }
    }

    Ok(KernelLsmOffsets {
        bprm_file: bprm_file.ok_or("BTF missing linux_binprm.file")?,
        file_inode: file_inode.ok_or("BTF missing file.f_inode")?,
        inode_sb: inode_sb.ok_or("BTF missing inode.i_sb")?,
        inode_ino: inode_ino.ok_or("BTF missing inode.i_ino")?,
        sb_dev: sb_dev.ok_or("BTF missing super_block.s_dev")?,
        socket_type: socket_type.ok_or("BTF missing socket.type")?,
        socket_sk: socket_sk.ok_or("BTF missing socket.sk")?,
        sk_family: sk_family.ok_or("BTF missing sock_common.skc_family")?,
    })
}

pub fn load_kernel_lsm_offsets() -> Result<KernelLsmOffsets, String> {
    let path = Path::new("/sys/kernel/btf/vmlinux");
    let data = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    parse_lsm_offsets_from_btf(&data)
}

/// Check whether `/sys/kernel/security/lsm` lists `bpf` as an active boot-time LSM.
pub fn bpf_lsm_active_from_list(lsm_list: &str) -> bool {
    lsm_list
        .trim()
        .split(',')
        .any(|entry| entry.trim() == "bpf")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bpf_lsm_preflight_distinguishes_active_vs_inactive() {
        assert!(bpf_lsm_active_from_list(
            "lockdown,capability,landlock,yama,apparmor,bpf,ima,evm"
        ));
        assert!(!bpf_lsm_active_from_list(
            "lockdown,capability,landlock,yama,apparmor,ima,evm"
        ));
        assert!(!bpf_lsm_active_from_list("lockdown,ebpf_fake"));
    }
}
