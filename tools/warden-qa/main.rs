// SPDX-License-Identifier: MIT
//! Pure-Rust build, package, key, and CLI verification helper for veil-warden.
//! Zero external dependencies; compiled directly with `rustc --edition=2024`.
#![forbid(unsafe_code)]

use std::{
    collections::BTreeMap,
    env,
    error::Error,
    fs::{self, File},
    io::Read,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};

type Result<T = ()> = std::result::Result<T, Box<dyn Error>>;

const SOURCE_INPUTS: &[&str] = &[
    "Cargo.toml",
    "Cargo.lock",
    "flake.nix",
    "flake.lock",
    "rust-toolchain.toml",
    ".cargo",
    "crates",
    "tools",
    "config",
    "infra",
    "tests",
    "scripts",
];

const PACKAGE_FILES: &[&str] = &["bin/veil-warden", "lib/veil-warden/veil-warden-ebpf"];

fn main() -> ExitCode {
    match run(env::args().skip(1).collect()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{err}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: Vec<String>) -> Result {
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    match refs.as_slice() {
        ["build-source-key", root] => {
            let abs = fs::canonicalize(root)?;
            println!("{}", source_key(&abs)?);
            Ok(())
        }
        ["validate-public-keys", dir] => validate_public_keys_dir(Path::new(dir)),
        ["write-manifest", out_dir, src_dir, system] => {
            write_package_manifest(Path::new(out_dir), Path::new(src_dir), system)
        }
        ["verify-package", root] => {
            verify_package(Path::new(root))?;
            println!(
                "Package consistency verified; publisher signature and runtime support are unverified."
            );
            Ok(())
        }
        ["test-diagnose", binary] => run_diagnose_tests(Path::new(binary)),
        ["m0-policy", sandbox_toml] => {
            let (cpus, memory, port) = read_m0_policy(Path::new(sandbox_toml))?;
            println!("{cpus} {memory} {port}");
            Ok(())
        }
        ["patch-bootstrap", src_script, dst_script, sandbox_toml] => patch_bootstrap_script(
            Path::new(src_script),
            Path::new(dst_script),
            Path::new(sandbox_toml),
        ),
        _ => Err("Usage: warden-qa <build-source-key|validate-public-keys|write-manifest|verify-package|test-diagnose|m0-policy|patch-bootstrap> ...".into()),
    }
}

// ---------- Minimal pure-Rust SHA-256 (FIPS 180-4) ----------

struct Sha256 {
    state: [u32; 8],
    len_bits: u64,
    buf: [u8; 64],
    buf_len: usize,
}

impl Sha256 {
    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            len_bits: 0,
            buf: [0; 64],
            buf_len: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.len_bits = self
            .len_bits
            .checked_add((data.len() as u64) * 8)
            .expect("sha256 length overflow");
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        const K: [u32; 64] = [
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
            0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
            0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
            0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
            0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
            0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
            0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
            0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
            0xc67178f2,
        ];
        let mut w = [0u32; 64];
        for (i, chunk) in block.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        let add = [a, b, c, d, e, f, g, h];
        for (s, delta) in self.state.iter_mut().zip(add) {
            *s = s.wrapping_add(delta);
        }
    }

    fn finalize_hex(mut self) -> String {
        let bit_len = self.len_bits;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..].fill(0);
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        self.compress(&block);
        let mut out = String::with_capacity(64);
        for word in self.state {
            for byte in word.to_be_bytes() {
                out.push_str(&format!("{byte:02x}"));
            }
        }
        out
    }
}

fn sha256_file_with_header(path: &Path) -> Result<(Vec<u8>, String)> {
    let mut file = File::open(path)?;
    let mut digest = Sha256::new();
    let mut header = Vec::with_capacity(20);
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if header.len() < 20 {
            let need = (20 - header.len()).min(n);
            header.extend_from_slice(&buf[..need]);
        }
        digest.update(&buf[..n]);
    }
    Ok((header, digest.finalize_hex()))
}

// ---------- 1. Content identity (`build-source-key`) ----------

fn collect_recursive(dir: &Path, out: &mut Vec<PathBuf>) -> Result {
    let mut entries: Vec<PathBuf> = Vec::new();
    for entry in fs::read_dir(dir)? {
        entries.push(entry?.path());
    }
    entries.sort();
    for path in entries {
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            return Err(
                format!("Symlink in build inputs is unsupported: {}", path.display()).into(),
            );
        }
        if path.components().any(|c| c.as_os_str() == "__pycache__") {
            continue;
        }
        if meta.is_dir() {
            collect_recursive(&path, out)?;
        } else {
            out.push(path);
        }
    }
    Ok(())
}

fn source_key(root: &Path) -> Result<String> {
    let mut digest = Sha256::new();
    for name in SOURCE_INPUTS {
        let entry = root.join(name);
        let meta = fs::symlink_metadata(&entry)?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "Symlink in build inputs is unsupported: {}",
                entry.display()
            )
            .into());
        }
        let mut paths = Vec::new();
        if meta.is_dir() {
            collect_recursive(&entry, &mut paths)?;
            paths.sort();
        } else {
            paths.push(entry);
        }
        for path in paths {
            let data = fs::read(&path)?;
            let rel = path.strip_prefix(root)?;
            let rel_posix = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            let rel_bytes = rel_posix.as_bytes();
            digest.update(&(rel_bytes.len() as u64).to_be_bytes());
            digest.update(rel_bytes);
            digest.update(&(data.len() as u64).to_be_bytes());
            digest.update(&data);
        }
    }
    Ok(digest.finalize_hex())
}

// ---------- 2. SSH Ed25519 public key boundary (`validate-public-keys`) ----------

fn base64_decode_strict(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || bytes.len() % 4 != 0 {
        return None;
    }
    let val = |b: u8| -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for (idx, chunk) in bytes.chunks_exact(4).enumerate() {
        let is_last = (idx + 1) * 4 == bytes.len();
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' || (b & 0x0f) != 0 {
                return None;
            }
            out.push((a << 2) | (b >> 4));
        } else if chunk[3] == b'=' {
            if !is_last {
                return None;
            }
            let c = val(chunk[2])?;
            if (c & 0x03) != 0 {
                return None;
            }
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        } else {
            let c = val(chunk[2])?;
            let d = val(chunk[3])?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
            out.push((c << 6) | d);
        }
    }
    Some(out)
}

fn valid_public_key(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed.contains('\n') || trimmed.contains('\r') {
        return false;
    }
    let fields: Vec<&str> = trimmed.split_whitespace().collect();
    if fields.len() < 2 || fields[0] != "ssh-ed25519" {
        return false;
    }
    let Some(data) = base64_decode_strict(fields[1]) else {
        return false;
    };
    const PREFIX: &[u8] = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20";
    data.len() == 51 && data.starts_with(PREFIX)
}

fn validate_public_keys_dir(directory: &Path) -> Result {
    let mut saw_operator = false;
    for entry in fs::read_dir(directory)? {
        let path = entry?.path();
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or("Invalid public-key filename")?;
        if !matches!(name, "operator.pub" | "builder_ed25519.pub") {
            return Err("Public-key directory contains an unexpected file".into());
        }
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > 8192 {
            return Err("Invalid public-key file".into());
        }
        let raw = fs::read(&path)?;
        if !raw.is_ascii() {
            return Err("Only valid Ed25519 public keys may enter the Nix store".into());
        }
        let text = std::str::from_utf8(&raw)?;
        if !valid_public_key(text) {
            return Err("Only valid Ed25519 public keys may enter the Nix store".into());
        }
        if name == "operator.pub" {
            saw_operator = true;
        }
    }
    if !saw_operator {
        return Err("Operator public key is required".into());
    }
    Ok(())
}

// ---------- 3. Package manifest writer & verifier ----------

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn write_package_manifest(out_dir: &Path, src_dir: &Path, system: &str) -> Result {
    let lib_rs = fs::read_to_string(src_dir.join("crates/veil-warden-common/src/lib.rs"))?;
    let abi_version: u16 = lib_rs
        .lines()
        .find_map(|line| {
            let rest = line.trim().strip_prefix("pub const ABI_VERSION: u16 = ")?;
            rest.strip_suffix(';')?.trim().parse::<u16>().ok()
        })
        .ok_or("Missing event ABI version")?;

    let mut digests = BTreeMap::new();
    for rel in PACKAGE_FILES {
        let (_, hex) = sha256_file_with_header(&out_dir.join(rel))?;
        digests.insert(*rel, hex);
    }
    let manifest_dir = out_dir.join("share/veil-warden");
    fs::create_dir_all(&manifest_dir)?;
    let content = format!(
        "{{\n  \"schema\": \"veil-warden-package-v1\",\n  \"system\": {},\n  \"source_store_path\": {},\n  \"event_abi\": {},\n  \"bpf_target\": \"bpfel-unknown-none\",\n  \"bpf_cpu\": \"v3\",\n  \"loader_scope\": \"dedicated-sandbox-only\",\n  \"deployment_ready\": false,\n  \"sha256\": {{\n    \"bin/veil-warden\": {},\n    \"lib/veil-warden/veil-warden-ebpf\": {}\n  }}\n}}\n",
        json_escape(system),
        json_escape(&src_dir.to_string_lossy()),
        abi_version,
        json_escape(&digests["bin/veil-warden"]),
        json_escape(&digests["lib/veil-warden/veil-warden-ebpf"]),
    );
    fs::write(manifest_dir.join("manifest.json"), content)?;
    Ok(())
}

#[derive(Debug, PartialEq)]
enum JsonVal {
    Str(String),
    Num(i64),
    Bool(bool),
    Null,
    Obj(BTreeMap<String, JsonVal>),
    Arr(Vec<JsonVal>),
}

struct JsonParser<'a> {
    s: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn parse_all(input: &'a str) -> Result<JsonVal> {
        let mut p = Self {
            s: input.as_bytes(),
            pos: 0,
        };
        let v = p.parse_val()?;
        p.skip_ws();
        if p.pos != p.s.len() {
            return Err("trailing characters in JSON".into());
        }
        Ok(v)
    }

    fn skip_ws(&mut self) {
        while self.pos < self.s.len() && matches!(self.s[self.pos], b' ' | b'\n' | b'\r' | b'\t') {
            self.pos += 1;
        }
    }

    fn parse_val(&mut self) -> Result<JsonVal> {
        self.skip_ws();
        let b = *self.s.get(self.pos).ok_or("unexpected EOF in JSON")?;
        match b {
            b'"' => Ok(JsonVal::Str(self.parse_str()?)),
            b'{' => self.parse_obj(),
            b'[' => self.parse_arr(),
            b't' => {
                self.expect(b"true")?;
                Ok(JsonVal::Bool(true))
            }
            b'f' => {
                self.expect(b"false")?;
                Ok(JsonVal::Bool(false))
            }
            b'n' => {
                self.expect(b"null")?;
                Ok(JsonVal::Null)
            }
            b'-' | b'0'..=b'9' => self.parse_num(),
            _ => Err(format!("unexpected JSON byte: {}", b as char).into()),
        }
    }

    fn expect(&mut self, lit: &[u8]) -> Result {
        if self.s.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err("invalid JSON literal".into())
        }
    }

    fn parse_str(&mut self) -> Result<String> {
        self.expect(b"\"")?;
        let mut out = String::new();
        while self.pos < self.s.len() {
            let b = self.s[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = *self.s.get(self.pos).ok_or("unterminated escape")?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        _ => return Err("unsupported JSON escape".into()),
                    }
                }
                _ => {
                    let start = self.pos - 1;
                    while self.pos < self.s.len()
                        && self.s[self.pos] != b'"'
                        && self.s[self.pos] != b'\\'
                    {
                        self.pos += 1;
                    }
                    out.push_str(std::str::from_utf8(&self.s[start..self.pos])?);
                }
            }
        }
        Err("unterminated JSON string".into())
    }

    fn parse_num(&mut self) -> Result<JsonVal> {
        let start = self.pos;
        if self.s[self.pos] == b'-' {
            self.pos += 1;
        }
        while self.pos < self.s.len() && self.s[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        let n: i64 = std::str::from_utf8(&self.s[start..self.pos])?.parse()?;
        Ok(JsonVal::Num(n))
    }

    fn parse_obj(&mut self) -> Result<JsonVal> {
        self.expect(b"{")?;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.s.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return Ok(JsonVal::Obj(map));
        }
        loop {
            self.skip_ws();
            let k = self.parse_str()?;
            self.skip_ws();
            self.expect(b":")?;
            let v = self.parse_val()?;
            map.insert(k, v);
            self.skip_ws();
            match self.s.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b'}') => {
                    self.pos += 1;
                    return Ok(JsonVal::Obj(map));
                }
                _ => return Err("expected ',' or '}' in JSON object".into()),
            }
        }
    }

    fn parse_arr(&mut self) -> Result<JsonVal> {
        self.expect(b"[")?;
        let mut arr = Vec::new();
        self.skip_ws();
        if self.s.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Ok(JsonVal::Arr(arr));
        }
        loop {
            arr.push(self.parse_val()?);
            self.skip_ws();
            match self.s.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b']') => {
                    self.pos += 1;
                    return Ok(JsonVal::Arr(arr));
                }
                _ => return Err("expected ',' or ']' in JSON array".into()),
            }
        }
    }
}

fn verify_package(root: &Path) -> Result {
    let manifest_path = root.join("share/veil-warden/manifest.json");
    let meta = fs::symlink_metadata(&manifest_path)?;
    if meta.file_type().is_symlink() || meta.len() > 16384 {
        return Err("Package verification failed: Invalid manifest file".into());
    }
    let text = fs::read_to_string(&manifest_path)?;
    let JsonVal::Obj(manifest) = JsonParser::parse_all(&text)? else {
        return Err("Package verification failed: Unsupported package manifest".into());
    };
    let str_eq =
        |k: &str, expected: &str| matches!(manifest.get(k), Some(JsonVal::Str(v)) if v == expected);
    let system = match manifest.get("system") {
        Some(JsonVal::Str(s)) => s.as_str(),
        _ => return Err("Package verification failed: Unsupported package manifest".into()),
    };
    let cli_machine: u16 = match system {
        "x86_64-linux" => 62,
        "aarch64-linux" => 183,
        _ => return Err("Package verification failed: Unsupported package manifest".into()),
    };
    let sha_map = match manifest.get("sha256") {
        Some(JsonVal::Obj(m)) => m,
        _ => return Err("Package verification failed: Unsupported package manifest".into()),
    };
    let valid_meta = str_eq("schema", "veil-warden-package-v1")
        && matches!(manifest.get("event_abi"), Some(JsonVal::Num(2)))
        && str_eq("bpf_target", "bpfel-unknown-none")
        && str_eq("bpf_cpu", "v3")
        && str_eq("loader_scope", "dedicated-sandbox-only")
        && matches!(manifest.get("deployment_ready"), Some(JsonVal::Bool(false)))
        && sha_map.len() == PACKAGE_FILES.len()
        && PACKAGE_FILES.iter().all(|k| sha_map.contains_key(*k));
    if !valid_meta {
        return Err("Package verification failed: Unsupported package manifest".into());
    }

    for (name, expected_machine) in [
        ("bin/veil-warden", cli_machine),
        ("lib/veil-warden/veil-warden-ebpf", 247u16),
    ] {
        let binary = root.join(name);
        let bmeta = fs::symlink_metadata(&binary)?;
        if bmeta.file_type().is_symlink() || !bmeta.is_file() {
            return Err(format!(
                "Package verification failed: Expected a regular artifact: {name}"
            )
            .into());
        }
        let (header, digest) = sha256_file_with_header(&binary)?;
        if header.len() < 20
            || &header[..6] != b"\x7fELF\x02\x01"
            || u16::from_le_bytes([header[18], header[19]]) != expected_machine
        {
            return Err(
                format!("Package verification failed: Wrong ELF architecture: {name}").into(),
            );
        }
        match sha_map.get(name) {
            Some(JsonVal::Str(expected)) if expected == &digest => {}
            _ => {
                return Err(format!(
                    "Package verification failed: Artifact digest mismatch: {name}"
                )
                .into());
            }
        }
    }
    Ok(())
}

// ---------- 4. Host diagnose CLI acceptance tests (`test-diagnose`) ----------

fn run_diagnose_tests(binary: &Path) -> Result {
    let bin = fs::canonicalize(binary)?;
    let run_cli = |args: &[&str]| -> Result<(i32, String, String)> {
        let out = Command::new(&bin).args(args).output()?;
        Ok((
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        ))
    };

    // 1. help without loading
    for opt in ["--help", "-h"] {
        let (rc, stdout, stderr) = run_cli(&["diagnose", opt])?;
        if rc != 0 || !stdout.contains("BPF") || !stdout.contains("--lang") {
            return Err(format!("diagnose {opt} failed: rc={rc} stderr={stderr}").into());
        }
    }

    // 2. languages and non-ready contract
    for (lang, phrase) in [("ja", "現行loader"), ("en", "Current loader")] {
        let (rc, stdout, stderr) = run_cli(&[
            "diagnose",
            "--cgroup",
            "/system.slice/example.service",
            "--lang",
            lang,
        ])?;
        if rc != 1 {
            return Err(format!("diagnose --lang {lang} expected rc=1, got {rc}: {stderr}").into());
        }
        for field in [
            "read_only=true",
            "bpf_loaded=false",
            "apply_supported=false",
            "deployment_ready=false",
            "loader_scope=blocked",
            "runtime_acceptance=unknown",
            phrase,
        ] {
            if !stdout.contains(field) {
                return Err(format!("diagnose --lang {lang} missing '{field}'").into());
            }
        }
        if !cfg!(target_os = "linux") && !stdout.contains("platform=blocked") {
            return Err("non-Linux diagnose missing platform=blocked".into());
        }
        if stdout.contains("attached mode=") {
            return Err("diagnose unexpectedly attached BPF".into());
        }
    }

    // 3. service mode without runtime loading
    let (rc, stdout, stderr) = run_cli(&[
        "diagnose",
        "--service",
        "arena-fixture.service",
        "--lang",
        "en",
    ])?;
    if rc != 1 {
        return Err(format!("diagnose --service expected rc=1, got {rc}: {stderr}").into());
    }
    for field in [
        "service_identity=unknown",
        "bpf_loaded=false",
        "deployment_ready=false",
    ] {
        if !stdout.contains(field) {
            return Err(format!("diagnose --service missing '{field}'").into());
        }
    }
    for unit in [
        "ssh.service",
        "docker.service",
        "../app.service",
        "app@.service",
    ] {
        let (rc, stdout, _) = run_cli(&["diagnose", "--service", unit])?;
        if rc != 2 || !stdout.is_empty() {
            return Err(format!("diagnose --service {unit} expected rc=2 & empty stdout").into());
        }
    }
    let (rc, _, _) = run_cli(&[
        "diagnose",
        "--service",
        "app.service",
        "--cgroup",
        "/a/app.service",
    ])?;
    if rc != 2 {
        return Err("diagnose mixed --service and --cgroup expected rc=2".into());
    }

    // 4. invalid requests do not reach diagnosis or loader
    let bad_cases: &[&[&str]] = &[
        &[],
        &["--cgroup", "/"],
        &["--cgroup", "/system.slice/ssh.service"],
        &["--cgroup", "/a/x.service", "--enforce"],
        &["--help", "--enforce"],
        &["--cgroup", "/a/x.service", "--lang", "fr"],
    ];
    for args in bad_cases {
        let mut full = vec!["diagnose"];
        full.extend_from_slice(args);
        let (rc, stdout, stderr) = run_cli(&full)?;
        if rc != 2 || !stdout.is_empty() {
            return Err(format!("invalid args {args:?} expected rc=2, got {rc}: {stderr}").into());
        }
    }

    println!("test-diagnose: 4/4 checks passed");
    Ok(())
}

// ---------- 5. sandbox.toml parser for run-vm.sh & bootstrap-builder.sh ----------

fn parse_simple_toml(text: &str) -> BTreeMap<String, BTreeMap<String, String>> {
    let mut sections: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut current = String::new();
    for raw_line in text.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some(sec) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            current = sec.trim().to_owned();
            sections.entry(current.clone()).or_default();
        } else if let Some((k, v)) = line.split_once('=') {
            sections
                .entry(current.clone())
                .or_default()
                .insert(k.trim().to_owned(), v.trim().trim_matches('"').to_owned());
        }
    }
    sections
}

fn read_m0_policy(sandbox_toml: &Path) -> Result<(u32, u32, u16)> {
    let parsed = parse_simple_toml(&fs::read_to_string(sandbox_toml)?);
    let m0 = parsed.get("m0").ok_or("missing [m0] in sandbox.toml")?;
    if m0.get("ssh_bind").map(String::as_str) != Some("127.0.0.1")
        || m0.get("scope").map(String::as_str) != Some("/warden.slice/warden-test.slice")
        || m0.get("attach_enabled").map(String::as_str) != Some("false")
    {
        return Err("M0 policy is outside the allowed sandbox".into());
    }
    let cpus: u32 = m0.get("cpus").ok_or("missing cpus")?.parse()?;
    let memory: u32 = m0.get("memory_mib").ok_or("missing memory_mib")?.parse()?;
    let port: u16 = m0.get("ssh_port").ok_or("missing ssh_port")?.parse()?;
    Ok((cpus, memory, port))
}

fn patch_bootstrap_script(src_script: &Path, dst_script: &Path, sandbox_toml: &Path) -> Result {
    let parsed = parse_simple_toml(&fs::read_to_string(sandbox_toml)?);
    let b = parsed
        .get("bootstrap")
        .ok_or("missing [bootstrap] in sandbox.toml")?;
    if b.get("cpus").map(String::as_str) != Some("2")
        || b.get("memory_mib").map(String::as_str) != Some("4096")
        || b.get("disk_mib").map(String::as_str) != Some("32768")
        || b.len() != 3
    {
        return Err("Bootstrap resource policy changed; review before launch".into());
    }
    let mut s = fs::read_to_string(src_script)?;
    let replacements = [
        ("hostfwd=tcp::31022-:22", "hostfwd=tcp:127.0.0.1:32222-:22"),
        ("-m 3072", "-m 4096"),
        ("-smp 1", "-smp 2"),
        ("\"20480M\"", "\"32768M\""),
        (
            "mkdir -p \"$TMPDIR/certs\"",
            "mkdir -p \"$TMPDIR/certs\"\nchmod 0755 \"$TMPDIR/certs\"",
        ),
        (
            "  cp -L \"$NIX_SSL_CERT_FILE\" \"$TMPDIR\"/certs/ca-certificates.crt",
            "  cp -L \"$NIX_SSL_CERT_FILE\" \"$TMPDIR\"/certs/ca-certificates.crt\n  chmod 0644 \"$TMPDIR\"/certs/ca-certificates.crt",
        ),
        (
            "  rm \"$temp\"",
            "  : # Retain the newly created raw image; no deletion is performed.",
        ),
    ];
    for (old, new) in replacements {
        if s.matches(old).count() != 1 {
            return Err("Pinned bootstrap layout changed: review launcher before use".into());
        }
        s = s.replacen(old, new, 1);
    }
    fs::write(dst_script, s)?;
    fs::set_permissions(dst_script, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

// ---------- Unit Tests (replaces tests/unit/test_*.py) ----------

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = env::temp_dir().join(format!("warden-qa-{label}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn base64_encode(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in input.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = *chunk.get(1).unwrap_or(&0) as u32;
            let b2 = *chunk.get(2).unwrap_or(&0) as u32;
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push(if chunk.len() > 1 {
                TABLE[((n >> 6) & 0x3f) as usize] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                TABLE[(n & 0x3f) as usize] as char
            } else {
                '='
            });
        }
        out
    }

    #[test]
    fn sha256_known_vector() {
        let mut h = Sha256::new();
        h.update(b"abc");
        assert_eq!(
            h.finalize_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn public_key_wire_format_and_rejections() {
        let mut raw = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20".to_vec();
        raw.extend_from_slice(&[0u8; 32]);
        let key = format!("ssh-ed25519 {}", base64_encode(&raw));
        assert!(valid_public_key(&key));

        for bad in [
            "-----BEGIN OPENSSH PRIVATE KEY-----",
            "ssh-ed25519 invalid!",
            "ssh-ed25519 AAAA",
            "ssh-rsa AAAA",
            "ssh-ed25519 AAAA\nsecret",
        ] {
            assert!(!valid_public_key(bad), "expected reject for {bad}");
        }
    }

    #[test]
    fn content_key_tracks_edits_removal_and_rejects_symlinks() {
        let root = temp_dir("source-key");
        for name in SOURCE_INPUTS {
            let p = root.join(name);
            if name.contains('.') && *name != ".cargo" {
                fs::write(&p, "fixture").unwrap();
            } else {
                fs::create_dir_all(&p).unwrap();
            }
        }
        let src = root.join("crates/main.rs");
        fs::write(&src, "generation A").unwrap();
        let first = source_key(&root).unwrap();
        assert_eq!(first.len(), 64);
        assert_eq!(first, source_key(&root).unwrap());

        fs::write(&src, "generation B").unwrap();
        let second = source_key(&root).unwrap();
        assert_ne!(first, second);

        fs::rename(&src, root.join("removed-source-evidence")).unwrap();
        assert_ne!(second, source_key(&root).unwrap());

        symlink(
            root.join("removed-source-evidence"),
            root.join("crates/link"),
        )
        .unwrap();
        assert!(source_key(&root).is_err());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn package_manifest_verifies_consistency_and_rejects_tampering() {
        let root = temp_dir("pkg");
        let make_elf = |machine: u16| -> Vec<u8> {
            let mut data = b"\x7fELF\x02\x01".to_vec();
            data.extend_from_slice(&[0u8; 12]);
            data.extend_from_slice(&machine.to_le_bytes());
            data
        };
        let cli_bytes = make_elf(62);
        let bpf_bytes = make_elf(247);
        fs::create_dir_all(root.join("bin")).unwrap();
        fs::create_dir_all(root.join("lib/veil-warden")).unwrap();
        fs::create_dir_all(root.join("share/veil-warden")).unwrap();
        fs::write(root.join("bin/veil-warden"), &cli_bytes).unwrap();
        fs::write(root.join("lib/veil-warden/veil-warden-ebpf"), &bpf_bytes).unwrap();

        let mut h_cli = Sha256::new();
        h_cli.update(&cli_bytes);
        let d_cli = h_cli.finalize_hex();
        let mut h_bpf = Sha256::new();
        h_bpf.update(&bpf_bytes);
        let d_bpf = h_bpf.finalize_hex();

        let save = |system: &str, abi: u16, scope: &str, ready: bool| {
            let m = format!(
                "{{\"schema\":\"veil-warden-package-v1\",\"system\":\"{system}\",\"event_abi\":{abi},\"bpf_target\":\"bpfel-unknown-none\",\"bpf_cpu\":\"v3\",\"loader_scope\":\"{scope}\",\"deployment_ready\":{ready},\"sha256\":{{\"bin/veil-warden\":\"{d_cli}\",\"lib/veil-warden/veil-warden-ebpf\":\"{d_bpf}\"}}}}"
            );
            fs::write(root.join("share/veil-warden/manifest.json"), m).unwrap();
        };

        save("x86_64-linux", 2, "dedicated-sandbox-only", false);
        verify_package(&root).unwrap();

        // Wrong CPU architecture rejected even with matching digest.
        save("aarch64-linux", 2, "dedicated-sandbox-only", false);
        assert!(verify_package(&root).is_err());

        // Unsupported ABI / scope / deployment_ready rejected.
        save("x86_64-linux", 3, "dedicated-sandbox-only", false);
        assert!(verify_package(&root).is_err());
        save("x86_64-linux", 2, "all-host", false);
        assert!(verify_package(&root).is_err());
        save("x86_64-linux", 2, "dedicated-sandbox-only", true);
        assert!(verify_package(&root).is_err());

        // Tampered BPF object fails digest check.
        save("x86_64-linux", 2, "dedicated-sandbox-only", false);
        let mut tampered = bpf_bytes.clone();
        tampered.extend_from_slice(b"wrong generation");
        fs::write(root.join("lib/veil-warden/veil-warden-ebpf"), &tampered).unwrap();
        assert!(verify_package(&root).is_err());

        let _ = fs::remove_dir_all(&root);
    }
}
