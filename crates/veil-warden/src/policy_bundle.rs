// SPDX-License-Identifier: MIT
//! Signed Policy Bundle v1 (`veil-os-defense-policy-v1`) parser, validator, and
//! cryptographic verifier delegating signature/epoch checks to `veil-presign`.

use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    fs::{DirBuilder, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};
use veil_warden_common::{POLICY_CAPACITY, RuleKey};

pub const POLICY_SCHEMA: &str = "veil-os-defense-policy-v1";
pub const POLICY_SCHEMA_VERSION: u64 = 1;
pub const MAX_BUNDLE_BYTES: usize = 64 * 1024;
const MAX_JSON_DEPTH: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Uint(u64),
    Str(String),
    Arr(Vec<JsonValue>),
    Obj(BTreeMap<String, JsonValue>),
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn parse_all(input: &'a str) -> Result<JsonValue, Box<dyn Error>> {
        if input.len() > MAX_BUNDLE_BYTES {
            return Err(
                format!("JSON input exceeds maximum size of {MAX_BUNDLE_BYTES} bytes").into(),
            );
        }
        let mut parser = Self {
            bytes: input.as_bytes(),
            pos: 0,
            depth: 0,
        };
        let value = parser.parse_value()?;
        parser.skip_ws();
        if parser.pos != parser.bytes.len() {
            return Err("trailing characters after JSON value".into());
        }
        Ok(value)
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\n' | b'\r')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn expect(&mut self, literal: &[u8]) -> Result<(), Box<dyn Error>> {
        if self.bytes.get(self.pos..self.pos + literal.len()) == Some(literal) {
            self.pos += literal.len();
            Ok(())
        } else {
            Err("unexpected JSON token".into())
        }
    }

    fn parse_value(&mut self) -> Result<JsonValue, Box<dyn Error>> {
        self.skip_ws();
        let b = self.peek().ok_or("unexpected end of JSON input")?;
        match b {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => Ok(JsonValue::Str(self.parse_string()?)),
            b't' => {
                self.expect(b"true")?;
                Ok(JsonValue::Bool(true))
            }
            b'f' => {
                self.expect(b"false")?;
                Ok(JsonValue::Bool(false))
            }
            b'n' => {
                self.expect(b"null")?;
                Ok(JsonValue::Null)
            }
            b'0'..=b'9' => self.parse_uint(),
            _ => Err(format!("unexpected JSON byte: 0x{b:02x}").into()),
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue, Box<dyn Error>> {
        if self.depth >= MAX_JSON_DEPTH {
            return Err(format!("JSON nesting depth exceeds maximum of {MAX_JSON_DEPTH}").into());
        }
        self.depth += 1;
        self.expect(b"{")?;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Obj(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err("expected string key in JSON object".into());
            }
            let key = self.parse_string()?;
            self.skip_ws();
            self.expect(b":")?;
            let value = self.parse_value()?;
            if map.contains_key(&key) {
                return Err(format!("duplicate JSON object key: {key}").into());
            }
            map.insert(key, value);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Obj(map));
                }
                _ => return Err("expected ',' or '}' in JSON object".into()),
            }
        }
    }

    fn parse_array(&mut self) -> Result<JsonValue, Box<dyn Error>> {
        if self.depth >= MAX_JSON_DEPTH {
            return Err(format!("JSON nesting depth exceeds maximum of {MAX_JSON_DEPTH}").into());
        }
        self.depth += 1;
        self.expect(b"[")?;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Arr(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Arr(items));
                }
                _ => return Err("expected ',' or ']' in JSON array".into()),
            }
        }
    }

    fn parse_uint(&mut self) -> Result<JsonValue, Box<dyn Error>> {
        let start = self.pos;
        if self.bytes[self.pos] == b'0' {
            self.pos += 1;
            if self.peek().is_some_and(|b| b.is_ascii_digit()) {
                return Err("leading zero is not allowed in JSON integer".into());
            }
        } else {
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err("floating-point numbers are not supported".into());
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])?;
        let value: u64 = slice.parse()?;
        Ok(JsonValue::Uint(value))
    }

    fn parse_hex4(&mut self) -> Result<u16, Box<dyn Error>> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or("truncated \\uXXXX escape in JSON string")?;
        let text = std::str::from_utf8(slice)?;
        if !slice.iter().all(u8::is_ascii_hexdigit) {
            return Err("invalid hex digit in \\uXXXX escape".into());
        }
        self.pos += 4;
        Ok(u16::from_str_radix(text, 16)?)
    }

    fn parse_string(&mut self) -> Result<String, Box<dyn Error>> {
        self.expect(b"\"")?;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = *self
                        .bytes
                        .get(self.pos)
                        .ok_or("unterminated escape sequence in JSON string")?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return Err("unpaired high surrogate in JSON string".into());
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err("invalid low surrogate in JSON string".into());
                                }
                                let combined = 0x10000
                                    + (u32::from(code - 0xD800) << 10)
                                    + u32::from(low - 0xDC00);
                                let ch = char::from_u32(combined)
                                    .ok_or("invalid surrogate pair codepoint")?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err("unpaired low surrogate in JSON string".into());
                            } else {
                                let ch = char::from_u32(u32::from(code))
                                    .ok_or("invalid unicode escape codepoint")?;
                                out.push(ch);
                            }
                        }
                        _ => return Err("unsupported escape sequence in JSON string".into()),
                    }
                }
                0x00..=0x1f => {
                    return Err("unescaped control character in JSON string".into());
                }
                _ => {
                    let start = self.pos - 1;
                    while self.pos < self.bytes.len()
                        && self.bytes[self.pos] != b'"'
                        && self.bytes[self.pos] != b'\\'
                        && self.bytes[self.pos] >= 0x20
                    {
                        self.pos += 1;
                    }
                    out.push_str(std::str::from_utf8(&self.bytes[start..self.pos])?);
                }
            }
        }
        Err("unterminated JSON string".into())
    }
}

pub fn parse_json(input: &str) -> Result<JsonValue, Box<dyn Error>> {
    JsonParser::parse_all(input)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TellEgressAllow {
    pub host: String,
    pub port: u16,
    pub direction: Option<String>,
    pub max_sent_bytes: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyBundle {
    pub schema: String,
    pub schema_version: u64,
    pub bundle_id: String,
    pub monotonic_epoch: u64,
    pub target_os: String,
    pub enforce: bool,
    pub cgroup_scope: String,
    pub deny_rules: Vec<RuleKey>,
    pub tell_egress_allow: Vec<TellEgressAllow>,
    pub lsm_hooks: Vec<String>,
    pub lan_lateral_guard: Option<crate::lan_lateral::LanLateralPolicy>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPolicyBundle {
    pub bundle: PolicyBundle,
    pub presign_signer_key_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyOptions {
    pub bundle: PathBuf,
    pub envelope: PathBuf,
    pub public_keys: Vec<PathBuf>,
    pub min_epoch: u64,
    pub presign_bin: PathBuf,
    pub now_unix: Option<u64>,
    pub allow_any_host: bool,
    pub json: bool,
}

fn require_str<'a>(
    obj: &'a BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<&'a str, Box<dyn Error>> {
    match obj.get(key) {
        Some(JsonValue::Str(s)) => Ok(s.as_str()),
        Some(_) => Err(format!("field '{key}' must be a string").into()),
        None => Err(format!("missing required field '{key}'").into()),
    }
}

fn require_uint(obj: &BTreeMap<String, JsonValue>, key: &str) -> Result<u64, Box<dyn Error>> {
    match obj.get(key) {
        Some(JsonValue::Uint(v)) => Ok(*v),
        Some(_) => Err(format!("field '{key}' must be an unsigned integer").into()),
        None => Err(format!("missing required field '{key}'").into()),
    }
}

fn require_bool(obj: &BTreeMap<String, JsonValue>, key: &str) -> Result<bool, Box<dyn Error>> {
    match obj.get(key) {
        Some(JsonValue::Bool(b)) => Ok(*b),
        Some(_) => Err(format!("field '{key}' must be a boolean").into()),
        None => Err(format!("missing required field '{key}'").into()),
    }
}

fn check_allowed_keys(
    obj: &BTreeMap<String, JsonValue>,
    allowed: &[&str],
    context: &str,
) -> Result<(), Box<dyn Error>> {
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unknown field '{key}' in {context}").into());
        }
    }
    Ok(())
}

fn validate_bundle_id(bundle_id: &str) -> Result<(), Box<dyn Error>> {
    if bundle_id.is_empty() || bundle_id.len() > 128 {
        return Err("bundle_id length must be 1..=128 ASCII characters".into());
    }
    if !bundle_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
    {
        return Err("bundle_id contains invalid characters (allowed: [A-Za-z0-9._:-])".into());
    }
    Ok(())
}

pub fn parse_and_validate_bundle(
    json_text: &str,
    min_epoch: u64,
    allow_any_host: bool,
) -> Result<PolicyBundle, Box<dyn Error>> {
    let root = parse_json(json_text)?;
    let JsonValue::Obj(obj) = root else {
        return Err("policy bundle root must be a JSON object".into());
    };
    check_allowed_keys(
        &obj,
        &[
            "schema",
            "schema_version",
            "bundle_id",
            "monotonic_epoch",
            "target_os",
            "enforce",
            "cgroup_scope",
            "deny_rules",
            "tell_egress_allow",
            "lsm_hooks",
            "lan_lateral_guard",
        ],
        "policy bundle",
    )?;

    let schema = require_str(&obj, "schema")?.to_owned();
    if schema != POLICY_SCHEMA {
        return Err(format!("unsupported policy bundle schema: {schema}").into());
    }

    let schema_version = require_uint(&obj, "schema_version")?;
    if schema_version != POLICY_SCHEMA_VERSION {
        return Err(format!("unsupported policy bundle schema_version: {schema_version}").into());
    }

    let bundle_id = require_str(&obj, "bundle_id")?.to_owned();
    validate_bundle_id(&bundle_id)?;

    let monotonic_epoch = require_uint(&obj, "monotonic_epoch")?;
    if monotonic_epoch < 1 {
        return Err("monotonic_epoch must be >= 1".into());
    }
    if monotonic_epoch < min_epoch {
        return Err(format!(
            "monotonic_epoch {monotonic_epoch} is below required min_epoch {min_epoch}"
        )
        .into());
    }

    let target_os = require_str(&obj, "target_os")?.to_owned();
    if !matches!(target_os.as_str(), "linux" | "any") {
        return Err("veil-warden policy bundle target_os must be linux or any".into());
    }

    let enforce = require_bool(&obj, "enforce")?;

    let cgroup_scope = match obj.get("cgroup_scope") {
        None => crate::scope::TEST_SCOPE.to_owned(),
        Some(JsonValue::Str(s)) => s.clone(),
        Some(_) => return Err("field 'cgroup_scope' must be a string".into()),
    };
    crate::scope::validate_scope(&cgroup_scope)?;
    if !allow_any_host && cgroup_scope != crate::scope::TEST_SCOPE {
        return Err(format!(
            "cgroup_scope must be {} unless --allow-any-host is set",
            crate::scope::TEST_SCOPE
        )
        .into());
    }

    let mut deny_rules = Vec::new();
    if let Some(raw_rules) = obj.get("deny_rules") {
        let JsonValue::Arr(items) = raw_rules else {
            return Err("field 'deny_rules' must be an array".into());
        };
        if items.len() > POLICY_CAPACITY as usize {
            return Err(format!("deny_rules exceeds maximum capacity of {POLICY_CAPACITY}").into());
        }
        let mut seen = BTreeSet::new();
        for item in items {
            let JsonValue::Obj(rule_obj) = item else {
                return Err("each deny_rules entry must be a JSON object".into());
            };
            check_allowed_keys(rule_obj, &["ip", "port", "protocol"], "deny_rules entry")?;
            let ip = require_str(rule_obj, "ip")?;
            let port_u64 = require_uint(rule_obj, "port")?;
            if !(1..=65535).contains(&port_u64) {
                return Err("deny_rules port must be in 1..=65535".into());
            }
            let port = port_u64 as u16;
            let protocol = require_str(rule_obj, "protocol")?;
            if !matches!(protocol, "tcp" | "udp") {
                return Err("deny_rules protocol must be tcp or udp".into());
            }
            let proto = crate::policy::parse_protocol(protocol)?;
            let key = crate::policy::key_with_protocol(ip, &port.to_string(), proto)?;
            if !seen.insert(key) {
                return Err(format!(
                    "duplicate deny_rules entry: {} ({protocol})",
                    crate::policy::destination(&key)
                )
                .into());
            }
            deny_rules.push(key);
        }
    }

    let mut tell_egress_allow = Vec::new();
    if let Some(raw_allow) = obj.get("tell_egress_allow") {
        let JsonValue::Arr(items) = raw_allow else {
            return Err("field 'tell_egress_allow' must be an array".into());
        };
        for item in items {
            let JsonValue::Obj(entry_obj) = item else {
                return Err("each tell_egress_allow entry must be a JSON object".into());
            };
            check_allowed_keys(
                entry_obj,
                &["host", "port", "direction", "max_sent_bytes"],
                "tell_egress_allow entry",
            )?;
            let host = require_str(entry_obj, "host")?;
            if host.is_empty()
                || host
                    .bytes()
                    .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
            {
                return Err("tell_egress_allow host must be a non-empty hostname".into());
            }
            let port_u64 = require_uint(entry_obj, "port")?;
            if !(1..=65535).contains(&port_u64) {
                return Err("tell_egress_allow port must be in 1..=65535".into());
            }
            let direction = match entry_obj.get("direction") {
                None => None,
                Some(JsonValue::Str(dir)) => {
                    if !matches!(dir.as_str(), "download" | "upload" | "bidirectional") {
                        return Err(
                            "tell_egress_allow direction must be download, upload, or bidirectional"
                                .into(),
                        );
                    }
                    Some(dir.clone())
                }
                Some(_) => {
                    return Err("tell_egress_allow direction must be a string".into());
                }
            };
            let max_sent_bytes = match entry_obj.get("max_sent_bytes") {
                None => None,
                Some(JsonValue::Uint(n)) => Some(*n),
                Some(_) => {
                    return Err(
                        "tell_egress_allow max_sent_bytes must be an unsigned integer".into(),
                    );
                }
            };
            tell_egress_allow.push(TellEgressAllow {
                host: host.to_owned(),
                port: port_u64 as u16,
                direction,
                max_sent_bytes,
            });
        }
    }

    let mut lsm_hooks = Vec::new();
    if let Some(raw_hooks) = obj.get("lsm_hooks") {
        let JsonValue::Arr(items) = raw_hooks else {
            return Err("field 'lsm_hooks' must be an array".into());
        };
        let mut seen_hooks = BTreeSet::new();
        for item in items {
            let JsonValue::Str(hook) = item else {
                return Err("each lsm_hooks entry must be a string".into());
            };
            if !matches!(
                hook.as_str(),
                "socket_sendmsg" | "ptrace_access_check" | "bprm_check_security"
            ) {
                return Err(format!("unsupported lsm_hooks entry: {hook}").into());
            }
            if !seen_hooks.insert(hook.clone()) {
                return Err(format!("duplicate lsm_hooks entry: {hook}").into());
            }
            lsm_hooks.push(hook.clone());
        }
    }

    let lan_lateral_guard = if let Some(raw_guard) = obj.get("lan_lateral_guard") {
        let JsonValue::Obj(guard_obj) = raw_guard else {
            return Err("field 'lan_lateral_guard' must be a JSON object".into());
        };
        check_allowed_keys(
            guard_obj,
            &["enabled", "ports", "allow_endpoints"],
            "lan_lateral_guard",
        )?;
        let enabled = require_bool(guard_obj, "enabled")?;
        let mut policy = if enabled {
            let mut p = crate::lan_lateral::LanLateralPolicy::default_hardened();
            p.enforce = enforce;
            p
        } else {
            crate::lan_lateral::LanLateralPolicy::disabled()
        };
        if let Some(raw_ports) = guard_obj.get("ports") {
            let JsonValue::Arr(items) = raw_ports else {
                return Err("lan_lateral_guard.ports must be an array".into());
            };
            let mut ports = Vec::with_capacity(items.len());
            for item in items {
                let JsonValue::Uint(v) = item else {
                    return Err("each lan_lateral_guard.ports entry must be an integer".into());
                };
                if !(1..=65535).contains(v) {
                    return Err("lan_lateral_guard port must be in 1..=65535".into());
                }
                ports.push(*v as u16);
            }
            policy.port_mask = crate::lan_lateral::ports_to_mask(&ports)?;
        }
        if let Some(raw_allow) = guard_obj.get("allow_endpoints") {
            let JsonValue::Arr(items) = raw_allow else {
                return Err("lan_lateral_guard.allow_endpoints must be an array".into());
            };
            for item in items {
                let JsonValue::Obj(ep_obj) = item else {
                    return Err(
                        "each lan_lateral_guard.allow_endpoints entry must be a JSON object".into(),
                    );
                };
                check_allowed_keys(
                    ep_obj,
                    &["ip", "port", "protocol"],
                    "lan_lateral_guard.allow_endpoints entry",
                )?;
                let ip = require_str(ep_obj, "ip")?;
                let port_u64 = require_uint(ep_obj, "port")?;
                if !(1..=65535).contains(&port_u64) {
                    return Err(
                        "lan_lateral_guard allow_endpoints port must be in 1..=65535".into(),
                    );
                }
                let protocol = require_str(ep_obj, "protocol")?;
                if !matches!(protocol, "tcp" | "udp") {
                    return Err(
                        "lan_lateral_guard allow_endpoints protocol must be tcp or udp".into(),
                    );
                }
                let proto = crate::policy::parse_protocol(protocol)?;
                let key = crate::policy::key_with_protocol(ip, &port_u64.to_string(), proto)?;
                policy.add_allowed_endpoint(key)?;
            }
        }
        Some(policy)
    } else {
        None
    };

    Ok(PolicyBundle {
        schema,
        schema_version,
        bundle_id,
        monotonic_epoch,
        target_os,
        enforce,
        cgroup_scope,
        deny_rules,
        tell_egress_allow,
        lsm_hooks,
        lan_lateral_guard,
    })
}

fn check_regular_bounded_file(path: &Path, label: &str) -> Result<(), Box<dyn Error>> {
    let file = crate::cli::open_regular_readonly(path, label)?;
    let meta = file.metadata()?;
    if meta.len() > MAX_BUNDLE_BYTES as u64 {
        return Err(format!(
            "{label} exceeds maximum size of {MAX_BUNDLE_BYTES} bytes: {}",
            path.display()
        )
        .into());
    }
    Ok(())
}

static SNAPSHOT_SEQ: AtomicU64 = AtomicU64::new(0);

struct SnapshotDir {
    dir: PathBuf,
}

impl Drop for SnapshotDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

struct BundleSnapshot {
    _dir: SnapshotDir,
    path: PathBuf,
}

impl BundleSnapshot {
    fn path(&self) -> &Path {
        &self.path
    }
}

fn write_private_bundle_snapshot(bytes: &[u8]) -> Result<BundleSnapshot, Box<dyn Error>> {
    let seq = SNAPSHOT_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "veil-warden-bundle-{}-{seq}-{nanos}",
        std::process::id()
    ));

    let mut builder = DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(&dir)?;
    let dir_guard = SnapshotDir { dir: dir.clone() };

    let path = dir.join("bundle-snapshot.json");
    let mut open_opts = OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(0o600);
    }
    let mut file = open_opts.open(&path)?;
    file.write_all(bytes)?;
    file.sync_all()?;

    Ok(BundleSnapshot {
        _dir: dir_guard,
        path,
    })
}

fn read_bounded_bytes(path: &Path, label: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    let file = crate::cli::open_regular_readonly(path, label)?;
    if file.metadata()?.len() > MAX_BUNDLE_BYTES as u64 {
        return Err(format!(
            "{label} exceeds maximum size of {MAX_BUNDLE_BYTES} bytes: {}",
            path.display()
        )
        .into());
    }
    let mut buf = Vec::new();
    file.take((MAX_BUNDLE_BYTES + 1) as u64)
        .read_to_end(&mut buf)?;
    if buf.len() > MAX_BUNDLE_BYTES {
        return Err(format!(
            "{label} exceeds maximum size of {MAX_BUNDLE_BYTES} bytes: {}",
            path.display()
        )
        .into());
    }
    Ok(buf)
}

pub fn verify_bundle(options: &VerifyOptions) -> Result<VerifiedPolicyBundle, Box<dyn Error>> {
    let bundle_bytes = read_bounded_bytes(&options.bundle, "bundle")?;
    let bundle_text = std::str::from_utf8(&bundle_bytes)?;
    check_regular_bounded_file(&options.envelope, "envelope")?;

    let bundle = parse_and_validate_bundle(bundle_text, options.min_epoch, options.allow_any_host)?;

    // Bind cryptographic verification to the exact immutable bytes already parsed
    // and validated in memory, eliminating TOCTOU against the original bundle path.
    let snapshot = write_private_bundle_snapshot(&bundle_bytes)?;

    let mut cmd = Command::new(&options.presign_bin);
    cmd.arg("verify")
        .arg("--envelope")
        .arg(&options.envelope)
        .arg("--subject")
        .arg(snapshot.path());
    for key in &options.public_keys {
        cmd.arg("--public-key").arg(key);
    }
    cmd.arg("--kind")
        .arg("policy")
        .arg("--require-layer")
        .arg("L2")
        .arg("--min-epoch")
        .arg(options.min_epoch.to_string());
    if let Some(ts) = options.now_unix {
        cmd.arg("--now-unix").arg(ts.to_string());
    }
    cmd.arg("--json");

    let output = cmd.output().map_err(|e| {
        format!(
            "failed to invoke presign verifier '{}': {e}",
            options.presign_bin.display()
        )
    })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let detail = stderr.trim();
        let code = output
            .status
            .code()
            .map_or_else(|| "terminated by signal".to_owned(), |c| c.to_string());
        return Err(if detail.is_empty() {
            format!("presign verification failed (exit {code})").into()
        } else {
            format!("presign verification failed (exit {code}): {detail}").into()
        });
    }

    if output.stdout.len() > MAX_BUNDLE_BYTES {
        return Err("presign verifier stdout exceeds size limit".into());
    }
    let stdout_text = std::str::from_utf8(&output.stdout)?;
    let parsed = parse_json(stdout_text)?;
    let JsonValue::Obj(resp) = parsed else {
        return Err("presign verifier output must be a JSON object".into());
    };

    let verified = require_bool(&resp, "verified")?;
    if !verified {
        return Err("presign verifier returned verified=false".into());
    }

    let presign_epoch = require_uint(&resp, "monotonic_epoch")?;
    if presign_epoch != bundle.monotonic_epoch {
        return Err(format!(
            "monotonic_epoch mismatch: envelope reports {presign_epoch}, bundle declares {}",
            bundle.monotonic_epoch
        )
        .into());
    }

    let presign_signer_key_id = require_str(&resp, "signer_key_id")?.to_owned();
    if presign_signer_key_id.is_empty() {
        return Err("presign verifier returned empty signer_key_id".into());
    }

    Ok(VerifiedPolicyBundle {
        bundle,
        presign_signer_key_id,
    })
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000c}' => out.push_str("\\f"),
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

pub fn format_verified_json(verified: &VerifiedPolicyBundle) -> String {
    let hooks: Vec<String> = verified
        .bundle
        .lsm_hooks
        .iter()
        .map(|h| json_escape(h))
        .collect();
    format!(
        "{{\"verified\":true,\"schema\":{},\"bundle_id\":{},\"monotonic_epoch\":{},\"enforce\":{},\"cgroup_scope\":{},\"deny_rule_count\":{},\"lsm_hooks\":[{}],\"presign_signer_key_id\":{}}}",
        json_escape(&verified.bundle.schema),
        json_escape(&verified.bundle.bundle_id),
        verified.bundle.monotonic_epoch,
        verified.bundle.enforce,
        json_escape(&verified.bundle.cgroup_scope),
        verified.bundle.deny_rules.len(),
        hooks.join(","),
        json_escape(&verified.presign_signer_key_id),
    )
}

pub fn format_verified_text(verified: &VerifiedPolicyBundle) -> String {
    let hooks = if verified.bundle.lsm_hooks.is_empty() {
        "none".to_owned()
    } else {
        verified.bundle.lsm_hooks.join(",")
    };
    format!(
        "verified=true schema={} bundle_id={} monotonic_epoch={} enforce={} cgroup_scope={} deny_rule_count={} lsm_hooks={} presign_signer_key_id={}",
        verified.bundle.schema,
        verified.bundle.bundle_id,
        verified.bundle.monotonic_epoch,
        verified.bundle.enforce,
        verified.bundle.cgroup_scope,
        verified.bundle.deny_rules.len(),
        hooks,
        verified.presign_signer_key_id,
    )
}

fn usage() -> &'static str {
    "usage: veil-warden policy-bundle verify --bundle PATH --envelope PATH --public-key PATH [--public-key PATH ...] [--min-epoch N] [--presign-bin BIN] [--now-unix TS] [--allow-any-host] [--json]"
}

pub fn parse_verify_args(args: &[String]) -> Result<Option<VerifyOptions>, Box<dyn Error>> {
    let mut iter = args.iter();
    let Some(sub) = iter.next() else {
        return Err(usage().into());
    };
    if matches!(sub.as_str(), "--help" | "-h") {
        println!("{}", usage());
        return Ok(None);
    }
    if sub != "verify" {
        return Err(usage().into());
    }

    let mut bundle: Option<PathBuf> = None;
    let mut envelope: Option<PathBuf> = None;
    let mut public_keys: Vec<PathBuf> = Vec::new();
    let mut min_epoch: Option<u64> = None;
    let mut presign_bin: Option<PathBuf> = None;
    let mut now_unix: Option<u64> = None;
    let mut allow_any_host = false;
    let mut json = false;

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--help" | "-h" => {
                println!("{}", usage());
                return Ok(None);
            }
            "--bundle" if bundle.is_none() => {
                bundle = Some(PathBuf::from(iter.next().ok_or("missing --bundle path")?));
            }
            "--envelope" if envelope.is_none() => {
                envelope = Some(PathBuf::from(iter.next().ok_or("missing --envelope path")?));
            }
            "--public-key" => {
                public_keys.push(PathBuf::from(
                    iter.next().ok_or("missing --public-key path")?,
                ));
            }
            "--min-epoch" if min_epoch.is_none() => {
                let raw = iter.next().ok_or("missing --min-epoch value")?;
                min_epoch = Some(raw.parse::<u64>()?);
            }
            "--presign-bin" if presign_bin.is_none() => {
                presign_bin = Some(PathBuf::from(
                    iter.next().ok_or("missing --presign-bin value")?,
                ));
            }
            "--now-unix" if now_unix.is_none() => {
                let raw = iter.next().ok_or("missing --now-unix value")?;
                now_unix = Some(raw.parse::<u64>()?);
            }
            "--allow-any-host" => allow_any_host = true,
            "--json" => json = true,
            other => return Err(format!("unknown or duplicate argument: {other}").into()),
        }
    }

    let bundle = bundle.ok_or("missing required --bundle PATH")?;
    let envelope = envelope.ok_or("missing required --envelope PATH")?;
    if public_keys.is_empty() {
        return Err("at least one --public-key PATH is required".into());
    }

    Ok(Some(VerifyOptions {
        bundle,
        envelope,
        public_keys,
        min_epoch: min_epoch.unwrap_or(1),
        presign_bin: presign_bin.unwrap_or_else(|| PathBuf::from("veil-presign")),
        now_unix,
        allow_any_host,
        json,
    }))
}

pub fn run(args: &[String]) -> Result<(), Box<dyn Error>> {
    let Some(options) = parse_verify_args(args)? else {
        return Ok(());
    };
    let verified = verify_bundle(&options)?;
    if options.json {
        println!("{}", format_verified_json(&verified));
    } else {
        println!("{}", format_verified_text(&verified));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(label: &str) -> PathBuf {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "veil-warden-policy-bundle-{label}-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn valid_shared_bundle_json() -> &'static str {
        r#"{
  "schema": "veil-os-defense-policy-v1",
  "schema_version": 1,
  "bundle_id": "prod-agent-egress-2026-12",
  "monotonic_epoch": 7,
  "target_os": "linux",
  "enforce": true,
  "cgroup_scope": "/warden.slice/warden-test.slice",
  "deny_rules": [
    { "ip": "169.254.169.254", "port": 80, "protocol": "tcp" },
    { "ip": "8.8.8.8", "port": 53, "protocol": "udp" }
  ],
  "tell_egress_allow": [
    { "host": "api.github.com", "port": 443, "direction": "bidirectional", "max_sent_bytes": 1048576 }
  ],
  "lsm_hooks": ["socket_sendmsg", "ptrace_access_check"]
}"#
    }

    #[cfg(unix)]
    fn write_mock_presign(dir: &Path, name: &str, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    #[test]
    fn nc_c4_1_rejects_unknown_fields_and_duplicate_json_keys() {
        // Unknown top-level field
        let unknown_top = r#"{
            "schema": "veil-os-defense-policy-v1",
            "schema_version": 1,
            "bundle_id": "b1",
            "monotonic_epoch": 1,
            "target_os": "linux",
            "enforce": true,
            "unexpected": 42
        }"#;
        assert!(parse_and_validate_bundle(unknown_top, 1, false).is_err());

        // Unknown nested field in deny_rules
        let unknown_rule = r#"{
            "schema": "veil-os-defense-policy-v1",
            "schema_version": 1,
            "bundle_id": "b1",
            "monotonic_epoch": 1,
            "target_os": "linux",
            "enforce": true,
            "deny_rules": [{ "ip": "127.0.0.1", "port": 443, "protocol": "tcp", "extra": true }]
        }"#;
        assert!(parse_and_validate_bundle(unknown_rule, 1, false).is_err());

        // Unknown nested field in tell_egress_allow
        let unknown_tell = r#"{
            "schema": "veil-os-defense-policy-v1",
            "schema_version": 1,
            "bundle_id": "b1",
            "monotonic_epoch": 1,
            "target_os": "linux",
            "enforce": true,
            "tell_egress_allow": [{ "host": "api.github.com", "port": 443, "unknown": 1 }]
        }"#;
        assert!(parse_and_validate_bundle(unknown_tell, 1, false).is_err());

        // Duplicate JSON key
        let dup_key = r#"{
            "schema": "veil-os-defense-policy-v1",
            "schema_version": 1,
            "bundle_id": "b1",
            "monotonic_epoch": 1,
            "monotonic_epoch": 2,
            "target_os": "linux",
            "enforce": true
        }"#;
        assert!(parse_and_validate_bundle(dup_key, 1, false).is_err());
    }

    #[test]
    fn nc_c4_2_rejects_excess_duplicate_or_invalid_deny_rules() {
        // > 16 deny rules
        let mut rules = Vec::new();
        for i in 1..=17 {
            rules.push(format!(
                "{{\"ip\":\"10.0.0.{i}\",\"port\":443,\"protocol\":\"tcp\"}}"
            ));
        }
        let too_many = format!(
            r#"{{
                "schema": "veil-os-defense-policy-v1",
                "schema_version": 1,
                "bundle_id": "b1",
                "monotonic_epoch": 1,
                "target_os": "linux",
                "enforce": true,
                "deny_rules": [{}]
            }}"#,
            rules.join(",")
        );
        assert!(parse_and_validate_bundle(&too_many, 1, false).is_err());

        // Duplicate deny rule (including IPv4-mapped IPv6 equivalence)
        let dup_rule = r#"{
            "schema": "veil-os-defense-policy-v1",
            "schema_version": 1,
            "bundle_id": "b1",
            "monotonic_epoch": 1,
            "target_os": "linux",
            "enforce": true,
            "deny_rules": [
                { "ip": "127.0.0.1", "port": 443, "protocol": "tcp" },
                { "ip": "::ffff:127.0.0.1", "port": 443, "protocol": "tcp" }
            ]
        }"#;
        assert!(parse_and_validate_bundle(dup_rule, 1, false).is_err());

        // Port 0, invalid IP, invalid protocol
        for bad_rule in [
            r#"{"ip":"127.0.0.1","port":0,"protocol":"tcp"}"#,
            r#"{"ip":"not-an-ip","port":443,"protocol":"tcp"}"#,
            r#"{"ip":"127.0.0.1","port":443,"protocol":"icmp"}"#,
            r#"{"ip":"127.0.0.1","port":65536,"protocol":"tcp"}"#,
        ] {
            let doc = format!(
                r#"{{
                    "schema": "veil-os-defense-policy-v1",
                    "schema_version": 1,
                    "bundle_id": "b1",
                    "monotonic_epoch": 1,
                    "target_os": "linux",
                    "enforce": true,
                    "deny_rules": [{bad_rule}]
                }}"#
            );
            assert!(
                parse_and_validate_bundle(&doc, 1, false).is_err(),
                "should reject: {bad_rule}"
            );
        }
    }

    #[test]
    fn nc_c4_3_rejects_unsafe_or_non_test_cgroup_scope_without_opt_in() {
        for scope in [
            "/",
            "/system.slice",
            "/system.slice/ssh.service",
            "/system.slice/app.service",
        ] {
            let doc = format!(
                r#"{{
                    "schema": "veil-os-defense-policy-v1",
                    "schema_version": 1,
                    "bundle_id": "b1",
                    "monotonic_epoch": 1,
                    "target_os": "linux",
                    "enforce": true,
                    "cgroup_scope": "{scope}"
                }}"#
            );
            assert!(
                parse_and_validate_bundle(&doc, 1, false).is_err(),
                "should reject scope without --allow-any-host: {scope}"
            );
        }

        // Non-test valid service scope is allowed only when allow_any_host is true
        let custom_service = r#"{
            "schema": "veil-os-defense-policy-v1",
            "schema_version": 1,
            "bundle_id": "b1",
            "monotonic_epoch": 1,
            "target_os": "any",
            "enforce": false,
            "cgroup_scope": "/system.slice/app.service"
        }"#;
        let parsed = parse_and_validate_bundle(custom_service, 1, true).unwrap();
        assert_eq!(parsed.cgroup_scope, "/system.slice/app.service");

        // Unsafe scopes remain rejected even with allow_any_host = true
        for unsafe_scope in ["/", "/system.slice", "/system.slice/ssh.service"] {
            let doc = format!(
                r#"{{
                    "schema": "veil-os-defense-policy-v1",
                    "schema_version": 1,
                    "bundle_id": "b1",
                    "monotonic_epoch": 1,
                    "target_os": "linux",
                    "enforce": true,
                    "cgroup_scope": "{unsafe_scope}"
                }}"#
            );
            assert!(parse_and_validate_bundle(&doc, 1, true).is_err());
        }

        // macos target_os is rejected for veil-warden
        let macos_doc = r#"{
            "schema": "veil-os-defense-policy-v1",
            "schema_version": 1,
            "bundle_id": "b1",
            "monotonic_epoch": 1,
            "target_os": "macos",
            "enforce": true
        }"#;
        let err = parse_and_validate_bundle(macos_doc, 1, false).unwrap_err();
        assert!(
            err.to_string()
                .contains("veil-warden policy bundle target_os must be linux or any")
        );
    }

    #[cfg(unix)]
    #[test]
    fn nc_c4_4_rejects_epoch_rollback_and_envelope_bundle_desync() {
        // Bundle monotonic_epoch < min_epoch
        assert!(parse_and_validate_bundle(valid_shared_bundle_json(), 8, false).is_err());

        // Presign verifier returns different monotonic_epoch than bundle
        let dir = temp_dir("nc-c4-4");
        let bundle = dir.join("bundle.json");
        let envelope = dir.join("bundle.presign.json");
        let pubkey = dir.join("pub.key");
        std::fs::write(&bundle, valid_shared_bundle_json()).unwrap();
        std::fs::write(&envelope, "{}").unwrap();
        std::fs::write(&pubkey, "pub").unwrap();

        let mock = write_mock_presign(
            &dir,
            "mock-presign-desync",
            r#"printf '{"verified":true,"monotonic_epoch":99,"signer_key_id":"key-1"}\n'"#,
        );
        let opts = VerifyOptions {
            bundle,
            envelope,
            public_keys: vec![pubkey],
            min_epoch: 7,
            presign_bin: mock,
            now_unix: Some(1_700_000_000),
            allow_any_host: false,
            json: true,
        };
        let err = verify_bundle(&opts).unwrap_err();
        assert!(err.to_string().contains("monotonic_epoch mismatch"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn nc_c4_5_rejects_symlinks_and_oversized_bundle() {
        let dir = temp_dir("nc-c4-5");
        let real_bundle = dir.join("real-bundle.json");
        let real_env = dir.join("real-env.json");
        let pubkey = dir.join("pub.key");
        std::fs::write(&real_bundle, valid_shared_bundle_json()).unwrap();
        std::fs::write(&real_env, "{}").unwrap();
        std::fs::write(&pubkey, "pub").unwrap();

        let sym_bundle = dir.join("sym-bundle.json");
        let sym_env = dir.join("sym-env.json");
        std::os::unix::fs::symlink(&real_bundle, &sym_bundle).unwrap();
        std::os::unix::fs::symlink(&real_env, &sym_env).unwrap();

        let mock = write_mock_presign(
            &dir,
            "mock-presign-ok",
            r#"printf '{"verified":true,"monotonic_epoch":7,"signer_key_id":"key-1"}\n'"#,
        );

        // Symlinked bundle rejected
        let opts_sym_bundle = VerifyOptions {
            bundle: sym_bundle,
            envelope: real_env.clone(),
            public_keys: vec![pubkey.clone()],
            min_epoch: 1,
            presign_bin: mock.clone(),
            now_unix: None,
            allow_any_host: false,
            json: false,
        };
        assert!(verify_bundle(&opts_sym_bundle).is_err());

        // Symlinked envelope rejected
        let opts_sym_env = VerifyOptions {
            bundle: real_bundle.clone(),
            envelope: sym_env,
            public_keys: vec![pubkey.clone()],
            min_epoch: 1,
            presign_bin: mock.clone(),
            now_unix: None,
            allow_any_host: false,
            json: false,
        };
        assert!(verify_bundle(&opts_sym_env).is_err());

        // Oversized (> 64 KiB) bundle rejected
        let huge_bundle = dir.join("huge-bundle.json");
        let padding = " ".repeat(MAX_BUNDLE_BYTES + 1);
        std::fs::write(&huge_bundle, padding).unwrap();
        let opts_huge = VerifyOptions {
            bundle: huge_bundle,
            envelope: real_env,
            public_keys: vec![pubkey],
            min_epoch: 1,
            presign_bin: mock,
            now_unix: None,
            allow_any_host: false,
            json: false,
        };
        assert!(verify_bundle(&opts_huge).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn nc_c4_6_rejects_presign_nonzero_exit_and_verified_false() {
        let dir = temp_dir("nc-c4-6");
        let bundle = dir.join("bundle.json");
        let envelope = dir.join("env.json");
        let pubkey = dir.join("pub.key");
        std::fs::write(&bundle, valid_shared_bundle_json()).unwrap();
        std::fs::write(&envelope, "{}").unwrap();
        std::fs::write(&pubkey, "pub").unwrap();

        let mock_fail = write_mock_presign(
            &dir,
            "mock-presign-fail",
            r#"echo "signature mismatch" >&2; exit 2"#,
        );
        let opts_fail = VerifyOptions {
            bundle: bundle.clone(),
            envelope: envelope.clone(),
            public_keys: vec![pubkey.clone()],
            min_epoch: 1,
            presign_bin: mock_fail,
            now_unix: None,
            allow_any_host: false,
            json: false,
        };
        assert!(verify_bundle(&opts_fail).is_err());

        let mock_false = write_mock_presign(
            &dir,
            "mock-presign-false",
            r#"printf '{"verified":false,"monotonic_epoch":7,"signer_key_id":"key-1"}\n'"#,
        );
        let opts_false = VerifyOptions {
            bundle,
            envelope,
            public_keys: vec![pubkey],
            min_epoch: 1,
            presign_bin: mock_false,
            now_unix: None,
            allow_any_host: false,
            json: false,
        };
        assert!(verify_bundle(&opts_false).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn positive_end_to_end_verifies_shared_bundle_and_outputs_json() {
        let dir = temp_dir("e2e-ok");
        let bundle = dir.join("bundle.json");
        let envelope = dir.join("bundle.presign.json");
        let pubkey1 = dir.join("key1.pub");
        let pubkey2 = dir.join("key2.pub");
        let args_log = dir.join("presign-args.txt");
        std::fs::write(&bundle, valid_shared_bundle_json()).unwrap();
        std::fs::write(&envelope, r#"{"schema":"veil-presign-v1"}"#).unwrap();
        std::fs::write(&pubkey1, "pk1").unwrap();
        std::fs::write(&pubkey2, "pk2").unwrap();

        let mock = write_mock_presign(
            &dir,
            "mock-presign-ok",
            &format!(
                r#"printf '%s\n' "$@" > "{}"
printf '{{"verified":true,"monotonic_epoch":7,"signer_key_id":"ed25519:prod-signer-01"}}\n'"#,
                args_log.display()
            ),
        );

        let cli_args: Vec<String> = [
            "verify",
            "--bundle",
            bundle.to_str().unwrap(),
            "--envelope",
            envelope.to_str().unwrap(),
            "--public-key",
            pubkey1.to_str().unwrap(),
            "--public-key",
            pubkey2.to_str().unwrap(),
            "--min-epoch",
            "7",
            "--presign-bin",
            mock.to_str().unwrap(),
            "--now-unix",
            "1735344000",
            "--json",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();

        let opts = parse_verify_args(&cli_args).unwrap().unwrap();
        let verified = verify_bundle(&opts).unwrap();

        // Check exact RuleKey list
        let expected_rules = vec![
            crate::policy::key_with_protocol("169.254.169.254", "80", veil_warden_common::TCP)
                .unwrap(),
            crate::policy::key_with_protocol("8.8.8.8", "53", veil_warden_common::UDP).unwrap(),
        ];
        assert_eq!(verified.bundle.deny_rules, expected_rules);
        assert_eq!(verified.bundle.tell_egress_allow.len(), 1);
        assert_eq!(verified.bundle.tell_egress_allow[0].host, "api.github.com");
        assert_eq!(verified.bundle.tell_egress_allow[0].port, 443);
        assert_eq!(
            verified.bundle.lsm_hooks,
            vec!["socket_sendmsg", "ptrace_access_check"]
        );
        assert_eq!(verified.presign_signer_key_id, "ed25519:prod-signer-01");

        // Verify exact presign CLI arguments passed (with immutable snapshot as --subject)
        let recorded = std::fs::read_to_string(&args_log).unwrap();
        let recorded_lines: Vec<&str> = recorded.lines().collect();
        assert_eq!(recorded_lines.len(), 18);
        assert_eq!(recorded_lines[0], "verify");
        assert_eq!(recorded_lines[1], "--envelope");
        assert_eq!(recorded_lines[2], envelope.to_str().unwrap());
        assert_eq!(recorded_lines[3], "--subject");
        let subject_path = Path::new(recorded_lines[4]);
        assert_ne!(subject_path, bundle.as_path());
        assert_eq!(
            subject_path.file_name().and_then(|s| s.to_str()),
            Some("bundle-snapshot.json")
        );
        assert!(!subject_path.exists(), "snapshot file must be cleaned up");
        assert_eq!(
            &recorded_lines[5..],
            &[
                "--public-key",
                pubkey1.to_str().unwrap(),
                "--public-key",
                pubkey2.to_str().unwrap(),
                "--kind",
                "policy",
                "--require-layer",
                "L2",
                "--min-epoch",
                "7",
                "--now-unix",
                "1735344000",
                "--json",
            ]
        );

        // Verify JSON output round-trips cleanly via our strict JSON parser
        let json_out = format_verified_json(&verified);
        let parsed = parse_json(&json_out).unwrap();
        let JsonValue::Obj(obj) = parsed else {
            panic!("expected JSON object");
        };
        assert_eq!(obj.get("verified"), Some(&JsonValue::Bool(true)));
        assert_eq!(
            obj.get("schema"),
            Some(&JsonValue::Str(POLICY_SCHEMA.to_owned()))
        );
        assert_eq!(
            obj.get("bundle_id"),
            Some(&JsonValue::Str("prod-agent-egress-2026-12".to_owned()))
        );
        assert_eq!(obj.get("monotonic_epoch"), Some(&JsonValue::Uint(7)));
        assert_eq!(obj.get("enforce"), Some(&JsonValue::Bool(true)));
        assert_eq!(
            obj.get("cgroup_scope"),
            Some(&JsonValue::Str(crate::scope::TEST_SCOPE.to_owned()))
        );
        assert_eq!(obj.get("deny_rule_count"), Some(&JsonValue::Uint(2)));
        assert_eq!(
            obj.get("lsm_hooks"),
            Some(&JsonValue::Arr(vec![
                JsonValue::Str("socket_sendmsg".to_owned()),
                JsonValue::Str("ptrace_access_check".to_owned()),
            ]))
        );
        assert_eq!(
            obj.get("presign_signer_key_id"),
            Some(&JsonValue::Str("ed25519:prod-signer-01".to_owned()))
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn json_parser_handles_unicode_escapes_and_enforces_depth_limit() {
        let parsed = parse_json(r#"{"a":"\u0041\uD83D\uDE00","b":null,"c":0}"#).unwrap();
        let JsonValue::Obj(map) = parsed else {
            panic!("expected object");
        };
        assert_eq!(map.get("a"), Some(&JsonValue::Str("A\u{1F600}".to_owned())));
        assert_eq!(map.get("b"), Some(&JsonValue::Null));
        assert_eq!(map.get("c"), Some(&JsonValue::Uint(0)));

        // Lone surrogate rejected
        assert!(parse_json(r#""\uD800""#).is_err());
        assert!(parse_json(r#""\uDC00""#).is_err());

        // Nesting depth > 16 rejected
        let too_deep = format!("{}{}", "[".repeat(17), "]".repeat(17));
        assert!(parse_json(&too_deep).is_err());
        let max_ok = format!("{}{}", "[".repeat(16), "]".repeat(16));
        assert!(parse_json(&max_ok).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn toctou_snapshot_passes_immutable_validated_bytes_to_presign() {
        let dir = temp_dir("toctou-snapshot");
        let bundle = dir.join("bundle.json");
        let envelope = dir.join("bundle.presign.json");
        let pubkey = dir.join("pub.key");
        let captured_subject = dir.join("captured-subject.json");
        let captured_path = dir.join("captured-path.txt");

        let expected_bytes = valid_shared_bundle_json();
        std::fs::write(&bundle, expected_bytes).unwrap();
        std::fs::write(&envelope, r#"{"schema":"veil-presign-v1"}"#).unwrap();
        std::fs::write(&pubkey, "pk").unwrap();

        let mock = write_mock_presign(
            &dir,
            "mock-presign-capture",
            &format!(
                r#"subject=""
while [ "$#" -gt 0 ]; do
  if [ "$1" = "--subject" ]; then
    subject="$2"
    shift 2
    continue
  fi
  shift
done
printf '%s' "$subject" > "{}"
cp "$subject" "{}"
printf '{{"verified":true,"monotonic_epoch":7,"signer_key_id":"ed25519:snap-key"}}\n'"#,
                captured_path.display(),
                captured_subject.display(),
            ),
        );

        let opts = VerifyOptions {
            bundle: bundle.clone(),
            envelope,
            public_keys: vec![pubkey],
            min_epoch: 7,
            presign_bin: mock,
            now_unix: None,
            allow_any_host: false,
            json: false,
        };
        verify_bundle(&opts).unwrap();

        let passed_path = PathBuf::from(std::fs::read_to_string(&captured_path).unwrap());
        assert_ne!(
            passed_path, bundle,
            "presign must not verify the original mutable bundle path"
        );
        assert_eq!(
            passed_path.file_name().and_then(|s| s.to_str()),
            Some("bundle-snapshot.json")
        );
        assert!(
            !passed_path.exists(),
            "private snapshot file must be cleaned up on return"
        );
        assert!(
            !passed_path.parent().unwrap().exists(),
            "private snapshot directory must be cleaned up on return"
        );
        let observed_bytes = std::fs::read_to_string(&captured_subject).unwrap();
        assert_eq!(
            observed_bytes, expected_bytes,
            "snapshot contents must match the exact validated bytes"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_declarative_lan_lateral_guard_policy_bundle_and_rejects_invalid() {
        let valid = r#"{
            "schema": "veil-os-defense-policy-v1",
            "schema_version": 1,
            "bundle_id": "lan-lateral-hardened-v1",
            "monotonic_epoch": 3,
            "target_os": "linux",
            "enforce": true,
            "lan_lateral_guard": {
                "enabled": true,
                "ports": [22, 445, 2049, 6443],
                "allow_endpoints": [
                    { "ip": "10.0.0.1", "port": 6443, "protocol": "tcp" },
                    { "ip": "fd00::1", "port": 22, "protocol": "tcp" }
                ]
            }
        }"#;
        let bundle = parse_and_validate_bundle(valid, 1, false).unwrap();
        let guard = bundle.lan_lateral_guard.unwrap();
        assert!(guard.enabled);
        assert!(guard.enforce);
        assert_eq!(guard.allowed_endpoints.len(), 2);
        assert_eq!(
            guard
                .evaluate("10.0.0.1".parse().unwrap(), 6443, veil_warden_common::TCP)
                .action,
            crate::lan_lateral::LanLateralAction::Allow
        );
        assert_eq!(
            guard
                .evaluate("10.0.0.2".parse().unwrap(), 6443, veil_warden_common::TCP)
                .action,
            crate::lan_lateral::LanLateralAction::Deny
        );

        // Reject unsupported management port or duplicate mapped IPv4 allow endpoint
        let bad_port = r#"{
            "schema": "veil-os-defense-policy-v1",
            "schema_version": 1,
            "bundle_id": "lan-bad",
            "monotonic_epoch": 1,
            "target_os": "linux",
            "enforce": true,
            "lan_lateral_guard": { "enabled": true, "ports": [22, 80] }
        }"#;
        assert!(parse_and_validate_bundle(bad_port, 1, false).is_err());

        let dup_allow = r#"{
            "schema": "veil-os-defense-policy-v1",
            "schema_version": 1,
            "bundle_id": "lan-dup",
            "monotonic_epoch": 1,
            "target_os": "linux",
            "enforce": true,
            "lan_lateral_guard": {
                "enabled": true,
                "allow_endpoints": [
                    { "ip": "10.0.0.1", "port": 6443, "protocol": "tcp" },
                    { "ip": "::ffff:10.0.0.1", "port": 6443, "protocol": "tcp" }
                ]
            }
        }"#;
        assert!(parse_and_validate_bundle(dup_allow, 1, false).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn read_bounded_bytes_rejects_fifo_without_blocking() {
        let dir =
            std::env::temp_dir().join(format!("veil-warden-bundle-fifo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fifo = dir.join("bundle.fifo");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        assert!(read_bounded_bytes(&fifo, "bundle").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
