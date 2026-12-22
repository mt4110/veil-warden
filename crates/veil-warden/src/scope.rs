// SPDX-License-Identifier: MIT
//! Shared cgroup scope and sandbox-host checks used by preflight and runtime.
use std::path::{Path, PathBuf};

pub const TEST_SCOPE: &str = "/warden.slice/warden-test.slice";
pub const SANDBOX_HOSTNAME: &str = "veil-warden-sandbox";
pub const CGROUP_ROOT: &str = "/sys/fs/cgroup";

pub fn validate_scope(scope: &str) -> Result<(), &'static str> {
    if !scope.starts_with('/') || scope.len() > 1024 || scope.ends_with('/') {
        return Err("invalid cgroup path / cgroupパスが不正です");
    }
    let components: Vec<_> = scope[1..].split('/').collect();
    if components.iter().any(|c| {
        c.is_empty()
            || *c == "."
            || *c == ".."
            || !c
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.@:-".contains(&b))
    }) {
        return Err("unsupported cgroup path / 未対応のcgroupパスです");
    }
    let leaf = components.last().ok_or("empty scope")?;
    if !leaf.ends_with(".service") && scope != TEST_SCOPE {
        return Err(
            "select one service, not a parent slice / 親sliceではなく1サービスを指定してください",
        );
    }
    if components.iter().any(|c| {
        matches!(*c, "ssh.service" | "sshd.service" | "init.scope")
            || c.starts_with("veil-warden")
            || c.starts_with("ssh@")
            || c.starts_with("sshd@")
    }) {
        return Err("management/self scope is excluded / 管理経路・自身は対象外です");
    }
    Ok(())
}

pub fn host_allowed(hostname: Option<&str>, allow_any_host: bool) -> bool {
    allow_any_host || hostname.map(str::trim) == Some(SANDBOX_HOSTNAME)
}

pub fn cgroup_path(scope: &str) -> PathBuf {
    Path::new(CGROUP_ROOT).join(scope.trim_start_matches('/'))
}

pub fn non_symlink_directory(mount: &Path, scope: &str) -> bool {
    if validate_scope(scope).is_err() {
        return false;
    }
    let mut path = mount.to_path_buf();
    if !std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir() && !m.is_symlink()) {
        return false;
    }
    for part in scope.trim_start_matches('/').split('/') {
        path.push(part);
        if !std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir() && !m.is_symlink()) {
            return false;
        }
    }
    true
}

pub fn matches_cgroup_membership(bytes: &[u8], scope: &str) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let expected = format!("0::{scope}");
    text.lines().any(|line| {
        line.strip_prefix(&expected)
            .is_some_and(|tail| tail.is_empty() || tail.starts_with('/'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_guard_defaults_to_sandbox_only() {
        assert!(host_allowed(Some("veil-warden-sandbox\n"), false));
        assert!(!host_allowed(Some("home-server\n"), false));
        assert!(!host_allowed(None, false));
        assert!(host_allowed(Some("home-server\n"), true));
        assert!(host_allowed(None, true));
    }

    #[test]
    fn membership_requires_exact_or_child_boundary() {
        assert!(matches_cgroup_membership(
            b"0::/system.slice/app.service\n",
            "/system.slice/app.service"
        ));
        assert!(matches_cgroup_membership(
            b"0::/system.slice/app.service/worker\n",
            "/system.slice/app.service"
        ));
        assert!(!matches_cgroup_membership(
            b"0::/system.slice/app.service-evil/x\n",
            "/system.slice/app.service"
        ));
        assert!(!matches_cgroup_membership(
            b"0::/system.slice/sshd.service\n",
            "/system.slice/app.service"
        ));
    }

    #[test]
    fn cgroup_path_stays_under_sys_fs_cgroup() {
        assert_eq!(
            cgroup_path("/system.slice/app.service"),
            PathBuf::from("/sys/fs/cgroup/system.slice/app.service")
        );
    }
}
