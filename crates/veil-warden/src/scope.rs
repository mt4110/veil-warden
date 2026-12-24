// SPDX-License-Identifier: MIT
//! Shared cgroup scope and sandbox-host checks used by preflight and runtime.
use std::path::{Path, PathBuf};

pub const TEST_SCOPE: &str = "/warden.slice/warden-test.slice";
pub const SANDBOX_HOSTNAME: &str = "veil-warden-sandbox";
pub const CGROUP_ROOT: &str = "/sys/fs/cgroup";
pub const BPFFS_ROOT: &str = "/sys/fs/bpf";

pub fn validate_pin_dir(path: &Path) -> Result<(), &'static str> {
    let Some(s) = path.to_str() else {
        return Err("pin-dir must be valid UTF-8");
    };
    let Some(rest) = s.strip_prefix(BPFFS_ROOT) else {
        return Err("pin-dir must be a non-root path under /sys/fs/bpf/");
    };
    let Some(rel) = rest.strip_prefix('/') else {
        return Err("pin-dir must be a non-root path under /sys/fs/bpf/");
    };
    if s.len() > 256 || s.ends_with('/') {
        return Err("pin-dir must be a non-root path under /sys/fs/bpf/");
    }
    if rel.is_empty()
        || rel.split('/').any(|c| {
            c.is_empty()
                || c == "."
                || c == ".."
                || !c
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        })
    {
        return Err("pin-dir contains invalid path segment");
    }
    Ok(())
}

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

#[cfg(target_os = "linux")]
pub fn open_dir_chain(mount: &Path, scope: &str) -> std::io::Result<std::fs::File> {
    use rustix::fs::{Mode, OFlags, open, openat};
    use std::io;
    validate_scope(scope).map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut dir = open(mount, flags, Mode::empty())
        .map_err(|e| io::Error::from_raw_os_error(e.raw_os_error()))?;
    for part in scope.trim_start_matches('/').split('/') {
        dir = openat(&dir, part, flags, Mode::empty())
            .map_err(|e| io::Error::from_raw_os_error(e.raw_os_error()))?;
    }
    Ok(dir.into())
}

#[cfg(target_os = "linux")]
pub fn open_cgroup_dir(scope: &str) -> std::io::Result<std::fs::File> {
    open_dir_chain(Path::new(CGROUP_ROOT), scope)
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

    #[test]
    fn pin_dir_stays_under_sys_fs_bpf() {
        assert!(validate_pin_dir(Path::new("/sys/fs/bpf/veil-warden-test")).is_ok());
        assert!(validate_pin_dir(Path::new("/sys/fs/bpf/arena/run-1")).is_ok());
        for bad in [
            "/sys/fs/bpf",
            "/sys/fs/bpf/",
            "/tmp/veil-warden",
            "/sys/fs/bpf/../etc",
            "/sys/fs/bpf/veil-warden/",
            "/sys/fs/bpf/bad space",
        ] {
            assert!(validate_pin_dir(Path::new(bad)).is_err(), "{bad}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn open_dir_chain_rejects_symlinks_and_opens_nested_service() {
        let base = std::env::temp_dir().join(format!(
            "warden-scope-openat-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let real = base.join("system.slice").join("app.service");
        std::fs::create_dir_all(&real).unwrap();
        assert!(open_dir_chain(&base, "/system.slice/app.service").is_ok());

        let link = base.join("system.slice").join("link.service");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let err = open_dir_chain(&base, "/system.slice/link.service").unwrap_err();
        assert!(err.raw_os_error().is_some());

        let root_link = base.join("symlink-mount");
        std::os::unix::fs::symlink(&base, &root_link).unwrap();
        assert!(open_dir_chain(&root_link, "/system.slice/app.service").is_err());

        assert!(open_dir_chain(&base, "/system.slice").is_err());
    }
}
