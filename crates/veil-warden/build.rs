// SPDX-License-Identifier: MIT
fn git_path(target: &str) -> Option<std::path::PathBuf> {
    let output = std::process::Command::new("git")
        .args(["rev-parse", "--git-path", target])
        .output()
        .ok()
        .filter(|o| o.status.success())?;
    let path_str = String::from_utf8(output.stdout).ok()?;
    let trimmed = path_str.trim();
    if trimmed.is_empty() {
        return None;
    }
    let path = std::path::PathBuf::from(trimmed);
    if path.is_absolute() {
        Some(path)
    } else {
        std::env::current_dir().ok().map(|cwd| cwd.join(path))
    }
}

fn emit_git_rerun_hints() {
    let Some(head_path) = git_path("HEAD") else {
        return;
    };
    if head_path.exists() {
        println!("cargo:rerun-if-changed={}", head_path.display());
    }
    if let Some(ref_name) = std::fs::read_to_string(&head_path)
        .ok()
        .and_then(|s| s.trim().strip_prefix("ref:").map(|r| r.trim().to_string()))
        .filter(|r| !r.is_empty())
    {
        if let Some(ref_path) = git_path(&ref_name).filter(|p| p.exists()) {
            println!("cargo:rerun-if-changed={}", ref_path.display());
        }
        if let Some(packed_refs) = git_path("packed-refs").filter(|p| p.exists()) {
            println!("cargo:rerun-if-changed={}", packed_refs.display());
        }
    }
}

fn main() {
    println!("cargo:rerun-if-env-changed=GITHUB_SHA");
    emit_git_rerun_hints();
    if let Some(sha) = std::env::var("GITHUB_SHA")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        let short: String = sha.chars().take(7).collect();
        println!("cargo:rustc-env=VEIL_GIT_SHA={short}");
        return;
    }
    let sha = std::process::Command::new("git")
        .args(["rev-parse", "--short=7", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string());
    println!("cargo:rustc-env=VEIL_GIT_SHA={sha}");
}
