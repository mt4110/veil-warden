// SPDX-License-Identifier: MIT
fn main() {
    println!("cargo:rerun-if-env-changed=GITHUB_SHA");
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
