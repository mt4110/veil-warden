#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
umask 077
repo=$(cd "$(dirname "$0")/.." && pwd)
if [[ "$(uname -s)" != Darwin || "$(uname -m)" != arm64 ]]; then
  echo 'The host CLI requires an Apple Silicon Mac.' >&2
  exit 1
fi
nix_path=$(command -v nix)
bin="$HOME/.local/bin"
mkdir -p "$repo/target/host-cli" "$bin"
warden_version=$(awk -F'"' '/^version = / { print $2; exit }' "$repo/crates/veil-warden/Cargo.toml")
warden_git_sha=$(git -C "$repo" rev-parse --short HEAD 2>/dev/null || true)
export WARDEN_REPO="$repo" WARDEN_NIX="$nix_path" WARDEN_VERSION="$warden_version" WARDEN_GIT_SHA="$warden_git_sha"
nix --extra-experimental-features 'nix-command flakes' develop "path:$repo" --command \
  rustc --edition=2024 -D warnings -O "$repo/tools/host-cli/main.rs" -o "$repo/target/host-cli/veil-warden"
# This installer requires Apple Silicon macOS; override Cargo's configured target too.
nix --extra-experimental-features 'nix-command flakes' develop "path:$repo" --command \
  cargo build --locked -p veil-warden --bin veil-warden \
    --target aarch64-apple-darwin --target-dir "$repo/target"
cp "$repo/target/aarch64-apple-darwin/debug/veil-warden" "$repo/target/host-cli/veil-warden-preview"
# Preserve an existing installation before replacing it; no files are deleted.
if [[ -e "$bin/veil-warden" ]]; then
  cp -p "$bin/veil-warden" "$bin/veil-warden.backup-$(date +%Y%m%dT%H%M%S)-$$"
fi
if [[ -e "$bin/veil-warden-preview" ]]; then
  cp -p "$bin/veil-warden-preview" "$bin/veil-warden-preview.backup-$(date +%Y%m%dT%H%M%S)-$$"
fi
# Atomic sibling copy + rename avoids Apple Silicon Mach-O code-sign cache invalidation.
cp "$repo/target/host-cli/veil-warden-preview" "$bin/veil-warden-preview.tmp.$$"
mv -f "$bin/veil-warden-preview.tmp.$$" "$bin/veil-warden-preview"
cp "$repo/target/host-cli/veil-warden" "$bin/veil-warden.tmp.$$"
mv -f "$bin/veil-warden.tmp.$$" "$bin/veil-warden"
rc="${ZDOTDIR:-$HOME}/.zshrc"
# shellcheck disable=SC2016
line='export PATH="$HOME/.local/bin:$PATH" # veil-warden CLI'
if [[ ! -f "$rc" ]] || ! grep -Fqx "$line" "$rc"; then
  printf '\n%s\n' "$line" >> "$rc"
fi
printf 'Installed ~/.local/bin/veil-warden; PATH added to %s\n' "$rc"
printf 'Next: open a new terminal and run veil-warden (or: %s/veil-warden)\n' "$bin"
