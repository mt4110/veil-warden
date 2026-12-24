#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
cd "$(dirname "$0")/.."
cargo fmt --all -- --check
rustfmt --edition 2024 --check tools/host-cli/main.rs tools/warden-qa/main.rs
mkdir -p target/host-cli target/warden-qa
WARDEN_REPO="$PWD" WARDEN_NIX="$(command -v nix)" rustc --edition=2024 -D warnings \
  --test tools/host-cli/main.rs -o target/host-cli/tests
./target/host-cli/tests
rustc --edition=2024 -D warnings --test tools/warden-qa/main.rs -o target/warden-qa/tests
./target/warden-qa/tests
rustc --edition=2024 -D warnings -O tools/warden-qa/main.rs -o target/warden-qa/warden-qa
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
if [[ "$(uname -s)" == Darwin && "$(uname -m)" == arm64 ]]; then
  WARDEN_REPO="$PWD" WARDEN_NIX="$(command -v nix)" rustc --edition=2024 -D warnings \
    tools/host-cli/main.rs -o target/host-cli/veil-warden
  cargo build --locked -p veil-warden --bin veil-warden \
    --target aarch64-apple-darwin --target-dir "$PWD/target"
  cargo build --locked -p warden-vm-qa --bin warden-vm-qa \
    --target aarch64-apple-darwin --target-dir "$PWD/target"
  cp target/aarch64-apple-darwin/debug/veil-warden target/host-cli/veil-warden-preview
  ./target/aarch64-apple-darwin/debug/warden-vm-qa test-dry-run target/host-cli/veil-warden
  ./target/warden-qa/warden-qa test-diagnose target/host-cli/veil-warden-preview
fi
markdownlint-cli2
nixfmt --check flake.nix infra/nixos/vm.nix infra/nix/package.nix
shellcheck scripts/*.sh
nix flake check "path:$PWD" --no-build
