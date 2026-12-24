#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
state="${WARDEN_STATE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/veil-warden-m0}"
if [[ "$(uname -s)" != Darwin || "$(uname -m)" != arm64 ]]; then
  echo "This bootstrap helper requires an Apple Silicon Mac." >&2
  exit 1
fi
umask 077
mkdir -p "$state/bootstrap" "$state/private" "$state/public-keys"
if [[ ! -e "$state/private/operator" ]]; then
  ssh-keygen -q -t ed25519 -N '' -C 'veil-warden-local-vm' -f "$state/private/operator"
fi
cp "$state/private/operator.pub" "$state/public-keys/operator.pub"
cp "$state/private/operator.pub" "$state/public-keys/builder_ed25519.pub"
qa_bin="$state/bootstrap/warden-qa-$$"
cleanup_qa() { rm -f "$qa_bin"; }
trap cleanup_qa EXIT
nix --extra-experimental-features 'nix-command flakes' develop "path:$repo" --command \
  rustc --edition=2024 -D warnings -O "$repo/tools/warden-qa/main.rs" -o "$qa_bin"
ref="github:NixOS/nixpkgs/$(jq -r '.nodes.nixpkgs.locked.rev' "$repo/flake.lock")"
# Download the unmodified cached bootstrap closure; skip its sudo installer.
nix build "$ref#darwin.linux-builder.run-builder" --no-link > "$state/bootstrap/build.log" 2>&1
vm=$(nix eval "$ref#darwin.linux-builder.nixosConfig.system.build.vm" --raw)
source=$(nix flake metadata "$ref" --json | jq -r '.path')
awk '{ print "[127.0.0.1]:32222 " $1 " " $2 }' \
  "$source/nixos/modules/profiles/keys/ssh_host_ed25519_key.pub" > "$state/bootstrap/known_hosts"
"$qa_bin" patch-bootstrap "$vm/bin/run-nixos-vm" "$state/bootstrap/run-vm" "$repo/config/sandbox.toml"
"$qa_bin" validate-public-keys "$state/public-keys"
KEYS="$(nix-store --add "$state/public-keys")"
export KEYS
TMPDIR="$state/bootstrap/runtime-$(date +%Y%m%dT%H%M%S)"
export TMPDIR
mkdir -p "$TMPDIR"
export USE_TMPDIR=1
export NIX_DISK_IMAGE="$state/bootstrap/root-32g.qcow2"
export QEMU_NET_OPTS=""
export SHARED_DIR="$TMPDIR/xchg"
NIX_SSL_CERT_FILE="$(nix build "$ref#cacert" --no-link --print-out-paths)/etc/ssl/certs/ca-bundle.crt"
export NIX_SSL_CERT_FILE
exec "$state/bootstrap/run-vm"
