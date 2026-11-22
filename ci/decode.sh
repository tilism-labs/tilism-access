#!/usr/bin/env bash
# Checks the Rust workspace in decode/ without a network: the toolchain is the pinned one, then formatting, clippy and the
# tests run on the crates that `make download` cached. `cargo deny` needs its advisory database, so `make decode` runs
# it in the download service after this.
# Runs in the build image, where the tree is read-only and cargo's target directory is in the cargo volume.
set -euo pipefail

cd "$(dirname "$0")/../decode"
log() { printf 'decode.sh: %s\n' "$*" >&2; }

# The image has no rustup, so rust-toolchain.toml is not what selects the compiler. This is what keeps the two in step.
want=$(sed -n 's/^channel = "\(.*\)"$/\1/p' rust-toolchain.toml)
have=$(rustc --version | cut -d' ' -f2)
[ -n "$want" ] && [ "$want" = "$have" ] || { log "rust-toolchain.toml pins '${want}' and the image has rustc '${have}'; change both together"; exit 1; }

log "cargo fmt --check"
cargo fmt --check
(cd tools/bindgen && cargo fmt --check)
log "cargo clippy"
cargo clippy --locked --all-targets -- -D warnings
(cd tools/bindgen && cargo clippy --locked --all-targets -- -D warnings)
log "cargo test"
cargo test --locked
