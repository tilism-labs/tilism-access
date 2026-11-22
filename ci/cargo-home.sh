#!/usr/bin/env bash
# Fails if a cargo config written by code in the offline build service reaches the services that have a network or can
# write the tree. `make decode-cargo-home` runs it on the host, against the compose project in $PROJECT.
#
# The plant is a build.rustc-wrapper in $CARGO_HOME/config.toml, the one place cargo reads a config from that code in the
# build service can write (the tree is read-only there). Cargo runs the wrapper for every command that asks rustc for its
# version, and that includes cargo fetch, cargo metadata (when it resolves dependencies) and cargo deny. So if
# CARGO_HOME ever sits in a volume that the other services mount, the wrapper runs in them, with a network or a writable
# tree, and this script reports it.
#
# This file is also the wrapper: cargo calls it with the path of rustc and its arguments. In the build service (no
# network, a read-only tree) it records the call and runs rustc. Anywhere else it says where it ran and fails, so cargo
# fails and so does the leg that ran it.
set -euo pipefail

ran=/cache/cargo/cargo-home-plant-ran
if [ $# -gt 0 ]; then
  ifaces=$(find /sys/class/net -mindepth 1 -maxdepth 1 -printf '%f,')
  if [ "$ifaces" = "lo," ] && [ ! -w /src ]; then
    echo "$*" >>"$ran"
    exec "$@"
  fi
  echo "PLANT-RAN: the planted rustc-wrapper ran with interfaces=$ifaces tree_writable=$([ -w /src ] && echo yes || echo no)" >&2
  exit 97
fi

cd "$(dirname "$0")/.."
: "${PROJECT:?PROJECT is the compose project name, as in the Makefile}"
log() { printf 'cargo-home.sh: %s\n' "$*" >&2; }
# CARGO_CACHE_RUSTC_INFO=0, because cargo otherwise reuses the `rustc -vV` answer it cached in the target directory and
# never calls the wrapper: a positive control that ran after `make decode` would then fail for no reason.
# BUILD is the Makefile's: `make t0` builds the images once before its parallel checks and passes it empty, so that the
# runs here don't export the image again beside them. Unset (a direct run), every run rebuilds a stale image.
# shellcheck disable=SC2086 # BUILD is a flag or nothing, so it must split
run() { HOST_UID=$(id -u) HOST_GID=$(id -g) docker compose -p "$PROJECT" -f ci/compose.yaml run ${BUILD---build} --rm -e CARGO_CACHE_RUSTC_INFO=0 "$@"; }
trap 'run build sh -c "rm -f \"\$CARGO_HOME/config.toml\" $ran"' EXIT
# A crate with no dependencies, so cargo metadata resolves (and asks rustc) without a registry. write mounts none.
probe='cd /tmp && cargo init -q --vcs none --name probe probe && cd probe && cargo metadata --offline --format-version 1 >/dev/null'

# The positive control runs every command the legs below run, in the same container as the plant, so a pass below
# can't mean that the command never asks for rustc.
log "plant a rustc-wrapper in CARGO_HOME from the build service, and check that cargo runs it there"
run build sh -c "rm -f $ran && mkdir -p \"\$CARGO_HOME\" \
  && printf '[build]\nrustc-wrapper = \"/src/ci/cargo-home.sh\"\n' >\"\$CARGO_HOME/config.toml\" \
  && (cd decode && cargo metadata --offline --locked --format-version 1 >/dev/null) && test -s $ran && : >$ran \
  && ($probe) && test -s $ran"

log "run cargo in the download, get and write services"
leg() { # leg SERVICE COMMAND
  run "$1" sh -c "$2" || { echo "cargo failed in the $1 service (a PLANT-RAN line above means the planted wrapper ran there)"; exit 1; }
}
leg download 'cd decode && cargo fetch --locked && cargo deny --locked check licenses'
leg get 'cd decode && cargo metadata --locked --format-version 1 >/dev/null'
leg write "$probe"
log "the planted rustc-wrapper ran only in the build service"
