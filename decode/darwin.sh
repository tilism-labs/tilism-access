#!/usr/bin/env bash
# Builds the static library that the Mac and iPhone apps link, for macOS (aarch64, x86_64), iOS device and iOS simulator,
# and writes the Swift bindings from the first of them, in 1 run: OUT_DIR/<target>/libtlmaccess_decode_ffi.a for each
# target, and the 3 files of the bindings in OUT_DIR/swift. The bindings come from a file that ships, never from a second
# build, and are the same whichever target they are read from: UniFFI reads the interface from metadata that no cfg in
# these crates changes. Only the staticlib is built: the apps link the archive, and a cdylib would need a linker setup
# per target that nothing uses.
# Runs on a Mac with rustup and the Xcode SDKs, which reads decode/rust-toolchain.toml for the compiler and every target,
# and needs no network once they are installed (and `cargo fetch --locked` has run for decode/ and decode/tools/bindgen/).
# The Rust version is the one in that file and nothing else.
# Usage: decode/darwin.sh OUT_DIR   (an absolute path, absent or empty)
set -euo pipefail

cd "$(dirname "$0")"
# shellcheck source=common.sh
. ./common.sh
out=${1:?usage: darwin.sh OUT_DIR}
require_absolute "$out"
require_empty_or_absent "$out"
[ "$(uname -s)" = Darwin ] || die "builds only on macOS, this is $(uname -s)"

# The iPhone app's deployment target. rustc reads this variable for the iOS targets only, so the macOS libraries are
# unchanged by it, and without it rustc would build for an iOS far older than the app's.
export IPHONEOS_DEPLOYMENT_TARGET=26.0

# The first target is the one the bindings are generated from.
targets="aarch64-apple-darwin x86_64-apple-darwin aarch64-apple-ios aarch64-apple-ios-sim"
first=
for triple in $targets; do
  log "cargo rustc --release --target ${triple} ($(rustc --version))"
  library=$(built_library a rustc --release --lib --target "$triple" --crate-type staticlib)
  mkdir -p "$out/$triple"
  cp "$library" "$out/$triple/"
  first=${first:-$library}
done
generate_swift "$first" "$out/swift"
