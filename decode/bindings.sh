#!/usr/bin/env bash
# Builds the library for this machine and writes the Swift bindings of tlmaccess-decode-ffi from that same file, for a
# Swift test that runs on this machine. OUT_DIR gets TlmaccessDecode.swift, TlmaccessDecodeFFI.h and
# TlmaccessDecodeFFI.modulemap, and a copy of the library they were generated from, so that the test links the file that
# the Swift describes and nothing else. The Mac app takes its bindings from darwin.sh, which generates them from the
# static libraries it ships.
# Usage: decode/bindings.sh OUT_DIR   (an absolute path, absent or empty)
# Works offline once `cargo fetch --locked` has run for decode/ and decode/tools/bindgen/.
set -euo pipefail

cd "$(dirname "$0")"
# shellcheck source=common.sh
. ./common.sh
out=${1:?usage: bindings.sh OUT_DIR}
require_absolute "$out"
require_empty_or_absent "$out"

case "$(uname -s)" in
  Darwin) extension=dylib ;;
  *) extension=so ;;
esac

log "build the library"
library=$(built_library "$extension" build)
generate_swift "$library" "$out"
cp "$library" "$out/"
