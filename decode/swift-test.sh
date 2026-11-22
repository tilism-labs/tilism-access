#!/usr/bin/env bash
# Compiles decode/swift-tests against the generated Swift bindings and the library in the same directory, and runs it.
# Runs in the swift service (ci/compose.yaml), where the tree and the cargo volume are read-only, so everything it writes
# is in /tmp. `decode/bindings.sh` wrote the bindings and the library they were generated from, so the test crosses the
# real boundary: Swift types, the C ABI and the Rust decoder.
# Usage: decode/swift-test.sh BINDINGS_DIR   (an absolute path, the OUT_DIR that bindings.sh wrote)
set -euo pipefail

cd "$(dirname "$0")"
# shellcheck source=common.sh
. ./common.sh
bindings=${1:?usage: swift-test.sh BINDINGS_DIR}
require_absolute "$bindings"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Swift must not be able to make a `Decoded` or a `ToSign` out of values of its own. As objects they get no memberwise
# initializer, and the only initializers UniFFI writes for a class are the 2 for its own handle and for a fake with no
# Rust object behind it (and the empty one of the fake's marker type). Any other `init` in either class is an exported
# constructor, and a `struct` would be a record. UniFFI cannot make the class `final` or drop those 2, so Swift can
# still subclass one: the app's adapter must copy a `Decoded` into types of its own before anything signs.
swift_file=$bindings/TlmaccessDecode.swift
[ "$(grep -cE '^open class (Decoded|ToSign):' "$swift_file")" = 2 ] || die "Decoded and ToSign are not both classes in $swift_file"
extra_inits=$(awk '
  /^open class (Decoded|ToSign):/ { inside = 1 }
  inside && /[[:space:]]init\(/ && !/init\(unsafeFromHandle|init\(noHandle|init\(\) \{\}/ { print }
  inside && /^}/ { inside = 0 }
' "$swift_file")
[ -z "$extra_inits" ] || die "Decoded or ToSign has an initializer of its own: $extra_inits"

log "$(swiftc --version 2>&1 | head -1)"
swiftc -module-cache-path "$work/modules" \
  -Xcc "-fmodule-map-file=$bindings/TlmaccessDecodeFFI.modulemap" -I "$bindings" \
  -L "$bindings" -ltlmaccess_decode_ffi -Xlinker -rpath -Xlinker "$bindings" \
  "$bindings/TlmaccessDecode.swift" swift-tests/main.swift -o "$work/decode-tests"
"$work/decode-tests"
