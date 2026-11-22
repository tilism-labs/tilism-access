# Shared by bindings.sh, darwin.sh and swift-test.sh, which source it from decode/ so that each rule has 1 owner. It
# defines functions and runs nothing, so it is not executable.

script=${0##*/}
# Cargo's target directory: $CARGO_TARGET_DIR (the build image sets it, because its tree is read-only) or decode/target.
target=${CARGO_TARGET_DIR:-$PWD/target}

log() { printf '%s: %s\n' "$script" "$*" >&2; }
die() { log "$*"; exit 1; }

# The scripts run from decode/, so a relative directory would be taken from there and not from where the caller stands.
require_absolute() {
  case $1 in
    /*) ;;
    *) die "$1 is not an absolute path" ;;
  esac
}

# A file from an earlier run, under a name that uniffi.toml no longer gives, would be taken for fresh output. A directory
# that cannot be listed is refused, not taken for an empty one.
require_empty_or_absent() {
  [ -e "$1" ] || return 0
  local listing
  listing=$(ls -A "$1") || die "cannot list $1"
  [ -z "$listing" ] || die "$1 is not empty; remove it first"
}

# Runs `cargo ARGS` for the FFI crate and prints the path of the library with extension $1 that cargo reports it wrote.
# The path comes from cargo's own report, so a `build.target-dir`, a CARGO_BUILD_TARGET, or an older build left in
# decode/target cannot put another file under the name that the bindings are generated from.
built_library() {
  local extension=$1 messages paths
  shift
  messages=$(cargo "$@" --locked --package tlmaccess-decode-ffi --target-dir "$target" \
    --message-format=json-render-diagnostics) || return 1
  paths=$(printf '%s\n' "$messages" | grep '"reason":"compiler-artifact"' | grep '"name":"tlmaccess_decode_ffi"' \
    | grep -o "\"[^\"]*\\.${extension}\"" | tr -d '"') || true
  [ -n "$paths" ] && [ "$(printf '%s\n' "$paths" | wc -l)" -eq 1 ] && [ -f "$paths" ] \
    || die "cargo did not report exactly 1 .${extension} file for tlmaccess-decode-ffi"
  printf '%s\n' "$paths"
}

# Writes the Swift of the library at $1 into the directory $2, in UniFFI's library mode: the generator reads the
# interface from the metadata inside that file, so the Swift cannot drift from the code that was compiled. UniFFI's
# checksums name a record but not its fields, so only this keeps a reordered field from being read wrongly.
# The generator and the scaffolding in the library must be the same UniFFI release.
generate_swift() {
  local lib_version tool_version
  lib_version=$(uniffi_version Cargo.lock)
  tool_version=$(uniffi_version tools/bindgen/Cargo.lock)
  [ -n "$lib_version" ] && [ "$lib_version" = "$tool_version" ] \
    || die "uniffi is '${lib_version}' in Cargo.lock and '${tool_version}' in tools/bindgen/Cargo.lock"
  log "generate the Swift for UniFFI ${lib_version} from $1"
  # The generator finds the library's uniffi.toml, which names the Swift module, by running `cargo metadata` in this
  # directory, so it has to run from here.
  cargo run --locked --quiet --manifest-path tools/bindgen/Cargo.toml --target-dir "$target/bindgen" -- \
    generate --library "$1" --language swift --out-dir "$2" --no-format
}

uniffi_version() {
  awk '$1 == "name" && $3 == "\"uniffi\"" {found = 1; next} found && $1 == "version" {gsub(/"/, "", $3); print $3; exit}' "$1"
}
