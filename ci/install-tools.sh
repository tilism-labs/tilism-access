#!/usr/bin/env bash
# Installs the pinned build tools into /usr/local/bin of the build image (ci/build.Dockerfile). CI builds the same
# image, so local and CI tools are identical, and each pin below is reproducible on any build date:
#   - OpenSSH, sudo and the amd64 cross compiler come from a fixed snapshot.debian.org timestamp, and their versions are
#     asserted after install.
#   - golangci-lint (with nilaway linked in) is built from ci/lint, whose go.sum pins every source line.
#   - buf, protoc-gen-go and protoc-gen-connect-go are built from ci/proto/buf and ci/proto/plugins, whose go.sum pins every
#     source line. They are 2 modules because buf requires a newer protobuf-go than the one pkg/proto's runtime pins, and the
#     plugin must match the runtime.
#   - govulncheck is installed by version through the Go checksum database.
#   - The Rust toolchain (rustc, cargo, clippy, rustfmt) is the official installer for one version, and cargo-deny is its
#     release binary. Both are checked against a sha256 written in this file, for each architecture the image builds on, and
#     the Rust installer also against its signature from the Rust release key. The Rust version is the one in
#     decode/rust-toolchain.toml, which ci/decode.sh asserts.
# Moving any of these is a deliberate edit to this file, ci/lint/go.mod, ci/proto/buf/go.mod or ci/proto/plugins/go.mod.
# Runs as root; needs network.
# Usage: install-tools.sh [path to ci/lint [path to ci/proto]]   (default to the lint/ and proto/ directories next to this script)
set -euo pipefail

DEBIAN_SNAPSHOT=20261115T000000Z
OPENSSH_VERSION=1:10.0p1-7+deb13u4
SUDO_VERSION=1.9.16p2-3+deb13u2
GOVULNCHECK_VERSION=v1.9.0
# Both versions are the ones the snapshot above holds for trixie, on amd64 and arm64.
CROSS_GCC_PKG=gcc-x86-64-linux-gnu
CROSS_GCC_VERSION=4:14.2.0-1
CROSS_LIBC_PKG=libc6-dev-amd64-cross
CROSS_LIBC_VERSION=2.41-11cross1
# The sha256 of each download is the one that static.rust-lang.org lists in the installer's .sha256 file and that the
# cargo-deny release lists beside its binary, and each was recomputed from the downloaded file.
# Each Rust installer is also checked against its .asc, which has to be signed by the key with this fingerprint (the
# Rust release key, as rust-lang.org lists it). The sha256 above only catches a change after it was pinned.
RUST_KEY_FPR=108F66205EAEB0AAA8DD5E1C85AB96E6FA1BE5FE
RUST_VERSION=1.100.0
RUST_SHA256_AMD64=5fb0a7fff979867975f375e23687d265254ffc4129325351bb611c209519cd0b
RUST_SHA256_ARM64=95dabd6b3a6c7114646e067a36f512cbbf03eb09bec8b0dbef454aa2c721c364
CARGO_DENY_VERSION=0.21.0
CARGO_DENY_SHA256_AMD64=a2170b854ff697e79e39c4c538981c9c1bdd803addbae6719a4cb66b4585a903
CARGO_DENY_SHA256_ARM64=47cc5d88d43cd568028080fece02d729f56f0ff8e6c168563ce6589e3c0f4738

lint_dir=${1:-$(cd "$(dirname "$0")" && pwd)/lint}
proto_dir=${2:-$(cd "$(dirname "$0")" && pwd)/proto}
log() { printf 'install-tools: %s\n' "$*" >&2; }

# fetch_pinned URL SHA256 FILE downloads URL to FILE and stops unless FILE has that sha256.
fetch_pinned() {
  curl -fsSL --retry 3 -o "$3" "$1"
  printf '%s  %s\n' "$2" "$3" | sha256sum -c --quiet - || { log "$1 does not match its pinned sha256"; exit 1; }
}

# ssh-keygen and sshd are test oracles (ssh-keygen -Y verify, sshd -t), so their exact build matters. So does sudo, which
# the T2 tests read as the oracle for what a sudoers rule grants (`sudo -l -U`).
log "apt: OpenSSH ${OPENSSH_VERSION} and sudo ${SUDO_VERSION} from snapshot ${DEBIAN_SNAPSHOT}"
rm -f /etc/apt/sources.list.d/debian.sources /etc/apt/sources.list
cat > /etc/apt/sources.list.d/snapshot.sources <<SRC
Types: deb
URIs: https://snapshot.debian.org/archive/debian/${DEBIAN_SNAPSHOT}/
Suites: trixie trixie-updates
Components: main
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg

Types: deb
URIs: https://snapshot.debian.org/archive/debian-security/${DEBIAN_SNAPSHOT}/
Suites: trixie-security
Components: main
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg
SRC
# A snapshot's Release files expire; the pinned timestamp is the freshness decision.
apt-get -o Acquire::Check-Valid-Until=false -o Acquire::Retries=3 update -qq
# The amd64 cross compiler and its libc headers are for `make cross`'s cgo step, which targets linux/amd64. On an arm64
# build host the image's own gcc rejects -m64, so the Makefile points CC at x86_64-linux-gnu-gcc there. The headers are a
# Recommends of the compiler, so --no-install-recommends needs them named. Both are installed on every host so that the
# image is the same everywhere.
log "apt: ${CROSS_GCC_PKG} ${CROSS_GCC_VERSION} and ${CROSS_LIBC_PKG} ${CROSS_LIBC_VERSION}"
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
  "openssh-client=${OPENSSH_VERSION}" "openssh-server=${OPENSSH_VERSION}" "sudo=${SUDO_VERSION}" \
  "${CROSS_GCC_PKG}=${CROSS_GCC_VERSION}" "${CROSS_LIBC_PKG}=${CROSS_LIBC_VERSION}" >/dev/null
rm -rf /var/lib/apt/lists/*
for pv in "openssh-client ${OPENSSH_VERSION}" "openssh-server ${OPENSSH_VERSION}" "sudo ${SUDO_VERSION}" \
  "${CROSS_GCC_PKG} ${CROSS_GCC_VERSION}" "${CROSS_LIBC_PKG} ${CROSS_LIBC_VERSION}"; do
  p=${pv% *}; want=${pv#* }
  got=$(dpkg-query -W -f='${Version}' "$p")
  [ "$got" = "$want" ] || { log "$p is $got, want $want"; exit 1; }
done

log "golangci-lint with nilaway, from ${lint_dir}"
(cd "$lint_dir" && GOFLAGS=-mod=readonly go build -trimpath -o /usr/local/bin/golangci-lint .)

log "buf and the protoc plugins, from ${proto_dir}"
(cd "$proto_dir/buf" && GOFLAGS=-mod=readonly go build -trimpath -o /usr/local/bin/ github.com/bufbuild/buf/cmd/buf)
(cd "$proto_dir/plugins" && GOFLAGS=-mod=readonly go build -trimpath -o /usr/local/bin/ \
  google.golang.org/protobuf/cmd/protoc-gen-go connectrpc.com/connect/v2/cmd/protoc-gen-connect-go)

log "govulncheck ${GOVULNCHECK_VERSION}"
GOBIN=/usr/local/bin go install "golang.org/x/vuln/cmd/govulncheck@${GOVULNCHECK_VERSION}"

case "$(dpkg --print-architecture)" in
  amd64) rust_triple=x86_64-unknown-linux-gnu;  rust_sha256=$RUST_SHA256_AMD64; deny_triple=x86_64-unknown-linux-musl;  deny_sha256=$CARGO_DENY_SHA256_AMD64 ;;
  arm64) rust_triple=aarch64-unknown-linux-gnu; rust_sha256=$RUST_SHA256_ARM64; deny_triple=aarch64-unknown-linux-musl; deny_sha256=$CARGO_DENY_SHA256_ARM64 ;;
  *) log "no Rust or cargo-deny pin for $(dpkg --print-architecture)"; exit 1 ;;
esac
download_dir=$(mktemp -d)
trap 'rm -rf "$download_dir"' EXIT

# The combined installer holds the docs, rust-analyzer and LLVM tools too, so only what decode/ builds and checks with
# is installed from it.
log "Rust ${RUST_VERSION} (${rust_triple}): rustc, cargo, clippy and rustfmt"
rust_dir=rust-${RUST_VERSION}-${rust_triple}
fetch_pinned "https://static.rust-lang.org/dist/${rust_dir}.tar.gz" "$rust_sha256" "$download_dir/rust.tar.gz"
# The key file comes from the same server, so what is trusted is its fingerprint: gpg reports the primary key of a good
# signature as the last field of VALIDSIG, and a key file for another key can't produce that fingerprint.
curl -fsSL --retry 3 -o "$download_dir/rust.tar.gz.asc" "https://static.rust-lang.org/dist/${rust_dir}.tar.gz.asc"
curl -fsSL --retry 3 -o "$download_dir/rust-key.asc" https://static.rust-lang.org/rust-key.gpg.ascii
export GNUPGHOME=$download_dir/gnupg
install -d -m 0700 "$GNUPGHOME"
gpg --batch --quiet --import "$download_dir/rust-key.asc"
signer=$(gpg --batch --status-fd 1 --verify "$download_dir/rust.tar.gz.asc" "$download_dir/rust.tar.gz" 2>/dev/null | awk '$2 == "VALIDSIG" {print $NF}') || true
[ "$signer" = "$RUST_KEY_FPR" ] || { log "${rust_dir}.tar.gz is not signed by key ${RUST_KEY_FPR}, but by '${signer}'"; exit 1; }
tar -xzf "$download_dir/rust.tar.gz" -C "$download_dir"
"$download_dir/$rust_dir/install.sh" --prefix=/usr/local --disable-ldconfig \
  --components="rustc,cargo,rust-std-${rust_triple},clippy-preview,rustfmt-preview" >/dev/null
[ "$(rustc --version | cut -d' ' -f2)" = "$RUST_VERSION" ] || { log "rustc is $(rustc --version), want ${RUST_VERSION}"; exit 1; }

log "cargo-deny ${CARGO_DENY_VERSION} (${deny_triple})"
deny_dir=cargo-deny-${CARGO_DENY_VERSION}-${deny_triple}
fetch_pinned "https://github.com/EmbarkStudios/cargo-deny/releases/download/${CARGO_DENY_VERSION}/${deny_dir}.tar.gz" \
  "$deny_sha256" "$download_dir/cargo-deny.tar.gz"
tar -xzf "$download_dir/cargo-deny.tar.gz" -C "$download_dir"
install -m 0755 "$download_dir/$deny_dir/cargo-deny" /usr/local/bin/cargo-deny
[ "$(cargo-deny --version | cut -d' ' -f2)" = "$CARGO_DENY_VERSION" ] || { log "cargo-deny is $(cargo-deny --version), want ${CARGO_DENY_VERSION}"; exit 1; }

go clean -cache -modcache
log "installed: $(golangci-lint version 2>/dev/null), buf $(buf --version), $(protoc-gen-go --version), $(protoc-gen-connect-go --version), govulncheck ${GOVULNCHECK_VERSION}, $(rustc --version), $(cargo-deny --version), $(ssh -V 2>&1)"
