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

lint_dir=${1:-$(cd "$(dirname "$0")" && pwd)/lint}
proto_dir=${2:-$(cd "$(dirname "$0")" && pwd)/proto}
log() { printf 'install-tools: %s\n' "$*" >&2; }

# ssh-keygen and sshd are test oracles (ssh-keygen -Y verify, sshd -t), so their exact build matters. So does sudo, which
# the integration-root tests read as the oracle for what a sudoers rule grants (`sudo -l -U`).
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

go clean -cache -modcache
log "installed: $(golangci-lint version 2>/dev/null), buf $(buf --version), $(protoc-gen-go --version), $(protoc-gen-connect-go --version), govulncheck ${GOVULNCHECK_VERSION}, $(ssh -V 2>&1)"
