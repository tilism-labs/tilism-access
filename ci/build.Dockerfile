# The build image: every build, test and lint runs here, through ci/compose.yaml, on a developer machine and in CI.
FROM golang:1.27.4-trixie@sha256:b54b2639de8c1bfe538ec5ffc45f29b1932235ac5f6d63c059853646677112d9

COPY install-tools.sh /usr/local/lib/tilism/install-tools.sh
COPY lint/ /usr/local/lib/tilism/lint/
COPY proto/ /usr/local/lib/tilism/proto/
RUN /usr/local/lib/tilism/install-tools.sh /usr/local/lib/tilism/lint /usr/local/lib/tilism/proto

# GOPATH sits in the gocache volume because the container's root filesystem is read-only and the default /go is
# root's. Go keeps its checksum-database cache under GOPATH, and verifying any module download writes to it.
# The caches are named volumes seeded from these directories. They are world-writable with the sticky bit because
# compose runs as the caller's uid, which is not 1000 on every host (macOS starts at 501).
# Cargo's target directory sits in the cargo volume for the same reason, because the tree is mounted read-only and cargo
# writes its build output next to the manifest by default. Its registry cache is a volume of its own inside CARGO_HOME,
# which is a tmpfs per container (ci/compose.yaml says why), so the volume's seed directory is made here.
# Every uid from 500 to 2999 gets a passwd and group entry, because compose runs as the caller's uid and some tools
# refuse a uid with none: ssh-keygen -Y verify, which pkg/sshsig's tests run, stops with "No user exists for uid". The
# range covers macOS's first users (501) and Linux's (1000 and up, as on a CI host whose first account is not the
# runner).
RUN useradd --uid 1000 --no-create-home --home-dir /tmp build \
 && for id in $(seq 500 2999); do \
      getent group "$id" >/dev/null || echo "build$id:x:$id:" >>/etc/group; \
      getent passwd "$id" >/dev/null || echo "build$id:x:$id:$id::/tmp:/usr/sbin/nologin" >>/etc/passwd; \
    done \
 && mkdir -p /cache/gomod /cache/gocache /cache/cargo /cache/cargo-home/registry \
 && chmod 1777 /cache/gomod /cache/gocache /cache/cargo /cache/cargo-home/registry \
 && git config --system --add safe.directory /src

ENV GOTOOLCHAIN=local \
    GOMODCACHE=/cache/gomod \
    GOCACHE=/cache/gocache \
    GOPATH=/cache/gocache/gopath \
    GOLANGCI_LINT_CACHE=/cache/gocache/golangci-lint \
    CARGO_HOME=/cache/cargo-home \
    CARGO_TARGET_DIR=/cache/cargo/target \
    HOME=/tmp \
    TILISM_BUILD_IMAGE=1

USER 1000:1000
WORKDIR /src
