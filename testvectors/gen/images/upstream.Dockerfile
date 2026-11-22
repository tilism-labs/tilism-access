# OpenSSH 10.6p2, the latest upstream release, built from its portable tarball. The SHA-256 below was checked against the
# value in the release announcement (https://www.openssh.com/txt/release-10.6p2, which prints it in base64) and the
# tarball's detached signature was checked against the release key 7168B983815A5EEF59A4ADFD2A3F414E736060BA that
# openssh.com/portable.html publishes. Moving to another release is a new pin, checked the same way. Only ssh and
# ssh-keygen are built. The toolchain and the libraries come from a fixed snapshot.debian.org timestamp.
FROM debian:13@sha256:9c6e381421d0f48d1b8133e573f33c185ee16cbf505eda9c4a8a4791b25ea8a6 AS build
ARG OPENSSH=openssh-10.6p2
ARG OPENSSH_SHA256=9ae44872090cf2f06b3cf9ff147e7f16f309671340763ed2f99248398ae29d5b
RUN set -eu; \
    rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*; \
    echo "deb http://snapshot.debian.org/archive/debian/20261115T000000Z/ trixie main" > /etc/apt/sources.list; \
    echo "deb http://snapshot.debian.org/archive/debian-security/20261115T000000Z/ trixie-security main" >> /etc/apt/sources.list; \
    apt-get -o Acquire::Check-Valid-Until=false update -qq; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends build-essential libssl-dev zlib1g-dev ca-certificates curl >/dev/null
WORKDIR /build
RUN set -eu; \
    curl -fsSL -o "$OPENSSH.tar.gz" "https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/$OPENSSH.tar.gz"; \
    echo "$OPENSSH_SHA256  $OPENSSH.tar.gz" | sha256sum -c -; \
    tar -xzf "$OPENSSH.tar.gz"; \
    cd "$OPENSSH"; \
    ./configure --prefix=/usr/local --without-pam --without-selinux >/dev/null; \
    make -s ssh ssh-keygen; \
    install -m 0755 ssh ssh-keygen /usr/local/bin/

FROM debian:13@sha256:9c6e381421d0f48d1b8133e573f33c185ee16cbf505eda9c4a8a4791b25ea8a6
ARG HOST_UID=1000
RUN set -eu; \
    rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*; \
    echo "deb http://snapshot.debian.org/archive/debian/20261115T000000Z/ trixie main" > /etc/apt/sources.list; \
    echo "deb http://snapshot.debian.org/archive/debian-security/20261115T000000Z/ trixie-security main" >> /etc/apt/sources.list; \
    apt-get -o Acquire::Check-Valid-Until=false update -qq; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends libssl3t64 zlib1g >/dev/null; \
    rm -rf /var/lib/apt/lists/*; \
    useradd -o -u "$HOST_UID" -M -d /work vec
COPY --from=build /usr/local/bin/ssh /usr/local/bin/ssh-keygen /usr/local/bin/
