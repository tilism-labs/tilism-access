# OpenSSH 10.6p2 from its portable tarball, server and client, under systemd. The bases, the snapshot, the tarball and its
# SHA-256 are those of testvectors/gen/images/upstream.Dockerfile, and a test holds the bases to it. The tarball's own
# make install puts every program there (since 9.8, sshd runs sshd-session, and 10.x also sshd-auth), under /usr/local
# with its configuration in /etc/ssh. Only /usr/local and the moduli are copied out of the build stage, so the host keys
# that make install made stay there and each container makes its own.
#
# The unit reloads sshd with kill, which procps provides as Debian's own openssh-server requires it to.
# The tarball has no unit and its sshd_config includes no drop-in directory, so files/upstream holds both. The platform
# looks for a unit named ssh or sshd in its unit directories. sudo is there because the host checks the root account's sudoers
# drop-in with visudo. dbus is there because systemd-run reaches PID 1 over the system bus, which a real server has and the
# no-recommends install of systemd does not bring.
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
# make install checks the configuration it writes, which needs the privilege separation user.
RUN set -eu; \
    useradd --system --no-create-home --home-dir /var/empty --shell /usr/sbin/nologin sshd; \
    curl -fsSL -o "$OPENSSH.tar.gz" "https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/$OPENSSH.tar.gz"; \
    echo "$OPENSSH_SHA256  $OPENSSH.tar.gz" | sha256sum -c -; \
    tar -xzf "$OPENSSH.tar.gz"; \
    cd "$OPENSSH"; \
    ./configure --prefix=/usr/local --sysconfdir=/etc/ssh --without-pam --without-selinux >/dev/null; \
    make -s -j2; \
    make -s install >/dev/null

FROM debian:13@sha256:9c6e381421d0f48d1b8133e573f33c185ee16cbf505eda9c4a8a4791b25ea8a6
RUN set -eu; \
    rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*; \
    echo "deb http://snapshot.debian.org/archive/debian/20261115T000000Z/ trixie main" > /etc/apt/sources.list; \
    echo "deb http://snapshot.debian.org/archive/debian-security/20261115T000000Z/ trixie-security main" >> /etc/apt/sources.list; \
    apt-get -o Acquire::Check-Valid-Until=false update -qq; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends systemd systemd-sysv procps libssl3t64 zlib1g \
        dbus=1.16.2-2 sudo=1.9.16p2-3+deb13u2 >/dev/null; \
    rm -rf /var/lib/apt/lists/*; \
    useradd --system --no-create-home --home-dir /var/empty --shell /usr/sbin/nologin sshd; \
    mkdir -p /var/empty /etc/ssh/sshd_config.d
COPY --from=build /usr/local /usr/local
COPY --from=build /etc/ssh/moduli /etc/ssh/ssh_config /etc/ssh/
COPY files/upstream/sshd_config /etc/ssh/sshd_config
COPY files/upstream/sshd.service /etc/systemd/system/sshd.service
COPY files/layout.sh /tmp/layout.sh
RUN set -eu; \
    systemctl enable sshd.service; \
    useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin tilism-access; \
    sh /tmp/layout.sh; \
    rm /tmp/layout.sh
CMD ["/sbin/init"]
