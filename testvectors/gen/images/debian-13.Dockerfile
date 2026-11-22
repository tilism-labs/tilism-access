# OpenSSH 10.0p2 from Debian 13, the version of the build image (ci/install-tools.sh, which pins the same package). The
# sources are a fixed snapshot.debian.org timestamp, so the package and everything it links against are the same on any
# build date, and the install fails if the pinned version is not in the snapshot.
FROM debian:13@sha256:9c6e381421d0f48d1b8133e573f33c185ee16cbf505eda9c4a8a4791b25ea8a6
ARG HOST_UID=1000
RUN set -eu; \
    rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*; \
    echo "deb http://snapshot.debian.org/archive/debian/20261115T000000Z/ trixie main" > /etc/apt/sources.list; \
    echo "deb http://snapshot.debian.org/archive/debian-security/20261115T000000Z/ trixie-security main" >> /etc/apt/sources.list; \
    apt-get -o Acquire::Check-Valid-Until=false update -qq; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends openssh-client=1:10.0p1-7+deb13u4 >/dev/null; \
    rm -rf /var/lib/apt/lists/*; \
    useradd -o -u "$HOST_UID" -M -d /work vec
