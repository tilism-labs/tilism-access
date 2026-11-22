# OpenSSH 9.2p1 from Debian 12. The sources are a fixed snapshot.debian.org timestamp, so the package and everything it
# links against are the same on any build date, and the install fails if the pinned version is not in the snapshot.
FROM debian:12@sha256:268fb24c39bca92d326dd83ea3abebe4a3f7751c804ffef23bb6d857dd343ff8
ARG HOST_UID=1000
RUN set -eu; \
    rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*; \
    echo "deb http://snapshot.debian.org/archive/debian/20261115T000000Z/ bookworm main" > /etc/apt/sources.list; \
    echo "deb http://snapshot.debian.org/archive/debian-security/20261115T000000Z/ bookworm-security main" >> /etc/apt/sources.list; \
    apt-get -o Acquire::Check-Valid-Until=false update -qq; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends openssh-client=1:9.2p1-2+deb12u10 >/dev/null; \
    rm -rf /var/lib/apt/lists/*; \
    useradd -o -u "$HOST_UID" -M -d /work vec
