# OpenSSH 8.4p1 from Debian 11. The sources are a fixed snapshot.debian.org timestamp, so the package and everything it
# links against are the same on any build date, and the install fails if the pinned version is not in the snapshot. The
# snapshot's main archive stops at 8.4p1-5+deb11u3, because Debian's LTS builds (deb11u4 and later) are not in it.
FROM debian:11@sha256:6f519a81440354a85eb592c5f32109ab80605f6b892455983a6f618bf87fabe9
ARG HOST_UID=1000
RUN set -eu; \
    rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*; \
    echo "deb http://snapshot.debian.org/archive/debian/20261115T000000Z/ bullseye main" > /etc/apt/sources.list; \
    apt-get -o Acquire::Check-Valid-Until=false update -qq; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends openssh-client=1:8.4p1-5+deb11u3 >/dev/null; \
    rm -rf /var/lib/apt/lists/*; \
    useradd -o -u "$HOST_UID" -M -d /work vec
