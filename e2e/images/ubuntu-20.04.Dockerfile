# OpenSSH 8.2p1 server and client from Ubuntu 20.04, the corpus's floor and below the host service's (8.4), under systemd. The base and the snapshot are those of
# testvectors/gen/images/ubuntu-20.04.Dockerfile, and a test holds them to it. snapshot.ubuntu.com serves only https and
# the base image has no CA bundle, so ca-certificates comes from the live archive first. The server package is the
# client's version, which Ubuntu's openssh-server also requires of its client. dbus is there because systemd-run reaches
# PID 1 over the system bus, which a real server has and the no-recommends install of systemd does not bring.
FROM ubuntu:20.04@sha256:8feb4d8ca5354def3d8fce243717141ce31e2c428701f6682bd2fafe15388214
RUN set -eu; \
    rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*; \
    echo "deb http://archive.ubuntu.com/ubuntu focal main" > /etc/apt/sources.list; \
    apt-get update -qq; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends ca-certificates >/dev/null; \
    for s in "" -updates -security; do echo "deb https://snapshot.ubuntu.com/ubuntu/20261115T000000Z focal${s} main"; done > /etc/apt/sources.list; \
    apt-get -o Acquire::Check-Valid-Until=false update -qq; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends systemd systemd-sysv \
        openssh-server=1:8.2p1-4ubuntu0.13 openssh-client=1:8.2p1-4ubuntu0.13 dbus=1.12.16-2ubuntu2.3 >/dev/null; \
    rm -rf /var/lib/apt/lists/*
COPY files/layout.sh /tmp/layout.sh
RUN set -eu; \
    useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin tilism-access; \
    sh /tmp/layout.sh; \
    rm /tmp/layout.sh
CMD ["/sbin/init"]
