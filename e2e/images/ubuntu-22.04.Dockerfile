# OpenSSH 8.9p1 server and client from Ubuntu 22.04, under systemd. The base and the snapshot are those of
# testvectors/gen/images/ubuntu-22.04.Dockerfile, and a test holds them to it. snapshot.ubuntu.com serves only https and
# the base image has no CA bundle, so ca-certificates comes from the live archive first. The server package is the
# client's version, which Ubuntu's openssh-server also requires of its client. sudo is there because the host checks the
# root account's sudoers drop-in with visudo. dbus is there because systemd-run reaches PID 1 over the system bus, which
# a real server has and the no-recommends install of systemd does not bring. libpam-systemd is there because logind
# makes a session scope for a login only when sshd's PAM stack runs pam_systemd, which its postinst adds to
# common-session and the build checks for. It takes systemd's version, which its dependency fixes.
FROM ubuntu:22.04@sha256:9abcaffc92a5279fff3a6a41635c0800ea33e528425fb389658806476e7defde
RUN set -eu; \
    rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*; \
    echo "deb http://archive.ubuntu.com/ubuntu jammy main" > /etc/apt/sources.list; \
    apt-get update -qq; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends ca-certificates >/dev/null; \
    for s in "" -updates -security; do echo "deb https://snapshot.ubuntu.com/ubuntu/20261115T000000Z jammy${s} main"; done > /etc/apt/sources.list; \
    apt-get -o Acquire::Check-Valid-Until=false update -qq; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends systemd systemd-sysv \
        openssh-server=1:8.9p1-3ubuntu0.18 openssh-client=1:8.9p1-3ubuntu0.18 \
        libpam-systemd dbus=1.12.20-2ubuntu4.1 sudo=1.9.9-1ubuntu2.7 >/dev/null; \
    grep -q pam_systemd.so /etc/pam.d/common-session; \
    rm -rf /var/lib/apt/lists/*
COPY files/layout.sh /tmp/layout.sh
RUN set -eu; \
    useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin tilism-access; \
    sh /tmp/layout.sh; \
    rm /tmp/layout.sh
CMD ["/sbin/init"]
