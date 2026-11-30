# OpenSSH 9.2p1 server and client from Debian 12, under systemd. The base and the snapshot are those of
# testvectors/gen/images/debian-12.Dockerfile, and a test holds them to it. The server package is the client's version,
# which Debian's openssh-server also requires of its client. sudo is there because the host checks the root account's
# sudoers drop-in with visudo. dbus is there because systemd-run reaches PID 1 over the system bus, which a real server has
# and the no-recommends install of systemd does not bring. libpam-systemd is there because logind makes a session scope for
# a login only when sshd's PAM stack runs pam_systemd, which its postinst adds to common-session and the build checks for.
# It takes systemd's version, which its dependency fixes.
FROM debian:12@sha256:268fb24c39bca92d326dd83ea3abebe4a3f7751c804ffef23bb6d857dd343ff8
RUN set -eu; \
    rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*; \
    echo "deb http://snapshot.debian.org/archive/debian/20261115T000000Z/ bookworm main" > /etc/apt/sources.list; \
    echo "deb http://snapshot.debian.org/archive/debian-security/20261115T000000Z/ bookworm-security main" >> /etc/apt/sources.list; \
    apt-get -o Acquire::Check-Valid-Until=false update -qq; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends systemd systemd-sysv \
        openssh-server=1:9.2p1-2+deb12u10 openssh-client=1:9.2p1-2+deb12u10 \
        libpam-systemd dbus=1.14.10-1~deb12u1 sudo=1.9.13p3-1+deb12u4 >/dev/null; \
    grep -q pam_systemd.so /etc/pam.d/common-session; \
    rm -rf /var/lib/apt/lists/*
COPY files/layout.sh /tmp/layout.sh
RUN set -eu; \
    useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin tilism-access; \
    sh /tmp/layout.sh; \
    rm /tmp/layout.sh
CMD ["/sbin/init"]
