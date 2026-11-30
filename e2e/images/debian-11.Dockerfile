# OpenSSH 8.4p1 server and client from Debian 11, under systemd. The base and the snapshot are those of
# testvectors/gen/images/debian-11.Dockerfile, and a test holds them to it. The server package is the client's version,
# which Debian's openssh-server also requires of its client, and so does the sftp server, which is pinned too. The base
# image has libsystemd0 and libudev1 from the LTS archive, which the snapshot lacks, so the install downgrades them to the
# snapshot's, the versions that its systemd needs. sudo is there because the host checks the root account's sudoers drop-in
# with visudo. dbus is there because systemd-run reaches PID 1 over the system bus, which a real server has and the
# no-recommends install of systemd does not bring. libpam-systemd is there because logind makes a session scope for a login
# only when sshd's PAM stack runs pam_systemd, which its postinst adds to common-session and the build checks for.
FROM debian:11@sha256:6f519a81440354a85eb592c5f32109ab80605f6b892455983a6f618bf87fabe9
RUN set -eu; \
    rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*; \
    echo "deb http://snapshot.debian.org/archive/debian/20261115T000000Z/ bullseye main" > /etc/apt/sources.list; \
    apt-get -o Acquire::Check-Valid-Until=false update -qq; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends --allow-downgrades \
        systemd=247.3-7+deb11u5 systemd-sysv=247.3-7+deb11u5 libsystemd0=247.3-7+deb11u5 libudev1=247.3-7+deb11u5 \
        openssh-server=1:8.4p1-5+deb11u3 openssh-sftp-server=1:8.4p1-5+deb11u3 openssh-client=1:8.4p1-5+deb11u3 \
        libpam-systemd=247.3-7+deb11u5 dbus=1.12.28-0+deb11u1 sudo=1.9.5p2-3+deb11u1 >/dev/null; \
    grep -q pam_systemd.so /etc/pam.d/common-session; \
    rm -rf /var/lib/apt/lists/*
COPY files/layout.sh /tmp/layout.sh
RUN set -eu; \
    useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin tilism-access; \
    sh /tmp/layout.sh; \
    rm /tmp/layout.sh
CMD ["/sbin/init"]
