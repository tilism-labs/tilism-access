# A Debian 13 host under sysvinit, with cron and a syslog, which install.sh installs on without systemd. PID 1 is the
# distribution's own /sbin/init, and busybox-syslogd gives logger the /dev/log that the cron line and sync's init script send
# their logs to (rsyslog has no init script in Debian 13, and inetutils-syslogd spins a CPU in a container). The base and the
# snapshot are those of testvectors/gen/images/debian-13.Dockerfile. Unlike the integration-sshd rows' images, this one has no account and no spool
# directory: install.sh makes them. The syslog is installed in the same transaction as sysvinit-core, which is not yet the
# init when its postinst runs, so its runlevel links are made again. openssh-server is there for /etc/init.d/ssh, which apply
# reloads sshd with, and brings ssh-keygen.
FROM debian:13@sha256:9c6e381421d0f48d1b8133e573f33c185ee16cbf505eda9c4a8a4791b25ea8a6
RUN set -eu; \
    rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*; \
    echo "deb http://snapshot.debian.org/archive/debian/20261115T000000Z/ trixie main" > /etc/apt/sources.list; \
    echo "deb http://snapshot.debian.org/archive/debian-security/20261115T000000Z/ trixie-security main" >> /etc/apt/sources.list; \
    apt-get -o Acquire::Check-Valid-Until=false update -qq; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends sysvinit-core cron busybox-syslogd procps openssh-server >/dev/null; \
    update-rc.d busybox-syslogd defaults; \
    sed -i '/getty/d' /etc/inittab; \
    rm -rf /var/lib/apt/lists/*
CMD ["/sbin/init"]
