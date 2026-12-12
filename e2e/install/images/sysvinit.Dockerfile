# A Debian 13 host under sysvinit, with cron and a syslog, which install.sh installs on without systemd. PID 1 is the
# distribution's own /sbin/init, and busybox-syslogd gives logger the /dev/log that the cron line and sync's init script send
# their logs to (rsyslog has no init script in Debian 13, and inetutils-syslogd spins a CPU in a container). The base and the
# snapshot are those of testvectors/gen/images/debian-13.Dockerfile. Unlike the integration-sshd rows' images, this one has no account and no spool
# directory: install.sh makes them. The syslog is installed in the same transaction as sysvinit-core, which is not yet the
# init when its postinst runs, so its runlevel links are made again. openssh-server is there for /etc/init.d/ssh, which apply
# reloads sshd with, and brings ssh-keygen.
FROM debian:13@sha256:9c6e381421d0f48d1b8133e573f33c185ee16cbf505eda9c4a8a4791b25ea8a6 AS sysvinit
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

# The sysvinit host with a process that is not an init as PID 1, so that /sbin/init is installed and is not what runs.
FROM sysvinit AS no-init
CMD ["sleep", "infinity"]

# The sysvinit host with what a server that `tlmaccess host add` installs on has before the install: sudo, and an
# account that uses it without a password, which is how the owner's ssh gets root. The account's .ssh directory is root's, so
# that the test puts authorized_keys there with the owner's key. The password field is "*" and not "!", because sshd refuses a
# locked account when it runs without PAM, which the test asks of it. The sudo version is the one that cahost.Dockerfile
# pins from the same snapshot.
#
# sshd logs at VERBOSE, because a journey proves a refusal by the `Failed publickey` line that names the account and the
# certificate, and OpenSSH's auth_log (auth.c) writes that line at VERBOSE for a valid account below MaxAuthTries/2 failures,
# while `Accepted publickey` and `revoked by file` come at INFO and ERROR. Debian's sshd_config includes the drop-ins first, so
# 00- sets LogLevel before anything else can.
FROM sysvinit AS hostadd
RUN set -eu; \
    apt-get -o Acquire::Check-Valid-Until=false update -qq; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends sudo=1.9.16p2-3+deb13u2 >/dev/null; \
    rm -rf /var/lib/apt/lists/*; \
    useradd --create-home --shell /bin/sh --password '*' deploy; \
    echo 'deploy ALL=(ALL) NOPASSWD: ALL' >/etc/sudoers.d/deploy; \
    chmod 0440 /etc/sudoers.d/deploy; \
    mkdir /home/deploy/.ssh; \
    echo 'LogLevel VERBOSE' >/etc/ssh/sshd_config.d/00-e2e-loglevel.conf
