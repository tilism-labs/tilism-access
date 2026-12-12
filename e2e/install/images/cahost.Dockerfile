# A Debian 13 server under systemd for `tlmaccess ca host`, which refuses any host that does not run systemd. It has what a server
# that `tlmaccess host add` installs on has before the install: sudo, and an account that uses it without a password, which is how
# the owner's ssh gets root (the same account as hostadd.Dockerfile makes, with the same "*" password field and the same .ssh
# directory of root's, where the test puts authorized_keys). The base, the snapshot and the OpenSSH version are those of
# testvectors/gen/images/debian-13.Dockerfile. It builds from the distribution's image and not from sysvinit.Dockerfile, whose init is
# sysvinit-core.
FROM debian:13@sha256:9c6e381421d0f48d1b8133e573f33c185ee16cbf505eda9c4a8a4791b25ea8a6
RUN set -eu; \
    rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*; \
    echo "deb http://snapshot.debian.org/archive/debian/20261115T000000Z/ trixie main" > /etc/apt/sources.list; \
    echo "deb http://snapshot.debian.org/archive/debian-security/20261115T000000Z/ trixie-security main" >> /etc/apt/sources.list; \
    apt-get -o Acquire::Check-Valid-Until=false update -qq; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends systemd systemd-sysv \
        openssh-server=1:10.0p1-7+deb13u4 openssh-client=1:10.0p1-7+deb13u4 \
        dbus=1.16.2-2 sudo=1.9.16p2-3+deb13u2 >/dev/null; \
    rm -rf /var/lib/apt/lists/*; \
    useradd --create-home --shell /bin/sh --password '*' deploy; \
    echo 'deploy ALL=(ALL) NOPASSWD: ALL' >/etc/sudoers.d/deploy; \
    chmod 0440 /etc/sudoers.d/deploy; \
    mkdir /home/deploy/.ssh
CMD ["/sbin/init"]
