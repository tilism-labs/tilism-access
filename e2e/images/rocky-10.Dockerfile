# OpenSSH 9.9p1 server and client from Rocky Linux 10, under systemd. The base is that of
# testvectors/gen/images/rocky-10.Dockerfile, and a test holds it to it. The packages are pinned by their full release, and
# the install fails if the repository no longer carries them. Rocky's sshd makes its host keys at its first start. dbus-broker is Rocky's system bus, which
# systemd-run reaches PID 1 over and which a real server has.
FROM rockylinux/rockylinux:10@sha256:827d37bc128288ccf160ee318bb3cb92d591164cb217e92f8bc61e3982ae1834
RUN set -eu; \
    dnf -y -q install systemd shadow-utils dbus-broker-36-5.el10_3 \
        openssh-server-9.9p1-33.el10_3.rocky.0.1 openssh-clients-9.9p1-33.el10_3.rocky.0.1; \
    dnf -q clean all; \
    systemctl enable sshd.service
COPY files/layout.sh /tmp/layout.sh
RUN set -eu; \
    useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /sbin/nologin tilism-access; \
    sh /tmp/layout.sh; \
    rm /tmp/layout.sh
CMD ["/usr/lib/systemd/systemd"]
