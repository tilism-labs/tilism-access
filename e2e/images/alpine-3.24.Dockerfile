# OpenSSH 10.3p1 server and client from Alpine 3.24, under OpenRC. The base and the packages are those of
# testvectors/gen/images/alpine-3.24.Dockerfile, and a test holds the base to it. Alpine's repository keeps only the newest
# build of a package, so this pin stops building when the package is superseded, and the fix is to move the pin and the
# README row together.
#
# OpenRC runs under BusyBox init. A container has no network service for sshd's `need net` to start, so the loopback and
# net services are declared provided.
FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
RUN set -eu; \
    apk add --no-cache -q openrc openssh-server=10.3_p1-r2 openssh-server-common=10.3_p1-r2 \
        openssh-client-default=10.3_p1-r2 openssh-keygen=10.3_p1-r2; \
    echo 'rc_provide="loopback net"' >> /etc/rc.conf; \
    rc-update add sshd default
COPY files/alpine/inittab /etc/inittab
COPY files/layout.sh /tmp/layout.sh
RUN set -eu; \
    addgroup -S tilism-access; \
    adduser -S -D -H -h /nonexistent -s /sbin/nologin -G tilism-access tilism-access; \
    sh /tmp/layout.sh; \
    rm /tmp/layout.sh
CMD ["/sbin/init"]
