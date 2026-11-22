# OpenSSH 10.3p1 from Alpine 3.24, the current release. Alpine's repository keeps only the newest build of a package, so
# this pin stops building when the package is superseded, and the fix is to move the pin and the README row together.
FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
ARG HOST_UID=1000
RUN set -eu; \
    apk add --no-cache -q openssh-keygen=10.3_p1-r2 openssh-client-default=10.3_p1-r2; \
    adduser -D -H -u "$HOST_UID" -h /work vec
