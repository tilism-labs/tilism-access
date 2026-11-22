# OpenSSH 10.2p1 from Ubuntu 26.04. snapshot.ubuntu.com serves only https and the base image has no CA bundle, so
# ca-certificates comes from the live archive first. That package takes no part in what ssh-keygen does. The openssh
# package and everything it links against come from a fixed snapshot timestamp, and the install fails if the pinned
# version is not in the snapshot.
FROM ubuntu:26.04@sha256:d66b366dac61b575bee2aef07e9c26e8070096fbe84a3d4d3eb0da069b5d76db
ARG HOST_UID=1000
RUN set -eu; \
    rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*; \
    echo "deb http://archive.ubuntu.com/ubuntu resolute main" > /etc/apt/sources.list; \
    apt-get update -qq; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends ca-certificates >/dev/null; \
    for s in "" -updates -security; do echo "deb https://snapshot.ubuntu.com/ubuntu/20261115T000000Z resolute${s} main"; done > /etc/apt/sources.list; \
    apt-get -o Acquire::Check-Valid-Until=false update -qq; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends openssh-client=1:10.2p1-2ubuntu3.8 >/dev/null; \
    rm -rf /var/lib/apt/lists/*; \
    useradd -o -u "$HOST_UID" -M -d /work vec
