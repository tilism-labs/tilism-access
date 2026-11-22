# OpenSSH 8.9p1 from Ubuntu 22.04. snapshot.ubuntu.com serves only https and the base image has no CA bundle, so
# ca-certificates comes from the live archive first. That package takes no part in what ssh-keygen does. The openssh
# package and everything it links against come from a fixed snapshot timestamp, and the install fails if the pinned
# version is not in the snapshot.
FROM ubuntu:22.04@sha256:9abcaffc92a5279fff3a6a41635c0800ea33e528425fb389658806476e7defde
ARG HOST_UID=1000
RUN set -eu; \
    rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*; \
    echo "deb http://archive.ubuntu.com/ubuntu jammy main" > /etc/apt/sources.list; \
    apt-get update -qq; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends ca-certificates >/dev/null; \
    for s in "" -updates -security; do echo "deb https://snapshot.ubuntu.com/ubuntu/20261115T000000Z jammy${s} main"; done > /etc/apt/sources.list; \
    apt-get -o Acquire::Check-Valid-Until=false update -qq; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends openssh-client=1:8.9p1-3ubuntu0.18 >/dev/null; \
    rm -rf /var/lib/apt/lists/*; \
    useradd -o -u "$HOST_UID" -M -d /work vec
