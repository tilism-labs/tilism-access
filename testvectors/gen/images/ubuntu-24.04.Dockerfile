# OpenSSH 9.6p1 from Ubuntu 24.04. snapshot.ubuntu.com serves only https and the base image has no CA bundle, so
# ca-certificates comes from the live archive first. That package takes no part in what ssh-keygen does. The openssh
# package and everything it links against come from a fixed snapshot timestamp, and the install fails if the pinned
# version is not in the snapshot.
FROM ubuntu:24.04@sha256:73b999393d07f2bf65a40373778a44dc9a6d54ad7718d29247d8ff9413c4d6a8
ARG HOST_UID=1000
RUN set -eu; \
    rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*; \
    echo "deb http://archive.ubuntu.com/ubuntu noble main" > /etc/apt/sources.list; \
    apt-get update -qq; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends ca-certificates >/dev/null; \
    for s in "" -updates -security; do echo "deb https://snapshot.ubuntu.com/ubuntu/20261115T000000Z noble${s} main"; done > /etc/apt/sources.list; \
    apt-get -o Acquire::Check-Valid-Until=false update -qq; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends openssh-client=1:9.6p1-3ubuntu13.20 >/dev/null; \
    rm -rf /var/lib/apt/lists/*; \
    useradd -o -u "$HOST_UID" -M -d /work vec
