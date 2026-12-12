# The QEMU that boots an e2e-vm guest, with the 2 tools that prepare its disks, qemu-img for the throwaway overlay of the base
# image and xorriso for the NoCloud seed, and nc, which carries ssh to the forward of the guest's sshd inside the container. The base is the one that testvectors/gen/images/debian-13.Dockerfile pins, and the
# sources are a fixed snapshot.debian.org timestamp, so the packages and everything they link against are the same on any
# build date. seabios and ipxe-qemu are the firmware and the network ROMs that qemu-system-x86 only recommends.
FROM debian:13@sha256:9c6e381421d0f48d1b8133e573f33c185ee16cbf505eda9c4a8a4791b25ea8a6
RUN set -eu; \
    rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*; \
    echo "deb http://snapshot.debian.org/archive/debian/20261115T000000Z/ trixie main" > /etc/apt/sources.list; \
    apt-get -o Acquire::Check-Valid-Until=false update -qq; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
        qemu-system-x86 qemu-utils xorriso netcat-openbsd seabios ipxe-qemu >/dev/null; \
    rm -rf /var/lib/apt/lists/*
