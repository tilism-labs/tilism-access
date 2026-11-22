# OpenSSH 9.9p1 from Rocky Linux 10. The package is pinned by its full release, and the install fails if the repository
# no longer carries it.
FROM rockylinux/rockylinux:10@sha256:827d37bc128288ccf160ee318bb3cb92d591164cb217e92f8bc61e3982ae1834
ARG HOST_UID=1000
RUN set -eu; \
    dnf -y -q install openssh-clients-9.9p1-33.el10_3.rocky.0.1; \
    dnf -q clean all; \
    useradd -o -u "$HOST_UID" -M -d /work vec
