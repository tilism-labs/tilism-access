# The image of sysvinit.Dockerfile with what a server that `tilism host add` installs on has before the install: sudo, and an
# account that uses it without a password, which is how the owner's ssh gets root. The account's .ssh directory is root's, so
# that the test puts authorized_keys there with the owner's key. The password field is "*" and not "!", because sshd refuses a
# locked account when it runs without PAM, which the test asks of it. It builds from the tag that lab gives the sysvinit
# image, which the test builds first, and the sudo version is the one that e2e/images/debian-13.Dockerfile pins from the same
# snapshot.
FROM tilism-e2e/install-sysvinit:latest
RUN set -eu; \
    apt-get -o Acquire::Check-Valid-Until=false update -qq; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends sudo=1.9.16p2-3+deb13u2 >/dev/null; \
    rm -rf /var/lib/apt/lists/*; \
    useradd --create-home --shell /bin/sh --password '*' deploy; \
    echo 'deploy ALL=(ALL) NOPASSWD: ALL' >/etc/sudoers.d/deploy; \
    chmod 0440 /etc/sudoers.d/deploy; \
    mkdir /home/deploy/.ssh
