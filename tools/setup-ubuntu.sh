#!/bin/sh
# One-time setup of the Ubuntu 24.04 development environment (run as root).
# Installs the cross compilers and QEMU used to build qsl, build Linux test
# programs, and run the QNX 8.0 QEMU target. QNX SDP itself is installed
# separately with the QNX Software Center (needs a myQNX account).
set -eu

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends \
    build-essential make cmake git python3 wget ca-certificates file xz-utils \
    gcc-aarch64-linux-gnu libc6-dev-arm64-cross binutils-aarch64-linux-gnu \
    musl-tools \
    qemu-system-arm qemu-system-x86 qemu-utils qemu-user-static \
    openssh-client netcat-openbsd

# A normal user for day-to-day work. No password is set: run `passwd dev`
# if you want one. sudo works without a password inside this WSL distro.
if ! id dev >/dev/null 2>&1; then
    useradd -m -s /bin/bash -G sudo,kvm dev
    passwd -d dev
    echo 'dev ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/dev
    chmod 440 /etc/sudoers.d/dev
fi

# aarch64 binaries run through qemu-user (needed by the self-tests); the
# boot command re-registers the handler whenever the WSL VM starts.
install -m 755 "$(dirname "$0")/binfmt-aarch64.sh" /usr/local/sbin/binfmt-aarch64
/usr/local/sbin/binfmt-aarch64
printf '[user]\ndefault=dev\n[boot]\nsystemd=false\ncommand=/usr/local/sbin/binfmt-aarch64\n' > /etc/wsl.conf
echo "setup done"
