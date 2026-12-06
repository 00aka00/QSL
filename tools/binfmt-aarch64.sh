#!/bin/sh
# Let the kernel run aarch64 Linux binaries through qemu-user (binfmt_misc).
# The aarch64 self-tests need it: a guest execve starts a new aarch64
# qsl-exec. Run as root:
#
#   tools/binfmt-aarch64.sh [QEMU]
#
# QEMU is a static qemu-aarch64 (default: qemu-aarch64-static or
# qemu-aarch64 on PATH). Use qemu 9.2 or later: 8.2, the version in Ubuntu
# 24.04, crashes in some of the tests. Given QEMU, an existing registration
# is replaced; without it, one is kept.
#
# Flags: F opens the interpreter once, so it also works inside a guest root;
# P passes the program's own argv[0]. The registration is shared by every
# WSL distribution and lasts until the machine or WSL VM restarts.
set -eu
reg=/proc/sys/fs/binfmt_misc
[ -e $reg/register ] || mount -t binfmt_misc binfmt_misc $reg
if [ -e $reg/qemu-aarch64 ]; then
    [ $# -gt 0 ] || exit 0
    echo -1 > $reg/qemu-aarch64
fi
q=${1:-$(command -v qemu-aarch64-static || command -v qemu-aarch64)}
magic='\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\xb7\x00'
mask='\xff\xff\xff\xff\xff\xff\xff\x00\xff\xff\xff\xff\xff\xff\xff\xff\xfe\xff\xff\xff'
printf '%s' ":qemu-aarch64:M::$magic:$mask:$q:POF" > $reg/register
