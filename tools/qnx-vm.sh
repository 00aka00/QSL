#!/bin/bash
# A QNX 8.0 aarch64 virtual machine for testing, from the SDP's mkqnximage.
#   tools/qnx-vm.sh build   create the image in $QNX_VM (default ~/qnxvm)
#   tools/qnx-vm.sh run     boot it in QEMU; ssh is forwarded to
#                           127.0.0.1:2222, the console goes to output/qemu.out
#
# Needs qemu-system-aarch64, the QNX SDP environment (qnxsdp-env.sh sourced)
# and these SDP packages besides the base: com.qnx.qnx800.target.qemuvirt,
# driver.virtio (and .devb, .devc) and net.devsvirtio. User-mode networking:
# no bridge, no sudo.
set -eu
VM=${QNX_VM:-$HOME/qnxvm}
KEY=${QNX_VM_KEY:-$HOME/.ssh/id_ed25519.pub}

case ${1:-} in
build)
    : "${QNX_TARGET:?source qnxsdp-env.sh first}"
    [ -f "$KEY" ] || ssh-keygen -t ed25519 -N "" -f "${KEY%.pub}"
    mkdir -p "$VM" && cd "$VM"
    # A distribution has tens of thousands of files; the default data
    # partition has 3072 inodes.
    mkqnximage --type=qemu --arch=aarch64le --ssh-ident="$KEY" --data-size=2048 --data-inodes=200000 \
        --ram=2G --cpu=2 --noprompt --force --clean
    ;;
run)
    cd "$VM"
    rm -f output/qemu.out
    exec qemu-system-aarch64 -machine virt-4.2 -cpu cortex-a57 -smp 2 -m 2G \
        -drive file=output/disk-qemu.vmdk,if=none,id=drv0 -device virtio-blk-device,drive=drv0 \
        -netdev user,id=net0,hostfwd=tcp:127.0.0.1:2222-:22 \
        -device virtio-net-device,netdev=net0 \
        -object rng-random,filename=/dev/urandom,id=rng0 -device virtio-rng-device,rng=rng0 \
        -nographic -kernel output/ifs.bin -serial file:output/qemu.out -monitor none </dev/null
    ;;
*)
    echo "usage: $0 build|run" >&2
    exit 2
    ;;
esac
