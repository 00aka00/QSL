#!/bin/sh
# Run self-tests on a QNX target over ssh.
#   tools/qnx-test.sh QNX_BUILD GUEST_BUILD GUESTS...   (make test-qnx)
#       copy the QNX qsl and qsl-exec, the aarch64 Linux test programs,
#       glibc for the dynamic tests and tests/run.sh; run them there
#   tools/qnx-test.sh --distro NAME QNX_BUILD           (make test-distro-qnx)
#       tests/distro.sh on the target (network); the distribution stays
#       installed in the home directory next to QNX_DIR between runs
#   QNX_SSH   ssh destination (default root@127.0.0.1, the tools/qnx-vm.sh VM)
#   QNX_PORT  ssh port (default 2222)
#   QNX_DIR   directory on the target (default /data/qsl/test)
set -eu
distro=
if [ "${1:-}" = --distro ]; then
    distro=${2:?usage: $0 --distro NAME QNX_BUILD}
    shift 2
fi
X=${1:?usage: $0 QNX_BUILD GUEST_BUILD GUESTS... | --distro NAME QNX_BUILD}
DEST=${QNX_SSH:-root@127.0.0.1}
PORT=${QNX_PORT:-2222}
DIR=${QNX_DIR:-/data/qsl/test}
SYSROOT=${A64_SYSROOT:-/usr/aarch64-linux-gnu}
O="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
cp "$X/qsl-exec" "$X/qsl" "$stage/"
if [ -n "$distro" ]; then
    # QNX images carry no CA certificates; the host curl that qsl uses for
    # downloads gets this machine's.
    cp tests/distro.sh tests/guest/services.sh tests/guest/mounts.sh /etc/ssl/certs/ca-certificates.crt "$stage/"
    run="QSL_BUILD=. QSL_HOME=${DIR%/*}/home QSL_TESTS=\$PWD HOST_UNAME=\$(command -v uname) CURL_CA_BUNDLE=\$PWD/ca-certificates.crt sh distro.sh $distro"
else
    B=${2:?usage: $0 QNX_BUILD GUEST_BUILD GUESTS...}
    shift 2
    mkdir -p "$stage/sysroot/lib"
    cp tests/run.sh "$stage/"
    sh tests/hostile-tar.sh "$stage/hostile.tar"
    for g in "$@"; do cp "$B/$g" "$stage/"; done
    cp -L "$SYSROOT/lib/ld-linux-aarch64.so.1" "$SYSROOT/lib/libc.so.6" "$stage/sysroot/lib/"
    run="sh run.sh qnx ."
fi

# shellcheck disable=SC2086
ssh $O -p "$PORT" "$DEST" "rm -rf '$DIR' && mkdir -p '$DIR'"
# shellcheck disable=SC2086
scp -q -r $O -P "$PORT" "$stage"/* "$DEST:$DIR/"
# shellcheck disable=SC2086
ssh $O -p "$PORT" "$DEST" "cd '$DIR' && $run"
