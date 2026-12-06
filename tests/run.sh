#!/bin/sh
# Self-tests.
#   tests/run.sh host      x86_64 Linux: loader checks (native mode, no trapping)
#   tests/run.sh aarch64   aarch64 under qemu-user on Linux: the full patch +
#                          trap + dispatch path, guest roots, the process model
#   tests/run.sh qnx DIR   the same on a QNX target; DIR holds the QNX qsl and
#                          qsl-exec, the guest test programs and sysroot/lib
#                          (tools/qnx-test.sh puts them there)
set -u
RACE=
mode=${1:?usage: tests/run.sh host|aarch64|qnx DIR}
[ "$mode" = aarch64 ] && export QSL_TEST_QEMU=1 # some guest tests know qemu-user's limits
fail=0
# A test that hangs fails after ten minutes, with what it printed (where
# the host has timeout(1); QNX does not).
LIMIT=
command -v timeout >/dev/null 2>&1 && LIMIT="timeout -k 10 600"

# check NAME CODE PATTERNS CMD...: CMD must exit with CODE and print every
# pattern (grep regexes separated by ';').
check() {
    name=$1 want=$2 pats=$3
    shift 3
    out=$($LIMIT "$@" 2>&1)
    code=$?
    got=$code
    old_ifs=$IFS
    IFS=';'
    for p in $pats; do
        echo "$out" | grep -q "$p" || got="$got, missing '$p'"
    done
    IFS=$old_ifs
    if [ "$got" = "$want" ]; then
        echo "PASS $name"
    else
        echo "FAIL $name (exit $got)"
        echo "$out" | sed 's/^/    /'
        fail=1
    fi
}

HELLO="Hello from Linux;argv\[1\]=one;malloc 1 MiB: ok;errno through TLS: ok"
hello() { name=$1; shift; check "$name" 7 "$HELLO" "$@" one two; }

# The aarch64 guest tests. B: guest programs, X: qsl and qsl-exec,
# Q: runner prefix for qsl (qemu-user, or empty), SYSROOT: glibc for the
# dynamic tests.
guest_tests() {
    [ "$mode" = qnx ] || hello native/static $Q $X/qsl-exec -n $B/hello-static  # raw svc: Linux only
    hello trap/static       $Q $X/qsl-exec $B/hello-static
    hello trap/static-pie   $Q $X/qsl-exec $B/hello-static-pie
    # Syscall round trip: fast path, then every call trapping (-s).
    check bench/fast 0 "getpid: " $Q $X/qsl-exec $B/bench-static 200000 && echo "$out" | sed "s/^/    /"
    check bench/slow 0 "getpid: " $Q $X/qsl-exec -s $B/bench-static 20000 && echo "$out" | sed "s/^/    /"

    # Guest root with an absolute symlink: /sbin/hello -> /usr/bin/hello must
    # resolve inside the root, not on the host.
    # (Not in the build directory on Linux: that may be a filesystem without
    # Unix permissions and sockets, such as WSL's /mnt/c.)
    R=$B/rootfs
    [ "$mode" = qnx ] || R=$(mktemp -d)/rootfs
    rm -rf "$R" && mkdir -p "$R/usr/bin" "$R/sbin" "$R/lib"
    cp $B/hello-static "$R/usr/bin/hello"
    ln -s /usr/bin/hello "$R/sbin/hello"
    hello root/abs-symlink  $Q $X/qsl-exec -r "$R" /sbin/hello

    # Files and directories: listings, O_DIRECTORY, *at() calls.
    check fs/static 0 "fs: all ok" $Q $X/qsl-exec $B/fs-static

    # The same inside a guest root, from a directory in it: every path is
    # walked by the runtime (and what it remembers of them must keep up).
    mkdir -p "$R/tmp"
    cp $B/fs-static "$R/usr/bin/fs"
    P=$(pwd)
    case $R in /*) ;; *) R=$P/$R ;; esac
    check fs/root 0 "fs: all ok" sh -c "cd '$R/tmp' && exec $Q '$P/$X/qsl-exec' -r '$R' /usr/bin/fs"

    # Dynamically linked glibc program: qsl loads the interpreter from the
    # root, and ld.so loads libc through translated openat/mmap calls.
    cp -L "$SYSROOT/lib/ld-linux-aarch64.so.1" "$SYSROOT/lib/libc.so.6" "$R/lib/"
    cp $B/hello-dynamic "$R/usr/bin/hello-dynamic"
    hello root/dynamic      $Q $X/qsl-exec -r "$R" /usr/bin/hello-dynamic

    # Process model. execve starts a new qsl, which on Linux needs the
    # kernel to run aarch64 binaries (binfmt_misc, see tools/setup-ubuntu.sh).
    if [ -n "$Q" ] && [ ! -e /proc/sys/fs/binfmt_misc/qemu-aarch64 ]; then
        echo "FAIL proc/*: qemu-aarch64 binfmt_misc handler not registered (tools/setup-ubuntu.sh)"
        fail=1
    else
        check proc/static  0 "proc: all ok" $X/qsl-exec $B/proc-static
        check proc/slow    0 "proc: all ok" $X/qsl-exec -s $B/proc-static
        check pty/static   0 "pty: all ok"  $X/qsl-exec $B/pty-static
        check procfs/static 0 "procfs: all ok" $X/qsl-exec $B/procfs-static arg1
        check events/static 0 "events: all ok" $X/qsl-exec $B/events-static
        check ipc/static   0 "ipc: all ok"   $X/qsl-exec $B/ipc-static
        check mem/static   0 "mem: all ok"   $X/qsl-exec $B/mem-static $RACE
        cp $B/calls-static "$R/usr/bin/calls"
        check calls/root   0 "calls: all ok" sh -c "cd '$R/tmp' && exec '$P/$X/qsl-exec' -r '$R' /usr/bin/calls"
        cp $B/net-static "$R/usr/bin/net"
        check net/root     0 "net: all ok"   sh -c "cd '$R/tmp' && exec '$P/$X/qsl-exec' -r '$R' /usr/bin/net"
        check stress/static 0 "stress: all ok" $X/qsl-exec $B/stress-static
        check stress/slow  0 "stress: all ok" $X/qsl-exec -s $B/stress-static
        # pidfd, seccomp, AIO, io_uring, ping sockets, capabilities, ptrace
        # (as the guest's root, for the capability checks)
        cp $B/kern-static "$R/usr/bin/kern"
        check kern/root    0 "kern: all ok"  sh -c "cd '$R/tmp' && exec '$P/$X/qsl-exec' -r '$R' -i 0:0 /usr/bin/kern"
        cp $B/proc-dynamic "$R/usr/bin/proc"
        check proc/dynamic 0 "proc: all ok" $X/qsl-exec -r "$R" /usr/bin/proc

        # The qsl command: import the test root as a distribution, run in
        # it as the guest's root, list, remove.
        export QSL_HOME="$B/qsl-home"
        rm -rf "$QSL_HOME" && mkdir -p "$R/etc" "$R/root"
        echo "root:x:0:0:root:/root:/bin/sh" > "$R/etc/passwd"
        tar -cf "$B/rootfs.tar" -C "$R" .
        check cli/import 0 "Installed 'test' (default)" $X/qsl --import test "$B/rootfs.tar"
        check cli/exec   7 "$HELLO" $X/qsl -e /usr/bin/hello one two
        check cli/list   0 "\* test" $X/qsl --list
        check cli/run    7 "$HELLO" $X/qsl --run test /usr/bin/hello one two
        check cli/env    0 "^a b$" $X/qsl --env "X=a b" -e /usr/bin/calls print-env X
        check cli/remove 0 "Removed 'test'" $X/qsl --unregister test
        # An archive that tries to write outside of where it is unpacked.
        check cli/hostile 0 "Installed 'evil'" $X/qsl --import evil "$B/hostile.tar"
        E=$QSL_HOME/distros/evil/rootfs
        check cli/hostile-in 0 "^data$" cat "$E/tmp/qsl-evil-link" "$E/tmp/qsl-evil-up"             "$E/tmp/qsl-evil-dots" "$E/tmp/qsl-evil-abs" "$E/hard"
        check cli/hostile-out 1 "" sh -c 'ls /tmp | grep qsl-evil'
        rm -rf "$QSL_HOME" "$B/rootfs.tar"
        [ "$mode" = qnx ] || rm -rf "${R%/rootfs}"
    fi
}

case $mode in
host)
    B=build/host
    hello native/static     $B/qsl-exec -n $B/hello-static
    hello native/static-pie $B/qsl-exec -n $B/hello-static-pie
    ;;
aarch64)
    B=build/linux-aarch64 X=build/linux-aarch64
    Q=${QEMU_AARCH64:-qemu-aarch64-static}
    SYSROOT=${A64_SYSROOT:-/usr/aarch64-linux-gnu}
    guest_tests
    ;;
qnx)
    B=${2:?usage: tests/run.sh qnx DIR} X=$B Q= RACE=race
    SYSROOT=$B/sysroot
    guest_tests
    # QNX scheduling controls: real-time priorities up to the -p cap (the
    # Linux test host has no privilege for them), and a runmask.
    check sched/cap 0 "proc: all ok" $X/qsl-exec -p 40 $B/proc-static sched-rt
    check sched/cpus 7 "$HELLO" $X/qsl-exec -m 0 $B/hello-static one two
    ;;
*)
    echo "unknown mode $mode" >&2
    exit 2
    ;;
esac
exit $fail
