#!/bin/sh
# Real-distribution checks (needs network): install a distribution with
# the qsl command into a cache directory, then use it.
#   tests/distro.sh [alpine|ubuntu]   uses build/linux-aarch64 and build/distro-home
#   alpine: shell, apk, Python        ubuntu: bash, apt-get update/install
# QSL_BUILD: where qsl is; HOST_UNAME: a host uname for the interop check;
# QSL_TESTS: where services.sh and mounts.sh are (tools/qnx-test.sh
# --distro sets them on QNX).
set -u
distro=${1:-alpine}
B=${QSL_BUILD:-build/linux-aarch64}
HOST_UNAME=${HOST_UNAME:-/bin/uname}
export QSL_HOME=${QSL_HOME:-build/distro-home}
Q="$B/qsl"
T=${QSL_TESTS:-$PWD/tests/guest}   # services.sh and mounts.sh, seen as /mnt/qnx$T
fail=0

check() {
    name=$1 pattern=$2
    shift 2
    out=$("$@" 2>&1)
    if echo "$out" | grep -q "$pattern"; then
        echo "PASS $name"
    else
        echo "FAIL $name"
        echo "$out" | tail -15 | sed 's/^/    /'
        fail=1
    fi
}

[ -d "$QSL_HOME/distros/$distro" ] || $Q --install "$distro" >/dev/null || { echo "FAIL install"; exit 1; }

if [ "$distro" = ubuntu ]; then
    check ubuntu/bash    "^5\."    $Q -d ubuntu 'echo $BASH_VERSION'
    check ubuntu/coreutils "GNU coreutils" $Q -d ubuntu 'ls --version'
    check ubuntu/apt     "^42$"    $Q -d ubuntu 'apt-get update -q >/dev/null && apt-get install -y -q bc >/dev/null && echo "6*7" | bc'
    # QSL's systemctl, mount and namespaces, ptrace (strace)
    check ubuntu/services "services: all ok" $Q -d ubuntu -e sh "/mnt/qnx$T/services.sh"
    check ubuntu/mounts  "mounts: all ok" $Q -d ubuntu -e sh "/mnt/qnx$T/mounts.sh"
    check ubuntu/strace  "exited with 0 +++" $Q -d ubuntu 'apt-get install -y -q strace >/dev/null && strace -f -e trace=execve,exit_group sh -c "true | cat" 2>&1'
    exit $fail
fi

check alpine/shell     "^42$"            $Q -d alpine 'echo $((6 * 7))'
check alpine/pipeline  "^3$"             $Q -d alpine 'printf "a\nb\nc\n" | sort -r | wc -l'
check alpine/root-view "uid=0(root)"     $Q -d alpine id
check alpine/job       "done"            $Q -d alpine 'sleep 0.1 & wait $! && echo done'
check alpine/trap      "caught"          $Q -d alpine 'trap "echo caught" USR1; kill -USR1 $$'
# Interop: a host program started from the Linux shell, in a pipeline.
check alpine/interop   "^host:"          $Q -d alpine "echo host:\$(/mnt/qnx$HOST_UNAME -s) | cat"
# The guest's LD_* variables survive execve (hidden from the host loader).
check alpine/ld-env    "^/opt/lib$"      $Q -d alpine 'LD_LIBRARY_PATH=/opt/lib sh -c "echo \$LD_LIBRARY_PATH"'
check alpine/services  "services: all ok" $Q -d alpine -e sh "/mnt/qnx$T/services.sh"
check alpine/apk       "OK:"             $Q -d alpine 'apk add --no-progress python3'
check python/version   "^3\."            $Q -d alpine 'python3 -c "import sys; print(sys.version)"'
check python/threads   "threads ok"      $Q -d alpine 'python3 -c "
import threading
r = []
ts = [threading.Thread(target=lambda: r.append(sum(range(100000)))) for _ in range(8)]
[t.start() for t in ts]; [t.join() for t in ts]
print(\"threads ok\" if len(r) == 8 else r)"'
check python/subprocess "Linux"          $Q -d alpine 'python3 -c "import subprocess; print(subprocess.check_output([\"uname\"], text=True))"'
check python/asyncio   "asyncio ok"      $Q -d alpine 'python3 -c "
import asyncio
async def echo(r, w):
    w.write(await r.read(4)); await w.drain(); w.close()
async def main():
    srv = await asyncio.start_server(echo, \"127.0.0.1\", 0)
    port = srv.sockets[0].getsockname()[1]
    r, w = await asyncio.open_connection(\"127.0.0.1\", port)
    w.write(b\"ping\"); await w.drain()
    print(\"asyncio ok\" if await r.read(4) == b\"ping\" else \"bad\")
    srv.close()
asyncio.run(main())"'
exit $fail
