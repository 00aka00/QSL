#!/bin/sh
# rt-isolation.sh: a QNX control loop next to a Linux program that asks for
# the highest real-time priority. Run on the QNX target (2 CPUs or more):
#
#   rt-isolation.sh [DIR]     DIR holds qsl-exec, rtprobe and rtspin
#
# rtprobe is a native QNX task at FIFO priority 63 on CPU 1 that wakes every
# millisecond and records how late it woke. rtspin is an ordinary Linux
# program (static aarch64): it requests SCHED_FIFO 99, then keeps every CPU
# it may use busy for 3 seconds. Linux priority 99 is QNX 10 + 99 = 109,
# above the control loop, so passed through blindly it would stall it.
D=${1:-.}
PROBE="$D/rtprobe -p 63 -c 1 -i 1000 -n 4000"

scenario() {
    echo "== $1"
    shift
    if [ "$1" = "-" ]; then
        $PROBE
        return
    fi
    $PROBE > /tmp/rtprobe.$$ &
    probe=$!
    sleep 1
    $D/qsl-exec "$@" $D/rtspin 3 99
    wait $probe
    cat /tmp/rtprobe.$$
    rm -f /tmp/rtprobe.$$
}

scenario "1. The control loop alone" -
scenario "2. Linux program at SCHED_FIFO 99, limits off (qsl-exec -p 255 -U)" -p 255 -U
scenario "3. The same program with QSL's defaults" -U
scenario "4. Real-time allowed up to QNX 40, on CPU 0 only (qsl-exec -p 40 -m 0)" -p 40 -m 0
