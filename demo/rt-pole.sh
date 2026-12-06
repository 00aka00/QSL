#!/bin/sh
# rt-pole.sh: rt-isolation.sh with something to lose. rtpole, a native QNX
# loop, keeps a (simulated) pole upright with a correction every millisecond;
# rtspin, an ordinary Linux program, asks for SCHED_FIFO 99 and spins on
# every CPU. Run on the QNX target:
#
#   rt-pole.sh [DIR]     DIR holds qsl-exec, rtpole and rtspin
#
# Leaves the recordings in DIR as pole-off.log and pole-on.log.
D=${1:-.}
run() { # log, seconds before, seconds of spinning, seconds in all, qsl-exec options
    $D/rtpole -p 63 -c 1 -t $4 -o $D/$1 > /tmp/rtpole.$$ &
    pole=$!
    sleep $2
    shift 2
    spin=$1
    shift 2
    $D/qsl-exec "$@" $D/rtspin $spin 99
    wait $pole
    cat /tmp/rtpole.$$
    rm -f /tmp/rtpole.$$
}
echo "== limits off (qsl-exec -p 255 -U)"
run pole-off.log 17 3 24 -p 255 -U
echo "== QSL's defaults"
run pole-on.log 4 12 20 -U
