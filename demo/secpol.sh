#!/bin/sh
# The security policy demo: a Linux program as the distro's root tries what
# a compromised root shell would (demo/secprobe.c), with QSL's own limits
# switched off (-U -p 255), so that only QNX stands in the way. On a system
# running a policy with qsl_linux_t (tools/secpol/merge.sh) it runs in that
# type and the kernel and procnto refuse what the type's rules leave out;
# on one without a policy, everything root may do goes through. Run it on
# both to compare.
#   secpol.sh [DIR]     DIR holds qsl-exec and secprobe (make demo)
D=${1:-.}
slog=$(pidin -F "%a %N" | awk '$2 ~ /slogger2/ { print $1; exit }')
id=$(secpol -Q 2>/dev/null | sed 's/.*id://; s/ .*//') # 0: none
if [ -n "$id" ] && [ "$id" != 0 ]; then
    echo "== QNX security policy $id: the program runs in qsl_linux_t"
    set -- -T qsl_linux_t
else
    echo "== no QNX security policy: the program runs as an ordinary root process"
    set --
fi
$D/qsl-exec -i 0:0 -U -p 255 "$@" $D/secprobe "${slog:-1}"
