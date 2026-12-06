#!/bin/sh
# Turn a policy that secpolgenerate learned into one that runs QSL's Linux
# programs in qsl_linux_t (tools/secpol/qsl.policy):
#   tools/secpol/merge.sh GENERATED [LAUNCHER_TYPE...] > system.policy
#   secpolcompile -o secpol.bin system.policy
# GENERATED is /dev/secpolgenerate/policy from a system where QSL ran
# (`ssh root@target cat /dev/secpolgenerate/policy`; scp cannot read it).
# The types secpolgenerate derived for "linux" (user_root_t__linux, ...)
# become qsl_linux_t and lose their learned rules; qsl.policy's take
# their place. Each LAUNCHER_TYPE (one that did not run QSL while the
# policy was learned) gets a derive rule and the ability to switch. A
# launcher may switch to qsl_linux_t only with gain_priv for each ability
# the type has that it lacks (secpolcompile checks), so every launcher is
# given those of qsl.policy's; unneeded ones are only warnings.
set -eu
gen=${1:?usage: $0 GENERATED [LAUNCHER_TYPE...]}
shift
here=$(dirname "$0")
gains=$(sed -n '/^allow qsl_linux_t self:ability {/,/^};/p' "$here/qsl.policy" | sed '1d;$d' |
    sed 's/#.*//; s/:.*//' | awk 'NF && $1 != "nonroot" { printf " gain_priv:%s", $1 }')
sed -n '/^#/,$p' "$gen" | awk -v launchers="$*" -v gains="$gains" '
BEGIN { n = split(launchers, L, " "); for (i = 1; i <= n; i++) from[L[i]] = 1 }
/^# === Rules for type [a-z0-9_]*__linux / { skip = 1; next }
skip && /^# ===/ { skip = 0 }
skip { next }
{ gsub(/[a-z0-9_]*__linux/, "qsl_linux_t") }
/^type qsl_linux_t;/ { if (declared++) next }
/^derive_type [a-z0-9_]+ linux qsl_linux_t;/ { learned[$2] = 1 }
{ print }
END {
    if (!declared) print "type qsl_linux_t;"
    print ""
    print "# === QSL launchers (tools/secpol/merge.sh) ============"
    for (t in from) {
        if (!(t in learned))
            print "derive_type " t " linux qsl_linux_t;"
        learned[t] = 1
    }
    for (t in learned)
        print "allow " t " self:ability { settypeid:qsl_linux_t" gains " };"
}'
echo
grep -v '^type qsl_linux_t;' "$here/qsl.policy"
