#!/bin/sh
# qsl-systemctl 1
#
# systemctl and journalctl for a distribution under QSL. There is no systemd
# (it needs to be process 1 of a Linux kernel); this reads the same unit
# files and does what systemd would do with a service: start, stop, restart
# on failure, enable at "boot", status, logs. qsl puts it into a
# distribution as /usr/local/bin/systemctl, with journalctl next to it, and
# replaces it when QSL brings a newer one (delete the "qsl-systemctl" line
# above to keep yours).
#
# Services:   Type=simple, exec, notify, idle, dbus (run in the background
#             and watched), forking (PIDFile=), oneshot (RemainAfterExit=)
# Commands:   ExecStartPre/ExecStart/ExecStartPost/ExecReload/ExecStop/
#             ExecStopPost, with the - + ! @ prefixes
# Settings:   User, Group, WorkingDirectory, Environment, EnvironmentFile,
#             UMask, PIDFile, Restart, RestartSec, TimeoutStopSec, KillSignal,
#             PermissionsStartOnly, Runtime/State/Cache/Logs/Configuration-
#             Directory, drop-ins (NAME.service.d/*.conf), templates (a@b)
# Not here:   sockets, timers, mounts, cgroups and the sandboxing settings
#             (ProtectSystem=, PrivateTmp=, ...: ignored), sd_notify
#
# A system "boot" is `systemctl start multi-user.target` (or default.target):
# it starts every enabled service. To have that happen when QNX starts, add
# `qsl -d NAME systemctl start multi-user.target` to QNX's startup script.
# Logs are in /var/log/qsl-services/UNIT.log, state in /run/qsl-services.

P=${0##*/}
RUN=/run/qsl-services
LOG=/var/log/qsl-services
ETC=/etc/systemd/system
DIRS="$ETC /run/systemd/system /usr/local/lib/systemd/system /usr/lib/systemd/system /lib/systemd/system"
NL='
'
SELF=$0
case $SELF in /*) ;; *) SELF=$(command -v "$0" 2>/dev/null || echo "$0") ;; esac

die() { echo "$P: $*" >&2; exit 1; }
note() { [ -n "$QUIET" ] || echo "$*"; }
now() { date '+%a %Y-%m-%d %H:%M:%S %Z'; }
logline() { # unit message: into the unit's log, as the journal would have it
    mkdir -p "$LOG" 2>/dev/null
    echo "$(date '+%b %d %H:%M:%S') systemd[qsl]: $2" >> "$LOG/$1.log"
}
squote() { # a word, quoted for sh
    printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"
}
boot_id() {
    _b=
    [ -r /proc/sys/kernel/random/boot_id ] && read -r _b < /proc/sys/kernel/random/boot_id
    echo "${_b:-none}"
}
BOOT=$(boot_id)

# ---- unit files ----------------------------------------------------------

unit_name() { # a name as typed -> a unit name
    case $1 in
    */*) echo "${1##*/}" ;;
    *.service | *.target | *.socket | *.timer | *.mount | *.path | *.slice | *.scope | *.device | *.swap | *.automount) echo "$1" ;;
    *) echo "$1.service" ;;
    esac
}

# find NAME: UF (its file), MASKED, TEMPLATE (a@.service for a@b.service),
# INST (b)
find_unit() {
    UF= MASKED= INST= TEMPLATE=
    case $1 in *@?*.*) INST=${1#*@}; INST=${INST%.*}; TEMPLATE="${1%%@*}@.${1##*.}" ;; esac
    for _d in $DIRS; do
        if [ -L "$_d/$1" ] && [ "$(readlink "$_d/$1")" = /dev/null ]; then
            MASKED=1 UF=$_d/$1
            return 0
        fi
        if [ -e "$_d/$1" ]; then UF=$_d/$1; return 0; fi
    done
    [ -n "$TEMPLATE" ] || return 1
    for _d in $DIRS; do
        if [ -e "$_d/$TEMPLATE" ]; then UF=$_d/$TEMPLATE; return 0; fi
    done
    return 1
}

sedq() { printf '%s' "$1" | sed -e 's/[\\|&]/\\&/g'; }

# %-specifiers of a value
spec() {
    case $1 in *%*) ;; *) printf '%s' "$1"; return ;; esac
    _p=${U%@*}; _p=${_p%.*}
    printf '%s' "$1" | sed -e 's/%%/@QSLPCT@/g' \
        -e "s|%i|$(sedq "$INST")|g" -e "s|%I|$(sedq "$INST")|g" \
        -e "s|%n|$(sedq "$U")|g" -e "s|%N|$(sedq "${U%.*}")|g" \
        -e "s|%p|$(sedq "$_p")|g" -e "s|%P|$(sedq "$_p")|g" \
        -e "s|%t|/run|g" -e "s|%S|/var/lib|g" -e "s|%C|/var/cache|g" -e "s|%L|/var/log|g" -e "s|%E|/etc|g" \
        -e "s|%h|$(sedq "${UHOME:-/root}")|g" -e "s|%u|$(sedq "${U_user:-root}")|g" \
        -e "s|%H|$(sedq "$(hostname 2>/dev/null || echo localhost)")|g" -e "s|%b|$(sedq "$BOOT")|g" \
        -e 's/@QSLPCT@/%/g'
}

add() { # list value: a value appended to a newline-separated list
    eval "_v=\$$1"
    if [ -z "$2" ]; then eval "$1="; else eval "$1=\"\$_v\$2\$NL\""; fi
}

setkey() { # section key value
    case $1.$2 in
    Unit.Description) U_desc=$3 ;;
    Unit.Requires | Unit.Requisite | Unit.BindsTo) U_req="$U_req $3" ;;
    Unit.Wants) U_wants="$U_wants $3" ;;
    Service.Type) U_type=$3 ;;
    Service.ExecStart) add U_start "$3" ;;
    Service.ExecStartPre) add U_pre "$3" ;;
    Service.ExecStartPost) add U_post "$3" ;;
    Service.ExecReload) add U_reload "$3" ;;
    Service.ExecStop) add U_stop "$3" ;;
    Service.ExecStopPost) add U_stoppost "$3" ;;
    Service.Environment) add U_env "$3" ;;
    Service.EnvironmentFile) add U_envfile "$3" ;;
    Service.User) U_user=$3 ;;
    Service.Group) U_group=$3 ;;
    Service.WorkingDirectory) U_wd=$3 ;;
    Service.UMask) U_umask=$3 ;;
    Service.PIDFile) U_pidfile=$3 ;;
    Service.Restart) U_restart=$3 ;;
    Service.RestartSec) U_restartsec=$3 ;;
    Service.TimeoutStopSec | Service.TimeoutSec) U_tstop=$3 ;;
    Service.KillSignal) U_killsig=$3 ;;
    Service.RemainAfterExit) U_remain=$3 ;;
    Service.PermissionsStartOnly) U_pso=$3 ;;
    Service.RuntimeDirectory) U_dirs="$U_dirs$(for _x in $3; do echo "/run/$_x"; done)$NL"; U_rundirs="$U_rundirs $3" ;;
    Service.StateDirectory) U_dirs="$U_dirs$(for _x in $3; do echo "/var/lib/$_x"; done)$NL" ;;
    Service.CacheDirectory) U_dirs="$U_dirs$(for _x in $3; do echo "/var/cache/$_x"; done)$NL" ;;
    Service.LogsDirectory) U_dirs="$U_dirs$(for _x in $3; do echo "/var/log/$_x"; done)$NL" ;;
    Service.ConfigurationDirectory) U_cdirs="$U_cdirs $3" ;;
    Install.WantedBy) U_wantedby="$U_wantedby $3" ;;
    Install.RequiredBy) U_requiredby="$U_requiredby $3" ;;
    Install.Alias) U_alias="$U_alias $3" ;;
    Install.Also) U_also="$U_also $3" ;;
    Install.*) ;;
    esac
    case $1 in Install) U_hasinstall=1 ;; esac
}

parse() { # file
    _sect=
    while IFS= read -r _l || [ -n "$_l" ]; do
        while :; do
            case $_l in *\\) ;; *) break ;; esac
            IFS= read -r _more || break
            _l="${_l%\\} $_more"
        done
        _l="${_l#"${_l%%[![:space:]]*}"}"
        case $_l in
        '' | '#'* | ';'*) continue ;;
        '['*']') _sect=${_l#[}; _sect=${_sect%]}; continue ;;
        *=*) ;;
        *) continue ;;
        esac
        _k=${_l%%=*}; _k="${_k%"${_k##*[![:space:]]}"}"
        _v=${_l#*=}; _v="${_v#"${_v%%[![:space:]]*}"}"
        setkey "$_sect" "$_k" "$_v"
    done < "$1"
}

# load NAME: the unit's settings into U_*; 1 if there is no such unit
load() {
    U=$(unit_name "$1")
    U_desc= U_req= U_wants= U_type= U_start= U_pre= U_post= U_reload= U_stop= U_stoppost= U_env= U_envfile=
    U_user= U_group= U_wd= U_umask= U_pidfile= U_restart= U_restartsec= U_tstop= U_killsig= U_remain= U_pso=
    U_dirs= U_rundirs= U_cdirs= U_wantedby= U_requiredby= U_alias= U_also= U_hasinstall= SYSV= UHOME=
    if ! find_unit "$U"; then
        case $U in
        *.service) [ -x "/etc/init.d/${U%.service}" ] || return 1
            SYSV=/etc/init.d/${U%.service} UF=$SYSV U_type=sysv
            U_desc="LSB: ${U%.service}"
            return 0 ;;
        *) return 1 ;;
        esac
    fi
    [ -n "$MASKED" ] && return 0
    parse "$UF"
    for _d in $DIRS; do
        for _n in $TEMPLATE $U; do
            for _f in "$_d/$_n.d"/*.conf; do [ -f "$_f" ] && parse "$_f"; done
        done
    done
    [ -n "$U_type" ] || { [ -n "$U_start" ] && U_type=simple || U_type=oneshot; }
    if [ -n "$U_user" ]; then
        U_user=$(spec "$U_user")
        while IFS=: read -r _n _x _uid _gid _g _h _s; do
            if [ "$_n" = "$U_user" ] || [ "$_uid" = "$U_user" ]; then
                UHOME=$_h; [ -n "$U_group" ] || U_group=$_gid
                break
            fi
        done < /etc/passwd
    fi
    return 0
}

# ---- state ---------------------------------------------------------------

alive() { # pid (a process id is not used again soon on QNX; the boot id
           # tells a file from before a restart)
    [ -n "$1" ] || return 1
    kill -0 "$1" 2>/dev/null || [ -d "/proc/$1" ]
}

pgrp_of() { # pid -> its process group
    _s=
    [ -r "/proc/$1/stat" ] && read -r _s < "/proc/$1/stat" 2>/dev/null
    _s=${_s##*) }
    # shellcheck disable=SC2086
    set -- $_s
    echo "$3"
}

put_pid() { # unit pid
    echo "$2 - $BOOT" > "$RUN/$1.pid"
}

get_pid() { # unit -> MPID if the process lives
    MPID=
    [ -r "$RUN/$1.pid" ] || return 1
    read -r _p _s _b < "$RUN/$1.pid"
    [ "$_b" = "$BOOT" ] && alive "$_p" "$_s" && MPID=$_p
}

set_state() { # unit state [code]
    echo "$2 ${3:-0} $BOOT $(date +%s)" > "$RUN/$1.state"
}

# state UNIT: ST (active, activating, failed, inactive), SUB, MPID, SINCE
state_of() {
    ST=inactive SUB=dead MPID= SINCE= RC=0
    _st= _b= _t=
    [ -r "$RUN/$1.state" ] && read -r _st RC _b _t < "$RUN/$1.state"
    [ "$_b" = "$BOOT" ] || _st=
    SINCE=$_t
    if get_pid "$1"; then
        ST=active SUB=running
        return
    fi
    if [ -r "$RUN/$1.sup" ]; then
        read -r _sp _ss _sb _sl < "$RUN/$1.sup"
        if [ "$_sb" = "$BOOT" ] && alive "$_sp" "$_ss"; then ST=activating SUB=auto-restart; return; fi
    fi
    case $_st in
    active) ST=active SUB=exited ;;
    running) ST=failed SUB=failed RC=${RC:-1} ;; # (forking: it went away)
    failed) ST=failed SUB=failed ;;
    esac
}

is_enabled() { # unit -> EN
    EN=disabled
    [ -n "$MASKED" ] && { EN=masked; return; }
    [ -n "$SYSV" ] && {
        ls /etc/rc[2-5].d/S??"${U%.service}" > /dev/null 2>&1 && EN=enabled
        return
    }
    for _w in "$ETC"/*.wants/"$U" "$ETC"/*.requires/"$U"; do
        [ -e "$_w" ] || [ -L "$_w" ] || continue
        EN=enabled; return
    done
    [ -n "$U_hasinstall" ] || EN=static
    [ -n "$TEMPLATE" ] && [ -z "$INST" ] && EN=indirect
}

# ---- running commands ----------------------------------------------------

# The environment, the directory and the umask, for sh: written once per start
write_env() {
    mkdir -p "$RUN" || die "cannot write $RUN"
    {
        echo "# $U, $(now)"
        echo "export INVOCATION_ID=$(squote "$(od -An -N16 -tx1 /dev/urandom 2>/dev/null | tr -d ' \n')")"
        [ -n "$U_user" ] && echo "export USER=$(squote "$U_user") LOGNAME=$(squote "$U_user") HOME=$(squote "${UHOME:-/}")"
        [ -n "$U_rundirs" ] && echo "export RUNTIME_DIRECTORY=$(squote "$(for _x in $U_rundirs; do printf '/run/%s:' "$_x"; done | sed 's/:$//')")"
        echo "$U_env" | while IFS= read -r _e; do
            [ -n "$_e" ] || continue
            eval "set -- $(spec "$_e")" 2> /dev/null || continue
            for _a in "$@"; do
                case $_a in *=*) echo "export $(squote "$_a")" ;; esac
            done
        done
        echo "$U_envfile" | while IFS= read -r _f; do
            [ -n "$_f" ] || continue
            _f=$(spec "$_f")
            case $_f in
            -*) _f=${_f#-}; echo "[ -r $(squote "$_f") ] && { set -a; . $(squote "$_f"); set +a; }" ;;
            *) echo "set -a; . $(squote "$_f") || exit 1; set +a" ;;
            esac
        done
        [ -n "$U_umask" ] && echo "umask $U_umask"
        if [ -n "$U_wd" ]; then
            _w=$(spec "$U_wd") _opt=
            case $_w in -*) _w=${_w#-} _opt=1 ;; esac
            [ "$_w" = "~" ] && _w=${UHOME:-/}
            if [ -n "$_opt" ]; then echo "cd $(squote "$_w") 2>/dev/null"; else echo "cd $(squote "$_w") || exit 200"; fi
        fi
    } > "$RUN/$U.env"
}

# The directories systemd makes for a service, its user's
make_dirs() {
    echo "$U_dirs" | while IFS= read -r _d; do
        [ -n "$_d" ] || continue
        _d=$(spec "$_d")
        mkdir -p "$_d" && [ -n "$U_user" ] && chown "$U_user${U_group:+:$U_group}" "$_d" 2>/dev/null
    done
    for _x in $U_cdirs; do mkdir -p "/etc/$_x"; done
}

CLEAN="PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin LANG=${LANG:-C.UTF-8}"

as_user() { # command: sh -c command as the unit's user, in a clean environment
    # shellcheck disable=SC2086
    if [ -z "$U_user" ] || [ "$U_user" = root ] || [ "$U_user" = 0 ]; then
        exec env -i $CLEAN HOME=/root USER=root LOGNAME=root sh -c "$1"
    elif command -v setpriv > /dev/null 2>&1 && setpriv --help 2>&1 | grep -q -- --reuid; then
        # (util-linux's: BusyBox's cannot change users)
        exec env -i $CLEAN setpriv --reuid="$U_user" --regid="${U_group:-$U_user}" --init-groups sh -c "$1"
    elif command -v runuser > /dev/null 2>&1; then
        exec env -i $CLEAN runuser -u "$U_user" ${U_group:+-g "$U_group"} -- sh -c "$1"
    else
        exec env -i $CLEAN su -s /bin/sh -c "$1" "$U_user"
    fi
}

# cmd LINE ROLE: CMD (for sh) and IGN (failure does not count); ROLE main
# runs as User=, others too unless PermissionsStartOnly=
cmd() {
    _l=$(spec "$1") IGN= PRIV=
    [ "$2" != main ] && [ "$U_pso" = true -o "$U_pso" = yes ] && PRIV=1
    while :; do
        case $_l in
        -*) IGN=1 _l=${_l#-} ;;
        +* | !*) PRIV=1 _l=${_l#?} ;;
        :* | \|*) _l=${_l#?} ;;
        @*) _l=${_l#@}
            _first=${_l%%[[:space:]]*} _rest=${_l#"$_first"}
            _rest="${_rest#"${_rest%%[![:space:]]*}"}"
            case $_rest in *[[:space:]]*) _rest=${_rest#*[[:space:]]} ;; *) _rest= ;; esac
            _l="$_first $_rest" ;;
        *) break ;;
        esac
    done
    CMD=". $(squote "$RUN/$U.env") && exec $_l"
}

# run LINE ROLE: in the foreground, output to the log; its status
run() {
    cmd "$1" "$2"
    (
        [ -n "$PRIV" ] && U_user=
        as_user "$CMD"
    ) >> "$LOG/$U.log" 2>&1 < /dev/null
    _rc=$?
    [ -n "$IGN" ] && return 0
    return $_rc
}

run_list() { # list role: each line; stops at a failure
    _list=$1
    _old=$IFS; IFS=$NL
    for _line in $_list; do
        IFS=$_old
        [ -n "$_line" ] || continue
        run "$_line" "$2" || { IFS=$_old; return 1; }
    done
    IFS=$_old
    return 0
}

first_line() { printf '%s\n' "$1" | sed -n '/./{p;q;}'; }

# exe_missing LINE: the program of a command line, if it is a path that is
# not an executable file
exe_missing() {
    _l=$(spec "$1")
    while :; do case $_l in [-+!@:\|]*) _l=${_l#?} ;; *) break ;; esac; done
    _e=${_l%%[[:space:]]*}
    case $_e in /*) [ -x "$_e" ] && [ ! -d "$_e" ] && return 1; echo "$_e"; return 0 ;; esac
    return 1
}

secs() { # a systemd time span -> whole seconds (at least 1)
    _t=$1
    case $_t in
    '' ) echo "${2:-1}"; return ;;
    infinity) echo 999999; return ;;
    *ms) echo 1; return ;;
    *min) _t=$(( ${_t%min} * 60 )) ;;
    *s) _t=${_t%s} ;;
    *m) _t=$(( ${_t%m} * 60 )) ;;
    *h) _t=$(( ${_t%h} * 3600 )) ;;
    esac
    case $_t in *[!0-9]*) _t=${_t%%[!0-9]*} ;; esac
    [ -n "$_t" ] && [ "$_t" -gt 0 ] 2>/dev/null && echo "$_t" || echo 1
}

# ---- the supervisor (a background process per running service) ----------

supervise() {
    load "$1" || exit 1
    _lead=0
    [ "$(pgrp_of $$)" = "$$" ] && _lead=1
    echo "$$ - $BOOT $_lead" > "$RUN/$U.sup"
    _main=$(first_line "$U_start")
    _n=0 _t0=$(date +%s)
    while :; do
        cmd "$_main" main
        (
            [ -n "$PRIV" ] && U_user=
            as_user "$CMD"
        ) < /dev/null &
        _pid=$!
        put_pid "$U" "$_pid"
        wait "$_pid"
        _rc=$?
        [ -e "$RUN/$U.stop" ] && exit 0
        rm -f "$RUN/$U.pid"
        _again=
        case ${U_restart:-no} in
        always) _again=1 ;;
        on-success) [ "$_rc" = 0 ] && _again=1 ;;
        on-failure) [ "$_rc" != 0 ] && _again=1 ;;
        on-abnormal | on-abort | on-watchdog) [ "$_rc" -gt 128 ] && _again=1 ;;
        esac
        if [ -z "$_again" ]; then
            if [ "$_rc" = 0 ]; then
                logline "$U" "$U: Deactivated successfully."
                set_state "$U" inactive
            else
                logline "$U" "$U: Main process exited, status=$_rc"
                logline "$U" "$U: Failed with result 'exit-code'."
                set_state "$U" failed "$_rc"
            fi
            run_list "$U_stoppost" post
            rm -f "$RUN/$U.sup"
            exit 0
        fi
        _now=$(date +%s)
        if [ $((_now - _t0)) -gt 10 ]; then _n=0 _t0=$_now; fi
        _n=$((_n + 1))
        if [ $_n -gt 5 ]; then
            logline "$U" "$U: Start request repeated too quickly."
            logline "$U" "$U: Failed with result 'start-limit-hit'."
            set_state "$U" failed "$_rc"
            rm -f "$RUN/$U.sup"
            exit 0
        fi
        logline "$U" "$U: Main process exited, status=$_rc; scheduled restart."
        sleep "$(secs "$U_restartsec" 1)"
        [ -e "$RUN/$U.stop" ] && exit 0
    done
}

# ---- the commands --------------------------------------------------------

need_root() {
    [ "$(id -u)" = 0 ] || die "Access denied: $1 needs root (try: qsl -u root ...)"
}

# Units a target pulls in: its .wants and .requires directories, and its
# Wants=/Requires=. default.target and graphical.target mean multi-user.
target_units() { # target
    _t=$1
    case $_t in default.target | graphical.target) _t=multi-user.target ;; esac
    for _d in $DIRS; do
        for _f in "$_d/$_t.wants"/* "$_d/$_t.requires"/*; do
            [ -e "$_f" ] || [ -L "$_f" ] || continue
            echo "${_f##*/}"
        done
    done | sort -u
}

# What a "boot" leaves out: what systemd itself, the kernel or a console
# would do, and what QSL has no equivalent for
skip_at_boot() {
    case $1 in
    systemd-* | *getty* | console-* | e2scrub* | fstrim* | apt-daily* | motd-news* | dpkg-db-backup* | \
    *.mount | *.automount | *.swap | *.socket | *.timer | *.path | *.slice | *.device | *.scope | \
    networkd-dispatcher* | unattended-upgrades* | ModemManager* | NetworkManager* | wpa_supplicant* | \
    ufw* | apparmor* | snapd* | multipathd* | lvm2* | udisks2* | polkit* | rsyslog* | cloud-* | \
    remote-fs.target | sysinit.target | basic.target | network*.target | nss-*.target | time-*.target | \
    getty.target | sockets.target | timers.target | paths.target | slices.target | swap.target | \
    local-fs*.target | cryptsetup*.target | integritysetup*.target | veritysetup*.target) return 0 ;;
    esac
    return 1
}

start_target() { # target [depth]
    _depth=${2:-0}
    [ "$_depth" -lt 4 ] || return 0
    _fail=0
    for _u in $(target_units "$1"); do
        skip_at_boot "$_u" && continue
        case $_u in
        *.target) (start_target "$_u" $((_depth + 1))) || _fail=1 ;;
        *) "$SELF" ${QUIET:+-q} start "$_u" || _fail=1 ;;
        esac
    done
    return $_fail
}

do_start() { # name
    case $(unit_name "$1") in
    *.target) start_target "$(unit_name "$1")"; return ;;
    esac
    load "$1" || { echo "Failed to start $(unit_name "$1"): Unit $(unit_name "$1") not found." >&2; return 5; }
    [ -n "$MASKED" ] && { echo "Failed to start $U: Unit $U is masked." >&2; return 1; }
    case $U in *.service) ;; *) echo "$P: $U: only services and targets can be started under QSL" >&2; return 1 ;; esac
    if [ -n "$TEMPLATE" ] && [ -z "$INST" ]; then
        echo "Failed to start $U: Unit name $U is missing the instance name." >&2; return 1
    fi
    state_of "$U"
    case $ST in active | activating) return 0 ;; esac
    need_root start
    mkdir -p "$RUN" "$LOG"
    rm -f "$RUN/$U.stop" "$RUN/$U.pid" "$RUN/$U.sup"
    if [ -n "$SYSV" ]; then
        "$SYSV" start >> "$LOG/$U.log" 2>&1 < /dev/null && { set_state "$U" active; return 0; }
        set_state "$U" failed 1; return 1
    fi
    # what it needs first (Wants=: if it can; Requires=: or not at all)
    _save=$U
    for _d in $U_req; do
        _du=$(unit_name "$_d")
        skip_at_boot "$_du" && continue
        find_unit "$_du" || continue
        "$SELF" -q start "$_du" || { load "$_save"; logline "$U" "Dependency failed for $U."; set_state "$U" failed 1; echo "A dependency job for $U failed." >&2; return 1; }
    done
    for _d in $U_wants; do
        _du=$(unit_name "$_d")
        skip_at_boot "$_du" && continue
        find_unit "$_du" && "$SELF" -q start "$_du"
    done
    load "$_save"
    write_env
    make_dirs
    logline "$U" "Starting ${U_desc:-$U}..."
    if ! run_list "$U_pre" pre; then
        logline "$U" "$U: Control process exited, status=$_rc"
        logline "$U" "Failed to start ${U_desc:-$U}."
        set_state "$U" failed "$_rc"
        echo "Job for $U failed because the control process exited with error code." >&2
        echo "See \"systemctl status $U\" and \"journalctl -u $U\" for details." >&2
        return 1
    fi
    if [ -n "$U_start" ] && _miss=$(exe_missing "$(first_line "$U_start")"); then
        logline "$U" "$U: Failed to locate executable $_miss: No such file or directory"
        logline "$U" "$U: Main process exited, status=203/EXEC"
        logline "$U" "Failed to start ${U_desc:-$U}."
        set_state "$U" failed 203
        echo "Job for $U failed because the service could not start ($_miss: no such program)." >&2
        echo "See \"systemctl status $U\" and \"journalctl -u $U\" for details." >&2
        return 1
    fi
    case $U_type in
    oneshot)
        if ! run_list "$U_start" main; then
            logline "$U" "$U: Main process exited, status=$_rc"
            logline "$U" "Failed to start ${U_desc:-$U}."
            set_state "$U" failed "$_rc"
            echo "Job for $U failed because the control process exited with error code." >&2
            echo "See \"systemctl status $U\" and \"journalctl -u $U\" for details." >&2
            return 1
        fi
        case $U_remain in yes | true | 1 | on) set_state "$U" active ;; *) set_state "$U" inactive ;; esac
        ;;
    forking)
        if ! run "$(first_line "$U_start")" main; then
            logline "$U" "$U: Control process exited, status=$_rc"
            logline "$U" "Failed to start ${U_desc:-$U}."
            set_state "$U" failed "$_rc"
            echo "Job for $U failed because the control process exited with error code." >&2
            echo "See \"systemctl status $U\" and \"journalctl -u $U\" for details." >&2
            return 1
        fi
        if [ -n "$U_pidfile" ]; then
            _pf=$(spec "$U_pidfile") _i=0
            while [ ! -s "$_pf" ] && [ $_i -lt 50 ]; do sleep 0.2 2>/dev/null || sleep 1; _i=$((_i + 1)); done
            if [ -s "$_pf" ]; then
                read -r _p < "$_pf"
                put_pid "$U" "$_p"
            fi
        fi
        if [ -s "$RUN/$U.pid" ]; then set_state "$U" running; else set_state "$U" active; fi
        ;;
    *) # simple, exec, notify, idle, dbus: in the background, watched
        if [ -z "$U_start" ]; then
            echo "$P: $U has no ExecStart=" >&2; return 1
        fi
        set_state "$U" active
        if command -v setsid > /dev/null 2>&1; then
            setsid "$SELF" __supervise "$U" >> "$LOG/$U.log" 2>&1 < /dev/null &
        else
            "$SELF" __supervise "$U" >> "$LOG/$U.log" 2>&1 < /dev/null &
        fi
        # until the program runs (as Type=exec), and a moment more for one
        # that fails at once
        _i=0
        while [ $_i -lt 150 ]; do
            sleep 0.1 2>/dev/null || sleep 1
            get_pid "$U" && break
            state_of "$U"
            [ "$ST" = failed ] && break
            _i=$((_i + 1))
        done
        sleep 0.3 2>/dev/null
        state_of "$U"
        if [ "$ST" = failed ]; then
            echo "Job for $U failed because the service exited with status $RC." >&2
            echo "See \"systemctl status $U\" and \"journalctl -u $U\" for details." >&2
            return 1
        fi
        ;;
    esac
    run_list "$U_post" post
    logline "$U" "Started ${U_desc:-$U}."
    return 0
}

stop_target() { # target: every running unit (a "shutdown")
    for _f in "$RUN"/*.state; do
        [ -e "$_f" ] || continue
        _u=${_f##*/}; _u=${_u%.state}
        state_of "$_u"
        case $ST in active | activating) "$SELF" -q stop "$_u" ;; esac
    done
}

do_stop() { # name
    case $(unit_name "$1") in *.target) stop_target; return ;; esac
    load "$1" || { echo "Failed to stop $(unit_name "$1"): Unit $(unit_name "$1") not loaded." >&2; return 5; }
    state_of "$U"
    case $ST in active | activating) ;; *) rm -f "$RUN/$U.state"; return 0 ;; esac
    need_root stop
    if [ -n "$SYSV" ]; then
        "$SYSV" stop >> "$LOG/$U.log" 2>&1 < /dev/null
        set_state "$U" inactive; return 0
    fi
    logline "$U" "Stopping ${U_desc:-$U}..."
    : > "$RUN/$U.stop"
    _sup= _lead=
    [ -r "$RUN/$U.sup" ] && read -r _sup _x _y _lead < "$RUN/$U.sup"
    if [ -n "$U_stop" ]; then
        [ -r "$RUN/$U.env" ] || write_env
        export MAINPID="$MPID"
        run_list "$U_stop" stop
    fi
    _sig=${U_killsig:-TERM}; _sig=${_sig#SIG}
    _wait=$(secs "$U_tstop" 10)
    [ -n "$MPID" ] && [ -z "$U_stop" ] && kill -s "$_sig" "$MPID" 2>/dev/null
    _i=0
    while [ -n "$MPID" ] && alive "$MPID" && [ $_i -lt $((_wait * 5)) ]; do
        sleep 0.2 2>/dev/null || sleep 1
        _i=$((_i + 1))
        [ $_i = 25 ] && [ -n "$U_stop" ] && kill -s "$_sig" "$MPID" 2>/dev/null
    done
    if [ -n "$MPID" ] && alive "$MPID"; then
        logline "$U" "$U: State 'stop-sigterm' timed out. Killing."
        kill -s KILL "$MPID" 2>/dev/null
    fi
    # what else it started, unless it left the session
    [ -n "$_sup" ] && [ "$_lead" = 1 ] && kill -s "$_sig" -- "-$_sup" 2>/dev/null
    [ -n "$_sup" ] && kill -s TERM "$_sup" 2>/dev/null
    run_list "$U_stoppost" post
    for _x in $U_rundirs; do rm -rf "/run/$_x"; done
    rm -f "$RUN/$U.pid" "$RUN/$U.sup" "$RUN/$U.stop"
    set_state "$U" inactive
    logline "$U" "Stopped ${U_desc:-$U}."
    return 0
}

do_reload() { # name
    load "$1" || { echo "Failed to reload $(unit_name "$1"): Unit $(unit_name "$1") not found." >&2; return 5; }
    state_of "$U"
    [ "$ST" = active ] || { echo "Failed to reload $U: Unit $U is not active." >&2; return 1; }
    if [ -n "$SYSV" ]; then "$SYSV" reload >> "$LOG/$U.log" 2>&1; return; fi
    [ -n "$U_reload" ] || { echo "Failed to reload $U: Job type reload is not applicable for unit $U." >&2; return 1; }
    [ -r "$RUN/$U.env" ] || write_env
    export MAINPID="$MPID"
    logline "$U" "Reloading ${U_desc:-$U}..."
    run_list "$U_reload" reload && logline "$U" "Reloaded ${U_desc:-$U}."
}

ago() { # seconds since
    _d=$(( $(date +%s) - $1 ))
    if [ $_d -lt 60 ]; then echo "${_d}s ago"
    elif [ $_d -lt 3600 ]; then echo "$((_d / 60))min ago"
    elif [ $_d -lt 86400 ]; then echo "$((_d / 3600))h $(((_d % 3600) / 60))min ago"
    else echo "$((_d / 86400))d ago"; fi
}

do_status() { # name
    if ! load "$1"; then
        echo "Unit $(unit_name "$1") could not be found." >&2
        return 4
    fi
    state_of "$U"
    is_enabled
    _dot='○'
    case $ST in active) _dot='●' ;; failed) _dot='×' ;; esac
    echo "$_dot $U${U_desc:+ - $U_desc}"
    if [ -n "$MASKED" ]; then
        echo "     Loaded: masked ($UF; masked)"
    else
        echo "     Loaded: loaded ($UF; $EN)"
    fi
    _since=
    [ -n "$SINCE" ] && _since=" since $(date -d "@$SINCE" '+%a %Y-%m-%d %H:%M:%S %Z' 2>/dev/null || echo "@$SINCE"); $(ago "$SINCE")"
    case $SUB in
    failed) echo "     Active: failed (Result: exit-code)$_since" ;;
    *) echo "     Active: $ST ($SUB)$_since" ;;
    esac
    if [ -n "$MPID" ]; then
        _comm=
        [ -r "/proc/$MPID/comm" ] && read -r _comm < "/proc/$MPID/comm"
        echo "   Main PID: $MPID${_comm:+ ($_comm)}"
    elif [ "$SUB" = failed ] && [ "$RC" != 0 ]; then
        echo "    Process: (exited, status=$RC)"
    fi
    echo "    Manager: QSL's systemctl (no systemd)"
    if [ -s "$LOG/$U.log" ]; then
        echo
        tail -n "${LINES_N:-10}" "$LOG/$U.log"
    fi
    case $ST in active) return 0 ;; esac
    return 3
}

link() { # target link
    mkdir -p "${2%/*}"
    ln -sf "$1" "$2" && note "Created symlink $2 → $1."
}

do_enable() { # name
    load "$1" || { echo "Failed to enable unit: Unit file $(unit_name "$1") does not exist." >&2; return 1; }
    [ -n "$MASKED" ] && { echo "Failed to enable unit: Unit file $UF is masked." >&2; return 1; }
    need_root enable
    if [ -n "$SYSV" ]; then
        command -v update-rc.d > /dev/null 2>&1 && { update-rc.d "${U%.service}" defaults > /dev/null 2>&1; update-rc.d "${U%.service}" enable > /dev/null 2>&1; }
        return 0
    fi
    if [ -z "$U_hasinstall" ] || [ -z "$U_wantedby$U_requiredby$U_alias$U_also" ]; then
        echo "The unit files have no installation config (WantedBy=, RequiredBy=, Also=, Alias=" >&2
        echo "settings in the [Install] section). Start it with systemctl start $U." >&2
        return 0
    fi
    for _t in $U_wantedby; do link "$UF" "$ETC/$(spec "$_t").wants/$U"; done
    for _t in $U_requiredby; do link "$UF" "$ETC/$(spec "$_t").requires/$U"; done
    for _a in $U_alias; do link "$UF" "$ETC/$(spec "$_a")"; done
    for _a in $U_also; do "$SELF" -q enable "$_a"; done
    return 0
}

do_disable() { # name
    load "$1" || { echo "Failed to disable unit: Unit file $(unit_name "$1") does not exist." >&2; return 1; }
    need_root disable
    if [ -n "$SYSV" ]; then
        command -v update-rc.d > /dev/null 2>&1 && update-rc.d "${U%.service}" disable > /dev/null 2>&1
        return 0
    fi
    for _w in "$ETC"/*.wants/"$U" "$ETC"/*.requires/"$U"; do
        [ -L "$_w" ] || continue
        rm -f "$_w" && note "Removed \"$_w\"."
    done
    for _a in $U_alias; do
        _a=$(spec "$_a")
        [ -L "$ETC/$_a" ] && rm -f "$ETC/$_a" && note "Removed \"$ETC/$_a\"."
    done
    for _a in $U_also; do "$SELF" -q disable "$_a"; done
    return 0
}

do_mask() {
    need_root mask
    _u=$(unit_name "$1")
    mkdir -p "$ETC"
    [ -e "$ETC/$_u" ] && [ ! -L "$ETC/$_u" ] && { echo "Failed to mask unit: File $ETC/$_u already exists." >&2; return 1; }
    link /dev/null "$ETC/$_u"
}

do_unmask() {
    need_root unmask
    _u=$(unit_name "$1")
    if [ -L "$ETC/$_u" ] && [ "$(readlink "$ETC/$_u")" = /dev/null ]; then
        rm -f "$ETC/$_u" && note "Removed \"$ETC/$_u\"."
    fi
    return 0
}

do_cat() {
    load "$1" || { echo "No files found for $(unit_name "$1")." >&2; return 1; }
    echo "# $UF"
    cat "$UF"
    for _d in $DIRS; do
        for _n in $TEMPLATE $U; do
            for _f in "$_d/$_n.d"/*.conf; do
                [ -f "$_f" ] || continue
                echo; echo "# $_f"; cat "$_f"
            done
        done
    done
}

all_units() { # every unit file name, once
    for _d in $DIRS; do
        for _f in "$_d"/*; do
            [ -f "$_f" ] || [ -L "$_f" ] || continue
            case ${_f##*/} in *.service | *.target | *.socket | *.timer | *.mount | *.path) echo "${_f##*/}" ;; esac
        done
    done | sort -u
}

do_list_unit_files() {
    printf '%-45s %-15s\n' "UNIT FILE" "STATE"
    _n=0
    for _u in $(all_units); do
        [ -n "$PATTERN" ] && case $_u in $PATTERN) ;; *) continue ;; esac
        [ -n "$TYPE" ] && case $_u in *."$TYPE") ;; *) continue ;; esac
        load "$_u" || continue
        is_enabled
        printf '%-45s %-15s\n' "$_u" "$EN"
        _n=$((_n + 1))
    done
    echo; echo "$_n unit files listed."
}

do_list_units() {
    printf '  %-40s %-7s %-9s %-12s %s\n' UNIT LOAD ACTIVE SUB DESCRIPTION
    _n=0
    {
        [ -d "$RUN" ] && for _f in "$RUN"/*.state; do [ -e "$_f" ] && { _x=${_f##*/}; echo "${_x%.state}"; }; done
        [ -n "$ALL" ] && all_units
    } | sort -u | while read -r _u; do
        [ -n "$PATTERN" ] && case $_u in $PATTERN) ;; *) continue ;; esac
        [ -n "$TYPE" ] && case $_u in *."$TYPE") ;; *) continue ;; esac
        load "$_u" || continue
        state_of "$U"
        [ -z "$ALL" ] && [ "$ST" = inactive ] && continue
        [ -n "$STATEF" ] && [ "$ST" != "$STATEF" ] && [ "$SUB" != "$STATEF" ] && continue
        _m=' '; [ "$ST" = failed ] && _m='●'
        printf '%s %-40s %-7s %-9s %-12s %s\n' "$_m" "$U" loaded "$ST" "$SUB" "$U_desc"
    done
}

do_show() { # name
    load "$1" || { echo "Id=$(unit_name "$1")"; echo "LoadState=not-found"; echo "ActiveState=inactive"; return 0; }
    state_of "$U"
    is_enabled
    _load=loaded; [ -n "$MASKED" ] && _load=masked
    _props="Id=$U
Names=$U
Description=$U_desc
LoadState=$_load
ActiveState=$ST
SubState=$SUB
MainPID=${MPID:-0}
ExecMainStatus=$RC
UnitFileState=$EN
FragmentPath=$UF
Type=$U_type
User=$U_user
Group=$U_group
Restart=${U_restart:-no}
CanStart=yes
CanStop=yes
CanReload=$([ -n "$U_reload" ] && echo yes || echo no)"
    if [ -n "$PROPS" ]; then
        for _p in $(echo "$PROPS" | tr ',' ' '); do
            _v=$(printf '%s\n' "$_props" | sed -n "s/^$_p=//p")
            if [ -n "$VALUE" ]; then echo "$_v"; else echo "$_p=$_v"; fi
        done
    else
        printf '%s\n' "$_props"
    fi
}

do_kill() { # name
    load "$1" || return 5
    state_of "$U"
    [ -n "$MPID" ] || { echo "Failed to kill unit $U: No main process to kill" >&2; return 1; }
    _sig=${SIGNAL:-TERM}; _sig=${_sig#SIG}
    kill -s "$_sig" "$MPID"
}

# ---- journalctl ----------------------------------------------------------

journal() {
    _units= _n= _follow= _all=
    while [ $# -gt 0 ]; do
        case $1 in
        -u | --unit) shift; _units="$_units $(unit_name "$1")" ;;
        -u?*) _units="$_units $(unit_name "${1#-u}")" ;;
        --unit=*) _units="$_units $(unit_name "${1#--unit=}")" ;;
        -n | --lines) shift; _n=$1 ;;
        -n?*) _n=${1#-n} ;;
        --lines=*) _n=${1#--lines=} ;;
        -f | --follow) _follow=1 ;;
        -e | --pager-end) _n=${_n:-1000} ;;
        -fu) _follow=1; shift; _units="$_units $(unit_name "$1")" ;;
        -xeu | -eu | -xu) _n=${_n:-1000}; shift; _units="$_units $(unit_name "$1")" ;;
        -h | --help) echo "usage: journalctl [-u UNIT]... [-n N] [-f]  (QSL: the services' logs in $LOG)"; return 0 ;;
        --version) echo "journalctl (QSL)"; return 0 ;;
        *) ;; # -b, -x, --no-pager, --since, -o: no effect here
        esac
        shift
    done
    _files=
    if [ -n "$_units" ]; then
        for _u in $_units; do [ -e "$LOG/$_u.log" ] && _files="$_files $LOG/$_u.log"; done
        [ -n "$_files" ] || { echo "-- No entries --"; return 0; }
    else
        for _f in "$LOG"/*.log; do [ -e "$_f" ] && _files="$_files $_f"; done
        [ -n "$_files" ] || { echo "-- No entries --"; return 0; }
    fi
    # shellcheck disable=SC2086
    if [ -n "$_follow" ]; then exec tail -n "${_n:-10}" -f $_files
    elif [ -n "$_n" ]; then tail -q -n "$_n" $_files 2>/dev/null || tail -n "$_n" $_files
    else cat $_files; fi
}

# ---- the command line ----------------------------------------------------

usage() {
    cat << EOF
usage: systemctl [OPTIONS] COMMAND [UNIT...]   (QSL: services without systemd)

  start|stop|restart|try-restart|reload|reload-or-restart UNIT...
  status|is-active|is-failed|is-enabled|show|cat|kill UNIT...
  enable|disable [--now] UNIT...     mask|unmask UNIT...
  list-units [--all] [--type=T]      list-unit-files [PATTERN]
  start multi-user.target            start every enabled service ("boot")
  stop multi-user.target             stop every running one
  daemon-reload, reset-failed, is-system-running

  Logs: journalctl -u UNIT [-n N] [-f]
EOF
}

case $P in journalctl) journal "$@"; exit $? ;; esac

[ "$1" = __supervise ] && { supervise "$2"; exit 0; }

QUIET= NOW= ALL= TYPE= PROPS= VALUE= SIGNAL= STATEF= PATTERN= LINES_N= ARGS=
while [ $# -gt 0 ]; do
    case $1 in
    -q | --quiet) QUIET=1 ;;
    --now) NOW=1 ;;
    -a | --all) ALL=1 ;;
    -t | --type) shift; TYPE=$1 ;;
    --type=*) TYPE=${1#--type=} ;;
    --state=*) STATEF=${1#--state=} ;;
    -p | --property) shift; PROPS="$PROPS,$1" ;;
    --property=*) PROPS="$PROPS,${1#--property=}" ;;
    --value) VALUE=1 ;;
    -s | --signal) shift; SIGNAL=$1 ;;
    --signal=*) SIGNAL=${1#--signal=} ;;
    -n | --lines) shift; LINES_N=$1 ;;
    --lines=*) LINES_N=${1#--lines=} ;;
    --user) die "--user: there is no user service manager under QSL" ;;
    -h | --help) usage; exit 0 ;;
    --version) echo "systemd 255 (QSL's systemctl: no systemd; see systemctl --help)"; exit 0 ;;
    --system | --no-pager | --no-legend | --no-block | --no-ask-password | -l | --full | --plain | --force | -f | --runtime | --no-reload | --global) ;;
    --) shift; for _a in "$@"; do ARGS="$ARGS $(squote "$_a")"; done; break ;;
    -*) die "unknown option $1" ;;
    *) ARGS="$ARGS $(squote "$1")" ;;
    esac
    shift
done
eval "set -- $ARGS"
PROPS=${PROPS#,}
VERB=${1:-list-units}
[ $# -gt 0 ] && shift

each() { # function, units: each one; a failure's status
    __fn=$1; shift
    [ $# -gt 0 ] || die "$VERB: which unit?"
    __r=0
    for __a in "$@"; do "$__fn" "$__a" || __r=$?; done
    return $__r
}

case $VERB in
start) each do_start "$@" ;;
stop) each do_stop "$@" ;;
restart)
    _r=0
    for _a in "$@"; do do_stop "$_a"; do_start "$_a" || _r=$?; done
    exit $_r ;;
try-restart | condrestart)
    _r=0
    for _a in "$@"; do load "$_a" && state_of "$U" && [ "$ST" = active ] && { do_stop "$_a"; do_start "$_a" || _r=$?; }; done
    exit $_r ;;
reload) each do_reload "$@" ;;
reload-or-restart | reload-or-try-restart | force-reload)
    _r=0
    for _a in "$@"; do
        if load "$_a" && [ -n "$U_reload" ] && state_of "$U" && [ "$ST" = active ]; then do_reload "$_a" || _r=$?
        else do_stop "$_a"; do_start "$_a" || _r=$?; fi
    done
    exit $_r ;;
status)
    [ $# -gt 0 ] || { do_list_units; exit 0; }
    _r=0; _first=1
    for _a in "$@"; do
        [ -n "$_first" ] || echo
        _first=
        do_status "$_a"
        _s=$?
        [ $_s -gt $_r ] && _r=$_s
    done
    exit $_r ;;
is-active)
    _r=3
    for _a in "$@"; do
        if load "$_a"; then state_of "$U"; else ST=inactive; fi
        [ -n "$QUIET" ] || echo "$ST"
        [ "$ST" = active ] && _r=0
    done
    exit $_r ;;
is-failed)
    _r=1
    for _a in "$@"; do
        if load "$_a"; then state_of "$U"; else ST=inactive; fi
        [ -n "$QUIET" ] || echo "$ST"
        [ "$ST" = failed ] && _r=0
    done
    exit $_r ;;
is-enabled)
    _r=1
    for _a in "$@"; do
        if load "$_a"; then is_enabled; else EN=not-found; fi
        [ -n "$QUIET" ] || echo "$EN"
        case $EN in enabled | static | alias | indirect) _r=0 ;; esac
    done
    exit $_r ;;
enable)
    each do_enable "$@" || exit $?
    if [ -n "$NOW" ]; then each do_start "$@"; fi ;;
disable)
    each do_disable "$@" || exit $?
    if [ -n "$NOW" ]; then each do_stop "$@"; fi ;;
reenable) each do_disable "$@"; each do_enable "$@" ;;
mask) each do_mask "$@" ;;
unmask) each do_unmask "$@" ;;
cat) each do_cat "$@" ;;
show) [ $# -gt 0 ] || { echo "Version=255"; echo "SystemState=running"; exit 0; }; each do_show "$@" ;;
kill) each do_kill "$@" ;;
list-units | list) PATTERN=$1; do_list_units ;;
list-unit-files) PATTERN=$1; do_list_unit_files ;;
list-timers | list-sockets | list-jobs) echo "0 ${VERB#list-} listed. (QSL's systemctl runs services only.)" ;;
daemon-reload | daemon-reexec) ;;
reset-failed)
    if [ $# -gt 0 ]; then for _a in "$@"; do _u=$(unit_name "$_a"); state_of "$_u"; [ "$ST" = failed ] && rm -f "$RUN/$_u.state"; done
    else for _f in "$RUN"/*.state; do [ -e "$_f" ] || continue; _u=${_f##*/}; _u=${_u%.state}; state_of "$_u"; [ "$ST" = failed ] && rm -f "$_f"; done; fi ;;
is-system-running) [ -n "$QUIET" ] || echo running ;;
get-default) echo multi-user.target ;;
set-default) echo "$P: there is one target under QSL: multi-user.target" >&2 ;;
default) do_start multi-user.target ;;
poweroff | reboot | halt | suspend | hibernate | kexec | rescue | emergency)
    die "$VERB: QSL has no Linux system to $VERB; do it on QNX (stop the services with: systemctl stop multi-user.target)" ;;
help) usage ;;
*) die "unknown command $VERB (see systemctl --help)" ;;
esac
