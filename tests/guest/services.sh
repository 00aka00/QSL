#!/bin/sh
# QSL's systemctl (cli/systemctl.sh) in a distribution, as root:
#   qsl -d NAME -e sh services.sh
# Prints "services: <check>: ok|FAIL" and "services: all ok" at the end.

fails=0
check() { # name, command...
    name=$1; shift
    if "$@" > /tmp/svc.out 2>&1; then echo "services: $name: ok"
    else echo "services: $name: FAIL"; sed 's/^/    /' /tmp/svc.out | head -20; fails=$((fails + 1)); fi
}
U=/etc/systemd/system
mkdir -p $U
cleanup() {
    for s in qt-simple qt-crash qt-once qt-fork qt-bad qt-a qt-b; do systemctl stop $s > /dev/null 2>&1; systemctl disable $s > /dev/null 2>&1; rm -f $U/$s.service /usr/local/lib/systemd/system/$s.service; done
    rm -rf $U/qt-simple.service.d /tmp/qt-* /var/log/qsl-services/qt-*.log
}
cleanup

user=nobody
grep -q '^nobody:' /etc/passwd || user=root
uid=$(id -u $user)

cat > $U/qt-simple.service << EOF
[Unit]
Description=QSL test: a simple service
[Service]
Type=simple
User=$user
Environment="GREETING=hello there" OTHER=1
RuntimeDirectory=qt-simple
ExecStartPre=/bin/sh -c 'echo pre >> /tmp/qt-pre'
ExecStart=/bin/sh -c 'echo "\$GREETING \$OTHER %n"; id -u > /run/qt-simple/uid; echo \$\$ > /run/qt-simple/pid; while :; do sleep 1; done'
[Install]
WantedBy=multi-user.target
EOF
mkdir -p $U/qt-simple.service.d
printf '[Service]\nEnvironment=OTHER=2\n' > $U/qt-simple.service.d/override.conf

check "start" systemctl start qt-simple
check "is-active" systemctl is-active -q qt-simple
check "ExecStartPre ran" grep -q pre /tmp/qt-pre
pid=$(systemctl show -p MainPID --value qt-simple)
check "MainPID is the program" sh -c "[ '$pid' -gt 0 ] && [ \"\$(cat /run/qt-simple/pid)\" = '$pid' ]"
check "runs as User=" sh -c "[ \"\$(cat /run/qt-simple/uid)\" = $uid ]"
sleep 0.5
check "environment, drop-in, specifiers" sh -c "journalctl -u qt-simple | grep -q 'hello there 2 qt-simple.service'"
check "status" sh -c "systemctl status qt-simple | grep -q 'Active: active (running)'"
check "start again: no second copy" sh -c "systemctl start qt-simple && [ \"\$(systemctl show -p MainPID --value qt-simple)\" = '$pid' ]"
check "stop" systemctl stop qt-simple
check "stopped: inactive" sh -c "! systemctl is-active -q qt-simple"
check "stopped: process gone" sh -c "! kill -0 $pid 2>/dev/null"
check "stopped: RuntimeDirectory gone" sh -c "[ ! -e /run/qt-simple ]"
check "status of a stopped unit is 3" sh -c "systemctl status qt-simple > /dev/null; [ \$? = 3 ]"

check "enable" systemctl enable qt-simple
check "enable: the link" sh -c "[ -L $U/multi-user.target.wants/qt-simple.service ]"
check "is-enabled" sh -c "[ \"\$(systemctl is-enabled qt-simple)\" = enabled ]"
check "disable" systemctl disable qt-simple
check "is-enabled: disabled" sh -c "[ \"\$(systemctl is-enabled qt-simple)\" = disabled ]"

# Restart=on-failure: fails the first time, then stays up
cat > $U/qt-crash.service << 'EOF'
[Service]
Restart=on-failure
RestartSec=1
ExecStart=/bin/sh -c 'if [ ! -e /tmp/qt-crashed ]; then touch /tmp/qt-crashed; exit 3; fi; exec sleep 1000'
EOF
systemctl start qt-crash > /dev/null 2>&1
sleep 3
check "Restart=on-failure" sh -c "systemctl is-active -q qt-crash && [ -e /tmp/qt-crashed ]"
check "restart: logged" sh -c "journalctl -u qt-crash | grep -q 'scheduled restart'"
old=$(systemctl show -p MainPID --value qt-crash)
check "restart" systemctl restart qt-crash
check "restart: a new process" sh -c "[ \"\$(systemctl show -p MainPID --value qt-crash)\" != '$old' ] && systemctl is-active -q qt-crash"
systemctl stop qt-crash

# oneshot
cat > $U/qt-once.service << 'EOF'
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c 'echo one >> /tmp/qt-once'
ExecStart=/bin/sh -c 'echo two >> /tmp/qt-once'
ExecStop=/bin/sh -c 'echo stop >> /tmp/qt-once'
EOF
check "oneshot" sh -c "systemctl start qt-once && [ \"\$(cat /tmp/qt-once | tr '\n' ' ')\" = 'one two ' ]"
check "oneshot: active (exited)" sh -c "systemctl status qt-once | grep -q 'active (exited)'"
check "oneshot: ExecStop" sh -c "systemctl stop qt-once && grep -q stop /tmp/qt-once"

# forking, with a PID file
cat > $U/qt-fork.service << 'EOF'
[Service]
Type=forking
PIDFile=/tmp/qt-fork.pid
ExecStart=/bin/sh -c 'sleep 1000 & echo $! > /tmp/qt-fork.pid'
EOF
check "forking" sh -c "systemctl start qt-fork && systemctl is-active -q qt-fork"
fpid=$(cat /tmp/qt-fork.pid 2> /dev/null)
check "forking: MainPID from PIDFile" sh -c "m=\$(systemctl show -p MainPID --value qt-fork); echo \"MainPID \$m, PIDFile $fpid\"; [ \"\$m\" = '$fpid' ]"
check "forking: stop" sh -c "systemctl stop qt-fork && ! kill -0 $fpid 2>/dev/null"

# a program that is not there
cat > $U/qt-bad.service << 'EOF'
[Service]
ExecStart=/nonexistent/program
EOF
check "a failing service: start fails" sh -c "! systemctl start qt-bad"
check "a failing service: failed" sh -c "systemctl is-failed -q qt-bad"
check "reset-failed" sh -c "systemctl reset-failed qt-bad; ! systemctl is-failed -q qt-bad"
check "no such unit" sh -c "systemctl status qt-none > /dev/null 2>&1; [ \$? = 4 ]"

# a "boot": every enabled service
# (from the vendor directory, which /etc can mask)
V=/usr/local/lib/systemd/system
mkdir -p $V
for s in qt-a qt-b; do
    printf '[Service]\nExecStart=/bin/sleep 1000\n[Install]\nWantedBy=multi-user.target\n' > $V/$s.service
done
systemctl -q enable qt-a qt-b
check "start multi-user.target" sh -c "systemctl start multi-user.target; systemctl is-active -q qt-a && systemctl is-active -q qt-b"
check "list-units" sh -c "systemctl list-units | grep -q 'qt-a.service.*active.*running'"
check "stop multi-user.target" sh -c "systemctl stop multi-user.target; ! systemctl is-active -q qt-a && ! systemctl is-active -q qt-b"
check "mask" sh -c "systemctl mask qt-a > /dev/null && ! systemctl start qt-a 2> /dev/null && [ \"\$(systemctl is-enabled qt-a)\" = masked ]"
check "unmask" sh -c "systemctl unmask qt-a > /dev/null && systemctl start qt-a && systemctl stop qt-a"

cleanup
if [ $fails = 0 ]; then echo "services: all ok"; else echo "services: $fails failed"; exit 1; fi
