#!/bin/sh
# Mounts and namespaces inside a distribution (util-linux's mount, umount,
# unshare): run by tests/run.sh and tools/qnx-test.sh as root of the view.
fail=0
ok() { echo "mounts: $1: ok"; }
bad() { echo "mounts: $1: FAIL"; fail=1; }
t() { name=$1; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else bad "$name"; fi; }

D=/tmp/mounts-test.$$
rm -rf $D && mkdir -p $D/a $D/b $D/c && echo hello > $D/a/f

t "bind mount" sh -c "mount --bind $D/a $D/b && test \"\$(cat $D/b/f)\" = hello"
t "seen by the shell that ran mount" sh -c "umount $D/b && mount --bind $D/a $D/b && test -f $D/b/f"
t "listed in /proc/mounts" grep -q " $D/b " /proc/mounts
t "tmpfs over it" sh -c "mount -t tmpfs tmpfs $D/b && test -z \"\$(ls $D/b)\" && echo x > $D/b/y && test -f $D/b/y"
t "unmounting the tmpfs shows the bind again" sh -c "umount $D/b && test -f $D/b/f && ! test -e $D/b/y"
t "read-only remount" sh -c "mount -o remount,bind,ro $D/b && ! touch $D/b/new 2>/dev/null && test \"\$(cat $D/b/f)\" = hello"
t "unmount" sh -c "umount $D/b && test -z \"\$(ls $D/b)\""
t "umount of no mount is EINVAL" sh -c "! umount $D/c 2>/dev/null"
t "proc mounted in a new root" sh -c "mkdir -p $D/c/proc && mount -t proc proc $D/c/proc && umount $D/c/proc"
t "ext4 cannot be mounted" sh -c "! mount -t ext4 /dev/null $D/c 2>/dev/null"
t "a child sees the mount" sh -c "mount --bind $D/a $D/c && sh -c 'test -f $D/c/f' && umount $D/c"
t "unshare -r: root in a user namespace" sh -c "test \"\$(setpriv --reuid=1000 --regid=1000 --clear-groups unshare -r id -u)\" = 0"
t "unshare -m with a private mount" sh -c "unshare -m sh -c 'mount -t tmpfs none $D/c && touch $D/c/z && test -f $D/c/z' && ! test -e $D/c/z"
t "unshare -n is refused" sh -c "! unshare -n true 2>/dev/null"
rm -rf $D
[ $fail = 0 ] && echo "mounts: all ok"
exit $fail
