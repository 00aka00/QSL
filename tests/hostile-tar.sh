#!/bin/sh
# Make a tar archive that tries to write outside the directory it is unpacked
# in (needs GNU tar): through "..", absolute names, symbolic links and hard
# links. All of it has to end up inside.
#   tests/hostile-tar.sh OUT.tar
set -eu
out=${1:?usage: tests/hostile-tar.sh OUT.tar}
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
add() { tar -rPf "$t/out.tar" -C "$t" --owner=0 --group=0 "$@"; }

mkdir -p "$t/bin"
echo data > "$t/file"
ln -s /tmp "$t/out"              # a symlink out of the root, then a file through it
ln -s ../../../../../tmp "$t/up"
tar -cf "$t/out.tar" -C "$t" --owner=0 --group=0 bin out up
add --transform 's,^file$,out/qsl-evil-link,' file
add --transform 's,^file$,up/qsl-evil-up,' file
add --transform 's,^file$,../../../../../../tmp/qsl-evil-dots,' file
add --transform 's,^file$,/tmp/qsl-evil-abs,' file
ln "$t/file" "$t/hard"           # a hard link to /etc/passwd: the archive's, not the host's
add --transform 's,^file$,etc/passwd,' file
add --transform 'flags=h;s,^file$,../../../../../../etc/passwd,' \
    --transform 'flags=r;s,^file$,tmp/first,' file hard
cp "$t/out.tar" "$out"
