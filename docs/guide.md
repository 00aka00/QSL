# QSL user guide

This guide takes you from a QNX system without QSL to a Linux distribution
and a container image running next to your QNX processes. Sections 1 to 4
are a short tutorial; the rest is reference.

1. [Before you start](#1-before-you-start)
2. [Install QSL](#2-install-qsl)
3. [Your first distribution](#3-your-first-distribution)
4. [A container image](#4-a-container-image)
5. [Distributions and images](#5-distributions-and-images)
6. [Running programs](#6-running-programs)
7. [Services](#7-services)
8. [Files](#8-files)
9. [Network](#9-network)
10. [QNX and Linux programs together](#10-qnx-and-linux-programs-together)
11. [Users and permissions](#11-users-and-permissions)
12. [Real-time limits](#12-real-time-limits)
13. [Security policies](#13-security-policies)
14. [Troubleshooting](#14-troubleshooting)
15. [Command reference](#15-command-reference)

## 1. Before you start

You need:

* QNX OS 8.0 on aarch64, on hardware or in QEMU. Linux programs must be
  built for aarch64 (arm64). `tools/qnx-vm.sh` builds and boots a QEMU
  machine from your QNX SDP.
* A file system with Unix permissions, symbolic links and enough inodes,
  such as QNX's power-safe file system. A distribution takes 10 to 150 MB
  and tens of thousands of files. Images made by `mkqnximage` have 3072
  inodes by default; ask for more with `--data-inodes=200000`.
* `curl` and `gzip` on the QNX side, and network access, to download
  distributions. Without a network, see [importing](#importing-and-exporting).
* CA certificates. QNX images have none, and `curl` refuses https without
  them. Copy your development machine's bundle once:

  ```sh
  scp /etc/ssl/certs/ca-certificates.crt root@target:/data/qsl/
  ```

  and set, for example in `~/.profile` on the target:

  ```sh
  export CURL_CA_BUNDLE=/data/qsl/ca-certificates.crt
  ```

## 2. Install QSL

Download the archive from the
[releases page](https://github.com/00aka00/QSL/releases) and copy the two
programs to the target:

```sh
tar -xzf qsl-0.1.0-qnx8.0-aarch64le.tar.gz
cd qsl-0.1.0-qnx8.0-aarch64le
ssh root@target mkdir -p /data/qsl/bin
scp qsl qsl-exec root@target:/data/qsl/bin/
```

Or build them yourself with QNX SDP 8.0:

```sh
source ~/qnx800/qnxsdp-env.sh
make qnx
scp build/qnx-aarch64le/qsl build/qnx-aarch64le/qsl-exec root@target:/data/qsl/bin/
```

`qsl` is the command you use; `qsl-exec` is the runtime it starts. Keep
them in the same directory. On the target:

```sh
export PATH=$PATH:/data/qsl/bin
qsl --list-online
```

Nothing else needs setting up: no driver, service or change to the system
image. QSL runs with the permissions of whoever starts it.

## 3. Your first distribution

```sh
qsl --install alpine
```

This downloads Alpine Linux (about 4 MB) from its publisher, checks the
published SHA-256 and unpacks it. Then:

```console
$ qsl
alpine:~# uname -sm
Linux aarch64
alpine:~# apk add python3
...
alpine:~# python3 -c 'print(sum(range(1000)))'
499500
alpine:~# exit
```

Every program in it is an unmodified Linux binary. To run one command
without a shell session:

```sh
qsl python3 -c 'print(6*7)'
qsl 'ls -l /etc | wc -l'
```

## 4. A container image

`qsl` pulls images from registries itself; there is no Docker daemon.

```sh
qsl --install docker:nginx:alpine --name web
qsl --run web
```

`--run` starts what the image was made to run, with its environment and
working directory. From another QNX shell:

```sh
curl http://localhost/
```

Ctrl-C stops it. Arguments after the name replace the image's command:

```sh
qsl --install docker:python:3-alpine --name py
qsl --run py python3 -c 'import sys; print(sys.version)'
```

## 5. Distributions and images

| Command | What it does |
| --- | --- |
| `qsl --list-online` | what can be installed by name |
| `qsl --install NAME` | install a distribution |
| `qsl --install docker:IMAGE[:TAG] [--name N]` | install a container image |
| `qsl --list` | installed distributions; `*` marks the default |
| `qsl --set-default NAME` | the one `qsl` uses without `-d` |
| `qsl --unregister NAME` | delete it and all its files |

Names: `alpine`, `ubuntu`, `debian`, `fedora`, `rocky`, `opensuse`,
`void`, `python`, `node`. Each comes with its package manager.

Images: `docker:postgres:16`, `docker:ghcr.io/owner/image:tag`,
`docker:quay.io/org/image`, `docker:name@sha256:...`. Public images only.
QSL picks the linux/arm64 variant and checks the SHA-256 of everything it
downloads. Layers compressed with zstd need `zstd` on the QNX side.

A distribution is an ordinary directory, `$QSL_HOME/distros/NAME/rootfs`.
`QSL_HOME` is `/data/qsl`, or `~/.qsl` where that is not writable.

### Importing and exporting

Any tar archive of a Linux root file system can become a distribution: a
`docker export`, a Yocto or Buildroot image, another machine's.

```sh
qsl --import mine rootfs.tar.gz
qsl --export mine backup.tar
```

Compressed archives need `gzip`, `xz`, `zstd` or `bzip2` on the QNX side.
This is also how to move distributions to systems without a network.

A static Linux program needs no distribution:

```sh
qsl-exec ./program args
```

## 6. Running programs

```sh
qsl                          # login shell of the default distribution
qsl -d debian                # login shell of another
qsl -d debian ls -l /        # a command line, run by its shell
qsl -d debian -e /bin/ls /   # a program, without a shell
qsl -d debian -u postgres id # as another user of the distribution
qsl --cd /etc ls             # in a directory of the distribution
qsl --env DEBUG=1 ./run.sh   # with an environment variable
```

Exit codes, pipes, redirection, Ctrl-C, Ctrl-Z, job control and terminal
resizing work as for any QNX command:

```sh
pidin ar | qsl grep dhcp | wc -l
qsl -e /usr/bin/python3 job.py > out.txt || echo failed
```

A command starts in the current QNX directory, which the distribution sees
under `/mnt/qnx`; a login shell starts in the user's home directory.
Programs get a clean environment: `HOME`, `USER`, `SHELL`, the
distribution's `PATH`, and your `TERM`, `COLORTERM`, `LANG`, `LC_ALL` and
`TZ`. Pass anything else with `--env`.

## 7. Services

systemd cannot run here: it has to be process 1 of a Linux kernel. `qsl`
puts its own `systemctl` and `journalctl` into each distribution's
`/usr/local/bin`. They read the same unit files and start, stop and
restart services, run them as their `User=`, create their
`RuntimeDirectory=` and keep their output as the log.

```console
debian:~# apt-get install -y nginx
debian:~# systemctl start nginx
debian:~# systemctl status nginx
debian:~# journalctl -u nginx -n 20
```

A service keeps running after the `qsl` that started it ends. To start
every enabled service, for example from the QNX startup script:

```sh
qsl -d debian systemctl start multi-user.target
```

Installing a package does not start its service; use `systemctl start`.
Socket and timer units and sandboxing settings (`ProtectSystem=`,
`PrivateTmp=`, ...) are not supported. Logs are in `/var/log/qsl-services`.

## 8. Files

| Path in the distribution | What it is |
| --- | --- |
| `/`, `/usr`, `/home`, ... | the distribution's files |
| `/mnt/qnx` | the QNX file system: `/mnt/qnx/data` is QNX's `/data` |
| `/dev` | QNX's devices under the names Linux programs expect |
| `/proc`, `/sys` | generated by QSL in Linux's format |

From QNX, the distribution's files are plain files under
`$QSL_HOME/distros/NAME/rootfs`; edit them with any QNX tool.

## 9. Network

Linux programs use QNX's network stack: the same addresses, ports and
routes. A server in a distribution is reachable from outside and from QNX
programs on `localhost`, and the other way round.

When a distribution starts and QNX's `/etc/resolv.conf` is newer than its
own, it is copied in.

`ip addr`, `ip route`, `ss`, `curl`, `ssh`, `ping` (for any user) and
`traceroute -I` work. Configure addresses and routes on the QNX side;
packet capture is not available.

## 10. QNX and Linux programs together

From a Linux shell, QNX programs run by their path under `/mnt/qnx`, also
in pipelines:

```console
debian:~# /mnt/qnx/system/bin/pidin ar | grep -c sshd
2
```

Arguments under `/mnt/qnx` are passed to them as QNX paths.

A Linux process is an ordinary QNX process: `pidin` shows it, `slay` ends
it, its threads are QNX threads, and when it crashes nothing else does.

## 11. Users and permissions

Inside a distribution you are root by default, as package managers expect.
To QNX you are still the user who ran `qsl`, and QNX checks that user's
permissions on every access. Root in a distribution gives no power over
QNX, and the users of one distribution are not protected from each other.
Use separate QNX users or a [security policy](#13-security-policies) for
that.

If your QNX user is root, files get the owners Linux programs set.
Otherwise your files appear as owned by the current Linux user.

## 12. Real-time limits

By default Linux programs run at the priority `qsl` started with and
cannot raise it, and they give up the QNX abilities they have no use for
(setting the clock, interrupts, raw I/O, reaching into other processes).

```sh
qsl --cpus 2-3 -d debian ./train.sh       # only on CPUs 2 and 3
qsl --max-priority 30 -d debian ./audio   # real-time policies up to QNX priority 30
```

Both apply to everything the program starts. To make them permanent, add
to `$QSL_HOME/distros/NAME/distro.conf`:

```ini
cpus=2-3
max_priority=10
```

`demo/rt-isolation.sh` measures the effect on a native control loop.

## 13. Security policies

On a QNX system with a security policy, `qsl-exec` moves Linux programs
into a type of their own: the one the policy derives for "linux" from the
type `qsl` runs in, or the one given with `qsl-exec -T TYPE`. The kernel
then enforces that type's rules.

`tools/secpol/qsl.policy` defines such a type, `qsl_linux_t`, learned with
`secpolgenerate` while the self-tests ran. `tools/secpol/merge.sh` adds it
to a policy learned for the rest of the system:

```sh
ssh root@target cat /dev/secpolgenerate/policy > learned.policy
tools/secpol/merge.sh learned.policy user_root_t > system.policy
mkqnximage ... --secpol=secure --policy=system.policy
```

## 14. Troubleshooting

| Message or symptom | What to do |
| --- | --- |
| `curl: (60) SSL certificate problem` | Set `CURL_CA_BUNDLE` ([section 1](#1-before-you-start)). Check the clock: certificates are dated. |
| `No space left on device` with space left | The file system is out of inodes: `df -i`. |
| `this image needs zstd` | Install `zstd` on the QNX side, or pick another tag. |
| `... has no version for linux/arm64` | The image exists only for other CPUs. |
| `ELF machine 62 does not match this CPU` | An x86-64 program. Use the aarch64 build. |
| `failed to load the interpreter /lib/ld-linux-aarch64.so.1` | A dynamic program started without a distribution. Run it in one: `qsl -e /mnt/qnx/path/program`. |
| `unsupported syscall N` | The program asked for something QSL does not provide. Most programs carry on without it. |
| `Too many open files` | QNX allows 1000 per process by default. Run `ulimit -n 4096` before `qsl`. |
| A program hangs or misbehaves | `qsl -v` logs what is not supported; `qsl -vv` logs every system call with its result. |
| A program crashes with `SIGSEGV` | `qsl -v` shows where. If it works with `qsl-exec -s` (every call trapping), please report it. |

An interrupted installation is cleaned up the next time the same name is
installed. To start over, delete `$QSL_HOME`.

## 15. Command reference

```text
qsl [-d NAME] [-u USER] [--cd DIR] [COMMAND...]
qsl [-d NAME] [-u USER] -e PROGRAM [ARGS...]
qsl --run NAME [ARGS...]
qsl --install NAME | --install docker:IMAGE[:TAG] [--name NAME]
qsl --import NAME TARBALL | --export NAME TARBALL
qsl --list | --list-online | --set-default NAME | --unregister NAME

-d, --distribution NAME   use NAME instead of the default
-u, --user USER           run as USER (as the distribution sees it)
    --cd DIR              start in DIR (a path in the distribution, or ~)
    --env NAME=VALUE      set an environment variable (repeatable)
    --cpus LIST           run only on these CPUs, e.g. 2-3
    --max-priority PRIO   highest QNX priority for real-time policies
-e, --exec                run PROGRAM directly, not through the shell
    --run NAME            run what a container image was made to run
-v, --verbose             log what the runtime does (-vv: every system call)
-l, --list                list installed distributions

QSL_HOME        where distributions live (default /data/qsl, or ~/.qsl)
CURL_CA_BUNDLE  CA certificates for downloads
```
