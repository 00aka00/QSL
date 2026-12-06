# Development

## Requirements

* A Linux machine for building and the host tests. Ubuntu 24.04 works;
  `tools/setup-ubuntu.sh` installs the aarch64 cross compiler, qemu-user and
  the other packages, and `tools/binfmt-aarch64.sh` registers qemu-user for
  aarch64 programs. The tests need qemu-user 9.2 or later; Ubuntu 24.04
  ships 8.2, which crashes in some of them. The static `qemu-aarch64` from
  a newer release's `qemu-user` package works: unpack it with `dpkg-deb -x`
  and pass its path to `tools/binfmt-aarch64.sh`.
* QNX SDP 8.0 for the QNX build, sourced with `qnxsdp-env.sh`.
* A QNX 8.0 aarch64 target reachable over ssh. Without hardware,
  `tools/qnx-vm.sh` builds a QEMU image from the SDP and boots it.

## Building

```sh
make                        # build/host: qsl and qsl-exec for this machine
make qnx                    # build/qnx-aarch64le: qsl and qsl-exec for QNX
make demo                   # the demo programs, next to the QNX build
```

Everything builds with `-Wall -Wextra -Werror`.

## Testing

```sh
make test                   # on Linux: x86_64 loader checks, then aarch64 under qemu-user
make test-distro            # Alpine: shell, apk, Python (needs network); DISTRO=ubuntu
tools/qnx-vm.sh build       # once: a QNX 8.0 VM image
tools/qnx-vm.sh run &       # boot it; ssh on 127.0.0.1:2222
make test-qnx               # the same tests on the QNX target
make test-distro-qnx        # the distribution tests on the QNX target
```

`make test` runs the guest programs in `tests/guest/` twice where it
matters: once on the fast path and once with every call trapping
(`qsl-exec -s`). On the QNX target `tools/qnx-test.sh` copies the build
and the guest programs over and runs `tests/run.sh` there. A test passes
when the program exits as expected and prints its `all ok` line.

| Test program | Covers |
| --- | --- |
| `hello.c` | loading: static, static-PIE and dynamic programs, a guest root |
| `proc.c` | threads, signals, registers across calls, fork, exec, wait, limits |
| `fs.c` | files, directories, `*at()` calls, links, the path cache |
| `mem.c` | memory committed as it is touched, protection changes, fork, deep stacks, `mincore` |
| `events.c` | epoll, eventfd, timerfd, signalfd, inotify, timers, futexes, message queues |
| `ipc.c` | System V shared memory, semaphores, message queues |
| `net.c` | interfaces through ioctl, netlink and `/proc`; TCP, UDP and Unix sockets; socket options |
| `pty.c` | pseudo-terminals, controlling terminals |
| `procfs.c` | `/proc` files, links and listings |
| `kern.c` | pidfds, seccomp, the kernel log, Linux AIO, io_uring, mounts, namespaces, ptrace |
| `calls.c` | waiting, resource limits, `statx`, robust mutexes, scheduling queries, `/sys` |
| `stress.c` | locks, signals, fork and mappings under concurrent load |
| `bench.c` | system call round trip: fast path, trapping, native |
| `services.sh`, `mounts.sh` | `systemctl` and `mount` inside a distribution |

`tests/distro.sh` installs a distribution with `qsl` and runs shells,
package managers and Python in it. `tests/hostile-tar.sh` builds an
archive that tries to write outside the root through `..`, absolute names
and links; everything in it must end up inside.

A new system call family comes with a check in `tests/guest/` and a case
in `tests/run.sh`.

### Linux Test Project

The LTP system-call tests run on the QNX target inside an Ubuntu root.
Build LTP for aarch64 with glibc, copy `testcases/bin` into the root under
`/opt/ltp/testcases/bin`, and run each test with `qsl-exec -r ROOT`,
`LTPROOT=/opt/ltp` and `LTP_TIMEOUT_MUL=10`. The emulated VM is slow:
allow a few minutes per test.

## Measuring

Count host calls, not lines. On QNX most system calls are messages to
servers, and some library functions that look free are not: `sysconf()`
is a message to procnto and `geteuid()` a kernel call. `tracelogger` on
the target and `traceprinter` from the SDP show the kernel calls an
operation makes. `tests/guest/bench.c` prints the round trip of a system
call; run the same static binary with `qsl-exec`, with `qsl-exec -s` and,
on Linux, natively.

## Source layout

| Path | Contents |
| --- | --- |
| `src/` | the runtime, `qsl-exec` ([architecture](architecture.md) has a file map) |
| `cli/` | the `qsl` command, its image puller, unpacker and `systemctl` |
| `tests/` | test runner, guest test programs, distribution tests |
| `tools/` | Linux setup, the QNX VM, the QNX test driver, the security policy |
| `demo/` | real-time isolation and security policy demonstrations |

## Demos

`make demo` builds them; copy `build/qnx-aarch64le` to the target.

* `rt-isolation.sh`: a native QNX control loop at FIFO 63 measures its
  wake-up latency while a Linux program asks for `SCHED_FIFO 99` and spins
  on every CPU. With QSL's limits off the loop stalls for the whole run;
  with the defaults it keeps running.
* `rt-pole.sh`: the same with a loop that balances a simulated pole, 1000
  corrections a second.
* `secpol.sh`: on a target with a security policy, a Linux program tries
  to set the clock, take FIFO 99, signal system processes and open the
  console, with and without the `qsl_linux_t` type.
* `ai/detect.py`: an ordinary Linux Python program that finds the vehicles
  in video frames with a YOLOX model on ONNX Runtime. Run it in a
  distribution with `numpy` and `onnxruntime` installed from pip; its
  header gives the arguments.

## Style

C11, the QNX and POSIX APIs, no other dependencies. Linux definitions are
prefixed `LX_` and `lx_`; host definitions keep their own names. Comments
say why, not what. Keep a change to one concern, with its test.
