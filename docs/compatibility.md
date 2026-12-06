# Compatibility

What runs under QSL, what does not, and where it behaves differently from
Linux. Results are from QNX OS 8.0 on aarch64 in a QEMU virtual machine
unless a section says otherwise.

## Tested programs

On QNX, each with its output checked:

| Area | Programs |
| --- | --- |
| Distributions | Alpine (`apk`), Ubuntu 24.04 and Debian (`apt-get`, dpkg maintainer scripts and triggers), Void (`xbps`) |
| Build tools | GCC and G++ (dynamic, static, pthreads), make `-j4`, git (commit, merge, `gc`, `fsck`), Go (`go run`, `go build`) |
| Languages | Python 3 (threads, asyncio, subprocess, NumPy), Perl, Ruby, Node.js, Lua, jq |
| Data and tools | SQLite, xz, gzip, tar, OpenSSL, `file`, `diff`, `patch`, busybox and coreutils |
| Servers | nginx, Redis (`redis-benchmark`), Node.js HTTP |
| Terminal and system | tmux, `script`, `ps`, `top`, `ip`, `ss`, `strace`, `ssh-keygen`, curl over https |
| Container images | Node.js, nginx, Erlang, from Docker Hub with their entry points |

On a Linux test machine running the same runtime under qemu-user, also:
Fedora (`dnf`), Rocky (`microdnf`), openSUSE (`zypper`), AlmaLinux, Amazon
Linux, Kali; Java, Rust, PHP; images of PostgreSQL, MariaDB, Caddy,
Traefik, Prometheus, Grafana, NATS, HAProxy, memcached, Deno and Bun.

## Provided by the runtime

Some kernel facilities have no QNX counterpart, and the runtime carries
them out itself: ptrace (enough for `strace`), seccomp filters, io_uring
and Linux AIO, pidfds, bind and tmpfs mounts, mount, user and time
namespaces, ICMP echo sockets (`ping` for any user), file leases, System V
IPC.

## Not available

| Missing | Examples |
| --- | --- |
| 32-bit programs, programs for other CPUs | armhf, x86 |
| Kernel modules, eBPF, `perf` | drivers, `bpftrace` |
| cgroups, PID and network namespaces | Docker inside a distribution, Flatpak, snap |
| Breakpoints, single-stepping, attaching to a running process | `gdb`, `strace -p` (`strace PROGRAM` works) |
| systemd | QSL's `systemctl` runs services instead |
| Linux graphics, GPU and sound drivers | local X11/Wayland, CUDA (VNC and X forwarding work: they are TCP) |
| Packet sockets | `tcpdump` |
| Block-device file systems, overlayfs | ext4 images, loop devices |
| SVE | programs fall back to NEON |
| Setting interfaces or routes from Linux | configure the network on the QNX side |

## Differences from Linux

| Area | On QSL |
| --- | --- |
| Permissions | Root in a distribution is a view. QNX checks every access against the QNX user who started `qsl`, so users inside one distribution are not protected from each other. |
| Process list | A QNX user that is not root sees only its own processes in `/proc`; QNX gives only root the data of other processes. |
| Priorities | A program cannot raise its priority above the one it started with, unless `qsl` is given a higher cap. Nice values become strict QNX priorities rather than CFS weights, and scheduling calls affect only the calling process. |
| Clock | Setting the clock fails with `EPERM`; QNX's `CLOCKSET` ability is locked for Linux programs. |
| Signals | All 33 real-time signals work. A program killed by a core-dumping signal gets the core bit in its wait status, but QNX writes no core file. |
| Pipes | Fixed 64 KiB capacity; `F_SETPIPE_SZ` cannot change it. |
| Descriptors | 1000 per process by default (`ulimit -n` or `procnto -F` raises it), of which the runtime keeps 64. |
| Message queues | 32 priorities (Linux has 32768). |
| inotify | Events come from QNX's `fsevmgr`. They arrive a few milliseconds late, may be merged under load, and there is no `IN_Q_OVERFLOW`. |
| Shared file mappings | Coherent with `read` and `write` in the process that maps the file. A process that only writes the file is seen late by another that only maps it. |
| Record locks | QNX's. On a set-group-ID file without group execute permission QNX enforces them as mandatory locks, which Linux no longer does. |
| CPU time | All of it is reported as user time. |
| Device nodes | Cannot be created; `/dev` is QNX's. |
| Extended attributes | Not supported. |

## Linux Test Project

The LTP system-call suite (LTP 20260930, 1552 tests, built for aarch64
with glibc), run on QNX inside the Ubuntu 24.04 root, as root, with
`LTP_TIMEOUT_MUL=10`:

| Result | Tests |
| --- | --- |
| Pass | 981 |
| Not applicable (`TCONF`) | 347 |
| Do not pass | 224 |

`TCONF` means the test looked for a feature and did not find it. QSL's
`/proc/config.gz` describes what QSL provides, so these checks see the
truth: namespaces, cgroups, keyrings, BPF, NUMA, newer system calls, and
88 tests of calls aarch64 does not have on any kernel.

Of the 224 that do not pass, 155 make a loop device and a block file
system (`fsync01`, `openat02`, `rename01`). The other 69:

| Cause | Examples |
| --- | --- |
| QNX behaves differently | pipe capacity, setting the clock, the sticky bit for non-root, `CLONE_VM` without `CLONE_THREAD`, 32 message-queue priorities, mandatory locks, device nodes, no system CPU time |
| Restricted by default for safety | raising priority (`nice01`, `sched_setparam02`), which pass with `qsl-exec -p 63` |
| Too slow on the emulated VM | `fork13` forks a million processes; `clock_gettime03` allows 10 ms around a `fork` |
| Missing from the test environment | the TUN driver, `ip` in the root |
| Not implemented | `EPOLLPRI` on mountinfo, `MAP_GROWSDOWN` guard gaps, the new mount API, the keyring, `setns` into new namespaces |

## Performance

Measured on the emulated VM, where every kernel call costs about 50 µs,
so only the ratios mean anything. The same benchmark was built as a
native QNX program and as a static Linux program run under QSL (median of
three runs):

| Operation | QSL / native QNX |
| --- | --- |
| `read`, `write`, `pread`, `pwrite` | 1.03-1.07 |
| `stat`, `fstat`, `lseek` | 0.9-1.05 |
| `mmap` + `munmap` | 1.01 |
| file throughput | 1.0 |
| pipe round trip | 1.14 |
| `open` + `close` | 1.32 |
| thread create + join | 1.5 |
| `creat` + `unlink` | 2.0 |
| `fork` + `wait` | 2.7 |
| `fork` + `exec` + `wait` | 3.3 |

The same Lua 5.4.7 and SQLite 3.49.1 sources, built for QNX and for Linux:

| Workload | Native QNX | QSL |
| --- | --- | --- |
| Lua: loops, tables, strings, closures | 2.9-3.8 s | 2.7-3.1 s |
| SQLite: 200,000 rows inserted, indexed, queried | 27-33 s | 24-41 s |
| SQLite: 300 transactions, each with an fsync | 3.9 s | 7.8 s |

Computation runs at native speed: the CPU executes the program itself.
Starting processes costs the most, because QNX's `fork` copies all
committed private memory (the runtime's included) and every `exec` starts
the runtime again. Scripts that start thousands of small programs, such as
`./configure`, notice it; servers and long-running programs do not.
