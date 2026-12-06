# How QSL works

QSL runs Linux programs on QNX OS 8.0 the way WSL1 runs them on Windows:
the CPU executes the Linux code directly, and every Linux system call is
caught and carried out with QNX services. There is no virtual machine and
no instruction emulation.

```
 QNX shell ── qsl ── install, list, run ─────────────────────────┐
                                                                  ▼
 ┌──────────────── one QNX process per Linux process ─────────────────┐
 │  Linux program (unmodified)       qsl-exec runtime (C, QNX libc)   │
 │    svc #0 ── patched ──▶ b stub ──▶ fast path ──┐                  │
 │    svc #0 ── patched ──▶ udf ── SIGILL ─────────┴──▶ lx_dispatch() │
 └───────────────────────────────┬────────────────────────────────────┘
                                 │ shared futexes, System V IPC, pids
                                 ▼
                 per-user tables in shared memory (/dev/shmem)
```

There are two programs. `qsl` (`cli/`) is the command users type: it
manages distributions and container images and starts programs in them.
`qsl-exec` (`src/`) is the runtime: it loads one Linux program into the
current QNX process and translates its system calls. A Linux `execve`
starts a new `qsl-exec`.

## Loading a program

`main.c`, `elf_load.c` and `stack.c` map the program and its dynamic
linker, patch their code (below), build the Linux initial stack (argv,
environment, auxiliary vector with `AT_RANDOM`, `AT_HWCAP` and the rest)
and jump to the entry point. `AT_HWCAP` carries the CPU features QNX
recorded at boot, so OpenSSL and other libraries choose their accelerated
code as they would on Linux. `#!` scripts are followed as the Linux kernel
follows them.

## Catching system calls

`patch.c` rewrites every `svc #0` in the program's code into a branch to
a stub of its own: seven instructions in a chunk mapped within ±128 MiB
of the code. Where no stub is in range, or where the code around the call
would not survive a stub (it reads below its stack pointer right after the
call, or unmaps its own stack), the call becomes `udf` instead, and the
runtime handles the `SIGILL`. Only `SHF_EXECINSTR` sections are scanned,
because `.rodata` often shares the executable segment. Code that appears
later (the dynamic linker, `dlopen`, JIT compilers) is patched in `mmap`
and `mprotect` before it becomes executable.

The fast path (`fast_aarch64.S`, `fast.c`) saves the registers the kernel
would preserve on a per-thread stack and calls the dispatcher directly: no
signal and no mask change. Calls that need the trapped context (signal
returns, changes of disposition, waits with a temporary mask) go back to
the stub, which then executes the trap. A blocking call runs with the
guest's signal mask; a signal that arrives meanwhile is recorded and
delivered by a second trap right after the call, and `SA_RESTART` sends the
call back to the stub with its arguments.

`dispatch.c` holds one table indexed by the Linux system call number. The
handlers are declared once in the `LX_SYSCALLS` list in `lx_sys.h`. Every
call runs under a recovery point, so a bad guest pointer gives `EFAULT`,
as on Linux, instead of killing the process.

## The thread pointer

QNX reloads `tpidr_el0` with its own TLS pointer on every return to user
mode, interrupts included, so a guest can never own the register. It stays
the runtime's. The guest's value lives in the runtime's TLS at a fixed
offset, and the patcher rewrites the guest's `mrs`/`msr tpidr_el0` into
stubs that load and store that slot. Not switching the register also makes
every system call cheaper.

## Threads and futexes

`clone(CLONE_THREAD)` makes one QNX thread (`thread.c`). Each thread has a
block holding its `struct lx_thread`, its signal stack and its fast-path
stack, each behind a guard page. A new thread starts in a trampoline that
loads the full guest register set, like a signal return.

Futexes (`futex.c`) are hashed wait queues; each waiter sleeps on its own
semaphore. A futex in memory shared between processes is named by its
mapped object and offset, which all processes agree on, and its waiters
register in a table in shared memory, one for each QNX user, so a wake
from any process reaches them. Timeouts are deadlines on
`CLOCK_MONOTONIC` or `CLOCK_REALTIME`, as Linux defines them.

## Processes

`fork` is a host `fork()` inside the trap handler (`sys_proc.c`). Every
global lock of the runtime is taken before it and reset in the child.
`vfork` children share their parent's memory until they exec or exit, and
the parent waits for that, as glibc's `posix_spawn` expects.

`execve` starts a new `qsl-exec` on the program. The caller opens the
program and its interpreter first, so a missing one fails in the caller
with Linux's errno, and hands over the open descriptors, its path cache,
its signal state and its name. A memfd, `/proc/self/exe` and `fexecve` work
the same way. A QNX program started from Linux (an ELF that names QNX's
dynamic linker) is run natively, with the same descriptors, so QNX tools
join Linux pipelines.

Process ids are the low 29 bits of QNX's (`pid.c`): QNX numbers processes
by slot and generation, and on a busy system its ids pass 2^30, which
robust mutexes cannot store. Thread ids come from a shared table between
2^29 and 2^30, so they never collide with a process id.

## Signals

`signal.c` keeps the guest's `sigaction` table and mirrors it in the host.
Runtime code runs with asynchronous signals blocked, guest code with the
guest's mask. Delivery builds a real Linux `rt_sigframe` (siginfo,
ucontext, FP/SIMD record) on the guest stack or its alternate stack, and
`rt_sigreturn` reads it back.

QNX has 16 real-time signals and Linux 33. Linux's lowest 16 map to QNX's,
its highest to QNX's spare user signals, and the 11 in between travel as
one QNX signal carrying a value that names them. QNX discards an ignored
signal even while it is blocked, where Linux keeps it pending, so the
runtime catches ignored signals and drops them itself.

Timer and message-queue notifications (`notify.c`) arrive as pulses on a
channel of the runtime's own, read by one thread that blocks every signal:
QNX's `SIGEV_THREAD` starts a thread per notification, and a signal sent
to the process can reach such a thread before it has blocked anything.

## Paths and mounts

`path.c` resolves guest paths one component at a time inside the
distribution's root; `..` and absolute symbolic links stay inside it. A
mount table maps `/dev`, `/proc` and `/mnt/qnx` (the QNX root) to host
paths, and holds the bind mounts and tmpfs mounts guests make (`mount.c`).
A mount namespace is a table in shared memory; `unshare -m` makes a new
one.

On QNX every lookup is a message to a file system, so what each component
turned out to be is remembered. The cache is invalidated by a change
counter that all of a user's QSL processes share and that `unlink`,
`rmdir` and `rename` advance, and after one second in any case, for
changes made from the QNX side.

## Memory

`sys_mm.c` translates `mmap`, `mprotect` and friends, patching code as it
becomes executable. QNX has no `mremap`; the runtime shrinks, grows in
place or moves. `MADV_DONTNEED` maps private anonymous ranges afresh so
they read back as zero.

QNX commits anonymous memory when it is mapped, while Linux programs
reserve large regions (thread stacks, Go and Java heaps) and touch little
of them. `lazy.c` commits such reservations page by page as they are
touched.

QNX's shared file mappings are not kept coherent with `read` and `write`
of the same file. `filemap.c` keeps them in step within a process: data
written through a descriptor is copied into the mappings, data read is
taken from them, and the part of a mapping past the end of the file faults
with `SIGBUS` until the file grows.

## Descriptors and events

`fd.c` keeps per-descriptor state: the guest path, an emulated object for
Linux-only kernel objects, and the runtime's own descriptors, which live
in the top 64 slots of the limit where the guest cannot see or close them.

`epoll` is built on `poll` (`sys_event.c`). Edge-triggered entries report
each event once and re-arm when the guest does I/O on the descriptor. A
wait matches what `poll` reported by entry, not by descriptor number,
since another thread may have closed and reused the number. `eventfd`,
`timerfd` and `signalfd` are runtime objects whose readiness is a byte in a
socket pair. `inotify` passes through to QNX's `fsevmgr`.

Sockets (`sys_net.c`) are QNX's own stack, with addresses, options, flags
and control messages (`SCM_RIGHTS`, `SCM_CREDENTIALS`, `IP_PKTINFO`, ...)
translated. Unix socket paths resolve inside the root; abstract names
become hidden files. Netlink route sockets (`netlink.c`) answer `ip addr`,
`ip route` and `getifaddrs` from QNX's interface list.

## /proc and /sys

QNX's `/proc` has a different layout, so guest paths below `/proc` never
reach it. `procfs.c` generates each file on open into an unlinked
temporary file, so `read`, `fstat` and `mmap` work unchanged. Process data
comes from QNX (`DCMD_PROC_INFO`, `/proc/PID/as`); a QSL process is shown
by its Linux name and command line, so `ps` and `top` list Linux programs.
`/sys` has what programs look for: CPU lists and topology, network
interfaces.

## Kernel state that QNX does not keep

Some Linux behaviour needs state shared between processes that no QNX
server holds. The runtime keeps it in tables in shared memory, one set for
each QNX user (`busy.c`): which programs are running (for `ETXTBSY`), file
leases, record-lock waits (for `EDEADLK`), how a process died (the core
bit), peak memory of exited children, signals sent while a process was in
`execve`, and `/proc/sys` settings. System V IPC (`sys_ipc.c`) is emulated
whole the same way, since QNX's libc does not have it.

Other kernel facilities are carried out by the runtime in the process that
uses them: ptrace for `strace` (`ptrace.c`, the traced process stops
itself and answers its tracer), seccomp filters (`seccomp.c`), io_uring
and Linux AIO (`uring.c`, `aio.c`), pidfds, and time namespaces.

## Identity

`qsl` starts `qsl-exec -i UID:GID`, usually `0:0`: the guest sees the QNX
user under those ids. `set*id` calls follow Linux's rules but change only
the view; QNX still checks every access against the real QNX user. Package
managers that insist on root work, and nothing gains QNX privileges.

## The qsl command

`qsl.c` keeps distributions under `$QSL_HOME/distros/NAME/{rootfs,distro.conf}`
and starts shells and commands with a clean Linux environment. `oci.c`
pulls container images from registries (token, manifest lists, the
linux/arm64 image) and checks the SHA-256 of every blob. `untar.c` unpacks
archives so that no entry lands outside the root, and applies layer
whiteouts. `systemctl.sh` is built into `qsl` and installed into each
distribution: it runs services from their unit files, since systemd needs
to be process 1 of a Linux kernel.

## Security model

The Linux program and the runtime share one address space, so the runtime
cannot protect itself from the program. The security boundary is the QNX
process, enforced by the kernel:

* `qsl-exec` gives up the QNX abilities Linux programs never need (I/O
  privileges, interrupts, physical memory, setting the clock, rebooting,
  reaching into other processes) and locks them, even when started as QNX
  root (`sched.c`). `-U` keeps them, for tests.
* Linux real-time priorities map to QNX priorities up to a cap, and a CPU
  run mask can confine the process; both hold for every thread and child.
* On a system with a QNX security policy, `qsl-exec` switches to the type
  the policy derives for "linux" (or `-T TYPE`). `tools/secpol/qsl.policy`
  is such a type.
* Linux root inside a distribution is only a view of the QNX user.
* Downloads are checked against the publisher's SHA-256 or the registry's
  digests.

QSL is meant for the non-safety-critical side of a QNX system. It is not
for safety paths.

## QNX facts the design rests on

| Question | Answer on QNX 8.0 |
| --- | --- |
| Can a `udf` `SIGILL` be caught, its context edited and resumed? | Yes |
| Does `tpidr_el0` keep a value user code writes? | No: reset on every return to user mode |
| Does a handler's `uc_sigmask` become the mask on return? | No: QNX restores a copy after `struct _sighandler_info`; the runtime writes that copy and checks the layout at startup |
| Flag values (`PROT_*`, `MAP_*`, `O_*`, errno, signals) | Different from Linux; all translated |
| File mappings past the end of the file | Refused (`ENXIO`); the rest is mapped anonymously |
| Directory descriptors | Only `O_DIRECTORY` ones work as `*at()` dirfds, and those cannot list the directory; a second descriptor does |
| `struct itimerspec` | `it_value` first, the reverse of Linux |
| System V IPC | Declared in the headers, missing from libc: emulated |
| Signals 57-64 | Used inside libc; unblocking them kills the process |
| `sysconf()`, `geteuid()` | A message and a kernel call: the runtime asks each once |
| Open descriptors | Each one costs every `fork` and exit a few kernel calls: the runtime keeps few |

## Source map

| File | What it does |
| --- | --- |
| `main.c`, `elf_load.c`, `stack.c` | loading a program |
| `patch.c`, `fast.c`, `fast_aarch64.S`, `trap.c`, `dispatch.c` | catching system calls |
| `thread.c`, `futex.c` | threads, futexes |
| `sys_proc.c`, `pid.c`, `carry.c` | fork, exec, wait, ids |
| `signal.c`, `notify.c`, `sys_timer.c` | signals, timers |
| `path.c`, `mount.c` | guest paths, mounts, namespaces |
| `sys_fs.c`, `sys_inode.c`, `fd.c`, `ofd.c`, `seals.c` | files and descriptors |
| `sys_mm.c`, `lazy.c`, `filemap.c` | memory |
| `sys_event.c`, `sys_net.c`, `netlink.c`, `netif.c`, `sys_tty.c` | events, sockets, terminals |
| `sys_ipc.c`, `sys_mq.c` | System V IPC, POSIX message queues |
| `procfs.c`, `host_proc.c` | `/proc` and `/sys` |
| `busy.c` | state shared between processes |
| `ptrace.c`, `seccomp.c`, `uring.c`, `aio.c`, `pidfd.c` | kernel facilities carried out in process |
| `sched.c` | priorities, CPU masks, abilities, security type |
| `hostlib.c` | QNX libraries loaded on first use |
| `arch/*.h`, `cpu_*.c`, `lx_linux.h` | architecture and Linux ABI definitions |

## Prior art

* [qnx-subsystem-for-linux](https://github.com/Kapina-Dev/qnx-subsystem-for-linux)
  (formerly Alpine-on-QNX): 32-bit ARM Linux programs on BlackBerry 10.
  QSL shares no code with it.
* WSL1, FreeBSD's Linuxulator, illumos LX zones: Linux ABI layers on other
  kernels.
