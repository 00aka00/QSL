/* Syscall handler declarations. Every handler takes the six raw argument
 * registers and returns a Linux result (value or -LX_Exxx). */
#ifndef LX_SYS_H
#define LX_SYS_H

#include "qsl.h"

#define LX_SYSCALLS(X)                                                          \
    /* descriptors and I/O (sys_fs.c, sys_tty.c) */                             \
    X(read) X(write) X(readv) X(writev) X(pread64) X(pwrite64)                  \
    X(preadv) X(pwritev) X(preadv2) X(pwritev2) X(splice) X(tee) X(vmsplice)    \
    X(copy_file_range) X(readahead) X(syncfs)                                   \
    X(open) X(openat) X(close) X(lseek) X(dup) X(dup2) X(dup3) X(fcntl)         \
    X(pipe) X(pipe2) X(ioctl) X(fsync) X(ftruncate) X(sendfile)                 \
    X(stat) X(lstat) X(fstat) X(newfstatat)                                     \
    X(access) X(faccessat) X(faccessat2)                                        \
    X(getdents64) X(getcwd) X(chdir) X(fchdir) X(chroot)                        \
    X(mkdir) X(mkdirat) X(unlink) X(unlinkat) X(rename) X(renameat)             \
    X(readlink) X(readlinkat) X(umask) X(flock) X(fallocate) X(fdatasync) X(sync) \
    X(memfd_create) X(close_range) X(fadvise64) X(sync_file_range)              \
    /* metadata (sys_inode.c) */                                                \
    X(renameat2) X(symlink) X(symlinkat) X(link) X(linkat) X(mknodat)           \
    X(statx) X(chmod) X(fchmod) X(fchmodat) X(fchmodat2) X(chown) X(lchown) X(fchown) X(fchownat)     \
    X(utimensat) X(truncate) X(statfs) X(fstatfs)                               \
    X(name_to_handle_at) X(open_by_handle_at)                                   \
    X(setxattr) X(lsetxattr) X(fsetxattr) X(getxattr) X(lgetxattr) X(fgetxattr) \
    X(listxattr) X(llistxattr) X(flistxattr)                                    \
    X(removexattr) X(lremovexattr) X(fremovexattr)                              \
    /* memory (sys_mm.c) */                                                     \
    X(brk) X(mmap) X(munmap) X(mprotect) X(mremap) X(madvise) X(msync)         \
    X(mlock) X(munlock) X(mlockall) X(munlockall) X(mlock2)                     \
    X(mincore) X(process_vm_readv) X(process_vm_writev) X(remap_file_pages)     \
    X(cachestat)                                                                \
    /* identity (sys_proc.c) */                                                 \
    X(capget) X(capset)                                                         \
    /* processes and threads (sys_proc.c, futex.c) */                           \
    X(exit) X(exit_group) X(getpid) X(getppid) X(gettid) X(set_tid_address)     \
    X(set_robust_list) X(get_robust_list) X(futex)                              \
    X(pidfd_open) X(pidfd_send_signal) X(seccomp)                               \
    /* asynchronous I/O (aio.c, uring.c) */                                     \
    X(io_setup) X(io_destroy) X(io_submit) X(io_cancel) X(io_getevents)         \
    X(io_pgetevents) X(io_uring_setup) X(io_uring_enter) X(io_uring_register)   \
    X(clone) X(fork) X(vfork) X(execve) X(execveat) X(wait4) X(waitid) X(ptrace)          \
    X(getuid) X(geteuid) X(getgid) X(getegid) X(setuid) X(setgid)               \
    X(setreuid) X(setregid) X(setresuid) X(setresgid) X(getresuid) X(getresgid) \
    X(getgroups) X(setgroups) X(setpgid) X(getpgid) X(getsid) X(setsid)         \
    X(setfsuid) X(setfsgid)                                                     \
    /* signals (signal.c) */                                                    \
    X(rt_sigaction) X(rt_sigprocmask) X(rt_sigpending) X(rt_sigsuspend)         \
    X(rt_sigtimedwait) X(rt_sigreturn) X(sigaltstack) X(kill) X(tkill) X(tgkill) \
    /* sockets (sys_net.c) */                                                   \
    X(socket) X(socketpair) X(bind) X(listen) X(accept) X(accept4) X(connect)   \
    X(getsockname) X(getpeername) X(shutdown) X(setsockopt) X(getsockopt)       \
    X(sendto) X(recvfrom) X(sendmsg) X(recvmsg) X(sendmmsg) X(recvmmsg)         \
    /* waiting (sys_event.c) */                                                 \
    X(poll) X(ppoll) X(select) X(pselect6) X(eventfd) X(eventfd2)               \
    X(epoll_create) X(epoll_create1) X(epoll_ctl) X(epoll_wait) X(epoll_pwait)  \
    X(epoll_pwait2)                                                             \
    X(timerfd_create) X(timerfd_settime) X(timerfd_gettime)                     \
    X(signalfd) X(signalfd4)                                                    \
    X(inotify_init) X(inotify_init1) X(inotify_add_watch) X(inotify_rm_watch)   \
    /* everything else (sys_misc.c) */                                          \
    X(sched_yield) X(sched_getaffinity) X(getcpu) X(times)                      \
    /* scheduling (sched.c) */                                                  \
    X(sched_setaffinity) X(sched_setscheduler) X(sched_getscheduler)            \
    X(sched_setparam) X(sched_getparam) X(sched_get_priority_max)               \
    X(sched_get_priority_min) X(sched_rr_get_interval) X(setpriority)           \
    X(getpriority) X(sched_setattr) X(sched_getattr) X(ioprio_set) X(ioprio_get) \
    X(uname) X(sysinfo) X(prctl) X(arch_prctl) X(personality) X(syslog)     \
    X(reboot) X(vhangup)                                                     \
    X(sethostname) X(setdomainname)                                             \
    /* mounts and namespaces (mount.c) */                                       \
    X(mount) X(umount2) X(pivot_root) X(unshare) X(setns)                       \
    X(getrlimit) X(setrlimit) X(prlimit64) X(getrusage)                         \
    X(clock_gettime) X(clock_getres) X(clock_nanosleep) X(nanosleep)            \
    X(clock_settime) X(adjtimex) X(clock_adjtime)                               \
    /* POSIX timers (sys_timer.c) */                                            \
    X(timer_create) X(timer_settime) X(timer_gettime) X(timer_getoverrun)       \
    X(timer_delete) X(rt_sigqueueinfo) X(rt_tgsigqueueinfo)                     \
    X(getitimer) X(setitimer) X(alarm)                                          \
    X(gettimeofday) X(getrandom)                                                \
    /* POSIX message queues (sys_mq.c) */                                       \
    X(mq_open) X(mq_unlink) X(mq_timedsend) X(mq_timedreceive) X(mq_notify)     \
    X(mq_getsetattr)                                                            \
    /* System V IPC (sys_ipc.c) */                                              \
    X(shmget) X(shmat) X(shmdt) X(shmctl) X(semget) X(semop) X(semtimedop)      \
    X(semctl) X(msgget) X(msgsnd) X(msgrcv) X(msgctl)

/* Calls that may block run with the guest's signal mask, so that signals
 * can interrupt them (signal.c). The second list is never restarted after
 * a handler: Linux returns EINTR for them even with SA_RESTART. futex and
 * rt_sigsuspend manage their own wait. */
#define LX_BLOCKING(X)                                                          \
    X(read) X(readv) X(pread64) X(write) X(writev) X(pwrite64)                  \
    X(preadv) X(pwritev) X(preadv2) X(pwritev2)                                 \
    X(open) X(openat) X(ioctl) X(sendfile) X(wait4) X(waitid) X(flock)          \
    X(copy_file_range) X(splice) X(vmsplice)                                    \
    X(accept) X(accept4) X(connect) X(sendto) X(recvfrom) X(sendmsg) X(recvmsg) \
    X(sendmmsg) X(recvmmsg)
#define LX_BLOCKING_NORESTART(X)                                                \
    X(poll) X(ppoll) X(select) X(pselect6) X(epoll_wait) X(epoll_pwait)         \
    X(epoll_pwait2)                                                             \
    X(nanosleep) X(clock_nanosleep) X(rt_sigtimedwait) X(mq_timedsend)          \
    X(mq_timedreceive)

/* Calls the fast path leaves to the trap: they use or replace the trapped
 * context, change dispositions or wait with a temporary signal mask. */
#define LX_TRAP_ONLY(X)                                                         \
    X(exit) X(exit_group) X(clone) X(fork) X(vfork) X(execve) X(execveat)       \
    X(rt_sigaction) X(rt_sigsuspend) X(rt_sigreturn)                            \
    X(sigaltstack) X(kill) X(tkill) X(tgkill) X(ppoll) X(pselect6) X(epoll_pwait) \
    X(epoll_pwait2) X(rt_sigqueueinfo) X(rt_tgsigqueueinfo) X(io_uring_enter)   \
    X(io_pgetevents)

/* Calls whose first argument is a descriptor they do I/O on: EBADF for
 * an O_PATH one. */
#define LX_FD_IO(X)                                                             \
    X(read) X(write) X(readv) X(writev) X(pread64) X(pwrite64) X(ioctl)         \
    X(preadv) X(pwritev) X(preadv2) X(pwritev2)                                 \
    X(fsync) X(fdatasync) X(ftruncate) X(fchmod) X(fchown) X(getdents64)        \
    X(flock) X(fallocate) X(fadvise64) X(sync_file_range) X(sendfile)           \
    X(fsetxattr) X(fgetxattr) X(flistxattr) X(fremovexattr) X(bind)             \
    X(listen) X(accept) X(accept4) X(connect) X(getsockname) X(getpeername)     \
    X(shutdown) X(setsockopt) X(getsockopt) X(sendto) X(recvfrom) X(sendmsg)    \
    X(recvmsg) X(sendmmsg) X(recvmmsg)

/* Calls that return a new descriptor: one that lands in the runtime's band
 * (at or above lx_fd_base) is closed again and the call fails with EMFILE,
 * so the guest's limit is the one getrlimit tells it. */
#define LX_FD_NEW(X)                                                            \
    X(open) X(openat) X(dup) X(socket) X(accept) X(accept4) X(epoll_create)     \
    X(epoll_create1) X(eventfd) X(eventfd2) X(timerfd_create) X(signalfd)       \
    X(signalfd4) X(inotify_init) X(inotify_init1) X(memfd_create) X(mq_open)     \
    X(pidfd_open) X(io_uring_setup)

/* Calls that libcs, runtimes and tools probe for and do without: they get
 * ENOSYS without a log line. */
#define LX_ENOSYS_QUIET(X)                                                  \
    X(rseq) X(clone3) X(membarrier) X(pidfd_getfd) X(perf_event_open)       \
    X(fanotify_init) X(fanotify_mark) X(bpf) X(userfaultfd) X(kcmp)         \
    X(openat2) X(memfd_secret) X(landlock_create_ruleset)                   \
    X(landlock_add_rule) X(landlock_restrict_self) X(mbind) X(get_mempolicy)\
    X(set_mempolicy) X(migrate_pages) X(move_pages) X(add_key)              \
    X(request_key) X(keyctl) X(pkey_alloc) X(pkey_free) X(pkey_mprotect)    \
    X(process_madvise) X(futex_waitv) X(cachestat) X(map_shadow_stack)      \
    X(futex_wake) X(futex_wait) X(futex_requeue) X(lsm_get_self_attr)       \
    X(lsm_set_self_attr) X(lsm_list_modules) X(quotactl)                    \
    /* what /proc/config.gz says the kernel was built without (MODULES,  \
     * KEXEC, SWAP, BSD_PROCESS_ACCT): ENOSYS, as such a kernel answers */  \
    X(init_module) X(finit_module) X(delete_module) X(kexec_load)           \
    X(swapon) X(swapoff) X(acct)

/* Calls that administer a Linux kernel (the new mount API, rebooting, the
 * clock): there is none here, and the guest is not given QNX's in its
 * place. EPERM, as an unprivileged container gets. */
#define LX_REFUSED(X)                                                           \
    X(open_tree) X(move_mount) X(fsopen)                                        \
    X(fsconfig) X(fsmount) X(fspick) X(mount_setattr)                           \
    X(settimeofday)

/* sys_mm.c: mlock bookkeeping, for VmLck and munmap */
uint64_t lx_mm_locked_bytes(uint64_t vsize);
uint64_t lx_mm_locked_in(uintptr_t lo, uintptr_t hi);
uintptr_t lx_mm_lock_run(uintptr_t lo, uintptr_t hi, int *locked);
void lx_mm_unlocked(uintptr_t addr, size_t len);

#define LX_DECLARE(n) long lx_sys_##n(long *a);
LX_SYSCALLS(LX_DECLARE)
#undef LX_DECLARE

/* Helpers shared between syscall files. */
int lx_oflags_to_host(long f);
long lx_oflags_from_host(int f);
long lx_fsize_check(uint64_t len); /* RLIMIT_FSIZE for a new length: 0 or -EFBIG (sys_fs.c) */
int lx_tty_ioctl(int fd, unsigned long req, long arg, long *ret);
long lx_clock_id(long lx_clock, clockid_t *out); /* 0 or -EINVAL */
int lx_cred_root(void);             /* the guest has euid 0 */
int lx_cap_has(int cap);            /* the guest holds this capability (effective) */
int lx_fsid_differs(uint32_t *fu, uint32_t *fg); /* fs ids unlike the effective ones */
int lx_keepcaps(void);              /* PR_SET_KEEPCAPS (sys_misc.c) */
long lx_ns_check(unsigned long clone_flags); /* namespaces asked for: 0 or -errno (mount.c) */
void lx_ns_enter(unsigned long clone_flags);
void lx_userns_enter(void);         /* sys_proc.c */
long lx_userns_map(int gid, const char *text);
long lx_userns_setgroups(const char *text);
void lx_userns_show(int which, char *out, size_t cap); /* 0 uid_map, 1 gid_map, 2 setgroups */
long lx_cap_bset(int drop, long cap); /* PR_CAPBSET_READ/DROP (sys_proc.c) */
struct stat;
long lx_view_access(const struct stat *st, int mode, int effective); /* 1, or -EACCES (sys_inode.c) */
int lx_netif_ioctl(unsigned long req, void *arg, long *ret); /* 1 if it was a SIOC* request */
enum { LX_PROC_NET_DEV, LX_PROC_NET_ROUTE, LX_PROC_NET_IF_INET6 };
size_t lx_netif_proc(int which, char *out, size_t cap); /* a /proc/net file (netif.c) */
int lx_pty_open(long lx_flags);     /* a new master, as /dev/ptmx gives */
long lx_pidfd_new(int pid, long lx_flags); /* a pidfd (pidfd.c), close-on-exec */
int lx_pidfd_of(int fd, int *pid);  /* 1 if fd is a pidfd */
void lx_uring_settle(int fd);       /* before polling it (uring.c) */
/* An mmap of an io_uring descriptor: 1 with the memory object to map, -1
 * for a bad offset, 0 if fd is no ring. */
int lx_uring_mmap(int fd, uint64_t off, size_t len, int *mfd, off_t *moff);

/* Return a host call's result, mapping -1/errno to -LX_Exxx. */
#define LX_RET(expr)                                \
    do {                                            \
        long _r = (long)(expr);                     \
        return _r < 0 ? lx_err(errno) : _r;         \
    } while (0)

/* Resolve a guest path into `hp` or return the error from the handler. */
#define LX_RESOLVE(dirfd, gpath, flags, hp)                                          \
    do {                                                                             \
        long _e = lx_path_resolve((dirfd), (const char *)(gpath), (flags), &(hp));   \
        if (_e)                                                                      \
            return _e;                                                               \
    } while (0)

/* The same for a call that would change what the path names. The /proc
 * view is generated (procfs.c), with nothing behind it to change, and the
 * host's own /proc must not be reached instead: EPERM, as Linux answers
 * most such attempts. */
#define LX_RESOLVE_W(dirfd, gpath, flags, hp)                                        \
    do {                                                                             \
        LX_RESOLVE(dirfd, gpath, flags, hp);                                         \
        if ((hp).proc)                                                               \
            return -LX_EPERM;                                                        \
        if ((hp).ro)                                                                 \
            return -LX_EROFS;                                                        \
    } while (0)

#endif
