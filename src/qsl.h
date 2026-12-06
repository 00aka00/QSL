/* QSL (QNX Subsystem for Linux): run unmodified Linux ELF programs on QNX.
 * Runtime-wide declarations. Internal symbols use the lx_ prefix. */
#ifndef QSL_H
#define QSL_H

#include <limits.h>
#include <pthread.h>
#include <semaphore.h>
#include <setjmp.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/uio.h>

#if defined(__QNXNTO__) || defined(__QNX__)
#define LX_HOST_QNX 1
#else
#define LX_HOST_QNX 0
#endif

#if defined(__aarch64__)
#define LX_ARCH_NAME "aarch64"
#elif defined(__x86_64__)
#define LX_ARCH_NAME "x86_64"
#else
#error "QSL supports aarch64 and x86_64 only"
#endif

#include "lx_linux.h"

/* ---- logging (util.c) --------------------------------------------------- */
/* Messages go to a private duplicate of stderr, so a guest that closes or
 * redirects fd 2 does not silence the runtime. */
void lx_log_init(void);
void lx_log(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
_Noreturn void lx_die(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
#define LXLOG(lvl, ...) do { if (lx_proc.verbose >= (lvl)) lx_log(__VA_ARGS__); } while (0)

/* The host's page size, asked once: on QNX every sysconf() is a message to
 * procnto, and mmap alone needs it three or four times. */
extern size_t lx_page_size_v;
long lx_page_size_ask(void);
static inline size_t lx_pagesize(void)
{
    size_t p = __atomic_load_n(&lx_page_size_v, __ATOMIC_RELAXED);
    return __builtin_expect(p != 0, 1) ? p : (size_t)lx_page_size_ask();
}

/* Host errno -> negated Linux errno, ready to return from a handler. */
long lx_err(int host_errno);

/* ---- process-wide state ------------------------------------------------- */
/* Identity view (sys_proc.c). With a view, the guest sees the QNX user under
 * other ids (normally root inside a distro), like fakeroot: set*id calls
 * change only what the guest sees, and the QNX user's own files appear to
 * belong to the guest's base ids. QNX permissions still apply to the real
 * user (docs/architecture.md, "Security model"). */
struct lx_ident {
    int      view;
    uint32_t ruid, euid, suid, rgid, egid, sgid;   /* what the guest sees */
    uint32_t base_uid, base_gid;                   /* the view of the QNX user */
};

struct lx_proc {
    int       verbose;              /* 0 quiet, 1 loader, 2 syscalls, 3 patch sites */
    int       patch;                /* rewrite syscall instructions (0 = native self-test) */
    int       fast;                 /* branch stubs (fast path); 0 = every call traps */
    struct lx_ident ident;
    char      self[PATH_MAX];       /* host path of the qsl binary (for execve) */
    char      root[PATH_MAX];       /* host path of the guest root, "" = host / */
    size_t    root_len;
    char      cwd[PATH_MAX];        /* guest view of the working directory */
    char      exe[PATH_MAX];        /* guest path of the main executable */
    char      comm0[16];            /* the last part of the name execve was given: comm, as Linux */
    uintptr_t brk_start;            /* program break (sys_mm.c) */
    uintptr_t brk_cur;
    uintptr_t brk_mapped;
    uintptr_t exe_lo, exe_hi;       /* the main program's image */
    uintptr_t stack_lo, stack_hi;   /* the main thread's stack */
};
extern struct lx_proc lx_proc;

void lx_ident_init(uint32_t uid, uint32_t gid);
void lx_ident_exec(uint32_t ruid, uint32_t euid, uint32_t rgid, uint32_t egid);
/* Scheduling and resource controls (sched.c). */
void lx_sched_init(const char *cpus, const char *prio, int keep_abilities, const char *secpol_type);
void lx_sched_exec_args(char *cpus, size_t clen, char *prio, size_t plen);
int lx_sched_rtprio_limit(void);
int lx_sched_nice_limit(void);
/* The process's name as /proc/self/comm shows it (sys_misc.c). */
void lx_proc_comm(char out[16]);
/* Give back the guest's LD_* variables that execve hid from the host's
 * dynamic linker (sys_proc.c). */
void lx_env_restore(char **env);
uint32_t lx_uid_to_guest(uid_t u);
uint32_t lx_gid_to_guest(gid_t g);
uint32_t lx_owner_to_guest(uid_t u); /* of a file */
uint32_t lx_group_to_guest(gid_t g);
int lx_view_gives(void); /* does lx_view_own() do something? */
void lx_view_own(int dirfd, const char *path, int fd);
uid_t lx_uid_to_host(uint32_t u);
gid_t lx_gid_to_host(uint32_t g);

/* ---- across execve (carry.c) ---------------------------------------------- */
struct lx_thread;
struct lx_carry {
    unsigned char *p;
    size_t len, cap;
    int oom;
};
enum {
    LX_CARRY_NNP = 1, LX_CARRY_SECCOMP_STRICT, LX_CARRY_SECCOMP_FILTER, LX_CARRY_HOSTNAME,
    LX_CARRY_DOMAINNAME, LX_CARRY_MOUNTS, LX_CARRY_TRACE, LX_CARRY_LIMITS, LX_CARRY_PAIRS,
    LX_CARRY_TIMENS, LX_CARRY_RUSAGE, LX_CARRY_NSIDS, LX_CARRY_FUTEX,
};
void lx_fd_set_pair(int fd, int host_pid); /* a socketpair end (fd.c) */
int lx_fd_pair(int fd);                     /* its maker's host pid, 0 if none */
void lx_fd_carry(struct lx_carry *c);
void lx_fd_carry_in(const void *data, size_t len);
void lx_carry_put(struct lx_carry *c, uint32_t tag, const void *data, size_t len);
int lx_carry_save(void);            /* a descriptor in the band; -1 nothing to carry; -2 failed */
void lx_carry_load(int fd, struct lx_thread *main_thread); /* in the new program */
void lx_misc_carry(struct lx_carry *c);
void lx_misc_carry_in(int tag, const void *data, size_t len);
int lx_futex_table_fd(void);                              /* the shared futex table's, or -1 (futex.c) */
void lx_futex_carry_in(const void *data, size_t len);
void lx_seccomp_carry(struct lx_carry *c);
void lx_seccomp_carry_in(struct lx_thread *t, int tag, const void *data, size_t len);
void lx_path_carry(struct lx_carry *c);
void lx_path_carry_in(int tag, const void *data, size_t len);

/* ---- ptrace (ptrace.c) ---------------------------------------------------------- */
struct lx_siginfo;
extern int lx_trace_on;              /* this process is traced: calls take the trap */
long lx_trace_call(struct lx_thread *t, void *uc, long nr, long a[6]); /* a call, with its stops */
int lx_trace_signal(struct lx_thread *t, void *uc, int sig, struct lx_siginfo *si); /* 0: dropped */
int lx_trace_self_signal(struct lx_thread *t, int sig); /* 1: the tracer dropped it */
void lx_trace_fork_prepare(unsigned long clone_flags);
void lx_trace_forked(long id);       /* the parent, after fork/clone */
void lx_trace_fork_child(void);
void lx_trace_thread_start(struct lx_thread *t, void *uc);
void lx_trace_exit_thread(struct lx_thread *t, int code);
void lx_trace_exit_group(int code);
void lx_trace_carry(struct lx_carry *c);
void lx_trace_carry_in(const void *data, size_t len);
void lx_trace_exec_start(uintptr_t entry, uintptr_t sp);
int lx_trace_is_tracer(void);
int lx_trace_table(void);           /* the ptrace table, made if missing (wait4 on the Linux test host) */
long lx_trace_wait4(long *a, int host_opts, int (*status_of)(int), int *from_host); /* (rusage: the caller's) */
long lx_trace_mem(int pid, uintptr_t addr, void *buf, size_t len, int write); /* bytes, or -errno */

/* ---- seccomp (seccomp.c) ------------------------------------------------------ */
/* 1 if a filter decided the call: its result is in *ret. */
int lx_seccomp_check(struct lx_thread *t, long nr, const long a[6], long *ret);
long lx_seccomp_prctl(int set, long mode, long arg);
int lx_seccomp_mode(void);
int lx_seccomp_filters(void);
int lx_no_new_privs(void);          /* sys_misc.c */

/* ---- loader (elf_load.c, stack.c) --------------------------------------- */
struct lx_image {
    uintptr_t bias;          /* added to every p_vaddr (0 for ET_EXEC) */
    uintptr_t entry;         /* entry point, already biased */
    uintptr_t phdr;          /* in-memory address of the program headers */
    size_t    phnum;
    size_t    phent;
    uintptr_t lo, hi;        /* mapped range */
    char      interp[256];   /* PT_INTERP as written in the file, "" if static */
};

/* Load the ELF file at host path `path`. Returns 0 or -1 (already logged). */
int lx_elf_load(int fd, const char *path, struct lx_image *img); /* closes fd */

/* Build the Linux initial stack; returns the entry stack pointer. */
uintptr_t lx_build_stack(int argc, char **argv, char **envp,
                         const struct lx_image *exe, const struct lx_image *interp,
                         const char *execfn);

uintptr_t lx_hwcap(void); /* AT_HWCAP */

_Noreturn void lx_enter(uintptr_t entry, uintptr_t sp);

/* ---- CPU state (cpu_<arch>.c) ------------------------------------------- */
/* Whole-context conversion between a host ucontext_t and struct lx_cpu,
 * and Linux signal frames on the guest stack. */
void lx_cpu_from_uc(struct lx_cpu *c, const void *uc);
void lx_cpu_to_uc(void *uc, const struct lx_cpu *c);
uintptr_t lx_cpu_get_sp(const struct lx_cpu *c);
void lx_cpu_set_sp(struct lx_cpu *c, uintptr_t sp);
void lx_cpu_after_syscall(struct lx_cpu *c, long ret); /* set result, step over the trap */

/* Push a Linux rt_sigframe below `sp` holding `c`, and point `c` at the
 * handler with the Linux calling convention. */
void lx_sigframe_push(struct lx_cpu *c, uintptr_t sp, int sig, const struct lx_siginfo *si,
                      uint64_t old_mask, const struct lx_stack *ss,
                      uintptr_t handler, uintptr_t restorer);
/* Load `c` from the frame at the guest sp (rt_sigreturn); returns the mask. */
uint64_t lx_sigframe_pop(struct lx_cpu *c);

/* Code for the default signal return trampoline (rt_sigreturn). */
extern const unsigned char lx_sigreturn_code[];
extern const size_t lx_sigreturn_code_len;
#if defined(__aarch64__)
extern const unsigned char lx_sigreturn_linux[]; /* the kernel's bytes, for unwinders */
extern const size_t lx_sigreturn_linux_len;
#endif

/* Execute the resume instruction (thread start); see trap.c. */
void lx_cpu_resume_trap(void);

/* ---- threads (thread.c) ------------------------------------------------- */
/* Per-thread runtime context. It lives at the base of an aligned block of
 * LX_SIGSTACK_SIZE bytes that also holds the thread's runtime stacks, so
 * the runtime finds it from the stack pointer alone, cheaply and from any
 * signal handler. The top LX_FAST_STACK_SIZE bytes are the fast path's
 * stack; the signal stack the trap handler runs on lies below (thread.c). */
#define LX_SIGSTACK_SIZE (512u * 1024u)
#define LX_FAST_STACK_SIZE (128u * 1024u)

/* Siginfos the runtime itself raised (POSIX timers, sigqueue to this
 * process, mq_notify) and that are on their way to a handler: signal.c. */
#define LX_RAISED 8
struct lx_raised {
    uint32_t state[LX_RAISED];  /* 0: free; 1: being written or read; else waiting */
    struct lx_siginfo info[LX_RAISED];
};

struct lx_thread {
    /* The first two fields are read by the fast path's assembly code
     * (fast_aarch64.S); their offsets are fixed. */
    uint64_t  sigmask;          /* the guest's signal mask (signal.c) */
    volatile uint64_t pending;  /* signals caught while the runtime ran */

    int       tid;              /* Linux tid reported to the guest */
    char      comm[16];         /* PR_SET_NAME; "" = the program's name */
    int       is_main;
    pthread_t pt;
    struct lx_thread *next;     /* registry or free list (thread.c) */

    /* Current trap: handlers that rewrite the whole context (rt_sigreturn,
     * fork with a new stack) use `uc` and set `uc_replaced`. */
    void     *uc;
    int       uc_replaced;
    const void *host_si;        /* siginfo of the host handler running (signal.c) */
    jmp_buf *fault_jb;          /* set while a syscall runs: a fault on a guest
                                 * pointer returns EFAULT (dispatch.c) */
    int pushing_frame;          /* writing a signal frame onto the guest's stack */
    int nice, sched_policy;     /* the guest's view (sched.c); new threads inherit them */
    uint64_t dl_runtime, dl_deadline, dl_period; /* SCHED_DEADLINE's (sched.c) */
    int seccomp_mode;           /* 0, 1 strict, 2 filter (seccomp.c); inherited too */
    const struct lx_seccomp *seccomp; /* the newest filter, or NULL */

    /* Signals (signal.c). */
    struct lx_siginfo pinfo[LX_NSIG];
    struct lx_stack altstack;   /* guest sigaltstack */
    uint64_t  saved_mask;       /* rt_sigsuspend: mask to restore after the handler */
    int       has_saved_mask;
    struct lx_raised raised;    /* siginfos the runtime raised for this thread */
    volatile unsigned char owed[LX_NSIG]; /* host signals to send again for them (signal.c) */

    /* Thread start and exit (thread.c). */
    struct lx_cpu start;        /* registers the new thread starts with */
    uintptr_t start_tp;
    int      *clear_tid;        /* CLONE_CHILD_CLEARTID */
    struct lx_robust_head *robust; /* set_robust_list */
    sigjmp_buf exit_jb;

    /* futex.c: each thread sleeps on its own semaphore. */
    sem_t     futex_sem;
    volatile int futex_waiting;
#if LX_HOST_QNX
    timer_t kick;               /* signal.c */
    int has_kick;
#endif
    sem_t *volatile futex_wait_sem; /* what a signal posts instead (a shared futex's slot) */
};

_Static_assert(offsetof(struct lx_thread, sigmask) == 0 &&
               offsetof(struct lx_thread, pending) == 8,
               "fast_aarch64.S depends on these offsets");

/* The guest's thread pointer. The host kernel owns the thread pointer
 * register: QNX puts the runtime's TLS pointer back into tpidr_el0 on
 * every return to user mode, interrupts included. So the guest's value
 * lives in the runtime's own TLS, and the patcher rewrites the guest's
 * mrs/msr tpidr_el0 into stubs that load and store it at lx_tls_offset()
 * from the register (patch.c). The register itself is never changed, so
 * runtime code, signal handlers included, can always use TLS and libc. */
struct lx_tls {
    uintptr_t guest_tp;         /* what the guest reads from tpidr_el0 */
    struct lx_thread *self;     /* the fast path finds the context here */
};
extern __thread struct lx_tls lx_tls __attribute__((tls_model("initial-exec")));
/* (char *)&lx_tls - thread pointer: the same in every thread. */
long lx_tls_offset(void);

/* Create and install the context for the calling thread. */
struct lx_thread *lx_thread_init(int tid, int is_main);

static inline struct lx_thread *lx_thread_self(void)
{
    uintptr_t sp = (uintptr_t)__builtin_frame_address(0);
    return (struct lx_thread *)(sp & ~(uintptr_t)(LX_SIGSTACK_SIZE - 1));
}

/* Start a guest thread with registers `c` and thread pointer `tp`.
 * Returns its tid or -LX_Exxx. */
long lx_thread_create(const struct lx_cpu *c, uintptr_t tp, int *parent_tid, int *child_tid,
                      int *clear_tid);
/* End the calling guest thread (Linux exit). Ends the process when it is
 * the last thread. */
_Noreturn void lx_thread_exit(struct lx_thread *t, int code);
struct lx_thread *lx_thread_find(int tid);
/* A runtime thread that may run syscall handlers (thread.c): 0, or -1. */
int lx_thread_helper(void *(*fn)(void *), void *arg);
/* fn for every thread, under the registry lock, until it returns nonzero. */
int lx_thread_each(int (*fn)(struct lx_thread *t, void *ctx), void *ctx);
void lx_thread_robust_exit(void); /* the process is about to end */
int lx_thread_alloc_tid(void);

/* ---- process ids (pid.c) ----------------------------------------------------
 * The guest's pids are the host's low 29 bits (QNX's grow past 2^30),
 * its thread ids from 2^29 to 2^30. */
long lx_pid_out(long host_pid);  /* host to guest; 0 and negatives as they are */
pid_t lx_pid_in(long guest_pid); /* guest to host: a process */
pid_t lx_pgid_in(long guest_pgid); /* a process group */
pid_t lx_pid_arg(long guest);    /* kill/wait4 style: >0, 0, -1, -pgid */
int lx_tid_alloc(void);          /* a thread id no process has; 0: none */
void lx_tid_free(int tid);
/* Time namespaces (sys_misc.c). */
struct lx_timens {
    uint64_t id;
    int64_t mono_ns, boot_ns; /* offsets */
};
void lx_timens_adjust(long lx_clock, struct timespec *ts, int dir); /* 1: host to guest, -1: back */
int64_t lx_timens_boot_ns(void);
void lx_timens_get(struct lx_timens *cur, struct lx_timens *kids);
void lx_timens_unshare(void);
long lx_timens_set_offsets(const char *text);
long lx_timens_setns(const struct lx_timens *ns);
/* The other namespaces' ids, as /proc/PID/ns shows them (sys_misc.c):
 * a kind by name ("pid_for_children" is pid's), its CLONE_NEW* flag, the
 * id of this process's namespace of that kind, and whether that is the
 * initial one; unshare gives the kinds it makes new ids. */
enum { LX_NS_CGROUP, LX_NS_IPC, LX_NS_MNT, LX_NS_NET, LX_NS_PID, LX_NS_USER, LX_NS_UTS, LX_NS_KINDS };
int lx_ns_kind(const char *name);
unsigned long lx_ns_flag(int kind);
uint64_t lx_ns_id(int kind);
uint64_t lx_ns_init_id(int kind);
int lx_ns_initial(int kind);
void lx_ns_renew(unsigned long clone_flags);
uint32_t lx_ns_user_owner(void);  /* the guest euid that made this user namespace */
/* ETXTBSY and the core dump bit (busy.c). */
void lx_busy_started(int prog_fd);
long lx_busy_open_write(int fd, int writes);
long lx_busy_exec_check(int fd);
void lx_busy_fd_gone(int fd);
void lx_busy_dup(int from, int to);
long lx_lease_set(int fd, long type);
int lx_lease_get(int fd);
void lx_lease_setsig(int fd, int sig);
int lx_lease_getsig(int fd);
long lx_lease_break(int fd, int writes, int nonblock);
int lx_lease_break_time(void);
long lx_lock_wait_begin(int holder);        /* record-lock deadlock check (busy.c) */
void lx_lock_wait_end(long note);
int lx_lock_wait_risky(int holder);
long lx_lock_wait_update(long note, int holder);
int lx_mq_queues_max(void);                 /* /proc/sys/fs/mqueue/queues_max (busy.c) */
long lx_mq_set_queues_max(const char *text);
long lx_lease_set_break_time(const char *text);
void lx_death_note(int lx_sig, int core);
/* Signals sent to a process while it runs execve, which QNX would drop
 * (busy.c): marked before the execve with the guest signals pending;
 * taken by the new program (or the old, if it failed); a sender adds to
 * the mark (1) or finds none (0) and sends as usual. */
void lx_exec_owed_begin(uint64_t pending);
uint64_t lx_exec_owed_end(void);
int lx_exec_owed_add(pid_t target, int lx_sig);
void lx_signal_owed(uint64_t sigs);   /* raise them in this process (signal.c) */
int lx_death_take(int host_pid, int keep);
#define LX_CORE_SIGS                                                                                  \
    (LX_SIGBIT(LX_SIGQUIT) | LX_SIGBIT(LX_SIGILL) | LX_SIGBIT(LX_SIGTRAP) | LX_SIGBIT(LX_SIGABRT) |  \
     LX_SIGBIT(LX_SIGBUS) | LX_SIGBIT(LX_SIGFPE) | LX_SIGBIT(LX_SIGSEGV) | LX_SIGBIT(LX_SIGXCPU) |   \
     LX_SIGBIT(LX_SIGXFSZ) | LX_SIGBIT(LX_SIGSYS))
#define lx_getpid() ((int)lx_pid_out(getpid()))
void lx_thread_after_fork(struct lx_thread *t);  /* in the child */

/* ---- signals (signal.c) ------------------------------------------------- */
void lx_signal_init(struct lx_thread *main_thread);
int lx_sig_to_host(int lx_sig);         /* 0 if there is no host equivalent */
int lx_sig_from_host(int host_sig);
/* Host mask with every signal the runtime defers while it works. */
extern sigset_t lx_runtime_mask;
/* Change the guest mask of `t`; also updates the mask `uc` returns to. */
void lx_signal_set_mask(struct lx_thread *t, void *uc, uint64_t mask);
/* Make the host mask the guest's around a call that may block. */
void lx_signal_block_begin(struct lx_thread *t);
void lx_signal_block_end(void);
/* After a syscall: deliver signals caught during it. `restartable` tells
 * whether an EINTR result may be restarted (SA_RESTART); returns 1 if the
 * trap must run again instead of returning `ret`. */
int lx_signal_restart(struct lx_thread *t, long ret, int restartable);
void lx_signal_deliver_pending(struct lx_thread *t, void *uc);
/* A synchronous fault in guest code (SIGILL that is not a trap, ...). */
void lx_signal_fault(struct lx_thread *t, void *uc, int host_sig, const siginfo_t *si);
/* signalfd: blocked signals in a watched mask are queued for the process
 * instead of staying pending, and each arrival writes a byte to the
 * watcher's `wake_fd`. Returns a watcher slot, or -1 if all are taken. */
int lx_signal_watch(uint64_t mask, int wake_fd);
void lx_signal_watch_set(int slot, uint64_t mask);
void lx_signal_unwatch(int slot);
/* Take one queued signal in `mask`: its number, or 0 if there is none. */
int lx_signal_take(uint64_t mask, struct lx_siginfo *out);
uint64_t lx_signal_queued(void);
/* Raise `sig` with the runtime's own siginfo (POSIX timers) on thread t, or
 * on the process if t is NULL. 0 if there is no room for it (too many
 * raised and not yet taken): nothing is raised then. */
int lx_signal_raise(struct lx_thread *t, int sig, const struct lx_siginfo *info);
int lx_signal_ignored(int sig);   /* discarded on arrival */
int lx_signal_caught(int sig);    /* the guest has a handler for it */
void lx_signal_kick_process(int pid); /* out of a host wait (QNX) */
void lx_timer_taken(struct lx_siginfo *info); /* SI_TIMER: at delivery */
void lx_timer_fork(int phase);
void lx_signal_after_fork(uint64_t parents); /* in the child; parents: what was pending in the parent */
void lx_itimer_after_fork(void); /* in the child (sys_misc.c) */
uint64_t lx_rlimit_cur(int res); /* the guest's soft limit (sys_misc.c) */
/* maxrss (sys_misc.c): this process's peak resident size, and its waited-for
 * children's, in KiB; their exit notes carry it (busy.c). */
uint64_t lx_rss_peak(int with_children);
void lx_rss_child(uint64_t kib);
extern uint64_t lx_fsize_lim;    /* RLIMIT_FSIZE where the runtime applies it, else ~0 */
struct lx_fdobj;
struct lx_fdobj *lx_netlink_hold(int fd); /* a netlink socket, held (netlink.c) */
void lx_signal_sent_sigill(siginfo_t *si, void *uc); /* signal.c, for trap.c */
void lx_net_fd_gone(int fd); /* sys_net.c: a descriptor closed */
void lx_netlink_post(struct lx_fdobj *o, const void *data, size_t len);
void lx_itimer_fire(void);       /* ITIMER_VIRTUAL/PROF's shared timer fired (QNX) */
int lx_signal_own(void);         /* the runtime's own host signal (QNX) */
#define LX_ITIMER_COOKIE 0x17e1  /* its value, when the itimers' timer sends it */

/* ---- futex (futex.c) ---------------------------------------------------- */
long lx_futex_wake(const int *addr, int n, uint32_t bitset);
void lx_futex_after_fork(void);
/* sys_ipc.c: System V IPC through fork, execve and exit */
void lx_sysv_after_fork(void);
void lx_sysv_exec(int leaving);
void lx_sysv_exit(void);
size_t lx_sysv_proc(int which, char *out, size_t cap); /* which: 1 shm, 2 sem, 3 msg */
long lx_sysv_tunable(const char *name, const char *set, char *out, size_t cap);

/* ---- descriptors (fd.c) ----------------------------------------------------- */
#define LX_FD_TRACK 4096

/* An emulated Linux kernel object behind a descriptor (sys_event.c,
 * netlink.c). An object without `sock` is not a socket. */
enum {
    LX_SOCK_BIND, LX_SOCK_CONNECT, LX_SOCK_LISTEN, LX_SOCK_ACCEPT, LX_SOCK_SHUTDOWN, LX_SOCK_GETSOCKNAME,
    LX_SOCK_GETPEERNAME, LX_SOCK_SETSOCKOPT, LX_SOCK_GETSOCKOPT, LX_SOCK_SENDTO, LX_SOCK_RECVFROM,
    LX_SOCK_SENDMSG, LX_SOCK_RECVMSG
};
struct lx_fdobj;
struct lx_fdops {
    long (*read)(struct lx_fdobj *o, int fd, void *buf, size_t len);
    long (*write)(struct lx_fdobj *o, int fd, const void *buf, size_t len);
    void (*release)(struct lx_fdobj *o);
    long (*getdents)(struct lx_fdobj *o, void *buf, size_t len);   /* directories */
    void (*rewind)(struct lx_fdobj *o);
    void (*after_fork)(struct lx_fdobj *o);   /* in the child: reset its locks */
    long (*sock)(struct lx_fdobj *o, int fd, int call, long *a); /* socket calls: LX_SOCK_* */
    void (*fdinfo)(struct lx_fdobj *o, int fd, char *buf, size_t cap); /* lines for /proc/self/fdinfo */
    long (*seek)(struct lx_fdobj *o, long off, int whence); /* a position of its own (lseek) */
};

/* Fork with runtime locks in a known state: a module's locks are taken
 * before the host fork (LX_FORK_PREPARE), then released in the parent and
 * reset in the child, where the threads that might hold them are gone. */
enum { LX_FORK_PREPARE, LX_FORK_PARENT, LX_FORK_CHILD };
void lx_fd_fork(int phase);
void lx_event_fork(int phase);
void lx_mm_fork(int phase);
void lx_tty_fork(int phase);
void lx_misc_fork(int phase);
void lx_net_fork(int phase);
void lx_thread_fork(int phase);
struct lx_fdobj {
    const struct lx_fdops *ops;
    int refs;
};

void lx_fd_set_path(int fd, const char *guest);   /* only kept inside a guest root */
const char *lx_fd_path(int fd);                   /* per-thread copy, or NULL */
void lx_fd_keep_path(int fd, const char *guest);  /* kept even without a root */
void lx_fd_set_obj(int fd, struct lx_fdobj *o);   /* takes the reference */
int lx_fd_special(int fd);
int lx_fd_has_ops(int fd, const struct lx_fdops *ops);                        /* has an object (cheap check) */
struct lx_fdobj *lx_fd_obj(int fd);               /* with a reference, or NULL */
struct lx_fdobj *lx_fd_peek(int fd);              /* no reference: only to compare */
void lx_fdobj_put(struct lx_fdobj *o);
void lx_fd_set_internal(int fd);                  /* the runtime's own fd */
int lx_fd_internal(int fd);
void lx_fd_close_internal(int fd);
extern int lx_fd_base;                            /* the runtime's band starts here */
extern int lx_fd_soft;                            /* RLIMIT_NOFILE as the guest set it */
void lx_fd_limits_init(void);
long lx_fd_guest(long fd);                        /* fd, or -EMFILE if in the band */
long lx_fd_guest_pair(int fds[2]);                /* 0, or -EMFILE (both closed) */
int lx_fd_dup_internal(int fd);                   /* a copy in the band, or -1 */
int lx_fd_hide(int fd);                           /* moved into the band */
void lx_fd_cloexec_begin(void);                   /* no fork in between */
void lx_fd_cloexec_end(void);
void lx_fd_dup(int from, int to);                 /* `to` now refers to what `from` does */
void lx_fd_forget(int fd);                        /* after close */

/* epoll edge-trigger emulation (sys_event.c): an fd watched with EPOLLET
 * is re-armed whenever the guest does I/O on it. */
extern volatile unsigned char lx_fd_et[LX_FD_TRACK];
/* O_PATH descriptors: the host has no such thing, so the runtime opens
 * them read-only and refuses I/O on them with EBADF, as Linux does. */
extern volatile unsigned char lx_fd_opath[LX_FD_TRACK];
#define LX_FD_OPATH(fd) ((unsigned long)(fd) < LX_FD_TRACK && (lx_fd_opath[(fd)] & 1))
/* Bit 2: a read-only reopen (/proc/self/fd/N, O_RDONLY) of a file the host
 * can only duplicate, such as a memfd: the host descriptor stays writable. */
#define LX_FD_RDONLY(fd) ((unsigned long)(fd) < LX_FD_TRACK && (lx_fd_opath[(fd)] & 2))
/* Bit 4: a memfd (seals.c looks only at these). */
#define LX_FD_MEMFD(fd) ((unsigned long)(fd) < LX_FD_TRACK && (lx_fd_opath[(fd)] & 4))
/* Bit 32: O_PATH|O_NOFOLLOW of a symlink, which the host cannot open: a
 * stand-in descriptor, and the link's guest path (lx_fd_oplink). */
#define LX_FD_LINK 32
const char *lx_fd_oplink(int fd);                 /* that path, or NULL */

void lx_futex_share_ready(void);
void lx_signal_exec(int going); /* around a host execve (signal.c) */
extern int lx_pipe_max; /* /proc/sys/fs/pipe-max-size (sys_fs.c) */

/* Open-file-description locks (ofd.c). */
struct lx_flock;
void lx_ofd_opened(int fd);
void lx_ofd_dup(int from, int to);
void lx_ofd_forget(int fd);
void lx_ofd_closed(void);
long lx_ofd_lock(int fd, long cmd, struct lx_flock *l);
void lx_ofd_fork(int phase);
void lx_seal_fork(int phase);

/* memfd seals (seals.c). The check_* calls are made only while
 * lx_seals_on; the mapping ones only while lx_seals_maps. */
extern volatile int lx_seals_on, lx_seals_maps;
void lx_seal_created(int fd, long mfd_flags);
void lx_seal_fd_gone(int fd);
long lx_seal_fcntl(int fd, int add, long seals);
long lx_seal_check_write(int fd, off_t off, size_t len);
long lx_seal_check_size(int fd, off_t size);
long lx_seal_check_fallocate(int fd, long mode, off_t off, off_t len);
long lx_seal_check_map(int fd, int writable);
void lx_seal_mapped(int fd, uintptr_t lo, size_t len, int writable);
void lx_seal_unmapped(uintptr_t lo, size_t len);
long lx_seal_check_protect(uintptr_t lo, size_t len);
/* A socket pair for an emulated object: fds[0] is the guest's (Linux
 * O_NONBLOCK and O_CLOEXEC in flags), fds[1] the runtime's. 0, or -1. */
int lx_event_pair(int fds[2], long flags);
long lx_eventfd_signal(int fd, uint64_t n); /* the kernel's eventfd_signal (sys_event.c) */
int lx_epoll_watched(int fd);
void lx_epoll_forget(int fd);
void lx_epoll_rearm(int fd);
#define LX_IO_DONE(fd)                                                    \
    do {                                                                  \
        int _fd = (fd);                                                   \
        if (_fd >= 0 && _fd < LX_FD_TRACK && lx_fd_et[_fd])               \
            lx_epoll_rearm(_fd);                                          \
    } while (0)

/* Linux poll bits <-> host poll bits. */
short lx_poll_to_host(uint32_t lx);
uint32_t lx_poll_from_host(short h);

/* Temporarily replace the guest mask for one call (ppoll, pselect6,
 * epoll_pwait); the old mask comes back after the call and its handlers. */
void lx_signal_temp_mask(struct lx_thread *t, uint64_t mask);
/* For calls that wait with a temporary mask (ppoll, pselect6,
 * epoll_pwait), inside the blocking window: install it. Nonzero if a
 * signal it unblocks was already waiting: the call must not wait. */
int lx_signal_wait_mask(struct lx_thread *t, uint64_t mask);

/* ---- memory on demand (lazy.c) -------------------------------------------- */

void *lx_lazy_map(void *addr, size_t len, int prot, int hflags); /* mmap, private anonymous */
int lx_lazy_adopt(void *addr, size_t len, int prot);             /* a PROT_NONE mapping: 0 or -1 */
void lx_lazy_forget(const void *addr, size_t len);               /* unmapped, or mapped over */
int lx_lazy_unmap(void *addr, size_t len);                       /* munmap and forget, atomically */
int lx_lazy_protect(void *addr, size_t len, int prot);           /* mprotect */
int lx_lazy_fault(uintptr_t addr, uintptr_t pc);                 /* 1: run it again */
void lx_lazy_ready(const void *addr, size_t len);                /* before a host call uses it */
int lx_lazy_ready_args(const long a[6]);                         /* 1: something was committed */
void lx_lazy_ready_iov(const struct iovec *v, size_t n);
size_t lx_lazy_span(uintptr_t a, size_t len, int *untouched, int *prot);
size_t lx_lazy_tracked(uintptr_t a, size_t len, int *in);
long lx_lazy_discard(uintptr_t a, uintptr_t end, uintptr_t *next);
void lx_lazy_commit_all(void);
void lx_lazy_fork(int phase);

/* Shared file mappings (filemap.c). */
void *lx_filemap_map(void *addr, size_t len, int prot, int hflags, int fd, off_t off);
void lx_filemap_drop(uintptr_t addr, size_t len);                /* unmapped, or mapped over */
void lx_filemap_protect(uintptr_t addr, size_t len, int prot);
int lx_filemap_remap(uintptr_t old, size_t old_len, size_t new_len, int fixed, void *want, int may_move, void **to);
int lx_filemap_fault(uintptr_t addr);                            /* 1: run it again */
int lx_filemap_past_eof(uintptr_t addr);
int lx_filemap_beyond_eof(uintptr_t addr); /* past the file's end now */
int lx_filemap_any(int fd);                                      /* is its file mapped? Then, after I/O: */
void lx_filemap_done(int fd, const struct iovec *v, int nv, off_t off, long n, int wrote);
void lx_filemap_fd_gone(int fd);
void lx_filemap_fork(int phase);
struct lx_hmap;
void lx_filemap_each(int (*fn)(void *ctx, const struct lx_hmap *m), void *ctx); /* the shared ones */

/* ---- syscall interception (patch.c, trap.c, dispatch.c) ----------------- */
/* Rewrite Linux syscall instructions in [addr, addr+len); the region must
 * be writable. Idempotent. Returns the number of sites rewritten. */
size_t lx_patch_region(void *addr, size_t len);
/* Patch [addr, addr+len), mapped from `fd` at file offset `off`: only the
 * file's executable sections when it is an ELF file with section headers. */
size_t lx_patch_mapping(int fd, uint64_t off, void *addr, size_t len);
int lx_read_full(int fd, void *buf, size_t len, off_t off); /* all of it, or -1 (EINTR retried) */

/* Install the trap handler for the process (call after lx_thread_init). */
void lx_trap_install(void);
void lx_trap_call(struct lx_thread *t, void *uc); /* the guest syscall in uc's registers */

/* Syscall table. lx_dispatch runs one call and returns a value or
 * -LX_Exxx; blocking calls run with the guest's signal mask. */
#define LX_NR_MAX 512
void lx_dispatch_init(void);
long lx_dispatch(long nr, long a[6]);
int lx_dispatch_fault(struct lx_thread *t, void *uc, const void *addr); /* 1: EFAULT */
/* Run fn(ctx), which touches guest memory, so that a fault there comes back
 * as -LX_EFAULT from here instead of unwinding the whole call: for code
 * that holds a lock or has registered something it must take back. */
long lx_guest_try(long (*fn)(void *ctx), void *ctx);
int lx_syscall_restartable(long nr);

/* Fast path (fast.c, fast_<arch>.S): patched sites branch to stubs that
 * call lx_fast_entry, which runs calls marked in lx_fast_ok on the
 * thread's fast stack without a signal. It finds the thread through
 * lx_tls.self; any other call takes the trap. */
extern unsigned char lx_fast_ok[LX_NR_MAX];
extern unsigned lx_fs_changes; /* calls made that may change files (dispatch.c) */
extern long lx_fast_tls_self;   /* lx_tls_offset() + offsetof(struct lx_tls, self) */
void lx_fast_entry(void);

/* ---- host information (host_proc.c) for the Linux /proc view ------------ */
struct lx_hproc {
    int       pid, ppid, pgrp, sid, nthreads, prio, nice;
    uint32_t  uid, gid;             /* host ids */
    char      state;                /* Linux letter: R S D T Z */
    uint64_t  start_ns;             /* since boot */
    uint64_t  utime_ns, stime_ns;
    uint64_t  cutime_ns, cstime_ns;     /* of the children waited for */
    uint64_t  vsize, rss;           /* bytes */
};
struct lx_hmem { uint64_t total, free, available, cached, swap_total, swap_free; };
struct lx_hcpu { int ncpu; uint64_t user_ns, sys_ns, idle_ns; };

int lx_host_pids(int *pids, int max);                   /* returns the count */
int lx_host_proc(int pid, struct lx_hproc *p);           /* 0 or -1 */
ssize_t lx_host_cmdline(int pid, char *buf, size_t cap); /* NUL-separated argv */
/* This process's mappings in address order: fn for each until it returns
 * nonzero. 0, or -1 if the host would not say. */
struct lx_hmap {
    uintptr_t start, end;
    int prot;               /* host PROT_* */
    int shared, anon;
    uint64_t offset, ino;
    unsigned long dev;
    char path[256];         /* the file mapped (if paths were asked for) */
};
int lx_host_map_each(int (*fn)(void *ctx, const struct lx_hmap *m), void *ctx, int paths);
/* Opens this process's own view of itself while it may (host_proc.c): at
 * start, in a forked child, before a change of user. */
void lx_host_self_open(void);
uid_t lx_euid(void);            /* the host's geteuid(), kept (sys_proc.c) */
void lx_path_keep_mounts(void); /* hold the mount table open before the user changes */
int lx_host_self_view(void); /* can it list its own mappings? (else only what the runtime knows) */
int lx_host_rss_self(uint64_t *rss);                /* resident bytes, cheaply: -1 if unknown */
void lx_rss_program_starts(void);                   /* the guest's CPU time counts from here (sys_misc.c) */
extern uint64_t lx_anon_grown; /* anonymous bytes committed for the program so far (lazy.c, sys_mm.c) */
extern unsigned lx_mm_gen; /* bumped by mmap, munmap, mremap (sys_mm.c) */
void lx_host_mem(struct lx_hmem *m);
void lx_host_cpu(struct lx_hcpu *c);
uint32_t lx_host_midr(int cpu); /* the CPU's identification register (aarch64) */
void lx_host_loadavg(double l[3]);
uint64_t lx_host_uptime_ns(void);

/* ---- host notifications (notify.c) ---------------------------------------- */
/* Fill `sev` so that the host calls fn(value) for it on a runtime thread no
 * guest signal reaches: for timer_create and mq_notify. 0, or -1. */
enum { LX_NOTE_TIMER, LX_NOTE_TIMERFD, LX_NOTE_MQ, LX_NOTE_KINDS };
int lx_host_notify(struct sigevent *sev, int kind, void (*fn)(union sigval), uintptr_t value);
void lx_host_notify_after_fork(void);

/* ---- the Linux /proc view (procfs.c) -------------------------------------- */
/* `guest` is a canonical guest path below /proc (lx_hpath.proc). */
int lx_procfs_path(const char *guest);
long lx_procfs_open(const char *guest, long lx_flags);
long lx_procfs_stat(const char *guest, int nofollow, struct stat *st);
long lx_procfs_readlink(const char *guest, char *buf, size_t cap);
/* A namespace's descriptor: "kind" and id as /proc/PID/ns/kind opens it;
 * and whether `fd` is one (its kind and id, and a stat of it, if so). */
int lx_procfs_ns_fd(const char *kind, uint64_t id, int cloexec);
int lx_procfs_ns_of(int fd, char kind[24], uint64_t *id, struct stat *st);
int lx_procfs_setting(const struct lx_fdobj *o); /* a /proc file that takes writes */
int lx_procfs_positional(const struct lx_fdobj *o); /* pagemap, mem: at the file position */
long lx_ns_ioctl(int fd, unsigned long req, long arg); /* NS_GET_* (mount.c); -ENOTTY otherwise */

/* ---- paths and descriptors (path.c) ------------------------------------- */
/* A guest path resolved to the host: open it with (dirfd, path). */
struct lx_hpath {
    int  dirfd;
    char path[PATH_MAX];     /* host path, relative to dirfd if not absolute */
    char guest[PATH_MAX];    /* canonical guest path (absolute when rooted) */
    int  proc;               /* below /proc: answered by procfs.c */
    int  ro;                 /* in a read-only mount of the guest's */
    /* What the walk learned of the last name as it went (so that the call
     * need not ask the host again): it does not exist; or (st_valid) it is
     * no link and st is what stat says. Only when the walk looked. */
    int  missing, st_valid;
    struct stat st;
};

/* The guest's own mounts (path.c, mount.c). */
enum { LX_MNT_HOST, LX_MNT_VIRT };   /* a host directory; a kernel file system, listed only */
struct lx_mount {
    char guest[512];         /* where, in the guest */
    char host[512];          /* what (LX_MNT_HOST) */
    char source[128], fstype[32];
    int kind, ro, tmp;       /* tmp: a tmpfs directory to remove at unmount */
    unsigned long flags;     /* MS_* as given */
};
int lx_mount_add(const struct lx_mount *m);  /* 0, or -1 */
int lx_mount_at(const char *guest);          /* index of the newest mount there, or -1 */
struct lx_mount *lx_mount_get(int i);
int lx_mount_count(void);
int lx_mount_count_now(void);
void lx_mount_remove(int i);
void lx_mount_reroot(const char *guest);     /* chroot, pivot_root */
void lx_mount_private(void);                 /* unshare(CLONE_NEWNS) */
void lx_mount_begin(void);                   /* changes go between these two */
int lx_mount_end(int changed);               /* 0, or -1 if the table is full */
unsigned lx_mount_serial(void);              /* a number for a tmpfs directory */

#define LX_PATH_NOFOLLOW 1   /* do not follow a symlink in the last component */

/* Resolve a guest path relative to a guest dirfd (or LX_AT_FDCWD).
 * With a guest root, symlinks are followed inside the root and the mount
 * table (/dev, /proc, /mnt/qnx) is applied. Returns 0 or -LX_Exxx. */
long lx_path_resolve(int dirfd, const char *guest, int flags, struct lx_hpath *out);

/* Pseudo-terminals (sys_tty.c): the host path behind a guest /dev/pts/N
 * when the host names its terminals differently, else NULL. */
const char *lx_pty_host(const char *guest);

/* Interop: "/mnt/qnx/x" -> "/x" for an argument of a host program. */
const char *lx_path_host_arg(const char *guest);

/* A name was removed or renamed over: what was remembered about path
 * components (path.c) no longer holds, in this or any QSL process. */
void lx_path_changed(void);
void lx_path_after_fork(void);

/* Set the guest root. The guest working directory follows the host one:
 * inside the root it is the matching guest path, elsewhere /mnt/qnx/... */
void lx_path_init(const char *host_root);
void lx_path_resume(const char *host_root, const char *cwd, int names_fd); /* in a program from execve */
int lx_path_names_fd(void);

#endif
