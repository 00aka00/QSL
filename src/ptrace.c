/* ptrace, for strace and tracers like it.
 *
 * No kernel stops a QSL thread for its tracer, so the traced program's own
 * runtime does: it stops where Linux would (at a system call's entry and
 * exit, before a signal reaches a handler, after execve, when a fork the
 * tracer follows has happened, when a followed child or thread first
 * runs), writes down what the tracer may ask about (registers, the call,
 * the signal) and waits until the tracer lets it go on. The tracer's wait4
 * reports the stops, its ptrace calls read and change what was written
 * down, and memory is read and written through the host's view of the
 * other process (/proc/PID/as on QNX, /proc/PID/mem on Linux).
 *
 * Both sides meet in one table in shared memory for each QNX user, with a
 * process-shared semaphore in every entry (the traced thread waits on it)
 * and one for every tracer (its wait4 sleeps on it), as the shared futexes
 * do (futex.c): made once, never freed. A traced process runs every call
 * through the trap, whose context holds all the registers (the fast path
 * is off while it is traced).
 *
 * Supported: PTRACE_TRACEME, PEEKTEXT/PEEKDATA/POKETEXT/POKEDATA,
 * GETREGSET/SETREGSET (NT_PRSTATUS, NT_PRFPREG, NT_ARM_TLS,
 * NT_ARM_SYSTEM_CALL), GET_SYSCALL_INFO, GETSIGINFO, GETEVENTMSG,
 * SETOPTIONS (TRACESYSGOOD, TRACEFORK, TRACEVFORK, TRACECLONE, TRACEEXEC,
 * TRACEEXIT, EXITKILL), SYSCALL, CONT, DETACH, KILL, and
 * process_vm_readv/writev on other processes. Not supported: attaching to a
 * running process (ATTACH fails with EPERM, SEIZE with EIO as on a kernel
 * without it; strace then starts the program itself with PTRACE_TRACEME),
 * single-stepping and breakpoints (a debugger would also see the code as QSL
 * rewrote it), so gdb does not work. A signal whose action is the default
 * is acted on by the host directly: the tracer sees the outcome, not a
 * stop before it.
 */
#define _GNU_SOURCE
#include "lx_sys.h"

#include <errno.h>
#include <fcntl.h>
#include <semaphore.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

int lx_trace_on;

#if defined(__aarch64__)

/* Linux's numbers */
enum {
    PT_TRACEME = 0, PT_PEEKTEXT = 1, PT_PEEKDATA = 2, PT_PEEKUSR = 3, PT_POKETEXT = 4, PT_POKEDATA = 5,
    PT_POKEUSR = 6, PT_CONT = 7, PT_KILL = 8, PT_SINGLESTEP = 9, PT_ATTACH = 16, PT_DETACH = 17,
    PT_SYSCALL = 24, PT_SETOPTIONS = 0x4200, PT_GETEVENTMSG = 0x4201, PT_GETSIGINFO = 0x4202,
    PT_SETSIGINFO = 0x4203, PT_GETREGSET = 0x4204, PT_SETREGSET = 0x4205, PT_SEIZE = 0x4206,
    PT_INTERRUPT = 0x4207, PT_LISTEN = 0x4208, PT_GET_SYSCALL_INFO = 0x420e,
};
enum {
    O_TRACESYSGOOD = 1, O_TRACEFORK = 2, O_TRACEVFORK = 4, O_TRACECLONE = 8, O_TRACEEXEC = 0x10,
    O_TRACEEXIT = 0x40, O_EXITKILL = 0x100000,
};
enum { EV_FORK = 1, EV_VFORK = 2, EV_CLONE = 3, EV_EXEC = 4, EV_EXIT = 6 };
enum { NT_PRSTATUS = 1, NT_PRFPREG = 2, NT_ARM_TLS = 0x401, NT_ARM_SYSTEM_CALL = 0x404 };
#define AUDIT_ARCH_AARCH64 0xc00000b7u
#define STOPPED(sig) (0x7f | ((sig) << 8))

/* struct ptrace_syscall_info */
struct psi {
    uint8_t op, pad[3];
    uint32_t arch;
    uint64_t ip, sp;
    union {
        struct {
            uint64_t nr, args[6];
        } entry;
        struct {
            int64_t rval;
            uint8_t is_error;
        } exit;
        struct {
            uint64_t nr, args[6];
            uint32_t ret_data;
        } seccomp;
    } u;
};
_Static_assert(sizeof(struct psi) == 88, "struct ptrace_syscall_info");

/* ---- the table ---------------------------------------------------------------- */

#define SLOTS 128
#define TRACERS 32
#define MAGIC 0x71736c70u

enum { E_FREE, E_RUN, E_STOP, E_EXIT, E_DETACH, E_CLAIM };
enum { F_SYSCALL = 1, F_CHILD = 2, F_NEWBORN = 4 };
enum { R_CONT = 1, R_SYSCALL, R_DETACH };

struct ent {
    int state;
    int tracer;              /* the tracer's host pid */
    int pid;                 /* the traced process (host pid) */
    int tid;                 /* the traced thread (guest tid) */
    uint32_t options, flags;
    int status;              /* the stop's wait status, or the exit's */
    int reported;            /* wait4 has given the stop */
    int resume, resume_sig;
    uint64_t event_msg;
    uint64_t regs[34];       /* struct user_pt_regs: x0-x30, sp, pc, pstate */
    unsigned char fp[528];   /* struct user_fpsimd_state */
    uint64_t tls;
    int regs_dirty, fp_dirty, sysnr, sysnr_dirty;
    int info_len, pad;
    struct psi info;
    struct lx_siginfo si;
    sem_t sem;               /* the traced thread waits on it */
};

struct waker {
    int pid, pad;
    sem_t sem;               /* a tracer's wait4 sleeps on it */
};

static struct table {
    uint32_t magic, ready;
    struct ent e[SLOTS];
    struct waker w[TRACERS];
} *tt;

static int alive(int pid) { return pid > 0 && (kill(pid, 0) == 0 || errno == EPERM); }

static int attach(int create)
{
    if (tt)
        return 0;
    char name[40];
    snprintf(name, sizeof(name), "/qsl-ptrace-1.%u", (unsigned)lx_euid());
    int fd = -1, creator = 0;
    if (create) {
        fd = shm_open(name, O_RDWR | O_CREAT | O_EXCL, 0600);
        creator = fd >= 0;
    }
    if (fd < 0)
        fd = shm_open(name, O_RDWR, 0);
    if (fd < 0)
        return -1;
    struct stat st;
    if (creator) {
        fchmod(fd, 0600);
        if (ftruncate(fd, sizeof(struct table)) < 0) {
            close(fd);
            shm_unlink(name);
            return -1;
        }
    } else {
        for (int i = 0; i < 1000 && (fstat(fd, &st) < 0 || (size_t)st.st_size < sizeof(struct table)); i++)
            usleep(1000);
        if (fstat(fd, &st) < 0 || (size_t)st.st_size < sizeof(struct table)) {
            close(fd);
            return -1;
        }
    }
    void *p = mmap(NULL, sizeof(struct table), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (p == MAP_FAILED)
        return -1;
    struct table *t = p;
    if (creator) {
        for (int i = 0; i < SLOTS; i++)
            sem_init(&t->e[i].sem, 1, 0);
        for (int i = 0; i < TRACERS; i++)
            sem_init(&t->w[i].sem, 1, 0);
        t->magic = MAGIC;
        __atomic_store_n(&t->ready, 1, __ATOMIC_RELEASE);
    } else {
        for (int i = 0; i < 1000 && !__atomic_load_n(&t->ready, __ATOMIC_ACQUIRE); i++)
            usleep(1000);
        if (!__atomic_load_n(&t->ready, __ATOMIC_ACQUIRE) || t->magic != MAGIC) {
            munmap(p, sizeof(struct table));
            return -1;
        }
    }
    tt = t;
    return 0;
}

static void drain(sem_t *s)
{
    while (sem_trywait(s) == 0)
        ;
}

/* A free entry (or one whose tracer and traced process are both gone),
 * filled in and running. */
static struct ent *claim(int tracer, int pid, int tid, uint32_t options, uint32_t flags)
{
    if (attach(1) < 0)
        return NULL;
    for (int pass = 0; pass < 2; pass++)
        for (int i = 0; i < SLOTS; i++) {
            struct ent *e = &tt->e[i];
            int st = __atomic_load_n(&e->state, __ATOMIC_ACQUIRE);
            if (st != E_FREE && !(pass && st != E_CLAIM && !alive(e->pid) && !alive(e->tracer)))
                continue;
            if (!__atomic_compare_exchange_n(&e->state, &st, E_CLAIM, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
                continue;
            drain(&e->sem);
            e->tracer = tracer;
            e->pid = pid;
            e->tid = tid;
            e->options = options;
            e->flags = flags;
            e->reported = 1;
            e->status = 0;
            e->resume = e->resume_sig = 0;
            __atomic_store_n(&e->state, E_RUN, __ATOMIC_RELEASE);
            return e;
        }
    return NULL;
}

static void release(struct ent *e) { __atomic_store_n(&e->state, E_FREE, __ATOMIC_RELEASE); }

/* This process's entry for thread `tid`. */
static struct ent *mine_tid(int tid)
{
    if (!tt)
        return NULL;
    int pid = getpid();
    for (int i = 0; i < SLOTS; i++) {
        struct ent *e = &tt->e[i];
        int st = __atomic_load_n(&e->state, __ATOMIC_ACQUIRE);
        if (st != E_FREE && st != E_CLAIM && st != E_EXIT && e->pid == pid && e->tid == tid)
            return e;
    }
    return NULL;
}

static void wake_tracer(int tracer)
{
    for (int i = 0; i < TRACERS; i++)
        if (__atomic_load_n(&tt->w[i].pid, __ATOMIC_ACQUIRE) == tracer)
            sem_post(&tt->w[i].sem);
}

/* ---- the traced side ---------------------------------------------------------- */

static unsigned char fast_saved[LX_NR_MAX];
static int fast_off;

static void tracing(int on)
{
    if (on && !fast_off) {
        /* every call through the trap, which has all the registers */
        memcpy(fast_saved, lx_fast_ok, sizeof(fast_saved));
        memset(lx_fast_ok, 0, sizeof(lx_fast_ok));
        fast_off = 1;
    } else if (!on && fast_off) {
        memcpy(lx_fast_ok, fast_saved, sizeof(fast_saved));
        fast_off = 0;
    }
    __atomic_store_n(&lx_trace_on, on, __ATOMIC_RELEASE);
}

/* No entry of this process left: no more tracing. */
static void check_done(void)
{
    int pid = getpid();
    for (int i = 0; tt && i < SLOTS; i++) {
        int st = __atomic_load_n(&tt->e[i].state, __ATOMIC_ACQUIRE);
        if ((st == E_RUN || st == E_STOP) && tt->e[i].pid == pid)
            return;
    }
    tracing(0);
}

/* The guest's pc after the call that trapped: past a stub's way back. */
static uint64_t pc_after(void *uc)
{
    const uint32_t *pc = (const uint32_t *)(uintptr_t)(LX_UC_PC((ucontext_t *)uc) + LX_TRAP_LEN);
    if ((pc[0] & 0xfc000000u) == 0x14000000u) /* b imm26 */
        return (uintptr_t)pc + (uintptr_t)((int64_t)((uint64_t)pc[0] << 38) >> 36);
    return (uintptr_t)pc;
}

static void regs_from(struct ent *e, void *uc, uint64_t pc)
{
    struct lx_cpu c;
    lx_cpu_from_uc(&c, uc);
    memcpy(e->regs, c.x, sizeof(c.x));
    e->regs[31] = c.sp;
    e->regs[32] = pc;
    e->regs[33] = c.pstate;
    memcpy(e->fp, c.v, sizeof(c.v));
    memcpy(e->fp + 512, &c.fpsr, 4);
    memcpy(e->fp + 516, &c.fpcr, 4);
    memset(e->fp + 520, 0, 8);
    e->tls = lx_tls.guest_tp;
}

/* What the tracer changed, into the context (not pc: a tracer that moves
 * the program elsewhere is a debugger). x7 keeps the guest's value: Linux
 * shows the tracer 0 or 1 there at a call's stops and puts it back. */
static void regs_to(struct ent *e, void *uc, int keep_x7, uint64_t x7)
{
    if (!e->regs_dirty && !e->fp_dirty)
        return;
    struct lx_cpu c;
    lx_cpu_from_uc(&c, uc);
    if (e->regs_dirty) {
        memcpy(c.x, e->regs, sizeof(c.x));
        if (keep_x7)
            c.x[7] = x7;
        c.sp = e->regs[31];
        c.pstate = e->regs[33];
    }
    if (e->fp_dirty) {
        memcpy(c.v, e->fp, sizeof(c.v));
        memcpy(&c.fpsr, e->fp + 512, 4);
        memcpy(&c.fpcr, e->fp + 516, 4);
    }
    lx_cpu_to_uc(uc, &c);
}

static void ts_add_ms(struct timespec *ts, long ms)
{
    ts->tv_nsec += (ms % 1000) * 1000000;
    ts->tv_sec += ms / 1000 + ts->tv_nsec / 1000000000;
    ts->tv_nsec %= 1000000000;
}

static int sem_wait_ms(sem_t *s, long ms)
{
    struct timespec at;
#ifdef __QNX__
    clock_gettime(CLOCK_MONOTONIC, &at);
    ts_add_ms(&at, ms);
    return sem_timedwait_monotonic(s, &at);
#else
    clock_gettime(CLOCK_MONOTONIC, &at);
    ts_add_ms(&at, ms);
    return sem_clockwait(s, CLOCK_MONOTONIC, &at);
#endif
}

/* The stop itself: written down, the tracer told, and wait for it. 0, or
 * -1 if tracing ended meanwhile (detached, or the tracer is gone). */
static int stop(struct ent *e, int status, uint64_t msg)
{
    e->status = status;
    e->event_msg = msg;
    e->regs_dirty = e->fp_dirty = e->sysnr_dirty = 0;
    e->resume = e->resume_sig = 0;
    e->reported = 0;
    drain(&e->sem);
    __atomic_store_n(&e->state, E_STOP, __ATOMIC_SEQ_CST);
    LXLOG(2, "ptrace: stop %#x for %d", status, e->tracer);
    wake_tracer(e->tracer);
    for (int loops = 0;; loops++) {
        int r = sem_wait_ms(&e->sem, 500);
        int st = __atomic_load_n(&e->state, __ATOMIC_ACQUIRE);
        if (st == E_RUN)
            return 0;
        if (st == E_DETACH) {
            release(e);
            check_done();
            return -1;
        }
        if (r < 0 && errno == ETIMEDOUT && !alive(e->tracer)) {
            LXLOG(1, "ptrace: tracer %d gone", e->tracer);
            if (e->options & O_EXITKILL)
                kill(getpid(), SIGKILL);
            release(e);
            check_done();
            return -1;
        }
    }
}

/* A signal the tracer gave on resuming a stop that was not a signal's. */
static void inject(struct lx_thread *t, int sig)
{
    if (sig <= 0 || sig > LX_NSIG)
        return;
    struct lx_siginfo si;
    memset(&si, 0, sizeof(si));
    si.si_signo = sig;
    si.si_code = 0; /* SI_USER */
    lx_signal_raise(t, sig, &si);
}

/* What fork, vfork and clone leave for the tracer: an event stop for the
 * parent (in this thread, after the call) and what a followed child does. */
static __thread struct {
    int status;
    uint64_t msg;
} pending_event;
/* A signal this thread sent itself that the host would act on (no
 * handler): Linux's tracer sees it after the call's exit stop. */
static __thread int pending_self;
static __thread int pass_once; /* a signal the tracer put in place of another */
static struct {
    int follow, event, tracer;
    uint32_t options;
} plan;
static struct {
    int follow, tracer;
    uint32_t options;
} thread_plan;

static void self_stop(struct lx_thread *t, void *uc, int sig, long r);

/* The stops of a call that the trap path runs: entry, events, exit. */
long lx_trace_call(struct lx_thread *t, void *ucv, long nr, long a[6])
{
    ucontext_t *uc = ucv;
    struct ent *e = mine_tid(t->tid);
    long r;
    uint64_t x7 = LX_UC_ARG(uc, 7);
    if (e && e->state == E_DETACH) {
        release(e);
        check_done();
        e = NULL;
    }
    int entered = 0, evented = 0;
    if (e && (e->flags & F_SYSCALL)) {
        regs_from(e, uc, pc_after(uc));
        e->regs[7] = 0;
        struct psi *i = &e->info;
        memset(i, 0, sizeof(*i));
        i->op = 1;
        i->arch = AUDIT_ARCH_AARCH64;
        i->ip = e->regs[32];
        i->sp = e->regs[31];
        i->u.entry.nr = (uint64_t)nr;
        for (int k = 0; k < 6; k++)
            i->u.entry.args[k] = (uint64_t)a[k];
        e->info_len = 80;
        e->sysnr = (int)nr;
        memset(&e->si, 0, sizeof(e->si));
        if (stop(e, STOPPED(LX_SIGTRAP | ((e->options & O_TRACESYSGOOD) ? 0x80 : 0)), 0) == 0) {
            entered = 1;
            if (e->sysnr_dirty)
                nr = e->sysnr;
            if (e->regs_dirty)
                for (int k = 0; k < 6; k++)
                    a[k] = (long)e->regs[k];
            regs_to(e, uc, 1, x7);
            inject(t, e->resume_sig);
        } else {
            e = NULL;
        }
    }
    if (nr == -1)
        r = (e && e->regs_dirty) ? (long)e->regs[0] : -LX_ENOSYS;
    else
        r = lx_dispatch(nr, a);

    e = mine_tid(t->tid); /* (a new one: PTRACE_TRACEME, a child's) */
    if (e && (e->flags & F_NEWBORN)) {
        /* a followed child's first stop: SIGSTOP, as Linux starts it */
        e->flags &= ~F_NEWBORN;
        regs_from(e, uc, pc_after(uc));
        e->regs[0] = (uint64_t)r;
        memset(&e->info, 0, sizeof(e->info));
        e->info.arch = AUDIT_ARCH_AARCH64;
        e->info.ip = e->regs[32];
        e->info.sp = e->regs[31];
        e->info_len = 24;
        memset(&e->si, 0, sizeof(e->si));
        e->si.si_signo = LX_SIGSTOP;
        if (stop(e, STOPPED(LX_SIGSTOP), 0) == 0)
            regs_to(e, uc, 0, 0);
        return r;
    }
    if (e && pending_event.status) {
        regs_from(e, uc, pc_after(uc));
        e->regs[0] = (uint64_t)r;
        memset(&e->info, 0, sizeof(e->info));
        e->info.arch = AUDIT_ARCH_AARCH64;
        e->info.ip = e->regs[32];
        e->info.sp = e->regs[31];
        e->info_len = 24;
        int status = pending_event.status;
        pending_event.status = 0;
        if (stop(e, status, pending_event.msg) == 0) {
            evented = 1;
            regs_to(e, uc, 0, 0);
            inject(t, e->resume_sig);
        } else {
            e = NULL;
        }
    }
    pending_event.status = 0;
    /* The exit stop: when the entry stopped (or an event did) and the
     * tracer then asked for it, as Linux decides it on the way out. */
    if (e && (e->flags & F_SYSCALL) && (entered || evented)) {
        regs_from(e, uc, pc_after(uc));
        e->regs[0] = (uint64_t)r;
        e->regs[7] = 1;
        struct psi *i = &e->info;
        memset(i, 0, sizeof(*i));
        i->op = 2;
        i->arch = AUDIT_ARCH_AARCH64;
        i->ip = e->regs[32];
        i->sp = e->regs[31];
        i->u.exit.rval = r;
        i->u.exit.is_error = r < 0 && r >= -4095;
        e->info_len = 33;
        e->sysnr = (int)nr;
        memset(&e->si, 0, sizeof(e->si));
        if (stop(e, STOPPED(LX_SIGTRAP | ((e->options & O_TRACESYSGOOD) ? 0x80 : 0)), 0) == 0) {
            if (e->regs_dirty)
                r = (long)e->regs[0];
            regs_to(e, uc, 1, x7);
            inject(t, e->resume_sig);
        }
    }
    if (pending_self) {
        int sig = pending_self;
        pending_self = 0;
        self_stop(t, uc, sig, r);
    }
    return r;
}

/* Before a signal reaches its handler: the tracer may let it through
 * (the same or another) or drop it (0). */
int lx_trace_signal(struct lx_thread *t, void *uc, int sig, struct lx_siginfo *si)
{
    struct ent *e = mine_tid(t->tid);
    if (!e || sig == LX_SIGKILL)
        return sig;
    if (pass_once == sig) {
        pass_once = 0;
        return sig;
    }
    if (e->state == E_DETACH) {
        release(e);
        check_done();
        return sig;
    }
    regs_from(e, uc, LX_UC_PC((ucontext_t *)uc));
    memset(&e->info, 0, sizeof(e->info));
    e->info.arch = AUDIT_ARCH_AARCH64;
    e->info.ip = e->regs[32];
    e->info.sp = e->regs[31];
    e->info_len = 24;
    e->si = *si;
    if (stop(e, STOPPED(sig), 0) < 0)
        return sig;
    regs_to(e, uc, 0, 0);
    int to = e->resume_sig;
    if (to > 0 && to <= LX_NSIG && to != sig) {
        memset(si, 0, sizeof(*si));
        si->si_signo = to;
    }
    return to > 0 && to <= LX_NSIG ? to : 0;
}

/* kill/tgkill of this very thread with a signal it has no handler for
 * (which the host would act on at once): Linux's tracer sees it first.
 * 1 if the tracer dropped it, 0 to send it. */
int lx_trace_self_signal(struct lx_thread *t, int sig)
{
    if (sig == LX_SIGKILL || pending_self || !mine_tid(t->tid))
        return 0;
    pending_self = sig; /* (after the call: self_stop) */
    return 1;
}

static void self_stop(struct lx_thread *t, void *uc, int sig, long r)
{
    struct lx_siginfo si;
    memset(&si, 0, sizeof(si));
    si.si_signo = sig;
    si.si_code = 0; /* SI_USER */
    si.u.kill.pid = lx_getpid();
    struct ent *e = mine_tid(t->tid);
    int to = sig;
    if (e && e->state != E_DETACH) {
        regs_from(e, uc, pc_after(uc));
        e->regs[0] = (uint64_t)r;
        memset(&e->info, 0, sizeof(e->info));
        e->info.arch = AUDIT_ARCH_AARCH64;
        e->info.ip = e->regs[32];
        e->info.sp = e->regs[31];
        e->info_len = 24;
        e->si = si;
        if (stop(e, STOPPED(sig), 0) == 0) {
            regs_to(e, uc, 0, 0);
            to = e->resume_sig;
        }
    }
    LXLOG(2, "ptrace: own signal %d, tracer gave %d", sig, to);
    if (to == sig) {
        kill(getpid(), lx_sig_to_host(sig)); /* what the host does with it */
    } else if (to > 0 && to <= LX_NSIG) {
        si.si_signo = to;
        pass_once = to;
        if (lx_signal_caught(to))
            lx_signal_raise(t, to, &si);
        else
            kill(getpid(), lx_sig_to_host(to));
    }
}

void lx_trace_fork_prepare(unsigned long flags)
{
    struct lx_thread *t = lx_thread_self();
    struct ent *e = mine_tid(t->tid);
    memset(&plan, 0, sizeof(plan));
    if (!e)
        return;
    int ev, opt;
    if (flags & LX_CLONE_THREAD) {
        ev = EV_CLONE, opt = O_TRACECLONE;
        thread_plan.follow = (e->options & opt) != 0;
        thread_plan.tracer = e->tracer;
        thread_plan.options = e->options;
    } else if (flags & LX_CLONE_VFORK) {
        ev = EV_VFORK, opt = O_TRACEVFORK;
    } else if ((flags & 0xff) == LX_SIGCHLD || (flags & 0xff) == 0) {
        ev = EV_FORK, opt = O_TRACEFORK;
    } else {
        ev = EV_CLONE, opt = O_TRACECLONE;
    }
    plan.follow = (e->options & opt) != 0;
    plan.event = ev;
    plan.tracer = e->tracer;
    plan.options = e->options;
}

/* The parent, after fork or clone made `id`. */
void lx_trace_forked(long id)
{
    if (plan.follow && id > 0) {
        pending_event.status = STOPPED(LX_SIGTRAP) | (plan.event << 16);
        pending_event.msg = (uint64_t)lx_pid_out(id); /* a pid or a tid */
    }
}

/* The child of a fork, before it returns to the guest. */
void lx_trace_fork_child(void)
{
    pending_event.status = 0;
    if (plan.follow && claim(plan.tracer, getpid(), lx_getpid(), plan.options, F_NEWBORN)) {
        tracing(1);
        return;
    }
    tracing(0); /* not followed: the child is nobody's */
}

/* A new thread, as it starts: followed (first stop: SIGSTOP), or not. */
void lx_trace_thread_start(struct lx_thread *t, void *uc)
{
    if (!thread_plan.follow)
        return;
    struct ent *e = claim(thread_plan.tracer, getpid(), t->tid, thread_plan.options, 0);
    if (!e)
        return;
    regs_from(e, uc, LX_UC_PC((ucontext_t *)uc));
    memset(&e->info, 0, sizeof(e->info));
    e->info.arch = AUDIT_ARCH_AARCH64;
    e->info.ip = e->regs[32];
    e->info.sp = e->regs[31];
    e->info_len = 24;
    memset(&e->si, 0, sizeof(e->si));
    e->si.si_signo = LX_SIGSTOP;
    if (stop(e, STOPPED(LX_SIGSTOP), 0) == 0)
        regs_to(e, uc, 0, 0);
}

static void mark_exit(struct ent *e, int status)
{
    e->status = status;
    __atomic_store_n(&e->state, E_EXIT, __ATOMIC_RELEASE);
    wake_tracer(e->tracer);
}

/* PTRACE_O_TRACEEXIT: a stop on the way out, the status to come in the
 * event message. */
static void exit_event(struct lx_thread *t, struct ent *e, int code)
{
    if (!(e->options & O_TRACEEXIT) || !t->uc)
        return;
    regs_from(e, t->uc, pc_after(t->uc));
    memset(&e->info, 0, sizeof(e->info));
    e->info.arch = AUDIT_ARCH_AARCH64;
    e->info.ip = e->regs[32];
    e->info.sp = e->regs[31];
    e->info_len = 24;
    memset(&e->si, 0, sizeof(e->si));
    stop(e, STOPPED(LX_SIGTRAP) | (EV_EXIT << 16), (uint64_t)((code & 0xff) << 8));
}

void lx_trace_exit_thread(struct lx_thread *t, int code)
{
    struct ent *e = mine_tid(t->tid);
    if (e)
        exit_event(t, e, code);
    if ((e = mine_tid(t->tid)))
        mark_exit(e, (code & 0xff) << 8);
}

void lx_trace_exit_group(int code)
{
    struct lx_thread *t = lx_thread_self();
    struct ent *me = mine_tid(t->tid);
    if (me)
        exit_event(t, me, code);
    int pid = getpid();
    for (int i = 0; tt && i < SLOTS; i++) {
        struct ent *e = &tt->e[i];
        int st = __atomic_load_n(&e->state, __ATOMIC_ACQUIRE);
        if ((st == E_RUN || st == E_STOP) && e->pid == pid)
            mark_exit(e, (code & 0xff) << 8);
    }
}

/* ---- across execve ------------------------------------------------------------- */

void lx_trace_carry(struct lx_carry *c)
{
    struct lx_thread *t = lx_thread_self();
    struct ent *e = lx_trace_on ? mine_tid(t->tid) : NULL;
    if (e) {
        int tid = t->tid;
        lx_carry_put(c, LX_CARRY_TRACE, &tid, sizeof(tid));
    }
}

static int exec_tid; /* the thread that called execve, now the only one */

void lx_trace_carry_in(const void *data, size_t len)
{
    if (len != sizeof(int) || attach(0) < 0)
        return;
    memcpy(&exec_tid, data, sizeof(int));
    int pid = getpid();
    struct ent *keep = NULL;
    for (int i = 0; i < SLOTS; i++) {
        struct ent *e = &tt->e[i];
        int st = __atomic_load_n(&e->state, __ATOMIC_ACQUIRE);
        if ((st != E_RUN && st != E_STOP) || e->pid != pid)
            continue;
        if (e->tid == exec_tid)
            keep = e;
        else
            mark_exit(e, 0); /* the other threads went with the old program */
    }
    if (!keep)
        return;
    keep->tid = lx_getpid();
    tracing(1);
}

/* The new program, before its first instruction: the exec event (or the
 * SIGTRAP of a tracer that did not ask for events) and execve's exit. */
void lx_trace_exec_start(uintptr_t entry, uintptr_t sp)
{
    if (!lx_trace_on)
        return;
    struct ent *e = mine_tid(lx_getpid());
    if (!e)
        return;
    memset(e->regs, 0, sizeof(e->regs));
    memset(e->fp, 0, sizeof(e->fp));
    e->regs[31] = sp;
    e->regs[32] = entry;
    e->tls = 0;
    memset(&e->info, 0, sizeof(e->info));
    e->info.arch = AUDIT_ARCH_AARCH64;
    e->info.ip = entry;
    e->info.sp = sp;
    e->info_len = 24;
    memset(&e->si, 0, sizeof(e->si));
    int r;
    if (e->options & O_TRACEEXEC) {
        r = stop(e, STOPPED(LX_SIGTRAP) | (EV_EXEC << 16), (uint64_t)exec_tid);
    } else {
        e->si.si_signo = LX_SIGTRAP;
        r = stop(e, STOPPED(LX_SIGTRAP), 0);
    }
    if (r < 0 || !(e->flags & F_SYSCALL))
        return;
    memset(e->regs, 0, sizeof(e->regs));
    e->regs[31] = sp;
    e->regs[32] = entry;
    e->regs[7] = 1;
    e->info.op = 2;
    e->info.u.exit.rval = 0;
    e->info.u.exit.is_error = 0;
    e->info_len = 33;
    e->sysnr = LX_NR_execve;
    stop(e, STOPPED(LX_SIGTRAP | ((e->options & O_TRACESYSGOOD) ? 0x80 : 0)), 0);
}

/* ---- the tracer's side ---------------------------------------------------------- */

/* The entry this tracer has for thread `tid`. */
static struct ent *traced(int tid)
{
    if (attach(0) < 0)
        return NULL;
    int me = getpid();
    for (int i = 0; i < SLOTS; i++) {
        struct ent *e = &tt->e[i];
        int st = __atomic_load_n(&e->state, __ATOMIC_ACQUIRE);
        if ((st == E_RUN || st == E_STOP) && e->tracer == me && e->tid == tid)
            return e;
    }
    return NULL;
}

static struct ent *stopped(int tid)
{
    struct ent *e = traced(tid);
    return e && __atomic_load_n(&e->state, __ATOMIC_ACQUIRE) == E_STOP ? e : NULL;
}

static void resume(struct ent *e, int how, int sig)
{
    e->resume = how;
    e->resume_sig = sig;
    if (how == R_SYSCALL)
        e->flags |= F_SYSCALL;
    else
        e->flags &= ~F_SYSCALL;
    __atomic_store_n(&e->state, how == R_DETACH ? E_DETACH : E_RUN, __ATOMIC_SEQ_CST);
    sem_post(&e->sem);
}

/* Another process's memory, through the host's view of it. Read-only
 * unless written to: on QNX a process whose /proc/PID/as someone holds open
 * for writing stops when it ends (as for a debugger), and waits there. */
static struct {
    int pid, fd, rw;
} memfd[4];
static int memfd_next;

static void mem_close(int k)
{
    if (memfd[k].fd > 0)
        lx_fd_close_internal(memfd[k].fd);
    memfd[k].fd = 0;
}

static int mem_open(int pid, int rw, int fresh)
{
    for (int i = 0; i < 4; i++)
        if (memfd[i].fd > 0 && memfd[i].pid == pid && memfd[i].rw == rw) {
            if (!fresh)
                return memfd[i].fd;
            mem_close(i);
        }
    char path[48];
#ifdef __QNX__
    snprintf(path, sizeof(path), "/proc/%d/as", pid);
#else
    snprintf(path, sizeof(path), "/proc/%d/mem", pid);
#endif
    int fd = open(path, (rw ? O_RDWR : O_RDONLY) | O_CLOEXEC);
    if (fd < 0)
        return -1;
    fd = lx_fd_hide(fd);
    int k = memfd_next++ & 3;
    mem_close(k);
    memfd[k].pid = pid;
    memfd[k].fd = fd;
    memfd[k].rw = rw;
    return fd;
}

/* Done writing: let go at once (see above). */
static void mem_done_writing(int pid)
{
    for (int i = 0; i < 4; i++)
        if (memfd[i].fd > 0 && memfd[i].pid == pid && memfd[i].rw)
            mem_close(i);
}

struct copy_ctx {
    void *dst;
    const void *src;
    size_t len;
};

static long copy_fn(void *ctx)
{
    struct copy_ctx *c = ctx;
    memcpy(c->dst, c->src, c->len);
    return 0;
}

static int host_pid_of(int tid);

/* Bytes moved, or -errno. pid: a process, or a thread a tracer knows. */
long lx_trace_mem(int pid, uintptr_t addr, void *buf, size_t len, int write)
{
    pid = pid == lx_getpid() ? getpid() : host_pid_of(pid);
    if (pid == getpid()) {
        struct copy_ctx c = {write ? (void *)addr : buf, write ? buf : (const void *)addr, len};
        long r = lx_guest_try(copy_fn, &c);
        return r < 0 ? r : (long)len;
    }
    for (int fresh = 0; fresh < 2; fresh++) {
        int fd = mem_open(pid, write, fresh);
        if (fd < 0)
            return errno == ENOENT ? -LX_ESRCH : lx_err(errno);
        ssize_t n = write ? pwrite(fd, buf, len, (off_t)addr) : pread(fd, buf, len, (off_t)addr);
        if (write)
            mem_done_writing(pid);
        if (n > 0)
            return n;
        if (n == 0 && !fresh)
            continue; /* (after an execve: the old program's view) */
        if (n < 0 && !fresh && errno != EFAULT)
            continue;
        return n == 0 ? -LX_EIO : (errno == EFAULT || errno == EINVAL || errno == ENXIO) ? -LX_EFAULT : lx_err(errno);
    }
    return -LX_EIO;
}

/* The host process of a guest tid the tracer knows; else of a guest pid. */
static int host_pid_of(int tid)
{
    struct ent *e = traced(tid);
    return e ? e->pid : lx_pid_in(tid);
}

static long regset(struct ent *e, long type, struct iovec *iov, int set)
{
    void *src;
    size_t size;
    switch (type) {
    case NT_PRSTATUS: src = e->regs, size = sizeof(e->regs); break;
    case NT_PRFPREG: src = e->fp, size = sizeof(e->fp); break;
    case NT_ARM_TLS: src = &e->tls, size = sizeof(e->tls); break;
    case NT_ARM_SYSTEM_CALL: src = &e->sysnr, size = sizeof(e->sysnr); break;
    default: return -LX_EINVAL;
    }
    size_t n = iov->iov_len < size ? iov->iov_len : size;
    if (set) {
        memcpy(src, iov->iov_base, n);
        if (type == NT_PRSTATUS)
            e->regs_dirty = 1;
        else if (type == NT_PRFPREG)
            e->fp_dirty = 1;
        else if (type == NT_ARM_SYSTEM_CALL)
            e->sysnr_dirty = 1;
    } else {
        memcpy(iov->iov_base, src, n);
    }
    iov->iov_len = n;
    return 0;
}

/* The parent may be in a wait4 that began before this process asked to be
 * traced, waiting in the host for an exit only: end that wait, so that it
 * starts again as a tracer's. Only a QSL parent: to a QNX program the
 * runtime's signal means nothing good. */
static void parent_kick(void)
{
    char cmd[256];
    int pp = getppid();
    ssize_t n = lx_host_cmdline(pp, cmd, sizeof(cmd) - 1);
    if (n <= 0)
        return;
    cmd[n] = 0;
    const char *base = strrchr(cmd, '/'), *self = strrchr(lx_proc.self, '/');
    base = base ? base + 1 : cmd;
    self = self ? self + 1 : lx_proc.self;
    if (strncmp(base, "qsl-exec", 8) == 0 || strcmp(base, self) == 0) /* (installed under another name) */
        lx_signal_kick_process(pp);
}

long lx_sys_ptrace(long *a)
{
    long req = a[0];
    int tid = (int)a[1];
    uintptr_t addr = (uintptr_t)a[2], data = (uintptr_t)a[3];
    struct lx_thread *t = lx_thread_self();
    struct ent *e;

    switch (req) {
    case PT_TRACEME:
        if (mine_tid(t->tid))
            return -LX_EPERM;
        if (!claim(getppid(), getpid(), t->tid, 0, F_CHILD))
            return -LX_EAGAIN;
        tracing(1);
        parent_kick();
        return 0;
    case PT_SEIZE:
        /* Not there: EIO, as a kernel without it answers (an unknown
         * request), so that tracers take the PTRACE_TRACEME way. EPERM
         * would tell strace (6.10 on, which tries to seize itself) that
         * seizing works. */
        LXLOG(1, "ptrace: PTRACE_SEIZE is not supported");
        return -LX_EIO;
    case PT_ATTACH:
        LXLOG(1, "ptrace: attaching to a running process is not supported");
        if (tid <= 0 || (kill(lx_pid_in(tid), 0) < 0 && errno == ESRCH && !lx_thread_find(tid)))
            return -LX_ESRCH; /* no such process: as Linux, before any permission */
        return -LX_EPERM;
    case PT_PEEKTEXT:
    case PT_PEEKDATA: {
        uint64_t w;
        long r = lx_trace_mem(tid, addr, &w, sizeof(w), 0);
        if (r < 0)
            return r;
        if (r != sizeof(w))
            return -LX_EIO;
        *(uint64_t *)data = w;
        return 0;
    }
    case PT_POKETEXT:
    case PT_POKEDATA: {
        uint64_t w = data;
        long r = lx_trace_mem(tid, addr, &w, sizeof(w), 1);
        return r < 0 ? r : r == sizeof(w) ? 0 : -LX_EIO;
    }
    case PT_PEEKUSR:
    case PT_POKEUSR:
    case PT_SINGLESTEP:
    case PT_INTERRUPT:
    case PT_LISTEN:
        return -LX_EIO;
    case PT_KILL:
        if (!(e = traced(tid)))
            return -LX_ESRCH;
        kill(e->pid, SIGKILL);
        return 0;
    case PT_SETOPTIONS:
        if (!(e = traced(tid)))
            return -LX_ESRCH;
        e->options = (uint32_t)data;
        return 0;
    case PT_CONT:
    case PT_SYSCALL:
    case PT_DETACH:
        if (data > LX_NSIG)
            return -LX_EIO;
        if (!(e = traced(tid)))
            return -LX_ESRCH;
        if (__atomic_load_n(&e->state, __ATOMIC_ACQUIRE) != E_STOP) {
            if (req != PT_DETACH)
                return -LX_ESRCH;
            __atomic_store_n(&e->state, E_DETACH, __ATOMIC_SEQ_CST); /* noticed at its next call */
            return 0;
        }
        resume(e, req == PT_SYSCALL ? R_SYSCALL : req == PT_CONT ? R_CONT : R_DETACH, (int)data);
        return 0;
    case PT_GETEVENTMSG:
        if (!(e = stopped(tid)))
            return -LX_ESRCH;
        *(uint64_t *)data = e->event_msg;
        return 0;
    case PT_GETSIGINFO:
        if (!(e = stopped(tid)))
            return -LX_ESRCH;
        if (!e->si.si_signo)
            return -LX_EINVAL;
        memcpy((void *)data, &e->si, sizeof(e->si));
        return 0;
    case PT_SETSIGINFO:
        if (!(e = stopped(tid)))
            return -LX_ESRCH;
        memcpy(&e->si, (const void *)data, sizeof(e->si));
        return 0;
    case PT_GETREGSET:
    case PT_SETREGSET:
        if (!(e = stopped(tid)))
            return -LX_ESRCH;
        return regset(e, (long)addr, (struct iovec *)data, req == PT_SETREGSET);
    case PT_GET_SYSCALL_INFO: {
        if (!(e = stopped(tid)))
            return -LX_ESRCH;
        size_t n = addr < (uintptr_t)e->info_len ? addr : (size_t)e->info_len;
        memcpy((void *)data, &e->info, n);
        return e->info_len;
    }
    default:
        return -LX_EIO;
    }
}

/* ---- wait4 for a tracer ------------------------------------------------------- */

static struct waker *my_waker(void)
{
    int me = getpid();
    for (int pass = 0; pass < 2; pass++)
        for (int i = 0; i < TRACERS; i++) {
            struct waker *w = &tt->w[i];
            int p = __atomic_load_n(&w->pid, __ATOMIC_ACQUIRE);
            if (p == me)
                return w;
            if (pass && (p == 0 || !alive(p)) &&
                __atomic_compare_exchange_n(&w->pid, &p, me, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                drain(&w->sem);
                return w;
            }
        }
    return NULL;
}

/* The table, made if there is none yet: wait4 on a host without the runtime
 * signal polls it, and a child may ask to be traced after the wait began. */
int lx_trace_table(void) { return attach(1) == 0; }

/* Does this process trace anything? */
int lx_trace_is_tracer(void)
{
    int e = errno; /* a question: the caller's errno stays */
    int r = attach(0);
    errno = e;
    if (r < 0)
        return 0;
    int me = getpid();
    for (int i = 0; i < SLOTS; i++) {
        int st = __atomic_load_n(&tt->e[i].state, __ATOMIC_ACQUIRE);
        if (st != E_FREE && st != E_CLAIM && tt->e[i].tracer == me)
            return 1;
    }
    return 0;
}

static int matches(long sel, const struct ent *e)
{
    return sel == -1 || sel == 0 || sel < -1 || sel == e->tid;
}

/* A stop or an exit to report for `sel`: the tid, with *status; 0 none. */
static int take(long sel, int *status)
{
    int me = getpid();
    for (int i = 0; i < SLOTS; i++) {
        struct ent *e = &tt->e[i];
        int st = __atomic_load_n(&e->state, __ATOMIC_ACQUIRE);
        if (e->tracer != me || !matches(sel, e))
            continue;
        if (st == E_STOP && !e->reported) {
            e->reported = 1;
            *status = e->status;
            return e->tid;
        }
        /* An exit: the host reports a child's own (with its real status) */
        if (st == E_EXIT && !((e->flags & F_CHILD) && e->tid == lx_pid_out(e->pid))) {
            *status = e->status;
            int tid = e->tid;
            release(e);
            return tid;
        }
        if ((st == E_RUN || st == E_STOP) && !(e->flags & F_CHILD) && !alive(e->pid)) {
            *status = LX_SIGKILL; /* gone without a word: killed */
            int tid = e->tid;
            release(e);
            return tid;
        }
    }
    return 0;
}

static void forget(int pid)
{
    int me = getpid();
    for (int i = 0; i < SLOTS; i++) {
        struct ent *e = &tt->e[i];
        int st = __atomic_load_n(&e->state, __ATOMIC_ACQUIRE);
        if (st != E_FREE && st != E_CLAIM && e->tracer == me && e->pid == pid)
            release(e);
    }
}

/* wait4 in a process that traces: the stops and exits of its tracees from
 * the table, its children's exits from the host. status_of converts a host
 * status. */
long lx_trace_wait4(long *a, int host_opts, int (*status_of)(int), int *from_host)
{
    struct lx_thread *t = lx_thread_self();
    *from_host = 0;
    long sel = a[0];
    struct waker *w = my_waker();
    for (;;) {
        int status = 0, tid = take(sel, &status);
        if (tid) {
            if (a[1])
                *(int32_t *)a[1] = status;
            LXLOG(2, "ptrace: wait4 -> %d status %#x", tid, status);
            return tid;
        }
        int st = 0;
        pid_t r = waitpid(lx_pid_arg((int)sel), &st, host_opts | WNOHANG);
        if (r > 0) {
            forget(r);
            if (a[1])
                *(int32_t *)a[1] = status_of(st);
            *from_host = 1;
            return lx_pid_out(r);
        }
        if (r < 0 && errno != ECHILD && errno != EINTR)
            return lx_err(errno);
        if (r < 0 && errno == ECHILD && !lx_trace_is_tracer())
            return -LX_ECHILD;
        if (host_opts & WNOHANG)
            return 0;
        if (t->pending & ~t->sigmask)
            return -LX_EINTR;
        if (w) {
            t->futex_wait_sem = &w->sem;
            t->futex_waiting = 1;
            if (!(t->pending & ~t->sigmask))
                sem_wait_ms(&w->sem, 20);
            t->futex_waiting = 0;
            t->futex_wait_sem = NULL;
        } else {
            usleep(2000);
        }
        if (t->pending & ~t->sigmask)
            return -LX_EINTR;
    }
}

#else /* not aarch64: no tracing */

long lx_sys_ptrace(long *a)
{
    return a[0] == 0 ? -LX_EPERM : -LX_ESRCH;
}
long lx_trace_call(struct lx_thread *t, void *uc, long nr, long a[6])
{
    (void)t;
    (void)uc;
    return lx_dispatch(nr, a);
}
int lx_trace_signal(struct lx_thread *t, void *uc, int sig, struct lx_siginfo *si)
{
    (void)t, (void)uc, (void)si;
    return sig;
}
int lx_trace_self_signal(struct lx_thread *t, int sig) { (void)t, (void)sig; return 0; }
void lx_trace_fork_prepare(unsigned long flags) { (void)flags; }
void lx_trace_forked(long id) { (void)id; }
void lx_trace_fork_child(void) {}
void lx_trace_thread_start(struct lx_thread *t, void *uc) { (void)t, (void)uc; }
void lx_trace_exit_thread(struct lx_thread *t, int code) { (void)t, (void)code; }
void lx_trace_exit_group(int code) { (void)code; }
void lx_trace_carry(struct lx_carry *c) { (void)c; }
void lx_trace_carry_in(const void *data, size_t len) { (void)data, (void)len; }
void lx_trace_exec_start(uintptr_t entry, uintptr_t sp) { (void)entry, (void)sp; }
int lx_trace_is_tracer(void) { return 0; }
int lx_trace_table(void) { return 0; }
long lx_trace_wait4(long *a, int host_opts, int (*status_of)(int), int *from_host)
{
    (void)a, (void)host_opts, (void)status_of;
    *from_host = 0;
    return -LX_ECHILD;
}
long lx_trace_mem(int pid, uintptr_t addr, void *buf, size_t len, int write)
{
    (void)pid, (void)addr, (void)buf, (void)len, (void)write;
    return -LX_EPERM;
}

#endif
