/* Linux signals on top of host signals.
 *
 * Dispositions: the guest's sigaction table lives here and the host action
 * is kept equivalent: default and ignore pass through, a guest handler
 * gets the host handler on_async(). SIGILL always stays the trap handler's.
 *
 * Masks: runtime code runs with every async signal blocked (the trap
 * handler's sa_mask is lx_runtime_mask); guest code runs with the guest's
 * mask. A syscall that may block opens a window with the guest's mask; a
 * signal caught in that window is recorded in the thread and delivered when
 * the call returns. Any other signal stays pending in the host until the
 * trap handler returns, and on_async() then delivers it straight into the
 * interrupted guest context. Nothing is lost and the common path costs no
 * extra host calls.
 *
 * The fast path (fast.c) is the exception: it runs with the guest's mask,
 * so the whole call is a window; it delivers what arrived right after the
 * call, or restarts the call through the trap (SA_RESTART).
 *
 * On Linux the mask a handler leaves in its ucontext is the one installed
 * when the handler returns. QNX ignores uc_sigmask and restores a copy in
 * its signal frame, which set_return_mask() writes as well.
 *
 * Taking signals synchronously (signalfd, sigtimedwait): a signal that a
 * signalfd watches is never blocked in the host, so on_async() sees it even
 * while the guest blocks it, and queues it for the process instead of
 * delivering it. Readers take it from that queue.
 */
#define _GNU_SOURCE
#include "lx_sys.h"

#include <errno.h>
#include <setjmp.h>
#include <string.h>
#include <sys/mman.h>
#ifdef __QNX__
#include <sys/neutrino.h>
#endif
#include <sys/socket.h>
#include <ucontext.h>
#include <unistd.h>

#define HOST_NSIG 65
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

static struct lx_sigaction actions[LX_NSIG + 1];
static int to_host[LX_NSIG + 1];
static int from_host[HOST_NSIG];
static uintptr_t sigreturn_tramp;
static int tramp_faults; /* the trampoline is Linux's code, not executable */
sigset_t lx_runtime_mask;

#if defined(__aarch64__)
/* Does running code in a page mapped without PROT_EXEC fault here? (If it
 * did not, Linux's trampoline would run its svc on the host.) */
static sigjmp_buf probe_jb;
static void probe_fault(int s)
{
    (void)s;
    siglongjmp(probe_jb, 1);
}

static int tramp_noexec_works(void *page, size_t len)
{
    const uint32_t ret = 0xd65f03c0u;
    memcpy(page, &ret, sizeof(ret));
    if (mprotect(page, len, PROT_READ) < 0)
        return 0;
    struct sigaction sa, old_segv, old_bus;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = probe_fault;
    sigaction(SIGSEGV, &sa, &old_segv);
    sigaction(SIGBUS, &sa, &old_bus);
    volatile int faulted = 1;
    if (!sigsetjmp(probe_jb, 1)) {
        ((void (*)(void))page)();
        faulted = 0;
    }
    sigaction(SIGSEGV, &old_segv, NULL);
    sigaction(SIGBUS, &old_bus, NULL);
    mprotect(page, len, PROT_READ | PROT_WRITE);
    return faulted;
}
#endif

/* signalfd state: the signals any signalfd has asked for (it only grows),
 * the queue, and the descriptors that wake each watcher. */
#define MAX_WATCHERS 16
static uint64_t watched;
static uint64_t queued;
static struct lx_siginfo queued_info[LX_NSIG];
static struct {
    uint64_t mask; /* read by on_async() */
    int fd;        /* kept open after unwatch until the slot is reused */
    int used;
} watchers[MAX_WATCHERS];

#define UNBLOCKABLE (LX_SIGBIT(LX_SIGKILL) | LX_SIGBIT(LX_SIGSTOP))
#define DFL_IGNORE                                                                      \
    (LX_SIGBIT(LX_SIGCHLD) | LX_SIGBIT(LX_SIGCONT) | LX_SIGBIT(LX_SIGURG) |              \
     LX_SIGBIT(LX_SIGWINCH))
/* Linux ends the process for these where QNX's default ignores them: the
 * host catches them, and the runtime ends the process (default_action). */
#ifdef __QNX__
#define DFL_TERM_HOST_IGN LX_SIGBIT(LX_SIGPWR)
#else
#define DFL_TERM_HOST_IGN 0
#endif

static const struct {
    int lx, host;
} sigmap[] = {
    {LX_SIGHUP, SIGHUP},     {LX_SIGINT, SIGINT},     {LX_SIGQUIT, SIGQUIT},
    {LX_SIGILL, SIGILL},     {LX_SIGTRAP, SIGTRAP},   {LX_SIGABRT, SIGABRT},
    {LX_SIGBUS, SIGBUS},     {LX_SIGFPE, SIGFPE},     {LX_SIGKILL, SIGKILL},
    {LX_SIGUSR1, SIGUSR1},   {LX_SIGSEGV, SIGSEGV},   {LX_SIGUSR2, SIGUSR2},
    {LX_SIGPIPE, SIGPIPE},   {LX_SIGALRM, SIGALRM},   {LX_SIGTERM, SIGTERM},
    {LX_SIGCHLD, SIGCHLD},   {LX_SIGCONT, SIGCONT},   {LX_SIGSTOP, SIGSTOP},
    {LX_SIGTSTP, SIGTSTP},   {LX_SIGTTIN, SIGTTIN},   {LX_SIGTTOU, SIGTTOU},
    {LX_SIGURG, SIGURG},     {LX_SIGXCPU, SIGXCPU},   {LX_SIGXFSZ, SIGXFSZ},
    {LX_SIGVTALRM, SIGVTALRM}, {LX_SIGPROF, SIGPROF}, {LX_SIGWINCH, SIGWINCH},
    {LX_SIGIO, SIGIO},       {LX_SIGSYS, SIGSYS},
#ifdef SIGPWR
    {LX_SIGPWR, SIGPWR},
#endif
#ifdef SIGSTKFLT
    {LX_SIGSTKFLT, SIGSTKFLT},
#elif defined(__QNX__)
    {LX_SIGSTKFLT, 33}, /* QNX has none; 33-40 are free numbers there (between its standard and real-time ones) */
#endif
};

/* Linux's real-time signals that have no host signal of their own (QNX
 * has 24 for its 33) travel as one host signal, the carrier, whose value
 * says which (and what kind of sending, and a sigqueue's value). The
 * receiving runtime takes it as that signal: delivered, or kept pending
 * while the guest blocks it. */
#ifdef __QNX__
#define CARRIER 34
#endif
enum { CARRY_KILL, CARRY_QUEUE, CARRY_TKILL };

/* Raised by faults. Never blocked in the host: a blocked fault is fatal. */
static int is_sync(int hs)
{
    return hs == SIGILL || hs == SIGSEGV || hs == SIGBUS || hs == SIGFPE || hs == SIGTRAP;
}

int lx_sig_to_host(int s) { return s >= 1 && s <= LX_NSIG ? to_host[s] : 0; }
int lx_sig_from_host(int h) { return h > 0 && h < HOST_NSIG ? from_host[h] : 0; }

static int is_carrier(int hs)
{
#ifdef CARRIER
    return hs == CARRIER;
#else
    (void)hs;
    return 0;
#endif
}

static int carried(int sig)
{
#ifdef CARRIER
    return sig >= LX_SIGRTMIN && sig <= LX_NSIG && !to_host[sig];
#else
    (void)sig;
    return 0;
#endif
}

/* Send carried signal `sig` to host process `pid` (a group if negative),
 * or to thread `tid` of this process: -1 and errno if not. */
static int carry_send(pid_t pid, int tid, int sig, int kind, uint64_t value)
{
#ifdef CARRIER
    union sigval v;
    v.sival_ptr = (void *)(uintptr_t)((uint64_t)sig | (uint64_t)kind << 8 | value << 16);
    return SignalKillSigval(0, tid ? getpid() : pid, tid, CARRIER, kind == CARRY_QUEUE ? SI_QUEUE : SI_USER, &v);
#else
    (void)pid, (void)tid, (void)sig, (void)kind, (void)value;
    errno = EINVAL;
    return -1;
#endif
}

/* The guest's signal and info that a carrier brings: 0 if si is not a carrier. */
static __attribute__((unused)) int carry_take(const siginfo_t *si, struct lx_siginfo *info)
{
    if (!si)
        return 0;
    uint64_t v = (uint64_t)(uintptr_t)si->si_value.sival_ptr;
    int sig = (int)(v & 0x7f), kind = (int)(v >> 8 & 3);
    if (!carried(sig))
        return 0;
    memset(info, 0, sizeof(*info));
    info->si_signo = sig;
    info->si_code = kind == CARRY_QUEUE ? LX_SI_QUEUE : kind == CARRY_TKILL ? LX_SI_TKILL : LX_SI_USER;
    info->u.kill.pid = (int)lx_pid_out(si->si_pid);
    info->u.kill.uid = si->si_uid;
    if (kind == CARRY_QUEUE)
        info->u.rt.value = v >> 16;
    return sig;
}

static void set_to_host(uint64_t m, sigset_t *set)
{
    sigemptyset(set);
    for (int s = 1; s <= LX_NSIG; s++)
        if ((m & LX_SIGBIT(s)) && to_host[s] && !is_sync(to_host[s]))
            sigaddset(set, to_host[s]);
}

/* Host signals with no Linux meaning that start blocked (QNX: SIGSELECT
 * and the others above SIGRTMAX, which its libc uses internally) stay
 * blocked: unblocked, one arriving would end the process. */
static int host_reserved[HOST_NSIG];
static int n_host_reserved;

/* The host mask for a guest mask: watched signals stay deliverable. */
static void mask_to_host(uint64_t m, sigset_t *set)
{
    set_to_host(m & ~watched, set);
    for (int i = 0; i < n_host_reserved; i++)
        sigaddset(set, host_reserved[i]);
}

static uint64_t mask_from_host(const sigset_t *set)
{
    uint64_t m = 0;
    for (int h = 1; h < HOST_NSIG; h++)
        if (from_host[h] && sigismember(set, h) == 1)
            m |= LX_SIGBIT(from_host[h]);
    return m;
}

static void info_from_host(struct lx_siginfo *o, int sig, const siginfo_t *si)
{
    memset(o, 0, sizeof(*o));
    o->si_signo = sig;
    if (!si)
        return;
    o->si_errno = si->si_errno;
    o->si_code = si->si_code; /* CLD_, SEGV_ and the like match, and SI_USER */
#ifdef __QNX__
    switch (si->si_code) { /* QNX numbers its sender codes otherwise */
    case SI_QUEUE: o->si_code = LX_SI_QUEUE; break;
    case SI_TIMER: o->si_code = LX_SI_TIMER; break;
    case SI_ASYNCIO: o->si_code = -4; break;
    case SI_MESGQ: o->si_code = -3; break;
    }
#endif
    switch (sig) {
    case LX_SIGCHLD:
        o->u.chld.pid = (int)lx_pid_out(si->si_pid);
        o->u.chld.uid = si->si_uid;
        o->u.chld.status = si->si_code == CLD_EXITED ? si->si_status : lx_sig_from_host(si->si_status);
        break;
    case LX_SIGSEGV: case LX_SIGBUS: case LX_SIGILL: case LX_SIGFPE: case LX_SIGTRAP:
        o->u.fault.addr = (uint64_t)(uintptr_t)si->si_addr;
        break;
    default:
        o->u.kill.pid = (int)lx_pid_out(si->si_pid);
        o->u.kill.uid = si->si_uid;
        if (si->si_code == SI_QUEUE || si->si_code == SI_MESGQ)
            o->u.rt.value = (uint64_t)(uintptr_t)si->si_value.sival_ptr;
        break;
    }
}

/* Signals the runtime raises with a siginfo of its own (POSIX timers): the
 * info waits with the target thread (or with the process) and the host
 * signal follows; the handler takes the stored info instead of the host's.
 *
 * Each target (a thread, or the process) has a few places for such infos.
 * A place's state word says whose turn it is: a raiser claims a free one
 * (0 -> 1), writes the info and publishes it as `sequence << 8 | signal`;
 * a taker claims the oldest one waiting for its signal (-> 1), copies it
 * and frees it. Nothing is read while it is written, a sequence number is
 * never reused while its place waits, and several timers on one signal
 * each have their own info in flight, as on Linux.
 *
 * Every info must have a host signal of its own to bring it in. QNX queues
 * every signal whose handler takes a siginfo, and Linux its real-time
 * ones; where the host would merge two signals into one (Linux's standard
 * signals) a second info for the same signal is refused instead, as it is
 * when no place is free, and the raiser tries again (sys_timer.c). */
static struct lx_raised proc_raised;
static uint32_t raise_seq;

static int host_queues(int hs)
{
#ifdef __QNX__
    (void)hs;
    return 1;
#else
    return hs >= SIGRTMIN;
#endif
}

int lx_signal_ignored(int sig)
{
    uintptr_t h = actions[sig].handler;
    return h == LX_SIG_IGN || (h == LX_SIG_DFL && (DFL_IGNORE & LX_SIGBIT(sig)));
}

int lx_signal_raise(struct lx_thread *t, int sig, const struct lx_siginfo *info)
{
    int hs = lx_sig_to_host(sig);
    if (!hs && !carried(sig))
        return 1; /* nowhere to send it: not something to try again */
    struct lx_siginfo plain;
    if (!info) { /* as the kernel's send_sig: SI_USER, from this process */
        memset(&plain, 0, sizeof(plain));
        plain.si_signo = sig;
        plain.u.kill.pid = lx_getpid();
        plain.u.kill.uid = (uint32_t)getuid();
        info = &plain;
    }
    struct lx_raised *r = t ? &t->raised : &proc_raised;
    if (!host_queues(hs))
        for (int i = 0; i < LX_RAISED; i++) {
            uint32_t w = __atomic_load_n(&r->state[i], __ATOMIC_SEQ_CST);
            if (w > 1 && (w & 0xff) == (uint32_t)sig)
                return 0;
        }
    for (int i = 0; i < LX_RAISED; i++) {
        uint32_t st = 0;
        if (!__atomic_compare_exchange_n(&r->state[i], &st, 1, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
            continue;
        r->info[i] = *info;
        uint32_t seq = __atomic_add_fetch(&raise_seq, 1, __ATOMIC_SEQ_CST) & 0xffffff;
        __atomic_store_n(&r->state[i], (seq ? seq : 1) << 8 | (uint32_t)sig, __ATOMIC_SEQ_CST);
        if (!hs)
            carry_send(getpid(), t ? (int)t->pt : 0, sig, CARRY_KILL, 0);
        else if (t)
            pthread_kill(t->pt, hs);
        else
            kill(getpid(), hs);
        return 1;
    }
    return 0;
}

static int take_from(struct lx_raised *r, int sig, struct lx_siginfo *info)
{
    for (;;) {
        int best = -1;
        uint32_t bw = 0;
        for (int i = 0; i < LX_RAISED; i++) {
            uint32_t w = __atomic_load_n(&r->state[i], __ATOMIC_SEQ_CST);
            /* the older of two: sequence numbers are 24 bits and wrap */
            if (w > 1 && (w & 0xff) == (uint32_t)sig && (best < 0 || (((bw >> 8) - (w >> 8)) & 0xffffff) < 0x800000)) {
                best = i;
                bw = w;
            }
        }
        if (best < 0)
            return 0;
        if (__atomic_compare_exchange_n(&r->state[best], &bw, 1, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) {
            *info = r->info[best];
            __atomic_store_n(&r->state[best], 0, __ATOMIC_SEQ_CST);
            return 1;
        }
        /* another thread took it (the process's places are everyone's): look again */
    }
}

/* The raised info for `sig` arriving at thread t, if there is one. */
static int take_raised(struct lx_thread *t, int sig, struct lx_siginfo *info)
{
    return take_from(&t->raised, sig, info) || take_from(&proc_raised, sig, info);
}

static int raised_waits(struct lx_thread *t, int sig)
{
    for (int i = 0; i < LX_RAISED; i++) {
        uint32_t a = __atomic_load_n(&t->raised.state[i], __ATOMIC_SEQ_CST);
        uint32_t b = __atomic_load_n(&proc_raised.state[i], __ATOMIC_SEQ_CST);
        if ((a > 1 && (a & 0xff) == (uint32_t)sig) || (b > 1 && (b & 0xff) == (uint32_t)sig))
            return 1;
    }
    return 0;
}

/* A signal caught while the runtime ran waits in t->pinfo, which holds one
 * per signal. When a raised info's host signal arrives and that place is
 * taken, the info stays where it was raised and the host signal is owed:
 * sent again here, once the earlier one has left for its handler (which
 * runs with the signal blocked, so the next arrives after it returns). */
static void resend_owed(struct lx_thread *t, int sig)
{
    int n = __atomic_exchange_n(&t->owed[sig - 1], 0, __ATOMIC_SEQ_CST);
    while (n-- > 0) {
        if (to_host[sig])
            pthread_kill(t->pt, to_host[sig]);
        else
            carry_send(getpid(), (int)t->pt, sig, CARRY_KILL, 0);
    }
}

/* ---- delivery ----------------------------------------------------------- */

static void on_async(int hs, siginfo_t *si, void *uc);

/* More than a signal frame takes. A frame may be pushed while SIGSEGV is
 * blocked (for a SIGSEGV), when a fault would be fatal: its memory is
 * committed first. */
#define SIGFRAME_ROOM 16384

/* A signal the guest ignores is still kept while it is blocked, as on Linux
 * (sigwaitinfo takes it); QNX, as POSIX allows, drops an ignored signal at
 * once. So the host catches it, and on_async drops it when it arrives
 * unblocked. Not SIGCHLD, which ignored reaps children, nor the job
 * control signals: an ignored SIGTTOU lets a background tcsetpgrp through,
 * which shells rely on. Across an exec only ignored signals stay ignored:
 * then the host ignores them all (lx_signal_exec). */
static int exec_ign;

static int ign_by_host(int sig)
{
    return sig == LX_SIGCHLD || sig == LX_SIGTSTP || sig == LX_SIGTTIN || sig == LX_SIGTTOU;
}

/* Make the host action match the guest's for `sig`; with `old`, what the
 * host had before (in the same call): 1 if it was asked. */
static int apply_host_old(int sig, struct sigaction *old)
{
    int hs = to_host[sig];
    if (!hs || hs == SIGILL)
        return 0;
    const struct lx_sigaction *a = &actions[sig];
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    /* Faults are always caught, so that they can be reported (-v). So are
     * the real-time signals: QNX queues a signal only for an SA_SIGINFO
     * action, and Linux queues every real-time one, a second kill of a
     * blocked one included. deliver() carries out the default action. */
    int caught = is_sync(hs) || (watched & LX_SIGBIT(sig)) || sig >= LX_SIGRTMIN ||
                 ((LX_CORE_SIGS | DFL_TERM_HOST_IGN) & LX_SIGBIT(sig));
    if (a->handler == LX_SIG_DFL && !caught) {
        sa.sa_handler = SIG_DFL;
    } else if (a->handler == LX_SIG_IGN && !is_sync(hs) && (exec_ign || (!caught && ign_by_host(sig)))) {
        sa.sa_handler = SIG_IGN;
    } else {
        sa.sa_sigaction = on_async;
        sa.sa_flags = SA_SIGINFO | SA_ONSTACK; /* no SA_RESTART: see lx_signal_restart */
        sa.sa_mask = lx_runtime_mask;
    }
    if (sig == LX_SIGCHLD) {
        if (a->flags & LX_SA_NOCLDSTOP)
            sa.sa_flags |= SA_NOCLDSTOP;
        if (a->flags & LX_SA_NOCLDWAIT)
            sa.sa_flags |= SA_NOCLDWAIT;
    }
    return sigaction(hs, &sa, old) == 0 && old;
}

static void apply_host(int sig) { apply_host_old(sig, NULL); }

/* Around a host execve (going 1, then 0 if it failed): the ignored signals
 * ignored by the host, so that the next program inherits them. */
void lx_signal_exec(int going)
{
    exec_ign = going;
    for (int s = 1; s <= LX_NSIG; s++)
        if (actions[s].handler == LX_SIG_IGN && to_host[s] && !ign_by_host(s))
            apply_host(s);
}

/* The default action for a signal the guest does not handle. */
static void default_action(int sig)
{
    if (DFL_IGNORE & LX_SIGBIT(sig))
        return;
    int hs = to_host[sig];
    if (!hs || (DFL_TERM_HOST_IGN & LX_SIGBIT(sig))) { /* killed by SIGKILL, with a note for the parent (busy.c) */
        lx_death_note(sig, 0);
        raise(SIGKILL);
        _exit(128 + sig);
    }
    /* One that dumps core on Linux, where RLIMIT_CORE allows a core:
     * the parent's wait tells (busy.c). */
    if ((LX_CORE_SIGS & LX_SIGBIT(sig)) && lx_rlimit_cur(LX_RLIMIT_CORE) > 0)
        lx_death_note(0, 1);
    /* Let the host carry out the action, so a parent sees the real
     * termination signal (or stop) in its wait status. */
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = SIG_DFL;
    sigaction(hs, &sa, NULL);
    sigset_t one;
    sigemptyset(&one);
    sigaddset(&one, hs);
    pthread_sigmask(SIG_UNBLOCK, &one, NULL);
    raise(hs);
    pthread_sigmask(SIG_BLOCK, &one, NULL); /* back after a stop/continue */
    apply_host(sig);
}

static int on_stack(const struct lx_stack *ss, uintptr_t sp)
{
    return ss->ss_size && sp > ss->ss_sp && sp <= ss->ss_sp + ss->ss_size;
}

/* Rewrite `uc` so that it enters the guest handler for `sig`. */
static void deliver(struct lx_thread *t, void *uc, int sig, const struct lx_siginfo *info)
{
    struct lx_siginfo si = *info;
    if (__builtin_expect(lx_trace_on, 0) && !(sig = lx_trace_signal(t, uc, sig, &si)))
        return; /* the tracer dropped it */
    struct lx_sigaction *a = &actions[sig];
    if (si.si_code == LX_SI_TIMER)
        lx_timer_taken(&si); /* its overrun count, as delivered (or dropped) */
    if (a->handler == LX_SIG_IGN)
        return;
    if (a->handler == LX_SIG_DFL) {
        default_action(sig);
        return;
    }

    struct lx_cpu c;
    lx_cpu_from_uc(&c, uc);
    uintptr_t sp = lx_cpu_get_sp(&c);
    struct lx_stack ss = t->altstack;
    int was_on = on_stack(&ss, sp);
    if ((a->flags & LX_SA_ONSTACK) && ss.ss_size && !was_on)
        sp = ss.ss_sp + ss.ss_size;
    ss.ss_flags = ss.ss_size ? (was_on ? LX_SS_ONSTACK : 0) : LX_SS_DISABLE;

    /* rt_sigsuspend: the handler returns to the mask from before the call. */
    uint64_t cur = t->sigmask;
    uint64_t old = t->has_saved_mask ? t->saved_mask : cur;
    t->has_saved_mask = 0;

    uintptr_t restorer = (a->flags & LX_SA_RESTORER) ? a->restorer : sigreturn_tramp;
    lx_lazy_ready((const void *)(sp - SIGFRAME_ROOM), SIGFRAME_ROOM);
    t->pushing_frame = 1; /* a fault now: the stack is bad (on_async_guest) */
    lx_sigframe_push(&c, sp, sig, &si, old, &ss, a->handler, restorer);
    t->pushing_frame = 0;
    lx_cpu_to_uc(uc, &c);

    uint64_t m = cur | a->mask;
    if (!(a->flags & LX_SA_NODEFER))
        m |= LX_SIGBIT(sig);
    lx_signal_set_mask(t, uc, m);
    if (a->flags & LX_SA_RESETHAND) {
        a->handler = LX_SIG_DFL;
        apply_host(sig);
    }
}

/* A blocked, watched signal: into the queue, and wake its watchers. */
static void enqueue(int sig, const struct lx_siginfo *info)
{
    uint64_t bit = LX_SIGBIT(sig);
    queued_info[sig - 1] = *info;
    __atomic_fetch_or(&queued, bit, __ATOMIC_SEQ_CST);
    for (int i = 0; i < MAX_WATCHERS; i++)
        if (__atomic_load_n(&watchers[i].mask, __ATOMIC_ACQUIRE) & bit)
            send(watchers[i].fd, "s", 1, MSG_DONTWAIT | MSG_NOSIGNAL);
}

static void block_on_return(const void *si, void *uc, int hs);

/* ---- a signal just before a call blocks ---------------------------------------
 * A signal that interrupts a blocking host call ends it with EINTR. One that
 * comes a moment earlier, when the runtime is on its way into the call, is
 * recorded, but the call does not know and may wait for ever. So on QNX the
 * handler that records a signal starts a timer that sends the thread a
 * signal of the runtime's own, again and again, until the call has returned
 * and the recorded one was delivered. */
#ifdef __QNX__
#define KICK SIGEMT /* a signal Linux does not have */
#define KICK_NS 2000000

static void kick_set(struct lx_thread *t, long ns)
{
    struct itimerspec it = {.it_value.tv_nsec = ns, .it_interval.tv_nsec = ns};
    timer_settime(t->kick, 0, &it, NULL);
}

static void on_kick(int hs, siginfo_t *si, void *uc)
{
    (void)hs;
    if (si && si->si_code == SI_TIMER && si->si_value.sival_int == LX_ITIMER_COOKIE) {
        lx_itimer_fire(); /* not a kick: the CPU-time itimers' timer */
        return;
    }
    struct lx_thread *t = lx_tls.self;
    if (t && !((uintptr_t)LX_UC_SP((ucontext_t *)uc) - (uintptr_t)t < LX_SIGSTACK_SIZE && (t->pending & ~t->sigmask)))
        kick_set(t, 0);
}

static void kick(struct lx_thread *t)
{
    if (!t->has_kick) {
        struct sigevent ev;
        SIGEV_SIGNAL_THREAD_INIT(&ev, KICK, 0, SI_TIMER);
        if (timer_create(CLOCK_MONOTONIC, &ev, &t->kick) < 0)
            return;
        t->has_kick = 1;
    }
    kick_set(t, KICK_NS);
}

static void kick_init(void)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = on_kick;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sa.sa_mask = lx_runtime_mask;
    sigaction(KICK, &sa, NULL);
}
/* Out of a host call that may wait for ever (a tracer's first wait4, while
 * its child asks to be traced): the runtime's own signal, no guest's. */
void lx_signal_kick_process(int pid) { kill(pid, KICK); }
int lx_signal_own(void) { return KICK; }
#else
static void kick(struct lx_thread *t) { (void)t; }
static void kick_init(void) {}
void lx_signal_kick_process(int pid) { (void)pid; }
#endif

int lx_signal_caught(int sig) { return sig >= 1 && sig <= LX_NSIG && actions[sig].handler > LX_SIG_IGN; }

static void on_async_guest(struct lx_thread *t, int hs, siginfo_t *si, void *uc);

static void on_async_body(int hs, siginfo_t *si, void *uc);

/* The interrupted code's errno survives what the handler calls (a
 * blocking call's window reads it after the signal). */
static void on_async(int hs, siginfo_t *si, void *uc)
{
    int saved = errno;
    on_async_body(hs, si, uc);
    errno = saved;
}

static void on_async_body(int hs, siginfo_t *si, void *uc)
{
    if ((hs == SIGSEGV || hs == SIGBUS) && si && si->si_code > 0 &&
        (lx_lazy_fault((uintptr_t)si->si_addr, (uintptr_t)LX_UC_PC((ucontext_t *)uc)) ||
         lx_filemap_fault((uintptr_t)si->si_addr)))
        return; /* memory that had not been committed yet, a file that has grown */
    struct lx_thread *t = lx_tls.self;
    if (!t) {
        /* A runtime helper thread (timer callbacks): not for it. Keep it
         * blocked there and hand it to the process's guest threads. */
        block_on_return(si, uc, hs);
#ifdef CARRIER
        if (hs == CARRIER && si) { /* with what it carries */
            SignalKillSigval(0, getpid(), 0, CARRIER, si->si_code, &si->si_value);
            return;
        }
#endif
        kill(getpid(), hs);
        return;
    }
    /* This may interrupt the trap handler in a blocking call's window,
     * whose own frame t->host_si names: give it back afterwards. */
    const void *outer = t->host_si;
    t->host_si = si;
    on_async_guest(t, hs, si, uc);
    t->host_si = outer;
}

/* A SIGILL another process or thread sent (kill, sigqueue): trap.c hands
 * it here, to be the guest's signal like any other. */
void lx_signal_sent_sigill(siginfo_t *si, void *uc)
{
    on_async(SIGILL, si, uc);
}

static void on_async_guest(struct lx_thread *t, int hs, siginfo_t *si, void *uc)
{
    int sig = lx_sig_from_host(hs);
    struct lx_siginfo info;
    info_from_host(&info, sig, si);
#ifdef CARRIER
    if (hs == CARRIER) {
        if (!(sig = carry_take(si, &info)))
            return; /* not one of ours */
        uint64_t bit = LX_SIGBIT(sig);
        /* The host cannot block it as the guest does: kept here until the
         * guest unblocks it (or takes it with sigtimedwait). */
        if ((t->sigmask & bit) && !(watched & bit)) {
            if ((t->pending & bit) && raised_waits(t, sig)) {
                if (t->owed[sig - 1] < 255) /* its place is taken: sent again later */
                    __atomic_add_fetch(&t->owed[sig - 1], 1, __ATOMIC_SEQ_CST);
                return;
            }
            take_raised(t, sig, &info); /* the info it was raised with, if it was */
            t->pinfo[sig - 1] = info;
            t->pending |= bit;
            return;
        }
    }
#endif
    uintptr_t sp = (uintptr_t)LX_UC_SP((ucontext_t *)uc);
    int in_runtime = sp - (uintptr_t)t < LX_SIGSTACK_SIZE;
    if (is_sync(hs) && si && si->si_code > 0) { /* a real fault, not a kill */
        uintptr_t pc = (uintptr_t)LX_UC_PC((ucontext_t *)uc);
        if (!in_runtime && tramp_faults && (pc == sigreturn_tramp || pc == sigreturn_tramp + 4)) {
            /* A handler returned into the trampoline. The fault comes at
             * its first instruction (qemu runs that one and faults at the
             * svc): the call is rt_sigreturn either way. */
            LX_UC_NR((ucontext_t *)uc) = LX_NR_rt_sigreturn;
            lx_trap_call(t, uc);
        } else if (!in_runtime) {
            lx_signal_fault(t, uc, lx_filemap_past_eof((uintptr_t)si->si_addr) ? SIGBUS : hs, si);
        } else if (t->pushing_frame) {
            /* No room for a signal frame on the guest's stack (it overflowed
             * into the guard): Linux kills the process with SIGSEGV. */
            t->pushing_frame = 0;
            default_action(LX_SIGSEGV);
            _exit(128 + LX_SIGSEGV);
        } else if (!lx_dispatch_fault(t, uc, si->si_addr)) /* else EFAULT */
            lx_die("signal %d inside the runtime at pc %#lx, address %p", hs,
                   (unsigned long)LX_UC_PC((ucontext_t *)uc), si->si_addr);
        return;
    }
    if (sig && in_runtime && (t->pending & LX_SIGBIT(sig)) && !(t->sigmask & watched & LX_SIGBIT(sig)) &&
        raised_waits(t, sig)) {
        if (t->owed[sig - 1] < 255)
            __atomic_add_fetch(&t->owed[sig - 1], 1, __ATOMIC_SEQ_CST);
        return; /* see resend_owed() */
    }
    if (sig)
        take_raised(t, sig, &info);
    if (sig && (t->sigmask & watched & LX_SIGBIT(sig))) {
        enqueue(sig, &info);
        return;
    }
    if (sig && actions[sig].handler == LX_SIG_IGN && !(t->sigmask & LX_SIGBIT(sig)))
        return; /* ignored and not blocked: gone, interrupting nothing */
    if (in_runtime) {
        /* The runtime was interrupted: in a blocking call's window or on the
         * fast path. Either delivers pending signals after the call. */
        t->pinfo[sig - 1] = info;
        t->pending |= LX_SIGBIT(sig);
        if (t->futex_waiting)
            sem_post(t->futex_wait_sem ? t->futex_wait_sem : &t->futex_sem); /* close the window */
        else if (!(t->sigmask & LX_SIGBIT(sig)))
            kick(t);
    } else {
        deliver(t, uc, sig, &info);
    }
}

/* QNX 8.0 keeps the mask it restores after struct _sighandler_info, the
 * start of its signal frame, whose first member is the siginfo the handler
 * got. lx_signal_init() checks that this holds. */
#ifdef __QNX__
static sigset_t *frame_mask(const void *si)
{
    return (sigset_t *)((struct _sighandler_info *)(uintptr_t)si + 1);
}
#endif

/* Make the host install `set` when the running handler (t->host_si, uc)
 * returns. */
static void set_return_mask(struct lx_thread *t, void *uc, const sigset_t *set)
{
    ((ucontext_t *)uc)->uc_sigmask = *set;
#ifdef __QNX__
    *frame_mask(t->host_si) = *set;
#endif
}

/* Add `hs` to the mask installed when the running handler returns. */
static void block_on_return(const void *si, void *uc, int hs)
{
    sigaddset(&((ucontext_t *)uc)->uc_sigmask, hs);
#ifdef __QNX__
    sigaddset(frame_mask(si), hs);
#else
    (void)si;
#endif
}

void lx_signal_set_mask(struct lx_thread *t, void *uc, uint64_t mask)
{
    t->sigmask = mask & ~UNBLOCKABLE;
    if (uc) {
        sigset_t h;
        mask_to_host(t->sigmask, &h);
        set_return_mask(t, uc, &h);
    }
}

void lx_signal_temp_mask(struct lx_thread *t, uint64_t mask)
{
    t->saved_mask = t->sigmask;
    t->has_saved_mask = 1;
    lx_signal_set_mask(t, NULL, mask);
}

/* The fast path runs with the guest's mask already: no window to open.
 * (Calls that wait with a temporary mask are in LX_TRAP_ONLY.) */
static int on_fast_path(const struct lx_thread *t)
{
    return (uintptr_t)__builtin_frame_address(0) - (uintptr_t)t >= LX_SIGSTACK_SIZE - LX_FAST_STACK_SIZE;
}

/* Set the guest mask from inside a syscall, on either path. */
static void set_mask_now(struct lx_thread *t, uint64_t m)
{
    if (on_fast_path(t)) {
        /* No trapped context to return through: the host mask is the
         * guest's here, so change it now. A signal this unblocks is
         * recorded as pending and delivered as the fast path returns. */
        sigset_t h;
        t->sigmask = m & ~UNBLOCKABLE;
        mask_to_host(t->sigmask, &h);
        pthread_sigmask(SIG_SETMASK, &h, NULL);
    } else {
        lx_signal_set_mask(t, t->uc, m);
    }
}

void lx_signal_block_begin(struct lx_thread *t)
{
    if (on_fast_path(t))
        return;
    sigset_t h;
    mask_to_host(t->sigmask, &h);
    pthread_sigmask(SIG_SETMASK, &h, NULL);
}

int lx_signal_wait_mask(struct lx_thread *t, uint64_t mask)
{
    lx_signal_temp_mask(t, mask);
    lx_signal_block_begin(t); /* a waiting signal arrives here, as pending */
    return (t->pending & ~t->sigmask) != 0;
}

void lx_signal_block_end(void)
{
    if (!on_fast_path(lx_thread_self()))
        pthread_sigmask(SIG_SETMASK, &lx_runtime_mask, NULL);
}

int lx_signal_restart(struct lx_thread *t, long ret, int restartable)
{
    if (ret != -LX_EINTR)
        return 0;
    uint64_t p = t->pending & ~t->sigmask;
    if (!p) {
        /* No handler is due (a stop and continue, a signal queued for a
         * signalfd): Linux restarts any call then. The call sets its
         * temporary mask again, so drop this one. */
        if (t->has_saved_mask) {
            t->sigmask = t->saved_mask;
            t->has_saved_mask = 0;
        }
        return 1;
    }
    if (!restartable)
        return 0;
    int sig = __builtin_ctzll(p) + 1;
    return (actions[sig].flags & LX_SA_RESTART) != 0;
}

void lx_signal_deliver_pending(struct lx_thread *t, void *uc)
{
    uint64_t p;
    while ((p = t->pending & ~t->sigmask) != 0) {
        int sig = __builtin_ctzll(p) + 1;
        t->pending &= ~LX_SIGBIT(sig);
        deliver(t, uc, sig, &t->pinfo[sig - 1]);
        resend_owed(t, sig);
    }
    if (t->has_saved_mask) { /* rt_sigsuspend woke without a handler */
        t->has_saved_mask = 0;
        lx_signal_set_mask(t, uc, t->saved_mask);
    }
}

void lx_signal_fault(struct lx_thread *t, void *uc, int hs, const siginfo_t *si)
{
    int sig = lx_sig_from_host(hs);
    struct lx_siginfo info;
    info_from_host(&info, sig, si);
    /* As Linux forces a fault: blocked or ignored, it takes the default. */
    if (actions[sig].handler > LX_SIG_IGN && !(t->sigmask & LX_SIGBIT(sig))) {
        deliver(t, uc, sig, &info);
        return;
    }
    LXLOG(1, "guest fault: signal %d at pc %#lx, address %p", sig,
          (unsigned long)LX_UC_PC((ucontext_t *)uc), si ? si->si_addr : NULL);
    actions[sig].handler = LX_SIG_DFL;
    default_action(sig);
    _exit(128 + sig);
}

#ifdef __QNX__
static void probe_handler(int hs, siginfo_t *si, void *uc)
{
    sigaddset(frame_mask(si), SIGUSR2);
}

/* Does a handler still set the mask restored on return where
 * set_return_mask() writes it? One signal at startup. */
static void check_return_mask(void)
{
    struct sigaction sa, old;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = probe_handler;
    sa.sa_flags = SA_SIGINFO;
    sigfillset(&sa.sa_mask);
    sigset_t cur, probe, after;
    pthread_sigmask(SIG_SETMASK, NULL, &cur);
    probe = cur;
    sigdelset(&probe, SIGUSR1);
    sigdelset(&probe, SIGUSR2);
    sigaction(SIGUSR1, &sa, &old);
    pthread_sigmask(SIG_SETMASK, &probe, NULL);
    raise(SIGUSR1);
    pthread_sigmask(SIG_SETMASK, &cur, &after);
    sigaction(SIGUSR1, &old, NULL);
    if (sigismember(&after, SIGUSR2) != 1)
        lx_die("this QNX does not restore signal masks the way QSL expects (signal.c)");
}
#endif

void lx_signal_init(struct lx_thread *t)
{
#ifdef __QNX__
    check_return_mask();
#endif
    for (size_t i = 0; i < sizeof(sigmap) / sizeof(sigmap[0]); i++) {
        to_host[sigmap[i].lx] = sigmap[i].host;
        if (sigmap[i].host < HOST_NSIG)
            from_host[sigmap[i].host] = sigmap[i].lx;
    }
    int next = LX_SIGRTMIN;
    for (int k = 0; next <= LX_NSIG && SIGRTMIN + k <= SIGRTMAX; k++, next++) {
        to_host[next] = SIGRTMIN + k;
        if (SIGRTMIN + k < HOST_NSIG)
            from_host[SIGRTMIN + k] = next;
    }
#ifdef __QNX__
    /* QNX has 16 real-time signals, Linux 33. Its signals 33 to 40 have no
     * name but are ordinary user signals (below NSIG, 57): Linux's highest
     * go there, as programs count from SIGRTMAX down as well as from
     * SIGRTMIN up. */
    for (int h = SIGRTMIN - 1, s = LX_NSIG; h > SIGDOOM && s >= next; h--) {
        if (from_host[h] || h == CARRIER)
            continue; /* SIGSTKFLT's (above), the carrier's */
        to_host[s] = h;
        from_host[h] = s--;
    }
#endif

    sigfillset(&lx_runtime_mask);
    int sync[] = {SIGILL, SIGSEGV, SIGBUS, SIGFPE, SIGTRAP};
    for (size_t i = 0; i < sizeof(sync) / sizeof(sync[0]); i++)
        sigdelset(&lx_runtime_mask, sync[i]);

    long page = lx_pagesize();
    void *p = mmap(NULL, (size_t)page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (p == MAP_FAILED)
        lx_die("cannot map the signal return trampoline");
#if defined(__aarch64__)
    if (tramp_noexec_works(p, (size_t)page)) {
        memcpy(p, lx_sigreturn_linux, lx_sigreturn_linux_len);
        if (mprotect(p, (size_t)page, PROT_READ) < 0)
            lx_die("cannot protect the signal return trampoline");
        sigreturn_tramp = (uintptr_t)p;
        tramp_faults = 1;
    }
#endif
    if (!tramp_faults) {
        memcpy(p, lx_sigreturn_code, lx_sigreturn_code_len);
        if (mprotect(p, (size_t)page, PROT_READ | PROT_EXEC) < 0)
            lx_die("cannot protect the signal return trampoline");
        __builtin___clear_cache((char *)p, (char *)p + lx_sigreturn_code_len);
        sigreturn_tramp = (uintptr_t)p;
    }

    /* Those caught from the start (see apply_host), and what each was:
     * execve keeps ignored signals. One host call a signal (each is a
     * kernel call on QNX). */
    uint64_t asked = 0, inherited_ign = 0;
    for (int s = 1; s <= LX_NSIG; s++) {
        struct sigaction was;
        if (to_host[s] && (is_sync(to_host[s]) || s >= LX_SIGRTMIN || ((LX_CORE_SIGS | DFL_TERM_HOST_IGN) & LX_SIGBIT(s)))) {
            asked |= LX_SIGBIT(s);
            if (apply_host_old(s, &was) && was.sa_handler == SIG_IGN)
                inherited_ign |= LX_SIGBIT(s);
        }
    }
#ifdef CARRIER
    struct sigaction ca; /* always caught: what it brings is the guest's to act on */
    memset(&ca, 0, sizeof(ca));
    ca.sa_sigaction = on_async;
    ca.sa_flags = SA_SIGINFO | SA_ONSTACK;
    ca.sa_mask = lx_runtime_mask;
    sigaction(CARRIER, &ca, NULL);
#endif
    kick_init();

    /* Inherited state (execve keeps ignored signals and the mask). */
    for (int s = 1; s <= LX_NSIG; s++) {
        struct sigaction cur;
        if (!to_host[s])
            continue;
        if ((asked & LX_SIGBIT(s)) ? (inherited_ign & LX_SIGBIT(s)) != 0
                                   : sigaction(to_host[s], NULL, &cur) == 0 && cur.sa_handler == SIG_IGN) {
            actions[s].handler = LX_SIG_IGN;
            apply_host(s); /* kept while blocked: see ign_by_host */
        }
    }
    sigset_t cur, h;
    pthread_sigmask(SIG_SETMASK, NULL, &cur);
    for (int hs = 1; hs < HOST_NSIG; hs++)
        if (!from_host[hs] && !is_sync(hs) && sigismember(&cur, hs) == 1 && !is_carrier(hs))
            host_reserved[n_host_reserved++] = hs;
    t->sigmask = mask_from_host(&cur) & ~UNBLOCKABLE;
    mask_to_host(t->sigmask, &h); /* the guest starts with this; faults stay deliverable */
    pthread_sigmask(SIG_SETMASK, &h, NULL);
}

/* ---- syscalls ------------------------------------------------------------ */

long lx_sys_rt_sigaction(long *a)
{
    int sig = (int)a[0];
    if (sig < 1 || sig > LX_NSIG || a[3] != 8)
        return -LX_EINVAL;
    if (a[1] && (sig == LX_SIGKILL || sig == LX_SIGSTOP))
        return -LX_EINVAL;
    struct lx_sigaction old = actions[sig];
    if (a[1]) {
        actions[sig] = *(const struct lx_sigaction *)a[1];
        actions[sig].mask &= ~UNBLOCKABLE;
        apply_host(sig);
    }
    if (a[2])
        *(struct lx_sigaction *)a[2] = old;
    return 0;
}

long lx_sys_rt_sigprocmask(long *a)
{
    if (a[3] != 8)
        return -LX_EINVAL;
    struct lx_thread *t = lx_thread_self();
    uint64_t old = t->sigmask;
    if (a[1]) {
        uint64_t s = *(const uint64_t *)a[1], m;
        switch (a[0]) {
        case LX_SIG_BLOCK: m = old | s; break;
        case LX_SIG_UNBLOCK: m = old & ~s; break;
        case LX_SIG_SETMASK: m = s; break;
        default: return -LX_EINVAL;
        }
        set_mask_now(t, m);
    }
    if (a[2])
        *(uint64_t *)a[2] = old;
    return 0;
}

long lx_sys_rt_sigpending(long *a)
{
    if (a[1] != 8)
        return -LX_EINVAL;
    sigset_t hp;
    sigpending(&hp);
    *(uint64_t *)a[0] = lx_thread_self()->pending | queued | mask_from_host(&hp);
    return 0;
}

long lx_sys_rt_sigsuspend(long *a)
{
    if (a[1] != 8)
        return -LX_EINVAL;
    struct lx_thread *t = lx_thread_self();
    lx_signal_temp_mask(t, *(const uint64_t *)a[0]);
    if (!(t->pending & ~t->sigmask)) {
        sigset_t h;
        mask_to_host(t->sigmask, &h);
        sigsuspend(&h); /* atomically opens the window and waits */
    }
    return -LX_EINTR;
}

/* A signal taken synchronously: one caught during a call, then one
 * queued for a signalfd. */
static int take(struct lx_thread *t, uint64_t set, struct lx_siginfo *out)
{
    uint64_t p = t->pending & set;
    if (p) {
        int sig = __builtin_ctzll(p) + 1;
        /* (signals arrive here unmasked: a handler may set another bit) */
        __atomic_fetch_and(&t->pending, ~LX_SIGBIT(sig), __ATOMIC_SEQ_CST);
        *out = t->pinfo[sig - 1];
        if (out->si_code == LX_SI_TIMER)
            lx_timer_taken(out);
        resend_owed(t, sig);
        return sig;
    }
    return lx_signal_take(set, out);
}

long lx_sys_rt_sigtimedwait(long *a)
{
    if (a[3] != 8)
        return -LX_EINVAL;
    struct lx_thread *t = lx_thread_self();
    uint64_t set = *(const uint64_t *)a[0] & ~UNBLOCKABLE;
    struct lx_siginfo info;
    int sig = take(t, set, &info);
    if (!sig) {
        /* Blocked signals in `set` wait in the host; a watched one or a
         * handled one interrupts the wait (the window is open). */
        sigset_t h;
        siginfo_t si;
        struct timespec ts, end, *tp = NULL;
        const struct lx_timespec *to = (const struct lx_timespec *)a[2];
        if (to) {
            ts.tv_sec = (time_t)to->tv_sec;
            ts.tv_nsec = (long)to->tv_nsec;
            tp = &ts;
            clock_gettime(CLOCK_MONOTONIC, &end);
            end.tv_sec += ts.tv_sec;
            end.tv_nsec += ts.tv_nsec;
            if (end.tv_nsec >= 1000000000L) {
                end.tv_sec++;
                end.tv_nsec -= 1000000000L;
            }
        }
        set_to_host(set, &h);
#ifdef CARRIER
        for (int s = LX_SIGRTMIN; s <= LX_NSIG; s++)
            if ((set & LX_SIGBIT(s)) && carried(s))
                sigaddset(&h, CARRIER);
#endif
        int hs, e;
        for (;;) {
            hs = sigtimedwait(&h, &si, tp);
            e = errno;
            /* An ignored signal the runtime caught and dropped (see
             * ign_by_host) interrupts nothing on Linux: wait on, for
             * what is left of the time. */
            if (hs >= 0 || e != EINTR || (t->pending & (set | ~t->sigmask)))
                break;
            if ((sig = take(t, set, &info)) != 0)
                goto got; /* queued for a signalfd meanwhile */
            if (tp) {
                struct timespec now;
                clock_gettime(CLOCK_MONOTONIC, &now);
                ts.tv_sec = end.tv_sec - now.tv_sec;
                ts.tv_nsec = end.tv_nsec - now.tv_nsec;
                if (ts.tv_nsec < 0) {
                    ts.tv_sec--;
                    ts.tv_nsec += 1000000000L;
                }
                if (ts.tv_sec < 0) {
                    e = EAGAIN;
                    break;
                }
            }
        }
#ifdef CARRIER
        if (hs == CARRIER) {
            sig = carry_take(&si, &info);
            if (sig && !(set & LX_SIGBIT(sig))) { /* not one asked for: it waits */
                t->pinfo[sig - 1] = info;
                t->pending |= LX_SIGBIT(sig);
                sig = 0;
            }
            if (sig) {
                take_raised(t, sig, &info);
                goto got;
            }
            if (!(sig = take(t, set, &info)))
                return -LX_EINTR;
            goto got;
        }
#endif
        if (hs > 0 && (sig = lx_sig_from_host(hs)) != 0) {
            info_from_host(&info, sig, &si);
            take_raised(t, sig, &info);
            if (info.si_code == LX_SI_TIMER)
                lx_timer_taken(&info);
        } else if (!(sig = take(t, set, &info)))
            return hs > 0 ? -LX_EINTR : lx_err(e);
    }
got:
    if (a[1])
        *(struct lx_siginfo *)a[1] = info;
    return sig;
}

/* ---- signalfd support --------------------------------------------------- */

static void watch_more(uint64_t m)
{
    for (int s = 1; s <= LX_NSIG; s++)
        if (!to_host[s] || is_sync(to_host[s]))
            m &= ~LX_SIGBIT(s);
    m &= ~(UNBLOCKABLE | watched);
    if (!m)
        return;
    watched |= m;
    for (int s = 1; s <= LX_NSIG; s++)
        if (m & LX_SIGBIT(s))
            apply_host(s);
    /* This thread now receives them; others as they next change masks. */
    struct lx_thread *t = lx_thread_self();
    set_mask_now(t, t->sigmask);
}

int lx_signal_watch(uint64_t mask, int wake_fd)
{
    for (int i = 0; i < MAX_WATCHERS; i++) {
        if (watchers[i].used)
            continue;
        if (watchers[i].fd > 0)
            lx_fd_close_internal(watchers[i].fd); /* long unwatched */
        watchers[i].fd = wake_fd;
        watchers[i].used = 1;
        lx_signal_watch_set(i, mask);
        return i;
    }
    return -1;
}

void lx_signal_watch_set(int slot, uint64_t mask)
{
    mask &= ~UNBLOCKABLE;
    watch_more(mask);
    __atomic_store_n(&watchers[slot].mask, mask, __ATOMIC_RELEASE);
}

void lx_signal_unwatch(int slot)
{
    __atomic_store_n(&watchers[slot].mask, 0, __ATOMIC_RELEASE);
    watchers[slot].used = 0;
}

int lx_signal_take(uint64_t mask, struct lx_siginfo *out)
{
    uint64_t q;
    while ((q = __atomic_load_n(&queued, __ATOMIC_ACQUIRE) & mask) != 0) {
        uint64_t bit = q & -q;
        if (__atomic_fetch_and(&queued, ~bit, __ATOMIC_SEQ_CST) & bit) {
            int sig = __builtin_ctzll(bit) + 1;
            *out = queued_info[sig - 1];
            if (out->si_code == LX_SI_TIMER)
                lx_timer_taken(out);
            return sig;
        }
    }
    return 0;
}

uint64_t lx_signal_queued(void)
{
    return __atomic_load_n(&queued, __ATOMIC_ACQUIRE);
}

void lx_signal_after_fork(uint64_t parents)
{
    /* Pending signals are not inherited: those queued for a signalfd, those
     * the runtime raised or caught for the forking thread. One that came to
     * the child since the fork stays: the runtime never blocks SIGSEGV,
     * SIGILL and the like, so kill() of a new child finds it here (LTP's
     * kill11 sends them at once). */
    struct lx_thread *t = lx_thread_self();
    queued = 0;
    memset(proc_raised.state, 0, sizeof(proc_raised.state));
    memset(t->raised.state, 0, sizeof(t->raised.state));
    memset((void *)t->owed, 0, sizeof(t->owed));
    t->pending &= ~parents;
}

long lx_sys_rt_sigreturn(long *a)
{
    (void)a;
    struct lx_thread *t = lx_thread_self();
    struct lx_cpu c;
    lx_cpu_from_uc(&c, t->uc);
    uint64_t mask = lx_sigframe_pop(&c);
    lx_cpu_to_uc(t->uc, &c);
    lx_signal_set_mask(t, t->uc, mask);
    t->uc_replaced = 1;
    return 0;
}

long lx_sys_sigaltstack(long *a)
{
    struct lx_thread *t = lx_thread_self();
    uintptr_t sp = (uintptr_t)LX_UC_SP((ucontext_t *)t->uc);
    int on = on_stack(&t->altstack, sp);
    struct lx_stack old = t->altstack;
    old.ss_flags = old.ss_size ? (on ? LX_SS_ONSTACK : 0) : LX_SS_DISABLE;
    if (a[0]) {
        struct lx_stack n = *(const struct lx_stack *)a[0];
        if (on)
            return -LX_EPERM;
        int mode = n.ss_flags & ~(int)0x80000000u; /* without SS_AUTODISARM */
        if (mode != 0 && mode != LX_SS_ONSTACK && mode != LX_SS_DISABLE)
            return -LX_EINVAL;
        if (mode == LX_SS_DISABLE) {
            memset(&t->altstack, 0, sizeof(t->altstack));
        } else {
            if (n.ss_size < LX_MINSIGSTKSZ)
                return -LX_ENOMEM;
            n.ss_flags = 0;
            t->altstack = n;
        }
    }
    if (a[1])
        *(struct lx_stack *)a[1] = old;
    return 0;
}

static long host_sig(long sig, int *hs)
{
    if (sig == 0) {
        *hs = 0;
        return 0;
    }
    *hs = lx_sig_to_host((int)sig);
    return *hs || carried((int)sig) ? 0 : -LX_EINVAL;
}

/* A traced thread that sends itself a signal with no handler: the tracer
 * sees it first (ptrace.c). */
static int traced_self(long sig)
{
    return __builtin_expect(lx_trace_on, 0) && sig > 0 && !lx_signal_caught((int)sig) &&
           lx_trace_self_signal(lx_thread_self(), (int)sig);
}

long lx_sys_kill(long *a)
{
    int hs;
    long e = host_sig(a[1], &hs);
    if (e)
        return e;
    if (a[0] == lx_getpid() && traced_self(a[1]))
        return 0;
    if ((int)a[0] > 0 && a[1] > 0 && a[0] != lx_getpid()) { /* one in the middle of an execve: busy.c */
        pid_t p = lx_pid_arg((int)a[0]);
        if (kill(p, 0) < 0)
            return lx_err(errno);
        if (lx_exec_owed_add(p, (int)a[1]))
            return 0;
    }
    if (!hs && a[1] && (int)a[0] != -1)
        LX_RET(carry_send(lx_pid_arg((int)a[0]), 0, (int)a[1], CARRY_KILL, 0));
    LX_RET(kill(lx_pid_arg((int)a[0]), hs));
}

/* Signals that came while this process ran execve (busy.c): sent to
 * itself now, as kill() would have; an ignored one is dropped. */
void lx_signal_owed(uint64_t sigs)
{
    for (int s = 1; s <= 63; s++)
        if ((sigs & (1ull << (s - 1))) && !(lx_signal_ignored(s) && !(lx_thread_self()->sigmask & LX_SIGBIT(s)))) {
            long b[6] = {lx_getpid(), s, 0, 0, 0, 0};
            lx_sys_kill(b);
        }
}

/* RLIMIT_SIGPENDING of 0: no room to queue a real-time signal, which Linux
 * then refuses to all but kill() (SI_USER). The limit is this process's;
 * one above 0 is not enforced, as the host keeps the queues. */
static int no_queue_room(long sig)
{
    return sig >= 32 && lx_rlimit_cur(LX_RLIMIT_SIGPENDING) == 0;
}

static long thread_kill(long tid, long sig)
{
    int hs;
    long e = host_sig(sig, &hs);
    if (e)
        return e;
    struct lx_thread *t = lx_thread_find((int)tid);
    if (!t)
        return -LX_ESRCH;
    if (!sig)
        return 0;
    if (no_queue_room(sig))
        return -LX_EAGAIN;
    if (t == lx_thread_self() && traced_self(sig))
        return 0;
    /* Raised with its info, which the host's pthread_kill would give as
     * SI_USER: tgkill's is SI_TKILL. */
    struct lx_siginfo info;
    memset(&info, 0, sizeof(info));
    info.si_signo = (int)sig;
    info.si_code = LX_SI_TKILL;
    info.u.kill.pid = lx_getpid();
    info.u.kill.uid = (uint32_t)getuid();
    if (lx_signal_raise(t, (int)sig, &info))
        return 0;
    /* A standard signal already pending is one; a real-time one with no
     * room left to queue it is refused. */
    (void)hs;
    return sig >= LX_SIGRTMIN ? -LX_EAGAIN : 0;
}

long lx_sys_tkill(long *a) { return (int)a[0] <= 0 ? -LX_EINVAL : thread_kill(a[0], a[1]); }

/* rt_sigqueueinfo / rt_tgsigqueueinfo: the guest's own siginfo. To this
 * process it is raised as given; to another, the host's sigqueue carries
 * the value. As on Linux, only the process itself may claim kernel codes
 * (si_code >= 0) or SI_TKILL. */
static long queue_info(long tgid, long tid, long sig, const struct lx_siginfo *u)
{
    struct lx_siginfo info = *u;
    int hs;
    long e = host_sig(sig, &hs);
    if (e)
        return e;
    if (tid < 0 && tgid != lx_getpid() && lx_thread_find((int)tgid))
        tgid = lx_getpid(); /* one of this process's threads names the process */
    if ((info.si_code >= 0 || info.si_code == LX_SI_TKILL) && tgid != lx_getpid())
        return -LX_EPERM;
    info.si_signo = (int32_t)sig;
    if (tgid != lx_getpid()) {
        if (tid >= 0)
            return -LX_ESRCH; /* another process's thread: not reachable from here */
        if (!sig)
            LX_RET(kill(lx_pid_in(tgid), 0));
        if (!hs)
            LX_RET(carry_send(lx_pid_in(tgid), 0, (int)sig, CARRY_QUEUE, info.u.rt.value));
        union sigval v = {.sival_ptr = (void *)(uintptr_t)info.u.rt.value};
        LX_RET(sigqueue(lx_pid_in(tgid), hs, v));
    }
    struct lx_thread *t = NULL;
    if (tid >= 0 && !(t = lx_thread_find((int)tid)))
        return -LX_ESRCH;
    /* Ignored and not blocked: gone (a blocked one waits, as Linux keeps it). */
    if (info.si_code != 0 && no_queue_room(sig))
        return -LX_EAGAIN;
    uint64_t blocked = (t ? t->sigmask : lx_thread_self()->sigmask) & LX_SIGBIT(sig);
    if (sig && (!lx_signal_ignored((int)sig) || blocked))
        return lx_signal_raise(t, (int)sig, &info) ? 0 : -LX_EAGAIN;
    return 0;
}

long lx_sys_rt_sigqueueinfo(long *a)
{
    return queue_info(a[0], -1, a[1], (const struct lx_siginfo *)a[2]);
}

long lx_sys_rt_tgsigqueueinfo(long *a)
{
    if (a[0] <= 0 || a[1] <= 0)
        return -LX_EINVAL;
    return queue_info(a[0], a[1], a[2], (const struct lx_siginfo *)a[3]);
}

long lx_sys_tgkill(long *a)
{
    if ((int)a[0] <= 0 || (int)a[1] <= 0)
        return -LX_EINVAL;
    if (a[0] != lx_getpid())
        return -LX_ESRCH;
    return thread_kill(a[1], a[2]);
}
