/* Slow path: a rewritten syscall instruction raises SIGILL, and this handler
 * turns it into a call to lx_dispatch(). The handler runs on the thread's
 * signal stack with async signals blocked (signal.c explains the model).
 *
 * The thread pointer register always holds the runtime's value (qsl.h,
 * struct lx_tls), so the handler may use libc from its first instruction.
 */
#define _GNU_SOURCE /* REG_* register indices on Linux hosts */
#include "qsl.h"

#include <string.h>
#include <ucontext.h>
#include <unistd.h>

/* The guest's syscall at a trap (or at the signal return trampoline,
 * signal.c): its number and arguments are in the guest's registers. */
void lx_trap_call(struct lx_thread *t, void *ctx)
{
    ucontext_t *uc = ctx;
    t->uc = uc;
    t->uc_replaced = 0;
    long nr = (long)LX_UC_NR(uc), a[6];
    LX_UC_GET_ARGS(uc, a);
    long r = __builtin_expect(lx_trace_on, 0) ? lx_trace_call(t, uc, nr, a) : lx_dispatch(nr, a);
    /* A restarted call leaves pc on the trap and x0 untouched. */
    if (!t->uc_replaced && !lx_signal_restart(t, r, lx_syscall_restartable(nr))) {
        LX_UC_RET(uc) = r;
        LX_UC_PC(uc) += LX_TRAP_LEN;
        /* Out of a stub, back to the guest's code: a signal that the call
         * unblocked arrives as the handler returns, and its frame should
         * show the guest's pc, not the stub's. */
        lx_cpu_skip_branch(uc);
    }
    if (t->pending || t->has_saved_mask)
        lx_signal_deliver_pending(t, uc);
}

static void on_sigill(int sig, siginfo_t *si, void *ctx)
{
    ucontext_t *uc = ctx;
    struct lx_thread *t = lx_thread_self();
    const void *pc = (const void *)(uintptr_t)LX_UC_PC(uc);
    if (si && si->si_code <= 0) { /* sent, not raised by an instruction */
        lx_signal_sent_sigill(si, ctx);
        return;
    }
    t->host_si = si;
    if (lx_is_trap(pc)) {
        lx_trap_call(t, uc);
    } else if (lx_is_resume(pc)) {
        /* Thread start (thread.c): load the guest's registers and mask. */
        lx_cpu_to_uc(uc, &t->start);
        lx_signal_set_mask(t, uc, t->sigmask);
        lx_tls.guest_tp = t->start_tp;
        if (__builtin_expect(lx_trace_on, 0))
            lx_trace_thread_start(t, uc); /* a followed thread's first stop */
    } else if (lx_is_tp_trap(pc)) {
        lx_cpu_tp_trap(uc, lx_tls.guest_tp);
    } else if (lx_is_deliver(pc)) {
        /* The fast path finished a call while signals were pending: go on
         * where it would have returned to, through their handlers. */
        lx_cpu_deliver_resume(uc);
        lx_signal_deliver_pending(t, uc);
    } else if ((uintptr_t)LX_UC_SP(uc) - (uintptr_t)t < LX_SIGSTACK_SIZE) {
        lx_die("illegal instruction inside the runtime at %p", pc);
    } else {
        lx_signal_fault(t, uc, sig, si);
    }
}

void lx_trap_install(void)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = on_sigill;
    /* SA_ONSTACK: the guest's sp may be anything. SA_NODEFER: SIGILL stays
     * deliverable inside the handler, so a runtime bug is reported rather
     * than silently killing the process. */
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_NODEFER;
    sa.sa_mask = lx_runtime_mask;
    if (sigaction(SIGILL, &sa, NULL) < 0)
        lx_die("sigaction(SIGILL) failed");
}
