/* Fast path: the C side of lx_fast_entry (fast_aarch64.S).
 *
 * A patched site branches to its stub, the stub calls lx_fast_entry, and
 * lx_fast_entry finds the calling thread's context through the runtime's
 * TLS (lx_tls.self), saves the guest registers on the thread's fast stack
 * and calls lx_fast_dispatch() below. Only calls marked in lx_fast_ok come
 * here: all but those in LX_TRAP_ONLY, which need the trapped context.
 *
 * Signals: the fast path runs with the guest's signal mask, not the
 * runtime mask (changing masks would cost two host calls), so a blocking
 * call needs no window. A signal that arrives meanwhile finds the stack
 * pointer inside the thread's block, so on_async() records it as pending
 * (and a blocking host call returns EINTR); lx_fast_entry checks for
 * pending signals after switching back to the guest stack and, if there
 * are any, executes the deliver trap (trap.c). After that switch the guest
 * state is complete again and a new signal can be delivered directly.
 *
 * An interrupted call that must be restarted (SA_RESTART, or no handler
 * ran) is not run again here: lx_fast_entry returns to the stub's trap
 * instruction with the arguments intact, after the handlers, and the slow
 * path runs it.
 */
#include "qsl.h"

#include <stddef.h>
#include <string.h>

unsigned char lx_fast_ok[LX_NR_MAX];
long lx_fast_tls_self;

/* Registers lx_fast_entry saves (x15-x17 stay on the guest stack). */
struct lx_fast_frame {
    uint64_t x[14];             /* x0-x13 */
    uint64_t x14, x18, x29, x30;
    uint64_t sp, nzcv, fpsr, pad;
    unsigned char q[32][16];
};
/* Returned to lx_fast_entry: restart the call through the trap. */
#define FAST_RESTART (-512)

/* fast_aarch64.S repeats these numbers (FRAME, F_*, BLOCK_SIZE, NR_MAX_LOG2,
 * FAST_RESTART): a change here that it does not follow fails to build. */
_Static_assert(sizeof(struct lx_fast_frame) == 688, "fast_aarch64.S: FRAME");
_Static_assert(offsetof(struct lx_fast_frame, x14) == 112, "fast_aarch64.S: F_X14");
_Static_assert(offsetof(struct lx_fast_frame, x29) == 128, "fast_aarch64.S: F_X29");
_Static_assert(offsetof(struct lx_fast_frame, sp) == 144, "fast_aarch64.S: F_SP");
_Static_assert(offsetof(struct lx_fast_frame, fpsr) == 160, "fast_aarch64.S: F_FPSR");
_Static_assert(offsetof(struct lx_fast_frame, q) == 176, "fast_aarch64.S: F_Q");
_Static_assert(LX_SIGSTACK_SIZE == 0x80000, "fast_aarch64.S: BLOCK_SIZE");
_Static_assert(LX_NR_MAX == 1 << 9, "fast_aarch64.S: NR_MAX_LOG2");
_Static_assert(FAST_RESTART == -512, "fast_aarch64.S: FAST_RESTART");

__attribute__((visibility("hidden"), used)) long lx_fast_dispatch(struct lx_fast_frame *f)
{
    long a[6], nr = (long)f->x[8];
    memcpy(a, f->x, sizeof(a));
    /* A thread that unmaps its own stack (always_traps in patch.c): the stub
     * needs it on the way back, the trap does not. */
    if (nr == LX_NR_munmap && f->sp - f->x[0] < f->x[1] + 4095)
        return FAST_RESTART;
    long r = lx_dispatch(nr, a);
    if (r == -LX_EINTR && lx_signal_restart(lx_thread_self(), r, lx_syscall_restartable(nr)))
        return FAST_RESTART;
    return r;
}
