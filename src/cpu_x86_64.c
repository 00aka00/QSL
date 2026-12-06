/* x86_64 CPU state. Trapping is not implemented on x86_64 (patch.c),
 * so these are never reached; they keep the x86_64 host build (loader
 * self-tests in native mode) linking. */
#if defined(__x86_64__)
#include "qsl.h"

#define NOT_YET() lx_die("%s: not implemented on x86_64 yet", __func__)

void lx_cpu_from_uc(struct lx_cpu *c, const void *uc) { (void)c; (void)uc; NOT_YET(); }
void lx_cpu_to_uc(void *uc, const struct lx_cpu *c) { (void)c; (void)uc; NOT_YET(); }
uintptr_t lx_cpu_get_sp(const struct lx_cpu *c) { (void)c; NOT_YET(); }
void lx_cpu_set_sp(struct lx_cpu *c, uintptr_t sp) { (void)c; (void)sp; NOT_YET(); }
void lx_cpu_after_syscall(struct lx_cpu *c, long ret) { (void)c; (void)ret; NOT_YET(); }

void lx_sigframe_push(struct lx_cpu *c, uintptr_t sp, int sig, const struct lx_siginfo *si,
                      uint64_t old_mask, const struct lx_stack *ss,
                      uintptr_t handler, uintptr_t restorer)
{
    (void)c; (void)sp; (void)sig; (void)si; (void)old_mask; (void)ss; (void)handler; (void)restorer;
    NOT_YET();
}

uint64_t lx_sigframe_pop(struct lx_cpu *c) { (void)c; NOT_YET(); }

const unsigned char lx_sigreturn_code[] = {0x0f, 0x0b}; /* ud2: never reached */
const size_t lx_sigreturn_code_len = sizeof(lx_sigreturn_code);

void lx_cpu_resume_trap(void) { NOT_YET(); }

#endif
