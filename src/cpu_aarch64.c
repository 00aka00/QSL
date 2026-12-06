/* aarch64 CPU state: host ucontext_t <-> struct lx_cpu, and Linux signal
 * frames (arch/arm64/include/uapi/asm/{sigcontext,ucontext}.h). */
#if defined(__aarch64__)
#define _GNU_SOURCE
#include "qsl.h"

#include <string.h>
#include <ucontext.h>

/* ---- host context access ---------------------------------------------- */

#if LX_HOST_QNX
/* <aarch64/context.h>: gpr[31] is sp and fpu.reg[] holds the 128-bit
 * vector registers, copied whole below. */
_Static_assert(sizeof(((ucontext_t *)0)->uc_mcontext.fpu.reg) == sizeof(((struct lx_cpu *)0)->v),
               "QNX's vector register save area is not 32 x 128 bits");
#define UC_X(uc, i) ((uc)->uc_mcontext.cpu.gpr[(i)])
#define UC_SP(uc) ((uc)->uc_mcontext.cpu.gpr[31])
#define UC_PC(uc) ((uc)->uc_mcontext.cpu.elr)
#define UC_PSTATE(uc) ((uc)->uc_mcontext.cpu.pstate)

static void fp_get(const ucontext_t *uc, struct lx_cpu *c)
{
    memcpy(c->v, &uc->uc_mcontext.fpu.reg, sizeof(c->v));
    c->fpsr = uc->uc_mcontext.fpu.fpsr;
    c->fpcr = uc->uc_mcontext.fpu.fpcr;
}

static void fp_set(ucontext_t *uc, const struct lx_cpu *c)
{
    memcpy(&uc->uc_mcontext.fpu.reg, c->v, sizeof(c->v));
    uc->uc_mcontext.fpu.fpsr = c->fpsr;
    uc->uc_mcontext.fpu.fpcr = c->fpcr;
}
#else /* Linux host: FP/SIMD state is a record in __reserved */
#define UC_X(uc, i) ((uc)->uc_mcontext.regs[(i)])
#define UC_SP(uc) ((uc)->uc_mcontext.sp)
#define UC_PC(uc) ((uc)->uc_mcontext.pc)
#define UC_PSTATE(uc) ((uc)->uc_mcontext.pstate)
#endif

/* The Linux FP/SIMD record, used in host contexts on Linux and in the
 * frames QSL builds for the guest. */
#define LX_FPSIMD_MAGIC 0x46508001u
#define LX_SVE_MAGIC 0x53564501u
struct fpsimd_rec {
    uint32_t magic, size;
    uint32_t fpsr, fpcr;
    __uint128_t vregs[32];
};

static void *find_rec(unsigned char *reserved, size_t len, uint32_t magic)
{
    for (size_t off = 0; off + 8 <= len;) {
        struct fpsimd_rec *r = (struct fpsimd_rec *)(reserved + off);
        if (r->magic == magic)
            return r;
        if (r->magic == 0 || r->size == 0)
            break;
        off += r->size;
    }
    return NULL;
}

#if !LX_HOST_QNX
static void fp_get(const ucontext_t *uc, struct lx_cpu *c)
{
    struct fpsimd_rec *r = find_rec((unsigned char *)uc->uc_mcontext.__reserved,
                                    sizeof(uc->uc_mcontext.__reserved), LX_FPSIMD_MAGIC);
    if (r) {
        memcpy(c->v, r->vregs, sizeof(c->v));
        c->fpsr = r->fpsr;
        c->fpcr = r->fpcr;
    }
}

static void fp_set(ucontext_t *uc, const struct lx_cpu *c)
{
    struct fpsimd_rec *r = find_rec((unsigned char *)uc->uc_mcontext.__reserved,
                                    sizeof(uc->uc_mcontext.__reserved), LX_FPSIMD_MAGIC);
    if (r) {
        memcpy(r->vregs, c->v, sizeof(c->v));
        r->fpsr = c->fpsr;
        r->fpcr = c->fpcr;
    }
    /* With SVE the same registers are also in its record, and that copy is the one restored. */
    struct sve_rec {
        uint32_t magic, size;
        uint16_t vl, flags, pad[2];
    } *z = find_rec((unsigned char *)uc->uc_mcontext.__reserved, sizeof(uc->uc_mcontext.__reserved), LX_SVE_MAGIC);
    if (z && z->size >= sizeof(*z) + 32u * z->vl)
        for (size_t i = 0; i < 32; i++)
            memcpy((unsigned char *)(z + 1) + i * z->vl, &c->v[i], 16);
}
#endif

void lx_cpu_from_uc(struct lx_cpu *c, const void *ucv)
{
    const ucontext_t *uc = ucv;
    for (int i = 0; i < 31; i++)
        c->x[i] = UC_X(uc, i);
    c->sp = UC_SP(uc);
    c->pc = UC_PC(uc);
    c->pstate = UC_PSTATE(uc);
    fp_get(uc, c);
}

void lx_cpu_to_uc(void *ucv, const struct lx_cpu *c)
{
    ucontext_t *uc = ucv;
    for (int i = 0; i < 31; i++)
        UC_X(uc, i) = c->x[i];
    UC_SP(uc) = c->sp;
    UC_PC(uc) = c->pc;
    /* Only the condition flags are the guest's to change. */
    UC_PSTATE(uc) = (UC_PSTATE(uc) & ~0xf0000000ull) | (c->pstate & 0xf0000000ull);
    fp_set(uc, c);
}

uintptr_t lx_cpu_get_sp(const struct lx_cpu *c) { return c->sp; }
void lx_cpu_set_sp(struct lx_cpu *c, uintptr_t sp) { c->sp = sp; }

void lx_cpu_after_syscall(struct lx_cpu *c, long ret)
{
    c->x[0] = (uint64_t)ret;
    c->pc += LX_TRAP_LEN;
}

/* ---- Linux signal frames ------------------------------------------------ */

struct lx_sigcontext {
    uint64_t fault_address;
    uint64_t regs[31];
    uint64_t sp, pc, pstate;
    unsigned char reserved[4096] __attribute__((aligned(16)));
};

struct lx_ucontext {
    uint64_t uc_flags;
    uint64_t uc_link;
    struct lx_stack uc_stack;
    uint64_t uc_sigmask;
    unsigned char unused[1024 / 8 - 8];
    struct lx_sigcontext uc_mcontext;
};

struct lx_rt_sigframe {
    struct lx_siginfo info;
    struct lx_ucontext uc;
};

void lx_sigframe_push(struct lx_cpu *c, uintptr_t sp, int sig, const struct lx_siginfo *si,
                      uint64_t old_mask, const struct lx_stack *ss,
                      uintptr_t handler, uintptr_t restorer)
{
    sp = (sp - sizeof(struct lx_rt_sigframe)) & ~(uintptr_t)15;
    struct lx_rt_sigframe *f = (struct lx_rt_sigframe *)sp;
    memset(f, 0, offsetof(struct lx_rt_sigframe, uc.uc_mcontext.reserved));

    f->info = *si;
    f->uc.uc_stack = *ss;
    f->uc.uc_sigmask = old_mask;
    struct lx_sigcontext *sc = &f->uc.uc_mcontext;
    if (sig == LX_SIGSEGV || sig == LX_SIGBUS || sig == LX_SIGILL || sig == LX_SIGFPE)
        sc->fault_address = si->u.fault.addr;
    memcpy(sc->regs, c->x, sizeof(sc->regs));
    sc->sp = c->sp;
    sc->pc = c->pc;
    sc->pstate = c->pstate;

    struct fpsimd_rec *fp = (struct fpsimd_rec *)sc->reserved;
    fp->magic = LX_FPSIMD_MAGIC;
    fp->size = sizeof(*fp);
    fp->fpsr = c->fpsr;
    fp->fpcr = c->fpcr;
    memcpy(fp->vregs, c->v, sizeof(fp->vregs));
    memset(sc->reserved + sizeof(*fp), 0, 8); /* terminator record */

    c->x[0] = (uint64_t)sig;
    c->x[1] = (uint64_t)(uintptr_t)&f->info;
    c->x[2] = (uint64_t)(uintptr_t)&f->uc;
    c->x[29] = 0;
    c->x[30] = restorer;
    c->sp = sp;
    c->pc = handler;
}

uint64_t lx_sigframe_pop(struct lx_cpu *c)
{
    struct lx_rt_sigframe *f = (struct lx_rt_sigframe *)(uintptr_t)c->sp;
    struct lx_sigcontext *sc = &f->uc.uc_mcontext;
    memcpy(c->x, sc->regs, sizeof(c->x));
    c->sp = sc->sp;
    c->pc = sc->pc;
    c->pstate = sc->pstate;
    struct fpsimd_rec *fp = find_rec(sc->reserved, sizeof(sc->reserved), LX_FPSIMD_MAGIC);
    if (fp) {
        c->fpsr = fp->fpsr;
        c->fpcr = fp->fpcr;
        memcpy(c->v, fp->vregs, sizeof(c->v));
    }
    return f->uc.uc_sigmask;
}

/* Default signal return trampoline: mov x8, #rt_sigreturn; trap. */
#define SIGRETURN_MOV (0xd2800008u | ((uint32_t)LX_NR_rt_sigreturn << 5))
#define LE32(v) (v) & 0xff, ((v) >> 8) & 0xff, ((v) >> 16) & 0xff, ((v) >> 24) & 0xff
const unsigned char lx_sigreturn_code[] = {LE32(SIGRETURN_MOV), LE32(LX_INSN_TRAP)};
const size_t lx_sigreturn_code_len = sizeof(lx_sigreturn_code);
/* Linux's own (the vDSO's __kernel_rt_sigreturn), which unwinders (libgcc,
 * libunwind) look for to recognise a signal frame. Kept in a page that is
 * not executable: running it faults, and signal.c returns from there. */
const unsigned char lx_sigreturn_linux[] = {LE32(SIGRETURN_MOV), LE32(0xd4000001u) /* svc #0 */};
const size_t lx_sigreturn_linux_len = sizeof(lx_sigreturn_linux);

void lx_cpu_resume_trap(void) { __asm__ volatile(".inst %c0" ::"i"(LX_INSN_RESUME)); }

/* At the deliver trap the fast path has returned into a site's stub (x30 =
 * S+8, fast_aarch64.S), with the guest's x16 and x30 still on its stack.
 * Finish the stub here (ldp x16, x30, [sp], #16; b P+4), so that the
 * signal frame holds the guest's own state at P+4, the instruction after
 * its svc: what a handler, a profiler or an unwinder expects to see. */
void lx_cpu_deliver_resume(void *ctx)
{
    ucontext_t *uc = ctx;
    const uint32_t *s8 = (const uint32_t *)(uintptr_t)LX_UC_ARG(uc, 30);
    if (s8[0] == 0xa8c17bf0u /* ldp x16, x30, [sp], #16 */ && (s8[1] & 0xfc000000u) == 0x14000000u /* b */) {
        const uint64_t *sp = (const uint64_t *)(uintptr_t)LX_UC_SP(uc);
        int64_t off = (int64_t)((uint64_t)s8[1] << 38) >> 36; /* imm26 * 4 */
        LX_UC_ARG(uc, 16) = sp[0];
        LX_UC_ARG(uc, 30) = sp[1];
        LX_UC_SP(uc) += 16;
        LX_UC_PC(uc) = (uintptr_t)(s8 + 1) + (uintptr_t)off;
    } else {
        LX_UC_PC(uc) = (uintptr_t)s8;
    }
}

void lx_cpu_skip_branch(void *ctx)
{
    ucontext_t *uc = ctx;
    const uint32_t *pc = (const uint32_t *)(uintptr_t)LX_UC_PC(uc);
    if ((pc[0] & 0xfc000000u) == 0x14000000u) /* b imm26 */
        LX_UC_PC(uc) = (uintptr_t)pc + (uintptr_t)((int64_t)((uint64_t)pc[0] << 38) >> 36);
}

#endif
