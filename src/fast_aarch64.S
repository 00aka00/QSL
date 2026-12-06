/* aarch64 fast path entry (see fast.c and patch.c).
 *
 * Every patched site (svc #0 at P) is rewritten to b S, where S is its stub:
 *
 *   S+0   stp  x16, x30, [sp, #-16]!
 *   S+4   bl   <veneer to lx_fast_entry>
 *   S+8   ldp  x16, x30, [sp], #16      lx_fast_entry returns here: done
 *   S+12  b    P+4
 *   S+16  ldp  x16, x30, [sp], #16      ... or here (x30 + 8): trap
 *   S+20  udf  #0x4c58
 *   S+24  b    P+4
 *
 * On entry x30 is S+8 and x16 is free. As the kernel does, we preserve
 * every register except x0, including NZCV, FPSR and all of q0-q31 (the C
 * ABI keeps only the low halves of v8-v15). The guest stack holds x16/x30
 * and x17/x15, 32 bytes below the guest's sp, which a signal frame cannot
 * overwrite.
 */
#if defined(__aarch64__)

#define T_SIGMASK   0           /* struct lx_thread, checked in qsl.h */
#define T_PENDING   8
#define BLOCK_SIZE  0x80000     /* LX_SIGSTACK_SIZE */
#define FRAME       688         /* struct lx_fast_frame, checked in fast.c */
#define F_X14       112
#define F_X29       128
#define F_SP        144
#define F_FPSR      160
#define F_Q         176
#define NR_MAX_LOG2 9           /* LX_NR_MAX == 512 */
#define FAST_RESTART 512        /* lx_fast_dispatch returned -512 */

    .text
    .p2align 4
    .globl lx_fast_entry
    .hidden lx_fast_entry
    .type lx_fast_entry, %function
lx_fast_entry:
    stp     x17, x15, [sp, #-16]!

    /* Is this call one for the fast path? The thread's context is in the
     * runtime's TLS (lx_tls.self); the thread pointer is always ours. No
     * instruction here may change the flags. */
    lsr     x17, x8, #NR_MAX_LOG2
    cbnz    x17, 9f
    adrp    x17, lx_fast_ok
    add     x17, x17, :lo12:lx_fast_ok
    ldrb    w17, [x17, x8]
    cbz     w17, 9f
    adrp    x17, lx_fast_tls_self
    ldr     x17, [x17, :lo12:lx_fast_tls_self]
    mrs     x16, tpidr_el0
    ldr     x15, [x16, x17]
    cbz     x15, 9f

    /* x15 = thread. Save the guest registers at the top of its block, on
     * the runtime's stack from the first store: a signal then finds sp
     * inside the thread block and is recorded as pending (on_async), so no
     * guest handler can run, and make a call that reuses this frame, while
     * the frame is half written. */
    add     x17, x15, #(BLOCK_SIZE >> 12), lsl #12
    sub     x17, x17, #FRAME
    mov     x16, sp                         /* the guest's sp, saved below */
    mov     sp, x17
    stp     x0, x1, [x17, #0]
    stp     x2, x3, [x17, #16]
    stp     x4, x5, [x17, #32]
    stp     x6, x7, [x17, #48]
    stp     x8, x9, [x17, #64]
    stp     x10, x11, [x17, #80]
    stp     x12, x13, [x17, #96]
    stp     x14, x18, [x17, #F_X14]
    stp     x29, x30, [x17, #F_X29]
    mrs     x0, nzcv
    stp     x16, x0, [x17, #F_SP]
    mrs     x0, fpsr
    str     x0, [x17, #F_FPSR]
    stp     q0, q1, [x17, #F_Q + 0]
    stp     q2, q3, [x17, #F_Q + 32]
    stp     q4, q5, [x17, #F_Q + 64]
    stp     q6, q7, [x17, #F_Q + 96]
    stp     q8, q9, [x17, #F_Q + 128]
    stp     q10, q11, [x17, #F_Q + 160]
    stp     q12, q13, [x17, #F_Q + 192]
    stp     q14, q15, [x17, #F_Q + 224]
    stp     q16, q17, [x17, #F_Q + 256]
    stp     q18, q19, [x17, #F_Q + 288]
    stp     q20, q21, [x17, #F_Q + 320]
    stp     q22, q23, [x17, #F_Q + 352]
    stp     q24, q25, [x17, #F_Q + 384]
    stp     q26, q27, [x17, #F_Q + 416]
    stp     q28, q29, [x17, #F_Q + 448]
    stp     q30, q31, [x17, #F_Q + 480]

    /* Into the runtime. */
    mov     x0, sp
    bl      lx_fast_dispatch                /* x0 = result */
    mov     x17, sp

    /* Restart through the trap: the original x0, and return to S+16. The
     * flags are free here; they are restored from the frame below. */
    cmn     x0, #FAST_RESTART
    b.ne    1f
    ldr     x0, [x17, #0]
    ldr     x16, [x17, #F_X29 + 8]
    add     x16, x16, #8
    str     x16, [x17, #F_X29 + 8]
1:
    /* Back out. From the moment sp is the guest's, the state a signal sees
     * is a guest state. */
    and     x16, x17, #~(BLOCK_SIZE - 1)    /* thread */
    ldp     q0, q1, [x17, #F_Q + 0]
    ldp     q2, q3, [x17, #F_Q + 32]
    ldp     q4, q5, [x17, #F_Q + 64]
    ldp     q6, q7, [x17, #F_Q + 96]
    ldp     q8, q9, [x17, #F_Q + 128]
    ldp     q10, q11, [x17, #F_Q + 160]
    ldp     q12, q13, [x17, #F_Q + 192]
    ldp     q14, q15, [x17, #F_Q + 224]
    ldp     q16, q17, [x17, #F_Q + 256]
    ldp     q18, q19, [x17, #F_Q + 288]
    ldp     q20, q21, [x17, #F_Q + 320]
    ldp     q22, q23, [x17, #F_Q + 352]
    ldp     q24, q25, [x17, #F_Q + 384]
    ldp     q26, q27, [x17, #F_Q + 416]
    ldp     q28, q29, [x17, #F_Q + 448]
    ldp     q30, q31, [x17, #F_Q + 480]
    ldr     x1, [x17, #8]
    ldp     x2, x3, [x17, #16]
    ldp     x4, x5, [x17, #32]
    ldp     x6, x7, [x17, #48]
    ldp     x8, x9, [x17, #64]
    ldp     x10, x11, [x17, #80]
    ldp     x12, x13, [x17, #96]
    ldp     x14, x18, [x17, #F_X14]
    ldp     x29, x30, [x17, #F_X29]
    ldr     x15, [x17, #F_FPSR]
    msr     fpsr, x15
    ldp     x15, x17, [x17, #F_SP]          /* x15 = guest sp, x17 = nzcv */
    msr     nzcv, x17
    mov     sp, x15

    /* Signals caught while in the runtime, and not blocked now? */
    ldr     x15, [x16, #T_PENDING]
    ldr     x17, [x16, #T_SIGMASK]
    bic     x15, x15, x17
    cbnz    x15, 8f
    ldp     x17, x15, [sp], #16
    ret
8:  ldp     x17, x15, [sp], #16
    .inst   0x4c5a                          /* deliver trap: resumes at x30 */

9:  ldp     x17, x15, [sp], #16             /* not for us: take the trap */
    add     x30, x30, #8
    ret
    .size lx_fast_entry, . - lx_fast_entry

#endif

#if defined(__linux__)
    .section .note.GNU-stack, "", %progbits
#endif
