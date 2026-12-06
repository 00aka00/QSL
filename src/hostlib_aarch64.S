/* Stubs for the functions of hostlib.h: see hostlib.c. A stub passes its
 * arguments on untouched, however many there are. */
#if defined(__QNX__) && defined(__aarch64__)
    .text

enter:                              /* w17: which function */
    adrp x16, lx_hostlib_fn
    add x16, x16, :lo12:lx_hostlib_fn
    ldr x16, [x16, w17, uxtw #3]
    cbz x16, 1f
    br x16
1:  stp x29, x30, [sp, #-96]!       /* first use: keep the arguments, look it up */
    mov x29, sp
    stp x0, x1, [sp, #16]
    stp x2, x3, [sp, #32]
    stp x4, x5, [sp, #48]
    stp x6, x7, [sp, #64]
    str x8, [sp, #80]
    mov w0, w17
    bl lx_hostlib_find
    mov x16, x0
    ldp x0, x1, [sp, #16]
    ldp x2, x3, [sp, #32]
    ldp x4, x5, [sp, #48]
    ldp x6, x7, [sp, #64]
    ldr x8, [sp, #80]
    ldp x29, x30, [sp], #96
    br x16

    .set index, 0
    .macro STUB fn
    .globl \fn
    .type \fn, %function
\fn:
    mov w17, #index
    b enter
    .size \fn, . - \fn
    .set index, index + 1
    .endm
#define F(fn) STUB fn
#include "hostlib.h"
#undef F
#endif
#if defined(__linux__)
    .section .note.GNU-stack, "", %progbits
#endif
