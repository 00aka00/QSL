/* Linux syscall number -> handler. */
#define _GNU_SOURCE /* REG_* register indices on Linux hosts */
#include "lx_sys.h"

#include <ucontext.h>

enum { BLOCKS = 1, NORESTART = 2, QUIET = 4, TRAP = 8, FDIO = 16, FDNEW = 32, REFUSED = 64, FSMOD = 128 };

/* Calls that may change a file and so make inotify events (sys_event.c
 * reads it to tell whether one may be on its way). */
#define LX_FS_CHANGES(X)                                                                   X(write) X(writev) X(pwrite64) X(pwritev) X(pwritev2) X(openat) X(open) X(close)       X(unlinkat) X(unlink) X(renameat) X(renameat2) X(rename) X(mkdirat) X(mkdir)           X(truncate) X(ftruncate) X(fchmod) X(fchmodat) X(fchmodat2) X(chmod) X(fchown)         X(fchownat) X(chown) X(lchown) X(utimensat) X(linkat) X(link) X(symlinkat)             X(symlink) X(mknodat) X(fallocate) X(setxattr) X(fsetxattr) X(lsetxattr)               X(removexattr) X(fremovexattr) X(lremovexattr) X(copy_file_range) X(sendfile) X(splice)
unsigned lx_fs_changes;

static struct {
    const char *name;
    long (*fn)(long *a);
    unsigned char flags;
} table[LX_NR_MAX];

/* Calls that do not exist on this architecture have LX_NR_x == -1. */
#define VALID(n) (LX_NR_##n >= 0 && LX_NR_##n < LX_NR_MAX)

void lx_dispatch_init(void)
{
#define REG(n)                                      \
    if (VALID(n)) {                                 \
        table[LX_NR_##n].name = #n;                 \
        table[LX_NR_##n].fn = lx_sys_##n;           \
    }
#define BLOCK(n) if (VALID(n)) table[LX_NR_##n].flags |= BLOCKS;
#define BLOCK_NR(n) if (VALID(n)) table[LX_NR_##n].flags |= BLOCKS | NORESTART;
#define QUIET_ENOSYS(n) if (VALID(n)) table[LX_NR_##n].flags |= QUIET;
#define REFUSE(n) if (VALID(n)) table[LX_NR_##n].flags |= REFUSED;
#define TRAP_ONLY(n) if (VALID(n)) table[LX_NR_##n].flags |= TRAP;
#define FD_IO(n) if (VALID(n)) table[LX_NR_##n].flags |= FDIO;
    LX_SYSCALLS(REG)
    LX_BLOCKING(BLOCK)
    LX_BLOCKING_NORESTART(BLOCK_NR)
    LX_ENOSYS_QUIET(QUIET_ENOSYS)
    LX_REFUSED(REFUSE)
    LX_TRAP_ONLY(TRAP_ONLY)
    LX_FD_IO(FD_IO)
#define FD_NEW(n) if (VALID(n)) table[LX_NR_##n].flags |= FDNEW;
    LX_FD_NEW(FD_NEW)
#define FS_MOD(n) if (VALID(n)) table[LX_NR_##n].flags |= FSMOD;
    LX_FS_CHANGES(FS_MOD)
#undef FS_MOD
#undef FD_NEW
#undef FD_IO
#undef REG
#undef BLOCK
#undef BLOCK_NR
#undef QUIET_ENOSYS
#undef REFUSE
#undef TRAP_ONLY
    /* Never restarted either, but they manage their own wait. */
    if (VALID(rt_sigsuspend))
        table[LX_NR_rt_sigsuspend].flags |= NORESTART;
    if (VALID(semop)) { /* System V IPC waits (sys_ipc.c), never restarted on Linux */
        table[LX_NR_semop].flags |= NORESTART;
        table[LX_NR_semtimedop].flags |= NORESTART;
        table[LX_NR_msgsnd].flags |= NORESTART;
        table[LX_NR_msgrcv].flags |= NORESTART;
    }

    for (int nr = 0; nr < LX_NR_MAX && lx_proc.fast; nr++)
        lx_fast_ok[nr] = table[nr].fn && !(table[nr].flags & TRAP);
}

int lx_syscall_restartable(long nr)
{
    return nr >= 0 && nr < LX_NR_MAX && !(table[nr].flags & NORESTART);
}

/* A fault on a guest pointer while a call runs: the host handler returns
 * into fault_recover() instead of the faulting instruction, so the host
 * restores its own signal state, and the call returns -EFAULT, as Linux
 * does. Calls touch guest memory with no runtime lock held. */
static void fault_recover(void) __attribute__((noreturn));
static void fault_recover(void)
{
    _longjmp(*lx_thread_self()->fault_jb, 1);
}

int lx_dispatch_fault(struct lx_thread *t, void *ucv, const void *addr)
{
    if (!t->fault_jb)
        return 0;
    ucontext_t *uc = ucv;
    LXLOG(1, "fault on %p at pc %#lx in a call: EFAULT", addr, (unsigned long)LX_UC_PC(uc));
    uintptr_t sp = (uintptr_t)LX_UC_SP(uc);
#if defined(__x86_64__)
    sp = ((sp - 128) & ~(uintptr_t)15) - 8; /* past the red zone, as after a call */
#else
    sp &= ~(uintptr_t)15;
#endif
    LX_UC_SP(uc) = sp;
    LX_UC_PC(uc) = (uintptr_t)fault_recover;
    return 1;
}

long lx_guest_try(long (*fn)(void *ctx), void *ctx)
{
    struct lx_thread *t = lx_thread_self();
    jmp_buf jb, *outer = t->fault_jb;
    if (_setjmp(jb)) {
        t->fault_jb = outer;
        return -LX_EFAULT;
    }
    t->fault_jb = &jb;
    long r = fn(ctx);
    t->fault_jb = outer;
    return r;
}

long lx_dispatch(long nr, long a[6])
{
    struct lx_thread *t = lx_thread_self();
    long r;
    if (__builtin_expect(t->seccomp_mode != 0, 0) && lx_seccomp_check(t, nr, a, &r))
        return r;
    if (nr < 0 || nr >= LX_NR_MAX || !table[nr].fn) {
        if (nr >= 0 && nr < LX_NR_MAX && (table[nr].flags & QUIET))
            return -LX_ENOSYS;
        if (nr >= 0 && nr < LX_NR_MAX && (table[nr].flags & REFUSED)) {
            LXLOG(1, "syscall %ld refused: no Linux kernel to administer", nr);
            return -LX_EPERM;
        }
        lx_log("unsupported syscall %ld (%#lx, %#lx, %#lx)", nr, a[0], a[1], a[2]);
        return -LX_ENOSYS;
    }
    if ((table[nr].flags & FDIO) && LX_FD_OPATH(a[0]))
        return -LX_EBADF;
    if (table[nr].flags & FSMOD)
        __atomic_store_n(&lx_fs_changes, lx_fs_changes + 1, __ATOMIC_RELAXED); /* a count, not exact */
    jmp_buf jb, *outer = t->fault_jb;
    volatile int again = 0;
run:
    if (_setjmp(jb)) {
        lx_signal_block_end(); /* if the call was in its blocking window */
        r = -LX_EFAULT;
    } else {
        t->fault_jb = &jb;
        if (table[nr].flags & BLOCKS) {
            /* A signal that was waiting arrives as the window opens; then the
             * call is interrupted before it starts rather than after. */
            lx_signal_block_begin(t);
            r = (t->pending & ~t->sigmask) ? -LX_EINTR : table[nr].fn(a);
            lx_signal_block_end();
        } else {
            r = table[nr].fn(a);
        }
    }
    /* A host call met uncommitted memory that no lx_lazy_ready call covered:
     * commit what the arguments point to and run the call once more. */
    if (r == -LX_EFAULT && !again && lx_lazy_ready_args(a)) {
        again = 1;
        goto run;
    }
    t->fault_jb = outer;
    if ((table[nr].flags & FDNEW) && r >= 0)
        r = lx_fd_guest(r);
    LXLOG(2, "%s(%#lx, %#lx, %#lx, %#lx) = %ld", table[nr].name, a[0], a[1], a[2], a[3], r);
    return r;
}
