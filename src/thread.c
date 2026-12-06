/* Guest threads. Each Linux thread is one host thread with its own
 * context block, aligned to its size (LX_SIGSTACK_SIZE):
 *
 *   | struct lx_thread | guard | signal stack (trap.c) | guard | fast stack |
 *
 * Blocks of ended threads are kept for reuse rather than unmapped: the
 * fast path may still read a stale pointer to one (fast.c).
 *
 * A new thread starts in a small host trampoline, which sets up its
 * context and executes the resume instruction; the trap handler then loads
 * the complete guest register set, as a signal return would. Linux exit
 * unwinds back into the trampoline with siglongjmp.
 */
#include "qsl.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

static pthread_mutex_t reg_lock = PTHREAD_MUTEX_INITIALIZER;
static struct lx_thread *reg_head;
static struct lx_thread *free_head;     /* recycled blocks, under reg_lock */
static int live_threads;
static int next_tid;

void lx_thread_fork(int phase) /* the child resets it in lx_thread_after_fork */
{
    if (phase == LX_FORK_PREPARE)
        pthread_mutex_lock(&reg_lock);
    else if (phase == LX_FORK_PARENT)
        pthread_mutex_unlock(&reg_lock);
}

static size_t ctx_size(void)
{
    size_t page = (size_t)lx_pagesize();
    return (sizeof(struct lx_thread) + page - 1) & ~(page - 1);
}

static void registry_add(struct lx_thread *t)
{
    pthread_mutex_lock(&reg_lock);
    t->next = reg_head;
    reg_head = t;
    live_threads++;
    pthread_mutex_unlock(&reg_lock);
}

/* Returns the number of threads still running. */
static int registry_remove(struct lx_thread *t)
{
    pthread_mutex_lock(&reg_lock);
    for (struct lx_thread **pp = &reg_head; *pp; pp = &(*pp)->next)
        if (*pp == t) {
            *pp = t->next;
            break;
        }
    int left = --live_threads;
    pthread_mutex_unlock(&reg_lock);
    return left;
}

int lx_thread_each(int (*fn)(struct lx_thread *t, void *ctx), void *ctx)
{
    pthread_mutex_lock(&reg_lock);
    int r = 0;
    for (struct lx_thread *t = reg_head; t && !r; t = t->next)
        r = fn(t, ctx);
    pthread_mutex_unlock(&reg_lock);
    return r;
}

struct lx_thread *lx_thread_find(int tid)
{
    pthread_mutex_lock(&reg_lock);
    struct lx_thread *t = reg_head;
    while (t && t->tid != tid)
        t = t->next;
    pthread_mutex_unlock(&reg_lock);
    return t;
}

int lx_thread_alloc_tid(void)
{
    /* Linux tids share the pid space: take one no other process has (pid.c).
     * Without the pid table, use numbers just above the pid; they are unique
     * within the process, which is what libcs rely on. */
    int tid = lx_tid_alloc();
    if (tid)
        return tid;
    return (int)((lx_getpid() + __atomic_add_fetch(&next_tid, 1, __ATOMIC_RELAXED)) & 0x1fffffff);
}

static char *block_map(void)
{
    const size_t size = LX_SIGSTACK_SIZE;
    const size_t page = (size_t)lx_pagesize();

    /* Over-allocate, then trim to a size-aligned block. */
    char *raw = mmap(NULL, 2 * size, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (raw == MAP_FAILED)
        return NULL;
    char *base = (char *)(((uintptr_t)raw + size - 1) & ~(uintptr_t)(size - 1));
    if (base > raw)
        munmap(raw, (size_t)(base - raw));
    char *raw_end = raw + 2 * size;
    if (raw_end > base + size)
        munmap(base + size, (size_t)(raw_end - (base + size)));
    /* QNX commits memory when it becomes accessible, so do that only after trimming. */
    if (mprotect(base, size, PROT_READ | PROT_WRITE) < 0 || mprotect(base + ctx_size(), page, PROT_NONE) < 0 ||
        mprotect(base + size - LX_FAST_STACK_SIZE - page, page, PROT_NONE) < 0) {
        munmap(base, size);
        return NULL;
    }
    return base;
}

/* Allocate a context block. The parent of a new thread does this, so the
 * thread is known (signals, tid lookups) before it first runs. */
static struct lx_thread *ctx_alloc(int tid, int is_main)
{
    pthread_mutex_lock(&reg_lock);
    struct lx_thread *t = free_head;
    if (t)
        free_head = t->next;
    pthread_mutex_unlock(&reg_lock);
    if (!t && !(t = (struct lx_thread *)block_map()))
        return NULL;

    memset(t, 0, sizeof(*t));
    t->tid = tid;
    t->is_main = is_main;
    sem_init(&t->futex_sem, 0, 0);
    return t;
}

static void ctx_free(struct lx_thread *t)
{
    sem_destroy(&t->futex_sem);
#if LX_HOST_QNX
    if (t->has_kick)
        timer_delete(t->kick);
    t->has_kick = 0;
#endif
    pthread_mutex_lock(&reg_lock);
    t->next = free_head;
    free_head = t;
    pthread_mutex_unlock(&reg_lock);
}

__thread struct lx_tls lx_tls;

long lx_tls_offset(void)
{
    return (long)((uintptr_t)&lx_tls - lx_tp_get());
}

/* Bind a context to the calling host thread. */
static void ctx_install(struct lx_thread *t)
{
    const size_t page = (size_t)lx_pagesize();
    static long off = -1;
    if (off == -1) {
        off = lx_tls_offset();
        lx_fast_tls_self = off + (long)offsetof(struct lx_tls, self);
    } else if (lx_tls_offset() != off) /* the patched stubs depend on it */
        lx_die("runtime TLS moved: offset %ld, not %ld", lx_tls_offset(), off);
    lx_tls.self = t;
    lx_tls.guest_tp = 0;
    t->pt = pthread_self();
    char *stack = (char *)t + ctx_size() + page;
    size_t size = LX_SIGSTACK_SIZE - LX_FAST_STACK_SIZE - ctx_size() - 2 * page;
    stack_t st = {.ss_sp = stack, .ss_size = size, .ss_flags = 0};
    if (sigaltstack(&st, NULL) < 0)
        lx_die("sigaltstack failed");
}

/* ---- helper threads ------------------------------------------------------------
 * A runtime thread that runs system call handlers for the guest without
 * being a guest thread (io_uring's worker, uring.c). It has a context
 * block like a guest thread, so the handlers find a context, and runs on
 * the block's fast stack; it is in no registry, so no tid names it, and its
 * guest mask has every signal blocked, so no guest signal is delivered to
 * it. Faults (a bad guest pointer, memory on demand) still reach it. */
struct helper_start {
    struct lx_thread *t;
    void *(*fn)(void *);
    void *arg;
};

static void *helper_main(void *p)
{
    struct helper_start s = *(struct helper_start *)p;
    free(p);
    ctx_install(s.t);
    sigset_t sync;
    sigemptyset(&sync);
    sigaddset(&sync, SIGSEGV);
    sigaddset(&sync, SIGBUS);
    sigaddset(&sync, SIGILL);
    sigaddset(&sync, SIGFPE);
    pthread_sigmask(SIG_UNBLOCK, &sync, NULL);
    return s.fn(s.arg);
}

int lx_thread_helper(void *(*fn)(void *), void *arg)
{
    struct helper_start *s = malloc(sizeof(*s));
    struct lx_thread *t = s ? ctx_alloc(0, 0) : NULL;
    if (!t) {
        free(s);
        return -1;
    }
    t->sigmask = ~0ull;
    *s = (struct helper_start){t, fn, arg};
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstack(&attr, (char *)t + LX_SIGSTACK_SIZE - LX_FAST_STACK_SIZE, LX_FAST_STACK_SIZE);
    sigset_t all, old;
    sigfillset(&all);
    pthread_sigmask(SIG_BLOCK, &all, &old);
    pthread_t th;
    int e = pthread_create(&th, &attr, helper_main, s);
    pthread_sigmask(SIG_SETMASK, &old, NULL);
    pthread_attr_destroy(&attr);
    if (e) {
        free(s);
        ctx_free(t);
        return -1;
    }
    return 0;
}

struct lx_thread *lx_thread_init(int tid, int is_main)
{
    struct lx_thread *t = ctx_alloc(tid, is_main);
    if (!t)
        return NULL;
    ctx_install(t);
    registry_add(t);
    return t;
}

static void *trampoline(void *arg)
{
    struct lx_thread *t = arg;
    ctx_install(t);
    if (sigsetjmp(t->exit_jb, 0) == 0)
        lx_cpu_resume_trap(); /* continues in the guest; returns only via exit */

    /* The guest thread called exit; we are back on the host stack. */
    stack_t st = {.ss_flags = SS_DISABLE};
    sigaltstack(&st, NULL);
    ctx_free(t);
    return NULL;
}

long lx_thread_create(const struct lx_cpu *c, uintptr_t tp, int *parent_tid, int *child_tid,
                      int *clear_tid)
{
    if (lx_thread_self()->sched_policy == 6) /* SCHED_DEADLINE: Linux lets it make no thread */
        return -LX_EAGAIN;
    int tid = lx_thread_alloc_tid();
    struct lx_thread *t = ctx_alloc(tid, 0);
    if (!t)
        return -LX_ENOMEM;
    t->start = *c;
    t->start_tp = tp;
    t->sigmask = lx_thread_self()->sigmask;
    memcpy(t->comm, lx_thread_self()->comm, sizeof(t->comm)); /* as Linux */
    t->nice = lx_thread_self()->nice;
    t->sched_policy = lx_thread_self()->sched_policy;
    t->seccomp_mode = lx_thread_self()->seccomp_mode;
    t->seccomp = lx_thread_self()->seccomp;
    t->clear_tid = clear_tid;
    if (parent_tid)
        *parent_tid = tid;
    if (child_tid)
        *child_tid = tid;

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&attr, 64 * 1024); /* host side only; the guest has its own */
    /* The new thread inherits the runtime mask (async signals blocked) until
     * the resume trap installs the guest's; signals sent before then wait. */
    registry_add(t);
    int r = pthread_create(&t->pt, &attr, trampoline, t);
    pthread_attr_destroy(&attr);
    if (r) {
        registry_remove(t);
        ctx_free(t);
        lx_tid_free(tid);
        return lx_err(r);
    }
    return tid;
}

/* ---- robust futexes --------------------------------------------------------
 * The locks a thread still holds when it ends are marked "owner died" and
 * one waiter of each is woken, from the list the thread keeps in its own
 * memory (linux/futex.h). Nothing in it is trusted: a fault ends the walk,
 * and so does ROBUST_LIMIT, for a list that never returns to its head. */
#define ROBUST_LIMIT 2048

static void robust_one(struct lx_thread *t, uint64_t entry, int64_t off, int pending)
{
    uint32_t *w = (uint32_t *)(uintptr_t)((entry & ~1ull) + (uint64_t)off);
    if ((uintptr_t)w & 3)
        return;
    uint32_t v = __atomic_load_n(w, __ATOMIC_SEQ_CST);
    for (;;) {
        if ((v & LX_FUTEX_TID_MASK) != (uint32_t)t->tid) {
            if (pending && !(v & LX_FUTEX_TID_MASK)) /* released, its waiters not yet woken */
                lx_futex_wake((int *)w, 1, LX_FUTEX_BITSET_MATCH_ANY);
            return;
        }
        uint32_t n = (v & LX_FUTEX_WAITERS) | LX_FUTEX_OWNER_DIED;
        if (__atomic_compare_exchange_n(w, &v, n, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
            break;
    }
    if (v & LX_FUTEX_WAITERS)
        lx_futex_wake((int *)w, 1, LX_FUTEX_BITSET_MATCH_ANY);
}

static long robust_walk(void *arg)
{
    struct lx_thread *t = arg;
    struct lx_robust_head h = *t->robust;
    uint64_t e = h.list;
    for (int i = 0; i < ROBUST_LIMIT && (e & ~1ull) != (uint64_t)(uintptr_t)t->robust; i++) {
        uint64_t next = *(const uint64_t *)(uintptr_t)(e & ~1ull); /* before the lock can change hands */
        if (e != h.pending)
            robust_one(t, e, h.futex_offset, 0);
        e = next;
    }
    if (h.pending)
        robust_one(t, h.pending, h.futex_offset, 1);
    return 0;
}

static void robust_exit(struct lx_thread *t)
{
    if (t->robust)
        lx_guest_try(robust_walk, t);
    t->robust = NULL;
}

/* The whole process ends: for every thread. They may still be running, so
 * the list of one other than the caller is read as it is at this moment. */
void lx_thread_robust_exit(void)
{
    pthread_mutex_lock(&reg_lock);
    for (struct lx_thread *t = reg_head; t; t = t->next)
        robust_exit(t);
    pthread_mutex_unlock(&reg_lock);
}

_Noreturn void lx_thread_exit(struct lx_thread *t, int code)
{
    robust_exit(t);
    if (t->clear_tid) {
        __atomic_store_n(t->clear_tid, 0, __ATOMIC_SEQ_CST);
        lx_futex_wake(t->clear_tid, 1, LX_FUTEX_BITSET_MATCH_ANY);
    }
    if (registry_remove(t) == 0) {
        lx_sysv_exit();
        _exit(code);
    }
    if (!t->is_main)
        lx_tid_free(t->tid); /* (no longer found here, so not handed out twice) */
    if (t->is_main) {
        /* Linux keeps the process while other threads run. The main thread
         * did not come from the trampoline: park it for good. */
        sigset_t all;
        sigfillset(&all);
        pthread_sigmask(SIG_SETMASK, &all, NULL);
        for (;;)
            pause();
    }
    siglongjmp(t->exit_jb, 1);
}

void lx_thread_after_fork(struct lx_thread *t)
{
    pthread_mutex_init(&reg_lock, NULL);
    /* The other threads do not exist in the child; recycle their blocks. */
    for (struct lx_thread *o = reg_head, *next; o; o = next) {
        next = o->next;
#if LX_HOST_QNX
        o->has_kick = 0; /* timers are the parent's */
#endif
        if (o != t) {
            o->next = free_head;
            free_head = o;
        }
    }
    reg_head = t;
    t->next = NULL;
    live_threads = 1;
    next_tid = 0;
    t->tid = lx_getpid();
    t->is_main = 1;
    t->pt = pthread_self();
    t->clear_tid = NULL;
    t->robust = NULL; /* as on Linux: the C library sets it again */
}
