/* Linux futexes.
 *
 * Futexes in private memory: waiters queue on a hashed bucket and sleep on
 * their own thread's semaphore. sem_post is async-signal-safe and a
 * semaphore wait returns EINTR on a signal, so a guest signal handler can
 * interrupt a futex wait, and a signal caught just before the wait starts
 * posts the semaphore (signal.c) instead of being lost. Futexes in memory
 * shared between processes go through a table in shared memory instead
 * (below), so wakes cross processes.
 */
#define _GNU_SOURCE /* Linux host: sem_clockwait */
#include "lx_sys.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

struct waiter {
    struct waiter *next;
    const int *addr;
    uint32_t bitset;
    struct lx_thread *t;
    int woken;
};

#define NBUCKETS 64
static struct bucket {
    pthread_mutex_t lock;
    struct waiter *head;
} buckets[NBUCKETS];
static pthread_once_t init_once = PTHREAD_ONCE_INIT;

static void init_buckets(void)
{
    for (int i = 0; i < NBUCKETS; i++) {
        pthread_mutex_init(&buckets[i].lock, NULL);
        buckets[i].head = NULL;
    }
}

static struct bucket *bucket_of(const int *addr)
{
    uintptr_t h = ((uintptr_t)addr >> 2) * 0x9e3779b97f4a7c15ull;
    return &buckets[h >> 58];
}

static void unlink_waiter(struct bucket *b, struct waiter *w)
{
    for (struct waiter **pp = &b->head; *pp; pp = &(*pp)->next)
        if (*pp == w) {
            *pp = w->next;
            return;
        }
}

/* Lock the bucket a waiter is on now (a requeue may move it). */
static struct bucket *lock_waiter_bucket(struct waiter *w)
{
    for (;;) {
        struct bucket *b = bucket_of(__atomic_load_n(&w->addr, __ATOMIC_ACQUIRE));
        pthread_mutex_lock(&b->lock);
        if (b == bucket_of(w->addr))
            return b;
        pthread_mutex_unlock(&b->lock);
    }
}

static void lock_pair(struct bucket *a, struct bucket *b)
{
    if (a == b) {
        pthread_mutex_lock(&a->lock);
    } else if (a < b) {
        pthread_mutex_lock(&a->lock);
        pthread_mutex_lock(&b->lock);
    } else {
        pthread_mutex_lock(&b->lock);
        pthread_mutex_lock(&a->lock);
    }
}

static void unlock_pair(struct bucket *a, struct bucket *b)
{
    pthread_mutex_unlock(&a->lock);
    if (a != b)
        pthread_mutex_unlock(&b->lock);
}

/* The futex word, read where a fault must not unwind: the caller holds a
 * bucket lock or an armed slot. 0, or -LX_EFAULT. */
struct peek {
    const int *addr;
    int val;
};

static long peek_fn(void *ctx)
{
    struct peek *p = ctx;
    p->val = __atomic_load_n(p->addr, __ATOMIC_SEQ_CST);
    return 0;
}

static long peek(const int *addr, int *val)
{
    struct peek p = {addr, 0};
    long r = lx_guest_try(peek_fn, &p);
    *val = p.val;
    return r;
}

/* A deadline: an absolute time on CLOCK_MONOTONIC, or on CLOCK_REALTIME
 * for FUTEX_CLOCK_REALTIME, so that a wall-clock step (NTP at boot on a
 * board with no RTC) neither stretches nor cuts short a relative wait. */
struct deadline {
    clockid_t clk;
    struct timespec at;
};

static int sem_wait_until(sem_t *s, const struct deadline *d)
{
#ifdef __QNX__
    return d->clk == CLOCK_MONOTONIC ? sem_timedwait_monotonic(s, &d->at) : sem_timedwait(s, &d->at);
#else
    return sem_clockwait(s, d->clk, &d->at);
#endif
}

/* ---- futexes in memory shared between processes ---------------------------- */

/* A futex word in a shared mapping is named by what it lies in, not where:
 * the mapped object (device and inode) and the offset in it, which every
 * process mapping it agrees on. Waiters on such words, from any QSL
 * process, register in one table in shared memory, each slot with a
 * process-shared semaphore, so a wake reaches them wherever it comes from
 * and is counted as Linux counts it. A waiter arms its slot before it
 * looks at the word and a waker changes the word before it looks at the
 * slots, so no wake is lost. Words that hash alike only cause early
 * returns, which futex callers allow; the slot of a process that died is
 * taken back. Without the table, or with it full, waiters fall back to
 * waiting in slices (futex_wait_sliced). Futexes in private memory, also
 * those flagged shared (pthread_join's), stay on this process's queues. */
#define SH_NAME (sh_name()) /* one table for each QNX user, as sys_ipc.c's registry */
#define SH_SLOTS 1024
#define SH_MAGIC 0x71736c66u
enum { SLOT_FREE, SLOT_BUSY, SLOT_ARMED, SLOT_WAKING, SLOT_WOKEN, SLOT_MOVING };

struct shslot {
    int state;
    int pid;
    uint32_t bitset;
    uint64_t key;
    sem_t sem;
};

static struct shtable {
    uint32_t magic, ready;
    struct shslot slot[SH_SLOTS];
} *sh;
static pthread_once_t sh_once = PTHREAD_ONCE_INIT;
static int sh_fd = -1; /* its descriptor, kept across execve (below) */

static const char *sh_name(void)
{
    static char name[40];
    if (!name[0])
        snprintf(name, sizeof(name), "/qsl-futex-2.%u", (unsigned)lx_euid());
    return name;
}

static void sh_attach(void)
{
    int inherited = sh_fd >= 0; /* from the program before an execve */
    int fd = inherited ? sh_fd : shm_open(SH_NAME, O_RDWR | O_CREAT | O_EXCL, 0600);
    int creator = !inherited && fd >= 0;
    if (!creator && !inherited)
        fd = shm_open(SH_NAME, O_RDWR, 0);
    if (fd < 0) {
        LXLOG(1, "no shared futex table (%s): shared futexes wait in slices", strerror(errno));
        return;
    }
    struct stat st;
    if (creator) {
        fchmod(fd, 0600); /* whatever the umask */
        if (ftruncate(fd, sizeof(struct shtable)) < 0) {
            close(fd);
            shm_unlink(SH_NAME);
            return;
        }
    } else { /* its creator may still be sizing it */
        for (int i = 0; i < 1000 && (fstat(fd, &st) < 0 || (size_t)st.st_size < sizeof(struct shtable)); i++)
            usleep(1000);
        if (fstat(fd, &st) < 0 || (size_t)st.st_size < sizeof(struct shtable)) {
            close(fd);
            return;
        }
    }
    void *p = mmap(NULL, sizeof(struct shtable), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (p == MAP_FAILED) {
        if (inherited)
            lx_fd_close_internal(fd);
        else
            close(fd);
        sh_fd = -1;
        return;
    }
    /* Kept open, and open across execve: the next program waits and wakes
     * in this table even as another user (LTP's children that drop root
     * and exec a helper, then wake a checkpoint their parent waits on). */
    sh_fd = inherited ? fd : lx_fd_hide(fd);
    fcntl(sh_fd, F_SETFD, 0);
    struct shtable *t = p;
    if (creator) {
        for (int i = 0; i < SH_SLOTS; i++)
            sem_init(&t->slot[i].sem, 1, 0);
        t->magic = SH_MAGIC;
        __atomic_store_n(&t->ready, 1, __ATOMIC_RELEASE);
    } else {
        for (int i = 0; i < 1000 && !__atomic_load_n(&t->ready, __ATOMIC_ACQUIRE); i++)
            usleep(1000);
        if (!__atomic_load_n(&t->ready, __ATOMIC_ACQUIRE) || t->magic != SH_MAGIC) {
            munmap(p, sizeof(struct shtable));
            return;
        }
    }
    sh = t;
}

/* Before a fork: the child inherits this process's table. A table is per
 * host user, and a child that changes its user before its first shared
 * futex call (LTP's checkpoints after setuid) would attach to another. */
void lx_futex_share_ready(void) { pthread_once(&sh_once, sh_attach); }

int lx_futex_table_fd(void) { return sh_fd; }

void lx_futex_carry_in(const void *data, size_t len)
{
    int fd;
    if (len != sizeof(fd))
        return;
    memcpy(&fd, data, sizeof(fd));
    if (fcntl(fd, F_GETFD) < 0)
        return;
    lx_fd_set_internal(fd);
    sh_fd = fd; /* attached at the first shared futex call */
}

static uint64_t mix(uint64_t a, uint64_t b, uint64_t c)
{
    uint64_t h = a * 0x9e3779b97f4a7c15ull ^ b;
    h = (h ^ (h >> 29)) * 0xbf58476d1ce4e5b9ull ^ c;
    h = (h ^ (h >> 32)) * 0x94d049bb133111ebull;
    return h ^ (h >> 31);
}

/* The mapping a futex word lies in, cached per thread until the next
 * mmap, munmap or mremap. */
struct mapinfo {
    uintptr_t start, end;
    int shared;
    uint64_t dev, ino, offset;
};
static __thread struct {
    unsigned gen;
    int n;
    struct mapinfo m[4];
} kc;

struct keyfind {
    uintptr_t addr;
    int found;
    struct mapinfo mi;
};

static int key_one(void *ctx, const struct lx_hmap *m)
{
    struct keyfind *k = ctx;
    if (k->addr < m->start || k->addr >= m->end)
        return 0;
    k->found = 1;
    k->mi = (struct mapinfo){m->start, m->end, m->shared, m->dev, m->ino, m->offset};
    return 1;
}

enum { IN_PRIVATE, IN_SHARED, IN_SHARED_NO_TABLE };

/* Where a futex word is, for an operation flagged shared (or not). */
static int where(const int *addr, int flagged_shared, uint64_t *key)
{
    if (!flagged_shared)
        return IN_PRIVATE;
    unsigned gen = __atomic_load_n(&lx_mm_gen, __ATOMIC_ACQUIRE);
    if (kc.gen != gen) {
        kc.gen = gen;
        kc.n = 0;
    }
    uintptr_t a = (uintptr_t)addr;
    const struct mapinfo *mi = NULL;
    for (int i = 0; i < kc.n && !mi; i++)
        if (kc.m[i].start <= a && a < kc.m[i].end)
            mi = &kc.m[i];
    if (!mi) {
        struct keyfind k = {.addr = a};
        if (lx_host_map_each(key_one, &k, 0) < 0 || !k.found) /* without the host's list it may be shared */
            return lx_host_self_view() ? IN_PRIVATE : IN_SHARED_NO_TABLE;
        int slot = kc.n < 4 ? kc.n++ : (int)(a >> 12) & 3;
        kc.m[slot] = k.mi;
        mi = &kc.m[slot];
    }
    if (!mi->shared)
        return IN_PRIVATE;
    pthread_once(&sh_once, sh_attach);
    if (!sh)
        return IN_SHARED_NO_TABLE;
    *key = mix(mi->dev, mi->ino, mi->offset + (a - mi->start));
    return IN_SHARED;
}

static int sh_alive(int pid) { return pid == getpid() || kill(pid, 0) == 0 || errno == EPERM; }

static void sh_drain(struct shslot *s)
{
    while (sem_trywait(&s->sem) == 0)
        ;
}

static void sh_free(struct shslot *s)
{
    sh_drain(s);
    __atomic_store_n(&s->state, SLOT_FREE, __ATOMIC_RELEASE);
}

static struct shslot *sh_claim(void)
{
    for (int pass = 0; pass < 2; pass++) {
        for (int i = 0; i < SH_SLOTS; i++) {
            struct shslot *s = &sh->slot[i];
            int st = __atomic_load_n(&s->state, __ATOMIC_RELAXED);
            if (st == SLOT_FREE || (pass == 1 && !sh_alive(s->pid))) { /* free, or its process died */
                if (__atomic_compare_exchange_n(&s->state, &st, SLOT_BUSY, 0, __ATOMIC_ACQUIRE,
                                                __ATOMIC_RELAXED)) {
                    sh_drain(s);
                    s->pid = getpid();
                    return s;
                }
            }
        }
    }
    return NULL;
}

/* After its wait: was the waiter woken? The slot is the waiter's again
 * (busy) either way, with no post left on its semaphore. */
static int sh_settle(struct shslot *s)
{
    for (int spins = 0;; spins++) {
        int st = SLOT_ARMED;
        if (__atomic_compare_exchange_n(&s->state, &st, SLOT_BUSY, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
            return 0;
        if (st == SLOT_WOKEN || spins > 100000) /* (a waker that died half way) */
            break;
        sched_yield(); /* being woken or moved right now */
    }
    __atomic_store_n(&s->state, SLOT_BUSY, __ATOMIC_RELAXED);
    return 1;
}

/* 1: no slot, wait otherwise. */
static long sh_wait(uint64_t key, const int *addr, int val, const struct deadline *dl, uint32_t bitset)
{
    struct lx_thread *t = lx_thread_self();
    struct shslot *s = sh_claim();
    if (!s)
        return 1;
    s->key = key;
    s->bitset = bitset;
    __atomic_store_n(&s->state, SLOT_ARMED, __ATOMIC_SEQ_CST);
    int cur;
    long bad = peek(addr, &cur);
    if (bad || cur != val) {
        int woken = sh_settle(s);
        sh_free(s);
        return bad ? bad : woken ? 0 : -LX_EAGAIN;
    }
    t->futex_wait_sem = &s->sem;
    t->futex_waiting = 1;
    lx_signal_block_begin(t);
    int r = -1, err = EINTR;
    if (!(t->pending & ~t->sigmask)) {
        r = dl ? sem_wait_until(&s->sem, dl) : sem_wait(&s->sem);
        err = r < 0 ? errno : 0;
    }
    lx_signal_block_end();
    t->futex_waiting = 0;
    t->futex_wait_sem = NULL;
    int woken = sh_settle(s);
    sh_free(s);
    if (woken)
        return 0;
    return err == ETIMEDOUT ? -LX_ETIMEDOUT : -LX_EINTR; /* (r == 0: a signal's post) */
}

static int sh_wake(uint64_t key, int n, uint32_t bitset)
{
    int count = 0;
    for (int i = 0; i < SH_SLOTS && count < n; i++) {
        struct shslot *s = &sh->slot[i];
        if (__atomic_load_n(&s->state, __ATOMIC_SEQ_CST) != SLOT_ARMED || s->key != key ||
            !(s->bitset & bitset))
            continue;
        int st = SLOT_ARMED;
        if (!__atomic_compare_exchange_n(&s->state, &st, SLOT_WAKING, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
            continue;
        if (s->key != key || !(s->bitset & bitset)) { /* recycled for another word meanwhile */
            __atomic_store_n(&s->state, SLOT_ARMED, __ATOMIC_SEQ_CST);
            continue;
        }
        if (!sh_alive(s->pid)) {
            sh_free(s);
            continue;
        }
        sem_post(&s->sem);
        __atomic_store_n(&s->state, SLOT_WOKEN, __ATOMIC_RELEASE);
        count++;
    }
    return count;
}

static int sh_requeue(uint64_t k1, int nwake, uint64_t k2, int nmove)
{
    int count = sh_wake(k1, nwake, LX_FUTEX_BITSET_MATCH_ANY);
    for (int i = 0; i < SH_SLOTS && nmove > 0; i++) {
        struct shslot *s = &sh->slot[i];
        int st = SLOT_ARMED;
        if (s->key != k1 ||
            !__atomic_compare_exchange_n(&s->state, &st, SLOT_MOVING, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
            continue;
        if (s->key == k1) {
            s->key = k2;
            nmove--;
            count++;
        }
        __atomic_store_n(&s->state, SLOT_ARMED, __ATOMIC_SEQ_CST);
    }
    return count;
}

/* `dl` is NULL for no timeout. */
static long wait_once(const int *addr, int val, const struct deadline *dl, uint32_t bitset);

static int ts_before(const struct timespec *a, const struct timespec *b)
{
    return a->tv_sec < b->tv_sec || (a->tv_sec == b->tv_sec && a->tv_nsec < b->tv_nsec);
}

/* Without the shared table: a shared futex may be woken from another
 * process, whose wake does not reach this one's buckets, so wait in slices
 * and return when the value has changed (callers check it again; Linux
 * allows such early returns). Wakes from this process end it at once. */
static long futex_wait_sliced(const int *addr, int val, const struct deadline *dl, uint32_t bitset)
{
    long slice_ns = 1000000;
    for (int first = 1;; first = 0) {
        struct deadline until = {dl ? dl->clk : CLOCK_MONOTONIC, {0, 0}};
        clock_gettime(until.clk, &until.at);
        if (dl && !ts_before(&until.at, &dl->at))
            return -LX_ETIMEDOUT;
        until.at.tv_nsec += slice_ns;
        if (until.at.tv_nsec >= 1000000000) {
            until.at.tv_sec++;
            until.at.tv_nsec -= 1000000000;
        }
        int last = dl && !ts_before(&until.at, &dl->at);
        long r = wait_once(addr, val, last ? dl : &until, bitset);
        if (r == -LX_EAGAIN && !first)
            return 0; /* changed while we waited: woken from elsewhere */
        if (r != -LX_ETIMEDOUT || last)
            return r;
        if (slice_ns < 20000000)
            slice_ns *= 2;
    }
}

static long futex_wait(const int *addr, int val, const struct deadline *dl, uint32_t bitset, int shared)
{
    if (!bitset)
        return -LX_EINVAL;
    uint64_t key;
    switch (where(addr, shared, &key)) {
    case IN_SHARED: {
        long r = sh_wait(key, addr, val, dl, bitset);
        return r != 1 ? r : futex_wait_sliced(addr, val, dl, bitset); /* 1: the table is full */
    }
    case IN_SHARED_NO_TABLE:
        return futex_wait_sliced(addr, val, dl, bitset);
    default:
        return wait_once(addr, val, dl, bitset);
    }
}

static long wait_once(const int *addr, int val, const struct deadline *dl, uint32_t bitset)
{
    struct lx_thread *t = lx_thread_self();
    struct bucket *b = bucket_of(addr);
    struct waiter w = {.addr = addr, .bitset = bitset, .t = t};

    int cur;
    pthread_mutex_lock(&b->lock);
    long bad = peek(addr, &cur);
    if (bad || cur != val) {
        pthread_mutex_unlock(&b->lock);
        return bad ? bad : -LX_EAGAIN;
    }
    w.next = b->head;
    b->head = &w;
    t->futex_waiting = 1;
    pthread_mutex_unlock(&b->lock);

    /* A signal from now on posts the semaphore; one that came earlier
     * (possible on the fast path, which runs unmasked) is pending. */
    lx_signal_block_begin(t);
    int r = -1, err = EINTR;
    if (!(t->pending & ~t->sigmask)) {
        r = dl ? sem_wait_until(&t->futex_sem, dl) : sem_wait(&t->futex_sem);
        err = r < 0 ? errno : 0;
    }
    lx_signal_block_end();
    t->futex_waiting = 0;

    b = lock_waiter_bucket(&w);
    int woken = w.woken;
    if (!woken)
        unlink_waiter(b, &w);
    pthread_mutex_unlock(&b->lock);
    while (sem_trywait(&t->futex_sem) == 0) /* drop posts from signals */
        ;
    if (woken)
        return 0;
    return err == ETIMEDOUT ? -LX_ETIMEDOUT : -LX_EINTR;
}

/* Wake up to `n` waiters on `addr`; the caller holds the bucket lock. */
static int wake_locked(struct bucket *b, const int *addr, int n, uint32_t bitset)
{
    int count = 0;
    for (struct waiter **pp = &b->head; *pp && count < n;) {
        struct waiter *w = *pp;
        if (w->addr == addr && (w->bitset & bitset)) {
            *pp = w->next;
            w->woken = 1;
            sem_post(&w->t->futex_sem);
            count++;
        } else {
            pp = &w->next;
        }
    }
    return count;
}

static int local_wake(const int *addr, int n, uint32_t bitset)
{
    struct bucket *b = bucket_of(addr);
    pthread_mutex_lock(&b->lock);
    int count = wake_locked(b, addr, n, bitset);
    pthread_mutex_unlock(&b->lock);
    return count;
}

/* A wake: the shared table's waiters, then this process's queues (where
 * waiters in slices are, when the table was full). */
static long futex_wake(const int *addr, int n, uint32_t bitset, int shared)
{
    pthread_once(&init_once, init_buckets);
    uint64_t key;
    int count = 0;
    if (where(addr, shared, &key) == IN_SHARED)
        count = sh_wake(key, n, bitset);
    if (count < n)
        count += local_wake(addr, n - count, bitset);
    return count;
}

/* The kernel's own wakes (CLONE_CHILD_CLEARTID at thread exit) are shared. */
long lx_futex_wake(const int *addr, int n, uint32_t bitset) { return futex_wake(addr, n, bitset, 1); }

static long futex_requeue(const int *addr, int nwake, const int *addr2, int nmove,
                          const int *cmp, int shared)
{
    if (nwake < 0 || nmove < 0)
        return -LX_EINVAL;
    int both = nwake > INT_MAX - nmove ? INT_MAX : nwake + nmove;
    uint64_t k1, k2;
    int w1 = where(addr, shared, &k1), w2 = where(addr2, shared, &k2);
    if (w1 == IN_SHARED || w2 == IN_SHARED) {
        if (cmp && __atomic_load_n(addr, __ATOMIC_SEQ_CST) != *cmp)
            return -LX_EAGAIN;
        if (w1 == IN_SHARED && w2 == IN_SHARED)
            return sh_requeue(k1, nwake, k2, nmove) + local_wake(addr, both, LX_FUTEX_BITSET_MATCH_ANY);
        /* one in shared memory, one not: wake them instead (they look again) */
        return futex_wake(addr, both, LX_FUTEX_BITSET_MATCH_ANY, shared);
    }
    struct bucket *b1 = bucket_of(addr), *b2 = bucket_of(addr2);
    lock_pair(b1, b2);
    int cur = 0;
    long bad = cmp ? peek(addr, &cur) : 0;
    if (bad || (cmp && cur != *cmp)) {
        unlock_pair(b1, b2);
        return bad ? bad : -LX_EAGAIN;
    }
    int count = wake_locked(b1, addr, nwake, LX_FUTEX_BITSET_MATCH_ANY);
    for (struct waiter **pp = &b1->head; *pp && nmove > 0;) {
        struct waiter *w = *pp;
        if (w->addr != addr) {
            pp = &w->next;
            continue;
        }
        *pp = w->next;
        __atomic_store_n(&w->addr, addr2, __ATOMIC_RELEASE);
        w->next = b2->head;
        b2->head = w;
        nmove--;
        count++;
    }
    unlock_pair(b1, b2);
    return count;
}

/* FUTEX_WAKE_OP: *addr2 = op(*addr2, oparg); wake addr; maybe wake addr2. */
struct wake_op {
    int *addr2;
    int op, oparg;
    int old;
};

/* The operation on the word: its old value in w->old. */
static long wake_op_apply(void *ctx)
{
    struct wake_op *w = ctx;
    int old = __atomic_load_n(w->addr2, __ATOMIC_RELAXED), nv;
    do {
        switch (w->op) {
        case 0: nv = w->oparg; break;           /* SET */
        case 1: nv = old + w->oparg; break;     /* ADD */
        case 2: nv = old | w->oparg; break;     /* OR */
        case 3: nv = old & ~w->oparg; break;    /* ANDN */
        default: nv = old ^ w->oparg; break;    /* XOR */
        }
    } while (!__atomic_compare_exchange_n(w->addr2, &old, nv, 0, __ATOMIC_SEQ_CST, __ATOMIC_RELAXED));
    w->old = old;
    return 0;
}

static int wake_op_hit(int cmp, int old, int cmparg)
{
    switch (cmp) {
    case 0: return old == cmparg;
    case 1: return old != cmparg;
    case 2: return old < cmparg;
    case 3: return old <= cmparg;
    case 4: return old > cmparg;
    case 5: return old >= cmparg;
    default: return 0;
    }
}

static long futex_wake_op(const int *addr, int nwake, int *addr2, int nwake2, uint32_t code, int shared)
{
    int cmp = (code >> 24) & 15, cmparg = (int)(code & 0xfff);
    struct wake_op w = {addr2, (code >> 28) & 7, (int)((code >> 12) & 0xfff), 0};
    if ((code >> 31) & 1) /* FUTEX_OP_OPARG_SHIFT */
        w.oparg = 1 << (w.oparg & 31);
    if (w.op > 4)
        return -LX_ENOSYS;

    uint64_t k1, k2;
    if (where(addr, shared, &k1) == IN_SHARED || where(addr2, shared, &k2) == IN_SHARED) {
        /* In shared memory: the operation, then wakes through futex_wake. */
        wake_op_apply(&w);
        long count = futex_wake(addr, nwake, LX_FUTEX_BITSET_MATCH_ANY, shared);
        if (wake_op_hit(cmp, w.old, cmparg))
            count += futex_wake(addr2, nwake2, LX_FUTEX_BITSET_MATCH_ANY, shared);
        return count;
    }

    struct bucket *b1 = bucket_of(addr), *b2 = bucket_of(addr2);
    lock_pair(b1, b2);
    long bad = lx_guest_try(wake_op_apply, &w);
    if (bad) {
        unlock_pair(b1, b2);
        return bad;
    }
    int count = wake_locked(b1, addr, nwake, LX_FUTEX_BITSET_MATCH_ANY);
    if (wake_op_hit(cmp, w.old, cmparg))
        count += wake_locked(b2, addr2, nwake2, LX_FUTEX_BITSET_MATCH_ANY);
    unlock_pair(b1, b2);
    return count;
}

/* A Linux timeout as a deadline: FUTEX_WAIT's is relative, measured on
 * CLOCK_MONOTONIC; FUTEX_WAIT_BITSET's is absolute, on CLOCK_MONOTONIC or,
 * with FUTEX_CLOCK_REALTIME, on CLOCK_REALTIME. */
static void deadline(const struct lx_timespec *lt, int absolute, int realtime, struct deadline *out)
{
    out->clk = absolute && realtime ? CLOCK_REALTIME : CLOCK_MONOTONIC;
    int64_t sec = lt->tv_sec, nsec = lt->tv_nsec;
    if (!absolute) {
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        sec += now.tv_sec;
        nsec += now.tv_nsec;
        while (nsec >= 1000000000) {
            nsec -= 1000000000;
            sec++;
        }
    }
    out->at.tv_sec = (time_t)sec;
    out->at.tv_nsec = (long)nsec;
}

long lx_sys_futex(long *a)
{
    pthread_once(&init_once, init_buckets);
    int *addr = (int *)a[0];
    int op = (int)a[1] & ~(LX_FUTEX_PRIVATE_FLAG | LX_FUTEX_CLOCK_REALTIME);
    int realtime = (a[1] & LX_FUTEX_CLOCK_REALTIME) != 0;
    int shared = !(a[1] & LX_FUTEX_PRIVATE_FLAG);
    const struct lx_timespec *lt = (const struct lx_timespec *)a[3];
    struct deadline abs;

    /* A shared futex is found through its page, which must be there:
     * EFAULT for an address unmapped or not readable (a private one is
     * only a number to Linux, for a wake). */
    if (shared && (op == LX_FUTEX_WAKE || op == LX_FUTEX_WAKE_BITSET || op == LX_FUTEX_REQUEUE ||
                   op == LX_FUTEX_CMP_REQUEUE || op == LX_FUTEX_WAKE_OP)) {
        if (lx_filemap_past_eof((uintptr_t)addr) || lx_filemap_beyond_eof((uintptr_t)addr)) /* a file mapping past its end: SIGBUS to a reader */
            return -LX_EFAULT;
        (void)*(volatile int *)addr;
        if (op != LX_FUTEX_WAKE && op != LX_FUTEX_WAKE_BITSET)
            (void)*(volatile int *)a[4];
    }

    switch (op) {
    case LX_FUTEX_WAIT:
        if (lt && (lt->tv_sec < 0 || lt->tv_nsec < 0 || lt->tv_nsec >= 1000000000))
            return -LX_EINVAL;
        if (lt)
            deadline(lt, 0, 0, &abs);
        return futex_wait(addr, (int)a[2], lt ? &abs : NULL, LX_FUTEX_BITSET_MATCH_ANY, shared);
    case LX_FUTEX_WAIT_BITSET:
        if (lt && (lt->tv_nsec < 0 || lt->tv_nsec >= 1000000000))
            return -LX_EINVAL;
        if (lt)
            deadline(lt, 1, realtime, &abs);
        return futex_wait(addr, (int)a[2], lt ? &abs : NULL, (uint32_t)a[5], shared);
    case LX_FUTEX_WAKE:
        return futex_wake(addr, (int)a[2], LX_FUTEX_BITSET_MATCH_ANY, shared);
    case LX_FUTEX_WAKE_BITSET:
        return a[5] ? futex_wake(addr, (int)a[2], (uint32_t)a[5], shared) : -LX_EINVAL;
    case LX_FUTEX_REQUEUE:
        return futex_requeue(addr, (int)a[2], (const int *)a[4], (int)a[3], NULL, shared);
    case LX_FUTEX_CMP_REQUEUE: {
        int cmp = (int)a[5];
        return futex_requeue(addr, (int)a[2], (const int *)a[4], (int)a[3], &cmp, shared);
    }
    case LX_FUTEX_WAKE_OP:
        return futex_wake_op(addr, (int)a[2], (int *)a[4], (int)a[3], (uint32_t)a[5], shared);
    default:
        LXLOG(1, "futex op %d not supported", op);
        return -LX_ENOSYS;
    }
}

/* In a forked child only the calling thread exists: no waiters remain and
 * locks held by vanished threads must not stay held. */
void lx_futex_after_fork(void)
{
    init_buckets();
}
