/* Memory on demand. Linux gives a private anonymous mapping its memory page
 * by page, as it is touched, and programs count on it: a thread stack is
 * 8 MiB, a malloc arena or a garbage-collected heap is reserved by the
 * hundred megabytes, and little of either is ever used. QNX 8 commits and
 * zeroes a mapping when it is made (MAP_LAZY changes nothing), and fork()
 * copies all of it. So the runtime does the paging: a large private
 * anonymous mapping is made inaccessible, and a fault in it makes the chunk
 * around the address accessible, with the protection the guest asked for.
 *
 * Every private anonymous mapping of the guest is a region here, in an array
 * ordered by address, so mprotect, MADV_DONTNEED and mremap know what they
 * deal with without asking the host. A region's chunks (64 KiB, by absolute
 * address) are committed or not; a committed one has the region's
 * protection on the host, the others PROT_NONE.
 *
 * Only code can fault. Memory that a host call fills or reads for us (the
 * buffer of a read() or recv()) is committed beforehand: lx_lazy_ready().
 * The runtime's own accesses to guest memory fault like the guest's, so no
 * lock of this file is held over one.
 */
#include "qsl.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/uio.h>
#include <unistd.h>

#define CHUNK ((uintptr_t)65536)
#define MAX_RUN 16            /* chunks one fault commits at most */
#define MIN_LAZY (2 * CHUNK)  /* smaller mappings are committed at once */

enum state { EMPTY, PARTLY, FULL };

struct region {
    uintptr_t start, end;
    int prot;                 /* the host's bits for what the guest asked for */
    enum state state;
    unsigned char *bits;      /* PARTLY: one per chunk */
    uintptr_t lo, hi;         /* the last chunks committed, ... */
    unsigned run;             /* ... and how many to take next time if the faults go on from there */
};

static struct region *regs;
static size_t nregs, cap;
static size_t npending;       /* regions not FULL */
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
uint64_t lx_anon_grown; /* (maxrss: is a new sample worth its cost? sys_misc.c) */

void lx_lazy_fork(int phase)
{
    if (phase == LX_FORK_PREPARE)
        pthread_mutex_lock(&lock);
    else if (phase == LX_FORK_PARENT)
        pthread_mutex_unlock(&lock);
    else
        pthread_mutex_init(&lock, NULL);
}

/* ---- regions, under lock ----------------------------------------------------- */

static size_t chunks(const struct region *r) { return ((r->end - 1) / CHUNK) - r->start / CHUNK + 1; }
static size_t chunk_of(const struct region *r, uintptr_t a) { return a / CHUNK - r->start / CHUNK; }
static int bit(const unsigned char *b, size_t i) { return b[i / 8] >> (i % 8) & 1; }

static int committed(const struct region *r, uintptr_t a)
{
    return r->state == FULL || (r->state == PARTLY && bit(r->bits, chunk_of(r, a)));
}

/* The first region that ends after `a` (nregs if none does). */
static size_t from(uintptr_t a)
{
    size_t lo = 0, hi = nregs;
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        if (regs[mid].end > a)
            hi = mid;
        else
            lo = mid + 1;
    }
    return lo;
}

static struct region *at(uintptr_t a)
{
    size_t i = from(a);
    return i < nregs && regs[i].start <= a ? &regs[i] : NULL;
}

static void set_state(struct region *r, enum state s)
{
    npending += (s != FULL) - (r->state != FULL);
    if (s != PARTLY) {
        free(r->bits);
        r->bits = NULL;
    }
    r->state = s;
}

static int grow(void)
{
    if (nregs < cap)
        return 0;
    size_t n = cap ? 2 * cap : 64;
    struct region *p = realloc(regs, n * sizeof(*p));
    if (!p)
        return -1;
    regs = p;
    cap = n;
    return 0;
}

static void drop(size_t i)
{
    set_state(&regs[i], FULL);
    memmove(&regs[i], &regs[i + 1], (--nregs - i) * sizeof(*regs));
}

/* Make `a` a boundary between regions, if it lies inside one. */
static int split(uintptr_t a)
{
    size_t i = from(a);
    if (i == nregs || regs[i].start >= a)
        return 0;
    if (grow() < 0)
        return -1;
    struct region *r = &regs[i], right = *r;
    right.start = a;
    right.bits = NULL;
    right.run = 0;
    if (r->state == PARTLY) {
        size_t n = chunks(&right), shift = chunk_of(r, a);
        if (!(right.bits = calloc(n / 8 + 1, 1)))
            return -1;
        for (size_t k = 0; k < n; k++)
            if (bit(r->bits, shift + k))
                right.bits[k / 8] |= (unsigned char)(1 << (k % 8));
    }
    r->end = a;
    npending += right.state != FULL;
    memmove(&regs[i + 2], &regs[i + 1], (nregs - i - 1) * sizeof(*regs));
    regs[i + 1] = right;
    nregs++;
    return 0;
}

/* [start, end) is no longer ours to track. */
static int forget(uintptr_t start, uintptr_t end)
{
    if (split(start) < 0 || split(end) < 0)
        return -1;
    size_t i = from(start);
    while (i < nregs && regs[i].start < end)
        drop(i);
    return 0;
}

static int joins(const struct region *a, const struct region *b)
{
    return a->end == b->start && a->state == b->state && a->state != PARTLY && a->prot == b->prot;
}

/* Join what can be joined among the regions that touch [start, end]. */
static void join(uintptr_t start, uintptr_t end)
{
    size_t i = from(start ? start - 1 : 0);
    while (i + 1 < nregs && regs[i + 1].start <= end) {
        if (joins(&regs[i], &regs[i + 1])) {
            regs[i].end = regs[i + 1].end;
            drop(i + 1);
        } else {
            i++;
        }
    }
}

static int add(uintptr_t start, uintptr_t end, int prot, enum state s)
{
    if (grow() < 0)
        return -1;
    size_t i = from(start);
    memmove(&regs[i + 1], &regs[i], (nregs - i) * sizeof(*regs));
    regs[i] = (struct region){.start = start, .end = end, .prot = prot, .state = s};
    nregs++;
    npending += s != FULL;
    join(start, end);
    return 0;
}

/* Commit the chunks of r that overlap [a, b): 0, or -1 with errno set. */
static int commit(struct region *r, uintptr_t a, uintptr_t b)
{
    if (r->state == FULL)
        return 0;
    a = a < r->start ? r->start : a & ~(CHUNK - 1);
    b = (b + CHUNK - 1) & ~(CHUNK - 1);
    if (a < r->start)
        a = r->start;
    if (b > r->end || b < a)
        b = r->end;
    if (r->state == PARTLY) { /* already there: no host call (every read and write asks) */
        size_t k = chunk_of(r, a), last = chunk_of(r, b - 1);
        while (k <= last && bit(r->bits, k))
            k++;
        if (k > last)
            return 0;
    }
    int all = a == r->start && b == r->end;
    if (!all && r->state == EMPTY && !(r->bits = calloc(chunks(r) / 8 + 1, 1))) {
        errno = ENOMEM;
        return -1;
    }
    if (mprotect((void *)a, b - a, r->prot) < 0) {
        int e = errno;
        if (r->state == EMPTY) {
            free(r->bits);
            r->bits = NULL;
        }
        errno = e;
        return -1;
    }
    __atomic_add_fetch(&lx_anon_grown, b - a, __ATOMIC_RELAXED);
    if (all) {
        set_state(r, FULL);
        return 0;
    }
    r->state = PARTLY; /* (from EMPTY: counted as pending either way) */
    size_t n = chunks(r), have = 0;
    for (size_t k = chunk_of(r, a); k <= chunk_of(r, b - 1); k++)
        r->bits[k / 8] |= (unsigned char)(1 << (k % 8));
    for (size_t k = 0; k < n && have == k; k++)
        have += (size_t)bit(r->bits, k);
    if (have == n)
        set_state(r, FULL);
    return 0;
}

/* The end of the run of chunks from `a` that are all committed, or all not. */
static uintptr_t run_end(const struct region *r, uintptr_t a)
{
    if (r->state != PARTLY)
        return r->end;
    int c = committed(r, a);
    while (a < r->end && committed(r, a) == c)
        a = (a & ~(CHUNK - 1)) + CHUNK;
    return a < r->end ? a : r->end;
}

/* ---- mapping ---------------------------------------------------------------------- */

static uintptr_t page_up(uintptr_t v)
{
    uintptr_t ps = (uintptr_t)lx_pagesize();
    return (v + ps - 1) & ~(ps - 1);
}

void *lx_lazy_map(void *addr, size_t len, int prot, int hflags)
{
    len = page_up(len);
    /* Without the fault handler (-n) nothing can come later; executable
     * memory is patched as a whole. */
    int lazy = lx_proc.patch && !(prot & PROT_EXEC) && (prot == PROT_NONE || len >= MIN_LAZY);
    pthread_mutex_lock(&lock);
    void *r = mmap(addr, len, lazy ? PROT_NONE : prot, hflags | MAP_PRIVATE | MAP_ANON, -1, 0);
    int e = errno;
    if (r != MAP_FAILED) {
        uintptr_t s = (uintptr_t)r;
        if (!lazy && prot != PROT_NONE)
            __atomic_add_fetch(&lx_anon_grown, len, __ATOMIC_RELAXED);
        int bad = forget(s, s + len) < 0;
        /* Not tracked is fine for what is committed, not for what is not. */
        if (!bad && !(prot & PROT_EXEC))
            bad = add(s, s + len, prot, lazy ? EMPTY : FULL) < 0;
        if (bad && lazy && mprotect(r, len, prot) < 0) {
            e = errno;
            munmap(r, len);
            r = MAP_FAILED;
        }
    }
    pthread_mutex_unlock(&lock);
    errno = e;
    return r;
}

/* A mapping the caller made PROT_NONE, to be used on demand. */
int lx_lazy_adopt(void *addr, size_t len, int prot)
{
    if (!lx_proc.patch)
        return mprotect(addr, len, prot);
    pthread_mutex_lock(&lock);
    int r = add((uintptr_t)addr, (uintptr_t)addr + len, prot, EMPTY);
    pthread_mutex_unlock(&lock);
    return r < 0 ? mprotect(addr, len, prot) : 0;
}

/* munmap and forget at once: between the two, another thread's mmap may
 * get the range from the host, and the forget would then drop its new
 * region (whose first touch would fault with no region to commit it). */
int lx_lazy_unmap(void *addr, size_t len)
{
    pthread_mutex_lock(&lock);
    int r = munmap(addr, len);
    int e = errno;
    if (r == 0)
        forget((uintptr_t)addr, page_up((uintptr_t)addr + len));
    pthread_mutex_unlock(&lock);
    errno = e;
    return r;
}

/* The range was unmapped, or something else is mapped there now. */
void lx_lazy_forget(const void *addr, size_t len)
{
    pthread_mutex_lock(&lock);
    forget((uintptr_t)addr, page_up((uintptr_t)addr + len));
    pthread_mutex_unlock(&lock);
}

/* mprotect. Chunks not committed only change what they will become. */
int lx_lazy_protect(void *addr, size_t len, int prot)
{
    uintptr_t a = (uintptr_t)addr, start = a, end = page_up(a + len);
    if (a & ((uintptr_t)lx_pagesize() - 1) || end < a) {
        errno = EINVAL;
        return -1;
    }
    pthread_mutex_lock(&lock);
    int r = split(a) < 0 || split(end) < 0 ? -1 : 0;
    if (r < 0)
        errno = ENOMEM;
    while (r == 0 && a < end) {
        size_t i = from(a);
        struct region *g = i < nregs && regs[i].start < end ? &regs[i] : NULL;
        if (!g || g->start > a) { /* not one of ours, up to the next that is */
            uintptr_t to = g ? g->start : end;
            r = mprotect((void *)a, to - a, prot);
            a = to;
            continue;
        }
        if ((prot & PROT_EXEC) || (prot != PROT_NONE && g->end - g->start < MIN_LAZY))
            r = commit(g, g->start, g->end);
        for (uintptr_t p = g->start; r == 0 && p < g->end;) {
            uintptr_t to = run_end(g, p);
            if (committed(g, p))
                r = mprotect((void *)p, to - p, prot);
            p = to;
        }
        a = g->end;
        if (r == 0)
            g->prot = prot;
    }
    join(start, end);
    int e = errno;
    pthread_mutex_unlock(&lock);
    errno = e;
    return r;
}

/* ---- use ------------------------------------------------------------------------------ */

/* A fault at `addr`, from code at `pc`: 1 if it was for memory not yet
 * committed, or committed by another thread meanwhile; the instruction is
 * then run again. Called in the signal handler. */
int lx_lazy_fault(uintptr_t addr, uintptr_t pc)
{
    static __thread uintptr_t last_addr, last_pc;
    static __thread int again;
    if (!npending && !nregs)
        return 0;
    int e = errno, r = 0;
    pthread_mutex_lock(&lock);
    struct region *g = at(addr);
    if (!g || g->prot == PROT_NONE || (pc >> 12 == addr >> 12 && !(g->prot & PROT_EXEC))) {
        /* not ours, or not allowed */
    } else if (committed(g, addr)) {
        /* Another thread was first, unless the protection forbids this
         * access: then the same instruction faults again and again. */
        again = addr == last_addr && pc == last_pc ? again + 1 : 0;
        r = (g->prot & PROT_WRITE) ? again < 64 : again < 2;
    } else {
        /* Faults that walk on in either direction get more each time. */
        uintptr_t c = addr & ~(CHUNK - 1);
        g->run = g->hi == c || g->lo == c + CHUNK ? (g->run < MAX_RUN ? 2 * g->run : MAX_RUN) : 1;
        uintptr_t a = c, b = c + CHUNK, more = (g->run - 1) * CHUNK;
        if (g->lo == c + CHUNK)
            a = c - g->start > more ? c - more : g->start;
        else
            b = g->end - c > more + CHUNK ? c + CHUNK + more : g->end;
        r = commit(g, a, b) == 0 || (more && commit(g, c, c + CHUNK) == 0);
        if (r) {
            g->lo = a;
            g->hi = b;
        }
    }
    last_addr = addr;
    last_pc = pc;
    pthread_mutex_unlock(&lock);
    errno = e;
    return r;
}

/* The host is about to read or write [addr, addr + len) for the guest. */
void lx_lazy_ready(const void *addr, size_t len)
{
    uintptr_t a = (uintptr_t)addr, end = a + len;
    if (!npending || !len || end < a)
        return;
    pthread_mutex_lock(&lock);
    for (size_t i = from(a); i < nregs && regs[i].start < end; i++)
        if (regs[i].state != FULL && regs[i].prot != PROT_NONE)
            commit(&regs[i], a > regs[i].start ? a : regs[i].start, end < regs[i].end ? end : regs[i].end);
    pthread_mutex_unlock(&lock);
}

void lx_lazy_ready_iov(const struct iovec *v, size_t n)
{
    for (size_t i = 0; npending && i < n; i++)
        lx_lazy_ready(v[i].iov_base, v[i].iov_len);
}

int lx_lazy_ready_args(const long a[6])
{
    int any = 0;
    for (int i = 0; i < 6; i++)
        any |= lx_filemap_fault((uintptr_t)a[i]);
    if (!npending)
        return any;
    pthread_mutex_lock(&lock);
    for (int i = 0; i < 6; i++) {
        struct region *g = at((uintptr_t)a[i]);
        if (g && g->prot != PROT_NONE && !committed(g, (uintptr_t)a[i]))
            any |= commit(g, (uintptr_t)a[i], (uintptr_t)a[i] + CHUNK) == 0;
    }
    pthread_mutex_unlock(&lock);
    return any;
}

/* The bytes from `a` (at most len) that are alike: *untouched says whether
 * they are uncommitted, all zero, and *prot their protection then. */
size_t lx_lazy_span(uintptr_t a, size_t len, int *untouched, int *prot)
{
    *untouched = 0;
    pthread_mutex_lock(&lock);
    size_t i = from(a), n = len;
    if (i < nregs && regs[i].start > a) {
        n = regs[i].start - a;
    } else if (i < nregs) {
        n = run_end(&regs[i], a) - a;
        *untouched = !committed(&regs[i], a);
        *prot = regs[i].prot;
    }
    pthread_mutex_unlock(&lock);
    return n < len ? n : len;
}

/* The bytes from `a` (at most len) that are alike in being tracked here or
 * not: *in says which. */
size_t lx_lazy_tracked(uintptr_t a, size_t len, int *in)
{
    pthread_mutex_lock(&lock);
    size_t i = from(a), n = len;
    *in = 0;
    if (i < nregs && regs[i].start > a) {
        n = regs[i].start - a;
    } else if (i < nregs) {
        n = regs[i].end - a;
        *in = 1;
    }
    pthread_mutex_unlock(&lock);
    return n < len ? n : len;
}

/* MADV_DONTNEED on the part of [a, end) that starts at a: the number of
 * bytes dealt with, 0 if `a` is not tracked (*next: up to where), or -1 if
 * the host refused. Whole chunks are given back to the host. */
long lx_lazy_discard(uintptr_t a, uintptr_t end, uintptr_t *next)
{
    long done = 0;
    pthread_mutex_lock(&lock);
    size_t i = from(a);
    if (i == nregs || regs[i].start > a) {
        *next = i < nregs && regs[i].start < end ? regs[i].start : end;
        pthread_mutex_unlock(&lock);
        return 0;
    }
    struct region *g = &regs[i];
    uintptr_t to = g->end < end ? g->end : end, s = (a + CHUNK - 1) & ~(CHUNK - 1), e = to & ~(CHUNK - 1);
    done = (long)(to - a);
    if (g->state == EMPTY)
        goto out;
    if (a == g->start)
        s = a;
    if (to == g->end)
        e = to;
    if (!lx_proc.patch || e <= s || e - s < MIN_LAZY)
        s = e = to; /* too little to give back: zero pages now */
    const int fl = MAP_PRIVATE | MAP_ANON | MAP_FIXED;
    for (int side = 0; side < 2; side++) { /* the edges: fresh pages where committed */
        uintptr_t p = side ? e : a, stop = side ? to : s;
        while (p < stop) {
            uintptr_t q = run_end(g, p);
            q = q < stop ? q : stop;
            if (committed(g, p) && mmap((void *)p, q - p, g->prot, fl, -1, 0) == MAP_FAILED)
                done = -1;
            p = q;
        }
    }
    if (s < e && done > 0) {
        if (g->state == FULL) { /* every chunk committed: now say which */
            size_t n = chunks(g);
            unsigned char *b = malloc(n / 8 + 1);
            if (!b) {
                done = -1;
                goto out;
            }
            memset(b, 0xff, n / 8 + 1);
            set_state(g, PARTLY);
            g->bits = b;
        }
        if (mmap((void *)s, e - s, PROT_NONE, fl, -1, 0) == MAP_FAILED) {
            done = -1;
        } else {
            for (size_t k = chunk_of(g, s); k <= chunk_of(g, e - 1); k++)
                g->bits[k / 8] &= (unsigned char)~(1 << (k % 8));
            if (s == g->start && e == g->end)
                set_state(g, EMPTY);
            g->run = 0;
        }
    }
out:
    pthread_mutex_unlock(&lock);
    return done;
}

/* Everything, for mlockall: what is locked has to be there. */
void lx_lazy_commit_all(void)
{
    pthread_mutex_lock(&lock);
    for (size_t i = 0; i < nregs; i++)
        if (regs[i].state != FULL && regs[i].prot != PROT_NONE)
            commit(&regs[i], regs[i].start, regs[i].end);
    pthread_mutex_unlock(&lock);
}
