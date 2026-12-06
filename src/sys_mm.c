/* Memory syscalls. Executable mappings are patched before they become
 * executable, so code loaded later (ld-musl, dlopen, JITs) is caught too. */
#include "lx_sys.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/uio.h>
#include <sys/stat.h>
#include <unistd.h>

static uintptr_t pg(uintptr_t v)
{
    uintptr_t ps = (uintptr_t)lx_pagesize();
    return (v + ps - 1) & ~(ps - 1);
}

static int prot_to_host(long p)
{
    int h = PROT_NONE;
    if (p & LX_PROT_READ) h |= PROT_READ;
    if (p & LX_PROT_WRITE) h |= PROT_WRITE;
    if (p & LX_PROT_EXEC) h |= PROT_EXEC;
    return h;
}

unsigned lx_mm_gen; /* changes with every mmap, munmap and mremap */

static pthread_mutex_t locks_mu; /* the mlock ranges, below */
static void wipe_child(void);
static void wipe_mark(uintptr_t lo, uintptr_t hi, int on);

void lx_mm_fork(int phase)
{
    if (phase == LX_FORK_PREPARE) {
        pthread_mutex_lock(&locks_mu);
    } else if (phase == LX_FORK_PARENT) {
        pthread_mutex_unlock(&locks_mu);
    } else {
        pthread_mutex_init(&locks_mu, NULL);
        wipe_child();
    }
}

/* Bytes of [off, off + len) of a file that the file backs, in whole pages
 * (all of len if fd is no file). */
static size_t file_span(int fd, off_t off, size_t len)
{
    struct stat st;
    if (fd < 0 || fstat(fd, &st) < 0 || !S_ISREG(st.st_mode))
        return len;
    size_t span = st.st_size > off ? pg((uintptr_t)(st.st_size - off)) : 0;
    return span < len ? span : len;
}

/* Linux maps files past their end (touching those pages raises SIGBUS);
 * ld.so maps a library's first segment with the length of the whole
 * library. QNX refuses (ENXIO), so map what the file backs over anonymous
 * memory for the whole length. */
static void *map_past_eof(void *addr, size_t len, int prot, int hflags, int fd, off_t off,
                          size_t span)
{
    int aflags = (hflags & ~MAP_SHARED) | MAP_PRIVATE | MAP_ANON;
    void *r = mmap(addr, len, prot, aflags, -1, 0);
    if (r == MAP_FAILED || span == 0)
        return r;
    if (mmap(r, span, prot, hflags | MAP_FIXED, fd, off) == MAP_FAILED) {
        int e = errno;
        munmap(r, len);
        errno = e;
        return MAP_FAILED;
    }
    return r;
}

static void map_locked(void *p, size_t len);
static int all_mapped(uintptr_t lo, uintptr_t hi);
static int any_locked(uintptr_t lo, uintptr_t hi);

/* Linux's vm.max_map_count: a process has at most 65530 mappings, and a
 * mapping or a split past that is ENOMEM (QNX has no such limit). Counted
 * roughly: one for each mapping the guest asks for where it does not name
 * the place (MAP_FIXED, which mostly reuses a reservation, is not
 * counted), less one for each munmap; the count starts with what a process
 * has before its first call. It errs low, never toward a false ENOMEM. */
#define LX_MAX_MAP_COUNT 65530
static int map_count = 32;

static int count_one(void *ctx, const struct lx_hmap *m)
{
    (void)m;
    (*(int *)ctx)++;
    return 0;
}

/* At the limit: count again from the host's list (one munmap may remove
 * several mappings and is counted as one), so a drifted count refuses
 * nothing. Whether the limit is reached. */
static int at_map_limit(void)
{
    if (__atomic_load_n(&map_count, __ATOMIC_RELAXED) < LX_MAX_MAP_COUNT)
        return 0;
    int n = 0;
    if (lx_host_map_each(count_one, &n, 0) == 0)
        __atomic_store_n(&map_count, n, __ATOMIC_RELAXED);
    return __atomic_load_n(&map_count, __ATOMIC_RELAXED) >= LX_MAX_MAP_COUNT;
}

long lx_sys_mmap(long *a)
{
    __atomic_add_fetch(&lx_mm_gen, 1, __ATOMIC_RELEASE); /* futex.c caches mappings */
    void *addr = (void *)a[0];
    size_t len = (size_t)a[1];
    long prot = a[2], flags = a[3];
    int fd = (int)a[4];
    off_t off = (off_t)a[5];

    /* Linux looks the file up before it checks anything else */
    if (!(flags & LX_MAP_ANONYMOUS) && (fd < 0 || (fcntl(fd, F_GETFD) < 0 && !lx_fd_special(fd))))
        return -LX_EBADF;
    long type = flags & 0xf; /* MAP_SHARED, MAP_PRIVATE or MAP_SHARED_VALIDATE */
    if (len == 0 || type < 1 || type > 3)
        return -LX_EINVAL;
    int counts = !(flags & LX_MAP_FIXED);
    if (counts && at_map_limit())
        return -LX_ENOMEM;
    if (type == 3 && (flags & ~LX_MAP_KNOWN & ~((flags & LX_MAP_HUGETLB) ? 0xfc000000L : 0)))
        return -LX_EOPNOTSUPP; /* MAP_SYNC among them: no DAX here */
    int hflags = (flags & LX_MAP_SHARED) ? MAP_SHARED : MAP_PRIVATE;
    if (flags & LX_MAP_FIXED)
        hflags |= MAP_FIXED;
    if (flags & LX_MAP_ANONYMOUS) {
        hflags |= MAP_ANON;
        fd = -1;
        off = 0;
    } else if (LX_FD_OPATH(fd)) {
        return -LX_EBADF;
    } else if ((flags & LX_MAP_SHARED) && (prot & LX_PROT_WRITE) && LX_FD_RDONLY(fd)) {
        return -LX_EACCES;
    } else if (lx_seals_on && (flags & LX_MAP_SHARED) && lx_seal_check_map(fd, (prot & LX_PROT_WRITE) != 0) < 0) {
        return -LX_EPERM;
    } else if (fd >= 0 && lx_fd_special(fd)) {
        int mfd;
        off_t moff;
        int u = lx_uring_mmap(fd, (uint64_t)off, len, &mfd, &moff);
        if (u < 0)
            return -LX_EINVAL;
        if (u) { /* the rings: their memory object, shared */
            void *r = mmap(addr, len, prot_to_host(prot), MAP_SHARED | (hflags & MAP_FIXED), mfd, moff);
            if (r == MAP_FAILED)
                return lx_err(errno);
            lx_lazy_forget(r, len);
            lx_filemap_drop((uintptr_t)r, len);
            return (long)(uintptr_t)r;
        }
    }
#ifdef MAP_NORESERVE
    if (flags & LX_MAP_NORESERVE)
        hflags |= MAP_NORESERVE;
#endif

    /* Map writable first if code in it will need patching. */
    int want = prot_to_host(prot);
    int patch = (prot & LX_PROT_EXEC) && !(flags & LX_MAP_SHARED);
    int first = patch ? (want | PROT_READ | PROT_WRITE) & ~PROT_EXEC : want;

    size_t span = file_span(fd, off, len);
    void *r;
    if ((flags & LX_MAP_ANONYMOUS) && !(flags & LX_MAP_SHARED)) {
        r = lx_lazy_map(addr, len, first, hflags);
    } else if (fd >= 0 && (hflags & MAP_SHARED)) {
        r = lx_filemap_map(addr, len, first, hflags, fd, off);
        if (r != MAP_FAILED)
            lx_lazy_forget(r, len);
    } else {
        r = mmap(addr, len, first, hflags, fd, off);
        if (r == MAP_FAILED && errno == ENXIO && span < len)
            r = map_past_eof(addr, len, first, hflags, fd, off, span);
        if (r != MAP_FAILED)
            lx_lazy_forget(r, len);
    }
    if (r == MAP_FAILED)
        return lx_err(errno);
    if ((flags & LX_MAP_FIXED_NOREPLACE) && addr && r != addr) {
        lx_lazy_forget(r, len);
        lx_filemap_drop((uintptr_t)r, len);
        munmap(r, len);
        return -LX_EEXIST;
    }
    if (fd < 0 || !(hflags & MAP_SHARED))
        lx_filemap_drop((uintptr_t)r, len);
    if (patch) {
        /* Only scan pages backed by the file: touching pages past EOF raises
         * SIGBUS (see map_past_eof). */
        size_t n = lx_patch_mapping(fd, (uint64_t)off, r, span);
        LXLOG(1, "mmap exec %p+%#zx: patched %zu syscall sites", r, span, n);
        if (lx_lazy_protect(r, len, want) < 0) {
            long e = lx_err(errno);
            lx_lazy_forget(r, len);
            munmap(r, len);
            return e;
        }
    }
    if (flags & LX_MAP_LOCKED)
        map_locked(r, len);
    if (lx_seals_maps && (flags & LX_MAP_FIXED))
        lx_seal_unmapped((uintptr_t)r, pg(len)); /* what was mapped there is gone */
    if (lx_seals_maps && fd >= 0 && (hflags & MAP_SHARED))
        lx_seal_mapped(fd, (uintptr_t)r, pg(len), (prot & LX_PROT_WRITE) != 0);
    if (counts)
        __atomic_add_fetch(&map_count, 1, __ATOMIC_RELAXED);
    if ((flags & LX_MAP_ANONYMOUS) && (flags & LX_MAP_SHARED)) /* committed at once on QNX */
        __atomic_add_fetch(&lx_anon_grown, (uint64_t)len, __ATOMIC_RELAXED);
    return (long)(uintptr_t)r;
}

long lx_sys_munmap(long *a)
{
    __atomic_add_fetch(&lx_mm_gen, 1, __ATOMIC_RELEASE); /* futex.c caches mappings */
    if ((uintptr_t)a[0] % (uintptr_t)lx_pagesize() || !a[1])
        return -LX_EINVAL;
    size_t page = (size_t)lx_pagesize();
    if (__atomic_load_n(&map_count, __ATOMIC_RELAXED) >= LX_MAX_MAP_COUNT && (uintptr_t)a[0] >= page &&
        at_map_limit() &&
        all_mapped((uintptr_t)a[0] - page, (uintptr_t)a[0]) &&
        all_mapped((uintptr_t)a[0] + pg((size_t)a[1]), (uintptr_t)a[0] + pg((size_t)a[1]) + page))
        return -LX_ENOMEM; /* a hole in a mapping would make one more */
    lx_filemap_drop((uintptr_t)a[0], pg((uintptr_t)a[1]));
    if (lx_lazy_unmap((void *)a[0], (size_t)a[1]) < 0)
        return lx_err(errno);
    int c = __atomic_load_n(&map_count, __ATOMIC_RELAXED);
    while (c > 0 && !__atomic_compare_exchange_n(&map_count, &c, c - 1, 0, __ATOMIC_RELAXED, __ATOMIC_RELAXED))
        ;
    lx_mm_unlocked((uintptr_t)a[0], (size_t)a[1]);
    if (lx_seals_maps)
        lx_seal_unmapped((uintptr_t)a[0], pg((size_t)a[1]));
    return 0;
}

long lx_sys_mprotect(long *a)
{
    void *addr = (void *)a[0];
    size_t len = (size_t)a[1];
    long prot = a[2];
    if (lx_seals_on && (prot & LX_PROT_WRITE)) {
        long e = lx_seal_check_protect((uintptr_t)addr, len);
        if (e)
            return e;
    }
    if (prot & LX_PROT_EXEC) {
        /* Becoming executable: patch first. Patching is idempotent, so
         * regions that were already patched are left as they are. Another
         * thread may be running code there (a JIT adds to a page of it):
         * the pages stay executable meanwhile, where the host allows it. */
        if (lx_lazy_protect(addr, len, PROT_READ | PROT_WRITE | PROT_EXEC) == 0 ||
            lx_lazy_protect(addr, len, PROT_READ | PROT_WRITE) == 0)
            lx_patch_region(addr, len);
    }
    if (lx_lazy_protect(addr, len, prot_to_host(prot)) < 0)
        return lx_err(errno);
    lx_filemap_protect((uintptr_t)addr, pg(len), prot_to_host(prot));
    return 0;
}

/* mremap (QNX has none). Shrinking unmaps the tail. Growing first tries to
 * extend in place; otherwise, with MREMAP_MAYMOVE or MREMAP_FIXED, the
 * mapping moves. A shared file mapping is mapped again from its file
 * (filemap.c), so it stays shared; anything else is copied into a private
 * read-write mapping (glibc's realloc of large blocks needs no more). */
#define LX_MREMAP_MAYMOVE 1
#define LX_MREMAP_FIXED 2

struct move {
    void *to;
    const void *from;
    size_t len;
};

static long move_fn(void *ctx)
{
    struct move *m = ctx;
    for (size_t at = 0; at < m->len;) { /* what was never touched stays so */
        int untouched, prot;
        size_t n = lx_lazy_span((uintptr_t)m->from + at, m->len - at, &untouched, &prot);
        if (!untouched)
            memcpy((char *)m->to + at, (const char *)m->from + at, n);
        at += n;
    }
    return 0;
}

static void drop_map(void *addr, size_t len)
{
    lx_lazy_unmap(addr, len);
}

long lx_sys_mremap(long *a)
{
    __atomic_add_fetch(&lx_mm_gen, 1, __ATOMIC_RELEASE); /* futex.c caches mappings */
    uintptr_t old = (uintptr_t)a[0];
    size_t old_len = pg((uintptr_t)a[1]), new_len = pg((uintptr_t)a[2]);
    long flags = a[3];
    uintptr_t want = (uintptr_t)a[4];
    uintptr_t ps = (uintptr_t)lx_pagesize();
    if ((old & (ps - 1)) || new_len == 0 || (flags & ~(LX_MREMAP_MAYMOVE | LX_MREMAP_FIXED)) ||
        ((flags & LX_MREMAP_FIXED) && (!(flags & LX_MREMAP_MAYMOVE) || (want & (ps - 1)) ||
                                       (want < old + old_len && old < want + new_len))))
        return -LX_EINVAL;
    if (old_len && !all_mapped(old, old + old_len))
        return -LX_EFAULT;

    void *moved;
    if (lx_filemap_remap(old, old_len, new_len, (flags & LX_MREMAP_FIXED) != 0, (void *)want,
                         (flags & LX_MREMAP_MAYMOVE) != 0, &moved)) {
        if (moved == MAP_FAILED)
            return lx_err(errno);
        /* (The old range was a shared mapping, never a region: forgetting
         * it now could drop another thread's new one there.) */
        lx_lazy_forget(moved, new_len);
        return (long)(uintptr_t)moved;
    }

    if (!(flags & LX_MREMAP_FIXED) && new_len <= old_len) {
        if (new_len < old_len)
            drop_map((void *)(old + new_len), old_len - new_len);
        return (long)old;
    }
    if (!(flags & LX_MREMAP_FIXED)) {
        void *ext = (void *)(old + old_len);
        void *x = lx_lazy_map(ext, new_len - old_len, PROT_READ | PROT_WRITE, 0);
        if (x == ext)
            return (long)old;
        if (x != MAP_FAILED)
            drop_map(x, new_len - old_len);
        if (!(flags & LX_MREMAP_MAYMOVE))
            return -LX_ENOMEM;
    }
    void *hint = (flags & LX_MREMAP_FIXED) ? (void *)want : NULL;
    int fixed = (flags & LX_MREMAP_FIXED) ? MAP_FIXED : 0;
    void *n = lx_lazy_map(hint, new_len, PROT_READ | PROT_WRITE, fixed);
    if (n == MAP_FAILED)
        return -LX_ENOMEM;
    lx_filemap_drop((uintptr_t)n, new_len);
    struct move mv = {n, (const void *)old, old_len < new_len ? old_len : new_len};
    if (lx_guest_try(move_fn, &mv)) { /* a page of the old range cannot be read */
        drop_map(n, new_len);
        return -LX_EFAULT;
    }
    drop_map((void *)old, old_len);
    return (long)(uintptr_t)n;
}

long lx_sys_msync(long *a)
{
    uintptr_t addr = (uintptr_t)a[0], ps = (uintptr_t)lx_pagesize();
    if ((addr & (ps - 1)) || (a[2] & ~7L) || ((a[2] & 1) && (a[2] & 4)))
        return -LX_EINVAL;
    if ((a[2] & 2) && any_locked(addr, pg(addr + (size_t)a[1])))
        return -LX_EBUSY; /* MS_INVALIDATE on locked pages */
    int f = 0;
    if (a[2] & 1) f |= MS_ASYNC;
    if (a[2] & 2) f |= MS_INVALIDATE;
    if (a[2] & 4) f |= MS_SYNC;
    LX_RET(msync((void *)a[0], (size_t)a[1], f));
}

/* madvise. MADV_DONTNEED must leave private anonymous pages zero, as
 * allocators count on (glibc's calloc in thread arenas, jemalloc): such
 * ranges are mapped afresh. Shared and file pages keep their contents
 * (Linux would reread private file pages; that is not done). The rest is
 * advice. */
struct dontneed {
    uintptr_t start, end;
    uintptr_t covered;  /* mapped bytes seen in the range */
    long err;
};

static int dontneed_one(void *ctx, const struct lx_hmap *m)
{
    struct dontneed *d = ctx;
    if (m->end <= d->start)
        return 0;
    if (m->start >= d->end)
        return 1;
    uintptr_t s = m->start > d->start ? m->start : d->start;
    uintptr_t e = m->end < d->end ? m->end : d->end;
    d->covered += e - s;
    if (m->shared || !m->anon)
        return 0;
    if (!m->prot) /* nothing can have been written there */
        return 0;
    void *p = mmap((void *)s, e - s, m->prot, MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0);
    if (p == MAP_FAILED)
        d->err = lx_err(errno);
    return 0;
}

/* What Linux refuses with EINVAL for the kind of memory: MADV_DONTNEED on
 * locked pages, MADV_WIPEONFORK on anything but private anonymous memory
 * (which is lazy.c's), MADV_REMOVE on anything but shared writable memory. */
struct remove_ok {
    uintptr_t lo, hi;
    int bad;
};

static int remove_one(void *ctx, const struct lx_hmap *m)
{
    struct remove_ok *r = ctx;
    if (m->end <= r->lo)
        return 0;
    if (m->start >= r->hi)
        return 1;
    if (!m->shared || !(m->prot & PROT_WRITE))
        r->bad = 1;
    return 0;
}

static long advice_check(uintptr_t lo, uintptr_t hi, long advice)
{
    if (advice == 4 && any_locked(lo, hi))
        return -LX_EINVAL;
    if (advice == 18 || advice == 9) { /* MADV_WIPEONFORK, MADV_REMOVE */
        for (uintptr_t at = lo; at < hi;) {
            int in;
            size_t n = lx_lazy_tracked(at, hi - at, &in);
            if (in != (advice == 18))
                return -LX_EINVAL;
            at += n;
        }
    }
    if (advice == 9) {
        struct remove_ok r = {lo, hi, 0};
        if (lx_host_map_each(remove_one, &r, 0) == 0 && r.bad)
            return -LX_EINVAL;
    }
    return 0;
}

long lx_sys_madvise(long *a)
{
    uintptr_t addr = (uintptr_t)a[0], page = (uintptr_t)lx_pagesize();
    size_t len = (size_t)a[1];
    long advice = a[2];
    if (addr & (page - 1))
        return -LX_EINVAL;
    switch (advice) {
    case 8: /* MADV_FREE: as from a kernel without it; callers then use MADV_DONTNEED */
        return -LX_EINVAL;
    case 12: case 13: /* MADV_MERGEABLE, MADV_UNMERGEABLE: no KSM (config.gz) */
        return -LX_EINVAL;
    case 0: case 1: case 2: case 3: case 9: case 10: case 11:
    case 14: case 15: case 16: case 17: case 18: case 19: case 20: case 21: case 22: case 23:
        break;
    case 4: /* MADV_DONTNEED */
        break;
    case 100: case 101: /* MADV_HWPOISON, MADV_SOFT_OFFLINE */
        return lx_cred_root() ? -LX_EINVAL : -LX_EPERM;
    default:
        return -LX_EINVAL;
    }
    if (len == 0)
        return 0;
    uintptr_t end = (addr + len + page - 1) & ~(page - 1);
    if (end < addr)
        return -LX_EINVAL;
    long e = advice_check(addr, end, advice);
    if (e)
        return e;
    if (advice == 18 || advice == 19) /* MADV_WIPEONFORK, MADV_KEEPONFORK */
        wipe_mark(addr, end, advice == 18);
    if (advice != 4)
        return all_mapped(addr, end) ? 0 : -LX_ENOMEM;
    long err = 0;
    for (uintptr_t at = addr; at < end;) {
        uintptr_t next;
        long n = lx_lazy_discard(at, end, &next);
        if (n < 0)
            return -LX_ENOMEM;
        if (n == 0) { /* not the guest's anonymous memory: ask the host what it is */
#if !LX_HOST_QNX
            if (madvise((void *)at, next - at, MADV_DONTNEED) < 0)
                err = lx_err(errno);
            at = next;
            continue;
#endif
            struct dontneed d = {at, next, 0, 0};
            if (lx_host_map_each(dontneed_one, &d, 0) == 0)
                err = d.err ? d.err : d.covered < next - at ? -LX_ENOMEM : err;
            at = next;
            continue;
        }
        at += (uintptr_t)n;
    }
    return err;
}

static __attribute__((unused)) int page_zero(uintptr_t p, size_t page)
{
    const uint64_t *w = (const uint64_t *)p;
    for (size_t i = 0; i < page / 8; i++)
        if (w[i])
            return 0;
    return 1;
}

/* cachestat (Linux 6.5). QNX shows no page cache: every page of a file
 * within its size counts as cached (as mincore reports pages resident),
 * none as dirty, under writeback or evicted. Anything but a file or a
 * memory object has none. */
struct lx_cachestat_range {
    uint64_t off, len; /* len 0: to the end */
};
struct lx_cachestat {
    uint64_t nr_cache, nr_dirty, nr_writeback, nr_evicted, nr_recently_evicted;
};

long lx_sys_cachestat(long *a)
{
    int fd = (int)a[0];
    if ((fcntl(fd, F_GETFD) < 0 && !lx_fd_special(fd)) || LX_FD_OPATH(fd))
        return -LX_EBADF;
    struct lx_cachestat_range r = *(const volatile struct lx_cachestat_range *)a[1]; /* EFAULT first */
    if ((unsigned)a[3])
        return -LX_EINVAL;
    struct lx_cachestat cs = {0};
    struct stat st;
    if (!lx_fd_special(fd) && fstat(fd, &st) == 0 && !S_ISDIR(st.st_mode) && !S_ISCHR(st.st_mode) &&
        !S_ISBLK(st.st_mode) && !S_ISFIFO(st.st_mode) && !S_ISSOCK(st.st_mode) && st.st_size > 0) {
        uint64_t ps = (uint64_t)lx_pagesize(), size = (uint64_t)st.st_size;
        uint64_t end = r.len == 0 || r.off + r.len < r.off || r.off + r.len > size ? size : r.off + r.len;
        uint64_t first = r.off / ps, last = (end + ps - 1) / ps;
        if (r.off < size && last > first)
            cs.nr_cache = last - first;
    }
    *(volatile struct lx_cachestat *)a[2] = cs;
    return 0;
}

/* mincore: which pages are resident. Programs use it to probe whether an
 * address range is mapped (ENOMEM if not). QNX has no mincore; msync
 * reports unmapped pages the same way, and mapped ones count as resident,
 * except in the guest's private anonymous memory: there a page lazy.c has
 * not given yet, or (as QNX gives small mappings whole) one that is all
 * zero and not locked, is one Linux would not have yet either. */
long lx_sys_mincore(long *a)
{
    uintptr_t addr = (uintptr_t)a[0];
    size_t len = (size_t)a[1], page = (size_t)lx_pagesize();
    unsigned char *vec = (unsigned char *)a[2];
    if (addr & (page - 1))
        return -LX_EINVAL;
#if LX_HOST_QNX
    uintptr_t end = pg(addr + len);
    if (len && (end < addr || addr + len < addr || !all_mapped(addr, end)))
        return -LX_ENOMEM;
    memset(vec, 1, (len + page - 1) / page);
    for (uintptr_t at = addr; at < end;) {
        int in;
        size_t n = lx_lazy_tracked(at, end - at, &in);
        for (uintptr_t q = at; in && q < at + n;) {
            int untouched, prot;
            size_t k = lx_lazy_span(q, at + n - q, &untouched, &prot);
            if (untouched) {
                memset(vec + (q - addr) / page, 0, k / page);
            } else if ((prot & PROT_READ) && lx_mm_locked_in(q, q + k) < k) {
                for (uintptr_t p = q; p < q + k; p += page)
                    if (page_zero(p, page) && !lx_mm_locked_in(p, p + page))
                        vec[(p - addr) / page] = 0;
            }
            q += k;
        }
        at += n;
    }
    return 0;
#else
    LX_RET(mincore((void *)addr, len, vec));
#endif
}

/* remap_file_pages: as Linux has done it since 3.16, by mapping the pages
 * asked for over the range with mmap. The range must lie in one shared
 * file mapping; prot must be 0 and flags at most MAP_NONBLOCK. */
struct remap_find {
    uintptr_t lo, hi;
    struct lx_hmap m;
    int found;
};

static int remap_one(void *ctx, const struct lx_hmap *m)
{
    struct remap_find *f = ctx;
    if (m->start <= f->lo && f->lo < m->end) {
        f->m = *m;
        f->found = 1;
        return 1;
    }
    return 0;
}

long lx_sys_remap_file_pages(long *a)
{
    uintptr_t ps = (uintptr_t)lx_pagesize();
    uintptr_t lo = (uintptr_t)a[0] & ~(ps - 1), hi = pg((uintptr_t)a[0] + (size_t)a[1]);
    if (a[2] != 0 || (a[4] & ~(long)LX_MAP_NONBLOCK) || hi <= lo || (uint64_t)a[3] > (uint64_t)INT64_MAX / ps)
        return -LX_EINVAL;
    struct remap_find f = {.lo = lo, .hi = hi};
    lx_host_map_each(remap_one, &f, 1);
    if (!f.found || !f.m.shared || f.m.anon || !f.m.path[0] || f.m.end < hi)
        return -LX_EINVAL;
    int fd = open(f.m.path, (f.m.prot & PROT_WRITE) ? O_RDWR : O_RDONLY);
    if (fd < 0)
        return lx_err(errno);
    void *r = mmap((void *)lo, hi - lo, f.m.prot, MAP_SHARED | MAP_FIXED, fd, (off_t)((uint64_t)a[3] * ps));
    int e = errno;
    close(fd);
    if (r == MAP_FAILED)
        return lx_err(e);
    lx_mm_gen++;
    return 0;
}

/* brk: the program break lives right after the executable's image. */
long lx_sys_brk(long *a)
{
    uintptr_t want = (uintptr_t)a[0];
    if (want <= lx_proc.brk_start)
        return (long)lx_proc.brk_cur;
    if (want > lx_proc.brk_mapped) {
        uintptr_t end = pg(want);
        size_t len = end - lx_proc.brk_mapped;
        void *hint = (void *)lx_proc.brk_mapped;
        void *r = lx_lazy_map(hint, len, PROT_READ | PROT_WRITE, 0);
        if (r == MAP_FAILED)
            return (long)lx_proc.brk_cur;
        if (r != hint) {
            /* Someone else lives there; refuse to grow (the libc then
             * falls back to mmap for its heap). */
            drop_map(r, len);
            return (long)lx_proc.brk_cur;
        }
        lx_proc.brk_mapped = end;
    } else if (pg(want) < pg(lx_proc.brk_cur)) {
        /* Shrunk: the memory goes back, the addresses stay reserved. */
        uintptr_t next;
        lx_lazy_discard(pg(want), lx_proc.brk_mapped, &next);
    }
    lx_proc.brk_cur = want;
    return (long)want;
}

/* ---- mlock ---------------------------------------------------------------
 * Carried out by the host; the locked ranges are also kept here, merged,
 * for VmLck in /proc/self/status (which Linux tools and tests read back).
 * Unmapping a range unlocks it, as on Linux. */

#define LOCKS 128
struct range {
    uintptr_t lo, hi;
};
static struct range locks[LOCKS];
static int nlocks, lock_all; /* lock_all: mlockall(MCL_CURRENT) in force */
/* MADV_WIPEONFORK: ranges a child gets zero (under locks_mu too) */
static struct range wipes[LOCKS];
static int nwipes;
static pthread_mutex_t locks_mu = PTHREAD_MUTEX_INITIALIZER;

static void ranges_cut(struct range *r, int *nr, uintptr_t lo, uintptr_t hi) /* locks_mu held */
{
    static struct range out[LOCKS]; /* a split may make two of one */
    int n = 0;
    for (int i = 0; i < *nr; i++) {
        uintptr_t a = r[i].lo, b = r[i].hi;
        if (b <= lo || a >= hi) {
            if (n < LOCKS)
                out[n].lo = a, out[n++].hi = b;
            continue;
        }
        if (a < lo && n < LOCKS)
            out[n].lo = a, out[n++].hi = lo;
        if (b > hi && n < LOCKS)
            out[n].lo = hi, out[n++].hi = b;
    }
    memcpy(r, out, sizeof(out[0]) * (size_t)n);
    *nr = n;
}

static void ranges_add(struct range *r, int *nr, uintptr_t lo, uintptr_t hi) /* locks_mu held */
{
    ranges_cut(r, nr, lo, hi);
    for (int i = 0; i < *nr; i++) /* join neighbours */
        if (r[i].hi == lo || r[i].lo == hi) {
            lo = r[i].lo < lo ? r[i].lo : lo;
            hi = r[i].hi > hi ? r[i].hi : hi;
            r[i] = r[--*nr];
            i = -1;
        }
    if (*nr < LOCKS)
        r[*nr].lo = lo, r[(*nr)++].hi = hi;
}

static void locks_cut(uintptr_t lo, uintptr_t hi) { ranges_cut(locks, &nlocks, lo, hi); }
static void locks_add(uintptr_t lo, uintptr_t hi) { ranges_add(locks, &nlocks, lo, hi); }

/* MADV_WIPEONFORK and MADV_KEEPONFORK. */
static void wipe_mark(uintptr_t lo, uintptr_t hi, int on)
{
    pthread_mutex_lock(&locks_mu);
    if (on)
        ranges_add(wipes, &nwipes, lo, hi);
    else
        ranges_cut(wipes, &nwipes, lo, hi);
    pthread_mutex_unlock(&locks_mu);
}

/* In the child: the ranges marked are mapped afresh, zero, with the
 * protection lazy.c knows for them (they are its memory). */
static void wipe_child(void)
{
    for (int i = 0; i < nwipes; i++)
        for (uintptr_t at = wipes[i].lo; at < wipes[i].hi;) {
            int untouched, prot = PROT_READ | PROT_WRITE;
            size_t n = lx_lazy_span(at, wipes[i].hi - at, &untouched, &prot);
            if (!untouched)
                mmap((void *)at, n, prot, MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0);
            at += n;
        }
}

uint64_t lx_mm_locked_bytes(uint64_t vsize)
{
    pthread_mutex_lock(&locks_mu);
    uint64_t n = 0;
    for (int i = 0; i < nlocks; i++)
        n += locks[i].hi - locks[i].lo;
    if (lock_all && vsize > n)
        n = vsize;
    pthread_mutex_unlock(&locks_mu);
    return n;
}

void lx_mm_unlocked(uintptr_t addr, size_t len)
{
    pthread_mutex_lock(&locks_mu);
    locks_cut(addr, pg(addr + len));
    ranges_cut(wipes, &nwipes, addr, pg(addr + len));
    pthread_mutex_unlock(&locks_mu);
}

/* RLIMIT_MEMLOCK, as Linux applies it to a caller without CAP_IPC_LOCK:
 * a limit of 0 forbids locking (EPERM), and what would be locked past it
 * is refused (ENOMEM). QNX does not page memory out, so within the limit
 * a lock the host refuses an unprivileged caller is only recorded. */
#define CAP_IPC_LOCK 14

static long lock_limit(uint64_t more)
{
    if (lx_cap_has(CAP_IPC_LOCK))
        return 0;
    uint64_t lim = lx_rlimit_cur(LX_RLIMIT_MEMLOCK);
    if (lim == 0)
        return -LX_EPERM;
    if (lim != LX_RLIM_INFINITY && lx_mm_locked_bytes(0) + more > lim)
        return -LX_ENOMEM;
    return 0;
}

/* Bytes of [lo, hi) already locked (locks_mu held). */
static uint64_t locked_in(uintptr_t lo, uintptr_t hi)
{
    uint64_t n = 0;
    for (int i = 0; i < nlocks; i++) {
        uintptr_t a = locks[i].lo > lo ? locks[i].lo : lo, b = locks[i].hi < hi ? locks[i].hi : hi;
        if (b > a)
            n += b - a;
    }
    return n;
}

/* Whether all of [lo, hi) is mapped (QNX's mlock says EPERM where not).
 * The guest's private anonymous memory is lazy.c's; for the rest QNX's
 * msync says ENOMEM where nothing is mapped (and where PROT_NONE is, which
 * lazy.c's uncommitted memory is). */
static int all_mapped(uintptr_t lo, uintptr_t hi)
{
    if (hi < lo) /* past the end of the address space */
        return 0;
#if LX_HOST_QNX
    for (uintptr_t at = lo; at < hi;) {
        int in;
        size_t n = lx_lazy_tracked(at, hi - at, &in);
        if (!in && msync((void *)at, n, MS_ASYNC) < 0 && errno == ENOMEM)
            return 0;
        at += n;
    }
    return 1;
#else
    (void)lo, (void)hi;
    return 1;
#endif
}

/* Bytes of [lo, hi) locked (/proc/self/smaps). */
uint64_t lx_mm_locked_in(uintptr_t lo, uintptr_t hi)
{
    pthread_mutex_lock(&locks_mu);
    uint64_t n = lock_all ? hi - lo : locked_in(lo, hi);
    pthread_mutex_unlock(&locks_mu);
    return n;
}

/* From lo, where the run that is all locked or all not ends (by hi);
 * *locked says which (/proc/self/maps splits mappings there, as Linux's
 * VM_LOCKED does). */
uintptr_t lx_mm_lock_run(uintptr_t lo, uintptr_t hi, int *locked)
{
    pthread_mutex_lock(&locks_mu);
    uintptr_t end = hi;
    int in = lock_all;
    for (int i = 0; !lock_all && i < nlocks; i++)
        if (locks[i].lo <= lo && lo < locks[i].hi) {
            in = 1;
            if (locks[i].hi < end)
                end = locks[i].hi;
        }
    for (int i = 0; !in && i < nlocks; i++)
        if (locks[i].lo > lo && locks[i].lo < end)
            end = locks[i].lo;
    pthread_mutex_unlock(&locks_mu);
    *locked = in;
    return end;
}

static int any_locked(uintptr_t lo, uintptr_t hi)
{
    pthread_mutex_lock(&locks_mu);
    int r = lock_all || locked_in(lo, hi) > 0;
    pthread_mutex_unlock(&locks_mu);
    return r;
}

static long lock_range(long *a, int lock)
{
    uintptr_t ps = (uintptr_t)lx_pagesize();
    uintptr_t lo = (uintptr_t)a[0] & ~(ps - 1), hi = pg((uintptr_t)a[0] + (size_t)a[1]);
    if (hi < lo)
        return -LX_EINVAL;
    if (hi == lo)
        return 0;
    if (lock) {
        pthread_mutex_lock(&locks_mu);
        uint64_t have = locked_in(lo, hi);
        pthread_mutex_unlock(&locks_mu);
        long e = lock_limit(hi - lo - have);
        if (e)
            return e;
    }
    if (!all_mapped(lo, hi))
        return -LX_ENOMEM;
    if (lock)
        lx_lazy_ready((void *)lo, hi - lo);
    int r = lock ? mlock((void *)lo, hi - lo) : munlock((void *)lo, hi - lo);
    if (r < 0 && errno != EPERM)
        return errno == EAGAIN ? -LX_EAGAIN : -LX_ENOMEM;
    pthread_mutex_lock(&locks_mu);
    if (lock)
        locks_add(lo, hi);
    else
        locks_cut(lo, hi);
    pthread_mutex_unlock(&locks_mu);
    return 0;
}

/* MAP_LOCKED: locked if it can be, as on Linux (where failing to lock
 * does not fail the mmap). */
static void map_locked(void *p, size_t len)
{
    uintptr_t lo = (uintptr_t)p, hi = pg(lo + len);
    if (lock_limit(hi - lo))
        return;
    lx_lazy_ready(p, hi - lo);
    if (mlock(p, hi - lo) < 0 && errno != EPERM)
        return;
    pthread_mutex_lock(&locks_mu);
    locks_add(lo, hi);
    pthread_mutex_unlock(&locks_mu);
}

long lx_sys_mlock(long *a) { return lock_range(a, 1); }
long lx_sys_munlock(long *a) { return lock_range(a, 0); }

long lx_sys_mlock2(long *a)
{
    if (a[2] & ~1L) /* MLOCK_ONFAULT */
        return -LX_EINVAL;
    return lock_range(a, 1);
}

static int sum_map(void *ctx, const struct lx_hmap *m)
{
    *(uint64_t *)ctx += m->end - m->start;
    return 0;
}

long lx_sys_mlockall(long *a)
{
    long f = a[0];
    if (!f || (f & ~7L) || f == 4) /* MCL_CURRENT 1, MCL_FUTURE 2, MCL_ONFAULT 4 */
        return -LX_EINVAL;
    long e = lock_limit(0);
    if (!e && (f & 1)) {
        uint64_t vsize = 0;
        if (lx_host_map_each(sum_map, &vsize, 0) == 0)
            e = lock_limit(vsize > lx_mm_locked_bytes(0) ? vsize - lx_mm_locked_bytes(0) : 0);
    }
    if (e)
        return e;
    if (f & 1)
        lx_lazy_commit_all();
    if (mlockall(((f & 1) ? MCL_CURRENT : 0) | ((f & 2) ? MCL_FUTURE : 0)) < 0 && errno != EPERM)
        return -LX_ENOMEM;
    if (f & 1) {
        pthread_mutex_lock(&locks_mu);
        lock_all = 1;
        pthread_mutex_unlock(&locks_mu);
    }
    return 0;
}

long lx_sys_munlockall(long *a)
{
    (void)a;
    if (munlockall() < 0)
        return lx_err(errno);
    pthread_mutex_lock(&locks_mu);
    nlocks = lock_all = 0;
    pthread_mutex_unlock(&locks_mu);
    return 0;
}

/* process_vm_readv and process_vm_writev. A bad address part way gives
 * what was copied so far. */
struct vm_copy {
    const struct iovec *local, *remote;
    unsigned long nlocal, nremote;
    int write;
    volatile long done;
};

static long vm_copy(void *arg)
{
    struct vm_copy *c = arg;
    size_t lo = 0, ro = 0;
    unsigned long l = 0, r = 0;
    while (l < c->nlocal && r < c->nremote) {
        size_t ln = c->local[l].iov_len - lo, rn = c->remote[r].iov_len - ro;
        size_t n = ln < rn ? ln : rn;
        n = n < 4096 ? n : 4096;
        char *lp = (char *)c->local[l].iov_base + lo, *rp = (char *)c->remote[r].iov_base + ro;
        memcpy(c->write ? rp : lp, c->write ? lp : rp, n);
        c->done += (long)n;
        if ((lo += n) == c->local[l].iov_len)
            l++, lo = 0;
        if ((ro += n) == c->remote[r].iov_len)
            r++, ro = 0;
    }
    return 0;
}

/* Another process's memory (a tracer's, mostly): through the host's view
 * of it (ptrace.c). */
static long vm_other(long *a, int write)
{
    const struct iovec *lv = (const struct iovec *)a[1], *rv = (const struct iovec *)a[3];
    unsigned long nl = (unsigned long)a[2], nr = (unsigned long)a[4], l = 0, r = 0;
    size_t lo = 0, ro = 0;
    long done = 0;
    while (l < nl && r < nr) {
        size_t ln = lv[l].iov_len - lo, rn = rv[r].iov_len - ro;
        size_t n = ln < rn ? ln : rn;
        if (n) {
            /* The host may stop at the end of one of its mappings: go on
             * from there until it fails. */
            long got = lx_trace_mem((int)a[0], (uintptr_t)rv[r].iov_base + ro, (char *)lv[l].iov_base + lo, n, write);
            if (got <= 0)
                return done ? done : got;
            done += got;
            n = (size_t)got;
        }
        if ((lo += n) == lv[l].iov_len)
            l++, lo = 0;
        if ((ro += n) == rv[r].iov_len)
            r++, ro = 0;
    }
    return done;
}

static long process_vm(long *a, int write)
{
    if (a[5] || (unsigned long)a[2] > 1024 || (unsigned long)a[4] > 1024)
        return -LX_EINVAL;
    for (int side = 0; side < 2; side++) { /* each side's lengths add up to an ssize_t */
        const struct iovec *v = (const struct iovec *)a[side ? 3 : 1];
        size_t sum = 0;
        for (unsigned long i = 0; i < (unsigned long)a[side ? 4 : 2]; i++) {
            if (v[i].iov_len > (size_t)SSIZE_MAX - sum)
                return -LX_EINVAL;
            sum += v[i].iov_len;
        }
    }
    if (a[0] != lx_getpid())
        return vm_other(a, write);
    struct vm_copy c = {.local = (const struct iovec *)a[1], .nlocal = (unsigned long)a[2],
                        .remote = (const struct iovec *)a[3], .nremote = (unsigned long)a[4], .write = write};
    long e = lx_guest_try(vm_copy, &c);
    return c.done ? c.done : e;
}

long lx_sys_process_vm_readv(long *a) { return process_vm(a, 0); }
long lx_sys_process_vm_writev(long *a) { return process_vm(a, 1); }
