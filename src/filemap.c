/* Shared mappings of files. Linux has one page cache: what write() puts in
 * a file is at once in every mapping of it, what a program stores through a
 * mapping is what read() returns, and a mapping may reach past the end of
 * the file, to be used when the file has grown. Databases are built on that
 * (LMDB and bbolt write with pwrite and read through a mapping).
 *
 * On QNX the memory manager and the filesystem are separate processes with
 * separate caches, and a mapping ends where the file ends. So the runtime
 * keeps the two in step, within a process, for the files it has mapped
 * shared:
 *
 *   - after a write, the bytes written are copied into the mappings, or,
 *     where a mapping cannot be written, its pages are read again from the
 *     file (msync with MS_INVALIDATE);
 *   - after a read, the bytes that a writable mapping covers are taken from
 *     the mapping, which is never older;
 *   - the part of a mapping past the end of the file is inaccessible, and
 *     a fault in it looks whether the file has grown.
 *
 * Processes that share a mapping share its pages. What is not covered: a
 * process that writes the file without mapping it, while another reads it
 * through a mapping only.
 */
#include "lx_sys.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <unistd.h>

#define MAPS 64

static struct fmap {
    uintptr_t addr;           /* 0: a free slot */
    size_t len, mapped;       /* the bytes that the file backed when last asked */
    off_t off;
    int prot, fd;             /* fd: an internal duplicate, shared by the maps of a file */
    int regular;
    dev_t dev;
    ino_t ino;
} maps[MAPS];
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static int used;              /* slots in use */
static unsigned gen = 1;      /* changes when a mapping is made */
static unsigned not_mapped[LX_FD_TRACK]; /* fd: at this gen, its file had no mapping */

void lx_filemap_fork(int phase)
{
    if (phase == LX_FORK_PREPARE)
        pthread_mutex_lock(&lock);
    else if (phase == LX_FORK_PARENT)
        pthread_mutex_unlock(&lock);
    else
        pthread_mutex_init(&lock, NULL);
}

void lx_filemap_fd_gone(int fd)
{
    if (fd >= 0 && fd < LX_FD_TRACK)
        not_mapped[fd] = 0;
}

static uintptr_t page_up(uintptr_t v)
{
    uintptr_t ps = (uintptr_t)lx_pagesize();
    return (v + ps - 1) & ~(ps - 1);
}

static void free_slot(struct fmap *m)
{
    int fd = m->fd;
    m->addr = 0;
    used--;
    for (int i = 0; i < MAPS; i++)
        if (maps[i].addr && maps[i].fd == fd)
            return;
    lx_fd_close_internal(fd);
}

/* Map what the file backs by now and did not before: 1 if there was some. */
static int extend(struct fmap *m)
{
    struct stat st;
    if (fstat(m->fd, &st) < 0 || st.st_size <= m->off)
        return 0;
    size_t span = page_up((uintptr_t)(st.st_size - m->off));
    if (span > m->len)
        span = m->len;
    if (span <= m->mapped || mmap((void *)(m->addr + m->mapped), span - m->mapped, m->prot, MAP_SHARED | MAP_FIXED,
                                  m->fd, m->off + (off_t)m->mapped) == MAP_FAILED)
        return 0;
    m->mapped = span;
    return 1;
}

/* Under lock: a new entry, or NULL (none free, or no descriptor). */
static struct fmap *new_slot(int fd, const struct stat *st)
{
    struct fmap *m = NULL;
    int dup = -1;
    for (int i = 0; i < MAPS; i++) {
        if (!maps[i].addr)
            m = m ? m : &maps[i];
        else if (maps[i].dev == st->st_dev && maps[i].ino == st->st_ino &&
                 (fcntl(maps[i].fd, F_GETFL) & O_ACCMODE) == (fcntl(fd, F_GETFL) & O_ACCMODE))
            dup = maps[i].fd;
    }
    if (m && dup < 0)
        dup = lx_fd_dup_internal(fd);
    if (!m || dup < 0)
        return NULL;
    memset(m, 0, sizeof(*m));
    m->fd = dup;
    m->regular = S_ISREG(st->st_mode);
    m->dev = st->st_dev;
    m->ino = st->st_ino;
    return m;
}

void *lx_filemap_map(void *addr, size_t len, int prot, int hflags, int fd, off_t off)
{
    struct stat st;
    len = page_up(len);
    if (fstat(fd, &st) < 0)
        return MAP_FAILED;
    void *r = mmap(addr, len, prot, hflags, fd, off);
    int past = 0;
    if (r == MAP_FAILED) {
        if (errno != ENXIO || (uint64_t)off + len <= (uint64_t)st.st_size)
            return r;
        past = 1; /* reaches past the end: reserve, then map the part that is there */
        r = mmap(addr, len, PROT_NONE, (hflags & ~MAP_SHARED) | MAP_PRIVATE | MAP_ANON, -1, 0);
        if (r == MAP_FAILED)
            return r;
    }
    lx_filemap_drop((uintptr_t)r, len);
    pthread_mutex_lock(&lock);
    struct fmap *m = new_slot(fd, &st);
    if (m) {
        m->addr = (uintptr_t)r;
        m->len = len;
        m->mapped = past ? 0 : len;
        m->off = off;
        m->prot = prot;
        used++;
        gen++;
        extend(m);
    }
    pthread_mutex_unlock(&lock);
    if (!m && past) {
        munmap(r, len);
        errno = ENOMEM;
        return MAP_FAILED;
    }
    return r;
}

#define FLUSH_MAX ((size_t)4 << 20)

static int mapped_again(const struct fmap *m)
{
    for (int i = 0; i < MAPS; i++)
        if (maps[i].addr && &maps[i] != m && maps[i].dev == m->dev && maps[i].ino == m->ino)
            return 1;
    return 0;
}

/* [addr, addr+len) is about to be unmapped, or was mapped over. */
void lx_filemap_drop(uintptr_t addr, size_t len)
{
    if (!used)
        return;
    pthread_mutex_lock(&lock);
    for (int i = 0; i < MAPS; i++) {
        struct fmap *m = &maps[i];
        if (!m->addr || addr >= m->addr + m->len || addr + len <= m->addr)
            continue;
        if (addr <= m->addr && addr + len >= m->addr + m->len) {
            /* (The caller unmaps afterwards. What was stored reaches the
             * file when its last mapping goes, unless asked for.) */
            if ((m->prot & PROT_WRITE) && m->mapped <= FLUSH_MAX && mapped_again(m))
                msync((void *)m->addr, m->mapped, MS_ASYNC);
            free_slot(m);
        } else if (addr <= m->addr) {                /* the head goes */
            size_t cut = addr + len - m->addr;
            m->addr += cut;
            m->off += (off_t)cut;
            m->len -= cut;
            m->mapped = m->mapped > cut ? m->mapped - cut : 0;
        } else {
            /* The tail goes, or a hole: what is behind the hole is a
             * mapping of its own, if there is a slot for it. */
            struct fmap right = *m;
            size_t cut = addr + len - m->addr;
            m->len = addr - m->addr;
            m->mapped = m->mapped < m->len ? m->mapped : m->len;
            if (cut >= right.len)
                continue;
            right.addr += cut;
            right.off += (off_t)cut;
            right.len -= cut;
            right.mapped = right.mapped > cut ? right.mapped - cut : 0;
            for (int k = 0; k < MAPS; k++)
                if (!maps[k].addr) {
                    maps[k] = right;
                    used++;
                    break;
                }
        }
    }
    pthread_mutex_unlock(&lock);
}

void lx_filemap_protect(uintptr_t addr, size_t len, int prot)
{
    if (!used)
        return;
    pthread_mutex_lock(&lock);
    for (int i = 0; i < MAPS; i++)
        if (maps[i].addr >= addr && maps[i].addr + maps[i].len <= addr + len)
            maps[i].prot = prot;
    pthread_mutex_unlock(&lock);
}

/* mremap of a mapping kept here: 1 with the new address in *to (or -1 and
 * errno), 0 if it is none of ours. */
int lx_filemap_remap(uintptr_t old, size_t old_len, size_t new_len, int fixed, void *want, int may_move, void **to)
{
    if (!used)
        return 0;
    pthread_mutex_lock(&lock);
    struct fmap *m = NULL;
    for (int i = 0; i < MAPS && !m; i++)
        if (maps[i].addr == old && maps[i].len >= old_len)
            m = &maps[i];
    if (!m) {
        pthread_mutex_unlock(&lock);
        return 0;
    }
    void *r = (void *)old;
    if (!fixed && new_len <= old_len) {
        munmap((void *)(old + new_len), m->len - new_len);
    } else {
        void *ext = MAP_FAILED, *at = (void *)(old + old_len);
        if (!fixed && m->len == old_len) {
            ext = mmap(at, new_len - old_len, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);
            if (ext != at && ext != MAP_FAILED)
                munmap(ext, new_len - old_len);
        }
        if (ext != at) {
            if (!may_move) {
                errno = ENOMEM;
                r = MAP_FAILED;
            } else {
                r = mmap(fixed ? want : NULL, new_len, PROT_NONE, MAP_PRIVATE | MAP_ANON | (fixed ? MAP_FIXED : 0), -1, 0);
                if (r != MAP_FAILED) {
                    munmap((void *)old, old_len);
                    m->addr = (uintptr_t)r;
                    m->mapped = 0;
                }
            }
        }
    }
    if (r != MAP_FAILED) {
        m->len = new_len;
        m->mapped = m->mapped < new_len ? m->mapped : new_len;
        extend(m);
    }
    pthread_mutex_unlock(&lock);
    *to = r;
    return 1;
}

/* Each shared mapping kept here, as the host would list it: for a process
 * that cannot ask the host (host_proc.c, known_maps). fn returns nonzero
 * to stop. Not with the lock held: fn may take others. */
void lx_filemap_each(int (*fn)(void *ctx, const struct lx_hmap *m), void *ctx)
{
    struct fmap copy[MAPS];
    if (!used)
        return;
    pthread_mutex_lock(&lock);
    memcpy(copy, maps, sizeof(copy));
    pthread_mutex_unlock(&lock);
    for (int i = 0; i < MAPS; i++) {
        if (!copy[i].addr)
            continue;
        struct lx_hmap m;
        memset(&m, 0, sizeof(m));
        m.start = copy[i].addr;
        m.end = copy[i].addr + copy[i].len;
        m.prot = copy[i].prot;
        m.shared = 1;
        m.offset = (uint64_t)copy[i].off;
        m.ino = (uint64_t)copy[i].ino;
        m.dev = (unsigned long)copy[i].dev;
        if (fn(ctx, &m))
            return;
    }
}

/* A fault in the part of a mapping past the end of the file, or a host call
 * about to use it: 1 if the file reaches there by now. */
int lx_filemap_fault(uintptr_t addr)
{
    if (!used)
        return 0;
    int e = errno, r = 0;
    pthread_mutex_lock(&lock);
    for (int i = 0; i < MAPS && !r; i++)
        if (maps[i].addr && addr - maps[i].addr < maps[i].len && addr - maps[i].addr >= maps[i].mapped)
            r = extend(&maps[i]) && addr - maps[i].addr < maps[i].mapped;
    pthread_mutex_unlock(&lock);
    errno = e;
    return r;
}

/* Is addr in the part of a mapping that its file does not back? (SIGBUS) */
int lx_filemap_past_eof(uintptr_t addr)
{
    int r = 0;
    if (!used)
        return 0;
    pthread_mutex_lock(&lock);
    for (int i = 0; i < MAPS && !r; i++)
        r = maps[i].addr && addr - maps[i].addr < maps[i].len && addr - maps[i].addr >= maps[i].mapped;
    pthread_mutex_unlock(&lock);
    return r;
}

/* Is addr, in a shared mapping of a file, on a page past the file's end as
 * it is now (a reader would get SIGBUS)? */
int lx_filemap_beyond_eof(uintptr_t addr)
{
    int r = 0;
    if (!used)
        return 0;
    pthread_mutex_lock(&lock);
    for (int i = 0; i < MAPS; i++) {
        struct fmap *m = &maps[i];
        struct stat st;
        if (m->addr && addr - m->addr < m->len) {
            r = m->regular && fstat(m->fd, &st) == 0 &&
                m->off + (off_t)(addr - m->addr) >= (off_t)page_up((uintptr_t)st.st_size);
            break;
        }
    }
    pthread_mutex_unlock(&lock);
    return r;
}

/* ---- reads and writes of a mapped file ------------------------------------------ */

int lx_filemap_any(int fd)
{
    if (!used || fd < 0 || fd >= LX_FD_TRACK || not_mapped[fd] == gen)
        return 0;
    struct stat st;
    unsigned g = gen;
    int r = 0;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
        pthread_mutex_lock(&lock);
        for (int i = 0; i < MAPS && !r; i++)
            r = maps[i].addr && maps[i].regular && maps[i].dev == st.st_dev && maps[i].ino == st.st_ino;
        pthread_mutex_unlock(&lock);
    }
    if (!r)
        not_mapped[fd] = g;
    return r;
}

struct copy {
    void *to;
    const void *from;
    size_t len;
};

static long copy_fn(void *ctx)
{
    struct copy *c = ctx;
    memcpy(c->to, c->from, c->len);
    return 0;
}

/* The part of [off, off + len) of the file that the mapping covers. */
static int covered(const struct fmap *m, off_t off, size_t len, off_t *lo, size_t *n)
{
    off_t hi = off + (off_t)len, end = m->off + (off_t)m->mapped;
    *lo = off > m->off ? off : m->off;
    hi = hi < end ? hi : end;
    *n = hi > *lo ? (size_t)(hi - *lo) : 0;
    return *n > 0;
}

/* Is the page of the file at `off` in one of the writable mappings? */
static int writable_at(const struct fmap *m, int n, off_t off)
{
    for (int i = 0; i < n; i++)
        if ((m[i].prot & PROT_WRITE) && off >= m[i].off && off < m[i].off + (off_t)m[i].mapped)
            return 1;
    return 0;
}

/* One buffer's worth of [off, off + len) of the file, against its mappings. */
static void sync_buf(const struct fmap *m, int nm, char *buf, off_t off, size_t len, int wrote)
{
    uintptr_t ps = (uintptr_t)lx_pagesize();
    off_t lo;
    size_t n;
    for (int i = 0; i < nm; i++) {
        if (!covered(&m[i], off, len, &lo, &n))
            continue;
        char *in_map = (char *)m[i].addr + (lo - m[i].off), *in_buf = buf + (lo - off);
        if (m[i].prot & PROT_WRITE) {
            struct copy c = wrote ? (struct copy){in_map, in_buf, n} : (struct copy){in_buf, in_map, n};
            lx_guest_try(copy_fn, &c);
            continue;
        }
        /* The mappings of a file share its pages, and reading one again
         * drops what was stored in it: not where a writable mapping is,
         * whose copy has just been brought up to date. */
        for (off_t p = lo & ~(off_t)(ps - 1); wrote && p < lo + (off_t)n; p += (off_t)ps)
            if (!writable_at(m, nm, p))
                msync((char *)m[i].addr + (p - m[i].off), ps, MS_INVALIDATE);
    }
}

/* `n` bytes at `off` went through the buffers: into the file, or out of it.
 * off -1: they ended at the file position. */
void lx_filemap_done(int fd, const struct iovec *v, int nv, off_t off, long n, int wrote)
{
    if (n <= 0)
        return;
    int e = errno;
    struct stat st;
    if (off < 0)
        off = lseek(fd, 0, SEEK_CUR) - n;
    if (off < 0 || fstat(fd, &st) < 0)
        goto out;
    struct fmap mine[MAPS]; /* (guest memory is never touched under the lock) */
    int k = 0;
    pthread_mutex_lock(&lock);
    for (int i = 0; i < MAPS; i++)
        if (maps[i].addr && maps[i].regular && maps[i].dev == st.st_dev && maps[i].ino == st.st_ino) {
            if (wrote)
                extend(&maps[i]);
            mine[k++] = maps[i];
        }
    pthread_mutex_unlock(&lock);
    for (int i = 0; i < nv && n > 0; i++) {
        size_t len = v[i].iov_len < (size_t)n ? v[i].iov_len : (size_t)n;
        sync_buf(mine, k, v[i].iov_base, off, len, wrote);
        off += (off_t)len;
        n -= (long)len;
    }
out:
    errno = e;
}
