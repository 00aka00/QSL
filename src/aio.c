/* Linux native AIO: io_setup, io_submit, io_getevents, io_cancel,
 * io_destroy (libaio; MariaDB/InnoDB, fio, some databases and QEMU).
 *
 * A request is carried out when it is submitted, with the same handlers as
 * the plain calls (pread, pwritev, fsync ...), and its completion is queued
 * on the context; that is also what Linux does for buffered files, where
 * io_submit blocks until the I/O is done. A poll request waits until its
 * descriptor is ready, which io_getevents looks at. With IOCB_FLAG_RESFD
 * each completion adds 1 to an eventfd.
 *
 * The context id Linux returns is the address of a ring the kernel shares
 * with the process, and libaio reads its header before it asks the kernel.
 * Here it is a page with that header and a zero magic number, which tells
 * libaio to always ask. */
#include "lx_sys.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>

struct iocb_lx {
    uint64_t data;
    uint32_t key, rw_flags;
    uint16_t opcode;
    int16_t reqprio;
    uint32_t fildes;
    uint64_t buf, nbytes;
    int64_t offset;
    uint64_t reserved2;
    uint32_t flags, resfd;
};

struct io_event_lx {
    uint64_t data, obj;
    int64_t res, res2;
};

enum { OP_PREAD, OP_PWRITE, OP_FSYNC, OP_FDSYNC, OP_POLL = 5, OP_NOOP, OP_PREADV, OP_PWRITEV };
#define FLAG_RESFD 1
#define FLAG_IOPRIO 2

struct pending {
    struct iocb_lx *cb;
    struct pending *next;
};

struct actx {
    void *page;                 /* the id the guest has */
    unsigned max, n, head;      /* completions queued: ring of `max` */
    struct io_event_lx *ev;
    struct pending *polls;      /* poll requests not ready yet */
    pthread_mutex_t lock;
    struct actx *next;
};

static pthread_mutex_t all_lock = PTHREAD_MUTEX_INITIALIZER;
static struct actx *all;

static struct actx *find(unsigned long id)
{
    pthread_mutex_lock(&all_lock);
    struct actx *c = all;
    while (c && (unsigned long)(uintptr_t)c->page != id)
        c = c->next;
    pthread_mutex_unlock(&all_lock);
    return c;
}

long lx_sys_io_setup(long *a)
{
    unsigned nr = (unsigned)a[0];
    unsigned long *idp = (unsigned long *)a[1];
    if (!idp)
        return -LX_EFAULT;
    if (*idp || nr == 0 || nr > 65536)
        return -LX_EINVAL;
    struct actx *c = calloc(1, sizeof(*c));
    if (!c)
        return -LX_ENOMEM;
    c->ev = calloc(nr, sizeof(*c->ev));
    c->page = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (!c->ev || c->page == MAP_FAILED) {
        if (c->page != MAP_FAILED && c->page)
            munmap(c->page, 4096);
        free(c->ev);
        free(c);
        return -LX_EAGAIN;
    }
    /* struct aio_ring: id, nr, head, tail, magic (0: not to be read), ... */
    uint32_t *hdr = c->page;
    hdr[1] = nr;
    hdr[7] = 32; /* header_length */
    mprotect(c->page, 4096, PROT_READ);
    c->max = nr;
    pthread_mutex_init(&c->lock, NULL);
    pthread_mutex_lock(&all_lock);
    c->next = all;
    all = c;
    pthread_mutex_unlock(&all_lock);
    *idp = (unsigned long)(uintptr_t)c->page;
    return 0;
}

long lx_sys_io_destroy(long *a)
{
    pthread_mutex_lock(&all_lock);
    struct actx **pp = &all;
    while (*pp && (unsigned long)(uintptr_t)(*pp)->page != (unsigned long)a[0])
        pp = &(*pp)->next;
    struct actx *c = *pp;
    if (c)
        *pp = c->next;
    pthread_mutex_unlock(&all_lock);
    if (!c)
        return -LX_EINVAL;
    while (c->polls) {
        struct pending *p = c->polls;
        c->polls = p->next;
        free(p);
    }
    munmap(c->page, 4096);
    free(c->ev);
    pthread_mutex_destroy(&c->lock);
    free(c);
    return 0;
}

/* Under c->lock. 0, or -EAGAIN when the ring is full. */
static int complete(struct actx *c, struct iocb_lx *cb, long res)
{
    if (c->n == c->max)
        return -LX_EAGAIN;
    struct io_event_lx *e = &c->ev[(c->head + c->n++) % c->max];
    e->data = cb->data;
    e->obj = (uint64_t)(uintptr_t)cb;
    e->res = res;
    e->res2 = 0;
    if (cb->flags & FLAG_RESFD)
        lx_eventfd_signal((int)cb->resfd, 1);
    return 0;
}

#define RWF_NOWAIT 8

/* A read or write on a pipe, socket or device: the offset means nothing
 * there (Linux's aio ignores it on a stream), and RWF_NOWAIT makes it
 * non-blocking. */
static long run_stream(struct iocb_lx *cb, int writing)
{
    int fd = (int)cb->fildes, fl = fcntl(fd, F_GETFL);
    int nb = (cb->rw_flags & RWF_NOWAIT) && fl >= 0 && !(fl & O_NONBLOCK);
    if (nb)
        fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    long b[6] = {(long)fd, (long)cb->buf, (long)cb->nbytes, 0, 0, 0};
    long r = lx_dispatch(writing ? LX_NR_write : LX_NR_read, b);
    if (nb)
        fcntl(fd, F_SETFL, fl);
    return r;
}

static int is_stream(int fd)
{
    struct stat st;
    return fstat(fd, &st) == 0 && !S_ISREG(st.st_mode) && !S_ISBLK(st.st_mode) && !S_ISDIR(st.st_mode);
}

static long run(struct iocb_lx *cb)
{
    long b[6] = {(long)cb->fildes, (long)cb->buf, (long)cb->nbytes, (long)cb->offset, 0, 0};
    switch (cb->opcode) {
    case OP_PREAD:
        return is_stream((int)cb->fildes) ? run_stream(cb, 0) : lx_dispatch(LX_NR_pread64, b);
    case OP_PWRITE:
        return is_stream((int)cb->fildes) ? run_stream(cb, 1) : lx_dispatch(LX_NR_pwrite64, b);
    case OP_PREADV: case OP_PWRITEV: {
        long v[6] = {(long)cb->fildes, (long)cb->buf, (long)cb->nbytes, (long)cb->offset, 0, (long)cb->rw_flags};
        return lx_dispatch(cb->opcode == OP_PREADV ? LX_NR_preadv2 : LX_NR_pwritev2, v);
    }
    case OP_FSYNC: return lx_dispatch(LX_NR_fsync, b);
    case OP_FDSYNC: return lx_dispatch(LX_NR_fdatasync, b);
    case OP_NOOP: return 0;
    default: return -LX_EINVAL;
    }
}

/* A poll request: its revents if ready now (Linux bits), else 0. */
static long poll_now(struct iocb_lx *cb, int timeout)
{
    struct pollfd p = {(int)cb->fildes, lx_poll_to_host((uint32_t)cb->buf), 0};
    int r = poll(&p, 1, timeout);
    if (r < 0)
        return lx_err(errno);
    return r ? (long)(lx_poll_from_host(p.revents) & ((uint32_t)cb->buf | 0x18)) : 0;
}

long lx_sys_io_submit(long *a)
{
    struct actx *c = find((unsigned long)a[0]);
    long n = a[1];
    struct iocb_lx **cbs = (struct iocb_lx **)a[2];
    if (!c || n < 0)
        return -LX_EINVAL;
    long done = 0;
    for (; done < n; done++) {
        struct iocb_lx *cb = cbs[done];
        long bad = 0;
        if (!cb) {
            bad = -LX_EFAULT;
        } else if (cb->opcode != OP_NOOP) { /* the descriptor, for what the request does */
            int fl = fcntl((int)cb->fildes, F_GETFL);
            int acc = fl & O_ACCMODE;
            int rd = cb->opcode == OP_PREAD || cb->opcode == OP_PREADV;
            int wr = cb->opcode == OP_PWRITE || cb->opcode == OP_PWRITEV;
            if (fl < 0 || (int)cb->fildes < 0 || (rd && acc == O_WRONLY) || (wr && acc == O_RDONLY))
                bad = -LX_EBADF;
        }
        if (bad) {
            if (!done)
                return bad;
            break;
        }
        if (cb->key || (cb->flags & ~(uint32_t)(FLAG_RESFD | FLAG_IOPRIO))) {
            if (!done)
                return -LX_EINVAL;
            break;
        }
        if (cb->opcode == OP_POLL) {
            if (cb->offset || cb->nbytes || cb->rw_flags) {
                if (!done)
                    return -LX_EINVAL;
                break;
            }
            long r = poll_now(cb, 0);
            pthread_mutex_lock(&c->lock);
            if (r) {
                complete(c, cb, r);
            } else {
                struct pending *p = malloc(sizeof(*p));
                if (p) {
                    p->cb = cb;
                    p->next = c->polls;
                    c->polls = p;
                }
            }
            pthread_mutex_unlock(&c->lock);
            continue;
        }
        pthread_mutex_lock(&c->lock);
        int full = c->n == c->max;
        pthread_mutex_unlock(&c->lock);
        if (full) {
            if (!done)
                return -LX_EAGAIN;
            break;
        }
        long r = run(cb);
        if (r == -LX_EINVAL && cb->opcode > OP_PWRITEV) {
            if (!done)
                return -LX_EINVAL;
            break;
        }
        pthread_mutex_lock(&c->lock);
        complete(c, cb, r);
        pthread_mutex_unlock(&c->lock);
    }
    return done;
}

long lx_sys_io_cancel(long *a)
{
    struct iocb_lx *cb = (struct iocb_lx *)a[1];
    if (!cb)
        return -LX_EFAULT; /* the request is read first */
    (void)*(volatile uint32_t *)&cb->key;
    struct actx *c = find((unsigned long)a[0]);
    if (!c)
        return -LX_EINVAL;
    pthread_mutex_lock(&c->lock);
    for (struct pending **pp = &c->polls; *pp; pp = &(*pp)->next)
        if ((*pp)->cb == cb) {
            struct pending *p = *pp;
            *pp = p->next;
            free(p);
            complete(c, cb, -LX_ECANCELED);
            pthread_mutex_unlock(&c->lock);
            return -LX_EINPROGRESS; /* as Linux: the completion comes as an event */
        }
    pthread_mutex_unlock(&c->lock);
    return -LX_EINVAL; /* (done already) */
}

/* Poll requests that are ready, waiting up to timeout_ms for one. */
static void check_polls(struct actx *c, int timeout_ms)
{
    pthread_mutex_lock(&c->lock);
    int n = 0;
    for (struct pending *p = c->polls; p; p = p->next)
        n++;
    if (!n) {
        pthread_mutex_unlock(&c->lock);
        return;
    }
    struct pollfd *pf = calloc((size_t)n, sizeof(*pf));
    struct iocb_lx **cbs = calloc((size_t)n, sizeof(*cbs));
    int i = 0;
    for (struct pending *p = c->polls; p && pf && cbs; p = p->next, i++) {
        pf[i].fd = (int)p->cb->fildes;
        pf[i].events = lx_poll_to_host((uint32_t)p->cb->buf);
        cbs[i] = p->cb;
    }
    pthread_mutex_unlock(&c->lock);
    if (!pf || !cbs) {
        free(pf);
        free(cbs);
        return;
    }
    if (poll(pf, (nfds_t)n, timeout_ms) > 0) {
        pthread_mutex_lock(&c->lock);
        for (i = 0; i < n; i++) {
            if (!pf[i].revents)
                continue;
            for (struct pending **pp = &c->polls; *pp; pp = &(*pp)->next)
                if ((*pp)->cb == cbs[i]) {
                    struct pending *p = *pp;
                    *pp = p->next;
                    free(p);
                    complete(c, cbs[i], (long)(lx_poll_from_host(pf[i].revents) & ((uint32_t)cbs[i]->buf | 0x18)));
                    break;
                }
        }
        pthread_mutex_unlock(&c->lock);
    }
    free(pf);
    free(cbs);
}

static long getevents(long *a, const uint64_t *sigmask)
{
    struct actx *c = find((unsigned long)a[0]);
    long min_nr = a[1], nr = a[2];
    struct io_event_lx *out = (struct io_event_lx *)a[3];
    const struct lx_timespec *ts = (const struct lx_timespec *)a[4];
    if (!c || min_nr < 0 || nr < min_nr || nr < 0)
        return -LX_EINVAL;
    struct timespec now, end = {0, 0};
    clock_gettime(CLOCK_MONOTONIC, &now);
    if (ts) {
        end.tv_sec = now.tv_sec + ts->tv_sec;
        end.tv_nsec = now.tv_nsec + ts->tv_nsec;
        if (end.tv_nsec >= 1000000000) {
            end.tv_sec++;
            end.tv_nsec -= 1000000000;
        }
    }
    struct lx_thread *t = lx_thread_self();
    long got = 0;
    for (;;) {
        pthread_mutex_lock(&c->lock);
        while (got < nr && c->n) {
            out[got++] = c->ev[c->head];
            c->head = (c->head + 1) % c->max;
            c->n--;
        }
        int waiting = c->polls != NULL;
        pthread_mutex_unlock(&c->lock);
        if (got >= min_nr && (got || !waiting || min_nr == 0))
            return got;
        int left = -1;
        if (ts) {
            clock_gettime(CLOCK_MONOTONIC, &now);
            int64_t ms = (end.tv_sec - now.tv_sec) * 1000 + (end.tv_nsec - now.tv_nsec) / 1000000;
            if (ms <= 0)
                return got;
            left = (int)ms;
        }
        if (!waiting) { /* nothing will complete: sleep until the time is up or a signal */
            struct timespec d = {left < 0 ? 3600 : left / 1000, left < 0 ? 0 : (left % 1000) * 1000000L};
            lx_signal_block_begin(t);
            if (sigmask && lx_signal_wait_mask(t, *sigmask)) {
                lx_signal_block_end();
                return got ? got : -LX_EINTR;
            }
            int r = (t->pending & ~t->sigmask) ? -1 : nanosleep(&d, NULL);
            lx_signal_block_end();
            if (r < 0)
                return got ? got : -LX_EINTR;
            continue;
        }
        lx_signal_block_begin(t);
        if (sigmask && lx_signal_wait_mask(t, *sigmask)) {
            lx_signal_block_end();
            return got ? got : -LX_EINTR;
        }
        int intr = (t->pending & ~t->sigmask) != 0;
        if (!intr)
            check_polls(c, left);
        lx_signal_block_end();
        if (intr || (t->pending & ~t->sigmask))
            return got ? got : -LX_EINTR;
    }
}

long lx_sys_io_getevents(long *a) { return getevents(a, NULL); }

long lx_sys_io_pgetevents(long *a)
{
    const struct { uint64_t sigmask; uint64_t size; } *u = (const void *)a[5];
    if (u && u->sigmask) {
        if (u->size != 8)
            return -LX_EINVAL;
        return getevents(a, (const uint64_t *)(uintptr_t)u->sigmask);
    }
    return getevents(a, NULL);
}
