/* Per-descriptor runtime state, shared by the process's threads:
 *
 *   - the guest path an fd was opened with, for dirfd-relative lookups
 *     inside a guest root and for fchdir;
 *   - an emulated object for descriptors that stand for Linux-only kernel
 *     objects (eventfd, epoll; sys_event.c), with a reference count shared
 *     by dup'ed descriptors;
 *   - "internal" descriptors the runtime keeps for itself (the log, the
 *     other end of an emulated object), which the guest cannot close.
 */
#include "qsl.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <unistd.h>

static struct {
    char *path;
    struct lx_fdobj *obj;
    int internal;
    int pair; /* an end of a socketpair: the host pid of who made it */
} tab[LX_FD_TRACK];
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static __thread char path_buf[PATH_MAX];

volatile unsigned char lx_fd_et[LX_FD_TRACK];
volatile unsigned char lx_fd_opath[LX_FD_TRACK]; /* opened with O_PATH */

static int ok(int fd) { return fd >= 0 && fd < LX_FD_TRACK; }

void lx_fd_set_path(int fd, const char *guest)
{
    if (lx_proc.root_len)
        lx_fd_keep_path(fd, guest);
}

void lx_fd_keep_path(int fd, const char *guest)
{
    if (!ok(fd))
        return;
    char *copy = strdup(guest);
    pthread_mutex_lock(&lock);
    free(tab[fd].path);
    tab[fd].path = copy;
    pthread_mutex_unlock(&lock);
}

const char *lx_fd_path(int fd)
{
    if (!ok(fd))
        return NULL;
    const char *r = NULL;
    pthread_mutex_lock(&lock);
    if (tab[fd].path) {
        snprintf(path_buf, sizeof(path_buf), "%s", tab[fd].path);
        r = path_buf;
    }
    pthread_mutex_unlock(&lock);
    return r;
}

const char *lx_fd_oplink(int fd)
{
    return ok(fd) && (lx_fd_opath[fd] & LX_FD_LINK) ? lx_fd_path(fd) : NULL;
}

void lx_fd_set_obj(int fd, struct lx_fdobj *o)
{
    if (!ok(fd))
        return;
    pthread_mutex_lock(&lock);
    struct lx_fdobj *old = tab[fd].obj;
    tab[fd].obj = o;
    pthread_mutex_unlock(&lock);
    if (old)
        lx_fdobj_put(old);
}

int lx_fd_special(int fd) { return ok(fd) && tab[fd].obj; }

int lx_fd_has_ops(int fd, const struct lx_fdops *ops)
{
    if (!ok(fd))
        return 0;
    pthread_mutex_lock(&lock);
    int r = tab[fd].obj && tab[fd].obj->ops == ops;
    pthread_mutex_unlock(&lock);
    return r;
}

void lx_fd_fork(int phase)
{
    if (phase == LX_FORK_PREPARE) {
        pthread_mutex_lock(&lock);
    } else if (phase == LX_FORK_PARENT) {
        pthread_mutex_unlock(&lock);
    } else {
        pthread_mutex_init(&lock, NULL);
        for (int fd = 0; fd < LX_FD_TRACK; fd++)
            if (tab[fd].obj && tab[fd].obj->ops->after_fork)
                tab[fd].obj->ops->after_fork(tab[fd].obj);
    }
}

/* Around making a descriptor and marking it close-on-exec where the host
 * cannot do both at once (dup3, posix_openpt): a fork, which takes the
 * table lock, then never copies it unmarked into a child that execs. */
void lx_fd_cloexec_begin(void) { pthread_mutex_lock(&lock); }
void lx_fd_cloexec_end(void) { pthread_mutex_unlock(&lock); }

struct lx_fdobj *lx_fd_peek(int fd)
{
    if (!ok(fd))
        return NULL;
    pthread_mutex_lock(&lock);
    struct lx_fdobj *o = tab[fd].obj;
    pthread_mutex_unlock(&lock);
    return o;
}

struct lx_fdobj *lx_fd_obj(int fd)
{
    if (!ok(fd))
        return NULL;
    pthread_mutex_lock(&lock);
    struct lx_fdobj *o = tab[fd].obj;
    if (o)
        __atomic_add_fetch(&o->refs, 1, __ATOMIC_RELAXED);
    pthread_mutex_unlock(&lock);
    return o;
}

void lx_fdobj_put(struct lx_fdobj *o)
{
    if (__atomic_sub_fetch(&o->refs, 1, __ATOMIC_ACQ_REL) == 0)
        o->ops->release(o);
}

void lx_fd_set_internal(int fd)
{
    if (ok(fd))
        tab[fd].internal = 1;
}

/* The runtime keeps its descriptors in the top LX_FD_RESERVED slots of
 * the descriptor limit, out of the guest's way: QNX's default limit is
 * 1000 (soft and hard), Linux's soft limit 1024. Where it may, the runtime
 * raises the limit so the guest still has 1024 below that band. */
#define LX_FD_RESERVED 64
int lx_fd_base = 1000;
int lx_fd_soft; /* the guest's own limit (setrlimit), at most the base */

void lx_fd_limits_init(void)
{
    struct rlimit r;
    if (getrlimit(RLIMIT_NOFILE, &r) < 0)
        return;
    rlim_t want = 1024 + LX_FD_RESERVED;
    if (r.rlim_cur < want) {
        struct rlimit n = r;
        n.rlim_cur = want;
        if (n.rlim_max != RLIM_INFINITY && n.rlim_max < want)
            n.rlim_max = want; /* needs the privilege to raise it */
        if (setrlimit(RLIMIT_NOFILE, &n) < 0) {
            n.rlim_cur = n.rlim_max = r.rlim_max; /* as far as we may */
            setrlimit(RLIMIT_NOFILE, &n);
        }
        getrlimit(RLIMIT_NOFILE, &r);
    }
    rlim_t top = r.rlim_cur == RLIM_INFINITY || r.rlim_cur > LX_FD_TRACK ? LX_FD_TRACK : r.rlim_cur;
    /* QNX may accept a higher limit and still refuse descriptors above its
     * own table size (1000 by default): find the highest one it gives. */
    int probe = open("/dev/null", O_RDONLY | O_CLOEXEC);
    if (probe >= 0) {
        rlim_t lo = (rlim_t)probe + 1, hi = top; /* hi: first count not known to work */
        int d = fcntl(probe, F_DUPFD_CLOEXEC, (int)(top - 1));
        if (d >= 0) {
            close(d);
        } else {
            while (lo + 1 < hi) { /* lo slots known to work */
                rlim_t mid = lo + (hi - lo) / 2;
                d = fcntl(probe, F_DUPFD_CLOEXEC, (int)(mid - 1));
                if (d >= 0) {
                    close(d);
                    lo = mid;
                } else {
                    hi = mid;
                }
            }
            top = lo;
            struct rlimit n = {top, r.rlim_max};
            setrlimit(RLIMIT_NOFILE, &n); /* the guest's getrlimit sees the truth */
        }
        close(probe);
    }
    lx_fd_base = top > 2 * LX_FD_RESERVED ? (int)(top - LX_FD_RESERVED) : (int)top / 2;
    if (!lx_fd_soft || lx_fd_soft > lx_fd_base) /* not set by qsl-exec -N */
        lx_fd_soft = lx_fd_base;
}

/* A descriptor just made for the guest: itself, or -EMFILE where it fell
 * past the guest's limit (closed again then). The host's own limit lies at
 * the top of that band, so without this the guest could take it all. */
long lx_fd_guest(long fd)
{
    if (fd < lx_fd_soft || lx_fd_internal((int)fd))
        return fd;
    lx_fd_forget((int)fd);
    close((int)fd);
    return -LX_EMFILE;
}

/* The same for the two ends of a pipe or socket pair: 0, or -EMFILE with
 * both closed. */
long lx_fd_guest_pair(int fds[2])
{
    if (fds[0] < lx_fd_soft && fds[1] < lx_fd_soft)
        return 0;
    close(fds[0]);
    close(fds[1]);
    return -LX_EMFILE;
}

/* A close-on-exec copy of fd in the runtime's band, marked internal, or -1. */
int lx_fd_dup_internal(int fd)
{
    int high = fcntl(fd, F_DUPFD_CLOEXEC, lx_fd_base);
    if (high >= 0)
        lx_fd_set_internal(high);
    return high;
}

/* Moves a descriptor the runtime just made into its band; where the band
 * is full it stays where it is, still internal and close-on-exec. */
int lx_fd_hide(int fd)
{
    int high = lx_fd_dup_internal(fd);
    if (high < 0) {
        fcntl(fd, F_SETFD, FD_CLOEXEC);
        lx_fd_set_internal(fd);
        return fd;
    }
    close(fd);
    return high;
}

int lx_fd_internal(int fd) { return ok(fd) && tab[fd].internal; }

void lx_fd_close_internal(int fd)
{
    close(fd);
    if (ok(fd))
        tab[fd].internal = 0;
}

void lx_fd_dup(int from, int to)
{
    if (!ok(from) || !ok(to) || from == to)
        return;
    lx_fd_forget(to);
    pthread_mutex_lock(&lock);
    tab[to].path = tab[from].path ? strdup(tab[from].path) : NULL;
    tab[to].obj = tab[from].obj;
    tab[to].pair = tab[from].pair;
    lx_fd_opath[to] = lx_fd_opath[from];
    if (tab[to].obj)
        __atomic_add_fetch(&tab[to].obj->refs, 1, __ATOMIC_RELAXED);
    pthread_mutex_unlock(&lock);
    lx_ofd_dup(from, to);
    lx_busy_dup(from, to);
}

void lx_fd_forget(int fd)
{
    if (!ok(fd))
        return;
    pthread_mutex_lock(&lock);
    char *path = tab[fd].path;
    struct lx_fdobj *o = tab[fd].obj;
    int memfd = lx_fd_opath[fd] & 4;
    tab[fd].path = NULL;
    tab[fd].obj = NULL;
    tab[fd].pair = 0;
    lx_fd_opath[fd] = 0;
    pthread_mutex_unlock(&lock);
    if (memfd)
        lx_seal_fd_gone(fd);
    lx_filemap_fd_gone(fd);
    lx_net_fd_gone(fd);
    lx_busy_fd_gone(fd);
    lx_ofd_forget(fd);
    free(path);
    if (o)
        lx_fdobj_put(o);
    if (lx_fd_et[fd] || lx_epoll_watched(fd))
        lx_epoll_forget(fd);
}

/* socketpair ends. QNX names no peer for them (SO_PEERCRED's pid is 0);
 * Linux names the process that made the pair, at both ends. Known here for
 * the descriptors made, dup'ed, inherited and kept across execve, not for
 * one passed over a socket. */
void lx_fd_set_pair(int fd, int host_pid)
{
    if (ok(fd))
        tab[fd].pair = host_pid;
}

int lx_fd_pair(int fd)
{
    return ok(fd) ? tab[fd].pair : 0;
}

struct pair_rec {
    int32_t fd, pid;
};

void lx_fd_carry(struct lx_carry *c)
{
    struct pair_rec r[64];
    size_t n = 0;
    for (int fd = 0; fd < LX_FD_TRACK && n < 64; fd++)
        if (tab[fd].pair && !(fcntl(fd, F_GETFD) & FD_CLOEXEC))
            r[n++] = (struct pair_rec){fd, tab[fd].pair};
    if (n)
        lx_carry_put(c, LX_CARRY_PAIRS, r, n * sizeof(r[0]));
}

void lx_fd_carry_in(const void *data, size_t len)
{
    const struct pair_rec *r = data;
    for (size_t i = 0; i < len / sizeof(*r); i++)
        lx_fd_set_pair(r[i].fd, r[i].pid);
}
