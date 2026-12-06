/* Linux open-file-description locks (F_OFD_SETLK, F_OFD_SETLKW,
 * F_OFD_GETLK). QNX has only POSIX record locks, which belong to the
 * process: two threads that each open() a file would never exclude each
 * other, an unlock through one descriptor drops what the other holds, and
 * closing any descriptor of the file drops them all.
 *
 * So the runtime keeps the process's OFD locks in a table. Each open file
 * description has a number, given at open and carried by dup (and, with the
 * table, by fork). A lock that conflicts with another description's in
 * this process is refused or waited for here; otherwise the host's POSIX
 * lock is taken over it, which excludes other processes (the host's lock
 * is the union of the process's: no two descriptions here hold conflicting
 * ranges). An unlock gives the host back only what no other description
 * still holds, and after a close, which drops the host's locks on the
 * file, the runtime takes them again. Not done: deadlock detection, which
 * Linux has none of for these either, and sharing with a forked child: on
 * Linux the child holds its parent's locks too (they are the description's);
 * here the parent's exclude it, and it cannot unlock them. */
#include "lx_sys.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define END INT64_MAX /* to the end of the file, and beyond */
#define NPEND 8

struct ent {
    dev_t dev;
    ino_t ino;
    uint32_t owner;
    int wr;
    int64_t s, e;
    struct ent *next;
};

static struct ent *ents;
static uint32_t ofd_id[LX_FD_TRACK];
static uint32_t next_id;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
static volatile int used; /* an OFD lock was ever asked for */
/* The files this thread is closing descriptors of, between lx_ofd_forget
 * and lx_ofd_closed (small: the runtime's TLS must stay small). */
static __thread struct { dev_t dev; ino_t ino; } pend[NPEND];
static __thread int npend, pend_all;

static uint32_t new_id(void) { return __atomic_add_fetch(&next_id, 1, __ATOMIC_RELAXED); }

void lx_ofd_opened(int fd)
{
    if ((unsigned)fd < LX_FD_TRACK)
        ofd_id[fd] = new_id();
}

static uint32_t id_of(int fd)
{
    if ((unsigned)fd >= LX_FD_TRACK)
        return 0;
    uint32_t z = 0, n = 0;
    if (!ofd_id[fd]) { /* inherited across exec, or not opened by openat */
        n = new_id();
        __atomic_compare_exchange_n(&ofd_id[fd], &z, n, 0, __ATOMIC_RELAXED, __ATOMIC_RELAXED);
    }
    return ofd_id[fd];
}

void lx_ofd_dup(int from, int to)
{
    if ((unsigned)to < LX_FD_TRACK)
        ofd_id[to] = id_of(from);
}

static int same_file(const struct ent *x, dev_t dev, ino_t ino) { return x->dev == dev && x->ino == ino; }

static int host_set(int fd, int type, int64_t s, int64_t e, int cmd)
{
    struct flock h;
    memset(&h, 0, sizeof(h));
    h.l_type = (short)type;
    h.l_whence = SEEK_SET;
    h.l_start = (off_t)s;
    h.l_len = e == END ? 0 : (off_t)(e - s);
    return fcntl(fd, cmd, &h);
}

/* The host's locks on [s, e) of the file as the table says. Under the lock. */
static void host_sync(int fd, dev_t dev, ino_t ino, int64_t s, int64_t e, int drop_first)
{
    if (drop_first)
        host_set(fd, F_UNLCK, s, e, F_SETLK);
    for (int wr = 0; wr < 2; wr++) /* write locks over read ones */
        for (struct ent *x = ents; x; x = x->next)
            if (same_file(x, dev, ino) && x->wr == wr && x->s < e && s < x->e)
                host_set(fd, wr ? F_WRLCK : F_RDLCK, x->s > s ? x->s : s, x->e < e ? x->e : e, F_SETLK);
}

/* owner's range [s, e) becomes `type` (F_UNLCK: nothing). Under the lock. */
static int table_set(uint32_t owner, dev_t dev, ino_t ino, int64_t s, int64_t e, int type)
{
    for (struct ent **pp = &ents; *pp;) {
        struct ent *x = *pp;
        if (x->owner != owner || !same_file(x, dev, ino) || x->e <= s || e <= x->s) {
            pp = &x->next;
            continue;
        }
        if (x->s < s && x->e > e) { /* split in two */
            struct ent *r = malloc(sizeof(*r));
            if (!r)
                return -LX_ENOLCK;
            *r = *x;
            r->s = e;
            x->e = s;
            r->next = x->next;
            x->next = r;
            break;
        }
        if (x->s < s) {
            x->e = s;
        } else if (x->e > e) {
            x->s = e;
        } else {
            *pp = x->next;
            free(x);
            continue;
        }
        pp = &x->next;
    }
    if (type == F_UNLCK)
        return 0;
    struct ent *n = malloc(sizeof(*n));
    if (!n)
        return -LX_ENOLCK;
    *n = (struct ent){dev, ino, owner, type == F_WRLCK, s, e, ents};
    ents = n;
    return 0;
}

static struct ent *conflict(uint32_t owner, dev_t dev, ino_t ino, int64_t s, int64_t e, int wr)
{
    for (struct ent *x = ents; x; x = x->next)
        if (x->owner != owner && same_file(x, dev, ino) && x->s < e && s < x->e && (wr || x->wr))
            return x;
    return NULL;
}

/* Before the host closes fd (lx_fd_forget): its description's locks go
 * with its last descriptor, and the host will drop the rest of the
 * process's on the file, even ones another thread takes meanwhile: the
 * file is remembered (once OFD locks are in use) for lx_ofd_closed. */
void lx_ofd_forget(int fd)
{
    if ((unsigned)fd >= LX_FD_TRACK)
        return;
    uint32_t id = ofd_id[fd];
    ofd_id[fd] = 0;
    if (!used)
        return;
    struct stat st;
    if (fstat(fd, &st) < 0)
        return;
    if (npend < NPEND) {
        pend[npend].dev = st.st_dev;
        pend[npend].ino = st.st_ino;
        npend++;
    } else {
        pend_all = 1;
    }
    pthread_mutex_lock(&lock);
    int last = id != 0;
    for (int i = 0; last && i < LX_FD_TRACK; i++)
        if (ofd_id[i] == id)
            last = 0;
    if (last && table_set(id, st.st_dev, st.st_ino, 0, END, F_UNLCK) == 0)
        pthread_cond_broadcast(&cv);
    pthread_mutex_unlock(&lock);
}

/* A descriptor of the file, to reach the host's locks on it; -1 if none. */
static int fd_of(dev_t dev, ino_t ino)
{
    struct stat st;
    for (int fd = 0; fd < LX_FD_TRACK; fd++)
        if (ofd_id[fd] && fstat(fd, &st) == 0 && st.st_dev == dev && st.st_ino == ino)
            return fd;
    return -1;
}

/* After this thread's host close: take again the locks the host dropped
 * on the files it closed. */
void lx_ofd_closed(void)
{
    if (!npend && !pend_all)
        return;
    pthread_mutex_lock(&lock);
    for (struct ent *x = ents; x; x = x->next) {
        int hit = pend_all;
        for (int p = 0; p < npend && !hit; p++)
            hit = same_file(x, pend[p].dev, pend[p].ino);
        if (!hit)
            continue;
        int seen = 0; /* each file once */
        for (struct ent *y = ents; y != x && !seen; y = y->next)
            seen = same_file(y, x->dev, x->ino);
        int fd = seen ? -1 : fd_of(x->dev, x->ino);
        if (fd >= 0)
            host_sync(fd, x->dev, x->ino, 0, END, 0);
    }
    npend = 0;
    pend_all = 0;
    pthread_mutex_unlock(&lock);
}

long lx_ofd_lock(int fd, long cmd, struct lx_flock *l)
{
    int type = l->l_type == LX_F_RDLCK ? F_RDLCK : l->l_type == LX_F_WRLCK ? F_WRLCK
             : l->l_type == LX_F_UNLCK ? F_UNLCK : -1;
    if (type < 0 || l->l_pid != 0) /* the pid must be 0 */
        return -LX_EINVAL;
    used = 1;
    struct stat st;
    if (fstat(fd, &st) < 0)
        return -LX_EBADF;
    int64_t base;
    switch (l->l_whence) {
    case SEEK_SET: base = 0; break;
    case SEEK_CUR: base = lseek(fd, 0, SEEK_CUR); break;
    case SEEK_END: base = st.st_size; break;
    default: return -LX_EINVAL;
    }
    if (base < 0)
        return lx_err(errno);
    int64_t s, e;
    if (__builtin_add_overflow(base, (int64_t)l->l_start, &s))
        return -LX_EOVERFLOW;
    if (l->l_len > 0) {
        if (__builtin_add_overflow(s, (int64_t)l->l_len, &e))
            return -LX_EOVERFLOW;
    } else if (l->l_len == 0) {
        e = END;
    } else {
        e = s;
        s += l->l_len;
    }
    if (s < 0)
        return -LX_EINVAL;
    int acc = fcntl(fd, F_GETFL) & O_ACCMODE;
    if (cmd != LX_F_OFD_GETLK && ((type == F_RDLCK && acc == O_WRONLY) || (type == F_WRLCK && acc == O_RDONLY)))
        return -LX_EBADF;
    uint32_t me = id_of(fd);

    if (cmd == LX_F_OFD_GETLK) {
        if (type == F_UNLCK)
            return -LX_EINVAL;
        pthread_mutex_lock(&lock);
        struct ent *x = conflict(me, st.st_dev, st.st_ino, s, e, type == F_WRLCK);
        if (x) {
            l->l_type = x->wr ? LX_F_WRLCK : LX_F_RDLCK;
            l->l_whence = SEEK_SET;
            l->l_start = x->s;
            l->l_len = x->e == END ? 0 : x->e - x->s;
            l->l_pid = -1;
        }
        pthread_mutex_unlock(&lock);
        if (x)
            return 0;
        struct flock h; /* other processes' */
        memset(&h, 0, sizeof(h));
        h.l_type = (short)type;
        h.l_whence = SEEK_SET;
        h.l_start = (off_t)s;
        h.l_len = e == END ? 0 : (off_t)(e - s);
        if (fcntl(fd, F_GETLK, &h) < 0)
            return lx_err(errno);
        l->l_type = h.l_type == F_RDLCK ? LX_F_RDLCK : h.l_type == F_WRLCK ? LX_F_WRLCK : LX_F_UNLCK;
        if (h.l_type != F_UNLCK) {
            l->l_whence = SEEK_SET;
            l->l_start = h.l_start;
            l->l_len = h.l_len;
            l->l_pid = -1;
        }
        return 0;
    }

    pthread_mutex_lock(&lock);
    if (type == F_UNLCK) {
        long r = table_set(me, st.st_dev, st.st_ino, s, e, F_UNLCK);
        host_sync(fd, st.st_dev, st.st_ino, s, e, 1);
        pthread_cond_broadcast(&cv);
        pthread_mutex_unlock(&lock);
        return r;
    }
    struct lx_thread *t = lx_thread_self();
    for (;;) {
        if (conflict(me, st.st_dev, st.st_ino, s, e, type == F_WRLCK)) {
            if (cmd == LX_F_OFD_SETLK) {
                pthread_mutex_unlock(&lock);
                return -LX_EAGAIN;
            }
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            ts.tv_nsec += 20000000L;
            if (ts.tv_nsec >= 1000000000L)
                ts.tv_sec++, ts.tv_nsec -= 1000000000L;
            lx_signal_block_begin(t);
            pthread_cond_timedwait(&cv, &lock, &ts);
            lx_signal_block_end();
            if (t && (t->pending & ~t->sigmask)) {
                pthread_mutex_unlock(&lock);
                return -LX_EINTR;
            }
            continue;
        }
        if (host_set(fd, type, s, e, F_SETLK) == 0)
            break;
        if ((errno != EAGAIN && errno != EACCES) || cmd == LX_F_OFD_SETLK) {
            long r = errno == EACCES ? -LX_EAGAIN : lx_err(errno);
            pthread_mutex_unlock(&lock);
            return r;
        }
        /* Another process holds it: wait for the host, then look again
         * here (a thread of ours may have taken it meanwhile). */
        pthread_mutex_unlock(&lock);
        lx_signal_block_begin(t);
        int r = host_set(fd, type, s, e, F_SETLKW), err = errno;
        lx_signal_block_end();
        pthread_mutex_lock(&lock);
        if (r < 0) {
            pthread_mutex_unlock(&lock);
            return lx_err(err);
        }
        if (!conflict(me, st.st_dev, st.st_ino, s, e, type == F_WRLCK))
            break;
        host_sync(fd, st.st_dev, st.st_ino, s, e, 1);
    }
    long r = table_set(me, st.st_dev, st.st_ino, s, e, type);
    pthread_mutex_unlock(&lock);
    return r;
}

void lx_ofd_fork(int phase)
{
    if (phase == LX_FORK_PREPARE) {
        pthread_mutex_lock(&lock);
    } else if (phase == LX_FORK_PARENT) {
        pthread_mutex_unlock(&lock);
    } else {
        /* The child holds none of the host's locks: the parent does, and
         * they exclude the child until the parent lets go. */
        pthread_mutex_init(&lock, NULL);
        pthread_cond_init(&cv, NULL);
        while (ents) {
            struct ent *x = ents;
            ents = x->next;
            free(x);
        }
    }
}
