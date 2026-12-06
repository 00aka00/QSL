/* POSIX message queues: Linux's mq_* calls carried out by the host's.
 *
 * On QNX the queues are the mqueue server's (/dev/mqueue) and a queue
 * descriptor is a file descriptor, as on Linux: close and fork work
 * on it as they do. Linux passes the name without its leading slash.
 *
 * Differences: QNX allows priorities below 32 (Linux below 32768). QNX's
 * mqueue server reports a queue readable to poll even when it is empty.
 */
#include "lx_sys.h"

#include <errno.h>
#include <fcntl.h>
#include <dirent.h>
#include <limits.h>
#include <sys/stat.h>
#include <mqueue.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define LX_MQ_NAME_MAX 255 /* Linux's NAME_MAX */
/* Linux's defaults for a queue created without attributes
 * (/proc/sys/fs/mqueue/msg_default, msgsize_default). */
#define LX_MQ_MSG_DEFAULT 10
#define LX_MQ_MSGSIZE_DEFAULT 8192

static long mq_name(const char *guest, char *host, size_t cap)
{
    size_t n = strnlen(guest, LX_MQ_NAME_MAX + 1);
    if (n > LX_MQ_NAME_MAX)
        return -LX_ENAMETOOLONG;
    if (n == 0)
        return -LX_ENOENT;
    if (memchr(guest, '/', n))
        return -LX_EACCES;
    snprintf(host, cap, "/%s", guest);
    return 0;
}

/* The queues there are, if `name` is not one of them (else 0). */
static int queue_count(const char *name)
{
    char path[LX_MQ_NAME_MAX + 16];
    struct stat st;
    snprintf(path, sizeof(path), "/dev/mqueue%s", name);
    if (stat(path, &st) == 0)
        return 0;
    DIR *d = opendir("/dev/mqueue");
    int n = 0;
    struct dirent *e;
    while (d && (e = readdir(d)))
        n += e->d_name[0] != '.';
    if (d)
        closedir(d);
    return n;
}

long lx_sys_mq_open(long *a)
{
    char name[LX_MQ_NAME_MAX + 2];
    long e = mq_name((const char *)a[0], name, sizeof(name));
    if (e)
        return e;
    int flags = lx_oflags_to_host(a[1]);
    struct mq_attr h, *hp = NULL;
    if (a[1] & LX_O_CREAT) {
        memset(&h, 0, sizeof(h));
        h.mq_maxmsg = LX_MQ_MSG_DEFAULT;
        h.mq_msgsize = LX_MQ_MSGSIZE_DEFAULT;
        if (a[3]) {
            const struct lx_mq_attr *la = (const struct lx_mq_attr *)a[3];
            if (la->mq_maxmsg <= 0 || la->mq_msgsize <= 0)
                return -LX_EINVAL;
            h.mq_maxmsg = la->mq_maxmsg;
            h.mq_msgsize = la->mq_msgsize;
        }
        hp = &h;
    }
    /* No descriptor left: EMFILE before the queue is made, as on Linux
     * (the host would make it and then fail). */
    if (a[1] & LX_O_CREAT) {
        int probe = open("/dev/null", O_RDONLY | O_CLOEXEC);
        if (probe < 0 || lx_fd_guest(probe) < 0)
            return -LX_EMFILE;
        close(probe);
    }
    /* queues_max: a new queue past it is ENOSPC, unless the caller has CAP_SYS_RESOURCE */
    if ((a[1] & LX_O_CREAT) && !lx_cap_has(24) && queue_count(name) >= lx_mq_queues_max())
        return -LX_ENOSPC;
    mqd_t q = mq_open(name, flags, (mode_t)a[2], hp);
    if (q == (mqd_t)-1)
        return lx_err(errno);
    if (a[1] & LX_O_CLOEXEC)
        fcntl((int)q, F_SETFD, FD_CLOEXEC);
    return (long)q;
}

long lx_sys_mq_unlink(long *a)
{
    char name[LX_MQ_NAME_MAX + 2];
    long e = mq_name((const char *)a[0], name, sizeof(name));
    if (e)
        return e;
    LX_RET(mq_unlink(name));
}

static int host_deadline(const struct lx_timespec *t, struct timespec *out)
{
    if (t->tv_sec < 0 || t->tv_nsec < 0 || t->tv_nsec >= 1000000000) /* Linux: EINVAL, even if it would not wait */
        return -1;
    out->tv_sec = t->tv_sec;
    out->tv_nsec = t->tv_nsec;
    return 0;
}

long lx_sys_mq_timedsend(long *a)
{
    struct timespec ts;
    if (a[4] && host_deadline((const struct lx_timespec *)a[4], &ts) < 0)
        return -LX_EINVAL;
    lx_lazy_ready((const void *)a[1], (size_t)a[2]);
    int r = a[4] ? mq_timedsend((mqd_t)a[0], (const char *)a[1], (size_t)a[2], (unsigned)a[3], &ts)
                 : mq_send((mqd_t)a[0], (const char *)a[1], (size_t)a[2], (unsigned)a[3]);
    return r < 0 ? lx_err(errno) : 0;
}

long lx_sys_mq_timedreceive(long *a)
{
    struct timespec ts;
    if (a[4] && host_deadline((const struct lx_timespec *)a[4], &ts) < 0)
        return -LX_EINVAL;
    unsigned prio = 0;
    lx_lazy_ready((void *)a[1], (size_t)a[2]);
    ssize_t r = a[4] ? mq_timedreceive((mqd_t)a[0], (char *)a[1], (size_t)a[2], &prio, &ts)
                     : mq_receive((mqd_t)a[0], (char *)a[1], (size_t)a[2], &prio);
    if (r < 0)
        return lx_err(errno);
    if (a[3])
        *(unsigned *)a[3] = prio;
    return (long)r;
}

/* Notification: the host calls back on a thread of its own, which raises
 * the guest's signal with Linux's SI_MESGQ siginfo. SIGEV_THREAD is the
 * libc's: it names a netlink socket and a 32-byte cookie, which arrives
 * on that socket with its last byte saying why (as from Linux's mqueue). */
#define COOKIE_LEN 32
#define NOTIFY_WOKENUP 1
#define NOTIFY_REMOVED 2

struct note {
    int sig;
    uint64_t value;
    struct lx_fdobj *nl; /* SIGEV_THREAD: the socket, held */
    unsigned char cookie[COOKIE_LEN];
};
/* Made at a descriptor's first registration and kept (the host's callback
 * may come at any time): a process's memory is committed on QNX. */
static struct note *notes[LX_FD_TRACK];

static struct note *note_of(int fd, int make)
{
    struct note *n = __atomic_load_n(&notes[fd], __ATOMIC_ACQUIRE);
    if (n || !make)
        return n;
    struct note *fresh = calloc(1, sizeof(*fresh));
    if (fresh && !__atomic_compare_exchange_n(&notes[fd], &n, fresh, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        free(fresh); /* another thread's came first */
        return n;
    }
    return fresh;
}

static void tell(int fd, int why)
{
    struct note *n = note_of(fd, 0);
    struct lx_fdobj *nl = n ? __atomic_exchange_n(&n->nl, NULL, __ATOMIC_ACQ_REL) : NULL;
    if (!nl)
        return;
    n->cookie[COOKIE_LEN - 1] = (unsigned char)why;
    lx_netlink_post(nl, n->cookie, COOKIE_LEN);
    lx_fdobj_put(nl);
}

static void notified(union sigval v)
{
    sigset_t all;
    sigfillset(&all);
    pthread_sigmask(SIG_BLOCK, &all, NULL); /* a host thread: no guest signal is for it */
    int fd = (int)(uintptr_t)v.sival_ptr;
    struct note *n = fd >= 0 && fd < LX_FD_TRACK ? note_of(fd, 0) : NULL;
    LXLOG(2, "mq_notify: queue %d has a message, signal %d", fd, n ? n->sig : -1);
    if (!n)
        return;
    tell(fd, NOTIFY_WOKENUP);
    if (!n->sig)
        return;
    struct lx_siginfo info;
    memset(&info, 0, sizeof(info));
    info.si_signo = n->sig;
    info.si_code = LX_SI_MESGQ;
    info.u.rt.pid = lx_getpid();
    info.u.rt.uid = lx_uid_to_guest(getuid());
    info.u.rt.value = n->value;
    n->sig = 0; /* one notification per registration */
    for (int i = 0; i < 1000 && !lx_signal_raise(NULL, info.si_signo, &info); i++)
        usleep(1000); /* no room for it yet */
}

long lx_sys_mq_notify(long *a)
{
    int fd = (int)a[0];
    if (fd < 0 || fd >= LX_FD_TRACK)
        return -LX_EBADF;
    if (!a[1]) {
        if (mq_notify((mqd_t)fd, NULL) < 0)
            return lx_err(errno);
        if (note_of(fd, 0))
            note_of(fd, 0)->sig = 0;
        tell(fd, NOTIFY_REMOVED);
        return 0;
    }
    const struct lx_sigevent *ev = (const struct lx_sigevent *)a[1];
    if (ev->notify == LX_SIGEV_SIGNAL && (ev->signo < 1 || ev->signo > LX_NSIG))
        return -LX_EINVAL;
    if (ev->notify != LX_SIGEV_SIGNAL && ev->notify != LX_SIGEV_NONE && ev->notify != LX_SIGEV_THREAD)
        return -LX_EINVAL;
    unsigned char cookie[COOKIE_LEN];
    struct lx_fdobj *nl = NULL;
    if (ev->notify == LX_SIGEV_THREAD) {
        memcpy(cookie, (const void *)(uintptr_t)ev->value, COOKIE_LEN);
        cookie[COOKIE_LEN - 1] = 0;
        nl = lx_netlink_hold(ev->signo);
        if (!nl)
            return fcntl(ev->signo, F_GETFD) < 0 ? -LX_EBADF : -LX_ECONNREFUSED;
    }
    struct note *n = note_of(fd, 1);
    if (!n) {
        if (nl)
            lx_fdobj_put(nl);
        return -LX_ENOMEM;
    }
    struct sigevent sev;
    long e = 0;
    if (lx_host_notify(&sev, LX_NOTE_MQ, notified, (uintptr_t)fd) < 0)
        e = -LX_EAGAIN;
    else if (mq_notify((mqd_t)fd, &sev) < 0)
        e = lx_err(errno);
    if (e) {
        if (nl)
            lx_fdobj_put(nl);
        return e;
    }
    if (nl) {
        memcpy(n->cookie, cookie, COOKIE_LEN);
        nl = __atomic_exchange_n(&n->nl, nl, __ATOMIC_ACQ_REL);
        if (nl) /* left from a registration that ended without a word */
            lx_fdobj_put(nl);
    }
    n->value = ev->value;
    n->sig = ev->notify == LX_SIGEV_SIGNAL ? ev->signo : 0;
    return 0;
}

long lx_sys_mq_getsetattr(long *a)
{
    struct mq_attr h;
    if (mq_getattr((mqd_t)a[0], &h) < 0)
        return lx_err(errno);
    if (a[2]) {
        struct lx_mq_attr *o = (struct lx_mq_attr *)a[2];
        memset(o, 0, sizeof(*o));
        o->mq_flags = (h.mq_flags & O_NONBLOCK) ? LX_O_NONBLOCK : 0;
        o->mq_maxmsg = h.mq_maxmsg;
        o->mq_msgsize = h.mq_msgsize;
        o->mq_curmsgs = h.mq_curmsgs;
    }
    if (a[1]) {
        const struct lx_mq_attr *n = (const struct lx_mq_attr *)a[1];
        if (n->mq_flags & ~(int64_t)LX_O_NONBLOCK)
            return -LX_EINVAL;
        h.mq_flags = (n->mq_flags & LX_O_NONBLOCK) ? O_NONBLOCK : 0;
        if (mq_setattr((mqd_t)a[0], &h, NULL) < 0)
            return lx_err(errno);
    }
    return 0;
}
