/* Waiting for descriptors: poll, ppoll, select, pselect6, and the Linux-only
 * epoll and eventfd, emulated on top of host poll().
 *
 * epoll: an epoll instance is an object behind a descriptor (fd.c) holding
 * its interest list. epoll_wait polls the list, and wakes up to take a new
 * snapshot when another thread changes it. Edge-triggered entries report
 * each event bit once and re-arm it when the guest next does I/O on that
 * fd (LX_IO_DONE), which matches how ET users behave (Go, nginx, tokio)
 * without the busy loop a level-triggered stand-in would cause. EPOLLONESHOT
 * entries are disabled after one report until EPOLL_CTL_MOD.
 *
 * eventfd: a counter plus a socket pair whose guest end holds one byte
 * exactly while the counter is non-zero, so the descriptor polls like a
 * real eventfd (not writable while the counter is at its maximum). The
 * counter is in a shared page, so a forked child shares it.
 *
 * signalfd: a socket pair too, whose guest end holds a byte while a signal
 * it watches is queued; signal.c queues them (see there).
 *
 * inotify: the host's own (QNX provides it through fsevmgr), with paths
 * resolved like any other and event bits translated on read. Without host
 * support the calls fail with ENOSYS and programs fall back to polling.
 */
#include "lx_sys.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <time.h>
#if __has_include(<sys/sysmacros.h>)
#include <sys/sysmacros.h>
#endif
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#if __has_include(<sys/inotify.h>)
#include <sys/inotify.h>
#define HAVE_INOTIFY 1
#endif

/* ---- poll bits ------------------------------------------------------------- */

static const struct {
    uint32_t lx;
    short host;
} pollbits[] = {
    {0x001, POLLIN},     {0x002, POLLPRI},    {0x004, POLLOUT},    {0x008, POLLERR},
    {0x010, POLLHUP},    {0x020, POLLNVAL},   {0x040, POLLRDNORM}, {0x080, POLLRDBAND},
    {0x100, POLLWRNORM}, {0x200, POLLWRBAND},
#ifdef POLLRDHUP
    {0x2000, POLLRDHUP},
#endif
};
#define NPOLLBITS (sizeof(pollbits) / sizeof(pollbits[0]))
#define LX_POLLRDHUP 0x2000u

short lx_poll_to_host(uint32_t lx)
{
    short h = 0;
    for (size_t i = 0; i < NPOLLBITS; i++)
        if (lx & pollbits[i].lx)
            h |= pollbits[i].host;
    return h;
}

uint32_t lx_poll_from_host(short h)
{
    uint32_t lx = 0;
    for (size_t i = 0; i < NPOLLBITS; i++)
        if (h & pollbits[i].host)
            lx |= pollbits[i].lx;
    return lx;
}

/* A pipe whose writers have all gone is readable on QNX, where Linux
 * reports POLLHUP (and POLLIN only while data is left). Readable with
 * nothing to read is that case. */
static int efd_overflow(int fd);
static short fix_hup(int fd, short hrev)
{
    if ((hrev & POLLIN) && lx_fd_special(fd) && efd_overflow(fd))
        return (short)(hrev | POLLERR); /* lx_eventfd_signal past the top */
    if (!(hrev & POLLIN) || (hrev & POLLHUP))
        return hrev;
    struct stat st;
    int n = -1;
    if (fstat(fd, &st) == 0 && S_ISFIFO(st.st_mode) && ioctl(fd, FIONREAD, &n) == 0 && n == 0)
        hrev = (short)((hrev & ~(POLLIN | POLLRDNORM)) | POLLHUP);
    return hrev;
}

/* The host events to wait for on fd: an eventfd's socket is always
 * writable, but an eventfd whose counter is at its maximum is not. */
static int efd_full(int fd);
static short host_events(int fd, uint32_t lx)
{
    short h = lx_poll_to_host(lx);
    if (lx_fd_special(fd)) {
        if ((h & POLLOUT) && efd_full(fd))
            h &= (short)~(POLLOUT | POLLWRNORM);
        lx_uring_settle(fd);
    }
#ifndef POLLRDHUP
    /* EPOLLRDHUP without a host bit for it: the end of input makes a socket
     * readable, so wait for that (see rd_shut). Not while data is waiting
     * that the guest did not ask to hear of: that would never stop. */
    int n;
    if ((lx & LX_POLLRDHUP) && ((lx & 0x41) || (ioctl(fd, FIONREAD, &n) == 0 && n == 0)))
        h |= POLLIN;
#endif
    return h;
}

/* Whether a socket's input has ended (the peer shut down its sending side,
 * or this one its receiving side): what EPOLLRDHUP reports. */
static int rd_shut(int fd)
{
    char c;
    return recv(fd, &c, 1, MSG_PEEK | MSG_DONTWAIT) == 0;
}

/* ---- poll / ppoll ------------------------------------------------------------- */

struct lx_pollfd {
    int32_t fd;
    int16_t events, revents;
};

static int wait_fds(struct pollfd *p, int n, int self, int timeout);

static int timeout_ms(const struct lx_timespec *t)
{
    if (!t)
        return -1;
    if (t->tv_sec > INT_MAX / 1000)
        return INT_MAX;
    int64_t ms = t->tv_sec * 1000 + (t->tv_nsec + 999999) / 1000000;
    return ms > 0x7fffffff ? 0x7fffffff : (int)ms;
}

static long do_poll(struct lx_pollfd *g, unsigned long n, int timeout)
{
    if (n > 65536)
        return -LX_EINVAL;
    struct pollfd small[64], *h = n <= 64 ? small : malloc(n * sizeof(*h));
    if (!h)
        return -LX_ENOMEM;
    struct timespec end;
    clock_gettime(CLOCK_MONOTONIC, &end);
    if (timeout > 0) {
        end.tv_sec += timeout / 1000 + (end.tv_nsec + (timeout % 1000) * 1000000L) / 1000000000L;
        end.tv_nsec = (end.tv_nsec + (timeout % 1000) * 1000000L) % 1000000000L;
    }
    int r, e;
    for (;;) {
        for (unsigned long i = 0; i < n; i++) {
            h[i].fd = g[i].fd;
            h[i].events = host_events(g[i].fd, (uint16_t)g[i].events);
            h[i].revents = 0;
        }
        r = wait_fds(h, (int)n, -1, timeout);
        e = errno;
        int host_saw = r > 0;
        if (r > 0) /* QNX adds bits not asked for (POLLRDNORM with POLLIN, ...); Linux reports none */
            r = 0;
        for (unsigned long i = 0; r >= 0 && i < n; i++) {
            uint32_t want = (uint16_t)g[i].events | 0x38u; /* POLLERR, POLLHUP, POLLNVAL: always */
            g[i].revents = (int16_t)(lx_poll_from_host(fix_hup(h[i].fd, h[i].revents)) & want);
#ifndef POLLRDHUP
            if ((g[i].events & LX_POLLRDHUP) && (h[i].revents & POLLIN) && rd_shut(h[i].fd))
                g[i].revents |= (int16_t)LX_POLLRDHUP;
#endif
            r += g[i].revents != 0;
        }
        if (r != 0 || !host_saw || timeout == 0)
            break;
        /* Only what was not asked for: wait on, for what is left of the time
         * (host_events no longer asks for input for RDHUP once data waits). */
        if (timeout > 0) {
            struct timespec now;
            clock_gettime(CLOCK_MONOTONIC, &now);
            int64_t left = (int64_t)(end.tv_sec - now.tv_sec) * 1000 + (end.tv_nsec - now.tv_nsec) / 1000000;
            if (left <= 0)
                break;
            timeout = (int)left;
        }
    }
    if (h != small)
        free(h);
    return r < 0 ? lx_err(e) : r;
}

long lx_sys_poll(long *a) { return do_poll((struct lx_pollfd *)a[0], (unsigned long)a[1], (int)a[2]); }

long lx_sys_ppoll(long *a)
{
    /* The mask for the wait; dispatch already opened the window. */
    if (a[3] && lx_signal_wait_mask(lx_thread_self(), *(const uint64_t *)a[3]))
        return -LX_EINTR;
    return do_poll((struct lx_pollfd *)a[0], (unsigned long)a[1],
                   timeout_ms((const struct lx_timespec *)a[2]));
}

/* ---- select / pselect6 (through poll: no FD_SETSIZE limit) ---------------------- */

#define FDBIT(set, fd) (((uint64_t *)(set))[(fd) / 64] >> ((fd) % 64) & 1)

static long do_select(int nfds, void *rd, void *wr, void *ex, int timeout)
{
    if (nfds < 0 || nfds > 65536)
        return -LX_EINVAL;
    struct lx_pollfd *p = calloc((size_t)nfds + 1, sizeof(*p));
    if (!p)
        return -LX_ENOMEM;
    int n = 0;
    for (int fd = 0; fd < nfds; fd++) {
        int16_t ev = 0;
        if (rd && FDBIT(rd, fd)) ev |= 0x001;
        if (wr && FDBIT(wr, fd)) ev |= 0x004;
        if (ex && FDBIT(ex, fd)) ev |= 0x002;
        if (ev) {
            p[n].fd = fd;
            p[n].events = ev;
            n++;
        }
    }
    long r = do_poll(p, (unsigned long)n, timeout);
    if (r >= 0) {
        size_t words = ((size_t)nfds + 63) / 64;
        if (rd) memset(rd, 0, words * 8);
        if (wr) memset(wr, 0, words * 8);
        if (ex) memset(ex, 0, words * 8);
        r = 0;
        for (int i = 0; i < n; i++) {
            int fd = p[i].fd;
            int16_t rv = p[i].revents;
            if (rv & 0x020) { /* POLLNVAL */
                r = -LX_EBADF;
                break;
            }
            if (rd && (p[i].events & 0x001) && (rv & (0x001 | 0x010 | 0x008)))
                ((uint64_t *)rd)[fd / 64] |= 1ULL << (fd % 64), r++;
            if (wr && (p[i].events & 0x004) && (rv & (0x004 | 0x008)))
                ((uint64_t *)wr)[fd / 64] |= 1ULL << (fd % 64), r++;
            if (ex && (p[i].events & 0x002) && (rv & 0x002))
                ((uint64_t *)ex)[fd / 64] |= 1ULL << (fd % 64), r++;
        }
    }
    free(p);
    return r;
}

long lx_sys_select(long *a)
{
    int timeout = -1;
    if (a[4]) {
        /* In milliseconds, rounded up (a wait must not end early) and
         * within an int. */
        struct lx_timeval tv = *(const struct lx_timeval *)a[4];
        if (tv.tv_sec < 0 || tv.tv_usec < 0)
            return -LX_EINVAL;
        int64_t ms = tv.tv_sec > INT_MAX / 1000 ? INT_MAX : tv.tv_sec * 1000 + (tv.tv_usec + 999) / 1000;
        timeout = ms > INT_MAX ? INT_MAX : (int)ms;
    }
    return do_select((int)a[0], (void *)a[1], (void *)a[2], (void *)a[3], timeout);
}

long lx_sys_pselect6(long *a)
{
    const uint64_t *mask_arg = (const uint64_t *)a[5]; /* { const sigset_t *ss; size_t len; } */
    const struct lx_timespec *ts = (const struct lx_timespec *)a[4];
    if (ts && (ts->tv_sec < 0 || ts->tv_nsec < 0 || ts->tv_nsec >= 1000000000))
        return -LX_EINVAL; /* before the mask changes, as Linux */
    if (mask_arg && mask_arg[0] &&
        lx_signal_wait_mask(lx_thread_self(), *(const uint64_t *)(uintptr_t)mask_arg[0]))
        return -LX_EINTR;
    return do_select((int)a[0], (void *)a[1], (void *)a[2], (void *)a[3],
                     timeout_ms((const struct lx_timespec *)a[4]));
}

/* ---- emulated objects: a socket pair, the guest gets one end ------------------- */

int lx_event_pair(int fds[2], long flags)
{
    /* Both ends close-on-exec from the start (a fork in another thread
     * must not pass the runtime's end on); the guest's end loses it below
     * if the guest did not ask for it, before the guest has it. */
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, fds) < 0)
        return -1;
    /* The runtime's end goes high, out of the guest's way. */
    fds[1] = lx_fd_hide(fds[1]);
    fcntl(fds[1], F_SETFL, fcntl(fds[1], F_GETFL) | O_NONBLOCK);
    if (!(flags & LX_O_CLOEXEC))
        fcntl(fds[0], F_SETFD, 0);
    if (flags & LX_O_NONBLOCK)
        fcntl(fds[0], F_SETFL, fcntl(fds[0], F_GETFL) | O_NONBLOCK);
    return 0;
}

/* ---- eventfd ---------------------------------------------------------------------- */

/* The counter lives in a state block. An eventfd's block sits in a shared
 * anonymous page with a process-shared mutex, so a forked child and its
 * parent see one counter, as on Linux (the readiness pair is inherited
 * too). A timerfd keeps its block inline: only its creator's timer
 * advances it. */
struct efd_state {
    pthread_mutex_t lock;
    uint64_t count;
};

struct eventfd {
    struct lx_fdobj obj;
    struct efd_state *s;   /* `local`, or a shared page */
    struct efd_state local;
    int semaphore;
    int signal_fd; /* runtime end of the pair */
};

static void efd_lock(struct efd_state *s)
{
#ifdef PTHREAD_MUTEX_ROBUST
    if (pthread_mutex_lock(&s->lock) == EOWNERDEAD) /* holder died mid-update */
        pthread_mutex_consistent(&s->lock);
#else
    pthread_mutex_lock(&s->lock);
#endif
}

static long efd_read(struct lx_fdobj *o, int fd, void *buf, size_t len)
{
    struct eventfd *e = (struct eventfd *)o;
    struct efd_state *s = e->s;
    if (len < 8)
        return -LX_EINVAL;
    for (;;) {
        efd_lock(s);
        if (s->count) {
            uint64_t v = e->semaphore ? 1 : s->count;
            s->count -= v;
            char c;
            if (!s->count) /* drop the readiness byte */
                recv(fd, &c, 1, MSG_DONTWAIT);
            pthread_mutex_unlock(&s->lock);
            memcpy(buf, &v, 8);
            return 8;
        }
        pthread_mutex_unlock(&s->lock);
        /* Wait for the byte; honours the descriptor's O_NONBLOCK. */
        char c;
        if (recv(fd, &c, 1, MSG_PEEK) < 0)
            return lx_err(errno);
    }
}

static long efd_write(struct lx_fdobj *o, int fd, const void *buf, size_t len)
{
    (void)fd;
    struct eventfd *e = (struct eventfd *)o;
    struct efd_state *s = e->s;
    uint64_t v;
    if (len < 8)
        return -LX_EINVAL;
    memcpy(&v, buf, 8);
    if (v == UINT64_MAX)
        return -LX_EINVAL;
    efd_lock(s);
    if (s->count > UINT64_MAX - 1 - v) {
        pthread_mutex_unlock(&s->lock);
        return -LX_EAGAIN; /* even when blocking, where Linux would wait (rare) */
    }
    int was_zero = s->count == 0;
    s->count += v;
    if (was_zero && s->count)
        send(e->signal_fd, "x", 1, MSG_DONTWAIT);
    pthread_mutex_unlock(&s->lock);
    return 8;
}

/* What the kernel's own eventfd_signal does (AIO completions): add n,
 * and past the top the counter stays at UINT64_MAX, which poll reports as
 * POLLERR. -EINVAL if fd is not an eventfd. */
static const struct lx_fdops efd_ops;
long lx_eventfd_signal(int fd, uint64_t n)
{
    struct lx_fdobj *o = lx_fd_obj(fd);
    if (!o)
        return -LX_EBADF;
    if (o->ops != &efd_ops) {
        lx_fdobj_put(o);
        return -LX_EINVAL;
    }
    struct eventfd *e = (struct eventfd *)o;
    struct efd_state *s = e->s;
    efd_lock(s);
    int was_zero = s->count == 0;
    s->count = s->count > UINT64_MAX - n ? UINT64_MAX : s->count + n;
    if (was_zero && s->count)
        send(e->signal_fd, "x", 1, MSG_DONTWAIT);
    pthread_mutex_unlock(&s->lock);
    lx_fdobj_put(o);
    return 0;
}

static void efd_release(struct lx_fdobj *o)
{
    struct eventfd *e = (struct eventfd *)o;
    lx_fd_close_internal(e->signal_fd);
    if (e->s != &e->local)
        munmap(e->s, sizeof(*e->s)); /* other processes keep their mapping */
    else
        pthread_mutex_destroy(&e->local.lock);
    free(e);
}

/* A shared block needs nothing: its lock belongs to whichever process
 * holds it. An inline one may have been copied while held. */
static void efd_after_fork(struct lx_fdobj *o)
{
    struct eventfd *e = (struct eventfd *)o;
    if (e->s == &e->local)
        pthread_mutex_init(&e->local.lock, NULL);
}

static const struct lx_fdops efd_ops = {
    .read = efd_read, .write = efd_write, .release = efd_release, .after_fork = efd_after_fork};

static int efd_overflow(int fd)
{
    struct lx_fdobj *o = lx_fd_obj(fd);
    if (!o)
        return 0;
    int over = 0;
    if (o->ops == &efd_ops) {
        struct efd_state *s = ((struct eventfd *)o)->s;
        efd_lock(s);
        over = s->count == UINT64_MAX;
        pthread_mutex_unlock(&s->lock);
    }
    lx_fdobj_put(o);
    return over;
}

/* Writable on Linux while a write of 1 still fits. */
static int efd_full(int fd)
{
    struct lx_fdobj *o = lx_fd_obj(fd);
    if (!o)
        return 0;
    int full = 0;
    if (o->ops == &efd_ops) {
        struct efd_state *s = ((struct eventfd *)o)->s;
        efd_lock(s);
        full = s->count >= UINT64_MAX - 1;
        pthread_mutex_unlock(&s->lock);
    }
    lx_fdobj_put(o);
    return full;
}

#define LX_EFD_SEMAPHORE 1

long lx_sys_eventfd2(long *a)
{
    struct eventfd *e = calloc(1, sizeof(*e));
    if (!e)
        return -LX_ENOMEM;
    e->s = mmap(NULL, sizeof(*e->s), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANON, -1, 0);
    if (e->s == MAP_FAILED) {
        free(e);
        return -LX_ENOMEM;
    }
    int fds[2];
    if (lx_event_pair(fds, a[1]) < 0) {
        long r = lx_err(errno);
        munmap(e->s, sizeof(*e->s));
        free(e);
        return r;
    }
    pthread_mutexattr_t ma;
    pthread_mutexattr_init(&ma);
    pthread_mutexattr_setpshared(&ma, PTHREAD_PROCESS_SHARED);
#ifdef PTHREAD_MUTEX_ROBUST
    pthread_mutexattr_setrobust(&ma, PTHREAD_MUTEX_ROBUST);
#endif
    pthread_mutex_init(&e->s->lock, &ma);
    pthread_mutexattr_destroy(&ma);
    e->obj.ops = &efd_ops;
    e->obj.refs = 1;
    e->s->count = (uint32_t)a[0];
    e->semaphore = (a[1] & LX_EFD_SEMAPHORE) != 0;
    e->signal_fd = fds[1];
    if (e->s->count)
        send(e->signal_fd, "x", 1, MSG_DONTWAIT);
    lx_fd_set_obj(fds[0], &e->obj);
    return fds[0];
}

long lx_sys_eventfd(long *a)
{
    long b[6] = {a[0], 0, 0, 0, 0, 0};
    return lx_sys_eventfd2(b);
}

/* ---- timerfd ------------------------------------------------------------------------ */
/* An eventfd whose counter a host timer advances: each expiration adds 1
 * (plus overruns), and a read returns the count and clears it. The timer
 * notifies a runtime thread (notify.c), so no signal reaches the guest. A
 * notification can run late, after the timer was set again: the expected
 * deadline (on the timer's clock) tells a current one from a stale one.
 * It can also run after the timerfd was closed and timer_delete returned,
 * so it carries an id, not a pointer, and finds the timerfd in a table
 * under tfd_table_lock; release removes it from the table first.
 * A forked child keeps a copy that no timer advances. */

struct timerfd {
    struct eventfd ev;
    timer_t timer;
    clockid_t clock;
    long lx_clock;          /* the guest's id (time namespaces) */
    uint64_t deadline;      /* ns on `clock`; 0 = disarmed. Under ev.local.lock */
    uint64_t interval;
    uintptr_t id;           /* the timer's sigev value */
    struct timerfd *next;   /* in tfd_table, under tfd_table_lock */
};

static pthread_mutex_t tfd_table_lock = PTHREAD_MUTEX_INITIALIZER;
static struct timerfd *tfd_table;
static uintptr_t tfd_next_id;

static uint64_t clock_ns(clockid_t c)
{
    struct timespec ts;
    clock_gettime(c, &ts);
    return (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec;
}

static void tfd_tick(struct timerfd *t);

static void tfd_expired(union sigval v)
{
    /* A host thread: no guest signal is for it. */
    sigset_t all;
    sigfillset(&all);
    pthread_sigmask(SIG_BLOCK, &all, NULL);
    pthread_mutex_lock(&tfd_table_lock);
    struct timerfd *t = tfd_table;
    while (t && t->id != (uintptr_t)v.sival_ptr)
        t = t->next;
    if (t)
        tfd_tick(t);
    pthread_mutex_unlock(&tfd_table_lock);
}

static void tfd_tick(struct timerfd *t)
{
    int over = timer_getoverrun(t->timer);
    uint64_t n = 1 + (uint64_t)(over > 0 ? over : 0);
    pthread_mutex_lock(&t->ev.local.lock);
    if (t->deadline && clock_ns(t->clock) >= t->deadline) {
        t->deadline = t->interval ? t->deadline + n * t->interval : 0;
        int was_zero = t->ev.local.count == 0;
        t->ev.local.count += n;
        if (was_zero)
            send(t->ev.signal_fd, "x", 1, MSG_DONTWAIT);
    }
    pthread_mutex_unlock(&t->ev.local.lock);
}

static long tfd_write(struct lx_fdobj *o, int fd, const void *buf, size_t len)
{
    (void)o; (void)fd; (void)buf; (void)len;
    return -LX_EINVAL;
}

static void tfd_release(struct lx_fdobj *o)
{
    struct timerfd *t = (struct timerfd *)o;
    pthread_mutex_lock(&tfd_table_lock);
    struct timerfd **pp = &tfd_table;
    while (*pp && *pp != t)
        pp = &(*pp)->next;
    if (*pp)
        *pp = t->next;
    pthread_mutex_unlock(&tfd_table_lock);
    timer_delete(t->timer); /* a late notification no longer finds t */
    lx_fd_close_internal(t->ev.signal_fd);
    pthread_mutex_destroy(&t->ev.local.lock);
    free(t);
}

static const struct lx_fdops tfd_ops = {
    .read = efd_read, .write = tfd_write, .release = tfd_release, .after_fork = efd_after_fork};

long lx_sys_timerfd_create(long *a)
{
    if (a[1] & ~(LX_O_CLOEXEC | LX_O_NONBLOCK))
        return -LX_EINVAL;
    /* REALTIME, MONOTONIC, BOOTTIME and the two _ALARM clocks only. */
    clockid_t clk;
    if ((a[0] != 0 && a[0] != 1 && a[0] != 7 && a[0] != 8 && a[0] != 9) || lx_clock_id(a[0], &clk))
        return -LX_EINVAL;
    struct timerfd *t = calloc(1, sizeof(*t));
    if (!t)
        return -LX_ENOMEM;
    struct sigevent sev;
    pthread_mutex_lock(&tfd_table_lock);
    t->id = ++tfd_next_id;
    pthread_mutex_unlock(&tfd_table_lock);
    t->clock = clk;
    t->lx_clock = a[0];
    if (lx_host_notify(&sev, LX_NOTE_TIMERFD, tfd_expired, (uintptr_t)t->id) < 0 ||
        timer_create(t->clock, &sev, &t->timer) < 0) {
        free(t);
        return lx_err(errno);
    }
    int fds[2];
    if (lx_event_pair(fds, a[1]) < 0) {
        long e = lx_err(errno);
        timer_delete(t->timer);
        free(t);
        return e;
    }
    t->ev.obj.ops = &tfd_ops;
    t->ev.obj.refs = 1;
    t->ev.s = &t->ev.local;
    pthread_mutex_init(&t->ev.local.lock, NULL);
    t->ev.signal_fd = fds[1];
    pthread_mutex_lock(&tfd_table_lock);
    t->next = tfd_table;
    tfd_table = t;
    pthread_mutex_unlock(&tfd_table_lock);
    lx_fd_set_obj(fds[0], &t->ev.obj);
    return fds[0];
}

/* A descriptor that is not of the kind asked for: EBADF if none at all. */
static long not_kind(int fd) { return fd < 0 || fcntl(fd, F_GETFD) < 0 ? -LX_EBADF : -LX_EINVAL; }

/* The timerfd behind a guest descriptor, with a reference, or NULL. */
static struct timerfd *tfd_get(int fd)
{
    struct lx_fdobj *o = lx_fd_special(fd) ? lx_fd_obj(fd) : NULL;
    if (o && o->ops != &tfd_ops) {
        lx_fdobj_put(o);
        o = NULL;
    }
    return (struct timerfd *)o;
}

static void its_to_lx(const struct itimerspec *h, struct lx_timespec *l)
{
    l[0].tv_sec = h->it_interval.tv_sec;
    l[0].tv_nsec = h->it_interval.tv_nsec;
    l[1].tv_sec = h->it_value.tv_sec;
    l[1].tv_nsec = h->it_value.tv_nsec;
}

#define LX_TFD_TIMER_ABSTIME 1
#define LX_TFD_TIMER_CANCEL_ON_SET 2

long lx_sys_timerfd_settime(long *a)
{
    if (a[1] & ~(LX_TFD_TIMER_ABSTIME | LX_TFD_TIMER_CANCEL_ON_SET))
        return -LX_EINVAL;
    struct timerfd *t = tfd_get((int)a[0]);
    if (!t)
        return not_kind((int)a[0]);
    const struct lx_timespec *n = (const struct lx_timespec *)a[2]; /* interval, value */
    /* By name: QNX declares it_value before it_interval, Linux after. */
    struct itimerspec h = {.it_interval = {(time_t)n[0].tv_sec, (long)n[0].tv_nsec},
                           .it_value = {(time_t)n[1].tv_sec, (long)n[1].tv_nsec}}, old;
    if ((a[1] & LX_TFD_TIMER_ABSTIME) && (h.it_value.tv_sec || h.it_value.tv_nsec))
        lx_timens_adjust(t->lx_clock, &h.it_value, -1); /* a time in the guest's namespace */
    uint64_t value = (uint64_t)h.it_value.tv_sec * 1000000000u + (uint64_t)h.it_value.tv_nsec;
    pthread_mutex_lock(&t->ev.local.lock); /* a new setting starts a new count */
    if (t->ev.local.count) {
        char c;
        recv((int)a[0], &c, 1, MSG_DONTWAIT);
    }
    t->ev.local.count = 0;
    t->interval = (uint64_t)h.it_interval.tv_sec * 1000000000u + (uint64_t)h.it_interval.tv_nsec;
    t->deadline = !value ? 0 : (a[1] & LX_TFD_TIMER_ABSTIME) ? value : clock_ns(t->clock) + value;
    long r = timer_settime(t->timer, (a[1] & LX_TFD_TIMER_ABSTIME) ? TIMER_ABSTIME : 0, &h, &old);
    pthread_mutex_unlock(&t->ev.local.lock);
    if (r < 0)
        r = lx_err(errno);
    else if (a[3])
        its_to_lx(&old, (struct lx_timespec *)a[3]);
    lx_fdobj_put(&t->ev.obj);
    return r;
}

long lx_sys_timerfd_gettime(long *a)
{
    struct timerfd *t = tfd_get((int)a[0]);
    if (!t)
        return not_kind((int)a[0]);
    struct itimerspec cur;
    long r = timer_gettime(t->timer, &cur) < 0 ? lx_err(errno) : 0;
    if (!r)
        its_to_lx(&cur, (struct lx_timespec *)a[1]);
    lx_fdobj_put(&t->ev.obj);
    return r;
}

/* ---- signalfd ----------------------------------------------------------------------- */

struct signalfd {
    struct lx_fdobj obj;
    uint64_t mask;
    int slot;
    int wake_fd; /* the runtime's end of the pair */
};

/* Keep the guest end readable exactly while a watched signal is queued. A
 * signal queued after the drain writes its own byte. */
static void sfd_rearm(struct signalfd *s, int fd)
{
    char c;
    while (recv(fd, &c, 1, MSG_DONTWAIT) > 0)
        ;
    if (lx_signal_queued() & s->mask)
        send(s->wake_fd, "s", 1, MSG_DONTWAIT);
}

static long sfd_read(struct lx_fdobj *o, int fd, void *buf, size_t len)
{
    struct signalfd *s = (struct signalfd *)o;
    struct lx_signalfd_siginfo *out = buf;
    size_t n = 0, max = len / sizeof(*out);
    if (!max)
        return -LX_EINVAL;
    for (;;) {
        struct lx_siginfo info;
        int sig;
        while (n < max && (sig = lx_signal_take(s->mask, &info)) != 0) {
            memset(&out[n], 0, sizeof(out[n]));
            out[n].ssi_signo = (uint32_t)sig;
            out[n].ssi_errno = info.si_errno;
            out[n].ssi_code = info.si_code;
            out[n].ssi_pid = (uint32_t)info.u.kill.pid; /* u.chld starts with the same pid, uid */
            out[n].ssi_uid = info.u.kill.uid;
            if (sig == LX_SIGCHLD)
                out[n].ssi_status = info.u.chld.status;
            if (info.si_code == LX_SI_TIMER) {
                out[n].ssi_pid = out[n].ssi_uid = 0;
                out[n].ssi_tid = (uint32_t)info.u.timer.tid;
                out[n].ssi_overrun = (uint32_t)info.u.timer.overrun;
                out[n].ssi_ptr = info.u.timer.value;
                out[n].ssi_int = (int32_t)info.u.timer.value;
            } else if (info.si_code == LX_SI_QUEUE) {
                out[n].ssi_ptr = info.u.rt.value;
                out[n].ssi_int = (int32_t)info.u.rt.value;
            }
            n++;
        }
        if (n)
            break;
        /* Wait for a wakeup; honours the descriptor's O_NONBLOCK. */
        char c;
        if (recv(fd, &c, 1, 0) < 0)
            return lx_err(errno);
    }
    sfd_rearm(s, fd);
    return (long)(n * sizeof(*out));
}

static long sfd_write(struct lx_fdobj *o, int fd, const void *buf, size_t len)
{
    (void)o; (void)fd; (void)buf; (void)len;
    return -LX_EINVAL;
}

static void sfd_release(struct lx_fdobj *o)
{
    struct signalfd *s = (struct signalfd *)o;
    lx_signal_unwatch(s->slot); /* signal.c closes wake_fd when it reuses the slot */
    free(s);
}

static const struct lx_fdops sfd_ops = {.read = sfd_read, .write = sfd_write, .release = sfd_release};

long lx_sys_signalfd4(long *a)
{
    if (a[2] != 8 || (a[3] & ~(LX_O_CLOEXEC | LX_O_NONBLOCK)))
        return -LX_EINVAL;
    uint64_t mask = *(const uint64_t *)a[1];
    int fd = (int)a[0];
    if (fd != -1) { /* a new mask for an existing signalfd */
        struct lx_fdobj *o = lx_fd_special(fd) ? lx_fd_obj(fd) : NULL;
        if (!o || o->ops != &sfd_ops) {
            if (o)
                lx_fdobj_put(o);
            return not_kind(fd);
        }
        struct signalfd *s = (struct signalfd *)o;
        s->mask = mask;
        lx_signal_watch_set(s->slot, mask);
        sfd_rearm(s, fd);
        lx_fdobj_put(o);
        return fd;
    }
    struct signalfd *s = calloc(1, sizeof(*s));
    int fds[2];
    if (!s)
        return -LX_ENOMEM;
    if (lx_event_pair(fds, a[3]) < 0) {
        long e = lx_err(errno);
        free(s);
        return e;
    }
    s->slot = lx_signal_watch(mask, fds[1]);
    if (s->slot < 0) {
        close(fds[0]);
        lx_fd_close_internal(fds[1]);
        free(s);
        return -LX_EMFILE;
    }
    s->obj.ops = &sfd_ops;
    s->obj.refs = 1;
    s->mask = mask;
    s->wake_fd = fds[1];
    lx_fd_set_obj(fds[0], &s->obj);
    sfd_rearm(s, fds[0]);
    return fds[0];
}

long lx_sys_signalfd(long *a)
{
    long b[6] = {a[0], a[1], a[2], 0, 0, 0};
    return lx_sys_signalfd4(b);
}

/* ---- inotify ------------------------------------------------------------------------ */

#ifdef HAVE_INOTIFY
static const struct {
    uint32_t lx, host;
} inbits[] = {
    {0x00000001, IN_ACCESS},      {0x00000002, IN_MODIFY},      {0x00000004, IN_ATTRIB},
    {0x00000008, IN_CLOSE_WRITE}, {0x00000010, IN_CLOSE_NOWRITE}, {0x00000020, IN_OPEN},
    {0x00000040, IN_MOVED_FROM},  {0x00000080, IN_MOVED_TO},    {0x00000100, IN_CREATE},
    {0x00000200, IN_DELETE},      {0x00000400, IN_DELETE_SELF}, {0x00000800, IN_MOVE_SELF},
    {0x00002000, IN_UNMOUNT},     {0x00004000, IN_Q_OVERFLOW},  {0x00008000, IN_IGNORED},
    {0x01000000, IN_ONLYDIR},     {0x02000000, IN_DONT_FOLLOW}, {0x20000000, IN_MASK_ADD},
    {0x40000000, IN_ISDIR},       {0x80000000, IN_ONESHOT},
#ifdef IN_EXCL_UNLINK
    {0x04000000, IN_EXCL_UNLINK},
#endif
#ifdef IN_MASK_CREATE
    {0x10000000, IN_MASK_CREATE},
#endif
};

static uint32_t in_convert(uint32_t m, int to_host)
{
    uint32_t r = 0;
    for (size_t i = 0; i < sizeof(inbits) / sizeof(inbits[0]); i++)
        if (m & (to_host ? inbits[i].lx : inbits[i].host))
            r |= to_host ? inbits[i].host : inbits[i].lx;
    return r;
}

/* Linux's struct inotify_event: wd, mask, cookie, len, then the name. */
_Static_assert(sizeof(struct inotify_event) == 16, "inotify_event layout");

/* The watches are kept here too, for /proc/self/fdinfo. And QNX's
 * inotify_add_watch opens the path it watches, so the new watch hears
 * itself closed (IN_CLOSE_NOWRITE), and a watch already on the path or on
 * its directory hears it opened and closed: events Linux never sends,
 * which are taken out as they arrive. */
#define INO_WATCHES 64
#define INO_SKIPS 32
#define LX_IN_OPEN 0x20
#define LX_IN_CLOSE_NOWRITE 0x10
#define LX_IN_IGNORED 0x8000
#define LX_IN_ONESHOT 0x80000000u
#define LX_IN_ISDIR 0x40000000

struct ino {
    struct lx_fdobj obj;
    pthread_mutex_t lock;
    struct {
        int wd;
        uint32_t mask; /* Linux's bits */
        uint64_t ino;
        uint32_t dev;
        char *path; /* host path */
    } w[INO_WATCHES];
    int nw;
    struct {
        int wd;
        uint32_t mask;
        char name[64];
        uint64_t until; /* given up then, if it never came */
    } skip[INO_SKIPS];
    int ns;
    int dead[8];           /* IN_ONESHOT watches that have fired: the host's events for them dropped */
    int ndead;
    unsigned changes;      /* lx_fs_changes at the last read */
    uint64_t lag_until;    /* events of changes seen then may still come until */
    size_t npend;          /* events translated, not yet read */
    char pend[16384];
    struct ino *next;      /* all of the process's, for add_watch to tell */
};

static struct ino *ino_all;
static pthread_mutex_t ino_all_lock = PTHREAD_MUTEX_INITIALIZER; /* before any ino's lock */

static uint64_t mono_ns(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000000u + (uint64_t)t.tv_nsec;
}

/* An event expected from add_watch itself (lock held). */
static void ino_expect(struct ino *in, int wd, uint32_t mask, const char *name)
{
#if LX_HOST_QNX
    if (in->ns == INO_SKIPS || strlen(name) >= sizeof(in->skip[0].name))
        return;
    in->skip[in->ns].wd = wd;
    in->skip[in->ns].mask = mask;
    strcpy(in->skip[in->ns].name, name);
    in->skip[in->ns++].until = mono_ns() + 2000000000u;
#else
    (void)in, (void)wd, (void)mask, (void)name;
#endif
}

/* Whether an event is one expected, which it then uses up (lock held). */
static int ino_skip(struct ino *in, const struct inotify_event *ev)
{
    uint64_t now = in->ns ? mono_ns() : 0;
    for (int i = 0; i < in->ns; i++) {
        if (in->skip[i].until < now) {
            in->skip[i--] = in->skip[--in->ns];
            continue;
        }
        if (in->skip[i].wd == ev->wd && in->skip[i].mask == (ev->mask & ~LX_IN_ISDIR) &&
            strncmp(in->skip[i].name, ev->len ? ev->name : "", ev->len ? ev->len : 1) == 0) {
            memmove(&in->skip[i], &in->skip[i + 1], sizeof(in->skip[0]) * (size_t)(in->ns - i - 1));
            in->ns--;
            return 1;
        }
    }
    return 0;
}

static int ino_find(struct ino *in, int wd)
{
    for (int i = 0; i < in->nw; i++)
        if (in->w[i].wd == wd)
            return i;
    return -1;
}

static void ino_forget(struct ino *in, int wd)
{
    int i = ino_find(in, wd);
    if (i < 0)
        return;
    free(in->w[i].path);
    in->w[i] = in->w[--in->nw];
}

/* QNX also reports things that happened together as one event (IN_CREATE
 * and IN_OPEN of a file made by open, IN_ATTRIB and IN_DELETE_SELF of the
 * last link removed); Linux sends one each, in the order they happen, which
 * is this. */
static const uint32_t in_order[] = {0x100, 0x40, 0x80, 0x4, 0x20, 0x1, 0x2, 0x8, 0x10,
                                    0x200, 0x400, 0x800, 0x2000, 0x4000, 0x8000};

/* One host event into the pending ones, split (lock held). */
static void ino_queue(struct ino *in, const struct inotify_event *ev)
{
    uint32_t m = ev->mask, flags = m & 0xffff0000u;
    if ((m & LX_IN_ISDIR) && (m & 0x400)) /* rmdir: Linux tells no IN_ATTRIB of a directory */
        m &= ~0x4u;
    for (size_t k = 0; k < sizeof(in_order) / sizeof(in_order[0]); k++) {
        if (!(m & in_order[k]))
            continue;
        size_t size = 16 + ev->len;
        if (in->npend + size > sizeof(in->pend))
            return; /* as the kernel's queue overflowing: lost */
        struct inotify_event *o = (struct inotify_event *)(in->pend + in->npend);
        memcpy(o, ev, size);
        o->mask = in_order[k] | flags;
        if (in_order[k] & 0xec00) /* the watch's own end: Linux adds no IN_ISDIR */
            o->mask &= ~LX_IN_ISDIR;
        if (!ino_skip(in, o))
            in->npend += size;
    }
}

/* Linux tells a watch on the directory before a watch on the file itself;
 * QNX the other way round (lock held). */
static void ino_reorder(struct ino *in)
{
    for (size_t off = 0; off < in->npend;) {
        struct inotify_event *a = (struct inotify_event *)(in->pend + off);
        size_t sa = 16 + a->len;
        if (off + sa >= in->npend)
            break;
        struct inotify_event *b = (struct inotify_event *)(in->pend + off + sa);
        size_t sb = 16 + b->len;
        if (a->len == 0 && b->len > 0 && a->wd != b->wd && a->mask == b->mask) {
            char t[16]; /* a has no name: its header is all of it */
            memcpy(t, a, sa);
            memmove(a, b, sb);
            memcpy(in->pend + off + sb, t, sa);
            off += sb + sa;
            continue;
        }
        off += sa;
    }
}

/* QNX's fsevmgr passes events on about 20 ms after the change, a batch
 * at a time; on Linux they are there as the call that made them returns.
 * So a non-blocking read that finds none waits for them, for what is left
 * of 40 ms after it first saw that this process had changed files: a
 * program that changes a file and then reads its own watch finds the
 * events, and an event loop that changes nothing never waits. */
#define INO_LAG_NS 40000000u

static long ino_read(struct lx_fdobj *o, int fd, void *buf, size_t len)
{
    struct ino *in = (struct ino *)o;
    unsigned changes = __atomic_load_n(&lx_fs_changes, __ATOMIC_RELAXED);
    uint64_t t = mono_ns();
    pthread_mutex_lock(&in->lock);
    if (in->changes != changes) {
        in->changes = changes;
        in->lag_until = t + INO_LAG_NS;
    }
    int may_lag = in->lag_until > t;
    int lag_ms = may_lag ? (int)((in->lag_until - t) / 1000000u) + 1 : 0;
    pthread_mutex_unlock(&in->lock);
    for (;;) {
        pthread_mutex_lock(&in->lock);
        size_t have = in->npend;
        pthread_mutex_unlock(&in->lock);
        if (!have) {
            char raw[2048] __attribute__((aligned(8)));
            ssize_t n = read(fd, raw, sizeof(raw));
            if (n < 0 && errno == EAGAIN && may_lag) {
                may_lag = 0;
                struct pollfd p = {fd, POLLIN, 0};
                if (poll(&p, 1, lag_ms) > 0)
                    continue;
                errno = EAGAIN;
            }
            if (n < 0)
                return lx_err(errno);
            pthread_mutex_lock(&in->lock);
            for (ssize_t off = 0; off + 16 <= n;) {
                struct inotify_event *ev = (struct inotify_event *)(raw + off);
                off += 16 + (ssize_t)ev->len;
                ev->mask = in_convert(ev->mask, 0);
                int dead = 0;
                for (int k = 0; k < in->ndead; k++)
                    dead |= in->dead[k] == ev->wd;
                if (dead)
                    continue; /* a one-shot watch that has fired */
                if (ev->mask & LX_IN_IGNORED)
                    ino_forget(in, ev->wd);
                int w = ino_find(in, ev->wd);
                size_t before = in->npend;
                ino_queue(in, ev);
                if (w >= 0 && (in->w[w].mask & LX_IN_ONESHOT) && in->npend > before &&
                    in->npend - before + 16 <= sizeof(in->pend)) {
                    /* IN_ONESHOT, which QNX lacks: the first event, then the
                     * watch is gone (IN_IGNORED), as on Linux. */
                    struct inotify_event *first = (struct inotify_event *)(in->pend + before);
                    in->npend = before + 16 + first->len;
                    struct inotify_event ign = {.wd = ev->wd, .mask = LX_IN_IGNORED};
                    memcpy(in->pend + in->npend, &ign, 16);
                    in->npend += 16;
                    in->dead[in->ndead < 8 ? in->ndead++ : 7] = ev->wd;
                    inotify_rm_watch(fd, ev->wd);
                    ino_forget(in, ev->wd);
                }
            }
            ino_reorder(in);
            have = in->npend;
            pthread_mutex_unlock(&in->lock);
            if (!have)
                continue; /* all of it was QNX's own: wait for more (or EAGAIN) */
        }
        /* Whole events, as many as fit. */
        pthread_mutex_lock(&in->lock);
        size_t used = 0;
        while (used < in->npend) {
            size_t size = 16 + ((struct inotify_event *)(in->pend + used))->len;
            if (used + size > len)
                break;
            used += size;
        }
        char *copy = used ? malloc(used) : NULL;
        if (copy) {
            memcpy(copy, in->pend, used);
            memmove(in->pend, in->pend + used, in->npend - used);
            in->npend -= used;
        }
        pthread_mutex_unlock(&in->lock);
        if (!used)
            return -LX_EINVAL; /* the buffer cannot hold the next event */
        if (!copy)
            return -LX_ENOMEM;
        memcpy(buf, copy, used); /* the guest's memory: no lock held */
        free(copy);
        return (long)used;
    }
}

static void ino_fdinfo(struct lx_fdobj *o, int fd, char *buf, size_t cap)
{
    (void)fd;
    struct ino *in = (struct ino *)o;
    size_t used = 0;
    pthread_mutex_lock(&in->lock);
    for (int i = 0; i < in->nw && used < cap; i++) {
        int k = snprintf(buf + used, cap - used, "inotify wd:%d ino:%llx sdev:%x mask:%x ignored_mask:0\n",
                         in->w[i].wd, (unsigned long long)in->w[i].ino, in->w[i].dev, in->w[i].mask);
        if (k < 0)
            break;
        used += (size_t)k;
    }
    pthread_mutex_unlock(&in->lock);
}

static void ino_release(struct lx_fdobj *o)
{
    struct ino *in = (struct ino *)o;
    pthread_mutex_lock(&ino_all_lock);
    for (struct ino **p = &ino_all; *p; p = &(*p)->next)
        if (*p == in) {
            *p = in->next;
            break;
        }
    pthread_mutex_unlock(&ino_all_lock);
    for (int i = 0; i < in->nw; i++)
        free(in->w[i].path);
    pthread_mutex_destroy(&in->lock);
    free(in);
}

static void ino_after_fork(struct lx_fdobj *o)
{
    pthread_mutex_init(&ino_all_lock, NULL);
    pthread_mutex_init(&((struct ino *)o)->lock, NULL);
}

static const struct lx_fdops ino_ops = {
    .read = ino_read, .release = ino_release, .after_fork = ino_after_fork, .fdinfo = ino_fdinfo};

/* The open and close of `path` by an add_watch, as the watches of another
 * instance (or other watches of the same) hear them (j's lock held). */
static void ino_heard(struct ino *j, const char *path, int except_wd)
{
    const char *slash = strrchr(path, '/');
    size_t dl = !slash ? 0 : slash == path ? 1 : (size_t)(slash - path);
    for (int k = 0; k < j->nw; k++) {
        const char *name;
        if (j->w[k].wd == except_wd)
            continue;
        if (strcmp(j->w[k].path, path) == 0)
            name = "";
        else if (slash && slash[1] && strlen(j->w[k].path) == dl && strncmp(j->w[k].path, path, dl) == 0)
            name = slash + 1;
        else
            continue;
        if (j->w[k].mask & LX_IN_OPEN)
            ino_expect(j, j->w[k].wd, LX_IN_OPEN, name);
        if (j->w[k].mask & LX_IN_CLOSE_NOWRITE)
            ino_expect(j, j->w[k].wd, LX_IN_CLOSE_NOWRITE, name);
    }
}

/* A watch added (or changed): kept, and what QNX will say of it expected. */
static void ino_added(struct ino *in, int wd, uint32_t mask, const char *path)
{
    pthread_mutex_lock(&ino_all_lock);
    for (struct ino *j = ino_all; j; j = j->next)
        if (j != in) {
            pthread_mutex_lock(&j->lock);
            ino_heard(j, path, -1);
            pthread_mutex_unlock(&j->lock);
        }
    pthread_mutex_lock(&in->lock);
    for (int k = 0; k < in->ndead; k++) /* a number the host gives again */
        if (in->dead[k] == wd)
            in->dead[k--] = in->dead[--in->ndead];
    int i = ino_find(in, wd), existed = i >= 0;
    uint32_t events = mask & 0x00000fffu, flags = mask & 0x8f000000u & ~0x20000000u; /* not IN_MASK_ADD */
    if (existed && (mask & 0x20000000u))
        events |= in->w[i].mask & 0x00000fffu;
    if (!existed && in->nw < INO_WATCHES) {
        struct stat st;
        char *p = strdup(path);
        if (p) {
            i = in->nw++;
            in->w[i].wd = wd;
            in->w[i].path = p;
            in->w[i].ino = stat(path, &st) == 0 ? (uint64_t)st.st_ino : 0;
            in->w[i].dev = stat(path, &st) == 0 ? (uint32_t)((major(st.st_dev) << 20) | minor(st.st_dev)) : 0;
        }
    }
    if (i >= 0)
        in->w[i].mask = events | flags;
    if (events & LX_IN_CLOSE_NOWRITE)
        ino_expect(in, wd, LX_IN_CLOSE_NOWRITE, "");
    if (existed && (events & LX_IN_OPEN))
        ino_expect(in, wd, LX_IN_OPEN, "");
    ino_heard(in, path, wd);
    pthread_mutex_unlock(&in->lock);
    pthread_mutex_unlock(&ino_all_lock);
}
#endif

long lx_sys_inotify_init1(long *a)
{
#ifdef HAVE_INOTIFY
    if (a[0] & ~(LX_O_CLOEXEC | LX_O_NONBLOCK))
        return -LX_EINVAL;
    struct ino *o = calloc(1, sizeof(*o));
    if (!o)
        return -LX_ENOMEM;
    int fd = inotify_init1(((a[0] & LX_O_CLOEXEC) ? IN_CLOEXEC : 0) | ((a[0] & LX_O_NONBLOCK) ? IN_NONBLOCK : 0));
    if (fd < 0) {
        long e = lx_err(errno);
        free(o);
        return e;
    }
    o->obj.ops = &ino_ops;
    o->obj.refs = 1;
    pthread_mutex_init(&o->lock, NULL);
    pthread_mutex_lock(&ino_all_lock);
    o->next = ino_all;
    ino_all = o;
    pthread_mutex_unlock(&ino_all_lock);
    lx_fd_set_obj(fd, &o->obj);
    return fd;
#else
    (void)a;
    return -LX_ENOSYS;
#endif
}

long lx_sys_inotify_init(long *a)
{
    long b[6] = {0};
    (void)a;
    return lx_sys_inotify_init1(b);
}

long lx_sys_inotify_add_watch(long *a)
{
#ifdef HAVE_INOTIFY
    struct lx_hpath hp;
    long e = lx_path_resolve(LX_AT_FDCWD, (const char *)a[1],
                             (a[2] & 0x02000000) ? LX_PATH_NOFOLLOW : 0, &hp);
    if (e)
        return e;
    if (hp.proc)
        return -LX_EACCES; /* the generated /proc view does not change on its own */
    /* IN_ONESHOT is carried out here (ino_read); IN_EXCL_UNLINK, if QNX
     * refuses it, is what QNX does anyway: it tells nothing of a file once
     * unlinked. */
    uint32_t host = in_convert((uint32_t)a[2] & ~LX_IN_ONESHOT, 1);
    int r = inotify_add_watch((int)a[0], hp.path, host);
#ifdef IN_EXCL_UNLINK
    if (r < 0 && errno == EINVAL && (host & IN_EXCL_UNLINK))
        r = inotify_add_watch((int)a[0], hp.path, host & ~IN_EXCL_UNLINK);
#endif
    if (r < 0)
        return lx_err(errno);
    struct lx_fdobj *o = lx_fd_obj((int)a[0]);
    if (o) {
        if (o->ops == &ino_ops)
            ino_added((struct ino *)o, r, (uint32_t)a[2], hp.path);
        lx_fdobj_put(o);
    }
    return r;
#else
    (void)a;
    return -LX_ENOSYS;
#endif
}

long lx_sys_inotify_rm_watch(long *a)
{
#ifdef HAVE_INOTIFY
    if (inotify_rm_watch((int)a[0], (int)a[1]) < 0)
        return lx_err(errno);
    struct lx_fdobj *o = lx_fd_obj((int)a[0]);
    if (o) {
        if (o->ops == &ino_ops) {
            struct ino *in = (struct ino *)o;
            pthread_mutex_lock(&in->lock);
            ino_forget(in, (int)a[1]);
            pthread_mutex_unlock(&in->lock);
        }
        lx_fdobj_put(o);
    }
    return 0;
#else
    (void)a;
    return -LX_ENOSYS;
#endif
}

/* ---- epoll ------------------------------------------------------------------------- */

#define LX_EPOLL_CTL_ADD 1
#define LX_EPOLL_CTL_DEL 2
#define LX_EPOLL_CTL_MOD 3
#define LX_EPOLLONESHOT (1u << 30)
#define LX_EPOLLET (1u << 31)
#define LX_EPOLL_CONTROL (LX_EPOLLONESHOT | LX_EPOLLET | (1u << 28) | (1u << 29))

/* An entry of an interest list. Level-triggered entries report whenever
 * the fd is ready. Edge-triggered ones report each event once: a reported
 * bit is disarmed until the guest next does I/O on the fd (lx_epoll_rearm),
 * or until more bytes are waiting than were then. Other bits stay armed, so
 * an always-writable socket still reports incoming data. A ONESHOT entry is
 * disabled after one report until EPOLL_CTL_MOD. */
struct item {
    int fd;
    uint32_t events;   /* as the guest asked */
    uint64_t data;
    uint32_t armed;    /* event bits that may report */
    int enabled;       /* ONESHOT: not fired yet */
    int unread;        /* edge-triggered: bytes waiting when input was reported */
    unsigned id;       /* new for each ADD and MOD: a wait's results are matched by it */
    uint32_t never;    /* bits that cannot happen: EPOLLOUT on a pipe's read end */
    int pipe_w;        /* a pipe's write end: with no reader left, EPOLLERR */
};

/* Whether the pipe `fd` writes to has no reader left. QNX reports such a
 * write end as writable only, where Linux adds POLLERR; an empty write
 * tells (EPIPE), with the SIGPIPE it raises taken back. */
static int pipe_broken(int fd)
{
    sigset_t pipe_set, old, pend;
    sigemptyset(&pipe_set);
    sigaddset(&pipe_set, SIGPIPE);
    pthread_sigmask(SIG_BLOCK, &pipe_set, &old);
    int had = sigpending(&pend) == 0 && sigismember(&pend, SIGPIPE);
    int broken = write(fd, "", 0) < 0 && errno == EPIPE;
    if (broken && !had) {
        struct timespec zero = {0, 0};
        sigtimedwait(&pipe_set, NULL, &zero);
    }
    pthread_sigmask(SIG_SETMASK, &old, NULL);
    return broken;
}

/* An epoll instance. A thread blocked in epoll_wait polls a snapshot of
 * the list, plus the instance's own descriptor: changes from other threads
 * (epoll_ctl, re-arming) write a byte to the runtime end of the pair, and
 * the waiter takes a new snapshot. */
struct epoll {
    struct lx_fdobj obj;
    pthread_mutex_t lock;
    struct item *items;
    int n, cap;
    int waiters;           /* threads in epoll_wait, under lock */
    int rr;                /* item to look at first: ready entries take turns */
    int other_fd;          /* runtime end of the pair */
    unsigned ids;          /* the last item id given out */
    struct epoll *next;    /* all instances, for close and re-arm */
};

static pthread_mutex_t all_lock = PTHREAD_MUTEX_INITIALIZER;
static struct epoll *all;
static volatile unsigned char watched[LX_FD_TRACK];

int lx_epoll_watched(int fd) { return fd >= 0 && fd < LX_FD_TRACK && watched[fd]; }

#define EP_ALWAYS 0x018u /* EPOLLERR | EPOLLHUP: reported whether asked or not */

/* The bits an entry reports: what it asked for, and errors and hangups. */
static uint32_t ev_bits(uint32_t events) { return (events & ~LX_EPOLL_CONTROL) | EP_ALWAYS; }

/* The bits an entry may report now. */
static uint32_t may_bits(const struct item *it)
{
    return ((it->events & LX_EPOLLET) ? it->armed : ev_bits(it->events)) & ~it->never;
}

/* Wake the instance's waiters to take a new snapshot. Under ep->lock. */
static void ep_wake(struct epoll *ep)
{
    if (ep->waiters)
        send(ep->other_fd, "w", 1, MSG_DONTWAIT | MSG_NOSIGNAL);
}

static void recount(int fd)
{
    if (fd < 0 || fd >= LX_FD_TRACK)
        return;
    int any = 0, et = 0;
    for (struct epoll *ep = all; ep; ep = ep->next)
        for (int i = 0; i < ep->n; i++)
            if (ep->items[i].fd == fd) {
                any = 1;
                et |= (ep->items[i].events & LX_EPOLLET) != 0;
            }
    watched[fd] = (unsigned char)any;
    lx_fd_et[fd] = (unsigned char)et;
}

void lx_epoll_rearm(int fd)
{
    pthread_mutex_lock(&all_lock);
    for (struct epoll *ep = all; ep; ep = ep->next) {
        pthread_mutex_lock(&ep->lock);
        int changed = 0;
        for (int i = 0; i < ep->n; i++) {
            struct item *it = &ep->items[i];
            if (it->fd == fd && (it->events & LX_EPOLLET) && !(it->events & LX_EPOLLONESHOT) &&
                it->armed != ev_bits(it->events)) {
                it->armed = ev_bits(it->events);
                it->unread = 0;
                changed = 1;
            }
        }
        if (changed)
            ep_wake(ep);
        pthread_mutex_unlock(&ep->lock);
    }
    pthread_mutex_unlock(&all_lock);
}

static void drop_item(struct epoll *ep, int i) { ep->items[i] = ep->items[--ep->n]; }

/* A watched descriptor was closed: Linux drops it from every set. */
void lx_epoll_forget(int fd)
{
    pthread_mutex_lock(&all_lock);
    for (struct epoll *ep = all; ep; ep = ep->next) {
        pthread_mutex_lock(&ep->lock);
        for (int i = 0; i < ep->n;)
            if (ep->items[i].fd == fd)
                drop_item(ep, i);
            else
                i++;
        pthread_mutex_unlock(&ep->lock);
    }
    recount(fd);
    pthread_mutex_unlock(&all_lock);
}

static void ep_release(struct lx_fdobj *o)
{
    struct epoll *ep = (struct epoll *)o;
    pthread_mutex_lock(&all_lock);
    for (struct epoll **pp = &all; *pp; pp = &(*pp)->next)
        if (*pp == ep) {
            *pp = ep->next;
            break;
        }
    for (int i = 0; i < ep->n; i++) {
        int fd = ep->items[i].fd;
        ep->items[i].fd = -1;
        recount(fd);
    }
    pthread_mutex_unlock(&all_lock);
    lx_fd_close_internal(ep->other_fd);
    pthread_mutex_destroy(&ep->lock);
    free(ep->items);
    free(ep);
}

static void ep_after_fork(struct lx_fdobj *o)
{
    struct epoll *ep = (struct epoll *)o;
    pthread_mutex_init(&ep->lock, NULL);
    ep->waiters = 0; /* they were other threads */
}

static const struct lx_fdops ep_ops = {.release = ep_release, .after_fork = ep_after_fork};

void lx_event_fork(int phase)
{
    if (phase == LX_FORK_PREPARE) {
        pthread_mutex_lock(&all_lock);
        pthread_mutex_lock(&tfd_table_lock);
    } else if (phase == LX_FORK_PARENT) {
        pthread_mutex_unlock(&tfd_table_lock);
        pthread_mutex_unlock(&all_lock);
    } else {
        pthread_mutex_init(&tfd_table_lock, NULL);
        pthread_mutex_init(&all_lock, NULL);
    }
}

long lx_sys_epoll_create1(long *a)
{
    if (a[0] & ~LX_O_CLOEXEC)
        return -LX_EINVAL;
    struct epoll *ep = calloc(1, sizeof(*ep));
    if (!ep)
        return -LX_ENOMEM;
    int fds[2];
    if (lx_event_pair(fds, a[0]) < 0) {
        free(ep);
        return lx_err(errno);
    }
    ep->obj.ops = &ep_ops;
    ep->obj.refs = 1;
    pthread_mutex_init(&ep->lock, NULL);
    ep->other_fd = fds[1];
    pthread_mutex_lock(&all_lock);
    ep->next = all;
    all = ep;
    pthread_mutex_unlock(&all_lock);
    lx_fd_set_obj(fds[0], &ep->obj);
    return fds[0];
}

long lx_sys_epoll_create(long *a)
{
    if (a[0] <= 0)
        return -LX_EINVAL;
    long b[6] = {0};
    return lx_sys_epoll_create1(b);
}

static struct epoll *get_epoll(int epfd)
{
    struct lx_fdobj *o = lx_fd_obj(epfd);
    if (o && o->ops != &ep_ops) {
        lx_fdobj_put(o);
        return NULL;
    }
    return (struct epoll *)o;
}

/* struct epoll_event: packed (12 bytes) on x86_64, 16 bytes elsewhere. */
#if defined(__x86_64__)
struct lx_epoll_event {
    uint32_t events;
    uint64_t data;
} __attribute__((packed));
#else
struct lx_epoll_event {
    uint32_t events;
    uint64_t data;
};
#endif

/* The epoll instance behind `fd`, without a reference: under all_lock an
 * instance on the `all` list stays alive (ep_release needs the lock). */
static struct epoll *peek_epoll(int fd)
{
    struct lx_fdobj *o = lx_fd_peek(fd);
    for (struct epoll *e = all; o && e; e = e->next)
        if (&e->obj == o)
            return e;
    return NULL;
}

/* Character devices without a poll operation on Linux: /dev/null, /dev/zero
 * and /dev/full (epoll_ctl gives EPERM). */
static int never_ready(const struct stat *st)
{
    static const char *const devs[] = {"/dev/null", "/dev/zero", "/dev/full"};
    if (!S_ISCHR(st->st_mode))
        return 0;
    for (size_t i = 0; i < sizeof(devs) / sizeof(devs[0]); i++) {
        struct stat d;
        if (stat(devs[i], &d) == 0 && d.st_rdev == st->st_rdev && d.st_dev == st->st_dev)
            return 1;
    }
    return 0;
}

/* A file or directory, which Linux does not let epoll watch. A QNX shared
 * memory object (memfd_create) is a regular file to the guest. */
static int file_like(const struct stat *st)
{
#ifdef S_ISNAM
    if (S_ISNAM(st->st_mode))
        return 1;
#endif
    return S_ISREG(st->st_mode) || S_ISDIR(st->st_mode);
}

/* The mount table can be watched for changes (GLib does); there are none. */
static int mount_table(int fd)
{
    const char *g = lx_fd_path(fd);
    return g && strncmp(g, "/proc/", 6) == 0 && (strstr(g, "/mountinfo") || strstr(g, "/mounts"));
}

/* The deepest chain of epoll instances below `ep` (0: none), or -1 if
 * `target` is among them. Under all_lock. */
static int ep_depth(struct epoll *ep, struct epoll *target, int level)
{
    if (ep == target)
        return -1;
    if (level > 8)
        return level; /* deeper than allowed anyway */
    pthread_mutex_lock(&ep->lock);
    int n = ep->n, *fds = malloc(((size_t)n + 1) * sizeof(int));
    for (int i = 0; fds && i < n; i++)
        fds[i] = ep->items[i].fd;
    pthread_mutex_unlock(&ep->lock);
    int deepest = 0;
    for (int i = 0; fds && i < n && deepest >= 0; i++) {
        struct epoll *sub = peek_epoll(fds[i]);
        if (!sub)
            continue;
        int d = ep_depth(sub, target, level + 1);
        deepest = d < 0 ? -1 : (d + 1 > deepest ? d + 1 : deepest);
    }
    free(fds);
    return deepest;
}

/* The longest chain of links from `ep` down to `target`, or -1 if it is
 * not below. Under all_lock. */
static int ep_dist(struct epoll *ep, struct epoll *target, int level)
{
    if (ep == target)
        return 0;
    if (level > 8)
        return -1;
    pthread_mutex_lock(&ep->lock);
    int n = ep->n, *fds = malloc(((size_t)n + 1) * sizeof(int));
    for (int i = 0; fds && i < n; i++)
        fds[i] = ep->items[i].fd;
    pthread_mutex_unlock(&ep->lock);
    int best = -1;
    for (int i = 0; fds && i < n; i++) {
        struct epoll *sub = peek_epoll(fds[i]);
        if (!sub)
            continue;
        int d = ep_dist(sub, target, level + 1);
        if (d >= 0 && d + 1 > best)
            best = d + 1;
    }
    free(fds);
    return best;
}

/* Adding `fd` to `ep`: ELOOP for a cycle, EINVAL past Linux's nesting
 * limit (EP_MAX_NESTS, 4). Under all_lock. */
static long ep_nest_check(struct epoll *ep, int fd)
{
    struct epoll *sub = peek_epoll(fd);
    if (!sub)
        return 0;
    int below = ep_depth(sub, ep, 0);
    if (below < 0)
        return -LX_ELOOP;
    /* How deep `ep` itself sits under other instances. */
    int above = 0;
    for (struct epoll *e = all; e; e = e->next) {
        int d = e == ep ? -1 : ep_dist(e, ep, 0);
        if (d > above)
            above = d;
    }
    return above + 1 + below > 4 ? -LX_EINVAL : 0;
}

long lx_sys_epoll_ctl(long *a)
{
    int epfd = (int)a[0], op = (int)a[1], fd = (int)a[2];
    /* Linux's order: the event (EFAULT), the descriptors (EBADF), then
     * what they are (EINVAL, EPERM). The event is read before any lock. */
    struct lx_epoll_event evc = {0, 0}, *ev = &evc;
    if (op != LX_EPOLL_CTL_DEL)
        evc = *(const struct lx_epoll_event *)a[3];
    if (fcntl(epfd, F_GETFD) < 0 || fcntl(fd, F_GETFD) < 0 || LX_FD_OPATH(epfd) || LX_FD_OPATH(fd))
        return -LX_EBADF;
    struct epoll *ep = get_epoll(epfd);
    if (!ep)
        return -LX_EINVAL;
    long r = 0;
    struct stat st = {0};
    if (fd == epfd || fd >= LX_FD_TRACK)
        r = -LX_EINVAL;
    else if (fstat(fd, &st) < 0 || ((file_like(&st) || never_ready(&st)) && !(!(evc.events & 0x45) && mount_table(fd))))
        r = -LX_EPERM; /* as on Linux: they cannot be polled. (QNX cannot fstat a
                          directory that was removed while open.) */
    if (r) {
        lx_fdobj_put(&ep->obj);
        return r;
    }

    pthread_mutex_lock(&all_lock);
    if (op == LX_EPOLL_CTL_ADD)
        r = ep_nest_check(ep, fd);
    if (r) {
        pthread_mutex_unlock(&all_lock);
        lx_fdobj_put(&ep->obj);
        return r;
    }
    pthread_mutex_lock(&ep->lock);
    int idx = -1;
    for (int i = 0; i < ep->n; i++)
        if (ep->items[i].fd == fd)
            idx = i;
    switch (op) {
    case LX_EPOLL_CTL_ADD:
        if (idx >= 0) {
            r = -LX_EEXIST;
            break;
        }
        if (ep->n == ep->cap) {
            int cap = ep->cap ? 2 * ep->cap : 16;
            struct item *n = realloc(ep->items, (size_t)cap * sizeof(*n));
            if (!n) {
                r = -LX_ENOMEM;
                break;
            }
            ep->items = n;
            ep->cap = cap;
        }
        idx = ep->n++;
        /* fall through */
    case LX_EPOLL_CTL_MOD:
        if (idx < 0) {
            r = -LX_ENOENT;
            break;
        }
        ep->items[idx] = (struct item){fd, ev->events, ev->data, ev_bits(ev->events), 1, 0, ++ep->ids, 0, 0};
        /* The read end of a pipe is writable on QNX, and the write end
         * readable; never on Linux. */
        if (S_ISFIFO(st.st_mode) && (fcntl(fd, F_GETFL) & O_ACCMODE) == O_RDONLY) {
            ep->items[idx].never = 0x104; /* EPOLLOUT, EPOLLWRNORM */
        } else if (S_ISFIFO(st.st_mode)) {
            if ((fcntl(fd, F_GETFL) & O_ACCMODE) == O_WRONLY)
                ep->items[idx].never = 0x041; /* EPOLLIN, EPOLLRDNORM */
            ep->items[idx].pipe_w = LX_HOST_QNX;
        }
        ep_wake(ep);
        break;
    case LX_EPOLL_CTL_DEL:
        if (idx < 0)
            r = -LX_ENOENT;
        else
            drop_item(ep, idx);
        break;
    default:
        r = -LX_EINVAL;
    }
    pthread_mutex_unlock(&ep->lock);
    recount(fd);
    pthread_mutex_unlock(&all_lock);
    lx_fdobj_put(&ep->obj);
    return r;
}

/* Timeouts: a deadline in nanoseconds, and the milliseconds left until it
 * rounded up. Linux never returns from a wait before its timeout; a host
 * poll may wake a little early, or the truncated milliseconds of a deadline
 * would end it early, so a wait that times out before the deadline waits
 * again. */
static int64_t now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}

static int ms_left(int64_t end)
{
    int64_t d = end - now_ns();
    return d <= 0 ? 0 : d >= (int64_t)INT_MAX * 1000000 ? INT_MAX : (int)((d + 999999) / 1000000);
}

/* Take what entry `id` reports for host events `revents`, and disarm
 * accordingly. Under ep->lock. The entry is found by its id, not its fd:
 * while the wait polled, another thread may have closed the fd and added a
 * new one with the same number, and what the old one reported (POLLNVAL,
 * a hangup) is not about the new one. */
static uint32_t ep_take(struct epoll *ep, unsigned id, int fd, short revents, uint64_t *data)
{
    for (int i = 0; i < ep->n; i++) {
        struct item *it = &ep->items[i];
        if (it->id != id || it->fd != fd || !it->enabled)
            continue;
        if (revents & POLLNVAL) { /* closed behind our back: Linux drops it */
            drop_item(ep, i);
            return 0;
        }
        if (it->pipe_w && (revents & POLLOUT) && pipe_broken(fd))
            revents |= POLLERR;
        uint32_t host = lx_poll_from_host(revents);
#ifndef POLLRDHUP
        if ((it->events & LX_POLLRDHUP) && (revents & (POLLIN | POLLHUP)) && rd_shut(fd))
            host |= LX_POLLRDHUP;
#endif
        uint32_t got = host & may_bits(it);
        if (!got) {
            /* Reported before. Another thread's wait may have taken it from
             * the same poll; then the next snapshot does not ask for it.
             * But a hangup or an error the host gives whether asked for or
             * not: that entry is out of the poll set until the guest's next
             * I/O on it re-arms it, or every wait would return at once and
             * find nothing. */
            if ((it->events & LX_EPOLLET) && host && !(host & ~EP_ALWAYS))
                it->armed = 0;
            return 0;
        }
        if (it->events & LX_EPOLLET) {
            it->armed &= ~got;
            if ((got & 1) && ioctl(fd, FIONREAD, &it->unread) < 0)
                it->unread = 0;
        }
        if (it->events & LX_EPOLLONESHOT)
            it->enabled = 0;
        *data = it->data;
        return got;
    }
    return 0;
}

/* An edge-triggered entry whose input was reported and not touched since:
 * if more has come in, that is a new edge. Nothing tells when it does, so
 * a wait looks again every UNREAD_MS while there is such an entry (there
 * rarely is: programs that ask for edges read until EAGAIN, and that
 * re-arms the entry). */
#define UNREAD_MS 50
static int still_unread(struct item *it)
{
    int n;
    if ((it->armed & 1) || ioctl(it->fd, FIONREAD, &n) < 0) {
        it->unread = 0;
        return 0;
    }
    if (n > it->unread)
        it->armed |= ev_bits(it->events) & 0x41; /* EPOLLIN, EPOLLRDNORM */
    it->unread = n;
    return n > 0;
}

static long do_epoll_wait(int epfd, struct lx_epoll_event *out, int max, int timeout)
{
    if (max <= 0 || max > INT_MAX / (int)sizeof(*out))
        return -LX_EINVAL;
    struct epoll *ep = get_epoll(epfd);
    if (!ep)
        return fcntl(epfd, F_GETFD) < 0 ? -LX_EBADF : -LX_EINVAL;

    /* Events are gathered here under the lock and copied out after it:
     * a bad buffer then faults (EFAULT) with no lock held. */
    int64_t end = timeout > 0 ? now_ns() + (int64_t)timeout * 1000000 : 0;
    /* Small sets on the stack: fresh heap memory is a page fault each on
     * QNX (lazy.c), which a wait that should not wait cannot afford. */
    enum { SMALL = 32 };
    struct pollfd p_small[SMALL + 1], *p = p_small;
    struct lx_epoll_event got_small[SMALL + 1], *got_ev = got_small;
    unsigned pid_small[SMALL + 1], *pid = pid_small; /* item id of each p[] entry */
    long count = 0;
    for (;;) {
        /* Snapshot the entries that may report, and the wakeup end. */
        pthread_mutex_lock(&ep->lock);
        int cap = ep->n < max ? ep->n : max;
        if (ep->n > SMALL) {
            struct pollfd *np = realloc(p == p_small ? NULL : p, ((size_t)ep->n + 1) * sizeof(*p));
            struct lx_epoll_event *ng = np ? realloc(got_ev == got_small ? NULL : got_ev, ((size_t)cap + 1) * sizeof(*ng)) : NULL;
            unsigned *ni = ng ? realloc(pid == pid_small ? NULL : pid, ((size_t)ep->n + 1) * sizeof(*ni)) : NULL;
            if (np)
                p = np;
            if (ng)
                got_ev = ng;
            if (ni)
                pid = ni;
            if (!ni) {
                pthread_mutex_unlock(&ep->lock);
                count = -LX_ENOMEM;
                break;
            }
        }
        /* From where the last full report stopped, so that more ready
         * entries than `max` take turns, as Linux rotates its ready list. */
        int n = 0, unread = 0;
        for (int k = 0; k < ep->n; k++) {
            int i = (ep->rr + k) % ep->n;
            struct item *it = &ep->items[i];
            if ((it->events & LX_EPOLLET) && it->unread > 0)
                unread += still_unread(it);
            uint32_t may = may_bits(it);
            if (!it->enabled || !may)
                continue;
            pid[n] = it->id;
            p[n++] = (struct pollfd){.fd = it->fd, .events = host_events(it->fd, may)};
        }
        p[n] = (struct pollfd){.fd = epfd, .events = POLLIN};
        ep->waiters++;
        pthread_mutex_unlock(&ep->lock);

        int wait = timeout < 0 ? -1 : timeout == 0 ? 0 : ms_left(end);
        if (unread && (wait < 0 || wait > UNREAD_MS))
            wait = UNREAD_MS;
        /* A wait that does not wait has no wakeup to hear: its socket (a
         * round trip to the network stack on QNX) is left out, and with
         * nothing else to ask, so is the host. */
        p[n].revents = 0;
        int r = wait == 0 && n == 0 ? 0 : wait_fds(p, wait == 0 ? n : n + 1, epfd, wait);
        int e = errno;

        pthread_mutex_lock(&ep->lock);
        ep->waiters--;
        if (r < 0) {
            pthread_mutex_unlock(&ep->lock);
            count = lx_err(e);
            break;
        }
        if (p[n].revents & POLLIN) { /* woken: drain the wakeups */
            char buf[64];
            while (recv(epfd, buf, sizeof(buf), MSG_DONTWAIT) > 0)
                ;
        }
        for (int i = 0; i < n && count < cap; i++) {
            uint64_t data;
            uint32_t got = p[i].revents ? ep_take(ep, pid[i], p[i].fd, fix_hup(p[i].fd, p[i].revents), &data) : 0;
            if (got) {
                got_ev[count++] = (struct lx_epoll_event){got, data};
                if (count == max)
                    for (int k = 0; k < ep->n; k++)
                        if (ep->items[k].id == pid[i])
                            ep->rr = (k + 1) % ep->n;
            }
        }
        pthread_mutex_unlock(&ep->lock);
        if (count || timeout == 0 || (timeout > 0 && now_ns() >= end))
            break;
        /* Woken by a change, or nothing left to report: a new snapshot. */
    }
    if (p != p_small)
        free(p);
    if (pid != pid_small)
        free(pid);
    lx_fdobj_put(&ep->obj);
    if (count > 0)
        memcpy(out, got_ev, (size_t)count * sizeof(*out)); /* may fault: EFAULT */
    if (got_ev != got_small)
        free(got_ev);
    return count;
}

long lx_sys_epoll_wait(long *a)
{
    return do_epoll_wait((int)a[0], (struct lx_epoll_event *)a[1], (int)a[2], (int)a[3]);
}

long lx_sys_epoll_pwait(long *a)
{
    if (a[4] && lx_signal_wait_mask(lx_thread_self(), *(const uint64_t *)a[4]))
        return -LX_EINTR;
    return do_epoll_wait((int)a[0], (struct lx_epoll_event *)a[1], (int)a[2], (int)a[3]);
}

long lx_sys_epoll_pwait2(long *a)
{
    const struct lx_timespec *ts = (const struct lx_timespec *)a[3];
    if (ts && (ts->tv_sec < 0 || ts->tv_nsec < 0 || ts->tv_nsec >= 1000000000))
        return -LX_EINVAL;
    long b[6] = {a[0], a[1], a[2], timeout_ms(ts), a[4], a[5]};
    return lx_sys_epoll_pwait(b);
}

/* ---- waiting for descriptors that may be epoll instances ---------------------------
 * An epoll instance can itself be polled (event loops inside event loops:
 * GLib, libinput, libwayland, systemd): it is readable while epoll_wait on
 * it would report something. The host's poll is then asked about what is in
 * the instance, too. */
struct wait_set {
    struct pollfd *q;
    int *owner;             /* the caller's entry that q[i] stands for */
    uint32_t *may;          /* what q[i] may report */
    int n, cap;
    struct epoll *eps[32];  /* instances looked into, referenced */
    int neps;
};

static int ws_add(struct wait_set *w, int fd, short events, int owner, uint32_t may)
{
    if (w->n == w->cap) {
        int cap = w->cap ? 2 * w->cap : 64;
        void *q = realloc(w->q, (size_t)cap * sizeof(*w->q));
        w->q = q ? q : w->q;
        void *o = realloc(w->owner, (size_t)cap * sizeof(*w->owner));
        w->owner = o ? o : w->owner;
        void *m = realloc(w->may, (size_t)cap * sizeof(*w->may));
        w->may = m ? m : w->may;
        if (!q || !o || !m)
            return -1;
        w->cap = cap;
    }
    w->q[w->n] = (struct pollfd){.fd = fd, .events = events};
    w->owner[w->n] = owner;
    w->may[w->n++] = may;
    return 0;
}

/* The entries of an instance and of those in it. Under all_lock. */
static int ws_expand(struct wait_set *w, struct epoll *ep, int owner, int level)
{
    if (level > 4 || w->neps == 32)
        return 0;
    __atomic_add_fetch(&ep->obj.refs, 1, __ATOMIC_RELAXED);
    w->eps[w->neps++] = ep;
    pthread_mutex_lock(&ep->lock);
    ep->waiters++;
    int r = 0, n = ep->n;
    struct item *items = malloc(((size_t)n + 1) * sizeof(*items));
    if (items)
        memcpy(items, ep->items, (size_t)n * sizeof(*items));
    pthread_mutex_unlock(&ep->lock);
    for (int i = 0; items && i < n && r == 0; i++) {
        struct item *it = &items[i];
        uint32_t may = may_bits(it);
        if (!it->enabled || !may)
            continue;
        struct epoll *sub = peek_epoll(it->fd);
        if (sub) {
            r = ws_add(w, it->fd, POLLIN, owner, 0);
            r = r ? r : ws_expand(w, sub, owner, level + 1);
        } else {
            r = ws_add(w, it->fd, host_events(it->fd, may), owner, may);
        }
    }
    free(items);
    return items ? r : -1;
}

static int is_epoll(int fd) { return lx_fd_special(fd) && lx_fd_has_ops(fd, &ep_ops); }

/* Input the runtime holds for a descriptor, which the host cannot see: an
 * inotify's events translated and not yet read (one host read may give
 * more than the guest's buffer took). */
static int held_input(int fd)
{
    struct lx_fdobj *o = lx_fd_special(fd) ? lx_fd_obj(fd) : NULL;
    if (!o)
        return 0;
    int r = 0;
    if (o->ops == &ino_ops) {
        struct ino *in = (struct ino *)o;
        pthread_mutex_lock(&in->lock);
        r = in->npend > 0;
        pthread_mutex_unlock(&in->lock);
    }
    lx_fdobj_put(o);
    return r;
}

static int wait_host(struct pollfd *p, int n, int self, int timeout);

/* poll() for p, with what the runtime holds counted as ready: then the
 * host is only asked what else is, without waiting. */
static int wait_fds(struct pollfd *p, int n, int self, int timeout)
{
    int held = 0;
    for (int i = 0; i < n; i++)
        if (p[i].fd != self && (p[i].events & POLLIN) && lx_fd_special(p[i].fd) && held_input(p[i].fd))
            held = 1;
    int r = wait_host(p, n, self, held ? 0 : timeout);
    if (!held || r < 0)
        return r;
    r = 0;
    for (int i = 0; i < n; i++) {
        if (p[i].fd != self && (p[i].events & POLLIN) && lx_fd_special(p[i].fd) && held_input(p[i].fd))
            p[i].revents |= POLLIN | POLLRDNORM;
        r += p[i].revents != 0;
    }
    return r;
}

/* poll(), where entries other than the one for `self` may be epoll
 * instances. */
static int wait_host(struct pollfd *p, int n, int self, int timeout)
{
    int any = 0;
    for (int i = 0; i < n && all; i++)
        any |= p[i].fd != self && (p[i].events & POLLIN) && is_epoll(p[i].fd);
    if (!any)
        return poll(p, (nfds_t)n, timeout);

    int64_t end = timeout > 0 ? now_ns() + (int64_t)timeout * 1000000 : 0;
    for (;;) {
        struct wait_set w = {0};
        int bad = 0, ready = 0;
        for (int i = 0; i < n && !bad; i++)
            bad = ws_add(&w, p[i].fd, p[i].events, i, 0);
        pthread_mutex_lock(&all_lock);
        for (int i = 0; i < n && !bad; i++) {
            struct epoll *ep = p[i].fd != self && is_epoll(p[i].fd) ? peek_epoll(p[i].fd) : NULL;
            if (ep && (p[i].events & POLLIN)) {
                w.may[i] = 1; /* (marks it: its own readiness is only a wakeup) */
                bad = ws_expand(&w, ep, i, 0);
            }
        }
        pthread_mutex_unlock(&all_lock);
        int wait = timeout < 0 ? -1 : timeout == 0 ? 0 : ms_left(end);
        int r = bad ? -1 : poll(w.q, (nfds_t)w.n, wait);
        int e = bad ? ENOMEM : errno;
        for (int i = 0; i < w.neps; i++) {
            pthread_mutex_lock(&w.eps[i]->lock);
            w.eps[i]->waiters--;
            pthread_mutex_unlock(&w.eps[i]->lock);
            lx_fdobj_put(&w.eps[i]->obj);
        }
        for (int i = 0; r >= 0 && i < n; i++) {
            p[i].revents = w.q[i].revents;
            if (w.may[i] && (p[i].revents & POLLIN)) { /* a wakeup, not an event */
                char buf[64];
                while (recv(p[i].fd, buf, sizeof(buf), MSG_DONTWAIT) > 0)
                    ;
                p[i].revents &= (short)~(POLLIN | POLLRDNORM);
            }
        }
        for (int i = n; r >= 0 && i < w.n; i++)
            if (w.q[i].revents && (lx_poll_from_host(fix_hup(w.q[i].fd, w.q[i].revents)) & w.may[i]))
                p[w.owner[i]].revents |= POLLIN | POLLRDNORM;
        for (int i = 0; r >= 0 && i < n; i++)
            ready += p[i].revents != 0;
        free(w.q);
        free(w.owner);
        free(w.may);
        if (r < 0) {
            errno = e;
            return -1;
        }
        if (ready || timeout == 0 || (timeout > 0 && now_ns() >= end))
            return ready;
    }
}
