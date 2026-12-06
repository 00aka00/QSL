/* POSIX timers: timer_create and friends.
 *
 * Each guest timer is a host timer that notifies a runtime callback
 * (notify.c). The callback raises the guest's signal on the target
 * thread (SIGEV_THREAD_ID, which glibc uses for its SIGEV_THREAD timers)
 * or on the process (SIGEV_SIGNAL), with Linux's timer siginfo: SI_TIMER,
 * the timer id, the overrun count and the sigval. As on Linux a timer has
 * at most one signal on its way: expirations meanwhile add to the overrun,
 * which the signal reports and timer_getoverrun returns once delivered.
 * A signal the runtime cannot raise just now (signal.c: too many on their
 * way to the same target, or a host that would merge it with another
 * timer's) counts an overrun if the timer is periodic and is tried again
 * shortly if it is not, so that no timer loses its signal for good.
 *
 * A late callback, after timer_delete, carries a slot and generation and
 * finds the slot changed. Timers are not inherited by fork.
 */
#include "lx_sys.h"

#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

#define MAX_TIMERS 256

struct lx_itimerspec {
    struct lx_timespec interval, value;
};

static struct ptimer {
    int used;               /* under lock */
    unsigned gen;
    timer_t host;
    int notify, sig, tid;
    uint64_t value;
    int pending;            /* a signal is on its way (atomic) */
    int overrun_acc;        /* expirations since it was raised (atomic) */
    int overrun_last;       /* what the last delivered signal reported */
    int armed, periodic;    /* under lock: a callback after disarming is late */
    int retry_ms;           /* under lock: a one-shot waiting for the signal's place */
    clockid_t clk;
    long lx_clk;            /* the guest's id (time namespaces) */
} timers[MAX_TIMERS];
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;

static uintptr_t cookie(int id) { return (uintptr_t)timers[id].gen << 16 | (uintptr_t)id; }

/* Overruns add up to at most INT_MAX, as Linux's (DELAYTIMER_MAX). */
static void acc_add(int *acc, int n)
{
    int o = __atomic_load_n(acc, __ATOMIC_RELAXED), v;
    do
        v = (long)o + n > INT_MAX ? INT_MAX : o + n;
    while (!__atomic_compare_exchange_n(acc, &o, v, 0, __ATOMIC_SEQ_CST, __ATOMIC_RELAXED));
}

static void expired(union sigval v)
{
    sigset_t all;
    sigfillset(&all);
    pthread_sigmask(SIG_BLOCK, &all, NULL); /* a host thread: no guest signal is for it */
    uintptr_t c = (uintptr_t)v.sival_ptr;
    int id = (int)(c & 0xffff);
    if (id >= MAX_TIMERS)
        return;
    pthread_mutex_lock(&lock);
    struct ptimer *p = &timers[id];
    if (p->used && cookie(id) == c && p->armed && p->notify != LX_SIGEV_NONE) {
        if (!p->periodic)
            p->armed = 0; /* a one-shot timer fires once */
        int over = timer_getoverrun(p->host);
        int n = 1 + (over > 0 ? over : 0);
        if (lx_signal_ignored(p->sig)) {
            /* Linux discards it; the timer goes on. */
        } else if (__atomic_load_n(&p->pending, __ATOMIC_ACQUIRE)) {
            acc_add(&p->overrun_acc, n);
        } else {
            acc_add(&p->overrun_acc, n - 1);
            __atomic_store_n(&p->pending, 1, __ATOMIC_RELEASE);
            struct lx_siginfo info;
            memset(&info, 0, sizeof(info));
            info.si_signo = p->sig;
            info.si_code = LX_SI_TIMER;
            info.u.timer.tid = id;
            info.u.timer.value = p->value;
            struct lx_thread *t = p->notify == LX_SIGEV_THREAD_ID ? lx_thread_find(p->tid) : NULL;
            int raised = lx_signal_raise(t, p->sig, &info);
            LXLOG(2, "timer %d expired: signal %d %s", id, p->sig, raised ? "raised" : "has no room yet");
            if (raised) {
                p->retry_ms = 0;
            } else {
                /* No room for it now (nobody can have taken ours: it was
                 * never raised). */
                __atomic_store_n(&p->pending, 0, __ATOMIC_RELEASE);
                if (p->periodic) {
                    acc_add(&p->overrun_acc, 1);
                } else {
                    p->retry_ms = p->retry_ms ? (p->retry_ms < 64 ? p->retry_ms * 2 : 100) : 1;
                    struct itimerspec again = {.it_value = {0, p->retry_ms * 1000000L}};
                    if (timer_settime(p->host, 0, &again, NULL) == 0)
                        p->armed = 1;
                }
            }
        }
    }
    pthread_mutex_unlock(&lock);
}

/* In the signal handler, as the timer's signal is delivered or queued:
 * atomics only. */
void lx_timer_taken(struct lx_siginfo *info)
{
    int id = info->u.timer.tid;
    if (id < 0 || id >= MAX_TIMERS)
        return;
    struct ptimer *p = &timers[id];
    int over = __atomic_exchange_n(&p->overrun_acc, 0, __ATOMIC_SEQ_CST);
    if (over < 0)
        over = INT_MAX;
    p->overrun_last = over;
    info->u.timer.overrun = over;
    __atomic_store_n(&p->pending, 0, __ATOMIC_RELEASE);
}

void lx_timer_fork(int phase)
{
    if (phase == LX_FORK_PREPARE) {
        pthread_mutex_lock(&lock);
    } else if (phase == LX_FORK_PARENT) {
        pthread_mutex_unlock(&lock);
    } else {
        pthread_mutex_init(&lock, NULL);
        for (int i = 0; i < MAX_TIMERS; i++)
            timers[i].used = 0; /* the host timers were the parent's */
    }
}

long lx_sys_timer_create(long *a)
{
    clockid_t clk;
    long e = lx_clock_id(a[0], &clk);
    if (e)
        return e;
    struct lx_sigevent ev = {.notify = LX_SIGEV_SIGNAL, .signo = LX_SIGALRM};
    int use_id_value = 1;
    if (a[1]) {
        ev = *(const struct lx_sigevent *)a[1];
        use_id_value = 0;
    }
    int *out = (int *)a[2];
    *out = -1; /* EFAULT now rather than after the timer exists */
    switch (ev.notify) {
    case LX_SIGEV_NONE:
        break;
    case LX_SIGEV_THREAD_ID:
        if (!lx_thread_find(ev.tid))
            return -LX_EINVAL;
        /* fall through */
    case LX_SIGEV_SIGNAL:
    case LX_SIGEV_THREAD: /* the C library's business; the kernel signals, as for SIGEV_SIGNAL */
        if (ev.signo < 1 || ev.signo > LX_NSIG)
            return -LX_EINVAL;
        if (ev.notify == LX_SIGEV_THREAD)
            ev.notify = LX_SIGEV_SIGNAL;
        break;
    default:
        return -LX_EINVAL;
    }

    pthread_mutex_lock(&lock);
    int id = 0;
    while (id < MAX_TIMERS && timers[id].used)
        id++;
    if (id == MAX_TIMERS) {
        pthread_mutex_unlock(&lock);
        return -LX_EAGAIN;
    }
    struct ptimer *p = &timers[id];
    p->gen++;
    struct sigevent sev;
    if (lx_host_notify(&sev, LX_NOTE_TIMER, expired, cookie(id)) < 0 || timer_create(clk, &sev, &p->host) < 0) {
        long err = errno == ENOTSUP || errno == EINVAL ? -LX_EINVAL : lx_err(errno);
        pthread_mutex_unlock(&lock);
        return err;
    }
    p->used = 1;
    p->notify = ev.notify;
    p->sig = ev.signo;
    p->tid = ev.tid;
    p->value = use_id_value ? (uint64_t)id : ev.value;
    p->pending = p->overrun_acc = p->overrun_last = 0;
    p->armed = p->periodic = p->retry_ms = 0;
    p->clk = clk;
    p->lx_clk = a[0];
    pthread_mutex_unlock(&lock);
    *out = id;
    return 0;
}

/* The timer behind a guest id, locked, or NULL. */
static struct ptimer *get(long id)
{
    if (id < 0 || id >= MAX_TIMERS)
        return NULL;
    pthread_mutex_lock(&lock);
    if (timers[id].used)
        return &timers[id];
    pthread_mutex_unlock(&lock);
    return NULL;
}

static void to_lx(struct lx_itimerspec *o, const struct itimerspec *h)
{
    o->interval.tv_sec = h->it_interval.tv_sec;
    o->interval.tv_nsec = h->it_interval.tv_nsec;
    o->value.tv_sec = h->it_value.tv_sec;
    o->value.tv_nsec = h->it_value.tv_nsec;
}

long lx_sys_timer_settime(long *a)
{
    const struct lx_itimerspec *in = (const struct lx_itimerspec *)a[2];
    if (!in)
        return -LX_EINVAL;
    struct lx_itimerspec n = *in; /* EFAULT before any lock */
    struct lx_itimerspec *old = (struct lx_itimerspec *)a[3];
    if (n.value.tv_nsec < 0 || n.value.tv_nsec >= 1000000000 || n.value.tv_sec < 0 ||
        n.interval.tv_nsec < 0 || n.interval.tv_nsec >= 1000000000 || n.interval.tv_sec < 0)
        return -LX_EINVAL;
    /* By name: QNX declares it_value before it_interval, Linux after. */
    struct itimerspec h = {.it_interval = {n.interval.tv_sec, n.interval.tv_nsec},
                           .it_value = {n.value.tv_sec, n.value.tv_nsec}}, oh;
    struct ptimer *p = get(a[0]);
    if (!p)
        return -LX_EINVAL;
    if ((a[1] & LX_TIMER_ABSTIME) && (n.value.tv_sec || n.value.tv_nsec))
        lx_timens_adjust(p->lx_clk, &h.it_value, -1); /* a time in the guest's namespace */
    int r = timer_settime(p->host, (a[1] & LX_TIMER_ABSTIME) ? TIMER_ABSTIME : 0, &h, &oh);
    int err = errno;
    if (r == 0) {
        p->armed = n.value.tv_sec || n.value.tv_nsec;
        p->periodic = n.interval.tv_sec || n.interval.tv_nsec;
        p->retry_ms = 0;
        /* A periodic timer whose absolute start has passed: Linux counts
         * the periods missed since as overruns (capped at INT_MAX); QNX
         * fires once and counts none. */
        struct timespec now;
        if ((a[1] & LX_TIMER_ABSTIME) && p->armed && p->periodic && clock_gettime(p->clk, &now) == 0 &&
            (lx_timens_adjust(p->lx_clk, &now, 1), 1)) {
            __int128 late = ((__int128)now.tv_sec - n.value.tv_sec) * 1000000000 + (now.tv_nsec - n.value.tv_nsec);
            __int128 period = (__int128)n.interval.tv_sec * 1000000000 + n.interval.tv_nsec;
            if (late > 0) {
                __int128 missed = late / period;
                __atomic_store_n(&p->overrun_acc, missed > INT_MAX ? INT_MAX : (int)missed, __ATOMIC_SEQ_CST);
            }
        }
    }
    pthread_mutex_unlock(&lock);
    if (r < 0)
        return lx_err(err);
    if (old)
        to_lx(old, &oh);
    return 0;
}

long lx_sys_timer_gettime(long *a)
{
    struct ptimer *p = get(a[0]);
    if (!p)
        return -LX_EINVAL;
    struct itimerspec h;
    int r = timer_gettime(p->host, &h);
    int err = errno;
    pthread_mutex_unlock(&lock);
    if (r < 0)
        return lx_err(err);
    to_lx((struct lx_itimerspec *)a[1], &h);
    return 0;
}

long lx_sys_timer_getoverrun(long *a)
{
    struct ptimer *p = get(a[0]);
    if (!p)
        return -LX_EINVAL;
    int over = p->overrun_last;
    pthread_mutex_unlock(&lock);
    return over;
}

long lx_sys_timer_delete(long *a)
{
    struct ptimer *p = get(a[0]);
    if (!p)
        return -LX_EINVAL;
    timer_delete(p->host);
    p->used = 0;
    p->gen++; /* a late callback no longer matches */
    pthread_mutex_unlock(&lock);
    return 0;
}
