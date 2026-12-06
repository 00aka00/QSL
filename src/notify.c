/* Host notifications for the runtime: "call fn(value) when this timer
 * expires" (POSIX timers, timerfd) or "when this queue gets a message"
 * (mq_notify).
 *
 * POSIX offers SIGEV_THREAD for that, and on the Linux test host it is what
 * is used. On QNX it starts a new thread for every notification, and a
 * thread that has just started is a thread like any other to the kernel: a
 * signal sent to the process (the guest's own timers do that, as does
 * Ctrl-C) may be delivered to it before it has blocked anything, even
 * before its thread-local storage is there for the handler to look at. So
 * on QNX the events are pulses to a channel instead, and one thread,
 * created with every signal blocked, receives them and makes the calls. No
 * thread is created per notification, and no thread exists that a guest
 * signal could reach by mistake.
 */
#include "qsl.h"

#include <pthread.h>
#include <signal.h>
#include <string.h>

static void by_thread(struct sigevent *sev, void (*fn)(union sigval), uintptr_t value)
{
    memset(sev, 0, sizeof(*sev));
    sev->sigev_notify = SIGEV_THREAD;
    sev->sigev_notify_function = fn;
    sev->sigev_value.sival_ptr = (void *)value;
}

#ifdef __QNX__
#include <sys/neutrino.h>
#include <sys/siginfo.h>

static void (*fns[LX_NOTE_KINDS])(union sigval);
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static int chid = -1, coid = -1;

static void *serve(void *arg)
{
    (void)arg;
    pthread_setname_np(pthread_self(), "qsl-notify");
    for (;;) {
        struct _pulse p;
        if (MsgReceivePulse(chid, &p, sizeof(p), NULL) != 0)
            continue;
        int kind = p.code - _PULSE_CODE_MINAVAIL;
        if (kind >= 0 && kind < LX_NOTE_KINDS && fns[kind])
            fns[kind](p.value);
    }
    return NULL;
}

/* The channel, a connection to it and the thread: 0, or -1. Under lock. */
static int start(void)
{
    if (coid >= 0)
        return 0;
    int ch = ChannelCreate(_NTO_CHF_PRIVATE);
    if (ch < 0)
        return -1;
    int co = ConnectAttach(0, 0, ch, _NTO_SIDE_CHANNEL, 0);
    if (co < 0) {
        ChannelDestroy(ch);
        return -1;
    }
    chid = ch;
    /* Born with every signal blocked: it inherits the mask of its creator. */
    sigset_t all, old;
    pthread_t th;
    sigfillset(&all);
    pthread_sigmask(SIG_BLOCK, &all, &old);
    int e = pthread_create(&th, NULL, serve, NULL);
    pthread_sigmask(SIG_SETMASK, &old, NULL);
    if (e) {
        ConnectDetach(co);
        ChannelDestroy(ch);
        chid = -1;
        return -1;
    }
    pthread_detach(th);
    coid = co;
    return 0;
}

int lx_host_notify(struct sigevent *sev, int kind, void (*fn)(union sigval), uintptr_t value)
{
    pthread_mutex_lock(&lock);
    int r = start();
    if (r == 0)
        fns[kind] = fn;
    pthread_mutex_unlock(&lock);
    if (r < 0) {
        /* No channel of our own (a security policy may not allow it):
         * POSIX's way then, with the risk described above. */
        LXLOG(1, "notifications: no pulse channel, using SIGEV_THREAD");
        by_thread(sev, fn, value);
        return 0;
    }
    memset(sev, 0, sizeof(*sev));
    SIGEV_PULSE_INIT(sev, coid, SIGEV_PULSE_PRIO_INHERIT, _PULSE_CODE_MINAVAIL + kind, value);
    return 0;
}

/* In a forked child: the channel and the thread were the parent's (and so
 * were the timers and registrations that used them). */
void lx_host_notify_after_fork(void)
{
    pthread_mutex_init(&lock, NULL);
    chid = coid = -1;
}

#else

int lx_host_notify(struct sigevent *sev, int kind, void (*fn)(union sigval), uintptr_t value)
{
    (void)kind;
    by_thread(sev, fn, value);
    return 0;
}

void lx_host_notify_after_fork(void) {}

#endif
