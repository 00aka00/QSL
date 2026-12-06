/* pidfds: a descriptor that stands for a process.
 *
 * pidfd_open and clone(CLONE_PIDFD) give one; it polls readable once the
 * process has ended (a zombie counts), pidfd_send_signal signals it and
 * waitid(P_PIDFD) waits for it. Go's os/exec, Python's asyncio and
 * systemd's tools use them when the kernel has them.
 *
 * The descriptor is the guest's end of a socket pair (lx_event_pair); a
 * byte appears on it when the process is gone. The host tells nobody but
 * the parent that a process ended, so one runtime thread, created with
 * every signal blocked and only while pidfds exist, looks every ten
 * milliseconds: a child is asked with waitid(WNOWAIT), which leaves it to
 * be waited for, any other process with kill(pid, 0) and, if that still
 * finds it, its state (a zombie). */
#include "lx_sys.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define LX_PIDFD_THREAD LX_O_EXCL
#define POLL_NS 10000000L

struct pidfd {
    struct lx_fdobj obj;
    int pid;
    int signal_fd;     /* runtime end of the pair */
    int ended;
    struct pidfd *next;
};

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static struct pidfd *watched;
static pid_t watcher_of;   /* the process whose watcher runs; 0: none */

static long pfd_read(struct lx_fdobj *o, int fd, void *buf, size_t len) { return -LX_EINVAL; }
static long pfd_write(struct lx_fdobj *o, int fd, const void *buf, size_t len) { return -LX_EINVAL; }
static void watcher_start(void);

static void pfd_release(struct lx_fdobj *o)
{
    struct pidfd *p = (struct pidfd *)o;
    pthread_mutex_lock(&lock);
    for (struct pidfd **pp = &watched; *pp; pp = &(*pp)->next)
        if (*pp == p) {
            *pp = p->next;
            break;
        }
    pthread_mutex_unlock(&lock);
    lx_fd_close_internal(p->signal_fd);
    free(p);
}

/* In a forked child: the watcher was the parent's thread (and the lock
 * may have been held by it). Once per child, for its first pidfd. */
static void pfd_after_fork(struct lx_fdobj *o)
{
    static pid_t reset_in;
    if (reset_in != getpid()) {
        reset_in = getpid();
        pthread_mutex_init(&lock, NULL);
        watcher_of = 0;
    }
    watcher_start();
}

static const struct lx_fdops pfd_ops = {
    .read = pfd_read, .write = pfd_write, .release = pfd_release, .after_fork = pfd_after_fork};

static int gone(int pid)
{
    siginfo_t si;
    memset(&si, 0, sizeof(si));
    if (waitid(P_PID, (id_t)pid, &si, WEXITED | WNOHANG | WNOWAIT) == 0)
        return si.si_pid == pid; /* our child: ended, or not yet */
    if (kill(pid, 0) < 0)
        return errno == ESRCH;
    struct lx_hproc hp;
    return lx_host_proc(pid, &hp) == 0 ? hp.state == 'Z' : 1;
}

static void *watch(void *arg)
{
    (void)arg;
#if LX_HOST_QNX
    pthread_setname_np(pthread_self(), "qsl-pidfd");
#endif
    for (;;) {
        pthread_mutex_lock(&lock);
        if (!watched) {
            watcher_of = 0;
            pthread_mutex_unlock(&lock);
            return NULL;
        }
        for (struct pidfd *p = watched; p; p = p->next)
            if (!p->ended && gone(p->pid)) {
                p->ended = 1;
                send(p->signal_fd, "x", 1, MSG_DONTWAIT);
            }
        pthread_mutex_unlock(&lock);
        struct timespec ts = {0, POLL_NS};
        nanosleep(&ts, NULL);
    }
}

/* Under no lock: takes it. */
static void watcher_start(void)
{
    pthread_mutex_lock(&lock);
    if (watched && watcher_of != getpid()) {
        sigset_t all, old;
        pthread_t th;
        sigfillset(&all);
        pthread_sigmask(SIG_BLOCK, &all, &old); /* inherited: no guest signal lands there */
        if (pthread_create(&th, NULL, watch, NULL) == 0) {
            pthread_detach(th);
            watcher_of = getpid();
        }
        pthread_sigmask(SIG_SETMASK, &old, NULL);
    }
    pthread_mutex_unlock(&lock);
}

long lx_pidfd_new(int pid, long lx_flags)
{
    struct pidfd *p = calloc(1, sizeof(*p));
    int fds[2];
    if (!p)
        return -LX_ENOMEM;
    if (lx_event_pair(fds, lx_flags | LX_O_CLOEXEC) < 0) {
        free(p);
        return lx_err(errno);
    }
    p->obj.ops = &pfd_ops;
    p->obj.refs = 1;
    p->pid = pid;
    p->signal_fd = fds[1];
    pthread_mutex_lock(&lock);
    p->next = watched;
    watched = p;
    pthread_mutex_unlock(&lock);
    lx_fd_set_obj(fds[0], &p->obj);
    watcher_start();
    return fds[0];
}

/* The process a pidfd stands for: its pid, -EBADF for no pidfd, or -ESRCH
 * once it has ended (if `live`). */
long lx_pidfd_pid(int fd, int live)
{
    struct lx_fdobj *o = lx_fd_special(fd) ? lx_fd_obj(fd) : NULL;
    if (!o)
        return -LX_EBADF;
    long r = -LX_EBADF;
    if (o->ops == &pfd_ops) {
        struct pidfd *p = (struct pidfd *)o;
        pthread_mutex_lock(&lock);
        r = live && (p->ended || gone(p->pid)) ? -LX_ESRCH : p->pid;
        pthread_mutex_unlock(&lock);
    }
    lx_fdobj_put(o);
    return r;
}

int lx_pidfd_of(int fd, int *pid)
{
    long r = lx_pidfd_pid(fd, 0);
    if (r < 0)
        return 0;
    *pid = (int)r;
    return 1;
}

long lx_sys_pidfd_open(long *a)
{
    int pid = (int)a[0];
    if (a[1] & ~(long)(LX_O_NONBLOCK | LX_PIDFD_THREAD))
        return -LX_EINVAL;
    if (pid <= 0)
        return -LX_EINVAL;
    if (a[1] & LX_PIDFD_THREAD) {
        if (pid != lx_getpid() && !lx_thread_find(pid))
            return -LX_ESRCH;
        pid = getpid(); /* a thread of ours: it ends with the process here */
    } else if ((pid = lx_pid_in(pid)) != getpid() && gone(pid)) {
        return -LX_ESRCH;
    }
    return lx_pidfd_new(pid, a[1] & LX_O_NONBLOCK);
}

long lx_sys_pidfd_send_signal(long *a)
{
    long pid = lx_pidfd_pid((int)a[0], 1);
    if (pid == -LX_EBADF) { /* a /proc/<pid> directory also names a process here */
        const char *g = lx_fd_path((int)a[0]);
        char *end;
        if (g && strcmp(g, "/proc/self") == 0) {
            pid = getpid();
        } else if (g && strncmp(g, "/proc/", 6) == 0) {
            long n = strtol(g + 6, &end, 10);
            if (end != g + 6 && !*end && n > 0)
                pid = kill(lx_pid_in(n), 0) < 0 && errno == ESRCH ? -LX_ESRCH : lx_pid_in(n);
        }
    }
    if (pid < 0)
        return pid;
    if (a[3])
        return -LX_EINVAL;
    if (a[2]) {
        if (((const int32_t *)a[2])[0] != (int32_t)a[1]) /* si_signo must be the signal sent */
            return -LX_EINVAL;
        long b[6] = {lx_pid_out(pid), a[1], a[2], 0, 0, 0};
        return lx_sys_rt_sigqueueinfo(b);
    }
    long b[6] = {lx_pid_out(pid), a[1], 0, 0, 0, 0};
    return lx_sys_kill(b);
}
