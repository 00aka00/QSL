/* Guest stress test: the runtime's concurrent paths under load. Threads
 * make syscalls, take locks and wait on condition variables while timer
 * signals and thread-directed signals keep interrupting them; threads
 * fork, exec and wait; threads map and unmap memory. Every result is
 * checked. `stress-static N` scales the work (default 1).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/timerfd.h>
#include <time.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

#define NTHREADS 8

static int failures, scale = 1;
static volatile sig_atomic_t alarms, usr1s;

static void check(int ok, const char *what)
{
    printf("%s: %s\n", what, ok ? "ok" : "FAIL");
    fflush(stdout);
    if (!ok)
        failures++;
}

static void on_alarm(int s) { alarms++; }
static void on_usr1(int s) { usr1s++; }

/* ---- locks, condition variables and syscalls under signals -------------- */

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cond = PTHREAD_COND_INITIALIZER;
static long counter, turn;
static int bad_syscall;

static void *locker(void *arg)
{
    long id = (long)arg, n = 2000L * scale;
    for (long i = 0; i < n; i++) {
        pthread_mutex_lock(&lock);
        counter++;
        pthread_mutex_unlock(&lock);
        if (getpid() <= 0 || getppid() < 0) /* syscalls between, interrupted */
            bad_syscall = 1;
    }
    /* Round robin through a condition variable: each thread in turn. */
    for (long r = 0; r < 50L * scale; r++) {
        pthread_mutex_lock(&lock);
        while (turn % NTHREADS != id)
            pthread_cond_wait(&cond, &lock);
        turn++;
        pthread_cond_broadcast(&cond);
        pthread_mutex_unlock(&lock);
    }
    return NULL;
}

static void test_locks(void)
{
    pthread_t t[NTHREADS];
    for (long i = 0; i < NTHREADS; i++)
        pthread_create(&t[i], NULL, locker, (void *)i);
    /* Signals at every thread while they work. */
    for (int k = 0; k < 200 * scale; k++) {
        pthread_kill(t[k % NTHREADS], SIGUSR1);
        usleep(100);
    }
    for (int i = 0; i < NTHREADS; i++)
        pthread_join(t[i], NULL);
    check(counter == 2000L * scale * NTHREADS && !bad_syscall, "stress: mutex counter under signals");
    check(turn == 50L * scale * NTHREADS, "stress: condvar round robin under signals");
    check(usr1s > 0, "stress: thread-directed signals delivered");
}

/* ---- blocking calls interrupted and restarted --------------------------- */

static void *writer(void *arg)
{
    int fd = (int)(long)arg;
    char buf[64];
    memset(buf, 'x', sizeof(buf));
    for (int i = 0; i < 500 * scale; i++) {
        if (write(fd, buf, sizeof(buf)) != (ssize_t)sizeof(buf))
            return (void *)1;
        if (i % 50 == 0)
            usleep(1000);
    }
    close(fd);
    return NULL;
}

static void test_restart(void)
{
    int p[2];
    if (pipe(p) < 0) {
        check(0, "stress: pipe");
        return;
    }
    pthread_t w;
    pthread_create(&w, NULL, writer, (void *)(long)p[1]);
    long total = 0;
    int eintr = 0;
    char buf[100];
    for (;;) {
        ssize_t n = read(p[0], buf, sizeof(buf)); /* SA_RESTART: no EINTR */
        if (n < 0 && errno == EINTR)
            eintr++;
        if (n <= 0 && !(n < 0 && errno == EINTR))
            break;
        if (n > 0)
            total += n;
    }
    void *r;
    pthread_join(w, &r);
    close(p[0]);
    check(total == 64L * 500 * scale && !eintr && r == NULL, "stress: pipe reads restarted under timer signals");
}

/* ---- processes from several threads ------------------------------------- */

/* Descriptors created and closed all along, so that forks land while
 * other threads hold the runtime's descriptor and event locks. */
static volatile int churning;
static void *churner(void *arg)
{
    (void)arg;
    while (churning) {
        int e = eventfd(0, EFD_NONBLOCK), p = epoll_create1(0);
        int t = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK);
        struct epoll_event ev = {.events = EPOLLIN};
        epoll_ctl(p, EPOLL_CTL_ADD, e, &ev);
        uint64_t one = 1;
        if (write(e, &one, 8) != 8)
            bad_syscall = 1;
        close(t);
        close(e);
        close(p);
    }
    return NULL;
}

static void *forker(void *arg)
{
    const char *self = arg;
    for (int i = 0; i < 8 * scale; i++) {
        pid_t pid = fork();
        if (pid == 0) {
            /* A child that inherited a held lock would hang here. */
            signal(SIGALRM, SIG_DFL);
            alarm(30);
            int e = eventfd(0, 0), p = epoll_create1(0);
            struct epoll_event ev = {.events = EPOLLIN};
            if (e < 0 || p < 0 || epoll_ctl(p, EPOLL_CTL_ADD, e, &ev) < 0)
                _exit(100);
            close(e);
            close(p);
            if (i % 2)
                execl(self, self, "child", (char *)NULL);
            _exit(i & 0x7f);
        }
        int st;
        if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st))
            return (void *)1;
        if (WEXITSTATUS(st) != (i % 2 ? 9 : (i & 0x7f)))
            return (void *)1;
    }
    return NULL;
}

static void test_processes(const char *self)
{
    pthread_t t[4], c[2];
    churning = 1;
    for (int i = 0; i < 2; i++)
        pthread_create(&c[i], NULL, churner, NULL);
    for (int i = 0; i < 4; i++)
        pthread_create(&t[i], NULL, forker, (void *)self);
    int ok = 1;
    for (int i = 0; i < 4; i++) {
        void *r;
        pthread_join(t[i], &r);
        ok = ok && r == NULL;
    }
    churning = 0;
    for (int i = 0; i < 2; i++)
        pthread_join(c[i], NULL);
    check(ok && !bad_syscall, "stress: fork, exec and wait from four threads, descriptors churning");
}

/* ---- memory from several threads ---------------------------------------- */

static void *mapper(void *arg)
{
    long id = (long)arg;
    for (int i = 0; i < 200 * scale; i++) {
        /* Small ones, and ones large enough to be committed on demand
         * (lazy.c), whose unmap and another thread's map race. */
        size_t len = i % 2 ? (size_t)(2 + (i + id) % 6) * 65536 : (size_t)(1 + (i + id) % 16) * 4096;
        unsigned char *m = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (m == MAP_FAILED)
            return (void *)1;
        memset(m, (int)id, len);
        if (mprotect(m, 4096, PROT_READ) < 0 || m[len - 1] != (unsigned char)id || m[0] != (unsigned char)id)
            return (void *)1;
        munmap(m, len);
        void *p = malloc(1000 + (size_t)i);
        free(p);
    }
    return NULL;
}

static void test_memory(void)
{
    pthread_t t[NTHREADS];
    for (long i = 0; i < NTHREADS; i++)
        pthread_create(&t[i], NULL, mapper, (void *)i);
    int ok = 1;
    for (int i = 0; i < NTHREADS; i++) {
        void *r;
        pthread_join(t[i], &r);
        ok = ok && r == NULL;
    }
    check(ok, "stress: mmap, mprotect, munmap from eight threads");
}

/* ---- fork while other threads unmap ----------------------------------------
 * The child of a fork has one thread; a runtime lock another thread held
 * at that moment (munmap's bookkeeping here) must not stay held in it. */
static volatile int unmapping;

static void *unmapper(void *arg)
{
    (void)arg;
    while (unmapping) {
        void *m = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (m != MAP_FAILED)
            munmap(m, 8192);
    }
    return NULL;
}

static void test_fork_while_unmapping(void)
{
    pthread_t t[2];
    unmapping = 1;
    for (int i = 0; i < 2; i++)
        pthread_create(&t[i], NULL, unmapper, NULL);
    int ok = 1;
    for (int i = 0; i < 60 * scale && ok; i++) {
        pid_t c = fork();
        if (c == 0) {
            void *m = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            _exit(m != MAP_FAILED && munmap(m, 4096) == 0 ? 0 : 1);
        }
        int st = 0, done = 0;
        for (int w = 0; c > 0 && w < 1000 && !done; w++) { /* up to 10 s */
            done = waitpid(c, &st, WNOHANG) == c;
            if (!done)
                usleep(10000);
        }
        if (c > 0 && !done) {
            kill(c, SIGKILL);
            waitpid(c, &st, 0);
        }
        ok = c > 0 && done && WIFEXITED(st) && WEXITSTATUS(st) == 0;
    }
    unmapping = 0;
    for (int i = 0; i < 2; i++)
        pthread_join(t[i], NULL);
    check(ok, "stress: fork while other threads unmap memory");
}

/* ---- many short-lived threads -------------------------------------------- */

static void *quick(void *arg) { return (void *)((long)arg * 2); }

static void test_thread_churn(void)
{
    int ok = 1;
    for (long i = 0; i < 100 * scale && ok; i++) {
        pthread_t t;
        void *r;
        ok = pthread_create(&t, NULL, quick, (void *)i) == 0 && pthread_join(t, &r) == 0 &&
             (long)r == i * 2;
    }
    check(ok, "stress: create and join many threads");
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "child") == 0)
        return 9;
    if (argc > 1)
        scale = atoi(argv[1]) > 0 ? atoi(argv[1]) : 1;

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_flags = SA_RESTART;
    sa.sa_handler = on_alarm;
    sigaction(SIGALRM, &sa, NULL);
    sa.sa_handler = on_usr1;
    sigaction(SIGUSR1, &sa, NULL);
    struct itimerval it = {{0, 2000}, {0, 2000}}; /* every 2 ms, all along */
    setitimer(ITIMER_REAL, &it, NULL);

    test_locks();
    test_restart();
    test_processes(argv[0]);
    test_memory();
    test_fork_while_unmapping();
    test_thread_churn();

    struct itimerval off = {{0, 0}, {0, 0}};
    setitimer(ITIMER_REAL, &off, NULL);
    check(alarms > 0, "stress: timer signals arrived throughout");
    printf(failures ? "stress: %d FAILED\n" : "stress: all ok\n", failures);
    return failures != 0;
}
