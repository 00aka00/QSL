/* Guest test for Linux event descriptors: eventfd, timerfd, signalfd,
 * inotify and epoll (level and edge triggered), as event loops use them;
 * and sigtimedwait. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <linux/futex.h>
#include <mqueue.h>
#include <netinet/in.h>
#include <stddef.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int failures;

static void check(int ok, const char *what)
{
    printf("%s: %s\n", what, ok ? "ok" : "FAIL");
    if (!ok)
        failures++;
}

/* Edge-triggered on EPOLLIN|EPOLLOUT: a writable socket reports OUT once;
 * data arriving later still reports IN, which a single armed flag for the
 * whole entry would lose. */
static void epoll_et_inout(void)
{
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sv) < 0) {
        check(0, "events: epoll ET in|out");
        return;
    }
    int ep = epoll_create1(0);
    struct epoll_event e = {.events = EPOLLIN | EPOLLOUT | EPOLLET, .data.u32 = 7}, out[4];
    epoll_ctl(ep, EPOLL_CTL_ADD, sv[0], &e);
    int n1 = epoll_wait(ep, out, 4, 100);
    uint32_t ev1 = n1 == 1 ? out[0].events : 0;
    int n2 = epoll_wait(ep, out, 4, 0);
    int n3 = write(sv[1], "x", 1) == 1 ? epoll_wait(ep, out, 4, 1000) : -1;
    uint32_t ev3 = n3 == 1 ? out[0].events : 0;
    if (!(n1 == 1 && ev1 == EPOLLOUT && n2 == 0 && n3 == 1 && (ev3 & EPOLLIN)))
        printf("events: et-inout %d %#x %d %d %#x\n", n1, ev1, n2, n3, ev3);
    check(n1 == 1 && ev1 == EPOLLOUT && n2 == 0 && n3 == 1 && (ev3 & EPOLLIN),
          "events: epoll ET in|out");
    close(ep);
    close(sv[0]);
    close(sv[1]);
}

/* More ready entries than maxevents take turns (Linux rotates its ready
 * list): 5 ready pipes read 2 at a time report each pipe twice in 5 calls. */
static void epoll_fair(void)
{
    int ep = epoll_create1(0), fds[5][2], seen[5] = {0}, ok = 1;
    for (int i = 0; i < 5; i++) {
        if (pipe(fds[i]) < 0 || write(fds[i][1], "x", 1) != 1)
            ok = 0;
        struct epoll_event e = {.events = EPOLLIN, .data.u32 = (uint32_t)i};
        epoll_ctl(ep, EPOLL_CTL_ADD, fds[i][0], &e);
    }
    for (int round = 0; round < 5; round++) {
        struct epoll_event out[2];
        int n = epoll_wait(ep, out, 2, 0);
        ok &= n == 2;
        for (int k = 0; k < n; k++)
            seen[out[k].data.u32 % 5]++;
    }
    for (int i = 0; i < 5; i++) {
        ok &= seen[i] == 2;
        close(fds[i][0]);
        close(fds[i][1]);
    }
    close(ep);
    check(ok, "events: epoll ready entries take turns");
}

/* A thread blocked in epoll_wait sees a descriptor another thread adds,
 * as thread-pool event loops (libuv, tokio) rely on. */
static int xt_ep, xt_fd;
static void *xt_add(void *arg)
{
    (void)arg;
    usleep(50000);
    struct epoll_event e = {.events = EPOLLIN, .data.u32 = 8};
    epoll_ctl(xt_ep, EPOLL_CTL_ADD, xt_fd, &e);
    return NULL;
}

static void epoll_cross_thread(void)
{
    xt_ep = epoll_create1(0);
    xt_fd = eventfd(1, EFD_NONBLOCK); /* already readable */
    pthread_t th;
    pthread_create(&th, NULL, xt_add, NULL);
    struct epoll_event out[4];
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    int n = epoll_wait(xt_ep, out, 4, 5000);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    pthread_join(th, NULL);
    long ms = (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;
    if (!(n == 1 && out[0].data.u32 == 8 && ms < 2500))
        printf("events: cross-thread n=%d ms=%ld\n", n, ms);
    check(n == 1 && out[0].data.u32 == 8 && ms < 2500, "events: epoll_ctl from another thread");
    close(xt_ep);
    close(xt_fd);
}

/* ppoll whose mask unblocks a pending signal returns EINTR at once, after
 * the handler ran: the race pselect/ppoll exist to close. */
static volatile sig_atomic_t pp_hits;
static void pp_handler(int s)
{
    (void)s;
    pp_hits++;
}

static void ppoll_pending(void)
{
    struct sigaction sa = {.sa_handler = pp_handler};
    sigaction(SIGWINCH, &sa, NULL);
    sigset_t blk, old, none;
    sigemptyset(&blk);
    sigaddset(&blk, SIGWINCH);
    sigprocmask(SIG_BLOCK, &blk, &old);
    raise(SIGWINCH);
    int p[2];
    if (pipe(p) < 0)
        return;
    struct pollfd pf = {.fd = p[0], .events = POLLIN};
    struct timespec two = {2, 0}, t0, t1;
    sigemptyset(&none);
    clock_gettime(CLOCK_MONOTONIC, &t0);
    int r = ppoll(&pf, 1, &two, &none);
    int err = errno;
    clock_gettime(CLOCK_MONOTONIC, &t1);
    long ms = (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;
    if (!(r < 0 && err == EINTR && pp_hits == 1 && ms < 1000))
        printf("events: ppoll r=%d errno=%d hits=%d ms=%ld\n", r, err, (int)pp_hits, ms);
    check(r < 0 && err == EINTR && pp_hits == 1 && ms < 1000, "events: ppoll pending signal");
    sigprocmask(SIG_SETMASK, &old, NULL);
    close(p[0]);
    close(p[1]);
}

/* POSIX timers: signal with Linux's timer siginfo, overruns while the
 * signal is blocked, glibc's SIGEV_THREAD timers (SIGEV_THREAD_ID inside),
 * and sigqueue to oneself. */
static volatile sig_atomic_t tm_hits, tm_code, tm_value, tm_overrun;
static void tm_handler(int s, siginfo_t *si, void *uc)
{
    (void)s;
    (void)uc;
    tm_hits++;
    tm_code = si->si_code;
    tm_value = si->si_value.sival_int;
    tm_overrun = si->si_overrun;
}

static volatile int tm_thread_calls;
static void tm_thread_fn(union sigval v) { __atomic_add_fetch(&tm_thread_calls, v.sival_int, __ATOMIC_SEQ_CST); }

static void posix_timers(void)
{
    int sig = SIGRTMIN + 2;
    struct sigaction sa = {.sa_sigaction = tm_handler, .sa_flags = SA_SIGINFO | SA_RESTART};
    sigaction(sig, &sa, NULL);
    struct sigevent sev = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = sig};
    sev.sigev_value.sival_int = 42;
    timer_t tm;
    int ok_create = timer_create(CLOCK_MONOTONIC, &sev, &tm) == 0;
    struct itimerspec its = {{0, 10000000}, {0, 10000000}};
    timer_settime(tm, 0, &its, NULL);
    for (int i = 0; i < 200 && tm_hits < 3; i++)
        usleep(5000);
    struct itimerspec cur;
    timer_gettime(tm, &cur);
    check(ok_create && tm_hits >= 3 && tm_code == SI_TIMER && tm_value == 42 &&
              cur.it_interval.tv_nsec == 10000000,
          "events: timer_create signal");

    /* Blocked for ~100 ms at 5 ms: one signal, the rest as overruns. */
    sigset_t one, old;
    sigemptyset(&one);
    sigaddset(&one, sig);
    sigprocmask(SIG_BLOCK, &one, &old);
    struct itimerspec fast = {{0, 5000000}, {0, 5000000}};
    timer_settime(tm, 0, &fast, NULL);
    usleep(100000);
    int before = tm_hits;
    struct itimerspec off = {{0, 0}, {0, 0}};
    timer_settime(tm, 0, &off, NULL);
    sigprocmask(SIG_SETMASK, &old, NULL);
    int delivered = tm_hits - before;
    int over = timer_getoverrun(tm);
    if (!(delivered == 1 && tm_overrun >= 5 && over == tm_overrun))
        printf("events: overrun delivered=%d si_overrun=%d getoverrun=%d\n", delivered, (int)tm_overrun, over);
    check(delivered == 1 && tm_overrun >= 5 && over == tm_overrun, "events: timer overrun");
    int del = timer_delete(tm);
    check(del == 0 && timer_delete(tm) < 0 && errno == EINVAL, "events: timer_delete");

    /* glibc's SIGEV_THREAD: a helper thread fed by SIGEV_THREAD_ID. */
    struct sigevent tev = {.sigev_notify = SIGEV_THREAD, .sigev_notify_function = tm_thread_fn};
    tev.sigev_value.sival_int = 1;
    timer_t tt;
    int ok_thread = timer_create(CLOCK_REALTIME, &tev, &tt) == 0;
    struct itimerspec ts = {{0, 10000000}, {0, 10000000}};
    timer_settime(tt, 0, &ts, NULL);
    for (int i = 0; i < 200 && tm_thread_calls < 3; i++)
        usleep(5000);
    timer_delete(tt);
    if (!(ok_thread && tm_thread_calls >= 3))
        printf("events: SIGEV_THREAD create=%d calls=%d\n", ok_thread, tm_thread_calls);
    check(ok_thread && tm_thread_calls >= 3, "events: SIGEV_THREAD timer");

    /* sigqueue to oneself keeps the value. */
    tm_hits = 0;
    union sigval v = {.sival_int = 7};
    int q = sigqueue(getpid(), sig, v);
    for (int i = 0; i < 100 && !tm_hits; i++)
        usleep(1000);
    check(q == 0 && tm_hits == 1 && tm_code == SI_QUEUE && tm_value == 7, "events: sigqueue value");
}

/* A shared futex woken from another process (LTP's checkpoints, process-
 * shared mutexes). */
static void futex_shared(void)
{
    int *w = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (w == MAP_FAILED) {
        check(0, "events: shared futex");
        return;
    }
    w[0] = 0;
    pid_t child = fork();
    if (child == 0) {
        struct timespec t0, t1, five = {5, 0};
        clock_gettime(CLOCK_MONOTONIC, &t0);
        while (__atomic_load_n(&w[0], __ATOMIC_SEQ_CST) == 0)
            syscall(SYS_futex, &w[0], FUTEX_WAIT, 0, &five, NULL, 0);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        long ms = (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;
        _exit(ms < 2000 ? 0 : 1);
    }
    usleep(100000);
    __atomic_store_n(&w[0], 1, __ATOMIC_SEQ_CST);
    syscall(SYS_futex, &w[0], FUTEX_WAKE, 1, NULL, NULL, 0);
    int st = 0;
    waitpid(child, &st, 0);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 0, "events: shared futex across processes");

    /* LTP's checkpoints: the waker counts the waiters it woke, with the
     * word unchanged, and retries until one was there. */
    w[1] = 0;
    child = fork();
    if (child == 0) {
        struct timespec five = {5, 0};
        long r = syscall(SYS_futex, &w[1], FUTEX_WAIT, 0, &five, NULL, 0);
        _exit(r == 0 ? 0 : 1);
    }
    long woke = 0;
    for (int i = 0; i < 500 && woke == 0; i++) {
        woke = syscall(SYS_futex, &w[1], FUTEX_WAKE, 1, NULL, NULL, 0);
        if (!woke)
            usleep(10000);
    }
    st = 0;
    waitpid(child, &st, 0);
    munmap(w, 4096);
    check(woke == 1 && WIFEXITED(st) && WEXITSTATUS(st) == 0, "events: shared futex wake count");
}

/* Bad pointers that the runtime itself reads or writes give EFAULT, as on
 * Linux, instead of killing the process. */
static void efault_checks(void)
{
    void *bad = (void *)16;
    long r1 = syscall(SYS_clock_gettime, CLOCK_MONOTONIC, bad);
    int e1 = errno;
    long r2 = syscall(SYS_openat, AT_FDCWD, bad, O_RDONLY);
    int e2 = errno;
    int ep = epoll_create1(0), ev = eventfd(1, 0);
    struct epoll_event e = {.events = EPOLLIN};
    epoll_ctl(ep, EPOLL_CTL_ADD, ev, &e);
    long r3 = syscall(SYS_epoll_pwait, ep, bad, 4, 0, NULL, 8);
    int e3 = errno;
    struct epoll_event out[2];
    int again = epoll_wait(ep, out, 2, 0); /* the lock was not left held */
    long r4 = syscall(SYS_epoll_ctl, ep, EPOLL_CTL_MOD, ev, bad);
    int e4 = errno;
    close(ep);
    close(ev);
    if (!(r1 == -1 && e1 == EFAULT && r2 == -1 && e2 == EFAULT && r3 == -1 && e3 == EFAULT &&
          again == 1 && r4 == -1 && e4 == EFAULT))
        printf("events: efault %ld/%d %ld/%d %ld/%d %d %ld/%d\n", r1, e1, r2, e2, r3, e3, again, r4, e4);
    check(r1 == -1 && e1 == EFAULT && r2 == -1 && e2 == EFAULT && r3 == -1 && e3 == EFAULT &&
              again == 1 && r4 == -1 && e4 == EFAULT,
          "events: EFAULT for bad pointers");
}

/* A timerfd with a value and no interval fires once: the two are told
 * apart (a host that orders the fields the other way must not swap them). */
static void timerfd_oneshot(void)
{
    int tf = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK);
    struct itimerspec once = {.it_value = {0, 20000000}};
    timerfd_settime(tf, 0, &once, NULL);
    struct pollfd p = {.fd = tf, .events = POLLIN};
    uint64_t n = 0;
    int got = poll(&p, 1, 2000) == 1 && read(tf, &n, 8) == 8 && n == 1;
    int quiet = poll(&p, 1, 100) == 0;
    if (!(got && quiet))
        printf("events: one-shot timerfd %d %llu %d\n", got, (unsigned long long)n, quiet);
    check(got && quiet, "events: one-shot timerfd");
    close(tf);
}

/* Two timers on one signal expiring together: each goes on firing (the
 * periodic ones) or arrives (the one-shot), whichever signal was taken
 * first. */
static volatile sig_atomic_t st_hits[3];
static void st_handler(int s, siginfo_t *si, void *uc)
{
    (void)s;
    (void)uc;
    if (si->si_code == SI_TIMER && si->si_value.sival_int >= 0 && si->si_value.sival_int < 3)
        st_hits[si->si_value.sival_int]++;
}

static void timers_share_signal(void)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = st_handler;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGRTMIN + 3, &sa, NULL);
    timer_t tm[3];
    int made = 1;
    for (int i = 0; i < 3; i++) {
        struct sigevent sev;
        memset(&sev, 0, sizeof(sev));
        sev.sigev_notify = SIGEV_SIGNAL;
        sev.sigev_signo = SIGRTMIN + 3;
        sev.sigev_value.sival_int = i;
        made = made && timer_create(CLOCK_MONOTONIC, &sev, &tm[i]) == 0;
    }
    /* The same first expiry and period for 0 and 1; 2 fires once with them. */
    sigset_t blk, old;
    sigemptyset(&blk);
    sigaddset(&blk, SIGRTMIN + 3);
    sigprocmask(SIG_BLOCK, &blk, &old); /* held back: all three are due at once */
    struct itimerspec per = {{0, 10000000}, {0, 10000000}}, once = {{0, 0}, {0, 10000000}};
    timer_settime(tm[0], 0, &per, NULL);
    timer_settime(tm[1], 0, &per, NULL);
    timer_settime(tm[2], 0, &once, NULL);
    usleep(50000);
    sigprocmask(SIG_SETMASK, &old, NULL);
    for (int i = 0; i < 100 && !(st_hits[0] >= 3 && st_hits[1] >= 3 && st_hits[2] >= 1); i++)
        usleep(10000);
    if (!(made && st_hits[0] >= 3 && st_hits[1] >= 3 && st_hits[2] == 1))
        printf("events: shared timer signal %d: %d %d %d\n", made, (int)st_hits[0], (int)st_hits[1],
               (int)st_hits[2]);
    check(made && st_hits[0] >= 3 && st_hits[1] >= 3 && st_hits[2] == 1,
          "events: timers sharing a signal all keep firing");
    for (int i = 0; i < 3; i++)
        timer_delete(tm[i]);
}

/* A bad futex address is EFAULT and leaves the futex usable; requeue
 * counts are checked. */
static void futex_bad_args(void)
{
    int *bad = (int *)16, word = 0;
    long r1 = syscall(SYS_futex, bad, FUTEX_WAIT_PRIVATE, 0, NULL, NULL, 0);
    int e1 = errno;
    long r2 = syscall(SYS_futex, bad, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0); /* same queue: not left locked */
    long r3 = syscall(SYS_futex, &word, FUTEX_CMP_REQUEUE_PRIVATE, 1, (long)-1, &word, 0);
    int e3 = errno;
    long r4 = syscall(SYS_futex, &word, FUTEX_CMP_REQUEUE_PRIVATE, 1, (long)INT32_MAX, bad, 0);
    long r5 = syscall(SYS_futex, &word, FUTEX_WAKE_OP_PRIVATE, 1, 1, bad, 0);
    int e5 = errno;
    long r6 = syscall(SYS_futex, &word, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0);
    if (!(r1 == -1 && e1 == EFAULT && r2 == 0 && r3 == -1 && e3 == EINVAL && r4 == 0 && r5 == -1 &&
          e5 == EFAULT && r6 == 0))
        printf("events: futex args %ld/%d %ld %ld/%d %ld %ld/%d %ld\n", r1, e1, r2, r3, e3, r4, r5, e5, r6);
    check(r1 == -1 && e1 == EFAULT && r2 == 0 && r3 == -1 && e3 == EINVAL && r4 == 0 && r5 == -1 &&
              e5 == EFAULT && r6 == 0,
          "events: futex with bad addresses and counts");
}

static long cpu_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts);
    return ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* An edge-triggered entry whose peer hung up reports that once; later
 * waits sleep rather than spin on the hangup the host keeps reporting. */
static void epoll_et_hangup(void)
{
    int sv[2], ep = epoll_create1(0);
    socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sv);
    struct epoll_event e = {.events = EPOLLIN | EPOLLET}, out[2];
    epoll_ctl(ep, EPOLL_CTL_ADD, sv[0], &e);
    close(sv[1]);
    int n1 = epoll_wait(ep, out, 2, 1000);
    uint32_t ev1 = n1 == 1 ? out[0].events : 0;
    long c0 = cpu_ms();
    int n2 = epoll_wait(ep, out, 2, 300);
    long spent = cpu_ms() - c0;
    if (!(n1 == 1 && (ev1 & EPOLLHUP) && n2 == 0 && spent < 100))
        printf("events: et hangup %d %#x %d, %ld ms of CPU\n", n1, ev1, n2, spent);
    check(n1 == 1 && (ev1 & EPOLLHUP) && n2 == 0 && spent < 100, "events: epoll ET after a hangup waits quietly");
    close(sv[0]);
    close(ep);
}

/* AF_UNIX details: an abstract name is taken while its socket lives and
 * free afterwards; a control message longer than its buffer is refused;
 * descriptors pass; FIOASYNC is accepted. */
static void unix_sockets(void)
{
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    int len = (int)offsetof(struct sockaddr_un, sun_path) + 1 +
              snprintf(sa.sun_path + 1, sizeof(sa.sun_path) - 1, "qsl-test-%d", (int)getpid());
    int a = socket(AF_UNIX, SOCK_STREAM, 0), b = socket(AF_UNIX, SOCK_STREAM, 0);
    int r1 = bind(a, (struct sockaddr *)&sa, (socklen_t)len);
    int l1 = listen(a, 1);
    int r2 = bind(b, (struct sockaddr *)&sa, (socklen_t)len);
    int e2 = errno;
    close(a);
    int r3 = bind(b, (struct sockaddr *)&sa, (socklen_t)len);
    close(b);
    if (!(r1 == 0 && l1 == 0 && r2 == -1 && e2 == EADDRINUSE && r3 == 0))
        printf("events: abstract %d %d %d/%d %d\n", r1, l1, r2, e2, r3);
    check(r1 == 0 && l1 == 0 && r2 == -1 && e2 == EADDRINUSE && r3 == 0,
          "events: an abstract socket name is taken while its socket lives");

    int sv[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
    char c = 'x';
    struct iovec iov = {&c, 1};
    union {
        struct cmsghdr h;
        char buf[CMSG_SPACE(sizeof(int))];
    } u;
    memset(&u, 0, sizeof(u));
    struct msghdr m = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = u.buf, .msg_controllen = sizeof(u.buf)};
    u.h.cmsg_level = SOL_SOCKET;
    u.h.cmsg_type = SCM_RIGHTS;
    u.h.cmsg_len = (size_t)-1; /* far beyond the buffer */
    long s1 = sendmsg(sv[0], &m, 0);
    int se1 = errno;
    u.h.cmsg_len = CMSG_LEN(sizeof(int));
    int pfd[2] = {-1, -1};
    if (pipe(pfd) < 0)
        printf("events: pipe: %s\n", strerror(errno));
    memcpy(CMSG_DATA(&u.h), &pfd[1], sizeof(int));
    long s2 = sendmsg(sv[0], &m, 0);
    memset(&u, 0, sizeof(u));
    m.msg_controllen = sizeof(u.buf);
    long g = s2 == 1 ? recvmsg(sv[1], &m, 0) : -1; /* (nothing to wait for otherwise) */
    int passed = -1;
    if (g == 1 && m.msg_controllen >= CMSG_LEN(sizeof(int)) && u.h.cmsg_type == SCM_RIGHTS)
        memcpy(&passed, CMSG_DATA(&u.h), sizeof(int));
    char got = 0;
    int through = passed >= 0 && write(passed, "p", 1) == 1 && read(pfd[0], &got, 1) == 1 && got == 'p';
    if (!(s1 == -1 && se1 == EINVAL && s2 == 1 && through))
        printf("events: cmsg %ld/%d %ld %ld %d\n", s1, se1, s2, g, passed);
    check(s1 == -1 && se1 == EINVAL && s2 == 1 && through,
          "events: SCM_RIGHTS passes; an oversized control message is EINVAL");
    int on = 1;
    check(ioctl(sv[0], FIOASYNC, &on) == 0, "events: FIOASYNC on a socket");
    close(passed);
    close(pfd[0]);
    close(pfd[1]);
    close(sv[0]);
    close(sv[1]);
}

/* Socket options that multicast programs set, refused options, and
 * close-on-exec given at creation. */
static int cloexec(int fd) { return fd >= 0 && (fcntl(fd, F_GETFD) & FD_CLOEXEC) != 0; }

static void socket_options(void)
{
    int u = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    int ttl = 7, loop = 0, got = -1, got2 = -1;
    socklen_t l = sizeof(got), l2 = sizeof(got2);
    check(u >= 0 && cloexec(u) && setsockopt(u, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof(ttl)) == 0 &&
              setsockopt(u, IPPROTO_IP, IP_MULTICAST_LOOP, &loop, sizeof(loop)) == 0 &&
              getsockopt(u, IPPROTO_IP, IP_MULTICAST_TTL, &got, &l) == 0 && (got & 0xff) == 7 &&
              getsockopt(u, IPPROTO_IP, IP_MULTICAST_LOOP, &got2, &l2) == 0 && (got2 & 0xff) == 0,
          "sockets: multicast options");
    char dev[] = "lo";
    int one = 1, p[2];
    errno = 0;
    int r1 = setsockopt(u, SOL_SOCKET, SO_BINDTODEVICE, dev, sizeof(dev)) < 0 ? errno : 0;
    if (pipe(p) < 0)
        p[0] = p[1] = -1;
    errno = 0;
    int r2 = setsockopt(p[0], SOL_SOCKET, SO_PRIORITY, &one, sizeof(one)) < 0 ? errno : 0;
    check(r1 == ENOPROTOOPT || r1 == 0 /* a real Linux kernel */, "sockets: refused option");
    check(r2 == ENOTSOCK, "sockets: option on a pipe");
    close(p[0]);
    close(p[1]);
    close(u);

    int q[2], e1 = eventfd(0, EFD_CLOEXEC), e2 = eventfd(0, 0);
    int d1 = fcntl(0, F_DUPFD_CLOEXEC, 0), d2 = dup3(0, 50, O_CLOEXEC), d3 = dup(0);
    check(pipe2(q, O_CLOEXEC) == 0 && cloexec(q[0]) && cloexec(q[1]) && cloexec(e1) && !cloexec(e2) &&
              cloexec(d1) && d2 == 50 && cloexec(d2) && d3 >= 0 && !cloexec(d3),
          "fds: close-on-exec given at creation");
    close(q[0]);
    close(q[1]);
    close(e1);
    close(e2);
    close(d1);
    close(d2);
    close(d3);
}

/* An eventfd is one counter across fork: parent and child ping-pong
 * through two semaphore eventfds, and a count written before the fork is
 * consumed once. */
static void eventfd_fork(void)
{
    int a = eventfd(2, EFD_SEMAPHORE), b = eventfd(0, EFD_SEMAPHORE);
    uint64_t one = 1, v;
    pid_t pid = fork();
    if (pid == 0) {
        int ok = 1;
        for (int i = 0; i < 5; i++)
            ok &= read(a, &v, 8) == 8 && v == 1 && write(b, &one, 8) == 8;
        _exit(ok ? 0 : 1);
    }
    int ok = pid > 0;
    for (int i = 0; ok && i < 5; i++) {
        ok &= read(b, &v, 8) == 8 && v == 1;
        if (i < 3)
            ok &= write(a, &one, 8) == 8;
    }
    int st = -1;
    if (pid > 0) {
        if (!ok)
            kill(pid, SIGKILL);
        waitpid(pid, &st, 0);
    }
    /* All of a's units are gone: the child took 2 + 3. */
    fcntl(a, F_SETFL, O_NONBLOCK);
    int empty = read(a, &v, 8) < 0 && errno == EAGAIN;
    close(a);
    close(b);
    check(ok && st == 0 && empty, "events: eventfd shared across fork");
}

/* An eventfd takes no splice: EINVAL, before the (empty) pipe is read. */
static void eventfd_splice(void)
{
    int p[2], e = eventfd(0, 0);
    int ok = pipe2(p, O_NONBLOCK) == 0 && e >= 0;
    ok = ok && splice(p[0], NULL, e, NULL, 8, 0) < 0 && errno == EINVAL;
    close(p[0]);
    close(p[1]);
    close(e);
    check(ok, "events: splice into an eventfd is EINVAL");
}

/* A pipe whose writer has gone: poll and epoll report POLLHUP (data
 * first, while there is some). */
static void pipe_hup(void)
{
    int p[2];
    if (pipe(p) < 0) {
        check(0, "events: POLLHUP on a pipe");
        return;
    }
    int wrote = write(p[1], "x", 1) == 1;
    close(p[1]);
    struct pollfd pf = {.fd = p[0], .events = POLLIN};
    char c;
    int first = poll(&pf, 1, 0) == 1 && (pf.revents & POLLIN);
    int got = read(p[0], &c, 1) == 1;
    pf.revents = 0;
    int hup = poll(&pf, 1, 0) == 1 && (pf.revents & POLLHUP);
    int ep = epoll_create1(0);
    struct epoll_event ev = {.events = EPOLLIN, .data.fd = p[0]}, out;
    epoll_ctl(ep, EPOLL_CTL_ADD, p[0], &ev);
    int ehup = epoll_wait(ep, &out, 1, 0) == 1 && (out.events & EPOLLHUP);
    close(ep);
    close(p[0]);
    check(wrote && first && got && hup && ehup, "events: POLLHUP on a pipe");
}

/* Go's way with pipes: both ends in an edge-triggered set for reading and
 * writing, and several threads calling epoll_wait(0) while one blocks in
 * it; whichever thread gets an event hands it on. Each round a pipe is
 * made, written, closed and read to its end, so its numbers are used again
 * right away. A pipe's read end never reports EPOLLOUT, and an event one
 * thread takes must not keep the others from seeing the next one. */
#define GO_ROUNDS 150
static int go_ep;
static volatile int go_round, go_ready, go_out, go_stop;

static void go_take(struct epoll_event *out, int n)
{
    for (int i = 0; i < n; i++) {
        if (out[i].data.u32 != (uint32_t)go_round)
            continue; /* from a round that is over */
        if (out[i].events & EPOLLOUT)
            go_out = 1;
        if (out[i].events & (EPOLLIN | EPOLLHUP | EPOLLRDHUP))
            __atomic_store_n(&go_ready, 1, __ATOMIC_SEQ_CST);
    }
}

static void *go_spinner(void *arg)
{
    struct epoll_event out[8];
    while (!go_stop) {
        go_take(out, epoll_wait(go_ep, out, 8, 0));
        sched_yield();
    }
    return arg;
}

static void pipes_as_go(void)
{
    go_ep = epoll_create1(EPOLL_CLOEXEC);
    pthread_t th[3];
    for (int i = 0; i < 3; i++)
        pthread_create(&th[i], NULL, go_spinner, NULL);
    int done = 0;
    struct epoll_event out[8];
    for (int r = 1; r <= GO_ROUNDS; r++) {
        int p[2];
        if (pipe2(p, O_NONBLOCK | O_CLOEXEC) < 0)
            break;
        go_round = r;
        go_ready = 0;
        struct epoll_event e = {.events = EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLET, .data.u32 = (uint32_t)r};
        epoll_ctl(go_ep, EPOLL_CTL_ADD, p[0], &e);
        e.data.u32 = 0;
        epoll_ctl(go_ep, EPOLL_CTL_ADD, p[1], &e);
        int eof = 0;
        char buf[64], c;
        while (read(p[0], &c, 1) > 0) /* (to EAGAIN, as Go does first) */
            ;
        if (write(p[1], "data", 4) != 4)
            break;
        epoll_ctl(go_ep, EPOLL_CTL_DEL, p[1], NULL);
        close(p[1]);
        struct timespec t0, t;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        do {
            if (__atomic_exchange_n(&go_ready, 0, __ATOMIC_SEQ_CST) || (go_take(out, epoll_wait(go_ep, out, 8, 20)), go_ready)) {
                go_ready = 0;
                long n;
                while ((n = read(p[0], buf, sizeof(buf))) > 0)
                    ;
                eof = n == 0;
            }
            clock_gettime(CLOCK_MONOTONIC, &t);
        } while (!eof && t.tv_sec - t0.tv_sec < 3);
        epoll_ctl(go_ep, EPOLL_CTL_DEL, p[0], NULL);
        close(p[0]);
        if (!eof)
            break;
        done = r;
    }
    go_stop = 1;
    for (int i = 0; i < 3; i++)
        pthread_join(th[i], NULL);
    close(go_ep);
    if (done != GO_ROUNDS || go_out)
        printf("events: go pipes %d of %d rounds, EPOLLOUT on a read end %d\n", done, GO_ROUNDS, go_out);
    check(done == GO_ROUNDS && !go_out, "events: pipes read to their end by several epoll threads");
}

/* POSIX message queues: priority order, attributes, a poll-able
 * descriptor, and mq_notify's SI_MESGQ signal. */
static volatile sig_atomic_t mq_sig, mq_code, mq_val;
static void mq_handler(int s, siginfo_t *si, void *uc)
{
    (void)uc;
    mq_sig = s;
    mq_code = si->si_code;
    mq_val = si->si_value.sival_int;
}

static volatile int mq_thread_val;
static void mq_thread(union sigval v) { mq_thread_val = v.sival_int; }

static void message_queues(void)
{
    char name[32];
    snprintf(name, sizeof(name), "/qsl-test-%d", (int)getpid());
    struct mq_attr at = {.mq_maxmsg = 4, .mq_msgsize = 16};
    mqd_t q = mq_open(name, O_CREAT | O_EXCL | O_RDWR | O_NONBLOCK, 0600, &at);
    if (q == (mqd_t)-1) {
        printf("events: mq_open: %s\n", strerror(errno));
        check(0, "events: mq_open");
        return;
    }
    char buf[16];
    unsigned prio = 0;
    /* (An empty queue is not checked for: QNX's mqueue server reports it
     * readable too.) */
    struct pollfd pfd = {.fd = q, .events = POLLIN};
    int sent = mq_send(q, "low", 4, 1) == 0 && mq_send(q, "high", 5, 7) == 0;
    struct mq_attr now;
    mq_getattr(q, &now);
    int ready = poll(&pfd, 1, 100) == 1;
    ssize_t r1 = mq_receive(q, buf, sizeof(buf), &prio);
    int first_high = r1 == 5 && strcmp(buf, "high") == 0 && prio == 7;
    ssize_t r2 = mq_receive(q, buf, sizeof(buf), &prio);
    errno = 0;
    int empty = mq_receive(q, buf, sizeof(buf), &prio) < 0 && errno == EAGAIN;
    check(sent && now.mq_curmsgs == 2 && now.mq_msgsize == 16 && (now.mq_flags & O_NONBLOCK) &&
              ready && first_high && r2 == 4 && prio == 1 && empty,
          "events: message queue order and attributes");

    struct sigaction sa = {.sa_sigaction = mq_handler, .sa_flags = SA_SIGINFO};
    sigemptyset(&sa.sa_mask);
    sigaction(SIGUSR2, &sa, NULL);
    sigset_t usr2;
    sigemptyset(&usr2);
    sigaddset(&usr2, SIGUSR2);
    sigprocmask(SIG_UNBLOCK, &usr2, NULL); /* the sigtimedwait test left it blocked */
    struct sigevent sev = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = SIGUSR2};
    sev.sigev_value.sival_int = 42;
    errno = 0;
    int reg = mq_notify(q, &sev) == 0;
    if (!reg && errno == ENOSYS) {
        /* The Linux test host runs QSL under qemu-user, which has no
         * mq_notify with SIGEV_THREAD; QNX has. */
        printf("events: mq_notify: not on this host, skipped\n");
    } else {
        mq_send(q, "x", 2, 0);
        for (int i = 0; i < 100 && !mq_sig; i++)
            usleep(10000);
        if (!(reg && mq_sig == SIGUSR2 && mq_code == SI_MESGQ && mq_val == 42))
            printf("events: mq_notify: registered %d (%s), signal %d code %d value %d\n", reg,
                   strerror(errno), (int)mq_sig, (int)mq_code, (int)mq_val);
        check(reg && mq_sig == SIGUSR2 && mq_code == SI_MESGQ && mq_val == 42, "events: mq_notify signal");
        /* SIGEV_THREAD: the libc's thread, told over a netlink socket. */
        mq_receive(q, buf, sizeof(buf), &prio);
        struct sigevent tev = {.sigev_notify = SIGEV_THREAD, .sigev_notify_function = mq_thread};
        tev.sigev_value.sival_int = 43;
        int treg = mq_notify(q, &tev) == 0;
        mq_send(q, "y", 2, 0);
        for (int i = 0; i < 100 && !mq_thread_val; i++)
            usleep(10000);
        check(treg && mq_thread_val == 43, "events: mq_notify SIGEV_THREAD");
    }
    mq_close(q);
    errno = 0;
    check(mq_unlink(name) == 0 && mq_open(name, O_RDONLY) == (mqd_t)-1 && errno == ENOENT,
          "events: mq_unlink");
}

int main(void)
{
    int ep = epoll_create1(EPOLL_CLOEXEC);

    /* eventfd: counter semantics and readiness. */
    int ev = eventfd(0, EFD_NONBLOCK);
    uint64_t v = 3;
    struct epoll_event e = {.events = EPOLLIN, .data.u32 = 1}, out[4];
    epoll_ctl(ep, EPOLL_CTL_ADD, ev, &e);
    int quiet = epoll_wait(ep, out, 4, 0) == 0;
    int n = write(ev, &v, 8) == 8 && write(ev, &v, 8) == 8 ? epoll_wait(ep, out, 4, 100) : -1;
    uint64_t got = 0;
    int r = (int)read(ev, &got, 8);
    check(quiet && n == 1 && out[0].data.u32 == 1 && r == 8 && got == 6 &&
              read(ev, &got, 8) < 0,
          "events: eventfd");
    uint64_t big = UINT64_MAX - 1;
    struct pollfd wp = {.fd = ev, .events = POLLOUT};
    int w_empty = poll(&wp, 1, 0) == 1 && (wp.revents & POLLOUT);
    int w_full = write(ev, &big, 8) == 8 && poll(&wp, 1, 0) == 0;
    read(ev, &got, 8);
    check(w_empty && w_full, "events: eventfd not writable at its maximum");

    /* timerfd: a 20 ms periodic timer seen through epoll. */
    int tf = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
    struct itimerspec its = {{0, 20000000}, {0, 20000000}}, cur;
    timerfd_settime(tf, 0, &its, NULL);
    e.data.u32 = 2;
    epoll_ctl(ep, EPOLL_CTL_ADD, tf, &e);
    int ticks = 0, rounds = 0;
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    while (ticks < 3 && rounds++ < 50) {
        n = epoll_wait(ep, out, 4, 1000);
        for (int i = 0; i < n; i++)
            if (out[i].data.u32 == 2 && read(tf, &got, 8) == 8)
                ticks += (int)got;
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);
    double ms = (double)(t1.tv_sec - t0.tv_sec) * 1e3 + (double)(t1.tv_nsec - t0.tv_nsec) / 1e6;
    timerfd_gettime(tf, &cur);
    check(ticks >= 3 && ms >= 40 && cur.it_interval.tv_nsec == 20000000, "events: timerfd periodic");
    struct itimerspec off = {{0, 0}, {0, 0}};
    timerfd_settime(tf, 0, &off, NULL);
    timerfd_gettime(tf, &cur);
    check(cur.it_value.tv_sec == 0 && cur.it_value.tv_nsec == 0 && read(tf, &got, 8) < 0,
          "events: timerfd disarm");

    /* Edge-triggered, used as event loops do: one report, read until
     * EAGAIN, then the next write reports again. */
    int p[2];
    if (pipe2(p, O_NONBLOCK) < 0)
        return 1;
    e.events = EPOLLIN | EPOLLET;
    e.data.u32 = 3;
    epoll_ctl(ep, EPOLL_CTL_ADD, p[0], &e);
    char c;
    int first = (int)write(p[1], "a", 1) == 1 ? epoll_wait(ep, out, 4, 100) : -1;
    int second = epoll_wait(ep, out, 4, 0);
    while (read(p[0], &c, 1) == 1)
        ;
    int third = (int)write(p[1], "b", 1) == 1 ? epoll_wait(ep, out, 4, 100) : -1;
    if (!(first == 1 && second == 0 && third == 1))
        printf("events: et %d %d %d\n", first, second, third);
    check(first == 1 && second == 0 && third == 1, "events: epoll edge-triggered");

    /* signalfd: blocked signals read from a descriptor that epoll watches,
     * as systemd-style event loops handle SIGCHLD and SIGTERM. */
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGUSR1);
    sigaddset(&set, SIGCHLD);
    sigprocmask(SIG_BLOCK, &set, NULL);
    int sf = signalfd(-1, &set, SFD_NONBLOCK | SFD_CLOEXEC);
    e.events = EPOLLIN;
    e.data.u32 = 4;
    epoll_ctl(ep, EPOLL_CTL_ADD, sf, &e);
    struct signalfd_siginfo si[2];
    quiet = epoll_wait(ep, out, 4, 0) == 0 && read(sf, si, sizeof(si)) < 0;
    kill(getpid(), SIGUSR1);
    n = epoll_wait(ep, out, 4, 1000);
    r = (int)read(sf, si, sizeof(si));
    check(quiet && n == 1 && out[0].data.u32 == 4 && r == (int)sizeof(si[0]) &&
              si[0].ssi_signo == SIGUSR1 && si[0].ssi_pid == (uint32_t)getpid() &&
              epoll_wait(ep, out, 4, 0) == 0,
          "events: signalfd");
    pid_t child = fork();
    if (child == 0)
        _exit(9);
    n = epoll_wait(ep, out, 4, 2000);
    r = (int)read(sf, si, sizeof(si));
    int st = 0;
    if (!(n == 1 && r == (int)sizeof(si[0]) && si[0].ssi_signo == SIGCHLD))
        printf("events: chld n=%d r=%d signo=%u pid=%u/%d status=%d\n", n, r, si[0].ssi_signo,
               si[0].ssi_pid, (int)child, si[0].ssi_status);
    check(n == 1 && r == (int)sizeof(si[0]) && si[0].ssi_signo == SIGCHLD &&
              si[0].ssi_pid == (uint32_t)child && si[0].ssi_status == 9 &&
              waitpid(child, &st, 0) == child,
          "events: signalfd SIGCHLD");

    /* sigtimedwait: a blocked signal taken synchronously, then a timeout. */
    sigset_t two;
    sigemptyset(&two);
    sigaddset(&two, SIGUSR2);
    sigprocmask(SIG_BLOCK, &two, NULL);
    raise(SIGUSR2);
    siginfo_t inf;
    struct timespec ten = {0, 10000000};
    int got_sig = sigtimedwait(&two, &inf, &ten);
    int again = sigtimedwait(&two, &inf, &ten);
    check(got_sig == SIGUSR2 && again < 0, "events: sigtimedwait");

    /* inotify: a file created, written and removed in a watched directory. */
    char dir[] = "/tmp/qsl-inotify-XXXXXX", file[64];
    if (!mkdtemp(dir))
        return 1;
    snprintf(file, sizeof(file), "%s/f", dir);
    int in = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    int wd = inotify_add_watch(in, dir, IN_CREATE | IN_CLOSE_WRITE | IN_DELETE);
    char info[64], line[256];
    snprintf(info, sizeof(info), "/proc/self/fdinfo/%d", in);
    FILE *fi = fopen(info, "r");
    unsigned imask = 0;
    int iwd = -1;
    while (fi && fgets(line, sizeof(line), fi))
        sscanf(line, "inotify wd:%d ino:%*x sdev:%*x mask:%x", &iwd, &imask);
    if (fi)
        fclose(fi);
    check(iwd == wd && imask == (IN_CREATE | IN_CLOSE_WRITE | IN_DELETE), "events: inotify in fdinfo");
    e.data.u32 = 5;
    epoll_ctl(ep, EPOLL_CTL_ADD, in, &e);
    int f = open(file, O_CREAT | O_WRONLY, 0600);
    if (f >= 0) {
        if (write(f, "x", 1) != 1)
            failures++;
        close(f);
    }
    unlink(file);
    n = epoll_wait(ep, out, 4, 1000);
    char evbuf[1024] __attribute__((aligned(8)));
    uint32_t seen = 0;
    int named = 1;
    for (int tries = 0; tries < 20 && seen != (IN_CREATE | IN_CLOSE_WRITE | IN_DELETE); tries++) {
        ssize_t got_n = read(in, evbuf, sizeof(evbuf));
        for (ssize_t off = 0; off < got_n;) {
            struct inotify_event *ie = (struct inotify_event *)(evbuf + off);
            seen |= ie->mask;
            named &= ie->wd == wd && ie->len > 0 && strcmp(ie->name, "f") == 0;
            off += (ssize_t)(sizeof(*ie) + ie->len);
        }
        if (got_n <= 0)
            usleep(10000);
    }
    rmdir(dir);
    check(in >= 0 && wd >= 0 && n == 1 && out[0].data.u32 == 5 && named &&
              seen == (IN_CREATE | IN_CLOSE_WRITE | IN_DELETE),
          "events: inotify");

    epoll_et_inout();
    epoll_fair();
    epoll_cross_thread();
    ppoll_pending();
    efault_checks();
    posix_timers();
    timers_share_signal();
    timerfd_oneshot();
    futex_shared();
    futex_bad_args();
    socket_options();
    unix_sockets();
    epoll_et_hangup();
    pipe_hup();
    pipes_as_go();
    eventfd_fork();
    eventfd_splice();
    message_queues();

    printf("events: %s\n", failures ? "FAILED" : "all ok");
    return failures ? 1 : 0;
}
