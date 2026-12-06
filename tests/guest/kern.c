/* Guest test for what programs ask of the kernel itself: pidfds, seccomp
 * filters, the kernel log, the host name, Linux AIO and io_uring, mounts
 * and namespaces, ptrace. Run as `kern` (all) or `kern NAME` for one part;
 * `kern exec-check ...` is the program the seccomp part execs. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <linux/audit.h>

static int failures;

static void check(int ok, const char *what)
{
    printf("%s: %s\n", what, ok ? "ok" : "FAIL");
    fflush(stdout);
    if (!ok)
        failures++;
}

/* ---- pidfd -------------------------------------------------------------- */

#ifndef P_PIDFD
#define P_PIDFD 3
#endif

static int pidfd_open(pid_t pid, unsigned flags) { return (int)syscall(SYS_pidfd_open, pid, flags); }

static void test_pidfd(void)
{
    int self = pidfd_open(getpid(), 0);
    check(self >= 0, "kern: pidfd_open of itself");
    check(syscall(SYS_pidfd_send_signal, self, 0, NULL, 0) == 0, "kern: pidfd_send_signal 0");
    errno = 0;
    check(waitid(P_PIDFD, (id_t)self, NULL, WEXITED | WNOHANG) < 0 && errno == ECHILD,
          "kern: waitid(P_PIDFD) on itself is ECHILD");
    char c;
    check(read(self, &c, 1) < 0 && errno == EINVAL, "kern: read on a pidfd is EINVAL");
    close(self);

    pid_t child = fork();
    if (child == 0) {
        usleep(100000);
        _exit(5);
    }
    int fd = pidfd_open(child, 0);
    struct pollfd p = {fd, POLLIN, 0};
    check(fd >= 0 && poll(&p, 1, 0) == 0, "kern: a running child's pidfd is not readable");
    int r = poll(&p, 1, 3000);
    check(r == 1 && (p.revents & POLLIN), "kern: the pidfd turns readable when the child ends");
    siginfo_t si;
    memset(&si, 0, sizeof(si));
    check(waitid(P_PIDFD, (id_t)fd, &si, WEXITED) == 0 && si.si_pid == child && si.si_status == 5,
          "kern: waitid(P_PIDFD) reaps it");
    close(fd);

    child = fork();
    if (child == 0) {
        pause();
        _exit(0);
    }
    fd = pidfd_open(child, O_NONBLOCK);
    check(syscall(SYS_pidfd_send_signal, fd, SIGTERM, NULL, 0) == 0, "kern: pidfd_send_signal SIGTERM");
    int st;
    check(waitpid(child, &st, 0) == child && WIFSIGNALED(st) && WTERMSIG(st) == SIGTERM, "kern: the child got it");
    errno = 0;
    check(syscall(SYS_pidfd_send_signal, fd, SIGTERM, NULL, 0) < 0 && errno == ESRCH,
          "kern: pidfd_send_signal to an ended process is ESRCH");
    close(fd);

    /* clone(CLONE_PIDFD), the way Go starts programs */
    int pfd = -1;
    long pid = syscall(SYS_clone, CLONE_PIDFD | SIGCHLD, 0, &pfd, 0, 0);
    if (pid == 0)
        _exit(9);
    memset(&si, 0, sizeof(si));
    check(pid > 0 && pfd >= 0 && waitid(P_PIDFD, (id_t)pfd, &si, WEXITED) == 0 && si.si_pid == pid &&
              si.si_status == 9,
          "kern: clone(CLONE_PIDFD)");
    if (pfd >= 0)
        check((fcntl(pfd, F_GETFD) & FD_CLOEXEC) != 0, "kern: its pidfd is close-on-exec");
    close(pfd);
    errno = 0;
    check(pidfd_open(999999, 0) < 0 && errno == ESRCH, "kern: pidfd_open of no process is ESRCH");
}

/* ---- the kernel log and the host name ------------------------------------- */

static void test_misc(void)
{
    char buf[256];
    check(syscall(SYS_syslog, 10, NULL, 0) > 0, "kern: syslog SIZE_BUFFER");
    check(syscall(SYS_syslog, 3, buf, sizeof(buf)) == 0, "kern: syslog READ_ALL (empty)");
    int fd = open("/dev/kmsg", O_RDWR | O_NONBLOCK);
    check(fd >= 0 && write(fd, "<6>qsl\n", 7) == 7, "kern: /dev/kmsg takes a message");
    close(fd);

    if (geteuid() == 0) {
        struct utsname u;
        check(sethostname("qsl-test", 8) == 0 && uname(&u) == 0 && strcmp(u.nodename, "qsl-test") == 0,
              "kern: sethostname");
        pid_t c = fork();
        if (c == 0) {
            uname(&u);
            _exit(strcmp(u.nodename, "qsl-test") != 0);
        }
        int st;
        check(waitpid(c, &st, 0) == c && WIFEXITED(st) && WEXITSTATUS(st) == 0, "kern: a child keeps the name");
        check(setdomainname("example", 7) == 0 && uname(&u) == 0 && strcmp(u.domainname, "example") == 0,
              "kern: setdomainname");
    }
}

/* ---- seccomp ---------------------------------------------------------------- */

#if defined(__aarch64__)
#define ARCH AUDIT_ARCH_AARCH64
#else
#define ARCH AUDIT_ARCH_X86_64
#endif

static int install(struct sock_filter *f, unsigned short n, unsigned flags)
{
    struct sock_fprog p = {n, f};
    return (int)syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, flags, &p);
}

/* nr -> action, everything else allowed */
static int filter_one(int nr, unsigned action)
{
    struct sock_filter f[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ARCH, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (unsigned)nr, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, action),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    return install(f, sizeof(f) / sizeof(f[0]), 0);
}

static volatile int sys_seen, sys_nr;
static void on_sys(int s, siginfo_t *si, void *uc)
{
    sys_seen = si->si_code == 1 /* SYS_SECCOMP */ && si->si_signo == SIGSYS;
    sys_nr = si->si_syscall;
}

static int run_child(void (*fn)(void))
{
    pid_t c = fork();
    if (c == 0) {
        fn();
        _exit(0);
    }
    int st;
    waitpid(c, &st, 0);
    return st;
}

static void child_errno(void)
{
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || filter_one(SYS_getppid, SECCOMP_RET_ERRNO | 42))
        _exit(10);
    errno = 0;
    if (syscall(SYS_getppid) != -1 || errno != 42)
        _exit(11);
    if (getpid() <= 0)
        _exit(12);
    if (prctl(PR_GET_SECCOMP) != 2)
        _exit(13);
    /* filters stack: the stricter answer wins */
    if (filter_one(SYS_getppid, SECCOMP_RET_ERRNO | 7) || filter_one(SYS_gettid, SECCOMP_RET_ERRNO | 8))
        _exit(14);
    errno = 0;
    if (syscall(SYS_getppid) != -1 || (errno != 7 && errno != 42))
        _exit(15);
    errno = 0;
    if (syscall(SYS_gettid) != -1 || errno != 8)
        _exit(16);
    /* a forked child inherits them */
    pid_t g = fork();
    if (g == 0)
        _exit(syscall(SYS_gettid) == -1 && errno == 8 ? 0 : 1);
    int st;
    if (waitpid(g, &st, 0) != g || !WIFEXITED(st) || WEXITSTATUS(st))
        _exit(17);
    FILE *f = fopen("/proc/self/status", "r");
    char line[128];
    int seen = 0;
    while (f && fgets(line, sizeof(line), f))
        seen |= strcmp(line, "Seccomp:\t2\n") == 0;
    if (f)
        fclose(f);
    _exit(seen ? 0 : 18);
}

static void child_trap(void)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = on_sys;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSYS, &sa, NULL);
    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    if (filter_one(SYS_getppid, SECCOMP_RET_TRAP))
        _exit(20);
    syscall(SYS_getppid);
    _exit(sys_seen && sys_nr == SYS_getppid ? 0 : 21);
}

static void child_kill(void)
{
    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    if (filter_one(SYS_getppid, SECCOMP_RET_KILL_PROCESS))
        _exit(30);
    syscall(SYS_getppid);
    _exit(31);
}

static void child_strict(void)
{
    if (syscall(SYS_seccomp, SECCOMP_SET_MODE_STRICT, 0, NULL))
        _exit(40);
    if (write(1, "", 0) != 0)
        syscall(SYS_exit, 41);
    syscall(SYS_getpid); /* killed here */
    syscall(SYS_exit, 42);
}

static char *self_path;
static void child_exec(void)
{
    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    if (filter_one(SYS_getppid, SECCOMP_RET_ERRNO | 33))
        _exit(50);
    execl(self_path, "kern", "exec-check", (char *)NULL);
    _exit(51);
}

static void test_seccomp(void)
{
    int st = run_child(child_errno);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 0, "kern: seccomp RET_ERRNO, stacked filters, fork");
    if (!WIFEXITED(st) || WEXITSTATUS(st))
        printf("    status %#x\n", st);
    st = run_child(child_trap);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 0, "kern: seccomp RET_TRAP raises SIGSYS");
    st = run_child(child_kill);
    check(WIFSIGNALED(st) && WTERMSIG(st) == SIGSYS, "kern: seccomp RET_KILL_PROCESS");
    st = run_child(child_strict);
    check(WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL, "kern: seccomp strict mode");
    st = run_child(child_exec);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 0, "kern: seccomp filters stay across execve");
    if (!WIFEXITED(st) || WEXITSTATUS(st))
        printf("    status %#x\n", st);
    struct sock_filter bad[] = {BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 1000), BPF_STMT(BPF_RET | BPF_K, 0)};
    errno = 0;
    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    check(install(bad, 2, 0) < 0 && errno == EINVAL, "kern: a bad filter is refused");
    unsigned act = SECCOMP_RET_LOG;
    check(syscall(SYS_seccomp, SECCOMP_GET_ACTION_AVAIL, 0, &act) == 0, "kern: SECCOMP_GET_ACTION_AVAIL");
}

/* ---- Linux AIO ------------------------------------------------------------- */

#include <linux/aio_abi.h>
#include <linux/io_uring.h>
#include <sys/eventfd.h>
#include <sys/mman.h>

static void test_aio(void)
{
    aio_context_t ctx = 0;
    check(syscall(SYS_io_setup, 8, &ctx) == 0 && ctx, "kern: io_setup");
    char path[64];
    snprintf(path, sizeof(path), "/tmp/kern-aio.%d", (int)getpid());
    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0600);
    unlink(path);
    char out[16] = "hello, aio", in[16] = {0};
    struct iocb w = {0}, r = {0}, *list[2] = {&w, &r};
    w.aio_data = 1;
    w.aio_lio_opcode = IOCB_CMD_PWRITE;
    w.aio_fildes = (unsigned)fd;
    w.aio_buf = (uintptr_t)out;
    w.aio_nbytes = 10;
    r = w;
    r.aio_data = 2;
    r.aio_lio_opcode = IOCB_CMD_PREAD;
    r.aio_buf = (uintptr_t)in;
    check(syscall(SYS_io_submit, ctx, 2, list) == 2, "kern: io_submit pwrite + pread");
    struct io_event ev[4];
    struct timespec ts = {2, 0};
    long n = syscall(SYS_io_getevents, ctx, 2, 4, ev, &ts);
    check(n == 2 && ev[0].data == 1 && ev[0].res == 10 && ev[1].data == 2 && ev[1].res == 10 &&
              memcmp(in, "hello, aio", 10) == 0,
          "kern: io_getevents");

    int p[2];
    if (pipe(p))
        return;
    int efd = eventfd(0, 0);
    struct iocb pl = {0}, *pll[1] = {&pl};
    pl.aio_data = 3;
    pl.aio_lio_opcode = IOCB_CMD_POLL;
    pl.aio_fildes = (unsigned)p[0];
    pl.aio_buf = POLLIN;
    pl.aio_flags = IOCB_FLAG_RESFD;
    pl.aio_resfd = (unsigned)efd;
    struct timespec zero = {0, 0};
    check(syscall(SYS_io_submit, ctx, 1, pll) == 1 && syscall(SYS_io_getevents, ctx, 1, 4, ev, &zero) == 0,
          "kern: an AIO poll waits");
    (void)!write(p[1], "x", 1);
    n = syscall(SYS_io_getevents, ctx, 1, 4, ev, &ts);
    uint64_t cnt = 0;
    check(n == 1 && ev[0].data == 3 && (ev[0].res & POLLIN) && read(efd, &cnt, 8) == 8 && cnt == 1,
          "kern: it completes when the pipe is readable, and tells the eventfd");
    check(syscall(SYS_io_destroy, ctx) == 0, "kern: io_destroy");
    close(fd);
    close(p[0]);
    close(p[1]);
    close(efd);
}

/* ---- io_uring ------------------------------------------------------------------ */

struct uring {
    int fd;
    unsigned *sq_head, *sq_tail, *sq_mask, *sq_array, *cq_head, *cq_tail, *cq_mask;
    struct io_uring_sqe *sqes;
    struct io_uring_cqe *cqes;
};

static int uring_init(struct uring *u, unsigned entries)
{
    struct io_uring_params p;
    memset(&p, 0, sizeof(p));
    u->fd = (int)syscall(SYS_io_uring_setup, entries, &p);
    if (u->fd < 0)
        return -1;
    size_t sl = p.sq_off.array + p.sq_entries * sizeof(unsigned);
    size_t cl = p.cq_off.cqes + p.cq_entries * sizeof(struct io_uring_cqe);
    size_t len = sl > cl ? sl : cl;
    char *ring = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, u->fd, IORING_OFF_SQ_RING);
    u->sqes = mmap(NULL, p.sq_entries * sizeof(struct io_uring_sqe), PROT_READ | PROT_WRITE, MAP_SHARED, u->fd,
                   IORING_OFF_SQES);
    if (ring == MAP_FAILED || u->sqes == MAP_FAILED || !(p.features & IORING_FEAT_SINGLE_MMAP))
        return -1;
    u->sq_head = (unsigned *)(ring + p.sq_off.head);
    u->sq_tail = (unsigned *)(ring + p.sq_off.tail);
    u->sq_mask = (unsigned *)(ring + p.sq_off.ring_mask);
    u->sq_array = (unsigned *)(ring + p.sq_off.array);
    u->cq_head = (unsigned *)(ring + p.cq_off.head);
    u->cq_tail = (unsigned *)(ring + p.cq_off.tail);
    u->cq_mask = (unsigned *)(ring + p.cq_off.ring_mask);
    u->cqes = (struct io_uring_cqe *)(ring + p.cq_off.cqes);
    return 0;
}

static struct io_uring_sqe *uring_sqe(struct uring *u)
{
    unsigned tail = *u->sq_tail, i = tail & *u->sq_mask;
    struct io_uring_sqe *s = &u->sqes[i];
    memset(s, 0, sizeof(*s));
    u->sq_array[i] = i;
    __atomic_store_n(u->sq_tail, tail + 1, __ATOMIC_RELEASE);
    return s;
}

static int uring_enter(struct uring *u, unsigned submit, unsigned wait)
{
    return (int)syscall(SYS_io_uring_enter, u->fd, submit, wait, wait ? IORING_ENTER_GETEVENTS : 0, NULL, 0);
}

/* Take one completion: 1, or 0 if there is none. */
static int uring_cqe(struct uring *u, struct io_uring_cqe *out)
{
    unsigned head = *u->cq_head;
    if (head == __atomic_load_n(u->cq_tail, __ATOMIC_ACQUIRE))
        return 0;
    *out = u->cqes[head & *u->cq_mask];
    __atomic_store_n(u->cq_head, head + 1, __ATOMIC_RELEASE);
    return 1;
}

/* The completion with this user_data among the next n. */
static int uring_find(struct uring *u, int n, uint64_t ud, struct io_uring_cqe *out)
{
    int found = 0;
    struct io_uring_cqe c;
    for (int i = 0; i < n && uring_cqe(u, &c); i++)
        if (c.user_data == ud) {
            *out = c;
            found = 1;
        }
    return found;
}

static void test_uring(void)
{
    struct uring u;
    check(uring_init(&u, 8) == 0, "kern: io_uring_setup and the ring mappings");
    if (u.fd < 0)
        return;
    char path[64];
    snprintf(path, sizeof(path), "/tmp/kern-uring.%d", (int)getpid());
    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0600);
    unlink(path);
    char out[] = "ring data", in[16] = {0};
    struct io_uring_sqe *s = uring_sqe(&u);
    s->opcode = IORING_OP_WRITE;
    s->fd = fd;
    s->addr = (uintptr_t)out;
    s->len = 9;
    s->flags = IOSQE_IO_LINK;
    s->user_data = 1;
    s = uring_sqe(&u);
    s->opcode = IORING_OP_READ;
    s->fd = fd;
    s->addr = (uintptr_t)in;
    s->len = 9;
    s->off = 0;
    s->user_data = 2;
    s = uring_sqe(&u);
    s->opcode = IORING_OP_NOP;
    s->user_data = 3;
    int sub = uring_enter(&u, 3, 3);
    struct io_uring_cqe c1, c2, c3;
    int ok = sub == 3 && uring_cqe(&u, &c1) && uring_cqe(&u, &c2) && uring_cqe(&u, &c3);
    check(ok && c1.user_data == 1 && c1.res == 9 && c2.user_data == 2 && c2.res == 9 && c3.user_data == 3 &&
              c3.res == 0 && memcmp(in, "ring data", 9) == 0,
          "kern: io_uring write, linked read, nop");

    /* a read from an empty pipe waits; writing to the pipe completes it */
    int p[2];
    if (pipe(p))
        return;
    char buf[8];
    s = uring_sqe(&u);
    s->opcode = IORING_OP_READ;
    s->fd = p[0];
    s->addr = (uintptr_t)buf;
    s->len = sizeof(buf);
    s->off = (uint64_t)-1;
    s->user_data = 10;
    struct io_uring_cqe c;
    check(uring_enter(&u, 1, 0) == 1 && !uring_cqe(&u, &c), "kern: io_uring read from an empty pipe waits");
    (void)!write(p[1], "abc", 3);
    check(uring_enter(&u, 0, 1) == 0 && uring_cqe(&u, &c) && c.user_data == 10 && c.res == 3,
          "kern: and completes when data comes");

    /* a timeout */
    struct __kernel_timespec ts = {0, 50 * 1000000};
    s = uring_sqe(&u);
    s->opcode = IORING_OP_TIMEOUT;
    s->addr = (uintptr_t)&ts;
    s->len = 1;
    s->user_data = 20;
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    uring_enter(&u, 1, 1);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    long ms = (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;
    check(uring_cqe(&u, &c) && c.user_data == 20 && c.res == -ETIME && ms >= 40, "kern: io_uring timeout");

    /* poll, and cancelling a read that waits */
    s = uring_sqe(&u);
    s->opcode = IORING_OP_POLL_ADD;
    s->fd = p[0];
    s->poll32_events = POLLIN;
    s->user_data = 30;
    uring_enter(&u, 1, 0);
    (void)!write(p[1], "z", 1);
    check(uring_enter(&u, 0, 1) == 0 && uring_find(&u, 1, 30, &c) && (c.res & POLLIN), "kern: io_uring poll");
    (void)!read(p[0], buf, 1);
    s = uring_sqe(&u);
    s->opcode = IORING_OP_READ;
    s->fd = p[0];
    s->addr = (uintptr_t)buf;
    s->len = 1;
    s->off = (uint64_t)-1;
    s->user_data = 40;
    s = uring_sqe(&u);
    s->opcode = IORING_OP_ASYNC_CANCEL;
    s->addr = 40;
    s->user_data = 41;
    uring_enter(&u, 2, 2);
    struct io_uring_cqe a, b;
    int n2 = 0;
    struct io_uring_cqe x;
    while (n2 < 4 && uring_cqe(&u, &x)) {
        if (x.user_data == 40)
            a = x;
        if (x.user_data == 41)
            b = x;
        n2++;
    }
    check(n2 == 2 && a.res == -ECANCELED && b.res == 0, "kern: io_uring async cancel");

    /* the ring descriptor is readable while completions wait (epoll users) */
    s = uring_sqe(&u);
    s->opcode = IORING_OP_NOP;
    s->user_data = 50;
    uring_enter(&u, 1, 0);
    struct pollfd pf = {u.fd, POLLIN, 0};
    int r1 = poll(&pf, 1, 0);
    uring_cqe(&u, &c);
    pf.revents = 0;
    int r2 = poll(&pf, 1, 0);
    check(r1 == 1 && r2 == 0, "kern: the ring polls readable while completions wait");

    struct io_uring_probe *pr = calloc(1, sizeof(*pr) + 64 * sizeof(struct io_uring_probe_op));
    check(syscall(SYS_io_uring_register, u.fd, IORING_REGISTER_PROBE, pr, 64) == 0 &&
              (pr->ops[IORING_OP_READ].flags & IO_URING_OP_SUPPORTED) &&
              !(pr->ops[IORING_OP_PROVIDE_BUFFERS].flags & IO_URING_OP_SUPPORTED),
          "kern: IORING_REGISTER_PROBE");
    free(pr);
    close(u.fd);
    close(fd);
    close(p[0]);
    close(p[1]);
}

/* ---- ICMP echo sockets and capabilities ------------------------------------------ */

#include <arpa/inet.h>
#include <linux/capability.h>
#include <netinet/in.h>
#include <netinet/ip_icmp.h>
#include <sys/socket.h>

static void test_ping(void)
{
    int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
    if (s < 0) {
        printf("kern: ICMP echo socket: skipped (%s)\n", strerror(errno));
        return;
    }
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    unsigned char req[16] = {ICMP_ECHO, 0, 0, 0, 0, 0, 0, 7, 'q', 's', 'l'};
    struct timeval tv = {3, 0};
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    long n = sendto(s, req, sizeof(req), 0, (struct sockaddr *)&to, sizeof(to));
    unsigned char rep[64];
    struct sockaddr_in from;
    socklen_t fl = sizeof(from);
    long m = recvfrom(s, rep, sizeof(rep), 0, (struct sockaddr *)&from, &fl);
    struct sockaddr_in me;
    socklen_t ml = sizeof(me);
    getsockname(s, (struct sockaddr *)&me, &ml);
    check(n == 16 && m == 16 && rep[0] == ICMP_ECHOREPLY && rep[7] == 7 && memcmp(rep + 8, "qsl", 3) == 0 &&
              from.sin_addr.s_addr == htonl(INADDR_LOOPBACK) && (rep[4] << 8 | rep[5]) == ntohs(me.sin_port),
          "kern: ICMP echo socket (unprivileged ping)");
    close(s);
}

static int capget_eff(void)
{
    struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct d[2];
    if (syscall(SYS_capget, &h, d))
        return -1;
    return (int)d[0].effective;
}

static void child_caps(void)
{
    /* without PR_SET_KEEPCAPS, giving up root gives up every capability */
    if (setresuid(1000, 1000, 1000) || capget_eff() != 0 || setresgid(1000, 1000, 1000) == 0)
        _exit(1);
    _exit(0);
}

static void child_keepcaps(void)
{
    /* with it, the permitted set stays, and capset can make CAP_SETGID
     * effective again (setpriv --reuid then --regid does this) */
    if (prctl(PR_SET_KEEPCAPS, 1) || setresuid(1000, 1000, 1000) || capget_eff() != 0)
        _exit(2);
    struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct d[2];
    syscall(SYS_capget, &h, d);
    d[0].effective = 1u << CAP_SETGID;
    if (syscall(SYS_capset, &h, d))
        _exit(3);
    if (setresgid(1000, 1000, 1000) || getegid() != 1000)
        _exit(4);
    _exit(0);
}

static void test_caps(void)
{
    if (geteuid() != 0)
        return;
    int st = run_child(child_caps);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 0, "kern: giving up root clears the capabilities");
    st = run_child(child_keepcaps);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 0, "kern: PR_SET_KEEPCAPS keeps them for capset");
    if (!WIFEXITED(st) || WEXITSTATUS(st))
        printf("    status %#x\n", st);
}

/* ---- ptrace ------------------------------------------------------------- */

#include <sys/ptrace.h>
#include <sys/uio.h>
#include <linux/elf.h>
#include <linux/ptrace.h>

static volatile uint64_t trace_marker;

static void traced_child_calls(void)
{
    if (ptrace(PTRACE_TRACEME, 0, 0, 0) < 0)
        _exit(100);
    trace_marker = 0x51534c7472616365ull;
    raise(SIGSTOP);
    for (int i = 0; i < 50; i++)
        syscall(SYS_getppid);
    _exit(7);
}

static double now_s(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + ts.tv_nsec / 1e9;
}

static void test_ptrace(void)
{
    /* PTRACE_SEIZE is not supported: refuse it as a kernel without it would
     * (EIO). strace 6.10 and later reads EPERM as Linux refusing this one
     * seize, concludes that seizing works and never falls back to TRACEME. */
    errno = 0;
    check(ptrace(PTRACE_SEIZE, getpid(), 0, 0) < 0 && errno != EPERM,
          "kern: PTRACE_SEIZE refused as unsupported, not EPERM (strace falls back to TRACEME)");
    pid_t c = fork();
    if (c == 0)
        traced_child_calls();
    int st;
    check(waitpid(c, &st, 0) == c && WIFSTOPPED(st) && WSTOPSIG(st) == SIGSTOP, "kern: a TRACEME child stops at its SIGSTOP");
    long w = ptrace(PTRACE_PEEKDATA, c, (void *)&trace_marker, 0);
    check(w == (long)0x51534c7472616365ll, "kern: PTRACE_PEEKDATA reads the child's memory");
    check(ptrace(PTRACE_SETOPTIONS, c, 0, PTRACE_O_TRACESYSGOOD | PTRACE_O_EXITKILL) == 0, "kern: PTRACE_SETOPTIONS");
    int entries = 0, exits = 0, gpp_ok = 0, regs_ok = 0, skipped = 0, in = 0, n_gpp = 0;
    double t0 = now_s();
    for (;;) {
        if (ptrace(PTRACE_SYSCALL, c, 0, 0) < 0)
            break;
        if (waitpid(c, &st, __WALL) != c || !WIFSTOPPED(st))
            break;
        if (WSTOPSIG(st) != (SIGTRAP | 0x80))
            continue;
        struct ptrace_syscall_info info;
        long n = ptrace(PTRACE_GET_SYSCALL_INFO, c, (void *)sizeof(info), &info);
        if (n <= 0)
            break;
        if (info.op == PTRACE_SYSCALL_INFO_ENTRY) {
            entries++;
            in = info.entry.nr == SYS_getppid;
            if (in) {
                struct user_pt_regs r;
                struct iovec iov = {&r, sizeof(r)};
                if (ptrace(PTRACE_GETREGSET, c, (void *)NT_PRSTATUS, &iov) == 0 && r.regs[8] == SYS_getppid &&
                    iov.iov_len == sizeof(r) && r.pc == info.instruction_pointer)
                    regs_ok++;
                if (++n_gpp == 10) { /* this one is skipped: -ENOSYS */
                    int nr = -1;
                    struct iovec siov = {&nr, sizeof(nr)};
                    ptrace(PTRACE_SETREGSET, c, (void *)NT_ARM_SYSTEM_CALL, &siov);
                }
            }
        } else if (info.op == PTRACE_SYSCALL_INFO_EXIT) {
            exits++;
            if (in && n_gpp == 10)
                skipped = info.exit.rval == -ENOSYS && info.exit.is_error;
            else if (in && info.exit.rval == getpid())
                gpp_ok++;
        }
    }
    double dt = now_s() - t0;
    check(WIFEXITED(st) && WEXITSTATUS(st) == 7, "kern: the traced child runs to its end");
    check(entries >= 51 && exits >= 50, "kern: a stop at each call's entry and exit");
    check(regs_ok == 50, "kern: PTRACE_GETREGSET at the entry shows x8 and pc");
    check(gpp_ok == 49, "kern: the exit stop shows the result");
    check(skipped, "kern: system call -1 at the entry skips it (ENOSYS)");
    if (entries < 51 || regs_ok != 50 || gpp_ok != 49)
        printf("    entries %d exits %d regs %d results %d\n", entries, exits, regs_ok, gpp_ok);
    printf("    %d stops in %.3f s\n", entries + exits, dt);

    /* a followed fork: the event, the new child's first stop, both exits */
    c = fork();
    if (c == 0) {
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        raise(SIGSTOP);
        pid_t g = fork();
        if (g == 0)
            _exit(4);
        int gs;
        waitpid(g, &gs, 0);
        _exit(WIFEXITED(gs) && WEXITSTATUS(gs) == 4 ? 0 : 1);
    }
    waitpid(c, &st, 0);
    ptrace(PTRACE_SETOPTIONS, c, 0, PTRACE_O_TRACEFORK | PTRACE_O_EXITKILL);
    ptrace(PTRACE_CONT, c, 0, 0);
    int fork_ev = 0, g_exit = 0, c_exit = -1;
    unsigned long g = 0, g_stopped = 0; /* its stop may come before the event, as on Linux */
    for (int k = 0; k < 20 && c_exit < 0; k++) {
        pid_t p = waitpid(-1, &st, __WALL);
        if (p < 0)
            break;
        if (p == c && WIFSTOPPED(st) && (st >> 8) == (SIGTRAP | (PTRACE_EVENT_FORK << 8))) {
            fork_ev = ptrace(PTRACE_GETEVENTMSG, c, 0, &g) == 0 && g > 0;
            ptrace(PTRACE_CONT, c, 0, 0);
        } else if (p == c && WIFEXITED(st)) {
            c_exit = WEXITSTATUS(st);
        } else if (p == c && WIFSTOPPED(st)) {
            ptrace(PTRACE_CONT, c, 0, WSTOPSIG(st) == SIGCHLD ? SIGCHLD : 0);
        } else if (p != c && WIFSTOPPED(st)) {
            if (WSTOPSIG(st) == SIGSTOP && !g_stopped)
                g_stopped = (unsigned long)p;
            ptrace(PTRACE_CONT, p, 0, 0);
        } else if (p != c && WIFEXITED(st)) {
            g_exit = WEXITSTATUS(st) == 4;
        }
    }
    check(fork_ev, "kern: PTRACE_O_TRACEFORK: the fork event, with the new pid");
    check(g && g_stopped == g, "kern: the followed child starts with a SIGSTOP stop");
    check(g_exit && c_exit == 0, "kern: both report their exits to the tracer");
    if (!(g_exit && c_exit == 0))
        printf("    g_exit %d c_exit %d\n", g_exit, c_exit);

    /* execve: the exec event, then the new program */
    c = fork();
    if (c == 0) {
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        raise(SIGSTOP);
        execl(self_path, self_path, "exec-exit9", (char *)NULL);
        _exit(1);
    }
    waitpid(c, &st, 0);
    ptrace(PTRACE_SETOPTIONS, c, 0, PTRACE_O_TRACEEXEC | PTRACE_O_EXITKILL);
    ptrace(PTRACE_CONT, c, 0, 0);
    waitpid(c, &st, __WALL);
    check(WIFSTOPPED(st) && (st >> 8) == (SIGTRAP | (PTRACE_EVENT_EXEC << 8)), "kern: PTRACE_O_TRACEEXEC: the exec event");
    ptrace(PTRACE_CONT, c, 0, 0);
    waitpid(c, &st, __WALL);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 9, "kern: the new program runs on");
}

static int exec_check(void)
{
    errno = 0;
    long r = syscall(SYS_getppid);
    int e = errno;
    int ok = r == -1 && e == 33 && prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1;
    if (!ok)
        printf("    after execve: getppid %ld errno %d, no_new_privs %d\n", r, e, prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0));
    return ok ? 0 : 1;
}


/* ---- time namespaces, ETXTBSY, how a child died, real-time signals past
 * the host's, smaps/pagemap, remap_file_pages, TCP disconnect */

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/timerfd.h>

#ifndef CLONE_NEWTIME
#define CLONE_NEWTIME 0x80
#endif

static double mono_s(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

static void test_timens(void)
{
    int pfd = open("/proc/self/ns/time_for_children", O_RDONLY);
    check(pfd >= 0, "kern: open /proc/self/ns/time_for_children");
    check(unshare(CLONE_NEWTIME) == 0, "kern: unshare(CLONE_NEWTIME)");
    int f = open("/proc/self/timens_offsets", O_WRONLY);
    check(f >= 0 && write(f, "1 1000 0", 8) == 8, "kern: write timens_offsets");
    if (f >= 0)
        close(f);
    double before = mono_s();
    int p[2];
    if (pipe(p) < 0)
        return;
    pid_t c = fork();
    if (c == 0) {
        char r[4] = {0, 0, 0, 0};
        double in = mono_s() - before;
        struct timespec abs;
        clock_gettime(CLOCK_MONOTONIC, &abs);
        abs.tv_nsec += 50000000;
        if (abs.tv_nsec >= 1000000000)
            abs.tv_sec++, abs.tv_nsec -= 1000000000;
        double t0 = mono_s();
        clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &abs, NULL);
        double slept = mono_s() - t0;
        r[0] = in > 999 && in < 1001;
        r[1] = slept > 0.03 && slept < 1;
        r[2] = setns(pfd, CLONE_NEWTIME) == 0 && mono_s() - before < 100;
        if (write(p[1], r, 3) != 3)
            _exit(1);
        _exit(0);
    }
    char r[3] = {0, 0, 0};
    close(p[1]); /* a child that dies early is an end of file */
    if (read(p[0], r, 3) != 3)
        r[0] = r[1] = r[2] = 0;
    waitpid(c, NULL, 0);
    check(r[0], "kern: the child's CLOCK_MONOTONIC is 1000 s ahead");
    check(r[1], "kern: an absolute sleep in the namespace");
    check(r[2], "kern: setns back to the parent's namespace");
    check(mono_s() - before < 100, "kern: the parent's clock is its own");
    close(p[0]);
    close(pfd);
}

static void test_txtbsy(void)
{
    pid_t c = fork();
    if (c == 0) {
        execl(self_path, self_path, "exec-sleep", (char *)NULL);
        _exit(127);
    }
    int w = -1;
    for (int i = 0; i < 50; i++) { /* until the child runs it */
        usleep(100000);
        errno = 0;
        w = open(self_path, O_WRONLY);
        if (w < 0)
            break;
        close(w);
    }
    check(w < 0 && errno == ETXTBSY, "kern: a running program is ETXTBSY to open for writing");
    if (w >= 0)
        close(w);
    kill(c, SIGKILL);
    waitpid(c, NULL, 0);
    /* a copy of this program, open for writing, does not run */
    int in = open(self_path, O_RDONLY), out = open("txtbsy", O_RDWR | O_CREAT | O_TRUNC, 0755);
    char buf[65536];
    ssize_t n;
    while (in >= 0 && out >= 0 && (n = read(in, buf, sizeof(buf))) > 0)
        if (write(out, buf, (size_t)n) != n)
            break;
    if (in >= 0)
        close(in);
    int st = 0;
    c = fork();
    if (c == 0) {
        execl("./txtbsy", "txtbsy", "exec-exit9", (char *)NULL);
        _exit(errno == ETXTBSY ? 42 : 43);
    }
    waitpid(c, &st, 0);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 42, "kern: a file open for writing is ETXTBSY to execve");
    close(out);
    c = fork();
    if (c == 0) {
        execl("./txtbsy", "txtbsy", "exec-exit9", (char *)NULL);
        _exit(43);
    }
    waitpid(c, &st, 0);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 9, "kern: closed, it runs");
    unlink("txtbsy");
}

static void test_death(void)
{
    struct rlimit rl = {1 << 20, 1 << 20};
    setrlimit(RLIMIT_CORE, &rl);
    static const int sig[] = {SIGQUIT, SIGTERM, 49};
    for (int i = 0; i < 3; i++) {
        pid_t c = fork();
        if (c == 0) {
            signal(sig[i], SIG_DFL);
            pause();
            _exit(0);
        }
        usleep(100000);
        kill(c, sig[i]);
        int st = 0;
        waitpid(c, &st, 0);
        char what[80];
        snprintf(what, sizeof(what), "kern: killed by %d, core %s", sig[i], sig[i] == SIGQUIT ? "dumped" : "not dumped");
        check(WIFSIGNALED(st) && WTERMSIG(st) == sig[i] && !WCOREDUMP(st) == (sig[i] != SIGQUIT), what);
    }
    if (system("rm -f core core.*") != 0)
        printf("    (core files left)\n");
    rl.rlim_cur = 0;
    setrlimit(RLIMIT_CORE, &rl);
}

static volatile int rt_count[65], rt_val[65];

static void rt_handler(int s, siginfo_t *si, void *u)
{
    (void)u;
    rt_count[s]++;
    rt_val[s] = si->si_value.sival_int;
}

static void test_rtsig(void)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = rt_handler;
    sa.sa_flags = SA_SIGINFO;
    sigset_t all, none;
    sigemptyset(&all);
    sigemptyset(&none);
    for (int s = SIGRTMIN; s <= SIGRTMAX; s++) {
        sigaction(s, &sa, NULL);
        sigaddset(&all, s);
    }
    int p[2], q[2];
    if (pipe(p) < 0 || pipe(q) < 0)
        return;
    pid_t c = fork();
    if (c == 0) {
        sigprocmask(SIG_BLOCK, &all, NULL);
        char r = 0;
        if (write(p[1], "r", 1) != 1 || read(q[0], &r, 1) != 1)
            _exit(1);
        sigset_t pend;
        sigpending(&pend);
        int np = 0, got = 0;
        for (int s = SIGRTMIN; s <= SIGRTMAX; s++)
            np += sigismember(&pend, s) == 1;
        sigprocmask(SIG_SETMASK, &none, NULL);
        for (int s = SIGRTMIN; s <= SIGRTMAX; s++)
            got += rt_count[s] == 1;
        char res[3] = {np == SIGRTMAX - SIGRTMIN + 1, got == SIGRTMAX - SIGRTMIN + 1, rt_val[50] == 4242};
        if (write(p[1], res, 3) != 3)
            _exit(1);
        _exit(0);
    }
    char r;
    int sent = 1;
    close(p[1]); /* a child that dies early is an end of file */
    close(q[0]);
    if (read(p[0], &r, 1) != 1)
        sent = 0;
    for (int s = SIGRTMIN; s <= SIGRTMAX; s++)
        if (s != 50 && kill(c, s) < 0)
            sent = 0;
    union sigval v = {.sival_int = 4242};
    if (sigqueue(c, 50, v) < 0)
        sent = 0;
    if (write(q[1], "g", 1) != 1)
        sent = 0;
    char res[3] = {0, 0, 0};
    if (read(p[0], res, 3) != 3)
        res[0] = 0;
    int cst = 0;
    waitpid(c, &cst, 0);
    if (WIFSIGNALED(cst))
        printf("    (the child died of signal %d)\n", WTERMSIG(cst));
    check(sent, "kern: kill and sigqueue of every real-time signal");
    check(res[0], "kern: all blocked real-time signals pending");
    check(res[1], "kern: each delivered once when unblocked");
    check(res[2], "kern: sigqueue's value");
    sigprocmask(SIG_BLOCK, &all, NULL);
    syscall(SYS_tgkill, getpid(), gettid(), 52);
    siginfo_t si;
    struct timespec ts = {1, 0};
    /* the system call itself: glibc's sigtimedwait turns SI_TKILL into SI_USER */
    check(syscall(SYS_rt_sigtimedwait, &all, &si, &ts, 8) == 52 && si.si_code == SI_TKILL,
          "kern: sigtimedwait takes a tgkill'ed 52");
    sigprocmask(SIG_SETMASK, &none, NULL);
    close(p[0]); close(q[1]);
}

static void test_mmfiles(void)
{
    size_t len = 16 * 4096;
    char *m = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE, -1, 0);
    mlock(m, len);
    FILE *f = fopen("/proc/self/smaps", "r");
    char line[256], want[40];
    snprintf(want, sizeof(want), "%lx-", (unsigned long)m);
    int in = 0, locked = 0, rss = 0;
    while (f && fgets(line, sizeof(line), f)) {
        if (strchr(line, '-') && strchr(line, '-') < strchr(line, ' '))
            in = strncmp(line, want, strlen(want)) == 0;
        if (in && strncmp(line, "Locked:", 7) == 0)
            locked = atoi(line + 7);
        if (in && strncmp(line, "Rss:", 4) == 0)
            rss = atoi(line + 4);
    }
    if (f)
        fclose(f);
    check(locked == 64 && rss == 64, "kern: smaps Rss and Locked");
    munlock(m, len);
    int pm = open("/proc/self/pagemap", O_RDONLY);
    uint64_t e = 0;
    check(pm >= 0 && pread(pm, &e, 8, 0) >= 0 && lseek(pm, (off_t)((uintptr_t)m / 4096 * 8), SEEK_SET) >= 0 &&
              read(pm, &e, 8) == 8 && (e >> 63),
          "kern: pagemap shows a populated page present");
    if (pm >= 0)
        close(pm);
    munmap(m, len);
    int fd = open("rfp", O_RDWR | O_CREAT | O_TRUNC, 0600);
    for (int i = 0; i < 4; i++) {
        char pg[4096];
        memset(pg, 'a' + i, sizeof(pg));
        if (write(fd, pg, sizeof(pg)) != (ssize_t)sizeof(pg))
            break;
    }
    char *s = mmap(NULL, 4 * 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    check(s != MAP_FAILED && remap_file_pages(s, 4096, 0, 3, 0) == 0 && s[0] == 'd' && s[4096] == 'b',
          "kern: remap_file_pages");
    if (s != MAP_FAILED)
        munmap(s, 4 * 4096);
    close(fd);
    unlink("rfp");
}

static void test_disconnect(void)
{
    int l = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = {.sin_family = AF_INET};
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t al = sizeof(a);
    if (bind(l, (struct sockaddr *)&a, sizeof(a)) < 0 || listen(l, 5) < 0 ||
        getsockname(l, (struct sockaddr *)&a, &al) < 0) {
        check(0, "kern: a listening socket");
        return;
    }
    int c = socket(AF_INET, SOCK_STREAM, 0);
    int ok = connect(c, (struct sockaddr *)&a, sizeof(a)) == 0;
    int s = accept(l, NULL, NULL);
    struct sockaddr un = {.sa_family = AF_UNSPEC};
    ok = ok && connect(s, &un, sizeof(un)) == 0;
    struct sockaddr_in b = {.sin_family = AF_INET};
    b.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t bl = sizeof(b);
    ok = ok && bind(s, (struct sockaddr *)&b, sizeof(b)) == 0 && listen(s, 1) == 0 &&
         getsockname(s, (struct sockaddr *)&b, &bl) == 0;
    int c2 = socket(AF_INET, SOCK_STREAM, 0);
    ok = ok && connect(c2, (struct sockaddr *)&b, sizeof(b)) == 0;
    int s2 = ok ? accept(s, NULL, NULL) : -1;
    check(ok && s2 >= 0, "kern: connect(AF_UNSPEC) breaks a TCP connection off; the socket listens again");
    close(s2); close(c2); close(s); close(c); close(l);
}

static volatile int lease_sigio;
static void on_sigio(int s) { (void)s; lease_sigio++; }

static void test_lease(void)
{
    int fd = open("leased", O_RDONLY | O_CREAT, 0644);
    signal(SIGIO, on_sigio);
    check(fd >= 0 && fcntl(fd, F_SETLEASE, F_WRLCK) == 0 && fcntl(fd, F_GETLEASE) == F_WRLCK,
          "kern: a write lease");
    fcntl(fd, F_SETLEASE, F_UNLCK);
    int two = open("leased", O_RDONLY);
    errno = 0;
    check(two >= 0 && fcntl(fd, F_SETLEASE, F_WRLCK) < 0 && errno == EAGAIN, "kern: no write lease on a file open twice");
    if (two >= 0)
        close(two);
    check(fcntl(fd, F_SETLEASE, F_WRLCK) == 0, "kern: the write lease again");
    lease_sigio = 0;
    pid_t c = fork();
    if (c == 0) {
        int r = open("leased", O_RDONLY | O_NONBLOCK);
        int e1 = r < 0 && errno == EWOULDBLOCK;
        r = open("leased", O_RDWR); /* waits for the holder */
        _exit(e1 && r >= 0 ? 0 : 1);
    }
    for (int i = 0; i < 300 && !lease_sigio; i++)
        usleep(10000);
    check(lease_sigio > 0, "kern: the holder hears of a conflicting open (SIGIO)");
    /* The first (non-blocking, read-only) open breaks it to a read lease;
     * the second, for writing, to none: wait for that one. */
    int becomes = -1;
    for (int i = 0; i < 300 && (becomes = fcntl(fd, F_GETLEASE)) != F_UNLCK; i++)
        usleep(10000);
    check(becomes == F_UNLCK, "kern: F_GETLEASE while broken: what it is to become");
    fcntl(fd, F_SETLEASE, F_UNLCK);
    int st = 0;
    waitpid(c, &st, 0);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 0, "kern: the opener: EWOULDBLOCK, then in once the lease is gone");
    close(fd);
    unlink("leased");
    signal(SIGIO, SIG_DFL);
}

/* The other namespaces' files: ids as links and inodes, nsfs's ioctls,
 * setns into the one a process is in, a new id after unshare. */
static unsigned long long ns_ino(const char *kind)
{
    char p[64], l[64];
    unsigned long long id = 0;
    snprintf(p, sizeof(p), "/proc/self/ns/%s", kind);
    ssize_t n = readlink(p, l, sizeof(l) - 1);
    if (n > 0) {
        l[n] = 0;
        char *b = strchr(l, '[');
        id = b ? strtoull(b + 1, NULL, 10) : 0;
    }
    return id;
}

static void test_ns(void)
{
    struct stat st, fst;
    unsigned long long mnt = ns_ino("mnt");
    int fd = open("/proc/self/ns/mnt", O_RDONLY);
    check(mnt && stat("/proc/self/ns/mnt", &st) == 0 && st.st_ino == mnt && fd >= 0 && fstat(fd, &fst) == 0 &&
              fst.st_ino == mnt,
          "kern: /proc/self/ns/mnt: the id is the inode of the link and of the descriptor");
    check(ioctl(fd, _IO(0xb7, 3)) == CLONE_NEWNS, "kern: NS_GET_NSTYPE");
    int ufd = ioctl(fd, _IO(0xb7, 1));
    check(ufd >= 0 && fstat(ufd, &fst) == 0 && fst.st_ino == ns_ino("user"), "kern: NS_GET_USERNS");
    if (ufd >= 0)
        close(ufd);
    check(setns(fd, CLONE_NEWNS) == 0 && setns(fd, CLONE_NEWUTS) < 0 && errno == EINVAL,
          "kern: setns into its own mount namespace; a kind that does not match is EINVAL");
    close(fd);
    int pfd = open("/proc/self/ns/pid", O_RDONLY), tfd = open("/proc/self/ns/uts", O_RDONLY);
    uid_t u;
    check(ioctl(pfd, _IO(0xb7, 2)) < 0 && errno == EPERM && ioctl(tfd, _IO(0xb7, 2)) < 0 && errno == EINVAL &&
              ioctl(tfd, _IO(0xb7, 4), &u) < 0 && errno == EINVAL,
          "kern: NS_GET_PARENT and NS_GET_OWNER_UID errors");
    int dfd = open(".", O_RDONLY);
    check(ioctl(dfd, _IO(0xb7, 3)) < 0 && errno == ENOTTY, "kern: NS_GET_NSTYPE on a directory: ENOTTY");
    close(dfd);
    close(pfd);
    unsigned long long uts = ns_ino("uts");
    pid_t c = fork();
    if (c == 0)
        _exit(unshare(CLONE_NEWUTS) == 0 && ns_ino("uts") != uts && ns_ino("ipc") ? 0 : 1);
    int stc = 0;
    waitpid(c, &stc, 0);
    check(WIFEXITED(stc) && WEXITSTATUS(stc) == 0 && setns(tfd, 0) == 0, "kern: unshare(CLONE_NEWUTS) gives a new id");
    close(tfd);
}

static void test_newer(void)
{
    test_lease();
    test_timens();
    test_ns();
    test_txtbsy();
    /* qemu-user (the Linux test host) has fewer real-time signals than
     * Linux, and dumps core itself: these two are for a real kernel or QNX. */
    if (getenv("QSL_TEST_QEMU")) {
        printf("kern: death notes and real-time signals: skipped (qemu-user)\n");
    } else {
        test_death();
        test_rtsig();
    }
    test_mmfiles();
    test_disconnect();
}

int main(int argc, char **argv)
{
    self_path = argv[0];
    if (argc > 1 && strcmp(argv[1], "exec-check") == 0)
        return exec_check();
    if (argc > 1 && strcmp(argv[1], "exec-exit9") == 0)
        return 9;
    if (argc > 1 && strcmp(argv[1], "exec-sleep") == 0) {
        sleep(5);
        return 0;
    }
    const char *only = argc > 1 ? argv[1] : NULL;
#define PART(n, fn) if (!only || strcmp(only, n) == 0) fn()
    PART("pidfd", test_pidfd);
    PART("misc", test_misc);
    PART("seccomp", test_seccomp);
    PART("aio", test_aio);
    PART("uring", test_uring);
    PART("ping", test_ping);
    PART("caps", test_caps);
    PART("ptrace", test_ptrace);
    PART("newer", test_newer);
    printf(failures ? "kern: %d FAILED\n" : "kern: all ok\n", failures);
    return failures != 0;
}
