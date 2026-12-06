/* Guest test for the process model: threads, futexes, signals, fork,
 * execve and wait. Prints one line per check and exits 0 if all pass. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <execinfo.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/personality.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;

static void check(int ok, const char *what)
{
    printf("%s: %s\n", what, ok ? "ok" : "FAIL");
    fflush(stdout);
    if (!ok)
        failures++;
}

/* ---- threads ------------------------------------------------------------ */

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cond = PTHREAD_COND_INITIALIZER;
static long counter;
static __thread int tls_value;

static void *adder(void *arg)
{
    tls_value = (int)(long)arg;
    for (int i = 0; i < 20000; i++) {
        pthread_mutex_lock(&lock);
        counter++;
        pthread_mutex_unlock(&lock);
    }
    return (void *)(long)(tls_value * 10);
}

static int turn;
static void *pinger(void *arg)
{
    int me = (int)(long)arg;
    for (int i = 0; i < 200; i++) {
        pthread_mutex_lock(&lock);
        while (turn != me)
            pthread_cond_wait(&cond, &lock);
        turn = !me;
        pthread_cond_broadcast(&cond);
        pthread_mutex_unlock(&lock);
    }
    return NULL;
}

static void test_threads(void)
{
    pthread_t t[4];
    for (long i = 0; i < 4; i++)
        pthread_create(&t[i], NULL, adder, (void *)(i + 1));
    long sum = 0;
    for (int i = 0; i < 4; i++) {
        void *r;
        pthread_join(t[i], &r);
        sum += (long)r;
    }
    check(counter == 80000, "threads: mutex counter");
    check(sum == 100, "threads: join values and TLS");

    pthread_t a, b;
    pthread_create(&a, NULL, pinger, (void *)0L);
    pthread_create(&b, NULL, pinger, (void *)1L);
    pthread_join(a, NULL);
    pthread_join(b, NULL);
    check(1, "threads: condvar ping-pong");
}

/* ---- signals ------------------------------------------------------------ */

static volatile sig_atomic_t got_usr1, got_alarm, on_alt, thread_sig;
static char altstack[64 * 1024];

static void on_usr1(int sig, siginfo_t *si, void *uc)
{
    (void)uc;
    got_usr1 = sig == SIGUSR1 && si->si_signo == SIGUSR1 && si->si_pid == getpid();
    char here;
    on_alt = &here >= altstack && &here < altstack + sizeof(altstack);
}

static void on_alarm(int sig) { (void)sig; got_alarm++; }
static void on_usr2(int sig) { (void)sig; thread_sig = 1; }

static volatile double sink;
static void on_alarm_fp(int sig)
{
    (void)sig;
    got_alarm++;
    double d = sink;
    for (int i = 0; i < 16; i++)
        d = d * 1.5 + i;
    sink = d;
}

#if defined(__aarch64__)
/* A syscall keeps every register but x0, flags and full 128-bit vector
 * registers included; the fast path saves them itself. */
static int svc_keeps_registers(void)
{
    long bad;
    __asm__ volatile(
        "movi v8.16b, #0x0f\n"
        "movi v16.16b, #0xf0\n"
        "mov x1, #11\n mov x2, #12\n mov x3, #13\n mov x4, #14\n"
        "mov x5, #15\n mov x6, #16\n mov x7, #17\n mov x9, #19\n"
        "mov x10, #20\n mov x11, #21\n mov x12, #22\n mov x13, #23\n"
        "mov x14, #24\n mov x15, #25\n mov x16, #26\n mov x17, #27\n"
        "mov x8, #172\n"            /* getpid */
        "cmp x8, #172\n"            /* Z set */
        "svc #0\n"
        "mov %0, #1\n"
        "b.ne 1f\n"
        "cmp x1, #11\n b.ne 1f\n cmp x2, #12\n b.ne 1f\n cmp x3, #13\n b.ne 1f\n"
        "cmp x4, #14\n b.ne 1f\n cmp x5, #15\n b.ne 1f\n cmp x6, #16\n b.ne 1f\n"
        "cmp x7, #17\n b.ne 1f\n cmp x8, #172\n b.ne 1f\n cmp x9, #19\n b.ne 1f\n"
        "cmp x10, #20\n b.ne 1f\n cmp x11, #21\n b.ne 1f\n cmp x12, #22\n b.ne 1f\n"
        "cmp x13, #23\n b.ne 1f\n cmp x14, #24\n b.ne 1f\n cmp x15, #25\n b.ne 1f\n"
        "cmp x16, #26\n b.ne 1f\n cmp x17, #27\n b.ne 1f\n"
        "umov x1, v8.d[1]\n mov x2, #0x0f0f0f0f0f0f0f0f\n cmp x1, x2\n b.ne 1f\n"
        "umov x1, v16.d[1]\n mov x2, #0xf0f0f0f0f0f0f0f0\n cmp x1, x2\n b.ne 1f\n"
        "mov %0, #0\n"
        "1:\n"
        : "=r"(bad)
        :
        : "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12",
          "x13", "x14", "x15", "x16", "x17", "v8", "v16", "cc", "memory");
    return !bad;
}
#endif

static void *signal_me(void *arg)
{
    (void)arg;
    struct timespec ts = {0, 20 * 1000 * 1000};
    while (!thread_sig)
        nanosleep(&ts, NULL);
    return NULL;
}

static void test_signals(void)
{
    stack_t ss = {.ss_sp = altstack, .ss_size = sizeof(altstack)};
    sigaltstack(&ss, NULL);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = on_usr1;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigaction(SIGUSR1, &sa, NULL);
    raise(SIGUSR1);
    check(got_usr1, "signals: handler with siginfo");
    check(on_alt, "signals: sigaltstack");

    /* Blocked signals stay pending until unblocked. */
    sigset_t s, old;
    sigemptyset(&s);
    sigaddset(&s, SIGUSR1);
    got_usr1 = 0;
    sigprocmask(SIG_BLOCK, &s, &old);
    raise(SIGUSR1);
    int held = !got_usr1;
    sigset_t pend;
    sigpending(&pend);
    int pending = sigismember(&pend, SIGUSR1);
    sigprocmask(SIG_SETMASK, &old, NULL);
    check(held && pending && got_usr1, "signals: mask and pending");

    /* SA_RESTART: a read on a pipe survives a timer signal. */
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_alarm;
    sa.sa_flags = SA_RESTART;
    sigaction(SIGALRM, &sa, NULL);
    int p[2];
    if (pipe(p) < 0)
        perror("pipe");
    pid_t pid = fork();
    if (pid == 0) {
        usleep(300 * 1000);
        if (write(p[1], "x", 1) != 1)
            _exit(1);
        _exit(0);
    }
    struct itimerval it = {.it_value = {0, 50 * 1000}};
    setitimer(ITIMER_REAL, &it, NULL);
    char c = 0;
    ssize_t n = read(p[0], &c, 1);
    waitpid(pid, NULL, 0);
    check(n == 1 && c == 'x' && got_alarm == 1, "signals: SA_RESTART read");

    /* Without SA_RESTART the read fails with EINTR. */
    sa.sa_flags = 0;
    sigaction(SIGALRM, &sa, NULL);
    setitimer(ITIMER_REAL, &it, NULL);
    errno = 0;
    n = read(p[0], &c, 1);
    check(n == -1 && errno == EINTR && got_alarm == 2, "signals: EINTR without SA_RESTART");
    close(p[0]);
    close(p[1]);

    /* Floating-point state survives a handler that uses it. */
    volatile double acc = 0;
    got_alarm = 0;
    struct itimerval fast = {.it_interval = {0, 2000}, .it_value = {0, 2000}};
    setitimer(ITIMER_REAL, &fast, NULL);
    for (int i = 1; i <= 2000000; i++)
        acc += 1.0 / i;
    struct itimerval off = {0};
    setitimer(ITIMER_REAL, &off, NULL);
    check(acc > 15.08 && acc < 15.09 && got_alarm > 0, "signals: FP state across handlers");

#if defined(__aarch64__)
    /* The same for syscalls, with handlers running in between. */
    signal(SIGALRM, on_alarm_fp);
    got_alarm = 0;
    fast.it_interval.tv_usec = fast.it_value.tv_usec = 100;
    setitimer(ITIMER_REAL, &fast, NULL);
    int regs_ok = 1;
    for (int i = 0; i < 20000 && regs_ok; i++)
        regs_ok = svc_keeps_registers();
    setitimer(ITIMER_REAL, &off, NULL);
    check(regs_ok && got_alarm > 0, "signals: registers across syscalls");
#endif

    /* pthread_kill reaches the right thread. */
    signal(SIGUSR2, on_usr2);
    pthread_t t;
    pthread_create(&t, NULL, signal_me, NULL);
    pthread_kill(t, SIGUSR2);
    pthread_join(t, NULL);
    check(thread_sig, "signals: pthread_kill");

    /* sigsuspend returns after the handler. */
    sigprocmask(SIG_BLOCK, &s, &old);
    got_usr1 = 0;
    kill(getpid(), SIGUSR1);
    sigset_t wait_mask = old;
    sigdelset(&wait_mask, SIGUSR1);
    sigsuspend(&wait_mask);
    sigset_t now;
    sigprocmask(SIG_SETMASK, NULL, &now);
    check(got_usr1 && sigismember(&now, SIGUSR1), "signals: sigsuspend");
    sigprocmask(SIG_SETMASK, &old, NULL);
}

/* ---- processes ---------------------------------------------------------- */

static void test_processes(const char *self)
{
    int st;
    pid_t pid = fork();
    if (pid == 0)
        _exit(42);
    check(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 42,
          "processes: fork and exit status");

    pid = fork();
    if (pid == 0) {
        for (;;)
            pause();
    }
    kill(pid, SIGTERM);
    check(waitpid(pid, &st, 0) == pid && WIFSIGNALED(st) && WTERMSIG(st) == SIGTERM,
          "processes: killed child status");

    pid = fork();
    if (pid == 0) {
        execl(self, "renamed-child", "exec-child", (char *)NULL);
        _exit(99);
    }
    check(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 33,
          "processes: execve with argv[0]");

    /* Ignored signals stay ignored across execve: ordinary, core-dumping
     * and real-time ones (the runtime catches the last two from the
     * start, and must ask what it inherited as it does). */
    pid = fork();
    if (pid == 0) {
        signal(SIGHUP, SIG_IGN);
        signal(SIGQUIT, SIG_IGN);
        signal(SIGRTMIN + 1, SIG_IGN);
        execl(self, self, "ign-child", (char *)NULL);
        _exit(99);
    }
    check(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 7,
          "processes: ignored signals kept across execve");

    /* A program in the background that closed its descriptors must not hold
     * its parent's pipe: a shell's `x=$(daemon)` ends when it has. */
    int pp[2];
    char c;
    if (pipe(pp) < 0)
        pp[0] = pp[1] = -1;
    pid = fork();
    if (pid == 0) {
        dup2(pp[1], 2);
        execl(self, self, "daemon-child", (char *)NULL);
        _exit(99);
    }
    close(pp[1]);
    struct pollfd pf = {.fd = pp[0], .events = POLLIN};
    check(poll(&pf, 1, 20000) == 1 && read(pp[0], &c, 1) == 0, "processes: a daemon lets go of its stderr");
    kill(pid, SIGKILL);
    waitpid(pid, &st, 0);
    close(pp[0]);

    /* execveat: by an absolute path, and relative to a directory (which
     * needs a guest root, where the runtime keeps descriptors' paths). */
    char *eargv[] = {"renamed-child", "exec-child", NULL};
    pid = fork();
    if (pid == 0) {
        syscall(SYS_execveat, AT_FDCWD, self, eargv, environ, 0);
        _exit(99);
    }
    int ok1 = waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 33;
    char dir[256];
    snprintf(dir, sizeof(dir), "%s", self);
    char *slash = strrchr(dir, '/');
    const char *base = slash ? slash + 1 : self;
    if (slash)
        *slash = '\0';
    pid = fork();
    if (pid == 0) {
        int dfd = open(slash ? (dir[0] ? dir : "/") : ".", O_RDONLY | O_DIRECTORY);
        syscall(SYS_execveat, dfd, base, eargv, environ, 0);
        _exit(errno == ENOSYS ? 33 : 98);
    }
    int ok2 = waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 33;
    check(ok1 && ok2, "processes: execveat");

    /* A thread in the parent does not break fork in another thread. */
    pthread_t t;
    pthread_create(&t, NULL, signal_me, NULL);
    pid = fork();
    if (pid == 0)
        _exit(7);
    waitpid(pid, &st, 0);
    thread_sig = 1;
    pthread_join(t, NULL);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 7, "processes: fork with threads");

    /* A wait that signals interrupt: restarted under SA_RESTART, EINTR
     * without it, never another error (LTP's harness waits like this while
     * its child sends heartbeats). */
    int good = 1;
    for (int k = 0; k < 2; k++) {
        struct sigaction sa, old;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = on_usr2;
        sa.sa_flags = k ? 0 : SA_RESTART;
        sigaction(SIGUSR2, &sa, &old);
        pid_t parent = getpid();
        pid = fork();
        if (pid == 0) {
            for (int i = 0; i < 20; i++) {
                kill(parent, SIGUSR2);
                usleep(2000);
            }
            _exit(7);
        }
        pid_t r;
        while ((r = waitpid(pid, &st, 0)) < 0 && errno == EINTR && k)
            ;
        good &= r == pid && WIFEXITED(st) && WEXITSTATUS(st) == 7;
        sigaction(SIGUSR2, &old, NULL);
    }
    check(good, "processes: a wait interrupted by signals");

    /* A signal sent as soon as the child's close-on-exec descriptors close
     * (subprocess's terminate() right after Popen) reaches the new program:
     * QNX drops one that comes while execve runs. */
    int killed = 0;
    for (int k = 0; k < 5; k++) {
        int ep[2];
        if (pipe2(ep, O_CLOEXEC) < 0)
            break;
        pid = fork();
        if (pid == 0) {
            execl(self, self, "sleep-child", (char *)NULL);
            _exit(99);
        }
        close(ep[1]);
        while (read(ep[0], &c, 1) > 0)
            ;
        close(ep[0]);
        kill(pid, SIGTERM);
        killed += waitpid(pid, &st, 0) == pid && WIFSIGNALED(st) && WTERMSIG(st) == SIGTERM;
    }
    check(killed == 5, "processes: a signal sent during execve reaches the new program");

    /* SIGSEGV, SIGILL and the like sent to a child the moment fork returns,
     * while the child is still in the runtime (which never blocks them).
     * qemu-user 8.2 itself dies of SIGSEGV now and then when another process
     * sends it SIGILL or SIGFPE, with or without QSL: there, try again. */
    int sync_sigs[] = {SIGILL, SIGTRAP, SIGBUS, SIGFPE, SIGSEGV}, sync_ok = 0;
    int tries = getenv("QSL_TEST_QEMU") ? 3 : 1;
    for (int k = 0; k < 5; k++) {
        for (int i = 0; i < tries; i++) {
            pid = fork();
            if (pid == 0) {
                alarm(10);
                pause();
                _exit(9);
            }
            kill(pid, sync_sigs[k]);
            int ok = waitpid(pid, &st, 0) == pid && WIFSIGNALED(st) && WTERMSIG(st) == sync_sigs[k];
            if (ok || !WIFSIGNALED(st) || WTERMSIG(st) != SIGSEGV) {
                sync_ok += ok;
                break;
            }
        }
    }
    check(sync_ok == 5, "processes: SIGSEGV and the like sent right after fork");
}

/* Paths and descriptors as the guest sees them, with or without a root:
 * ".." above a mount point is the guest's parent, and the runtime's own
 * descriptors stay out of the low numbers and above the reported limit. */
static void test_paths_fds(void)
{
    struct stat a, b;
    char cwd[256] = "";
    check(stat("/", &a) == 0 && stat("/dev/..", &b) == 0 && a.st_ino == b.st_ino && a.st_dev == b.st_dev,
          "paths: .. above a mount point");
    int c1 = chdir("/dev/null/..") < 0, c2 = chdir("/dev/../usr/..") == 0;
    int c3 = getcwd(cwd, sizeof(cwd)) != NULL;
    if (!(c1 && c2 && c3 && strcmp(cwd, "/") == 0))
        printf("    chdir: null/.. refused %d, usr/.. %d, cwd \"%s\"\n", c1, c2, cwd);
    check(c1 && c2 && c3 && strcmp(cwd, "/") == 0, "paths: chdir through .. gives a clean cwd");

    struct rlimit rl;
    int e = eventfd(0, 0);
    int next = dup(0);
    int gl = getrlimit(RLIMIT_NOFILE, &rl) == 0;
    if (!(gl && rl.rlim_cur >= 900 && rl.rlim_cur <= rl.rlim_max && e >= 0 && next == e + 1))
        printf("    fds: limit %lu/%lu, eventfd %d, next %d\n", (unsigned long)rl.rlim_cur,
               (unsigned long)rl.rlim_max, e, next);
    check(gl && rl.rlim_cur >= 900 && rl.rlim_cur <= rl.rlim_max && e >= 0 && next == e + 1,
          "fds: runtime descriptors out of the guest's way");
    close(next);
    close(e);
}

/* Runaway recursion on the main stack faults in the guard below it: with
 * no handler the process dies by SIGSEGV, and a handler on an alternate
 * stack runs. */
static int recurse(volatile char *prev)
{
    volatile char buf[1024];
    buf[0] = prev ? prev[0] + 1 : 0;
    return recurse(buf) + buf[1];
}

static void overflow_handler(int sig)
{
    (void)sig;
    _exit(42);
}

static void test_stack_overflow(void)
{
    int st;
    pid_t pid = fork();
    if (pid == 0)
        _exit(recurse(NULL));
    check(waitpid(pid, &st, 0) == pid && WIFSIGNALED(st) && WTERMSIG(st) == SIGSEGV,
          "stack: overflow without a handler dies by SIGSEGV");
    pid = fork();
    if (pid == 0) {
        static char alt[65536];
        stack_t ss = {.ss_sp = alt, .ss_size = sizeof(alt)};
        struct sigaction sa = {.sa_handler = overflow_handler, .sa_flags = SA_ONSTACK};
        sigaltstack(&ss, NULL);
        sigaction(SIGSEGV, &sa, NULL);
        _exit(recurse(NULL));
    }
    check(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 42,
          "stack: overflow handler on an alternate stack");
}

/* A vfork child shares the parent's memory until it execs or exits:
 * posix_spawn learns this way that the program could not be run. */
static void test_spawn(void)
{
    pid_t pid;
    char *argv[] = {"nope", NULL};
    int r = posix_spawn(&pid, "/no/such/program", NULL, NULL, argv, NULL);
    check(r == ENOENT, "processes: posix_spawn reports exec failure");
    volatile int shared = 0;
    pid = vfork();
    if (pid == 0) {
        shared = 5;
        _exit(0);
    }
    int st;
    check(pid > 0 && waitpid(pid, &st, 0) == pid && shared == 5, "processes: vfork child writes reach the parent");
}

/* An unwinder (backtrace, C++ exceptions) recognises the signal frame by
 * the return trampoline's code and walks on into the interrupted code. */
static volatile int bt_depth;
static void *bt_addr[32];
static void bt_handler(int sig)
{
    (void)sig;
    bt_depth = backtrace(bt_addr, 32);
}

static __attribute__((noinline)) void bt_level2(void) { raise(SIGUSR2); }
static __attribute__((noinline)) void bt_level1(void) { bt_level2(); __asm__ volatile(""); }

static long status_kb(const char *field)
{
    FILE *f = fopen("/proc/self/status", "r");
    char line[256];
    long v = -1;
    size_t n = strlen(field);
    while (f && fgets(line, sizeof(line), f))
        if (strncmp(line, field, n) == 0 && line[n] == ':')
            v = strtol(line + n + 1, NULL, 10);
    if (f)
        fclose(f);
    return v;
}

/* mlock and VmLck, personality, and /proc/config.gz (a gzip file whose
 * contents say what the kernel provides). */
static void test_memory_misc(void)
{
    long page = sysconf(_SC_PAGESIZE);
    long vsz = status_kb("VmSize"), rss = status_kb("VmRSS");
    printf("proc: VmSize %ld kB, VmRSS %ld kB\n", vsz, rss);
    if (vsz == 0 && rss == 0) /* qemu-user (the Linux test host) fakes the host's stat with zeros */
        printf("proc: VmSize and VmRSS: not reported by this host, skipped\n");
    else
        check(vsz > 0 && rss > 0 && rss <= vsz, "proc: VmSize and VmRSS");
    char *m = mmap(NULL, 4 * (size_t)page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    long before = status_kb("VmLck");
    int locked = mlock(m + 1, 2 * (size_t)page) == 0; /* rounds out to 3 pages */
    long during = status_kb("VmLck");
    int unlocked = munlock(m, 4 * (size_t)page) == 0;
    long after = status_kb("VmLck");
    printf("proc: VmLck %ld -> %ld -> %ld kB\n", before, during, after);
    check(locked && unlocked && before == 0 && during == 3 * page / 1024 && after == 0, "proc: mlock and VmLck");
    mlock(m, (size_t)page);
    munmap(m, 4 * (size_t)page);
    check(status_kb("VmLck") == 0, "proc: munmap unlocks");

    /* Moving a range that cannot be read (Linux moves the pages; a runtime
     * that copies them may refuse) must leave mmap usable either way. */
    char *hidden = mmap(NULL, 2 * (size_t)page, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    char *spot = mmap(NULL, 4 * (size_t)page, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    errno = 0;
    void *moved = mremap(hidden, 2 * (size_t)page, 4 * (size_t)page, MREMAP_MAYMOVE | MREMAP_FIXED, spot);
    int moved_e = errno;
    void *next = mmap(NULL, (size_t)page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    check((moved == spot || moved_e == EFAULT) && next != MAP_FAILED, "proc: mremap of an unreadable range");

    struct rusage ru;
    volatile unsigned long spin = 1;
    for (long i = 0; i < 20000000; i++)
        spin = spin * 3 + 1;
    check(getrusage(RUSAGE_SELF, &ru) == 0 &&
              (ru.ru_utime.tv_sec || ru.ru_utime.tv_usec || ru.ru_stime.tv_sec || ru.ru_stime.tv_usec),
          "proc: getrusage reports CPU time");

    int old = personality(0xffffffff);
    int set = personality(0x0040000) == old; /* ADDR_NO_RANDOMIZE */
    check(old == 0 && set && personality(0xffffffff) == 0x0040000 && personality(0) == 0x0040000,
          "proc: personality");

    unsigned char gz[4] = {0};
    int fd = open("/proc/config.gz", O_RDONLY);
    check(fd >= 0 && read(fd, gz, 4) == 4 && gz[0] == 0x1f && gz[1] == 0x8b && gz[2] == 8,
          "proc: /proc/config.gz");
    if (fd >= 0)
        close(fd);
}

static void test_unwind(void)
{
    signal(SIGUSR2, bt_handler);
    bt_level1();
    signal(SIGUSR2, SIG_DFL);
    /* handler, trampoline, raise (and libc below it), bt_level2, bt_level1,
     * test_unwind, main: an unwinder that stops at the trampoline sees 2 */
    if (bt_depth > 0 && bt_depth < 6) {
        printf("signals: backtrace depth %d\n", bt_depth);
        for (int i = 0; i < bt_depth; i++)
            printf("    %p\n", bt_addr[i]);
        printf("    handler %p level2 %p raise %p\n", (void *)bt_handler, (void *)bt_level2, (void *)raise);
    }
    check(bt_depth == 0 /* no unwinder: dynamic, no libgcc_s */ || bt_depth >= 6,
          "signals: unwinding through a signal frame");
}

/* Scheduling as qsl-exec allows it: by default no real-time priority (as
 * for a Linux user with RLIMIT_RTPRIO 0), nice upwards, affinity within
 * the CPUs given. "sched-rt" is run with -p 40 (QNX base priority 10). */
static void test_sched(int rt)
{
    struct sched_param sp = {.sched_priority = 20};
    struct rlimit rl;
    int r = sched_setscheduler(0, SCHED_FIFO, &sp);
    int e = errno;
    getrlimit(RLIMIT_RTPRIO, &rl);
    if (rt) {
        check(r == 0 && sched_getscheduler(0) == SCHED_FIFO && sched_getparam(0, &sp) == 0 &&
                  sp.sched_priority == 20 && rl.rlim_cur == 30,
              "sched: real-time priority under the cap");
        sp.sched_priority = 35;
        errno = 0;
        check(sched_setscheduler(0, SCHED_RR, &sp) < 0 && errno == EPERM, "sched: above the cap refused");
        sp.sched_priority = 0;
        check(sched_setscheduler(0, SCHED_OTHER, &sp) == 0 && sched_getscheduler(0) == SCHED_OTHER,
              "sched: back to time-sharing");
        return;
    }
    if (!(r < 0 && e == EPERM && rl.rlim_cur == 0 && sched_getscheduler(0) == SCHED_OTHER))
        printf("    sched: FIFO 20 gave %d errno %d, rtprio %lu, policy %d\n", r, e,
               (unsigned long)rl.rlim_cur, sched_getscheduler(0));
    check(r < 0 && e == EPERM && rl.rlim_cur == 0 && sched_getscheduler(0) == SCHED_OTHER &&
              sched_get_priority_max(SCHED_FIFO) == 99,
          "sched: no real-time priority by default");
    errno = 0;
    int n1 = setpriority(PRIO_PROCESS, 0, 5), got = getpriority(PRIO_PROCESS, 0);
    int n2 = setpriority(PRIO_PROCESS, 0, -5), e2 = errno;
    check(n1 == 0 && got == 5 && n2 < 0 && e2 == EACCES, "sched: nice");
    cpu_set_t all, one, now;
    int first = -1;
    if (sched_getaffinity(0, sizeof(all), &all) == 0)
        for (int c = 0; c < CPU_SETSIZE && first < 0; c++)
            if (CPU_ISSET(c, &all))
                first = c;
    CPU_ZERO(&one);
    if (first >= 0)
        CPU_SET(first, &one);
    check(first >= 0 && sched_setaffinity(0, sizeof(one), &one) == 0 &&
              sched_getaffinity(0, sizeof(now), &now) == 0 && CPU_EQUAL(&now, &one) &&
              sched_setaffinity(0, sizeof(all), &all) == 0,
          "sched: affinity");
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "exec-child") == 0)
        return strcmp(argv[0], "renamed-child") == 0 ? 33 : 1;
    if (argc > 1 && strcmp(argv[1], "ign-child") == 0) {
        int sigs[] = {SIGHUP, SIGQUIT, SIGRTMIN + 1}, r = 0;
        for (int i = 0; i < 3; i++) {
            struct sigaction sa;
            if (sigaction(sigs[i], NULL, &sa) == 0 && sa.sa_handler == SIG_IGN)
                r |= 1 << i;
        }
        return r;
    }
    if (argc > 1 && strcmp(argv[1], "sleep-child") == 0) {
        sleep(20);
        return 0;
    }
    if (argc > 1 && strcmp(argv[1], "daemon-child") == 0) {
        close_range(0, ~0u, 0);
        for (;;)
            pause();
    }
    if (argc > 1 && strcmp(argv[1], "sched-rt") == 0) {
        test_sched(1);
        printf("proc: %s\n", failures ? "FAILED" : "all ok");
        return failures ? 1 : 0;
    }
    test_threads();
    test_signals();
    test_processes(argv[0]);
    test_paths_fds();
    test_stack_overflow();
    test_spawn();
    test_unwind();
    test_memory_misc();
    test_sched(0);
    printf("proc: %s\n", failures ? "FAILED" : "all ok");
    return failures ? 1 : 0;
}
