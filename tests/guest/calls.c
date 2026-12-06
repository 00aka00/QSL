/* Guest test for system calls that have no test of their own elsewhere:
 * waiting, resource limits, statx and other ways to copy and look at files,
 * robust mutexes, scheduling queries, /sys, working directories in /proc. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>
#include <sys/time.h>
#include <sys/times.h>
#include <sys/uio.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;

static void check(int ok, const char *what)
{
    printf("%s: %s\n", what, ok ? "ok" : "FAIL");
    if (!ok)
        failures++;
}

static void burn(long ms)
{
    struct timespec t;
    do
        clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t);
    while (t.tv_sec * 1000 + t.tv_nsec / 1000000 < ms);
}

static void test_wait(void)
{
    pid_t a = fork();
    if (a == 0)
        _exit(7);
    siginfo_t si;
    memset(&si, 0, sizeof(si));
    int ok = waitid(P_PID, (id_t)a, &si, WEXITED | WNOWAIT) == 0 && si.si_pid == a && si.si_code == CLD_EXITED &&
             si.si_status == 7 && si.si_signo == SIGCHLD;
    memset(&si, 0, sizeof(si));
    ok = ok && waitid(P_ALL, 0, &si, WEXITED) == 0 && si.si_pid == a;
    errno = 0;
    ok = ok && waitid(P_ALL, 0, &si, WEXITED) < 0 && errno == ECHILD;
    check(ok, "calls: waitid, WNOWAIT, ECHILD");

    a = fork();
    if (a == 0)
        for (;;)
            pause();
    memset(&si, 0, sizeof(si));
    si.si_pid = 99;
    ok = waitid(P_PID, (id_t)a, &si, WEXITED | WNOHANG) == 0 && si.si_pid == 0;
    kill(a, SIGKILL);
    ok = ok && waitid(P_PID, (id_t)a, &si, WEXITED) == 0 && si.si_code == CLD_KILLED && si.si_status == SIGKILL;
    check(ok, "calls: waitid with WNOHANG, a killed child");

    a = fork();
    if (a == 0) {
        burn(200);
        _exit(0);
    }
    struct rusage ru;
    memset(&ru, 0xff, sizeof(ru));
    int st = -1;
    ok = wait4(a, &st, 0, &ru) == a && st == 0;
    long ms = ru.ru_utime.tv_sec * 1000 + ru.ru_utime.tv_usec / 1000 + ru.ru_stime.tv_sec * 1000 +
              ru.ru_stime.tv_usec / 1000;
    check(ok && ms >= 100 && ms < 60000, "calls: wait4 tells the child's CPU time");
    struct tms t;
    clock_t up = times(&t);
    check(up != (clock_t)-1 && t.tms_cutime + t.tms_cstime >= 10, "calls: times");
    errno = 0;
    check(waitpid(-1, &st, 0x40) < 0 && errno == EINVAL, "calls: unknown wait options");
}

static void test_limits(char **argv)
{
    struct rlimit r, old;
    getrlimit(RLIMIT_NOFILE, &old);
    r = old;
    r.rlim_cur = 64;
    int ok = setrlimit(RLIMIT_NOFILE, &r) == 0 && getrlimit(RLIMIT_NOFILE, &r) == 0 && r.rlim_cur == 64;
    errno = 0;
    ok = ok && dup2(0, 64) < 0 && errno == EBADF && dup2(0, 63) == 63;
    close(63);
    pid_t a = fork();
    if (a == 0) {
        execl("/proc/self/exe", argv[0], "limit", NULL);
        _exit(9);
    }
    int st = -1;
    waitpid(a, &st, 0);
    check(ok && st == 0, "calls: RLIMIT_NOFILE holds, and through execve");
    setrlimit(RLIMIT_NOFILE, &old);
    ok = getrlimit(RLIMIT_STACK, &r) == 0 && r.rlim_cur >= 1024 * 1024 && getrlimit(RLIMIT_NPROC, &r) == 0;
    errno = 0;
    check(ok && getrlimit((__rlimit_resource_t)99, &r) < 0 && errno == EINVAL, "calls: other limits");
}

static void test_files(void)
{
    char dir[64];
    snprintf(dir, sizeof(dir), "calls-test.%d", (int)getpid());
    mkdir(dir, 0755);
    int dfd = open(dir, O_RDONLY | O_DIRECTORY);
    int fd = openat(dfd, "a", O_RDWR | O_CREAT, 0640);
    int ok = write(fd, "0123456789", 10) == 10;
    struct statx sx;
    memset(&sx, 0xff, sizeof(sx));
    ok = ok && statx(dfd, "a", 0, STATX_BASIC_STATS, &sx) == 0 && (sx.stx_mask & STATX_SIZE) && sx.stx_size == 10 &&
         S_ISREG(sx.stx_mode) && (sx.stx_mode & 0777) == 0640 && sx.stx_nlink == 1;
    struct stat sb;
    ok = ok && fstat(fd, &sb) == 0 && sx.stx_ino == sb.st_ino && sx.stx_mtime.tv_sec == sb.st_mtime;
    memset(&sx, 0, sizeof(sx));
    ok = ok && statx(fd, "", AT_EMPTY_PATH, STATX_BASIC_STATS, &sx) == 0 && sx.stx_size == 10;
    check(ok, "calls: statx");
    errno = 0;
    check(statx(dfd, "none", 0, STATX_BASIC_STATS, &sx) < 0 && errno == ENOENT, "calls: statx of a missing file");

    int to = openat(dfd, "b", O_RDWR | O_CREAT, 0600);
    off_t off = 4;
    char b[32] = {0};
    ok = copy_file_range(fd, &off, to, NULL, 100, 0) == 6 && off == 10 && pread(to, b, 32, 0) == 6 &&
         memcmp(b, "456789", 6) == 0;
    check(ok, "calls: copy_file_range");
    check(posix_fallocate(to, 0, 100000) == 0 && fstat(to, &sb) == 0 && sb.st_size == 100000 &&
              ftruncate(to, 5) == 0 && fstat(to, &sb) == 0 && sb.st_size == 5,
          "calls: fallocate, ftruncate");
    ok = fchmod(fd, 0600) == 0 && fchmodat(dfd, "a", 0644, 0) == 0 && fstat(fd, &sb) == 0 && (sb.st_mode & 0777) == 0644;
    check(ok, "calls: fchmod, fchmodat");
    struct timespec ts[2] = {{1000000000, 0}, {1100000000, 0}};
    ok = utimensat(dfd, "a", ts, 0) == 0 && fstat(fd, &sb) == 0 && sb.st_mtime == 1100000000 &&
         sb.st_atime == 1000000000;
    check(ok, "calls: utimensat");
    check(linkat(dfd, "a", dfd, "c", 0) == 0 && fstat(fd, &sb) == 0 && sb.st_nlink == 2, "calls: linkat");
    ok = syscall(SYS_renameat2, dfd, "a", dfd, "c", 1 /* RENAME_NOREPLACE */) < 0 && errno == EEXIST;
    check(ok, "calls: renameat2 with RENAME_NOREPLACE");
    ok = fallocate(fd, 0x1 | 0x2, 0, 4) == 0 || errno == EOPNOTSUPP; /* punch a hole */
    check(ok, "calls: fallocate says what it cannot do");
    struct statfs fs;
    check(statfs(dir, &fs) == 0 && fs.f_bsize > 0 && fs.f_namelen >= 14, "calls: statfs");
    check(statfs("/proc", &fs) == 0 && fs.f_type == 0x9fa0, "calls: statfs of /proc");
    check(flock(fd, 2) == 0 && flock(fd, 8) == 0, "calls: flock");
    struct flock lk = {.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_len = 5};
    ok = fcntl(fd, F_SETLK, &lk) == 0;
    pid_t a = fork();
    if (a == 0) {
        struct flock q = {.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_len = 1};
        _exit(fcntl(fd, F_GETLK, &q) == 0 && q.l_type == F_WRLCK && q.l_pid == getppid() ? 0 : 1);
    }
    int st = -1;
    waitpid(a, &st, 0);
    check(ok && st == 0, "calls: record locks");
    int m = memfd_create("calls", MFD_CLOEXEC);
    ok = m >= 0 && ftruncate(m, 8192) == 0;
    char *p = ok ? mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, m, 0) : MAP_FAILED;
    if (p != MAP_FAILED)
        strcpy(p, "memfd");
    check(p != MAP_FAILED && pread(m, b, 6, 0) == 6 && strcmp(b, "memfd") == 0, "calls: memfd_create");
    struct stat ms;
    ok = fstat(m, &ms) == 0 && S_ISREG(ms.st_mode) && ms.st_size == 8192 && ftruncate(m, 3) == 0 && lseek(m, 0, SEEK_END) == 3;
    check(ok, "calls: a memfd looks like a file");
    close(m);
    /* A program run from memory. */
    m = memfd_create("prog", MFD_CLOEXEC);
    int self = open("/proc/self/exe", O_RDONLY);
    char big[16384];
    ssize_t got;
    while ((got = read(self, big, sizeof(big))) > 0)
        if (write(m, big, (size_t)got) != got)
            break;
    close(self);
    a = fork();
    if (a == 0) {
        char *const av[] = {"calls", "seven", NULL}, *const ev[] = {NULL};
        fexecve(m, av, ev);
        _exit(9);
    }
    st = -1;
    waitpid(a, &st, 0);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 7, "calls: fexecve of a memfd");
    close(m);
    ok = syscall(SYS_close_range, (unsigned)to, (unsigned)to, 0) == 0 && fcntl(to, F_GETFD) < 0;
    check(ok, "calls: close_range");
    close(fd);
    unlinkat(dfd, "a", 0);
    unlinkat(dfd, "b", 0);
    unlinkat(dfd, "c", 0);
    close(dfd);
    rmdir(dir);

    /* An unlinked file lives on while it is open. */
    fd = open("calls-tmp", O_RDWR | O_CREAT | O_EXCL, 0600);
    unlink("calls-tmp");
    ok = fd >= 0 && write(fd, "x", 1) == 1 && pread(fd, b, 1, 0) == 1 && access("calls-tmp", F_OK) < 0;
    close(fd);
    fd = open(".", O_RDWR | O_TMPFILE, 0600);
    ok = ok && (fd < 0 ? errno == EOPNOTSUPP || errno == EISDIR : write(fd, "y", 1) == 1);
    check(ok, "calls: an unlinked file, O_TMPFILE");
    close(fd);
}

static pthread_mutex_t *rm;
static void *die_holding(void *arg)
{
    (void)arg;
    pthread_mutex_lock(rm);
    return NULL;
}

static void test_robust(void)
{
    rm = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    pthread_mutexattr_t at;
    pthread_mutexattr_init(&at);
    pthread_mutexattr_setrobust(&at, PTHREAD_MUTEX_ROBUST);
    pthread_mutexattr_setpshared(&at, PTHREAD_PROCESS_SHARED);
    pthread_mutex_init(rm, &at);
    pthread_t th;
    pthread_create(&th, NULL, die_holding, NULL);
    pthread_join(th, NULL);
    int ok = pthread_mutex_lock(rm) == EOWNERDEAD && pthread_mutex_consistent(rm) == 0 && pthread_mutex_unlock(rm) == 0;
    check(ok, "calls: a robust mutex whose thread ended");
    pid_t a = fork();
    if (a == 0) {
        pthread_mutex_lock(rm);
        _exit(0);
    }
    waitpid(a, NULL, 0);
    ok = pthread_mutex_lock(rm) == EOWNERDEAD && pthread_mutex_consistent(rm) == 0 && pthread_mutex_unlock(rm) == 0 &&
         pthread_mutex_lock(rm) == 0 && pthread_mutex_unlock(rm) == 0;
    check(ok, "calls: a robust mutex whose process ended");
}

/* What the kernel leaves alone and a system call in the runtime must too:
 * the memory below sp (where a new Go thread finds what it is to run), and a
 * stack that is gone (musl's detached threads unmap theirs and exit). */
#if defined(__aarch64__)
__asm__(".text\n"
        "raw_thread:\n" /* (stack top x0, &tid x1): the parent's result, or a thread */
        "    stp xzr, x1, [x0, #-32]\n"
        "    mov x9, #1234\n"
        "    str x9, [x0, #-8]\n"
        "    mov x3, #0\n"
        "    mov x4, x1\n"
        "    mov x2, x1\n"
        "    mov x1, x0\n"
        "    ldr x0, =0x310f00\n" /* VM FS FILES SIGHAND THREAD SYSVSEM PARENT_SETTID CHILD_CLEARTID */
        "    mov x8, #220\n"
        "    svc #0\n"
        "    cbz x0, 1f\n"
        "    ret\n"
        "1:  mov x8, #178\n" /* gettid, then what is below sp */
        "    svc #0\n"
        "    ldur x11, [sp, #-24]\n"
        "    ldur x10, [sp, #-8]\n"
        "    str x10, [x11, #8]\n"
        "    mov x1, #65536\n" /* unmap this stack */
        "    sub x0, sp, x1\n"
        "    mov x8, #215\n"
        "    svc #0\n"
        "    mov x8, #93\n"
        "    svc #0\n");
long raw_thread(void *top, void *tid);

static void test_raw_thread(void)
{
    volatile long tid[2] = {0, 0};
    char *st = mmap(NULL, 65536, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    long r = raw_thread(st + 65536, (void *)tid);
    for (int i = 0; i < 2000 && (volatile int)tid[0]; i++)
        usleep(10000);
    unsigned char v;
    check(r > 0 && tid[1] == 1234 && mincore(st, 4096, &v) < 0 && errno == ENOMEM,
          "calls: the memory below sp, a thread without a stack");
}
#else
static void test_raw_thread(void) {}
#endif

static volatile sig_atomic_t got_value;
static void on_info(int s, siginfo_t *si, void *uc)
{
    (void)s;
    (void)uc;
    got_value = si->si_value.sival_int;
}

static void test_process(char **argv)
{
    cpu_set_t set;
    CPU_ZERO(&set);
    int n = sched_getaffinity(0, sizeof(set), &set) == 0 ? CPU_COUNT(&set) : 0;
    unsigned cpu = 9999;
    check(n >= 1 && n == (int)sysconf(_SC_NPROCESSORS_ONLN) && getcpu(&cpu, NULL) == 0 && CPU_ISSET(cpu, &set),
          "calls: CPUs: affinity, count, getcpu");
    struct sysinfo in;
    struct utsname u;
    check(sysinfo(&in) == 0 && in.totalram > 0 && in.uptime > 0 && uname(&u) == 0 && strcmp(u.sysname, "Linux") == 0 &&
              atoi(u.release) >= 4,
          "calls: sysinfo, uname");
    char r[300];
    check(getrandom(r, 256, 0) == 256 && memcmp(r, r + 128, 128) != 0, "calls: getrandom");
    char src[32] = "from here", dst[32] = "";
    struct iovec l = {dst, 32}, q = {src, 32};
    check(process_vm_readv(getpid(), &l, 1, &q, 1, 0) == 32 && strcmp(dst, src) == 0, "calls: process_vm_readv");
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = on_info;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGUSR2, &sa, NULL);
    union sigval v = {.sival_int = 4711};
    check(sigqueue(getpid(), SIGUSR2, v) == 0 && got_value == 4711, "calls: sigqueue carries a value");
    sigset_t bl;
    sigemptyset(&bl);
    sigaddset(&bl, SIGUSR2);
    sigprocmask(SIG_BLOCK, &bl, NULL);
    struct timespec no = {0, 20000000};
    siginfo_t si;
    int ok = sigtimedwait(&bl, &si, &no) < 0 && errno == EAGAIN && kill(getpid(), SIGUSR2) == 0 &&
             sigtimedwait(&bl, &si, &no) == SIGUSR2 && si.si_code == SI_USER;
    sigprocmask(SIG_UNBLOCK, &bl, NULL);
    check(ok, "calls: sigtimedwait");
    int ep = epoll_create1(0), pfd[2];
    ok = pipe2(pfd, O_NONBLOCK | O_CLOEXEC) == 0 && (fcntl(pfd[0], F_GETFD) & FD_CLOEXEC);
    struct epoll_event ev = {.events = EPOLLIN | EPOLLET, .data.fd = pfd[0]}, g[2];
    ok = ok && epoll_ctl(ep, EPOLL_CTL_ADD, pfd[0], &ev) == 0 && write(pfd[1], "a", 1) == 1 &&
         epoll_pwait(ep, g, 2, 1000, NULL) == 1 && epoll_wait(ep, g, 2, 0) == 0 && write(pfd[1], "b", 1) == 1 &&
         epoll_wait(ep, g, 2, 1000) == 1;
    check(ok, "calls: edge-triggered epoll");
    int nb = 0;
    check(ioctl(pfd[0], FIONREAD, &nb) == 0 && nb == 2, "calls: FIONREAD");
    /* An epoll set inside another one. */
    int outer = epoll_create1(0);
    struct epoll_event oe = {.events = EPOLLIN, .data.u32 = 5};
    ev.events = EPOLLIN;
    ok = epoll_ctl(ep, EPOLL_CTL_MOD, pfd[0], &ev) == 0 && epoll_ctl(outer, EPOLL_CTL_ADD, ep, &oe) == 0 &&
         epoll_wait(outer, g, 2, 2000) == 1 && g[0].data.u32 == 5;
    ok = ok && read(pfd[0], r, 10) == 2 && epoll_wait(outer, g, 2, 0) == 0;
    ok = ok && write(pfd[1], "c", 1) == 1 && epoll_wait(outer, g, 2, 2000) == 1;
    check(ok, "calls: an epoll set in an epoll set");
    close(outer);
    close(ep);
    close(pfd[0]);
    close(pfd[1]);

    /* The command line others see. */
    char want[300], path[64], have[300] = "";
    snprintf(path, sizeof(path), "/proc/%d/cmdline", (int)getpid());
    int fd = open(path, O_RDONLY);
    ssize_t k = read(fd, have, sizeof(have) - 1);
    close(fd);
    snprintf(want, sizeof(want), "%s", argv[0]);
    check(k > 0 && strcmp(have, want) == 0, "calls: /proc/PID/cmdline");
    setpgid(0, 0);
    check(getpgid(0) == getpgrp() && getsid(0) > 0, "calls: process groups");
    struct itimerval it = {{0, 0}, {0, 30000}}, was;
    sigaction(SIGALRM, &sa, NULL);
    ok = setitimer(ITIMER_REAL, &it, NULL) == 0 && pause() < 0 && errno == EINTR && getitimer(ITIMER_REAL, &was) == 0 &&
         was.it_value.tv_usec == 0;
    check(ok, "calls: setitimer");
    errno = 0;
    check(syscall(SYS_unshare, 0x40000000) < 0 && errno == EPERM, "calls: no network namespaces, and it says so");
    errno = 0;
    check(syscall(9999) < 0 && errno == ENOSYS, "calls: an unknown system call");
}

static void test_sys(void)
{
    char line[64] = "";
    FILE *f = fopen("/sys/devices/system/cpu/online", "r");
    int ok = f && fgets(line, sizeof(line), f) && line[0] == '0';
    if (f)
        fclose(f);
    check(ok, "calls: /sys/devices/system/cpu/online");
    DIR *d = opendir("/sys/class/net");
    int lo = 0;
    struct dirent *e;
    while (d && (e = readdir(d)) != NULL)
        lo |= strcmp(e->d_name, "lo") == 0;
    if (d)
        closedir(d);
    check(lo, "calls: /sys/class/net");
    char cwd[256] = "";
    int back = open(".", O_RDONLY | O_DIRECTORY);
    ok = chdir("/proc/self") == 0 && access("status", R_OK) == 0 && chdir("/sys/class") == 0 &&
         getcwd(cwd, sizeof(cwd)) && strcmp(cwd, "/sys/class") == 0 && chdir("..") == 0 && getcwd(cwd, sizeof(cwd)) &&
         strcmp(cwd, "/sys") == 0 && fchdir(back) == 0 && access("/sys/class/net", F_OK) == 0;
    close(back);
    check(ok, "calls: working directories in /proc and /sys");
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 1 && strcmp(argv[1], "limit") == 0) {
        struct rlimit r;
        return !(getrlimit(RLIMIT_NOFILE, &r) == 0 && r.rlim_cur == 64 && dup2(0, 64) < 0);
    }
    if (argc > 1 && strcmp(argv[1], "seven") == 0)
        return 7;
    if (argc > 2 && strcmp(argv[1], "print-env") == 0)
        return puts(getenv(argv[2]) ? getenv(argv[2]) : "(unset)") < 0;
    test_wait();
    test_limits(argv);
    test_files();
    test_robust();
    test_raw_thread();
    test_process(argv);
    test_sys();
    printf(failures ? "calls: %d FAILED\n" : "calls: all ok\n", failures);
    return failures != 0;
}
