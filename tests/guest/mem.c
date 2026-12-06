/* Guest test for memory: mappings that are only paid for where they are
 * touched, protection changes on them, what the system calls do with
 * buffers nobody has touched yet, fork, deep stacks, mincore. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#define KIB ((size_t)1024)
#define MIB (1024 * KIB)
#define GIB (1024 * MIB)

static int failures;

static void check(int ok, const char *what)
{
    printf("%s: %s\n", what, ok ? "ok" : "FAIL");
    if (!ok)
        failures++;
}

static void *anon(size_t len, int prot)
{
    return mmap(NULL, len, prot, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
}

static int all(const char *p, size_t n, char c)
{
    for (size_t i = 0; i < n; i++)
        if (p[i] != c)
            return 0;
    return 1;
}

static sigjmp_buf jb;
static void *volatile fault_addr;
static void on_fault(int sig, siginfo_t *si, void *uc)
{
    (void)sig;
    (void)uc;
    fault_addr = si->si_addr;
    siglongjmp(jb, 1);
}

/* Does writing (or reading) *p fault, with p as the address reported? */
static int faults(volatile char *p, int wr)
{
    fault_addr = NULL;
    if (sigsetjmp(jb, 1))
        return fault_addr == (void *)p;
    if (wr)
        *p = 1;
    else
        (void)*p;
    return 0;
}

static void test_large(void)
{
    char *p = anon(2 * GIB, PROT_READ | PROT_WRITE);
    int ok = p != MAP_FAILED;
    for (size_t off = 0; ok && off < 2 * GIB; off += 128 * MIB) {
        ok = p[off] == 0 && p[off + 12345] == 0;
        p[off + 12345] = (char)(off / MIB + 1);
    }
    for (size_t off = 0; ok && off < 2 * GIB; off += 128 * MIB)
        ok = p[off + 12345] == (char)(off / MIB + 1) && p[off + 12344] == 0;
    check(ok, "mem: 2 GiB reserved, a little of it used");
    munmap(p, 2 * GIB);

    /* Touched in every order: up, down, at random. */
    size_t n = 4 * MIB;
    ok = 1;
    for (int way = 0; way < 3 && ok; way++) {
        p = anon(n, PROT_READ | PROT_WRITE);
        unsigned x = 12345;
        for (size_t i = 0; i < n / 4096; i++) {
            size_t k = way == 0 ? i : way == 1 ? n / 4096 - 1 - i : (x = x * 1103515245u + 12345u) % (n / 4096);
            p[k * 4096 + 7] = (char)(k + 1);
        }
        for (size_t k = 0; k < n / 4096 && way < 2; k++)
            ok = ok && p[k * 4096 + 7] == (char)(k + 1) && p[k * 4096 + 8] == 0;
        munmap(p, n);
    }
    check(ok, "mem: pages touched upwards, downwards and at random");
}

static void test_protect(void)
{
    size_t n = MIB, pg = (size_t)sysconf(_SC_PAGESIZE);
    char *p = anon(n, PROT_READ | PROT_WRITE);
    p[0] = 1;
    p[n - 1] = 2;
    int ok = mprotect(p + 256 * KIB, 256 * KIB, PROT_READ) == 0 && !faults(p + 300 * KIB, 0) &&
             faults(p + 300 * KIB, 1) && !faults(p + 255 * KIB, 1) && !faults(p + 512 * KIB, 1);
    check(ok, "mem: a read-only part of an untouched mapping");
    ok = mprotect(p + 256 * KIB, 256 * KIB, PROT_READ | PROT_WRITE) == 0 && !faults(p + 300 * KIB, 1) &&
         p[0] == 1 && p[n - 1] == 2;
    check(ok, "mem: and writable again");

    /* A guard page: exactly the one page. */
    char *g = p + 64 * pg;
    ok = mprotect(g, pg, PROT_NONE) == 0 && faults(g, 0) && faults(g + pg - 1, 1) && !faults(g - 1, 1) &&
         !faults(g + pg, 1);
    check(ok, "mem: a guard page faults, its neighbours do not");
    munmap(p, n);
    check(faults(p + 100, 0), "mem: unmapped memory faults");

    /* Reserve, then open up piece by piece: what an allocator's arena does. */
    p = anon(64 * MIB, PROT_NONE);
    ok = p != MAP_FAILED && faults(p, 0);
    for (size_t off = 0; ok && off < 4 * MIB; off += 132 * KIB) {
        ok = mprotect(p + off, 132 * KIB, PROT_READ | PROT_WRITE) == 0 && all(p + off, 4096, 0);
        memset(p + off, 'x', 132 * KIB);
    }
    ok = ok && faults(p + 8 * MIB, 1) && p[100] == 'x';
    check(ok, "mem: an arena grown by mprotect");
    munmap(p, 64 * MIB);

    /* Code generated into memory that was never touched. */
    static const uint32_t code[] = {0x52800540, 0xd65f03c0}; /* mov w0, #42; ret */
    p = anon(512 * KIB, PROT_READ | PROT_WRITE);
    memcpy(p + 256 * KIB, code, sizeof(code));
    ok = mprotect(p, 512 * KIB, PROT_READ | PROT_EXEC) == 0;
#ifdef __aarch64__
    __builtin___clear_cache(p + 256 * KIB, p + 256 * KIB + sizeof(code));
    ok = ok && ((int (*)(void))(void *)(p + 256 * KIB))() == 42;
#endif
    check(ok, "mem: generated code");
    munmap(p, 512 * KIB);
}

static void test_discard(void)
{
    size_t n = MIB;
    char *p = anon(n, PROT_READ | PROT_WRITE);
    memset(p, 'a', n);
    int ok = madvise(p + 64 * KIB, 512 * KIB, MADV_DONTNEED) == 0 && all(p + 64 * KIB, 512 * KIB, 0) &&
             all(p, 64 * KIB, 'a') && all(p + 576 * KIB, n - 576 * KIB, 'a');
    p[70 * KIB] = 'b';
    ok = ok && p[70 * KIB] == 'b' && madvise(p + 4096, 8192, MADV_DONTNEED) == 0 && all(p + 4096, 8192, 0) &&
         p[4095] == 'a' && p[4096 + 8192] == 'a';
    check(ok, "mem: MADV_DONTNEED leaves zero pages, and only there");

    /* mremap keeps what was touched, and the rest is still zero. */
    memset(p, 0, n);
    p[10] = 'q';
    char *q = mremap(p, n, 8 * MIB, MREMAP_MAYMOVE);
    ok = q != MAP_FAILED && q[10] == 'q' && q[n - 1] == 0 && q[8 * MIB - 1] == 0;
    if (ok)
        q[8 * MIB - 1] = 'z';
    char *s = ok ? mremap(q, 8 * MIB, 256 * KIB, 0) : MAP_FAILED;
    check(ok && s == q && s[10] == 'q' && faults(q + 4 * MIB, 0), "mem: mremap grows and shrinks");
    munmap(s, 256 * KIB);

    /* mincore: there for a mapping, ENOMEM without one. */
    unsigned char vec[16] = {0};
    p = anon(64 * KIB, PROT_READ | PROT_WRITE);
    memset(p, 1, 64 * KIB);
    ok = mincore(p, 64 * KIB, vec) == 0 && (vec[0] & 1) && (vec[15] & 1);
    munmap(p, 64 * KIB);
    errno = 0;
    check(ok && mincore(p, 64 * KIB, vec) < 0 && errno == ENOMEM, "mem: mincore");
}

/* System calls on buffers that were never touched. */
static void test_buffers(void)
{
    char name[] = "/tmp/mem-test-XXXXXX";
    int fd = mkstemp(name);
    if (fd < 0) {
        strcpy(name, "mem-test.tmp");
        fd = open(name, O_RDWR | O_CREAT | O_TRUNC, 0600);
    }
    size_t n = 3 * MIB;
    char *out = anon(n, PROT_READ | PROT_WRITE), *in = anon(n, PROT_READ | PROT_WRITE);
    int ok = fd >= 0 && write(fd, out, n) == (ssize_t)n; /* all zero */
    memset(out, 'w', n);
    ok = ok && pwrite(fd, out, n, 0) == (ssize_t)n;
    ok = ok && pread(fd, in, n, 0) == (ssize_t)n && all(in, n, 'w');
    check(ok, "mem: read and write with untouched buffers");
    struct stat *st = (struct stat *)(anon(MIB, PROT_READ | PROT_WRITE) + 300 * KIB);
    check(fstat(fd, st) == 0 && st->st_size == (off_t)n, "mem: a result in an untouched page");
    char *path = (char *)anon(MIB, PROT_READ | PROT_WRITE) + 100;
    errno = 0;
    check(open(path, O_RDONLY) < 0 && errno == ENOENT, "mem: an argument in an untouched page");

    int pfd[2];
    ok = pipe(pfd) == 0 && write(pfd[1], "hello", 5) == 5;
    char *b = anon(MIB, PROT_READ | PROT_WRITE);
    ok = ok && read(pfd[0], b + 70 * KIB, 100) == 5 && memcmp(b + 70 * KIB, "hello", 5) == 0;
    struct iovec iov[2] = {{b + 200 * KIB, 2}, {b + 400 * KIB, 100}};
    ok = ok && write(pfd[1], "world", 5) == 5 && readv(pfd[0], iov, 2) == 5 && b[200 * KIB] == 'w' &&
         memcmp(b + 400 * KIB, "rld", 3) == 0;
    check(ok, "mem: pipe into untouched buffers");
    errno = 0;
    char *ro = anon(MIB, PROT_NONE);
    ok = write(pfd[1], "x", 1) == 1 && read(pfd[0], ro, 1) < 0 && errno == EFAULT;
    check(ok, "mem: a buffer without access is EFAULT");
    close(pfd[0]);
    close(pfd[1]);
    close(fd);
    unlink(name);
}

static void test_fork(void)
{
    size_t n = 64 * MIB;
    char *p = anon(n, PROT_READ | PROT_WRITE);
    p[5] = 'p';
    p[20 * MIB] = 'q';
    pid_t pid = fork();
    if (pid == 0) {
        int ok = p[5] == 'p' && p[20 * MIB] == 'q' && p[40 * MIB] == 0;
        p[5] = 'c';
        p[50 * MIB] = 'c';
        _exit(ok && p[50 * MIB] == 'c' ? 0 : 1);
    }
    int st = -1;
    waitpid(pid, &st, 0);
    check(st == 0 && p[5] == 'p' && p[50 * MIB] == 0, "mem: fork copies what is there, and the rest is zero");
    munmap(p, n);
}

static int __attribute__((noinline)) deep(int n)
{
    volatile char frame[4096];
    frame[0] = (char)n;
    return n == 0 ? 0 : deep(n - 1) + (frame[0] == (char)n);
}

static void *deep_thread(void *arg)
{
    return (void *)(intptr_t)deep((int)(intptr_t)arg);
}

static void on_usr1(int s)
{
    (void)s;
    deep(20);
}

static char *shared;
static void *touch(void *arg)
{
    size_t id = (size_t)arg;
    for (size_t i = 0; i < 16 * MIB / 4096; i++)
        ((volatile char *)shared)[i * 4096 + id]++;
    return NULL;
}

static void test_threads(void)
{
    check(deep(1500) == 1500, "mem: 6 MiB deep in the main stack");
    pthread_t th;
    void *r = NULL;
    pthread_attr_t at;
    pthread_attr_init(&at);
    pthread_attr_setstacksize(&at, 64 * MIB);
    int ok = pthread_create(&th, &at, deep_thread, (void *)(intptr_t)14000) == 0 && pthread_join(th, &r) == 0 &&
             (intptr_t)r == 14000;
    check(ok, "mem: 56 MiB deep in a thread's stack");

    /* A handler on an alternate stack that nothing has touched. */
    stack_t ss = {.ss_sp = anon(MIB, PROT_READ | PROT_WRITE), .ss_size = MIB}, old;
    struct sigaction sa = {.sa_handler = on_usr1, .sa_flags = SA_ONSTACK}, was;
    ok = sigaltstack(&ss, &old) == 0 && sigaction(SIGUSR1, &sa, &was) == 0 && raise(SIGUSR1) == 0;
    ss.ss_flags = SS_DISABLE;
    sigaltstack(&ss, NULL);
    check(ok, "mem: a signal on an untouched alternate stack");
}

/* Four threads race for the first touch of the same pages. */
static void test_race(void)
{
    shared = anon(16 * MIB, PROT_READ | PROT_WRITE);
    pthread_t t[4];
    for (size_t i = 0; i < 4; i++)
        pthread_create(&t[i], NULL, touch, (void *)i);
    for (size_t i = 0; i < 4; i++)
        pthread_join(t[i], NULL);
    int ok = 1;
    for (size_t i = 0; i < 16 * MIB / 4096; i++)
        ok = ok && shared[i * 4096] == 1 && shared[i * 4096 + 1] == 1 && shared[i * 4096 + 2] == 1 &&
             shared[i * 4096 + 3] == 1;
    check(ok, "mem: first touch from four threads at once");
}

static void test_files(void)
{
    char name[] = "mem-map.tmp";
    int fd = open(name, O_RDWR | O_CREAT | O_TRUNC, 0600);
    char buf[10000];
    memset(buf, 'f', sizeof(buf));
    int ok = fd >= 0 && write(fd, buf, sizeof(buf)) == (ssize_t)sizeof(buf);
    char *p = mmap(NULL, sizeof(buf), PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
    ok = ok && p != MAP_FAILED && all(p, sizeof(buf), 'f') && p[sizeof(buf)] == 0;
    p[1] = 'x';
    char c = 0;
    ok = ok && pread(fd, &c, 1, 1) == 1 && c == 'f';
    check(ok, "mem: a private file mapping");
    char *q = mmap(NULL, sizeof(buf), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    ok = q != MAP_FAILED;
    if (ok) {
        q[2] = 'y';
        ok = pread(fd, &c, 1, 2) == 1 && c == 'y';
    }
    check(ok, "mem: a shared file mapping");

    /* A mapping and read/write show the same file, also past what was its
     * end when it was mapped. */
    munmap(q, sizeof(buf));
    int rfd = open(name, O_RDONLY);
    q = mmap(NULL, 256 * KIB, PROT_READ, MAP_SHARED, rfd, 0);
    ok = q != MAP_FAILED && q[2] == 'y' && pwrite(fd, "new", 3, 5000) == 3 && memcmp(q + 5000, "new", 3) == 0;
    check(ok, "mem: a write shows in a read-only mapping");
    ok = faults(q + 100 * KIB, 0) && pwrite(fd, "grown", 5, 100 * KIB) == 5 && memcmp(q + 100 * KIB, "grown", 5) == 0 &&
         q[50 * KIB] == 0 && faults(q + 200 * KIB, 0);
    check(ok, "mem: a mapping reaches what the file grew by");
    char *w = mmap(NULL, 32 * KIB, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0), b2[64];
    strcpy(w + 6000, "through the mapping");
    struct iovec v2[2] = {{b2, 10}, {b2 + 10, 10}};
    ok = pread(fd, b2, 20, 6000) == 20 && strcmp(b2, "through the mapping") == 0 && q[6000] == 't' &&
         preadv(rfd, v2, 2, 6000) == 20 && strcmp(b2, "through the mapping") == 0;
    ok = ok && lseek(fd, 6008, SEEK_SET) == 6008 && write(fd, "THE", 3) == 3 && memcmp(w + 6000, "through THE mapping", 19) == 0 &&
         memcmp(q + 6000, "through THE mapping", 19) == 0 && read(fd, b2, 4) == 4 && memcmp(b2, " map", 4) == 0;
    check(ok, "mem: a store in one mapping shows in reads and other mappings");
    pid_t pid = fork();
    if (pid == 0) {
        strcpy(w + 7000, "child");
        _exit(pwrite(fd, "CHILD", 5, 8000) == 5 ? 0 : 1);
    }
    int st = -1;
    waitpid(pid, &st, 0);
    ok = st == 0 && strcmp(w + 7000, "child") == 0 && memcmp(w + 8000, "CHILD", 5) == 0 &&
         pread(fd, b2, 5, 7000) == 5 && memcmp(b2, "child", 5) == 0;
    char *w2 = mremap(w, 32 * KIB, 64 * KIB, MREMAP_MAYMOVE);
    ok = ok && w2 != MAP_FAILED && strcmp(w2 + 7000, "child") == 0 && w2[60 * KIB] == 0;
    if (ok)
        w2[0] = 'R';
    check(ok && pread(fd, b2, 1, 0) == 1 && b2[0] == 'R', "mem: shared with a child, and after mremap");
    munmap(w2, 64 * KIB);
    munmap(q, 256 * KIB);
    munmap(p, sizeof(buf));
    ok = pread(fd, b2, 5, 7000) == 5 && memcmp(b2, "child", 5) == 0;
    check(ok, "mem: what was stored is in the file after munmap");
    close(rfd);

    /* Fixed, over part of a large anonymous mapping. */
    char *big = anon(MIB, PROT_READ | PROT_WRITE);
    char *m = mmap(big + 512 * KIB, 8192, PROT_READ, MAP_PRIVATE | MAP_FIXED, fd, 0);
    ok = m == big + 512 * KIB && m[1] == 'f' && big[511 * KIB] == 0 && big[600 * KIB] == 0;
    check(ok, "mem: a file mapped over part of an untouched mapping");
    errno = 0;
    ok = mmap(big, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0) == MAP_FAILED &&
         errno == EEXIST;
    check(ok, "mem: MAP_FIXED_NOREPLACE");
    close(fd);
    unlink(name);
}

/* Is addr in a mapping that /proc/self/maps shows with these permissions? */
static int shown(const void *addr, const char *perms)
{
    FILE *f = fopen("/proc/self/maps", "r");
    char line[512], pm[8];
    unsigned long a, b;
    int r = 0;
    while (f && fgets(line, sizeof(line), f))
        if (sscanf(line, "%lx-%lx %7s", &a, &b, pm) == 3 && (unsigned long)addr >= a && (unsigned long)addr < b)
            r = strncmp(pm, perms, strlen(perms)) == 0;
    if (f)
        fclose(f);
    return r;
}

static void test_maps(void)
{
    char *p = anon(8 * MIB, PROT_READ | PROT_WRITE), *q = anon(8 * MIB, PROT_NONE);
    int on_stack = 0;
    check(shown(p + 3 * MIB, "rw-p") && shown(q + MIB, "---p") && shown(&on_stack, "rw-p") &&
              shown((void *)(uintptr_t)test_maps, "r-xp"),
          "mem: /proc/self/maps");
    char *b0 = sbrk(0);
    int ok = sbrk(3 * (int)MIB) == b0 && all(b0, 3 * MIB, 0);
    memset(b0, 1, 3 * MIB);
    ok = ok && brk(b0) == 0 && sbrk((int)MIB) == b0 && b0[0] == 0;
    check(ok, "mem: the program break grows, shrinks, and is zero again");
}

/* MADV_WIPEONFORK, mincore of untouched memory, RLIMIT_FSIZE. */
static void test_limits(void)
{
    size_t n = 4 * MIB;
    char *p = anon(n, PROT_READ | PROT_WRITE);
    memset(p, 'w', 64 * KIB);
    unsigned char vec[4 * MIB / 4096];
    int ok = mincore(p, n, vec) == 0 && (vec[0] & 1) && !(vec[n / 4096 - 1] & 1);
    check(ok, "mem: mincore: touched pages resident, untouched not");
    ok = madvise(p, n, MADV_WIPEONFORK) == 0;
    pid_t pid = fork();
    if (pid == 0)
        _exit(p[0] == 0 && p[100] == 0 ? 0 : 1);
    int st = -1;
    waitpid(pid, &st, 0);
    check(ok && st == 0 && p[0] == 'w', "mem: MADV_WIPEONFORK: the child sees zero");
    munmap(p, n);

    pid = fork();
    if (pid == 0) {
        signal(SIGXFSZ, SIG_IGN);
        struct rlimit rl = {10000, 10000};
        char name[] = "/tmp/qsl-fsize-XXXXXX", b[8192] = {0};
        int fd = mkstemp(name);
        unlink(name);
        if (fd < 0 || setrlimit(RLIMIT_FSIZE, &rl) < 0)
            _exit(2);
        ssize_t a = write(fd, b, sizeof(b)), c = write(fd, b, sizeof(b));
        errno = 0;
        ssize_t d = write(fd, b, 1);
        _exit(a == 8192 && c == 10000 - 8192 && d == -1 && errno == EFBIG && ftruncate(fd, 20000) < 0 ? 0 : 1);
    }
    st = -1;
    waitpid(pid, &st, 0);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 0, "mem: RLIMIT_FSIZE cuts a write short, then EFBIG");

    /* cachestat: a file's pages count as cached; flags must be 0. */
    struct { uint64_t off, len; } range = {4096, 0};
    struct { uint64_t cache, dirty, writeback, evicted, recently; } cs;
    char name[] = "/tmp/qsl-cs-XXXXXX", b[3 * 4096];
    memset(b, 'c', sizeof(b));
    int fd = mkstemp(name);
    unlink(name);
    memset(&cs, 0xff, sizeof(cs));
    ok = fd >= 0 && write(fd, b, sizeof(b)) == (ssize_t)sizeof(b) && syscall(451, fd, &range, &cs, 0) == 0 &&
         cs.cache == 2 && cs.dirty == 0 && cs.evicted == 0 && syscall(451, fd, &range, &cs, 1) < 0 && errno == EINVAL &&
         syscall(451, -1, &range, &cs, 0) < 0 && errno == EBADF;
    if (fd >= 0)
        close(fd);
    check(ok, "mem: cachestat");
}

/* memfd seals: what each forbids, shared by dup, refused while mapped. */
static void test_seals(void)
{
    int fd = memfd_create("seals", MFD_ALLOW_SEALING), plain = memfd_create("plain", 0);
    int ok = fd >= 0 && ftruncate(fd, 8192) == 0 && fcntl(fd, F_GET_SEALS) == 0 &&
             fcntl(plain, F_GET_SEALS) == F_SEAL_SEAL && fcntl(plain, F_ADD_SEALS, F_SEAL_WRITE) < 0 &&
             errno == EPERM;
    check(ok, "mem: memfd: sealable only with MFD_ALLOW_SEALING");

    char *w = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    errno = 0;
    ok = w != MAP_FAILED && fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE) < 0 && errno == EBUSY &&
         fcntl(fd, F_ADD_SEALS, F_SEAL_SHRINK) == 0;
    munmap(w, 8192);
    check(ok, "mem: memfd: F_SEAL_WRITE refused while shared writable");

    int d = dup(fd);
    char b[16] = "x";
    ok = fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_GROW) == 0 &&
         fcntl(d, F_GET_SEALS) == (F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK) && write(d, b, 1) < 0 &&
         errno == EPERM && pwrite(fd, b, 1, 0) < 0 && errno == EPERM && ftruncate(fd, 4096) < 0 &&
         errno == EPERM && ftruncate(fd, 16384) < 0 && errno == EPERM && pread(fd, b, 4, 0) == 4 &&
         mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0) == MAP_FAILED && errno == EPERM;
    char *r = mmap(NULL, 8192, PROT_READ, MAP_SHARED, fd, 0);
    ok = ok && r != MAP_FAILED && mprotect(r, 8192, PROT_READ | PROT_WRITE) < 0;
    munmap(r, 8192);
    ok = ok && fcntl(d, F_ADD_SEALS, F_SEAL_SEAL) == 0 && fcntl(fd, F_ADD_SEALS, 0) < 0 && errno == EPERM;
    check(ok, "mem: memfd: seals forbid writes, resizes and writable mappings");
    close(d);
    close(fd);
    close(plain);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = on_fault;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGBUS, &sa, NULL);
    test_large();
    test_protect();
    test_discard();
    test_buffers();
    test_fork();
    test_threads();
    test_files();
    test_maps();
    test_limits();
    test_seals();
    if (argc > 1 && strcmp(argv[1], "race") == 0) /* too much for qemu-user 8 */
        test_race();
    printf(failures ? "mem: %d FAILED\n" : "mem: all ok\n", failures);
    return failures != 0;
}
