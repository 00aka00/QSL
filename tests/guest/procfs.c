/* Guest test for the Linux /proc view: files, links and listings that ps,
 * free, glibc and language runtimes read. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;

static void check(int ok, const char *what)
{
    printf("%s: %s\n", what, ok ? "ok" : "FAIL");
    if (!ok)
        failures++;
}

static char *slurp(const char *path)
{
    static char buf[65536];
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return NULL;
    ssize_t n = 0, r;
    while (n < (ssize_t)sizeof(buf) - 1 && (r = read(fd, buf + n, sizeof(buf) - 1 - (size_t)n)) > 0)
        n += r;
    close(fd);
    buf[n] = '\0';
    return buf;
}

static int dir_has(const char *dir, const char *name)
{
    DIR *d = opendir(dir);
    if (!d)
        return 0;
    struct dirent *e;
    int found = 0;
    while (!found && (e = readdir(d)) != NULL)
        found = strcmp(e->d_name, name) == 0;
    closedir(d);
    return found;
}

int main(int argc, char **argv)
{
    char want[64], *s;
    if (argc > 1 && strcmp(argv[1], "link-child") == 0) { /* run through a link: below */
        char e[256] = {0};
        s = slurp("/proc/self/comm");
        int ok = readlink("/proc/self/exe", e, sizeof(e) - 1) > 0 && strstr(e, "procfs") && s &&
                 strcmp(s, "plink\n") == 0;
        char b = ok ? 'y' : 'n', x;
        if (write(1, &b, 1) < 0 || read(0, &x, 1) < 0)
            return 1;
        return 0;
    }
    snprintf(want, sizeof(want), "%d (", getpid());
    s = slurp("/proc/self/stat");
    check(s && strncmp(s, want, strlen(want)) == 0, "procfs: /proc/self/stat");

    s = slurp("/proc/self/status");
    snprintf(want, sizeof(want), "\nPid:\t%d\n", getpid());
    check(s && strstr(s, want) && strstr(s, "\nUid:\t"), "procfs: /proc/self/status");

    s = slurp("/proc/self/cmdline");
    check(s && strcmp(s, argv[0]) == 0 && strcmp(s + strlen(s) + 1, "arg1") == 0,
          "procfs: /proc/self/cmdline");

    s = slurp("/proc/meminfo");
    check(s && strncmp(s, "MemTotal:", 9) == 0 && strstr(s, "MemAvailable:"), "procfs: /proc/meminfo");
    s = slurp("/proc/uptime");
    check(s && atof(s) > 0, "procfs: /proc/uptime");
    s = slurp("/proc/sys/kernel/osrelease");
    check(s && strncmp(s, "6.", 2) == 0, "procfs: /proc/sys/kernel/osrelease");

    char link[256] = {0};
    ssize_t n = readlink("/proc/self/exe", link, sizeof(link) - 1);
    check(n > 0 && strstr(link, "procfs"), "procfs: readlink /proc/self/exe");

    /* The process name: the program's, then what PR_SET_NAME sets. */
    char name[16] = {0};
    s = slurp("/proc/self/comm");
    check(s && strncmp(s, "procfs", 6) == 0 && prctl(PR_GET_NAME, name) == 0 &&
              strncmp(name, "procfs", 6) == 0,
          "procfs: comm is the program name");
    prctl(PR_SET_NAME, "worker-name");
    s = slurp("/proc/self/comm");
    check(prctl(PR_GET_NAME, name) == 0 && strcmp(name, "worker-name") == 0 && s &&
              strcmp(s, "worker-name\n") == 0,
          "procfs: PR_SET_NAME shows in comm");
    struct stat a, b;
    check(stat("/proc/self/exe", &a) == 0 && stat(link, &b) == 0 && a.st_ino == b.st_ino,
          "procfs: /proc/self/exe follows to the program");

    /* A program run through a symbolic link (as busybox's applets are): its
     * comm is the link's name, its exe the program, to itself and to
     * others. */
    char dir[] = "/tmp/plinkXXXXXX", lp[64];
    int to[2], from[2];
    if (mkdtemp(dir) && snprintf(lp, sizeof(lp), "%s/plink", dir) > 0 && symlink(link, lp) == 0 &&
        pipe(to) == 0 && pipe(from) == 0) {
        pid_t c = fork();
        if (c == 0) {
            dup2(to[0], 0);
            dup2(from[1], 1);
            execl(lp, "another-argv0", "link-child", (char *)NULL);
            _exit(99);
        }
        char r = 0, path[64], ex[256] = {0};
        if (read(from[0], &r, 1) < 0)
            r = 0;
        snprintf(path, sizeof(path), "/proc/%d/comm", (int)c);
        char *oc = slurp(path);
        snprintf(path, sizeof(path), "/proc/%d/exe", (int)c);
        ssize_t en = readlink(path, ex, sizeof(ex) - 1);
        if (write(to[1], "x", 1) < 0)
            r = 0;
        waitpid(c, NULL, 0);
        check(r == 'y', "procfs: run through a link, comm is the link's name and exe the program");
        check(oc && strcmp(oc, "plink\n") == 0 && en > 0 && strstr(ex, "procfs"),
              "procfs: and another process sees the same");
        close(to[0]), close(to[1]), close(from[0]), close(from[1]);
    }
    unlink(lp);
    rmdir(dir);

    int fd = open("/proc/self/status", O_RDONLY);
    snprintf(want, sizeof(want), "%d", fd);
    check(dir_has("/proc/self/fd", want) && dir_has("/proc/self/fd", "0"), "procfs: list /proc/self/fd");
    close(fd);
    snprintf(want, sizeof(want), "%d", getpid());
    check(dir_has("/proc", want) && dir_has("/proc", "self") && dir_has("/proc", "meminfo"),
          "procfs: list /proc");
    check(dir_has("/proc/sys/kernel", "osrelease"), "procfs: list /proc/sys/kernel");

    int p[2];
    char plink[64] = {0};
    check(pipe(p) == 0 && (snprintf(want, sizeof(want), "/proc/self/fd/%d", p[0]),
                           readlink(want, plink, sizeof(plink) - 1) > 0) &&
              strncmp(plink, "pipe:[", 6) == 0,
          "procfs: pipe link");

    /* /proc/self/maps lists this program's code, by its guest path, and a
     * new anonymous mapping. */
    char *anon = mmap(NULL, 3 * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    const char *base = strrchr(argv[0], '/') ? strrchr(argv[0], '/') + 1 : argv[0];
    s = slurp("/proc/self/maps");
    int covered = 0; /* a line whose range holds it (neighbours may merge) */
    for (const char *l = s; l && *l; l = strchr(l, '\n') ? strchr(l, '\n') + 1 : "") {
        unsigned long lo, hi;
        if (sscanf(l, "%lx-%lx", &lo, &hi) == 2 && lo <= (uintptr_t)anon && (uintptr_t)anon < hi)
            covered = 1;
    }
    /* (a static program is read into memory, not mapped: it has no name there) */
    int maps_ok = s && covered && strstr(s, "r-xp");
    if (!maps_ok)
        printf("procfs: maps (%p, %s):\n%.600s\n", (void *)anon, base, s ? s : "(none)");
    check(maps_ok, "procfs: /proc/self/maps");

    /* MADV_DONTNEED: private anonymous pages read back as zero; shared
     * ones keep what was written. */
    char *shared = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    memset(anon, 'x', 3 * 4096);
    memset(shared, 'y', 4096);
    int r1 = madvise(anon + 4096, 4096, MADV_DONTNEED);
    int r2 = madvise(shared, 4096, MADV_DONTNEED);
    check(r1 == 0 && r2 == 0 && anon[0] == 'x' && anon[4096] == 0 && anon[8191] == 0 &&
              anon[8192] == 'x' && shared[0] == 'y',
          "procfs: madvise DONTNEED");

    /* /proc/self/mem: reads and writes at an address; a read-only private
     * mapping takes a write (FOLL_FORCE, as a debugger's breakpoint) that
     * its file never sees; nothing mapped: EIO. */
    static volatile long cell = 0x1234;
    long got = 0, put = 0x5678;
    int mfd = open("/proc/self/mem", O_RDWR);
    int rd = mfd >= 0 && pread(mfd, &got, sizeof(got), (off_t)(uintptr_t)&cell) == sizeof(got) && got == 0x1234;
    int wr = mfd >= 0 && pwrite(mfd, &put, sizeof(put), (off_t)(uintptr_t)&cell) == sizeof(put) && cell == 0x5678;
    char path[] = "/tmp/qsl-mem-XXXXXX";
    int ffd = mkstemp(path);
    int forced = 0;
    if (ffd >= 0 && write(ffd, "original", 8) == 8) {
        char *ro = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, ffd, 0);
        char back[9] = {0};
        forced = ro != MAP_FAILED && lseek(mfd, (off_t)(uintptr_t)ro, SEEK_SET) >= 0 && write(mfd, "changed!", 8) == 8 &&
                 memcmp(ro, "changed!", 8) == 0 && pread(ffd, back, 8, 0) == 8 && strcmp(back, "original") == 0;
        if (ro != MAP_FAILED)
            munmap(ro, 4096);
    }
    if (ffd >= 0) {
        close(ffd);
        unlink(path);
    }
    char *hole = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    munmap(hole, 4096);
    int eio = mfd >= 0 && pread(mfd, &got, sizeof(got), (off_t)(uintptr_t)hole) < 0 && errno == EIO;
    if (mfd >= 0)
        close(mfd);
    int rofd = open("/proc/self/mem", O_RDONLY);
    int rdonly = rofd >= 0 && pwrite(rofd, &put, sizeof(put), (off_t)(uintptr_t)&cell) < 0 && errno == EBADF;
    if (rofd >= 0)
        close(rofd);
    if (!(rd && wr && forced && eio && rdonly))
        printf("procfs: mem read %d write %d forced %d eio %d rdonly %d\n", rd, wr, forced, eio, rdonly);
    check(rd && wr && forced && eio && rdonly, "procfs: /proc/self/mem");
    printf("procfs: %s\n", failures ? "FAILED" : "all ok");
    return failures ? 1 : 0;
}
