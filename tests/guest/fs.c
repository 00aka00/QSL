/* Guest test for files and directories on the host filesystem: listings
 * (getdents64), O_DIRECTORY, *at() calls relative to a directory
 * descriptor, rename, links. Works in a scratch directory under the
 * current one. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#define NFILES 300 /* enough names for several getdents64 calls */

static int failures;

static void check(int ok, const char *what)
{
    printf("%s: %s\n", what, ok ? "ok" : "FAIL");
    if (!ok)
        failures++;
}

/* Entries in an open directory, besides . and ..; sets *seen for f0..fN. */
static int count(DIR *d, char *seen)
{
    int n = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
            continue;
        n++;
        int i;
        if (seen && sscanf(e->d_name, "f%d", &i) == 1 && i >= 0 && i < NFILES)
            seen[i]++;
    }
    return n;
}

static void cleanup(const char *dir)
{
    char path[512];
    for (int i = 0; i < NFILES; i++) {
        snprintf(path, sizeof(path), "%s/f%d", dir, i);
        unlink(path);
    }
    snprintf(path, sizeof(path), "%s/sub/moved", dir);
    unlink(path);
    snprintf(path, sizeof(path), "%s/sub", dir);
    rmdir(path);
    snprintf(path, sizeof(path), "%s/link", dir);
    unlink(path);
    rmdir(dir);
}

static int put(const char *path, char c)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    int ok = fd >= 0 && write(fd, &c, 1) == 1;
    close(fd);
    return ok;
}

static char first(const char *path)
{
    char c = '?';
    int fd = open(path, O_RDONLY);
    if (fd < 0 || read(fd, &c, 1) != 1)
        c = '!';
    close(fd);
    return c;
}

/* A directory that becomes a symlink, or a link that gets another target,
 * is seen as what it now is by the very next call: when this process made
 * the change and when another did. (The runtime remembers what the
 * components of a path are; inside a guest root the links are absolute.) */
static void test_replaced(const char *dir)
{
    char cwd[256], a[400], b[400], old[400], l[400], af[420], lf[420], bf[420];
    if (!getcwd(cwd, sizeof(cwd)))
        strcpy(cwd, ".");
    snprintf(a, sizeof(a), "%s/%s/A", cwd, dir);
    snprintf(b, sizeof(b), "%s/%s/B", cwd, dir);
    snprintf(old, sizeof(old), "%s/%s/A.old", cwd, dir);
    snprintf(l, sizeof(l), "%s/%s/L", cwd, dir);
    snprintf(af, sizeof(af), "%s/f", a);
    snprintf(bf, sizeof(bf), "%s/f", b);
    snprintf(lf, sizeof(lf), "%s/f", l);
    int made = mkdir(a, 0755) == 0 && mkdir(b, 0755) == 0 && put(af, 'a') && put(bf, 'b') && symlink(a, l) == 0;
    char c1 = first(af), l1 = first(lf);

    pid_t child = fork(); /* another process swaps A for a link to B */
    if (child == 0)
        _exit(rename(a, old) == 0 && symlink(b, a) == 0 ? 0 : 1);
    int st = 0;
    waitpid(child, &st, 0);
    char c2 = first(af);

    int back = unlink(a) == 0 && rename(old, a) == 0; /* and this one swaps it back */
    char c3 = first(af);
    int turn = unlink(l) == 0 && symlink(b, l) == 0;
    char l2 = first(lf);
    if (!(made && c1 == 'a' && l1 == 'a' && st == 0 && c2 == 'b' && back && c3 == 'a' && turn && l2 == 'b'))
        printf("fs: replaced %d %c %c %d %c %d %c %d %c\n",made, c1, l1, st, c2, back, c3, turn, l2);
    check(made && c1 == 'a' && l1 == 'a' && st == 0 && c2 == 'b' && back && c3 == 'a' && turn && l2 == 'b',
          "fs: a replaced directory or link is seen at once");
    unlink(af);
    unlink(bf);
    unlink(l);
    rmdir(a);
    rmdir(b);
}

/* Open-file-description locks: each open() is its own owner, even in one
 * process; closing another descriptor of the file keeps them; other
 * processes see them. */
static void test_ofd(const char *dir)
{
    char name[512];
    snprintf(name, sizeof(name), "%s/ofd", dir);
    int a = open(name, O_RDWR | O_CREAT, 0600), b = open(name, O_RDWR), c = open(name, O_RDONLY);
    struct flock l = {.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 0, .l_len = 10};
    int ok = a >= 0 && b >= 0 && c >= 0 && fcntl(a, F_OFD_SETLK, &l) == 0;
    errno = 0;
    ok = ok && fcntl(b, F_OFD_SETLK, &l) < 0 && errno == EAGAIN;
    struct flock g = {.l_type = F_RDLCK, .l_whence = SEEK_SET, .l_start = 5, .l_len = 1};
    ok = ok && fcntl(b, F_OFD_GETLK, &g) == 0 && g.l_type == F_WRLCK && g.l_pid == -1 && g.l_start == 0 &&
         g.l_len == 10;
    check(ok, "fs: OFD locks: two open()s of one file exclude each other");

    close(c); /* a POSIX lock would go with it */
    pid_t pid = fork();
    if (pid == 0) {
        struct flock h = {.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 2, .l_len = 1};
        int x = open(name, O_RDWR);
        _exit(fcntl(x, F_GETLK, &h) == 0 && h.l_type == F_WRLCK ? 0 : 1);
    }
    int st = -1;
    waitpid(pid, &st, 0);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 0, "fs: OFD locks: kept over a close, seen by another process");

    l.l_type = F_UNLCK;
    ok = fcntl(a, F_OFD_SETLK, &l) == 0;
    l.l_type = F_WRLCK;
    ok = ok && fcntl(b, F_OFD_SETLK, &l) == 0;
    close(b);
    ok = ok && fcntl(a, F_OFD_SETLK, &l) == 0; /* b's went with its last descriptor */
    close(a);
    unlink(name);
    check(ok, "fs: OFD locks: unlocked, and released with the description");
}

int main(void)
{
    char dir[64];
    snprintf(dir, sizeof(dir), "fs-test.%d", getpid());
    check(mkdir(dir, 0755) == 0, "fs: mkdir");

    int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    check(dfd >= 0, "fs: open directory with O_DIRECTORY");
    int ok = 1;
    for (int i = 0; i < NFILES && ok; i++) {
        char name[16];
        snprintf(name, sizeof(name), "f%d", i);
        int fd = openat(dfd, name, O_WRONLY | O_CREAT | O_EXCL, 0644);
        ok = fd >= 0 && write(fd, name, strlen(name)) == (ssize_t)strlen(name);
        close(fd);
    }
    check(ok, "fs: openat relative to a directory descriptor");

    /* The whole listing, each name once, then again after rewinddir. */
    DIR *d = opendir(dir);
    char seen[NFILES] = {0};
    int n = d ? count(d, seen) : -1;
    ok = n == NFILES;
    for (int i = 0; i < NFILES; i++)
        ok = ok && seen[i] == 1;
    check(ok, "fs: readdir lists every entry once");
    if (d) {
        rewinddir(d);
        check(count(d, NULL) == NFILES, "fs: rewinddir");
        closedir(d);
    }

    /* fdopendir on the O_DIRECTORY descriptor (getdents64 on it). */
    int dup_fd = dup(dfd);
    d = fdopendir(dup_fd);
    check(d && count(d, NULL) == NFILES, "fs: fdopendir on an O_DIRECTORY descriptor");
    if (d)
        closedir(d);

    char path[128];
    snprintf(path, sizeof(path), "%s/f0", dir);
    errno = 0;
    int bad = open(path, O_RDONLY | O_DIRECTORY);
    check(bad < 0 && errno == ENOTDIR, "fs: O_DIRECTORY on a file is ENOTDIR");
    if (bad >= 0)
        close(bad);

    /* O_PATH: fstat and F_GETFL work, I/O is EBADF, and a dup keeps it. */
    int op = open(path, O_PATH | O_RDWR);
    struct stat ost;
    char ob[4];
    int od = op >= 0 ? dup(op) : -1;
    errno = 0;
    int rd = (int)read(od, ob, 1), rde = errno;
    check(op >= 0 && fstat(op, &ost) == 0 && S_ISREG(ost.st_mode) &&
              (fcntl(op, F_GETFL) & O_PATH) && write(op, "x", 1) < 0 && errno == EBADF &&
              rd < 0 && rde == EBADF,
          "fs: O_PATH descriptors refuse I/O");
    close(od);
    close(op);
    int plain = open(path, O_RDONLY); /* the slot's next owner is a normal fd */
    check(plain >= 0 && read(plain, ob, 0) == 0, "fs: O_PATH state ends at close");
    close(plain);

    /* rename into a subdirectory, fstatat, symlink and readlink. */
    check(mkdirat(dfd, "sub", 0755) == 0, "fs: mkdirat");
    check(renameat(dfd, "f1", dfd, "sub/moved") == 0 && faccessat(dfd, "f1", F_OK, 0) < 0,
          "fs: renameat");
    struct stat st;
    check(fstatat(dfd, "sub/moved", &st, 0) == 0 && S_ISREG(st.st_mode) && st.st_size == 2,
          "fs: fstatat");
    char target[32] = {0};
    check(symlinkat("sub/moved", dfd, "link") == 0 &&
              readlinkat(dfd, "link", target, sizeof(target) - 1) == 9 &&
              strcmp(target, "sub/moved") == 0,
          "fs: symlinkat and readlinkat");
    check(fstatat(dfd, "link", &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISLNK(st.st_mode),
          "fs: lstat of a symlink");
    /* A trailing slash follows a link, even where the link itself is asked for. */
    check(symlinkat("sub", dfd, "dlink") == 0 &&
              fstatat(dfd, "dlink/", &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISDIR(st.st_mode),
          "fs: a trailing slash follows a symlink");
    unlinkat(dfd, "dlink", 0);

    /* sendfile into a full pipe sends nothing and skips nothing. */
    int sf = openat(dfd, "f2", O_RDONLY), sp[2] = {-1, -1};
    char fill[4096];
    memset(fill, 'z', sizeof(fill));
    if (pipe(sp) == 0) {
        fcntl(sp[1], F_SETFL, O_NONBLOCK);
        while (write(sp[1], fill, sizeof(fill)) > 0)
            ;
        while (write(sp[1], fill, 1) == 1)
            ;
    }
    errno = 0;
    ssize_t sent = sendfile(sp[1], sf, NULL, 2);
    check(sent < 0 && errno == EAGAIN && lseek(sf, 0, SEEK_CUR) == 0,
          "fs: sendfile to a full pipe keeps the file offset");
    close(sf);
    close(sp[0]);
    close(sp[1]);

    /* pwritev and preadv at an offset leave the file position alone. */
    int vf = openat(dfd, "f3", O_RDWR);
    char p1[] = "ab", p2[] = "cde", g1[3] = {0}, g2[4] = {0};
    struct iovec wv[2] = {{p1, 2}, {p2, 3}}, rv[2] = {{g1, 2}, {g2, 3}};
    ssize_t vw = pwritev(vf, wv, 2, 4), vr = preadv(vf, rv, 2, 4);
    check(vw == 5 && vr == 5 && memcmp(g1, "ab", 2) == 0 && memcmp(g2, "cde", 3) == 0 &&
              lseek(vf, 0, SEEK_CUR) == 0,
          "fs: pwritev and preadv");
    close(vf);

    errno = 0;
    check(unlinkat(dfd, "sub", AT_REMOVEDIR) < 0 && errno == ENOTEMPTY,
          "fs: rmdir of a non-empty directory");

    check(fsync(dfd) == 0, "fs: fsync of a directory"); /* dpkg does this */

    /* The descriptor limit getrlimit reports is the one that holds: fill
     * the table and the next open, dup, pipe fail with EMFILE. */
    struct rlimit rl;
    getrlimit(RLIMIT_NOFILE, &rl);
    static int opened[8192];
    int highest = -1, nopen = 0;
    while (nopen < 8192) {
        int fd = open("/dev/null", O_RDONLY);
        if (fd < 0)
            break;
        highest = fd > highest ? fd : highest;
        opened[nopen++] = fd;
    }
    int full = errno == EMFILE, pfd[2];
    errno = 0;
    int dd = dup(0);
    int dup_e = errno;
    errno = 0;
    int p = pipe(pfd);
    printf("fs: limit %lu, highest fd %d\n", (unsigned long)rl.rlim_cur, highest);
    check(full && highest == (int)rl.rlim_cur - 1 && dd < 0 && dup_e == EMFILE && p < 0 && errno == EMFILE,
          "fs: EMFILE at the getrlimit limit");
    errno = 0;
    check(fcntl(0, F_DUPFD, (int)rl.rlim_cur) < 0 && errno == EINVAL, "fs: F_DUPFD past the limit");
    errno = 0;
    check(dup2(0, (int)rl.rlim_cur) < 0 && errno == EBADF, "fs: dup2 past the limit");
    while (nopen > 0)
        close(opened[--nopen]);

    test_replaced(dir);
    test_ofd(dir);

    close(dfd);
    cleanup(dir);
    check(access(dir, F_OK) < 0, "fs: cleanup");
    printf(failures ? "fs: %d FAILED\n" : "fs: all ok\n", failures);
    return failures != 0;
}
