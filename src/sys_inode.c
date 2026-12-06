/* Path-based metadata: stat, access, directories, links, permissions,
 * ownership, timestamps, file system information. */
#include "lx_sys.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h> /* renameat */
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

/* ---- stat -------------------------------------------------------------- */

static void stat_to_linux(const struct stat *s, struct lx_stat *o)
{
    memset(o, 0, sizeof(*o));
    uint32_t type = S_ISDIR(s->st_mode)  ? 0040000
                  : S_ISLNK(s->st_mode)  ? 0120000
                  : S_ISCHR(s->st_mode)  ? 0020000
                  : S_ISBLK(s->st_mode)  ? 0060000
                  : S_ISFIFO(s->st_mode) ? 0010000
#ifdef S_ISSOCK
                  : S_ISSOCK(s->st_mode) ? 0140000
#endif
                                         : 0100000;
    o->st_dev = (uint64_t)s->st_dev;
    o->st_ino = (uint64_t)s->st_ino;
    o->st_mode = type | ((uint32_t)s->st_mode & 07777);
    o->st_nlink = (uint32_t)s->st_nlink;
    o->st_uid = lx_owner_to_guest(s->st_uid);
    o->st_gid = lx_group_to_guest(s->st_gid);
    o->st_rdev = (uint64_t)s->st_rdev;
    o->st_size = (int64_t)s->st_size;
    o->st_blksize = s->st_blksize ? s->st_blksize : 4096;
    o->st_blocks = (int64_t)s->st_blocks;
    o->st_atime_sec = (int64_t)s->st_atim.tv_sec;
    o->st_atime_nsec = (uint64_t)s->st_atim.tv_nsec;
    o->st_mtime_sec = (int64_t)s->st_mtim.tv_sec;
    o->st_mtime_nsec = (uint64_t)s->st_mtim.tv_nsec;
    o->st_ctime_sec = (int64_t)s->st_ctim.tv_sec;
    o->st_ctime_nsec = (uint64_t)s->st_ctim.tv_nsec;
}

/* A namespace's descriptor (/proc/PID/ns/...) stats as nsfs's file. It is
 * one of procfs's unlinked files; anything else is not looked at further. */
static void ns_fix(int fd, int r, struct stat *s)
{
    char kind[24];
    uint64_t id;
    if (r == 0 && fd >= 0 && S_ISREG(s->st_mode) && s->st_nlink == 0 && s->st_size < 96)
        lx_procfs_ns_of(fd, kind, &id, s);
}

long lx_sys_newfstatat(long *a)
{
    struct stat s;
    const char *path = (const char *)a[1];
    int r;
    if (a[3] & ~(long)(LX_AT_SYMLINK_NOFOLLOW | LX_AT_EMPTY_PATH | 0x800 /* AT_NO_AUTOMOUNT */))
        return -LX_EINVAL;
    const char *link = (a[3] & LX_AT_EMPTY_PATH) && path && !path[0] ? lx_fd_oplink((int)a[0]) : NULL;
    if ((a[3] & LX_AT_EMPTY_PATH) && path && !path[0] && !link) {
        r = (int)a[0] == LX_AT_FDCWD ? stat(".", &s) : fstat((int)a[0], &s);
        ns_fix((int)a[0], r, &s);
    } else {
        struct lx_hpath hp;
        int nofollow = link || (a[3] & LX_AT_SYMLINK_NOFOLLOW) != 0;
        LX_RESOLVE(link ? LX_AT_FDCWD : a[0], link ? link : path, nofollow ? LX_PATH_NOFOLLOW : 0, hp);
        if (hp.proc) {
            long e = lx_procfs_stat(hp.guest, nofollow, &s);
            if (e)
                return e;
            stat_to_linux(&s, (struct lx_stat *)a[2]);
            return 0;
        }
        if (hp.missing)
            return -LX_ENOENT; /* (the walk just looked: path.c) */
        if (hp.st_valid)
            s = hp.st, r = 0;
        else
            r = fstatat(hp.dirfd, hp.path, &s, nofollow ? AT_SYMLINK_NOFOLLOW : 0);
    }
    if (r < 0)
        return lx_err(errno);
    stat_to_linux(&s, (struct lx_stat *)a[2]);
    return 0;
}

/* statx: the same information in its own layout. Birth times and file
 * attributes are not known, and the mask says so. */
struct lx_statx_time {
    int64_t sec;
    uint32_t nsec;
    int32_t pad;
};

struct lx_statx {
    uint32_t mask, blksize;
    uint64_t attributes;
    uint32_t nlink, uid, gid;
    uint16_t mode, pad0;
    uint64_t ino, size, blocks, attributes_mask;
    struct lx_statx_time atime, btime, ctime, mtime;
    uint32_t rdev_major, rdev_minor, dev_major, dev_minor;
    uint64_t spare[14];
};
_Static_assert(sizeof(struct lx_statx) == 256, "struct statx");
#define LX_STATX_BASIC_STATS 0x7ffu

static uint32_t dev_major(uint64_t d) { return (uint32_t)((d >> 8) & 0xfff) | ((uint32_t)(d >> 32) & ~0xfffu); }
static uint32_t dev_minor(uint64_t d) { return (uint32_t)(d & 0xff) | ((uint32_t)(d >> 12) & ~0xffu); }

long lx_sys_statx(long *a)
{
    if ((a[2] & ~(long)(LX_AT_SYMLINK_NOFOLLOW | LX_AT_EMPTY_PATH | LX_AT_NO_AUTOMOUNT | LX_AT_STATX_SYNC_TYPE)) ||
        (a[3] & 0x80000000L))
        return -LX_EINVAL;
    struct lx_stat s;
    static const char none[] = ""; /* Linux 6.11 takes a null path with AT_EMPTY_PATH */
    long path = a[1] ? a[1] : (a[2] & LX_AT_EMPTY_PATH) ? (long)none : 0;
    long b[6] = {a[0], path, (long)&s, a[2] & (LX_AT_SYMLINK_NOFOLLOW | LX_AT_EMPTY_PATH), 0, 0};
    long e = lx_sys_newfstatat(b);
    if (e)
        return e;
    struct lx_statx o;
    memset(&o, 0, sizeof(o));
    o.mask = LX_STATX_BASIC_STATS;
    o.blksize = (uint32_t)s.st_blksize;
    o.nlink = (uint32_t)s.st_nlink;
    o.uid = s.st_uid;
    o.gid = s.st_gid;
    o.mode = (uint16_t)s.st_mode;
    o.ino = s.st_ino;
    o.size = (uint64_t)s.st_size;
    o.blocks = (uint64_t)s.st_blocks;
    o.atime = (struct lx_statx_time){s.st_atime_sec, (uint32_t)s.st_atime_nsec, 0};
    o.ctime = (struct lx_statx_time){s.st_ctime_sec, (uint32_t)s.st_ctime_nsec, 0};
    o.mtime = (struct lx_statx_time){s.st_mtime_sec, (uint32_t)s.st_mtime_nsec, 0};
    o.rdev_major = dev_major(s.st_rdev);
    o.rdev_minor = dev_minor(s.st_rdev);
    o.dev_major = dev_major(s.st_dev);
    o.dev_minor = dev_minor(s.st_dev);
    *(struct lx_statx *)a[4] = o;
    return 0;
}

long lx_sys_fstat(long *a)
{
    struct stat s;
    if (fstat((int)a[0], &s) < 0)
        return lx_err(errno);
    ns_fix((int)a[0], 0, &s);
    stat_to_linux(&s, (struct lx_stat *)a[1]);
    return 0;
}

long lx_sys_stat(long *a)
{
    long b[6] = {LX_AT_FDCWD, a[0], a[1], 0, 0, 0};
    return lx_sys_newfstatat(b);
}

long lx_sys_lstat(long *a)
{
    long b[6] = {LX_AT_FDCWD, a[0], a[1], LX_AT_SYMLINK_NOFOLLOW, 0, 0};
    return lx_sys_newfstatat(b);
}


/* ---- access, directories, links ---------------------------------------- */

/* Under the identity view, a guest that has become another user (su to a
 * service account, LTP's setuid(nobody)) is checked as that user here: the
 * host would still answer for the QNX user, whose permissions it keeps.
 * 1: no objection (the host's check follows), or -EACCES. */
long lx_view_access(const struct stat *st, int mode, int effective)
{
    const struct lx_ident *v = &lx_proc.ident;
    uint32_t uid = effective ? v->euid : v->ruid, gid = effective ? v->egid : v->rgid;
    if (!v->view || !mode || uid == 0 || (uid == v->base_uid && gid == v->base_gid))
        return 1;
    uint32_t fu = lx_owner_to_guest(st->st_uid), fg = lx_group_to_guest(st->st_gid);
    int bits = fu == uid ? (st->st_mode >> 6) & 7 : fg == gid ? (st->st_mode >> 3) & 7 : st->st_mode & 7;
    return (mode & bits) == mode ? 1 : -LX_EACCES;
}

long lx_sys_faccessat2(long *a)
{
    int mode = (int)a[2];
    if (mode & ~7)
        return -LX_EINVAL;
    if (a[3] & ~(long)(LX_AT_EACCESS | LX_AT_SYMLINK_NOFOLLOW | LX_AT_EMPTY_PATH))
        return -LX_EINVAL;
    int nofollow = (a[3] & LX_AT_SYMLINK_NOFOLLOW) != 0, eaccess = (a[3] & LX_AT_EACCESS) != 0;
    const char *path = (const char *)a[1];
    struct stat st;
    if ((a[3] & LX_AT_EMPTY_PATH) && path && !path[0]) { /* the descriptor itself */
        if (((int)a[0] == LX_AT_FDCWD ? stat(".", &st) : fstat((int)a[0], &st)) < 0)
            return lx_err(errno);
        long v = lx_view_access(&st, mode, eaccess);
        return v < 0 ? v : 0;
    }
    struct lx_hpath hp;
    LX_RESOLVE(a[0], path, nofollow ? LX_PATH_NOFOLLOW : 0, hp);
    if (hp.proc) {
        long e = lx_procfs_stat(hp.guest, nofollow, &st);
        return e ? e : ((mode & 1) && !S_ISDIR(st.st_mode)) ? -LX_EACCES : 0;
    }
    if (hp.missing)
        return -LX_ENOENT;
    if (hp.st_valid)
        st = hp.st;
    else if (fstatat(hp.dirfd, hp.path, &st, nofollow ? AT_SYMLINK_NOFOLLOW : 0) < 0)
        return lx_err(errno);
    if (S_ISLNK(st.st_mode))
        return 0; /* the link itself (AT_SYMLINK_NOFOLLOW): links are rwx for all */
    long v = lx_view_access(&st, mode, eaccess);
    if (v < 0)
        return v;
    /* F_OK/R_OK/W_OK/X_OK are 0/4/2/1 on both systems. */
    if (faccessat(hp.dirfd, hp.path, mode, eaccess ? AT_EACCESS : 0) < 0)
        return lx_err(errno);
    /* As Linux: once permitted, writing to a file or directory of a
     * read-only mount is refused; a device or fifo there can still be
     * written. */
    if ((mode & 2) && hp.ro && (S_ISREG(st.st_mode) || S_ISDIR(st.st_mode)))
        return -LX_EROFS;
    return 0;
}

long lx_sys_faccessat(long *a)
{
    long b[6] = {a[0], a[1], a[2], 0, 0, 0};
    return lx_sys_faccessat2(b);
}

long lx_sys_access(long *a)
{
    long b[6] = {LX_AT_FDCWD, a[0], a[1], 0, 0, 0};
    return lx_sys_faccessat2(b);
}

long lx_sys_mkdirat(long *a)
{
    struct lx_hpath hp;
    LX_RESOLVE_W(a[0], a[1], LX_PATH_NOFOLLOW, hp);
    if (mkdirat(hp.dirfd, hp.path, (mode_t)a[2]) < 0) {
        int e = errno;
        if (e == ENOENT && strncmp(hp.guest, "/dev/", 5) == 0) { /* a device the runtime makes up */
            long b[6] = {LX_AT_FDCWD, (long)hp.guest, 0 /* F_OK */, 0, 0, 0};
            if (lx_dispatch(LX_NR_faccessat, b) == 0)
                return -LX_EEXIST;
        }
        return lx_err(e);
    }
    lx_view_own(hp.dirfd, hp.path, -1);
    return 0;
}

long lx_sys_mkdir(long *a)
{
    long b[6] = {LX_AT_FDCWD, a[0], a[1], 0, 0, 0};
    return lx_sys_mkdirat(b);
}

/* A sticky directory (S_ISVTX) lets only the owner of an entry, the
 * directory's owner or CAP_FOWNER remove or rename it; QNX does not check.
 * EPERM if the entry `hp` names is protected so from the caller. */
static long sticky_denied(const struct lx_hpath *hp)
{
    if (lx_proc.ident.view || lx_cap_has(3)) /* CAP_FOWNER */
        return 0;
    char dir[PATH_MAX];
    const char *slash = strrchr(hp->path, '/');
    if (!slash)
        strcpy(dir, ".");
    else
        snprintf(dir, sizeof(dir), "%.*s", slash == hp->path ? 1 : (int)(slash - hp->path), hp->path);
    struct stat d, f;
    if (fstatat(hp->dirfd, dir, &d, 0) < 0 || !(d.st_mode & S_ISVTX) ||
        fstatat(hp->dirfd, hp->path, &f, AT_SYMLINK_NOFOLLOW) < 0)
        return 0;
    uid_t me = lx_euid();
    return me == f.st_uid || me == d.st_uid ? 0 : -LX_EPERM;
}

long lx_sys_unlinkat(long *a)
{
    struct lx_hpath hp;
    if (a[2] & ~(long)LX_AT_REMOVEDIR)
        return -LX_EINVAL;
    if (a[2] & LX_AT_REMOVEDIR) {
        /* Linux's answers before any other: "." and ".." as the last
         * name, then a mount point (EBUSY, even in a read-only mount). */
        const char *g = (const char *)a[1];
        size_t n = g ? strnlen(g, PATH_MAX) : 0;
        while (n > 1 && g[n - 1] == '/')
            n--;
        size_t b = n;
        while (b > 0 && g[b - 1] != '/')
            b--;
        if (n - b == 1 && g[b] == '.')
            return -LX_EINVAL;
        if (n - b == 2 && g[b] == '.' && g[b + 1] == '.')
            return -LX_ENOTEMPTY;
        struct lx_hpath mp;
        if (g && lx_path_resolve((int)a[0], g, LX_PATH_NOFOLLOW, &mp) == 0 && lx_mount_at(mp.guest) >= 0)
            return -LX_EBUSY;
    }
    LX_RESOLVE_W(a[0], a[1], LX_PATH_NOFOLLOW, hp);
    long e = sticky_denied(&hp);
    if (e)
        return e;
    if (unlinkat(hp.dirfd, hp.path, (a[2] & LX_AT_REMOVEDIR) ? AT_REMOVEDIR : 0) < 0) {
        struct stat st;
        if (errno == EPERM && !(a[2] & LX_AT_REMOVEDIR) && fstatat(hp.dirfd, hp.path, &st, AT_SYMLINK_NOFOLLOW) == 0 &&
            S_ISDIR(st.st_mode))
            return -LX_EISDIR; /* unlink of a directory: Linux's answer */
        return lx_err(errno);
    }
    lx_path_changed(); /* after the change: path.c */
    return 0;
}

long lx_sys_unlink(long *a)
{
    long b[6] = {LX_AT_FDCWD, a[0], 0, 0, 0, 0};
    return lx_sys_unlinkat(b);
}

/* After a rename. Inside a root the working directory is kept as a path:
 * if it (or a directory above it) moved, it follows, as Linux's follows
 * the inode. */
static void renamed(const struct lx_hpath *from, const struct lx_hpath *to)
{
    size_t n = strlen(from->guest);
    if (lx_proc.root_len && n > 1 && strncmp(lx_proc.cwd, from->guest, n) == 0 &&
        (lx_proc.cwd[n] == '/' || !lx_proc.cwd[n])) {
        char moved[sizeof(lx_proc.cwd)];
        if ((size_t)snprintf(moved, sizeof(moved), "%s%s", to->guest, lx_proc.cwd + n) < sizeof(moved))
            memcpy(lx_proc.cwd, moved, strlen(moved) + 1);
    }
    lx_path_changed();
}

/* The guest mount a path is in (the longest mount point above it), or -1
 * for the root's. Links and renames do not cross mounts on Linux (EXDEV),
 * though here they may be one host file system. */
static int mount_of(const char *guest)
{
    int best = -1;
    size_t bl = 0;
    for (int k = 0; k < lx_mount_count(); k++) {
        const char *g = lx_mount_get(k)->guest;
        size_t n = strlen(g);
        if (n > 1 && n >= bl && strncmp(guest, g, n) == 0 && (guest[n] == '/' || !guest[n]))
            best = k, bl = n;
    }
    return best;
}

static int crosses(const struct lx_hpath *from, const struct lx_hpath *to)
{
    return lx_proc.root_len && mount_of(from->guest) != mount_of(to->guest);
}

long lx_sys_renameat(long *a)
{
    struct lx_hpath from, to;
    LX_RESOLVE_W(a[0], a[1], LX_PATH_NOFOLLOW, from);
    LX_RESOLVE_W(a[2], a[3], LX_PATH_NOFOLLOW, to);
    if (crosses(&from, &to))
        return -LX_EXDEV;
    if (renameat(from.dirfd, from.path, to.dirfd, to.path) < 0)
        return lx_err(errno);
    renamed(&from, &to);
    return 0;
}

long lx_sys_rename(long *a)
{
    long b[6] = {LX_AT_FDCWD, a[0], LX_AT_FDCWD, a[1], 0, 0};
    return lx_sys_renameat(b);
}

long lx_sys_readlinkat(long *a)
{
    const char *path = (const char *)a[1];
    char *out = (char *)a[2];
    size_t cap = (size_t)a[3];
    if ((long)a[3] <= 0)
        return -LX_EINVAL;
    struct lx_hpath hp;
    const char *link = path && !path[0] ? lx_fd_oplink((int)a[0]) : NULL;
    LX_RESOLVE(link ? LX_AT_FDCWD : a[0], link ? link : path, LX_PATH_NOFOLLOW, hp);
    if (hp.proc)
        return lx_procfs_readlink(hp.guest, out, cap);
    lx_lazy_ready(out, cap);
    LX_RET(readlinkat(hp.dirfd, hp.path, out, cap));
}

long lx_sys_readlink(long *a)
{
    long b[6] = {LX_AT_FDCWD, a[0], a[1], a[2], 0, 0};
    return lx_sys_readlinkat(b);
}

long lx_sys_umask(long *a) { return (long)umask((mode_t)a[0]); }

/* ---- links and nodes ----------------------------------------------------- */

long lx_sys_renameat2(long *a)
{
    struct lx_hpath from, to;
    LX_RESOLVE_W(a[0], a[1], LX_PATH_NOFOLLOW, from);
    LX_RESOLVE_W(a[2], a[3], LX_PATH_NOFOLLOW, to);
    if ((a[4] & ~(long)(LX_RENAME_NOREPLACE | 2)) || (a[4] & 3) == 3)
        return -LX_EINVAL; /* RENAME_WHITEOUT has no QNX equivalent; EXCHANGE excludes NOREPLACE */
    if (crosses(&from, &to))
        return -LX_EXDEV;
    struct stat s, t;
    if (a[4] & LX_RENAME_NOREPLACE) {
        if (fstatat(to.dirfd, to.path, &s, AT_SYMLINK_NOFOLLOW) == 0)
            return -LX_EEXIST;
    }
    if (a[4] & 2) { /* RENAME_EXCHANGE: through a third name, as QNX cannot swap at once */
        if (fstatat(from.dirfd, from.path, &s, AT_SYMLINK_NOFOLLOW) < 0 ||
            fstatat(to.dirfd, to.path, &t, AT_SYMLINK_NOFOLLOW) < 0)
            return lx_err(errno);
        char tmp[PATH_MAX];
        if ((size_t)snprintf(tmp, sizeof(tmp), "%s.qsl-swap-%d", to.path, (int)getpid()) >= sizeof(tmp))
            return -LX_ENAMETOOLONG;
        if (renameat(to.dirfd, to.path, to.dirfd, tmp) < 0)
            return lx_err(errno);
        if (renameat(from.dirfd, from.path, to.dirfd, to.path) < 0) {
            int e = errno;
            renameat(to.dirfd, tmp, to.dirfd, to.path);
            return lx_err(e);
        }
        if (renameat(to.dirfd, tmp, from.dirfd, from.path) < 0) {
            int e = errno;
            renameat(to.dirfd, to.path, from.dirfd, from.path);
            renameat(to.dirfd, tmp, to.dirfd, to.path);
            return lx_err(e);
        }
        lx_path_changed();
        return 0;
    }
    if (renameat(from.dirfd, from.path, to.dirfd, to.path) < 0)
        return lx_err(errno);
    renamed(&from, &to);
    return 0;
}

long lx_sys_symlinkat(long *a)
{
    /* The target is stored as written: absolute targets are guest paths,
     * and path.c resolves them inside the root when they are followed. */
    struct lx_hpath hp;
    LX_RESOLVE_W(a[1], a[2], LX_PATH_NOFOLLOW, hp);
    if (symlinkat((const char *)a[0], hp.dirfd, hp.path) < 0)
        return lx_err(errno);
    lx_view_own(hp.dirfd, hp.path, -1);
    return 0;
}

long lx_sys_symlink(long *a)
{
    long b[6] = {a[0], LX_AT_FDCWD, a[1], 0, 0, 0};
    return lx_sys_symlinkat(b);
}

long lx_sys_linkat(long *a)
{
    struct lx_hpath from, to;
    if (a[4] & ~(long)(LX_AT_SYMLINK_FOLLOW | LX_AT_EMPTY_PATH))
        return -LX_EINVAL;
    int follow = (a[4] & LX_AT_SYMLINK_FOLLOW) != 0;
    LX_RESOLVE(a[0], a[1], follow ? 0 : LX_PATH_NOFOLLOW, from);
    LX_RESOLVE_W(a[2], a[3], LX_PATH_NOFOLLOW, to);
    if (from.proc || crosses(&from, &to)) /* procfs is another file system */
        return -LX_EXDEV;
    LX_RET(linkat(from.dirfd, from.path, to.dirfd, to.path, 0));
}

long lx_sys_link(long *a)
{
    long b[6] = {LX_AT_FDCWD, a[0], LX_AT_FDCWD, a[1], 0, 0};
    return lx_sys_linkat(b);
}

long lx_sys_mknodat(long *a)
{
    struct lx_hpath hp;
    LX_RESOLVE_W(a[0], a[1], LX_PATH_NOFOLLOW, hp);
    mode_t mode = (mode_t)a[2] & 07777;
    switch (a[2] & 0170000) {
    case 0010000: /* S_IFIFO */
        if (mkfifoat(hp.dirfd, hp.path, mode) < 0)
            return lx_err(errno);
        lx_view_own(hp.dirfd, hp.path, -1);
        return 0;
    case 0:
    case 0100000: { /* S_IFREG */
        int fd = openat(hp.dirfd, hp.path, O_WRONLY | O_CREAT | O_EXCL, mode);
        if (fd < 0)
            return lx_err(errno);
        lx_view_own(hp.dirfd, hp.path, fd);
        close(fd);
        return 0;
    }
    case 0140000: { /* S_IFSOCK: anyone may make one; a socket bound there leaves it */
        struct sockaddr_un un;
        memset(&un, 0, sizeof(un));
        un.sun_family = AF_UNIX;
        if ((hp.path[0] != '/' && hp.dirfd != AT_FDCWD) || strlen(hp.path) >= sizeof(un.sun_path))
            return -LX_EPERM; /* (a name a socket address cannot hold) */
        strcpy(un.sun_path, hp.path);
        int s = socket(AF_UNIX, SOCK_STREAM, 0);
        if (s < 0)
            return lx_err(errno);
        mode_t old = umask(0);
        umask(old | (0777 & ~mode)); /* the mode asked for, less the umask */
        int r = bind(s, (struct sockaddr *)&un, sizeof(un));
        int e = errno;
        umask(old);
        close(s);
        if (r < 0)
            return lx_err(e);
        lx_view_own(hp.dirfd, hp.path, -1);
        return 0;
    }
    case 0020000: /* S_IFCHR */
    case 0060000: /* S_IFBLK */
        return -LX_EPERM; /* device nodes: the guest's /dev is QNX's */
    default:
        return -LX_EINVAL;
    }
}

/* ---- permissions and ownership ------------------------------------------- */

#define CAP_FSETID 4

/* Whether the caller is in a file's group (host gid): its effective group
 * or a supplementary one, as the guest sees them. */
static int in_group(gid_t g)
{
    if (lx_proc.ident.view)
        return lx_group_to_guest(g) == lx_proc.ident.egid;
    if (g == getegid())
        return 1;
    gid_t v[64];
    int n = getgroups(64, v);
    for (int i = 0; i < n; i++)
        if (v[i] == g)
            return 1;
    return 0;
}

/* Linux's chmod drops S_ISGID when the caller is not in the file's group
 * and lacks CAP_FSETID; QNX keeps it. */
static mode_t chmod_mode(const struct stat *st, mode_t m)
{
    if ((m & S_ISGID) && !lx_cap_has(CAP_FSETID) && !in_group(st->st_gid))
        m &= ~(mode_t)S_ISGID;
    return m;
}

/* A descriptor's file on a read-only mount (fchmod, fchown: EROFS first,
 * as Linux checks the mount before the permissions). */
static int fd_on_ro_mount(int fd)
{
    const char *g = lx_fd_path(fd);
    struct lx_hpath hp;
    return g && lx_path_resolve(LX_AT_FDCWD, g, LX_PATH_NOFOLLOW, &hp) == 0 && hp.ro;
}

long lx_sys_fchmodat(long *a)
{
    struct lx_hpath hp;
    LX_RESOLVE_W(a[0], a[1], 0, hp);
    mode_t m = (mode_t)a[2] & 07777;
    struct stat st;
    if (fstatat(hp.dirfd, hp.path, &st, 0) == 0)
        m = chmod_mode(&st, m);
    LX_RET(fchmodat(hp.dirfd, hp.path, m, 0));
}

/* fchmodat with flags: no link of ours has permissions of its own. */
long lx_sys_fchmodat2(long *a)
{
    const char *path = (const char *)a[1];
    if (a[3] & ~(long)(LX_AT_SYMLINK_NOFOLLOW | LX_AT_EMPTY_PATH))
        return -LX_EINVAL;
    if ((a[3] & LX_AT_EMPTY_PATH) && path && !path[0] && (int)a[0] != LX_AT_FDCWD) {
        long b[6] = {a[0], a[2], 0, 0, 0, 0};
        return lx_sys_fchmod(b);
    }
    if (a[3] & LX_AT_SYMLINK_NOFOLLOW) {
        struct lx_hpath hp;
        struct stat st;
        LX_RESOLVE_W(a[0], path, LX_PATH_NOFOLLOW, hp);
        if (fstatat(hp.dirfd, hp.path, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISLNK(st.st_mode))
            return -LX_EOPNOTSUPP;
    }
    return lx_sys_fchmodat(a);
}

/* The host path behind a guest descriptor, for calls QNX refuses on some
 * descriptors (fchmod on a directory gives ENOSYS): 0, or -1. */
static int fd_host_path(int fd, char *out, size_t cap)
{
    const char *g = lx_fd_path(fd);
    struct lx_hpath hp;
    if (!g || lx_path_resolve(LX_AT_FDCWD, g, LX_PATH_NOFOLLOW, &hp) || hp.dirfd != AT_FDCWD)
        return -1;
    return snprintf(out, cap, "%s", hp.path) < (int)cap ? 0 : -1;
}

long lx_sys_fchmod(long *a)
{
    int fd = (int)a[0];
    mode_t m = (mode_t)a[1] & 07777;
    struct stat st;
    if (fstat(fd, &st) == 0)
        m = chmod_mode(&st, m);
    if (fd_on_ro_mount(fd))
        return -LX_EROFS;
    if (fchmod(fd, m) == 0)
        return 0;
    char path[PATH_MAX];
    if (errno == ENOSYS && fd_host_path(fd, path, sizeof(path)) == 0)
        LX_RET(chmod(path, m));
    return lx_err(errno);
}

long lx_sys_chmod(long *a)
{
    long b[6] = {LX_AT_FDCWD, a[0], a[1], 0, 0, 0};
    return lx_sys_fchmodat(b);
}

/* With an identity view the guest believes it may chown (it is "root"),
 * so a refusal from QNX is not reported, as under fakeroot. */
static long chown_result(int r)
{
    if (r == 0)
        return 0;
    if (errno == EPERM && lx_proc.ident.view)
        return 0;
    return lx_err(errno);
}

/* As Linux does on chown of anything but a directory: drop set-user-ID,
 * and set-group-ID where it means that (with group execute). */
static void chown_drop_ids(int dirfd, const char *path, int fd, int nofollow)
{
    struct stat st;
    int r = path ? fstatat(dirfd, path, &st, nofollow ? AT_SYMLINK_NOFOLLOW : 0) : fstat(fd, &st);
    if (r < 0 || S_ISDIR(st.st_mode) || S_ISLNK(st.st_mode))
        return;
    mode_t m = st.st_mode & 07777, n = m & ~(mode_t)S_ISUID;
    if ((m & (S_ISGID | S_IXGRP)) == (S_ISGID | S_IXGRP))
        n &= ~(mode_t)S_ISGID;
    if (n != m && (path ? fchmodat(dirfd, path, n, 0) : fchmod(fd, n)) < 0)
        LXLOG(1, "chown: could not drop set-id bits: %s", strerror(errno));
}

static uid_t owner_arg(long v) { return (uint32_t)v == 0xffffffffu ? (uid_t)-1 : lx_uid_to_host((uint32_t)v); }
static gid_t group_arg(long v) { return (uint32_t)v == 0xffffffffu ? (gid_t)-1 : lx_gid_to_host((uint32_t)v); }

#define CAP_CHOWN 0

/* Linux's rule for chown without CAP_CHOWN: only the owner, who may not
 * give the file away and may change its group only to one of its own.
 * Checked here because QNX answers otherwise (EACCES, or ENOENT for a
 * device). Under the identity view the guest is let believe it may, as
 * under fakeroot (chown_result). */
static int chown_permitted(const struct stat *st, uid_t u, gid_t g)
{
    if (lx_proc.ident.view || lx_cap_has(CAP_CHOWN))
        return 1;
    if (st->st_uid != lx_euid() || (u != (uid_t)-1 && u != st->st_uid))
        return 0;
    return g == (gid_t)-1 || g == st->st_gid || in_group(g);
}

long lx_sys_fchownat(long *a)
{
    uid_t u = owner_arg(a[2]);
    gid_t g = group_arg(a[3]);
    const char *path = (const char *)a[1];
    if (a[4] & ~(long)(LX_AT_SYMLINK_NOFOLLOW | LX_AT_EMPTY_PATH))
        return -LX_EINVAL;
    if ((a[4] & LX_AT_EMPTY_PATH) && path && !path[0]) {
        long b[6] = {a[0], a[2], a[3], 0, 0, 0};
        return lx_sys_fchown(b);
    }
    struct lx_hpath hp;
    int nofollow = (a[4] & LX_AT_SYMLINK_NOFOLLOW) != 0;
    LX_RESOLVE_W(a[0], path, nofollow ? LX_PATH_NOFOLLOW : 0, hp);
    struct stat st;
    int have = fstatat(hp.dirfd, hp.path, &st, nofollow ? AT_SYMLINK_NOFOLLOW : 0) == 0;
    if (have && !chown_permitted(&st, u, g))
        return -LX_EPERM;
    int hr = fchownat(hp.dirfd, hp.path, u, g, nofollow ? AT_SYMLINK_NOFOLLOW : 0);
    /* QNX answers EACCES to a chown it does not permit; Linux EPERM, and
     * EACCES only when the path cannot be searched (then stat fails too). */
    if (hr < 0 && errno == EACCES && have)
        errno = EPERM;
    long r = chown_result(hr);
    if (r == 0)
        chown_drop_ids(hp.dirfd, hp.path, -1, nofollow);
    return r;
}

long lx_sys_fchown(long *a)
{
    int fd = (int)a[0];
    if (fd_on_ro_mount(fd))
        return -LX_EROFS;
    struct stat st;
    if (fstat(fd, &st) == 0 && !chown_permitted(&st, owner_arg(a[1]), group_arg(a[2])))
        return -LX_EPERM;
    int r = fchown(fd, owner_arg(a[1]), group_arg(a[2]));
    char path[PATH_MAX];
    if (r < 0 && errno == ENOSYS && fd_host_path(fd, path, sizeof(path)) == 0)
        r = chown(path, owner_arg(a[1]), group_arg(a[2]));
    if (r < 0 && errno == EACCES)
        errno = EPERM; /* no path to search: what QNX refuses, Linux calls EPERM */
    long e = chown_result(r);
    if (e == 0)
        chown_drop_ids(AT_FDCWD, NULL, fd, 0);
    return e;
}

long lx_sys_chown(long *a)
{
    long b[6] = {LX_AT_FDCWD, a[0], a[1], a[2], 0, 0};
    return lx_sys_fchownat(b);
}

long lx_sys_lchown(long *a)
{
    long b[6] = {LX_AT_FDCWD, a[0], a[1], a[2], LX_AT_SYMLINK_NOFOLLOW, 0};
    return lx_sys_fchownat(b);
}

/* ---- timestamps ------------------------------------------------------------ */

static void times_to_host(const struct lx_timespec *in, struct timespec out[2])
{
    for (int i = 0; i < 2; i++) {
        out[i].tv_sec = (time_t)in[i].tv_sec;
        if (in[i].tv_nsec == LX_UTIME_NOW)
            out[i].tv_nsec = UTIME_NOW;
        else if (in[i].tv_nsec == LX_UTIME_OMIT)
            out[i].tv_nsec = UTIME_OMIT;
        else
            out[i].tv_nsec = (long)in[i].tv_nsec;
    }
}

long lx_sys_utimensat(long *a)
{
    struct timespec ts[2], *tp = NULL;
    if (a[2]) {
        times_to_host((const struct lx_timespec *)a[2], ts);
        tp = ts;
    }
    if (!a[1] && (int)a[0] == LX_AT_FDCWD) /* no name, no descriptor: Linux reads the name (EFAULT) */
        return -LX_EFAULT;
    if (!a[1]) /* futimens */
        LX_RET(futimens((int)a[0], tp));
    struct lx_hpath hp;
    int nofollow = (a[3] & LX_AT_SYMLINK_NOFOLLOW) != 0;
    LX_RESOLVE_W(a[0], a[1], nofollow ? LX_PATH_NOFOLLOW : 0, hp);
    LX_RET(utimensat(hp.dirfd, hp.path, tp, nofollow ? AT_SYMLINK_NOFOLLOW : 0));
}

/* ---- sizes and file systems -------------------------------------------------- */

long lx_sys_truncate(long *a)
{
    struct lx_hpath hp;
    LX_RESOLVE_W(LX_AT_FDCWD, a[0], 0, hp);
    int fd = openat(hp.dirfd, hp.path, O_WRONLY | O_CLOEXEC);
    if (fd < 0)
        return lx_err(errno);
    long lim = a[1] >= 0 ? lx_fsize_check((uint64_t)a[1]) : 0;
    if (!lim)
        lim = lx_lease_break(fd, 1, 0); /* a truncation breaks leases (busy.c) */
    if (lim) {
        close(fd);
        return lim;
    }
    int r = ftruncate(fd, (off_t)a[1]);
    int e = errno;
    close(fd);
    return r < 0 ? lx_err(e) : 0;
}

static void statfs_to_linux(const struct statvfs *v, struct lx_statfs *o)
{
    memset(o, 0, sizeof(*o));
    o->f_type = LX_EXT4_SUPER_MAGIC; /* what Linux tools expect of a disk fs */
    o->f_bsize = (int64_t)v->f_bsize;
    o->f_frsize = (int64_t)(v->f_frsize ? v->f_frsize : v->f_bsize);
    o->f_blocks = (int64_t)v->f_blocks;
    o->f_bfree = (int64_t)v->f_bfree;
    o->f_bavail = (int64_t)v->f_bavail;
    o->f_files = (int64_t)v->f_files;
    o->f_ffree = (int64_t)v->f_ffree;
    o->f_namelen = (int64_t)v->f_namemax;
    if (v->f_flag & ST_RDONLY)
        o->f_flags |= LX_ST_RDONLY;
}

/* The generated trees, and directories of the host that are no file system
 * (QNX's /dev): an empty file system of the kind Linux has there. */
static long statfs_empty(uint32_t magic, struct lx_statfs *o)
{
    memset(o, 0, sizeof(*o));
    o->f_type = magic;
    o->f_bsize = o->f_frsize = 4096;
    o->f_namelen = 255;
    return 0;
}

long lx_sys_statfs(long *a)
{
    struct lx_hpath hp;
    LX_RESOLVE(LX_AT_FDCWD, a[0], 0, hp);
    struct lx_statfs *o = (struct lx_statfs *)a[1];
    if (hp.proc)
        return statfs_empty(strncmp(hp.guest, "/sys", 4) == 0 ? LX_SYSFS_MAGIC : LX_PROC_SUPER_MAGIC, o);
    int fd = openat(hp.dirfd, hp.path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return lx_err(errno);
    struct statvfs v;
    int r = fstatvfs(fd, &v);
    int e = errno;
    close(fd);
    if (r < 0)
        return e == ENOSYS ? statfs_empty(LX_TMPFS_MAGIC, o) : lx_err(e);
    statfs_to_linux(&v, o);
    return 0;
}

long lx_sys_fstatfs(long *a)
{
    struct statvfs v;
    const char *g = lx_fd_path((int)a[0]);
    if (g && lx_procfs_path(g))
        return statfs_empty(strncmp(g, "/sys", 4) == 0 ? LX_SYSFS_MAGIC : LX_PROC_SUPER_MAGIC,
                            (struct lx_statfs *)a[1]);
    if (fstatvfs((int)a[0], &v) < 0)
        return errno == ENOSYS ? statfs_empty(LX_TMPFS_MAGIC, (struct lx_statfs *)a[1]) : lx_err(errno);
    statfs_to_linux(&v, (struct lx_statfs *)a[1]);
    return 0;
}

/* Extended attributes: QNX has none. Files simply carry no attributes
 * (what cp -a, tar and ls probe for); setting one is unsupported. */
#define XATTR_GET(n) long lx_sys_##n(long *a) { (void)a; return -LX_ENODATA; }
#define XATTR_LIST(n) long lx_sys_##n(long *a) { (void)a; return 0; }
#define XATTR_SET(n) long lx_sys_##n(long *a) { (void)a; return -LX_EOPNOTSUPP; }
XATTR_GET(getxattr) XATTR_GET(lgetxattr) XATTR_GET(fgetxattr)
XATTR_LIST(listxattr) XATTR_LIST(llistxattr) XATTR_LIST(flistxattr)
XATTR_SET(setxattr) XATTR_SET(lsetxattr) XATTR_SET(fsetxattr)
XATTR_SET(removexattr) XATTR_SET(lremovexattr) XATTR_SET(fremovexattr)

/* name_to_handle_at and open_by_handle_at. QNX has no file handles: a
 * handle here holds the file's device, inode and guest path, which
 * open_by_handle_at opens again, ESTALE if that is another file now (so a
 * file moved since its handle was made is stale too). A file whose path
 * does not fit in a handle (128 bytes) cannot have one: EOPNOTSUPP, as
 * from a file system without handles. */
#define LX_MAX_HANDLE_SZ 128
#define FH_TYPE 0x51
#define CAP_DAC_READ_SEARCH 2

struct lx_file_handle {
    uint32_t bytes;
    int32_t type;
    unsigned char h[];
};

struct fh {
    uint64_t ino, dev;
    char path[LX_MAX_HANDLE_SZ - 16];
};

long lx_sys_name_to_handle_at(long *a)
{
    long flags = a[4];
    if (flags & ~(long)(LX_AT_SYMLINK_FOLLOW | LX_AT_EMPTY_PATH | 0x200)) /* AT_HANDLE_FID */
        return -LX_EINVAL;
    struct lx_file_handle *uh = (struct lx_file_handle *)a[2];
    int dirfd = (int)a[0];
    const char *path = (const char *)a[1];
    if ((flags & LX_AT_EMPTY_PATH) && path && !path[0]) { /* the descriptor itself */
        path = dirfd == LX_AT_FDCWD ? lx_proc.cwd : lx_fd_path(dirfd);
        if (!path)
            return fcntl(dirfd, F_GETFD) < 0 ? -LX_EBADF : -LX_EOPNOTSUPP;
        dirfd = LX_AT_FDCWD;
    }
    struct lx_hpath hp;
    LX_RESOLVE(dirfd, path, (flags & LX_AT_SYMLINK_FOLLOW) ? 0 : LX_PATH_NOFOLLOW, hp);
    uint32_t have = uh->bytes; /* EFAULT here */
    if (have > LX_MAX_HANDLE_SZ)
        return -LX_EINVAL;
    struct stat st;
    if (hp.proc)
        return -LX_EOPNOTSUPP;
    if (fstatat(hp.dirfd, hp.path, &st, AT_SYMLINK_NOFOLLOW) < 0)
        return lx_err(errno);
    struct fh f;
    memset(&f, 0, sizeof(f));
    f.ino = (uint64_t)st.st_ino;
    f.dev = (uint64_t)st.st_dev;
    if (lx_proc.root_len) {
        if (strlen(hp.guest) >= sizeof(f.path))
            return -LX_EOPNOTSUPP;
        strcpy(f.path, hp.guest);
    } else {
        char *r = realpath(hp.path, NULL);
        int fits = r && strlen(r) < sizeof(f.path);
        if (fits)
            strcpy(f.path, r);
        free(r);
        if (!fits)
            return -LX_EOPNOTSUPP;
    }
    uint32_t need = (uint32_t)sizeof(f); /* one size for all, as a Linux file system's */
    *(int *)a[3] = 1; /* the mount id, written whatever the outcome (as Linux) */
    uh->type = FH_TYPE;
    if (have < need) {
        uh->bytes = need;
        return -LX_EOVERFLOW;
    }
    uh->bytes = need;
    memcpy(uh->h, &f, need);
    return 0;
}

long lx_sys_open_by_handle_at(long *a)
{
    if (!lx_cap_has(CAP_DAC_READ_SEARCH))
        return -LX_EPERM;
    int mfd = (int)a[0];
    if (mfd != LX_AT_FDCWD && (mfd < 0 || fcntl(mfd, F_GETFD) < 0))
        return -LX_EBADF;
    const struct lx_file_handle *uh = (const struct lx_file_handle *)a[1];
    uint32_t n = uh->bytes;
    if (n == 0 || n > LX_MAX_HANDLE_SZ)
        return -LX_EINVAL;
    struct fh f;
    memset(&f, 0, sizeof(f));
    memcpy(&f, uh->h, n < sizeof(f) ? n : sizeof(f));
    f.path[sizeof(f.path) - 1] = '\0';
    if (uh->type != FH_TYPE || n < 18 || f.path[0] != '/')
        return -LX_ESTALE;
    struct lx_hpath hp;
    struct stat st;
    if (lx_path_resolve(LX_AT_FDCWD, f.path, LX_PATH_NOFOLLOW, &hp) != 0 ||
        fstatat(hp.dirfd, hp.path, &st, AT_SYMLINK_NOFOLLOW) < 0 || (uint64_t)st.st_ino != f.ino ||
        (uint64_t)st.st_dev != f.dev)
        return -LX_ESTALE;
    struct stat mst; /* the mount named by the descriptor must hold the file */
    if (mfd != LX_AT_FDCWD && fstat(mfd, &mst) == 0 && (uint64_t)mst.st_dev != f.dev)
        return -LX_ESTALE;
    long flags = a[2];
    if (S_ISLNK(st.st_mode) && !(flags & LX_O_PATH))
        return -LX_ELOOP;
    long b[6] = {LX_AT_FDCWD, (long)f.path, flags | (S_ISLNK(st.st_mode) ? LX_O_NOFOLLOW : 0), 0, 0, 0};
    return lx_sys_openat(b);
}
