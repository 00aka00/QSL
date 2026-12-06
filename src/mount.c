/* Mounts and namespaces: mount, umount2, pivot_root, unshare.
 *
 * There is no Linux kernel to mount anything, but most of what programs
 * mount is a directory somewhere else (a bind mount), an empty scratch
 * directory (tmpfs), or a kernel file system that the guest already has
 * in its place (proc, sysfs, devpts ...). path.c keeps a table of the
 * first two, which its resolution follows, and lists the third. So build
 * tools, chroot scripts, unshare and bubblewrap sandboxes get the file
 * tree they set up. Read-only mounts refuse writes with EROFS. A disk file
 * system (ext4 from a block device) cannot be mounted: ENODEV.
 *
 * Every process tree has its own table, inherited by what it starts: the
 * isolation that unshare(CLONE_NEWNS) asks for, without asking. The other
 * namespaces: a UTS namespace is what sethostname already gives
 * (sys_misc.c); a user namespace maps the guest's ids (uid_map, gid_map:
 * sys_proc.c), so `unshare -r` and rootless sandboxes see themselves as
 * root inside; a time namespace offsets the monotonic and boot clocks
 * (sys_misc.c); IPC and cgroup namespaces are accepted and change nothing.
 * PID and network namespaces cannot be made here: EPERM, as for a process
 * without the privilege, which programs are prepared for.
 */
#define _GNU_SOURCE
#include "lx_sys.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define MS_RDONLY 1ul
#define MS_REMOUNT 32ul
#define MS_BIND 4096ul
#define MS_MOVE 8192ul
#define MS_REC 16384ul
#define MS_UNBINDABLE (1ul << 17)
#define MS_PRIVATE (1ul << 18)
#define MS_SLAVE (1ul << 19)
#define MS_SHARED (1ul << 20)
#define MS_PROPAGATION (MS_UNBINDABLE | MS_PRIVATE | MS_SLAVE | MS_SHARED)

#define CAP_SYS_ADMIN 21

#define NS_NEWTIME 0x00000080ul
#define NS_NEWNS 0x00020000ul
#define NS_NEWCGROUP 0x02000000ul
#define NS_NEWUTS 0x04000000ul
#define NS_NEWIPC 0x08000000ul
#define NS_NEWUSER 0x10000000ul
#define NS_NEWPID 0x20000000ul
#define NS_NEWNET 0x40000000ul
#define NS_MAKE (NS_NEWNS | NS_NEWCGROUP | NS_NEWUTS | NS_NEWIPC | NS_NEWUSER | NS_NEWTIME)
#define NS_NOT (NS_NEWPID | NS_NEWNET)

/* Copy a string into a fixed field: 0, or -1 if it does not fit. */
static int put(char *dst, size_t cap, const char *src)
{
    size_t n = strlen(src);
    if (n >= cap)
        return -1;
    memcpy(dst, src, n + 1);
    return 0;
}
#define PUT(dst, src) put((dst), sizeof(dst), (src))

/* The kernel file systems the guest already has in their place. Others
 * (cgroup, debugfs, bpf, hugetlbfs ...) have nothing behind them here and
 * fail with ENODEV, as on a kernel built without them: a program that
 * mounted cgroup2 and then found no cgroup.controllers would be worse off
 * than one told at once. */
static const char *const virtual_fs[] = {"proc", "sysfs", "devtmpfs", "devpts", "mqueue"};

static int is_virtual(const char *t)
{
    for (size_t i = 0; t && i < sizeof(virtual_fs) / sizeof(virtual_fs[0]); i++)
        if (strcmp(t, virtual_fs[i]) == 0)
            return 1;
    return 0;
}

/* A mount option "name=value" from mount's data string. */
static int option(const char *data, const char *name, char *out, size_t cap)
{
    size_t n = strlen(name);
    for (const char *p = data; p && *p;) {
        const char *e = strchr(p, ',');
        size_t len = e ? (size_t)(e - p) : strlen(p);
        if (len > n && strncmp(p, name, n) == 0 && p[n] == '=') {
            snprintf(out, cap, "%.*s", (int)(len - n - 1), p + n + 1);
            return 1;
        }
        p = e ? e + 1 : NULL;
    }
    return 0;
}

static void remove_tree(const char *path)
{
    DIR *d = opendir(path);
    if (d) {
        struct dirent *e;
        while ((e = readdir(d))) {
            if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
                continue;
            char sub[PATH_MAX + 256];
            struct stat st;
            if ((size_t)snprintf(sub, sizeof(sub), "%s/%s", path, e->d_name) >= sizeof(sub))
                continue;
            if (lstat(sub, &st) == 0 && S_ISDIR(st.st_mode))
                remove_tree(sub);
            else
                unlink(sub);
        }
        closedir(d);
    }
    rmdir(path);
}

/* A new directory to stand for a tmpfs: in the distribution, under
 * .qsl-tmpfs. It goes when the tmpfs is unmounted. (Inside
 * lx_mount_begin/end.) */
static int tmpfs_dir(char *out, size_t cap)
{
    char base[PATH_MAX];
    if (strlen(lx_proc.root) + sizeof("/.qsl-tmpfs") > sizeof(base))
        return -1;
    strcpy(base, lx_proc.root);
    strcat(base, "/.qsl-tmpfs");
    /* searchable by every user, as a tmpfs is wherever it is mounted, but
     * not listable */
    if (mkdir(base, 0711) < 0 && errno == EEXIST)
        chmod(base, 0711);
    for (int tries = 0; tries < 1000; tries++) {
        if ((size_t)snprintf(out, cap, "%s/%u-%d", base, lx_mount_serial(), (int)getpid()) >= cap)
            return -1;
        if (mkdir(out, 01777) == 0) {
            chmod(out, 01777);
            return 0;
        }
        if (errno != EEXIST)
            return -1;
    }
    return -1;
}

/* The change itself, on the table between lx_mount_begin and _end. */
static long do_mount(const char *source, const struct lx_hpath *tp, const struct stat *tstp, const char *type,
                     unsigned long flags, const char *data)
{
    const struct lx_hpath t = *tp;
    const struct stat tst = *tstp;

    if (flags & MS_REMOUNT) {
        int i = lx_mount_at(t.guest);
        struct lx_mount *m = lx_mount_get(i);
        if (m) {
            m->ro = (flags & MS_RDONLY) != 0;
            m->flags = flags & ~MS_REMOUNT;
            return 0;
        }
        if (!(flags & MS_RDONLY) || t.proc)
            return 0;
        /* a directory made read-only in place */
        struct lx_mount n = {.kind = LX_MNT_HOST, .ro = 1, .flags = flags & ~MS_REMOUNT};
        if (PUT(n.guest, t.guest) < 0 || PUT(n.host, t.path) < 0)
            return -LX_ENAMETOOLONG;
        snprintf(n.fstype, sizeof(n.fstype), "none");
        PUT(n.source, t.guest);
        return lx_mount_add(&n) ? -LX_ENOMEM : 0;
    }

    if (flags & MS_MOVE) {
        struct lx_hpath s;
        LX_RESOLVE(LX_AT_FDCWD, source, 0, s);
        struct lx_mount *m = lx_mount_get(lx_mount_at(s.guest));
        if (!m)
            return -LX_EINVAL;
        if (PUT(m->guest, t.guest) < 0)
            return -LX_ENAMETOOLONG;
        return 0;
    }

    struct lx_mount n = {.flags = flags, .ro = (flags & MS_RDONLY) != 0};
    if (PUT(n.guest, t.guest) < 0)
        return -LX_ENAMETOOLONG;
    if (flags & MS_BIND) {
        struct lx_hpath s;
        LX_RESOLVE(LX_AT_FDCWD, source, 0, s);
        PUT(n.source, s.guest);
        snprintf(n.fstype, sizeof(n.fstype), "none");
        if (s.proc) {
            n.kind = LX_MNT_VIRT; /* the /proc view stays where it is */
        } else {
            struct stat sst;
            if (stat(s.path, &sst) < 0)
                return lx_err(errno);
            if (!t.proc && S_ISDIR(sst.st_mode) != S_ISDIR(tst.st_mode))
                return S_ISDIR(sst.st_mode) ? -LX_ENOTDIR : -LX_EISDIR;
            n.kind = LX_MNT_HOST;
            char *real = realpath(s.path, NULL);
            int bad = PUT(n.host, real ? real : s.path) < 0;
            free(real);
            if (bad)
                return -LX_ENAMETOOLONG;
        }
    } else if (type && (!strcmp(type, "tmpfs") || !strcmp(type, "ramfs"))) {
        if (tmpfs_dir(n.host, sizeof(n.host)) < 0)
            return -LX_ENOSPC;
        char mode[16];
        if (data && option(data, "mode", mode, sizeof(mode)))
            chmod(n.host, (mode_t)strtoul(mode, NULL, 8));
        char uid[16], gid[16];
        if (data && (option(data, "uid", uid, sizeof(uid)) | option(data, "gid", gid, sizeof(gid))))
            LXLOG(1, "mount: tmpfs uid=/gid= kept as the QNX user's");
        n.kind = LX_MNT_HOST;
        n.tmp = 1;
        PUT(n.fstype, type);
        PUT(n.source, source && source[0] ? source : type);
    } else if (is_virtual(type)) {
        n.kind = LX_MNT_VIRT;
        PUT(n.fstype, type);
        PUT(n.source, source && source[0] ? source : type);
    } else {
        LXLOG(1, "mount: file system type %s cannot be mounted here", type ? type : "(none)");
        return -LX_ENODEV;
    }
    if (lx_mount_add(&n)) {
        if (n.tmp)
            remove_tree(n.host);
        return -LX_ENOMEM;
    }
    return 0;
}

long lx_sys_mount(long *a)
{
    const char *source = (const char *)a[0], *target = (const char *)a[1], *type = (const char *)a[2];
    unsigned long flags = (unsigned long)a[3];
    const char *data = (const char *)a[4];
    if ((flags & 0xffff0000ul) == 0xc0ed0000ul) /* MS_MGC_VAL */
        flags &= 0xfffful;
    if (!lx_cap_has(CAP_SYS_ADMIN))
        return -LX_EPERM;
    if (!lx_proc.root_len) {
        LXLOG(1, "mount: only inside a distribution");
        return -LX_EPERM;
    }
    struct lx_hpath t;
    /* Not onto a descriptor's magic link (/proc/<pid>/fd/<n>): ENOENT. */
    if (lx_path_resolve(LX_AT_FDCWD, target, LX_PATH_NOFOLLOW, &t) == 0 && t.proc && strstr(t.guest, "/fd/"))
        return -LX_ENOENT;
    LX_RESOLVE(LX_AT_FDCWD, target, 0, t);
    struct stat tst;
    memset(&tst, 0, sizeof(tst));
    if (!t.proc && stat(t.path, &tst) < 0)
        return lx_err(errno);
    if ((flags & MS_PROPAGATION) && !(flags & (MS_BIND | MS_MOVE | MS_REMOUNT)))
        return 0; /* (propagation: there is nobody to propagate to) */
    lx_mount_begin();
    long r = do_mount(source, &t, &tst, type, flags, data);
    if (lx_mount_end(r == 0) < 0)
        r = -LX_ENOMEM;
    return r;
}

static long do_umount(const struct lx_hpath *tp, long flags);

long lx_sys_umount2(long *a)
{
    long flags = a[1];
    if (flags & ~15L) /* MNT_FORCE, MNT_DETACH, MNT_EXPIRE, UMOUNT_NOFOLLOW */
        return -LX_EINVAL;
    if (!lx_cap_has(CAP_SYS_ADMIN))
        return -LX_EPERM;
    struct lx_hpath t;
    LX_RESOLVE(LX_AT_FDCWD, a[0], (flags & 8) ? LX_PATH_NOFOLLOW : 0, t);
    lx_mount_begin();
    long r = do_umount(&t, flags);
    lx_mount_end(r == 0);
    return r;
}

static long do_umount(const struct lx_hpath *tp, long flags)
{
    const struct lx_hpath t = *tp;
    int i = lx_mount_at(t.guest);
    if (i < 0)
        return -LX_EINVAL;
    size_t n = strlen(t.guest);
    int below = 0;
    int count = lx_mount_count_now();
    for (int k = 0; k < count; k++) {
        const char *g = lx_mount_get(k)->guest;
        if (k != i && strncmp(g, t.guest, n) == 0 && (g[n] == '/' || (n == 1 && g[1])))
            below = 1;
    }
    if (below && !(flags & 2))
        return -LX_EBUSY;
    for (int k = count - 1; below && k >= 0; k--) { /* MNT_DETACH: the mounts below go too */
        const struct lx_mount *m = lx_mount_get(k);
        if (k != i && strncmp(m->guest, t.guest, n) == 0 && (m->guest[n] == '/' || (n == 1 && m->guest[1]))) {
            if (m->tmp)
                remove_tree(m->host);
            lx_mount_remove(k);
            if (k < i)
                i--;
        }
    }
    struct lx_mount *m = lx_mount_get(i);
    if (m->tmp)
        remove_tree(m->host);
    lx_mount_remove(i);
    return 0;
}

long lx_sys_pivot_root(long *a)
{
    if (!lx_cap_has(CAP_SYS_ADMIN))
        return -LX_EPERM;
    if (!lx_proc.root_len)
        return -LX_EINVAL;
    struct lx_hpath nr, po;
    LX_RESOLVE(LX_AT_FDCWD, a[0], 0, nr);
    LX_RESOLVE(LX_AT_FDCWD, a[1], 0, po);
    struct stat st;
    if (stat(nr.path, &st) < 0 || !S_ISDIR(st.st_mode) || stat(po.path, &st) < 0 || !S_ISDIR(st.st_mode))
        return -LX_ENOTDIR;
    size_t n = strlen(nr.guest);
    int top = n == 1;
    if (!top && (strncmp(po.guest, nr.guest, n) != 0 || (po.guest[n] && po.guest[n] != '/')))
        return -LX_EINVAL; /* put_old must be at or under new_root */
    if (top)
        return -LX_EBUSY; /* new_root is already the root */
    /* new_root must be a mount point: one on the root's file system is
     * EBUSY (Linux sees it as the root mount), one on another EINVAL. */
    int point = 0;
    size_t best = 0;
    const struct lx_mount *holder = NULL;
    for (int k = 0; k < lx_mount_count(); k++) {
        const struct lx_mount *m = lx_mount_get(k);
        size_t ml = strlen(m->guest);
        if (strcmp(m->guest, nr.guest) == 0)
            point = 1;
        else if (ml > best && strncmp(m->guest, nr.guest, ml) == 0 && (nr.guest[ml] == '/' || ml == 1))
            best = ml, holder = m;
    }
    if (!point)
        return !holder || strcmp(holder->guest, "/") == 0 ? -LX_EBUSY : -LX_EINVAL;
    char put_old[512];
    if (PUT(put_old, po.guest[n] ? po.guest + n : "/") < 0)
        return -LX_ENAMETOOLONG;
    char *host = realpath(nr.path, NULL);
    if (!host)
        return lx_err(errno);
    /* The old root at put_old, with the mounts that were outside new_root. */
    struct lx_mount old = {.kind = LX_MNT_HOST};
    if (PUT(old.guest, put_old) < 0 || PUT(old.host, lx_proc.root) < 0) {
        free(host);
        return -LX_ENAMETOOLONG;
    }
    snprintf(old.source, sizeof(old.source), "/");
    snprintf(old.fstype, sizeof(old.fstype), "none");
    int count = lx_mount_count();
    struct lx_mount *outside = calloc((size_t)count + 1, sizeof(*outside));
    int no = 0;
    for (int k = 0; outside && k < count; k++) {
        const struct lx_mount *m = lx_mount_get(k);
        if (strncmp(m->guest, nr.guest, n) == 0 && (m->guest[n] == '/' || !m->guest[n]))
            continue;
        outside[no] = *m;
        char g[1100];
        snprintf(g, sizeof(g), "%s%s", strcmp(put_old, "/") ? put_old : "", m->guest);
        if (PUT(outside[no].guest, g) == 0)
            no++;
    }
    lx_mount_reroot(nr.guest);
    lx_mount_begin();
    lx_mount_add(&old);
    for (int k = 0; k < no; k++)
        lx_mount_add(&outside[k]);
    lx_mount_end(1);
    free(outside);
    lx_path_init(host);
    lx_path_changed();
    free(host);
    return 0;
}

/* ---- namespaces ---------------------------------------------------------------- */

long lx_ns_check(unsigned long flags)
{
    if (flags & NS_NOT) {
        LXLOG(1, "namespaces %#lx cannot be made here", flags & NS_NOT);
        return -LX_EPERM;
    }
    if ((flags & NS_MAKE & ~NS_NEWUSER) && !(flags & NS_NEWUSER) && !lx_cap_has(CAP_SYS_ADMIN))
        return -LX_EPERM;
    return 0;
}

void lx_ns_enter(unsigned long flags)
{
    lx_ns_renew(flags & (NS_MAKE & ~NS_NEWTIME));
    if (flags & NS_NEWNS)
        lx_mount_private();
    if (flags & NS_NEWUSER)
        lx_userns_enter();
    if (flags & NS_NEWTIME)
        lx_timens_unshare();
}

long lx_sys_unshare(long *a)
{
    unsigned long flags = (unsigned long)a[0];
    const unsigned long known = NS_MAKE | NS_NOT | 0x200 | 0x400 | 0x40000 | 0x100 | 0x800 | 0x10000;
    if (flags & ~known)
        return -LX_EINVAL;
    long e = lx_ns_check(flags);
    if (e)
        return e;
    lx_ns_enter(flags);
    return 0;
}

/* setns: into a time namespace, which a descriptor of /proc/PID/ns/time
 * names (procfs.c writes it as "qsl-ns time ID MONO BOOT"). Of the other
 * kinds only the namespace the process is already in can be joined (a
 * no-op, as on Linux, but for a user namespace: EINVAL). */
long lx_sys_setns(long *a)
{
    char buf[128];
    ssize_t n = pread((int)a[0], buf, sizeof(buf) - 1, 0);
    if (n < 0)
        return errno == EBADF ? -LX_EBADF : -LX_EINVAL;
    buf[n] = 0;
    char kind[24];
    unsigned long long id;
    long long mono, boot;
    if (sscanf(buf, "qsl-ns time %llu %lld %lld", &id, &mono, &boot) == 3) {
        if (a[1] != 0 && a[1] != (long)NS_NEWTIME)
            return -LX_EINVAL;
        struct lx_timens ns = {id, mono, boot};
        return lx_timens_setns(&ns);
    }
    int k = sscanf(buf, "qsl-ns %23s %llu", kind, &id) == 2 ? lx_ns_kind(kind) : -1;
    if (k < 0)
        return -LX_EINVAL;
    if (a[1] != 0 && (unsigned long)a[1] != lx_ns_flag(k))
        return -LX_EINVAL;
    if (!lx_cap_has(CAP_SYS_ADMIN))
        return -LX_EPERM;
    if (id != lx_ns_id(k))
        return -LX_EPERM; /* another process's: there is nothing to join here */
    return k == LX_NS_USER ? -LX_EINVAL : 0;
}

/* ioctl on a namespace's descriptor (Linux's nsfs): its kind, the user
 * namespace that owns it, its parent, a user namespace's owner. What lies
 * outside the caller's user namespace is EPERM, as on Linux. */
#define NS_GET_USERNS 0xb701ul
#define NS_GET_PARENT 0xb702ul
#define NS_GET_NSTYPE 0xb703ul
#define NS_GET_OWNER_UID 0xb704ul

long lx_ns_ioctl(int fd, unsigned long req, long arg)
{
    char kind[24];
    uint64_t id;
    if ((req >> 8 & 0xff) != 0xb7 || !lx_procfs_ns_of(fd, kind, &id, NULL))
        return -LX_ENOTTY;
    int time = !strcmp(kind, "time");
    int k = time ? -1 : lx_ns_kind(kind);
    if (!time && k < 0)
        return -LX_ENOTTY;
    switch (req) {
    case NS_GET_NSTYPE:
        return time ? (long)NS_NEWTIME : (long)lx_ns_flag(k);
    case NS_GET_OWNER_UID:
        if (k != LX_NS_USER)
            return -LX_EINVAL;
        *(uint32_t *)arg = id == lx_ns_id(LX_NS_USER) && !lx_ns_initial(LX_NS_USER) ? lx_ns_user_owner() : 0;
        return 0;
    case NS_GET_PARENT:
        if (k != LX_NS_USER && k != LX_NS_PID)
            return -LX_EINVAL;
        return -LX_EPERM; /* the initial one has none; a new one's is outside */
    case NS_GET_USERNS: {
        if (k == LX_NS_USER)
            return -LX_EPERM;
        /* An initial namespace is owned by the initial user namespace, which
         * a process in a new one cannot reach; a new one by the caller's. */
        int mine = time ? 0 : id == lx_ns_id(k) && !lx_ns_initial(k);
        if (!mine && !lx_ns_initial(LX_NS_USER))
            return -LX_EPERM;
        int r = lx_procfs_ns_fd("user", lx_ns_id(LX_NS_USER), 1);
        return r;
    }
    default:
        return -LX_ENOTTY;
    }
}
