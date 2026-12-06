/* Descriptors and I/O: open, read/write, dup, fcntl, pipes, ioctl,
 * directory reading, the working directory, sendfile. Every guest path goes
 * through lx_path_resolve() (path.c). Metadata calls are in sys_inode.c. */
#define _GNU_SOURCE /* Linux host: pipe2, mkostemp, accept4 */
#include "lx_sys.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h> /* renameat */
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#if __has_include(<sys/sockio.h>)
#include <sys/sockio.h> /* SIOCATMARK on QNX */
#endif
#include <sys/mman.h>
#include <sys/uio.h>
#include <unistd.h>
#if LX_HOST_QNX
#include <sys/iomsg.h>
#else
#include <sys/syscall.h>
#endif

/* ---- flag and structure translation ------------------------------------ */

static const struct { long lx; int host; } oflag_map[] = {
    {LX_O_CREAT, O_CREAT},   {LX_O_EXCL, O_EXCL},     {LX_O_NOCTTY, O_NOCTTY},
    {LX_O_TRUNC, O_TRUNC},   {LX_O_APPEND, O_APPEND}, {LX_O_NONBLOCK, O_NONBLOCK},
    {LX_O_DSYNC, O_DSYNC},   {LX_O_CLOEXEC, O_CLOEXEC},
#ifdef O_DIRECTORY
    {LX_O_DIRECTORY, O_DIRECTORY},
#endif
#ifdef O_NOFOLLOW
    {LX_O_NOFOLLOW, O_NOFOLLOW},
#endif
};
#define N_OFLAGS (sizeof(oflag_map) / sizeof(oflag_map[0]))

int lx_oflags_to_host(long f)
{
    int h = (f & LX_O_ACCMODE) == LX_O_WRONLY ? O_WRONLY
          : (f & LX_O_ACCMODE) == LX_O_RDWR   ? O_RDWR
                                              : O_RDONLY;
    for (size_t i = 0; i < N_OFLAGS; i++)
        if (f & oflag_map[i].lx)
            h |= oflag_map[i].host;
    if ((f & LX_O_SYNC) == LX_O_SYNC)
        h |= O_SYNC;
    return h; /* O_LARGEFILE, O_NOATIME, O_DIRECT, O_PATH: no QNX meaning */
}

long lx_oflags_from_host(int h)
{
    long f = (h & O_ACCMODE) == O_WRONLY ? LX_O_WRONLY
           : (h & O_ACCMODE) == O_RDWR   ? LX_O_RDWR
                                         : LX_O_RDONLY;
    for (size_t i = 0; i < N_OFLAGS; i++)
        if (h & oflag_map[i].host)
            f |= oflag_map[i].lx;
    return f | LX_O_LARGEFILE;
}

/* ---- read / write ------------------------------------------------------ */

/* struct iovec has the same layout on Linux and QNX. Descriptors with an
 * emulated object (eventfd) read and write through it. Every call re-arms
 * edge-triggered epoll watches on the descriptor (LX_IO_DONE). */

/* A read or write of `len` bytes at buf (off -1: at the file position)
 * returned r: keep shared mappings of the file in step. */
static long io_done(int fd, const void *buf, size_t len, off_t off, long r, int wrote)
{
    if (r > 0 && lx_filemap_any(fd))
        lx_filemap_done(fd, &(struct iovec){.iov_base = (void *)(uintptr_t)buf, .iov_len = len}, 1, off, r, wrote);
    return r;
}

static long iov_done(int fd, const struct iovec *v, int n, off_t off, long r, int wrote)
{
    if (r > 0 && lx_filemap_any(fd))
        lx_filemap_done(fd, v, n, off, r, wrote);
    return r;
}

/* A failed read: QNX answers ENOSYS on a directory, Linux EISDIR. */
static long rd_err(int fd)
{
    int e = errno;
    struct stat st;
    if (e == ENOSYS && fstat(fd, &st) == 0 && S_ISDIR(st.st_mode))
        return -LX_EISDIR;
    return lx_err(e);
}

long lx_sys_read(long *a)
{
    int fd = (int)a[0];
    long r;
    struct lx_fdobj *o = lx_fd_special(fd) ? lx_fd_obj(fd) : NULL;
    if (o && o->ops->read) {
        r = o->ops->read(o, fd, (void *)a[1], (size_t)a[2]);
    } else {
        lx_lazy_ready((void *)a[1], (size_t)a[2]);
        r = read(fd, (void *)a[1], (size_t)a[2]);
        r = r < 0 ? rd_err(fd) : io_done(fd, (void *)a[1], (size_t)a[2], -1, r, 0);
    }
    if (o)
        lx_fdobj_put(o);
    LX_IO_DONE(fd);
    return r;
}

/* RLIMIT_FSIZE where the runtime applies it (sys_misc.c): of n bytes at
 * off (-1: the file position, or the end for O_APPEND), how many a write
 * may put in a regular file; or EFBIG, with SIGXFSZ, if none, as Linux. */
static long fsize_cut(int fd, off_t off, size_t n)
{
    uint64_t lim = lx_fsize_lim;
    struct stat st;
    if (lim == LX_RLIM_INFINITY || n == 0 || fstat(fd, &st) < 0 || !S_ISREG(st.st_mode))
        return n > LONG_MAX ? LONG_MAX : (long)n;
    if (off < 0) {
        int fl = fcntl(fd, F_GETFL);
        off = fl >= 0 && (fl & O_APPEND) ? st.st_size : lseek(fd, 0, SEEK_CUR);
    }
    if (off < 0 || (uint64_t)off >= lim) {
        lx_signal_raise(NULL, LX_SIGXFSZ, NULL);
        return -LX_EFBIG;
    }
    uint64_t room = lim - (uint64_t)off;
    return (long)(n < room ? n : room);
}

/* The same for a new length (truncate, fallocate). */
long lx_fsize_check(uint64_t len)
{
    if (lx_fsize_lim == LX_RLIM_INFINITY || len <= lx_fsize_lim)
        return 0;
    lx_signal_raise(NULL, LX_SIGXFSZ, NULL);
    return -LX_EFBIG;
}

/* iov cut to `room` bytes, in a copy the caller frees (NULL: ENOMEM), and
 * the copy's count in *k. (Not a thread-local array: the runtime's TLS
 * block must stay small, patch.c.) */
static struct iovec *iov_cut(const struct iovec *iov, int n, size_t room, int *k)
{
    struct iovec *out = malloc((n > 0 ? (size_t)n : 1) * sizeof(*out));
    *k = 0;
    if (!out)
        return NULL;
    for (int i = 0; i < n && room; i++, (*k)++) {
        out[*k] = iov[i];
        if (out[*k].iov_len > room)
            out[*k].iov_len = room;
        room -= out[*k].iov_len;
    }
    return out;
}

static size_t iov_total(const struct iovec *iov, int n)
{
    size_t t = 0;
    for (int i = 0; i < n; i++)
        t += iov[i].iov_len;
    return t;
}

long lx_sys_write(long *a)
{
    int fd = (int)a[0];
    long r;
    struct lx_fdobj *o = lx_fd_special(fd) ? lx_fd_obj(fd) : NULL;
    if (o && o->ops->write) {
        r = o->ops->write(o, fd, (const void *)a[1], (size_t)a[2]);
    } else if (LX_FD_RDONLY(fd)) {
        r = -LX_EBADF;
    } else if (lx_seals_on && (r = lx_seal_check_write(fd, -1, (size_t)a[2])) < 0) {
        /* r: EPERM */
    } else if ((r = fsize_cut(fd, -1, (size_t)a[2])) < 0) {
        /* r: EFBIG */
    } else {
        lx_lazy_ready((const void *)a[1], (size_t)a[2]);
        r = write(fd, (const void *)a[1], (size_t)r);
        /* A full AF_UNIX datagram socket: ENOBUFS on QNX's BSD stack, EAGAIN on Linux. */
        if (r < 0 && errno == ENOBUFS && (fcntl(fd, F_GETFL) & O_NONBLOCK))
            errno = EAGAIN;
        r = r < 0 ? lx_err(errno) : io_done(fd, (const void *)a[1], (size_t)a[2], -1, r, 1);
    }
    if (o)
        lx_fdobj_put(o);
    LX_IO_DONE(fd);
    return r;
}

#define LX_IOV_MAX 1024
#define IOV_COUNT(n) ((n) > 0 && (n) <= LX_IOV_MAX ? (size_t)(n) : 0)

/* No vectors: nothing to do (QNX says EINVAL), once the descriptor is good. */
static int no_vectors(long *a, long *r)
{
    if (a[2] != 0)
        return 0;
    *r = fcntl((int)a[0], F_GETFD) < 0 ? -LX_EBADF : 0;
    return 1;
}

long lx_sys_readv(long *a)
{
    long z;
    if (no_vectors(a, &z))
        return z;
    lx_lazy_ready_iov((const struct iovec *)a[1], IOV_COUNT(a[2]));
    long r = readv((int)a[0], (const struct iovec *)a[1], (int)a[2]);
    r = r < 0 ? rd_err((int)a[0]) : iov_done((int)a[0], (const struct iovec *)a[1], (int)a[2], -1, r, 0);
    LX_IO_DONE((int)a[0]);
    return r;
}

long lx_sys_writev(long *a)
{
    long z;
    if (no_vectors(a, &z))
        return z;
    lx_lazy_ready_iov((const struct iovec *)a[1], IOV_COUNT(a[2]));
    if (LX_FD_RDONLY((int)a[0]))
        return -LX_EBADF;
    if (lx_seals_on && IOV_COUNT(a[2])) {
        long e = lx_seal_check_write((int)a[0], -1, iov_total((const struct iovec *)a[1], (int)a[2]));
        if (e)
            return e;
    }
    if (lx_fsize_lim != LX_RLIM_INFINITY && IOV_COUNT(a[2])) {
        const struct iovec *iov = (const struct iovec *)a[1];
        size_t total = iov_total(iov, (int)a[2]);
        long room = fsize_cut((int)a[0], -1, total);
        if (room < 0)
            return room;
        if ((size_t)room < total) {
            int k;
            struct iovec *cut = iov_cut(iov, (int)a[2], (size_t)room, &k);
            if (!cut)
                return -LX_ENOMEM;
            long r = writev((int)a[0], cut, k);
            r = r < 0 ? lx_err(errno) : iov_done((int)a[0], cut, k, -1, r, 1);
            free(cut);
            LX_IO_DONE((int)a[0]);
            return r;
        }
    }
    long r = writev((int)a[0], (const struct iovec *)a[1], (int)a[2]);
    r = r < 0 ? lx_err(errno) : iov_done((int)a[0], (const struct iovec *)a[1], (int)a[2], -1, r, 1);
    LX_IO_DONE((int)a[0]);
    return r;
}

/* pread and pwrite of a /proc object that reads and writes at the file
 * position (pagemap, mem): there and back. 1 with the result in *r if fd
 * is one. */
static int at_pos(int fd, void *buf, size_t len, off_t off, int write, long *r)
{
    struct lx_fdobj *o = lx_fd_special(fd) ? lx_fd_obj(fd) : NULL;
    if (!o)
        return 0;
    int is = lx_procfs_positional(o) && (write ? o->ops->write != NULL : o->ops->read != NULL);
    if (is && off < 0) {
        *r = -LX_EINVAL;
    } else if (is && o->ops->seek) {
        long keep = o->ops->seek(o, 0, SEEK_CUR);
        o->ops->seek(o, (long)off, SEEK_SET);
        *r = write ? o->ops->write(o, fd, buf, len) : o->ops->read(o, fd, buf, len);
        o->ops->seek(o, keep, SEEK_SET);
    } else if (is) {
        off_t keep = lseek(fd, 0, SEEK_CUR);
        lseek(fd, off, SEEK_SET);
        *r = write ? o->ops->write(o, fd, buf, len) : o->ops->read(o, fd, buf, len);
        lseek(fd, keep, SEEK_SET);
    }
    lx_fdobj_put(o);
    return is;
}

long lx_sys_pread64(long *a)
{
    long z;
    if (at_pos((int)a[0], (void *)a[1], (size_t)a[2], (off_t)a[3], 0, &z))
        return z;
    lx_lazy_ready((void *)a[1], (size_t)a[2]);
    long r = pread((int)a[0], (void *)a[1], (size_t)a[2], (off_t)a[3]);
    return r < 0 ? rd_err((int)a[0]) : io_done((int)a[0], (void *)a[1], (size_t)a[2], (off_t)a[3], r, 0);
}

/* Does the descriptor append (O_APPEND)? Asked of the host once and kept in
 * bits 8 and 16 of lx_fd_opath, cleared by F_SETFL here (one made through
 * another descriptor of the same open file is not seen). */
#define FD_APPENDS 8
#define FD_APPEND_KNOWN 16
#define FD_SYNCS 128 /* not a pipe or socket: sync_fd */

static int fd_appends(int fd)
{
    if ((unsigned)fd >= LX_FD_TRACK) {
        int f = fcntl(fd, F_GETFL);
        return f >= 0 && (f & O_APPEND);
    }
    unsigned char b = lx_fd_opath[fd];
    if (!(b & FD_APPEND_KNOWN)) {
        int f = fcntl(fd, F_GETFL);
        if (f < 0)
            return 0;
        b = FD_APPEND_KNOWN | ((f & O_APPEND) ? FD_APPENDS : 0);
        __atomic_or_fetch(&lx_fd_opath[fd], b, __ATOMIC_RELAXED);
    }
    return (b & FD_APPENDS) != 0;
}

/* Linux's pwrite on an O_APPEND descriptor writes at the end whatever the
 * offset (QNX's writes at the offset). The end of a regular file, else the
 * offset as given. */
static off_t append_at(int fd, off_t off)
{
    struct stat st;
    if (off >= 0 && fd_appends(fd) && fstat(fd, &st) == 0 && S_ISREG(st.st_mode))
        return st.st_size;
    return off;
}

long lx_sys_pwrite64(long *a)
{
    long z;
    if (at_pos((int)a[0], (void *)a[1], (size_t)a[2], (off_t)a[3], 1, &z))
        return z;
    lx_lazy_ready((const void *)a[1], (size_t)a[2]);
    if (LX_FD_RDONLY((int)a[0]))
        return -LX_EBADF;
    if ((off_t)a[3] < 0)
        return -LX_EINVAL;
    a[3] = (long)append_at((int)a[0], (off_t)a[3]);
    if (lx_seals_on && (off_t)a[3] >= 0) {
        long e = lx_seal_check_write((int)a[0], (off_t)a[3], (size_t)a[2]);
        if (e)
            return e;
    }
    long n = (off_t)a[3] < 0 ? (long)a[2] : fsize_cut((int)a[0], (off_t)a[3], (size_t)a[2]);
    if (n < 0)
        return n;
    long r = pwrite((int)a[0], (const void *)a[1], (size_t)n, (off_t)a[3]);
    return r < 0 ? lx_err(errno) : io_done((int)a[0], (const void *)a[1], (size_t)a[2], (off_t)a[3], r, 1);
}

/* preadv, pwritev and their "2" forms with flags: each vector in turn at
 * the offset, which is what the calls promise for a regular file (QNX has
 * no call for the whole of it). Offset -1 means the file position: then
 * they are readv and writev. musl tries pwritev2 with RWF_NOAPPEND for
 * every pwrite (Linux's pwrite appends on an O_APPEND descriptor; QNX's
 * and POSIX's writes at the offset, so there the flag asks for nothing). */
#define LX_RWF_DSYNC 2
#define LX_RWF_SYNC 4
#define LX_RWF_NOAPPEND 0x20

static long vector_io(int fd, const struct iovec *iov, int n, off_t off, int writing, long flags);

static long vector_at(long *a, int writing, long flags, int v2)
{
    int fd = (int)a[0], n = (int)a[2];
    const struct iovec *iov = (const struct iovec *)a[1];
    off_t off = (off_t)a[3];
    if (flags & ~(long)(LX_RWF_DSYNC | LX_RWF_SYNC | LX_RWF_NOAPPEND))
        return -LX_EOPNOTSUPP;
    if (n < 0 || n > LX_IOV_MAX || (off < 0 && (off != -1 || !v2)))
        return -LX_EINVAL;
    size_t sum = 0;
    for (int i = 0; i < n; i++) { /* the lengths must add up to an ssize_t */
        if (iov[i].iov_len > (size_t)SSIZE_MAX - sum)
            return -LX_EINVAL;
        sum += iov[i].iov_len;
    }
    struct stat st;
    if (off != -1 && fstat(fd, &st) == 0 && (S_ISFIFO(st.st_mode) || S_ISSOCK(st.st_mode)))
        return -LX_ESPIPE;
    lx_lazy_ready_iov(iov, (size_t)n);
    if (writing && LX_FD_RDONLY(fd))
        return -LX_EBADF;
    if (writing && off >= 0 && !(flags & LX_RWF_NOAPPEND))
        off = append_at(fd, off);
    if (writing && lx_seals_on && n > 0) {
        long e = lx_seal_check_write(fd, off, sum);
        if (e)
            return e;
    }
    if (writing && lx_fsize_lim != LX_RLIM_INFINITY && n > 0 && off >= -1) {
        size_t total = iov_total(iov, n);
        long room = fsize_cut(fd, off, total);
        if (room < 0)
            return room;
        if ((size_t)room < total) {
            int k;
            struct iovec *cut = iov_cut(iov, n, (size_t)room, &k);
            if (!cut)
                return -LX_ENOMEM;
            long r = vector_io(fd, cut, k, off, writing, flags);
            free(cut);
            return r;
        }
    }
    return vector_io(fd, iov, n, off, writing, flags);
}

static long vector_io(int fd, const struct iovec *iov, int n, off_t off, int writing, long flags)
{
    long done = 0;
    if (off == -1) {
        done = writing ? writev(fd, iov, n) : readv(fd, iov, n);
        if (done < 0)
            return lx_err(errno);
    } else {
        if (off < 0)
            return -LX_EINVAL;
        for (int i = 0; i < n; i++) {
            size_t len = iov[i].iov_len;
            ssize_t r = writing ? pwrite(fd, iov[i].iov_base, len, off + done)
                                : pread(fd, iov[i].iov_base, len, off + done);
            if (r < 0) {
                if (done == 0)
                    return writing ? lx_err(errno) : rd_err(fd);
                break;
            }
            done += r;
            if ((size_t)r < len)
                break;
        }
    }
    iov_done(fd, iov, n, off, done, writing);
    if (writing && (flags & (LX_RWF_DSYNC | LX_RWF_SYNC)))
        fsync(fd);
    return done;
}

long lx_sys_preadv(long *a) { return vector_at(a, 0, 0, 0); }
long lx_sys_pwritev(long *a) { return vector_at(a, 1, 0, 0); }
long lx_sys_preadv2(long *a) { return vector_at(a, 0, a[5], 1); }
long lx_sys_pwritev2(long *a) { return vector_at(a, 1, a[5], 1); }
long lx_sys_lseek(long *a)
{
    int fd = (int)a[0];
    struct lx_fdobj *o = lx_fd_special(fd) ? lx_fd_obj(fd) : NULL;
    if (o && o->ops->rewind) { /* an emulated directory: rewinddir */
        if (a[1] == 0 && a[2] == SEEK_SET)
            o->ops->rewind(o);
        lx_fdobj_put(o);
        return a[1] == 0 && a[2] == SEEK_SET ? 0 : -LX_EINVAL;
    }
    if (o && o->ops->seek) {
        long r = o->ops->seek(o, a[1], (int)a[2]);
        lx_fdobj_put(o);
        return r;
    }
    if (o)
        lx_fdobj_put(o);
    LX_RET(lseek(fd, (off_t)a[1], (int)a[2]));
}
/* fsync and fdatasync. QNX refuses them on O_DIRECTORY descriptors
 * (EINVAL), which guest directories are, and dpkg syncs directories: sync
 * a plain descriptor for the same directory instead. */
static long sync_fd(int fd, int data)
{
    /* Pipes, FIFOs and sockets have nothing to sync: EINVAL on Linux (QNX
     * syncs a pipe without complaint). Once a descriptor is known to be
     * none of them it is not asked again (a database syncs at every
     * commit); the mark goes with the descriptor (fd.c). */
    struct stat st;
    int known = (unsigned)fd < LX_FD_TRACK && (lx_fd_opath[fd] & FD_SYNCS);
    if (!known && fstat(fd, &st) == 0) {
        if (S_ISFIFO(st.st_mode) || S_ISSOCK(st.st_mode))
            return -LX_EINVAL;
        if ((unsigned)fd < LX_FD_TRACK)
            __atomic_or_fetch(&lx_fd_opath[fd], FD_SYNCS, __ATOMIC_RELAXED);
    }
    int r = data ? fdatasync(fd) : fsync(fd);
#if LX_HOST_QNX
    if (r < 0 && errno == EINVAL) {
        int d = openat(fd, ".", O_RDONLY | O_CLOEXEC);
        if (d >= 0) {
            r = data ? fdatasync(d) : fsync(d);
            close(d);
        } else {
            errno = EINVAL;
        }
    }
#endif
    return r < 0 ? lx_err(errno) : 0;
}

long lx_sys_fsync(long *a) { return sync_fd((int)a[0], 0); }
/* ftruncate: Linux refuses with EINVAL what is not a regular file open for
 * writing; QNX answers ENOSYS (a socket) or EBADF (read-only). */
long lx_sys_ftruncate(long *a)
{
    int fd = (int)a[0];
    struct stat st;
    if (LX_FD_RDONLY(fd))
        return -LX_EINVAL; /* not open for writing */
    if (a[1] >= 0 && fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
        long e = lx_fsize_check((uint64_t)a[1]);
        if (e)
            return e;
    }
    if (lx_seals_on && a[1] >= 0) { /* a memfd: no regular file on QNX */
        long e = lx_seal_check_size(fd, (off_t)a[1]);
        if (e)
            return e;
    }
    if (ftruncate(fd, (off_t)a[1]) == 0)
        return 0;
    if ((errno == ENOSYS || errno == EBADF) && fcntl(fd, F_GETFD) >= 0)
        return -LX_EINVAL;
    return lx_err(errno);
}

/* ---- open / close / dup ------------------------------------------------ */

long lx_sys_openat(long *a)
{
    struct lx_hpath hp;
    long f = a[2];
    int nofollow = (f & LX_O_NOFOLLOW) || ((f & LX_O_CREAT) && (f & LX_O_EXCL));
    LX_RESOLVE(a[0], a[1], nofollow ? LX_PATH_NOFOLLOW : 0, hp);
    if (hp.proc)
        return lx_procfs_open(hp.guest, f);
    if (hp.missing && !(f & LX_O_CREAT))
        return -LX_ENOENT; /* (the walk just looked: path.c) */
#if LX_HOST_QNX
    /* QNX opens a FIFO with O_DIRECTORY (and blocks for a writer) before it
     * notices: check first, as Linux does. */
    struct stat st;
    if ((f & LX_O_DIRECTORY) &&
        fstatat(hp.dirfd, hp.path, &st, nofollow ? AT_SYMLINK_NOFOLLOW : 0) == 0 &&
        !S_ISDIR(st.st_mode))
        return -LX_ENOTDIR;
#endif
    if (f & LX_O_PATH) /* only these flags count; read-only underneath */
        f &= LX_O_PATH | LX_O_CLOEXEC | LX_O_DIRECTORY | LX_O_NOFOLLOW;
    struct stat ls; /* O_PATH|O_NOFOLLOW names the link itself */
    if ((f & LX_O_PATH) && nofollow && hp.guest[0] == '/' &&
        fstatat(hp.dirfd, hp.path, &ls, AT_SYMLINK_NOFOLLOW) == 0 && S_ISLNK(ls.st_mode)) {
        if (f & LX_O_DIRECTORY)
            return -LX_ENOTDIR;
        int lfd = open("/", O_RDONLY | O_DIRECTORY | ((f & LX_O_CLOEXEC) ? O_CLOEXEC : 0));
        if (lfd < 0)
            return lx_err(errno);
        if (lfd >= LX_FD_TRACK) {
            close(lfd);
            return -LX_ELOOP;
        }
        lx_fd_keep_path(lfd, hp.guest);
        lx_fd_opath[lfd] = 1 | LX_FD_LINK;
        return lfd;
    }
    if (hp.ro && ((f & LX_O_ACCMODE) != LX_O_RDONLY || (f & (LX_O_CREAT | LX_O_TRUNC)))) {
        struct stat rs; /* a read-only mount; creating what exists is opening it */
        if ((f & LX_O_ACCMODE) != LX_O_RDONLY || (f & LX_O_TRUNC) ||
            fstatat(hp.dirfd, hp.path, &rs, 0) < 0)
            return -LX_EROFS;
    }
    uint32_t fu, fg;
    struct stat fst; /* setfsuid/setfsgid: the mode bits for those ids */
    if (!(f & LX_O_PATH) && lx_fsid_differs(&fu, &fg) && fu != 0 &&
        fstatat(hp.dirfd, hp.path, &fst, nofollow ? AT_SYMLINK_NOFOLLOW : 0) == 0) {
        int acc = f & LX_O_ACCMODE, want = (acc != LX_O_WRONLY ? 4 : 0) |
                                         (acc != LX_O_RDONLY || (f & LX_O_TRUNC) ? 2 : 0);
        int bits = (uint32_t)fst.st_uid == fu   ? (int)(fst.st_mode >> 6)
                 : (uint32_t)fst.st_gid == fg ? (int)(fst.st_mode >> 3) : (int)fst.st_mode;
        if ((bits & want) != want)
            return -LX_EACCES;
    }
    struct stat old;
    int makes = (f & LX_O_CREAT) && lx_view_gives() && fstatat(hp.dirfd, hp.path, &old, 0) < 0;
    /* QNX drops the sticky bit of a file it creates (and keeps it only for
     * root's chmod): given back below. */
    int sticky = (f & LX_O_CREAT) && (a[3] & 01000) && fstatat(hp.dirfd, hp.path, &old, 0) < 0;
    /* Opened for writing: not a program that runs (ETXTBSY, busy.c), which
     * is known once it is open; so O_TRUNC waits until then. */
    int writes = !(f & LX_O_PATH) && (f & LX_O_ACCMODE) != LX_O_RDONLY;
    int trunc = writes && (f & LX_O_TRUNC) && !((f & LX_O_CREAT) && (f & LX_O_EXCL));
    int fd = strcmp(hp.guest, "/dev/ptmx") == 0 ? lx_pty_open(f)
           : openat(hp.dirfd, hp.path, lx_oflags_to_host(trunc ? f & ~LX_O_TRUNC : f), (mode_t)a[3]);
    if (fd < 0)
        return lx_err(errno);
    {
        long e = lx_lease_break(fd, writes || (f & LX_O_TRUNC), (f & LX_O_NONBLOCK) != 0);
        if (e) {
            close(fd);
            return e;
        }
    }
    if (writes || (f & LX_O_TRUNC)) {
        struct stat ws;
        long e = lx_busy_open_write(fd, writes);
        if (!e && trunc && fstat(fd, &ws) == 0 && S_ISREG(ws.st_mode) && ftruncate(fd, 0) < 0)
            e = lx_err(errno);
        if (e) {
            lx_busy_fd_gone(fd);
            close(fd);
            return e;
        }
    }
    if (makes)
        lx_view_own(hp.dirfd, hp.path, fd);
    if (sticky) {
        mode_t um = umask(0);
        umask(um);
        fchmod(fd, (mode_t)a[3] & 07777 & ~um);
    }
    struct stat na; /* O_NOATIME: the owner's, or with CAP_FOWNER (3) */
    if ((f & LX_O_NOATIME) && !lx_proc.ident.view && !lx_cap_has(3) && fstat(fd, &na) == 0 &&
        na.st_uid != lx_euid()) {
        close(fd);
        return -LX_EPERM;
    }
#if LX_HOST_QNX
    /* Only an O_DIRECTORY descriptor works as the dirfd of QNX *at() calls:
     * give every directory one. */
    if (!(f & (LX_O_DIRECTORY | LX_O_ACCMODE | LX_O_CREAT)) && fstat(fd, &st) == 0 &&
        S_ISDIR(st.st_mode)) {
        int d = openat(hp.dirfd, hp.path, lx_oflags_to_host(f) | O_DIRECTORY);
        if (d >= 0) {
            close(fd);
            fd = d;
        }
    }
#endif
    lx_fd_set_path(fd, hp.guest);
    lx_ofd_opened(fd);
    if ((f & LX_O_PATH) && fd < LX_FD_TRACK)
        lx_fd_opath[fd] = 1;
    return fd;
}

long lx_sys_open(long *a)
{
    long b[6] = {LX_AT_FDCWD, a[0], a[1], a[2], 0, 0};
    return lx_sys_openat(b);
}

/* close_range: the runtime's own descriptors survive "close everything". */
long lx_sys_close_range(long *a)
{
    unsigned first = (unsigned)a[0], last = (unsigned)a[1];
    if (first > last || ((unsigned long)a[2] & ~6ul)) /* UNSHARE (2), CLOEXEC (4) */
        return -LX_EINVAL;
    long max = sysconf(_SC_OPEN_MAX);
    if (max > 0 && last >= (unsigned)max)
        last = (unsigned)max - 1;
    for (unsigned fd = first; fd <= last; fd++) {
        if (lx_fd_internal((int)fd))
            continue;
        if (a[2] & 4) { /* CLOSE_RANGE_CLOEXEC */
            fcntl((int)fd, F_SETFD, FD_CLOEXEC);
        } else {
            lx_fd_forget((int)fd); /* first: see lx_sys_close */
            close((int)fd);
        }
    }
    lx_ofd_closed();
    return 0;
}

long lx_sys_close(long *a)
{
    int fd = (int)a[0];
    if (lx_fd_internal(fd))
        return -LX_EBADF; /* the runtime's own descriptor: not the guest's */
    /* Forget the descriptor before the host closes it: once it is closed,
     * another thread can be given the same number and record its own. */
    lx_fd_forget(fd);
    int r = close(fd), e = errno;
    lx_ofd_closed(); /* the host dropped the process's locks on the file */
    if (r < 0 && e != EINTR) /* closed anyway after EINTR */
        return lx_err(e);
    return 0;
}

static long dup_to(int from, int to, int cloexec)
{
    if (lx_fd_internal(from) || lx_fd_internal(to) || to >= lx_fd_soft)
        return -LX_EBADF; /* past the guest's limit, as Linux */
    int fd;
    if (to >= 0 && to != from && fcntl(from, F_GETFD) >= 0)
        lx_ofd_forget(to); /* while `to` is still the file it was */
    if (to == -1) {
        fd = fcntl(from, cloexec ? F_DUPFD_CLOEXEC : F_DUPFD, 0);
    } else if (cloexec) { /* no dup3 on QNX */
        lx_fd_cloexec_begin();
        fd = dup2(from, to);
        if (fd >= 0)
            fcntl(fd, F_SETFD, FD_CLOEXEC);
        lx_fd_cloexec_end();
    } else {
        fd = dup2(from, to);
    }
    if (fd < 0)
        return lx_err(errno);
    lx_fd_dup(from, fd);
    lx_ofd_closed(); /* dup2 over an open descriptor closed it */
    return fd;
}

long lx_sys_dup(long *a) { return dup_to((int)a[0], -1, 0); }
long lx_sys_dup2(long *a) { return a[1] < 0 ? -LX_EBADF : dup_to((int)a[0], (int)a[1], 0); }

long lx_sys_dup3(long *a)
{
    if (a[0] == a[1] || (a[2] & ~LX_O_CLOEXEC))
        return -LX_EINVAL;
    if (a[1] < 0)
        return -LX_EBADF;
    return dup_to((int)a[0], (int)a[1], (a[2] & LX_O_CLOEXEC) != 0);
}

/* Record locks: POSIX ones are the host's; Linux open-file-description
 * locks (F_OFD_*) are kept over them by ofd.c. */
static long record_lock(int fd, long cmd, struct lx_flock *l)
{
    if (cmd == LX_F_OFD_GETLK || cmd == LX_F_OFD_SETLK || cmd == LX_F_OFD_SETLKW)
        return lx_ofd_lock(fd, cmd, l);
    struct flock h;
    memset(&h, 0, sizeof(h));
    h.l_type = l->l_type == LX_F_RDLCK ? F_RDLCK : l->l_type == LX_F_WRLCK ? F_WRLCK : F_UNLCK;
    h.l_whence = (short)l->l_whence; /* SEEK_SET/CUR/END: 0/1/2 everywhere */
    h.l_start = (off_t)l->l_start;
    h.l_len = (off_t)l->l_len;
    int hcmd = (cmd == LX_F_GETLK || cmd == LX_F_OFD_GETLK) ? F_GETLK
             : (cmd == LX_F_SETLKW || cmd == LX_F_OFD_SETLKW) ? F_SETLKW : F_SETLK;
    int r;
    long note = 0;
    int risky = 0;
    if (hcmd == F_SETLKW && h.l_type != F_UNLCK && fcntl(fd, F_SETLK, &h) == 0)
        return 0; /* no one in the way */
    if (hcmd == F_SETLKW && h.l_type != F_UNLCK) {
        /* About to wait for whoever holds it: a deadlock if that one waits
         * for this process (busy.c). */
        struct flock who = h;
        if (fcntl(fd, F_GETLK, &who) == 0 && who.l_type != F_UNLCK) {
            if ((note = lx_lock_wait_begin((int)who.l_pid)) < 0)
                return note;
            risky = note > 0 && lx_lock_wait_risky((int)who.l_pid);
        }
    }
    if (risky) { /* a deadlock may come later: look again as the holders change */
        struct lx_thread *t = lx_thread_self();
        for (unsigned ms = 1;; ms = ms < 32 ? 2 * ms : 32) {
            if (fcntl(fd, F_SETLK, &h) == 0)
                break;
            struct flock who = h;
            long n2 = errno != EAGAIN && errno != EACCES ? lx_err(errno) : 0;
            if (!n2 && fcntl(fd, F_GETLK, &who) == 0 && who.l_type != F_UNLCK)
                n2 = lx_lock_wait_update(note, (int)who.l_pid) < 0 ? -LX_EDEADLK : 0;
            if (!n2 && (t->pending & ~t->sigmask))
                n2 = -LX_EINTR;
            if (n2) {
                lx_lock_wait_end(note);
                return n2;
            }
            struct timespec d = {0, (long)ms * 1000000};
            lx_signal_block_begin(t);
            nanosleep(&d, NULL);
            lx_signal_block_end();
        }
        lx_lock_wait_end(note);
        return 0;
    }
    if (hcmd == F_SETLKW) { /* may wait: let signals interrupt it */
        lx_signal_block_begin(lx_thread_self());
        r = fcntl(fd, hcmd, &h);
        int e = errno;
        lx_signal_block_end();
        lx_lock_wait_end(note);
        errno = e;
    } else {
        r = fcntl(fd, hcmd, &h);
    }
    if (r < 0)
        return lx_err(errno);
    if (hcmd == F_GETLK) {
        l->l_type = h.l_type == F_RDLCK ? LX_F_RDLCK : h.l_type == F_WRLCK ? LX_F_WRLCK : LX_F_UNLCK;
        if (l->l_type == LX_F_UNLCK)
            return 0; /* no conflict: Linux leaves the rest as it was */
        l->l_whence = h.l_whence;
        l->l_start = h.l_start;
        l->l_len = h.l_len;
        l->l_pid = cmd == LX_F_OFD_GETLK ? -1 : (int)lx_pid_out(h.l_pid);
    }
    return 0;
}

int lx_pipe_max = LX_PIPE_SIZE;

/* F_SETOWN_EX / F_GETOWN_EX. The host sends SIGIO to a process or a group;
 * a thread owner (F_OWNER_TID) is this process to the host, and remembered
 * here, so that F_GETOWN_EX tells it back while the host still names us. */
static int owner_tid[LX_FD_TRACK];

static long owner_ex(int fd, int set, int32_t *o)
{
    enum { TID = 0, PID = 1, PGRP = 2 };
    if (fcntl(fd, F_GETFD) < 0)
        return -LX_EBADF;
    if (set) {
        int type = o[0], id = o[1];
        pid_t h;
        if (type == TID) {
            if (id && !lx_thread_find(id))
                return -LX_ESRCH;
            h = id ? getpid() : 0;
        } else if (type == PID) {
            h = id ? lx_pid_in(id) : 0;
        } else if (type == PGRP) {
            h = id ? -lx_pgid_in(id) : 0;
        } else {
            return -LX_EINVAL;
        }
        if (fcntl(fd, F_SETOWN, h) < 0)
            return lx_err(errno);
        if (fd < LX_FD_TRACK)
            owner_tid[fd] = type == TID ? id : 0;
        return 0;
    }
    errno = 0;
    int r = fcntl(fd, F_GETOWN);
    if (r == -1 && errno)
        return lx_err(errno);
    if (fd < LX_FD_TRACK && owner_tid[fd] && r == getpid()) {
        o[0] = TID;
        o[1] = owner_tid[fd];
    } else {
        o[0] = r < 0 ? PGRP : PID;
        o[1] = (int32_t)lx_pid_out(r < 0 ? -r : r);
    }
    return 0;
}

long lx_sys_fcntl(long *a)
{
    int fd = (int)a[0];
    switch (a[1]) {
    case LX_F_GETLK: case LX_F_SETLK: case LX_F_SETLKW:
    case LX_F_OFD_GETLK: case LX_F_OFD_SETLK: case LX_F_OFD_SETLKW:
        return record_lock(fd, a[1], (struct lx_flock *)a[2]);
    case LX_F_GETOWN: { /* a process, or a process group negated */
        errno = 0;
        int r = fcntl(fd, F_GETOWN);
        if (r == -1 && errno)
            return lx_err(errno);
        return r > 0 ? lx_pid_out(r) : r < -1 ? -lx_pid_out(-r) : r;
    }
    case LX_F_SETOWN:
        LX_RET(fcntl(fd, F_SETOWN, lx_pid_arg((int)a[2])));
    case 1024: /* F_SETLEASE (busy.c) */
        return lx_lease_set(fd, a[2]);
    case 1025: /* F_GETLEASE */
        return lx_lease_get(fd);
    case 10: /* F_SETSIG: the signal for leases (QNX's SIGIO is fixed) */
        if (a[2] < 0 || a[2] > LX_NSIG)
            return -LX_EINVAL;
        lx_lease_setsig(fd, (int)a[2]);
        return 0;
    case 11: /* F_GETSIG */
        return lx_lease_getsig(fd);
    case 15: /* F_SETOWN_EX: struct f_owner_ex {type, pid} */
    case 16: /* F_GETOWN_EX */
        return owner_ex(fd, a[1] == 15, (int32_t *)a[2]);
    case LX_F_GETPIPE_SZ:
    case LX_F_SETPIPE_SZ: {
        /* QNX pipes hold 64 KiB, Linux's default, and cannot be resized:
         * a smaller size is granted as this one (Linux too may round up),
         * a larger one is past /proc/sys/fs/pipe-max-size. */
        struct stat st;
        if (fstat(fd, &st) < 0 || !S_ISFIFO(st.st_mode))
            return -LX_EBADF;
        if (a[1] == LX_F_SETPIPE_SZ) {
            unsigned int want = (unsigned int)a[2];
            if (want > (1u << 31))
                return -LX_EINVAL;
            if (want > (unsigned)lx_pipe_max && !lx_cap_has(24 /* CAP_SYS_RESOURCE */))
                return -LX_EPERM;
            if (want > LX_PIPE_SIZE)
                return -LX_ENOMEM;
            unsigned int size = 4096; /* what Linux would make it: pages, a power of two */
            while (size < want)
                size *= 2;
            /* What the pipe holds: QNX gives it as the size at both ends,
             * Linux to FIONREAD. */
            int stored = 0;
            if (ioctl(fd, FIONREAD, &stored) < 0)
                stored = 0;
            if (st.st_size > stored)
                stored = (int)st.st_size;
            if (stored > (int)size)
                return -LX_EBUSY; /* smaller than what the pipe holds */
        }
        return LX_PIPE_SIZE;
    }
    case LX_F_DUPFD:
    case LX_F_DUPFD_CLOEXEC: {
        if (a[2] < 0 || a[2] >= lx_fd_soft)
            return -LX_EINVAL; /* at or past the guest's limit */
        int r = fcntl(fd, a[1] == LX_F_DUPFD_CLOEXEC ? F_DUPFD_CLOEXEC : F_DUPFD, (int)a[2]);
        if (r < 0)
            return lx_err(errno);
        if (r >= lx_fd_soft) {
            close(r);
            return -LX_EMFILE;
        }
        lx_fd_dup(fd, r);
        return r;
    }
    case LX_F_GETFD: {
        int r = fcntl(fd, F_GETFD);
        return r < 0 ? lx_err(errno) : (r & FD_CLOEXEC) ? LX_FD_CLOEXEC : 0;
    }
    case LX_F_SETFD:
        LX_RET(fcntl(fd, F_SETFD, (a[2] & LX_FD_CLOEXEC) ? FD_CLOEXEC : 0));
    case LX_F_GETFL: {
        int r = fcntl(fd, F_GETFL);
        return r < 0 ? lx_err(errno) : lx_oflags_from_host(r) | (LX_FD_OPATH(fd) ? LX_O_PATH : 0);
    }
    case LX_F_SETFL:
        if ((unsigned)fd < LX_FD_TRACK)
            __atomic_and_fetch(&lx_fd_opath[fd], (unsigned char)~(FD_APPENDS | FD_APPEND_KNOWN), __ATOMIC_RELAXED);
        LX_RET(fcntl(fd, F_SETFL, lx_oflags_to_host(a[2])));
    case 1033: /* F_ADD_SEALS */
    case 1034: /* F_GET_SEALS */
        return lx_seal_fcntl(fd, a[1] == 1033, (unsigned int)a[2]);
    default:
        LXLOG(1, "fcntl cmd %ld not supported", a[1]);
        return -LX_EINVAL;
    }
}

long lx_sys_pipe2(long *a)
{
    int fds[2];
    if (pipe2(fds, ((a[1] & LX_O_CLOEXEC) ? O_CLOEXEC : 0) | ((a[1] & LX_O_NONBLOCK) ? O_NONBLOCK : 0)) < 0)
        return lx_err(errno);
    if (lx_fd_guest_pair(fds) < 0)
        return -LX_EMFILE;
    int *out = (int *)a[0];
    out[0] = fds[0];
    out[1] = fds[1];
    return 0;
}

long lx_sys_pipe(long *a)
{
    long b[6] = {a[0], 0, 0, 0, 0, 0};
    return lx_sys_pipe2(b);
}

long lx_sys_ioctl(long *a)
{
    long ret;
    unsigned long req = (uint32_t)a[1]; /* (musl passes an int: the sign in the upper half) */
    if (lx_tty_ioctl((int)a[0], req, a[2], &ret))
        return ret;
    if ((req >> 8 & 0xff) == 0xb7) { /* NS_GET_*: a namespace's descriptor */
        ret = lx_ns_ioctl((int)a[0], req, a[2]);
        if (ret != -LX_ENOTTY)
            return ret;
    }
    struct stat st;
    if (req == 0x80045200) { /* RNDGETENTCNT on /dev/random or /dev/urandom: a full pool */
        const char *g = lx_fd_path((int)a[0]);
        if (g && (strcmp(g, "/dev/random") == 0 || strcmp(g, "/dev/urandom") == 0)) {
            *(int *)a[2] = 256;
            return 0;
        }
    }
    if (req == 0x8905 && fstat((int)a[0], &st) == 0 && S_ISSOCK(st.st_mode)) { /* SIOCATMARK */
        int type = 0, mark = 0;
        socklen_t tl = sizeof(type);
        if (getsockopt((int)a[0], SOL_SOCKET, SO_TYPE, &type, &tl) < 0 || type != SOCK_STREAM)
            return -LX_ENOTTY; /* only TCP knows an urgent mark */
        if (ioctl((int)a[0], SIOCATMARK, &mark) < 0)
            return lx_err(errno);
        *(int *)a[2] = mark; /* a bad pointer: EFAULT */
        return 0;
    }
    if ((req & ~0xffful) == 0x8000 && fstat((int)a[0], &st) == 0 && S_ISSOCK(st.st_mode) &&
        lx_netif_ioctl(req, (void *)a[2], &ret))
        return ret;
    LXLOG(1, "ioctl %#lx on fd %ld not supported", req, a[0]);
    if (fcntl((int)a[0], F_GETFD) < 0 && !lx_fd_special((int)a[0]))
        return -LX_EBADF;
    return -LX_ENOTTY;
}

#if LX_HOST_QNX
/* Listing a QNX directory. readdir() sends an io_read of type READDIR (a
 * plain read() gets EISDIR), and not on an O_DIRECTORY descriptor (ENOSYS),
 * which is what guest directory descriptors are (lx_sys_openat). So the
 * first getdents64 on one attaches a qdir object with a runtime descriptor
 * for listing, opened as "." relative to it; dup'ed descriptors share it,
 * and its offset, as on Linux. */
struct qdir {
    struct lx_fdobj obj;
    int fd;
};

/* Packed struct dirent records { d_ino; d_offset; d_reclen; d_namelen;
 * d_name[] } to Linux ones. A Linux record is never longer than its QNX
 * counterpart plus 8 bytes, so reading half the buffer always fits. */
static long qdir_getdents(struct lx_fdobj *o, void *outv, size_t cap)
{
    char *out = outv;
    char in[4096];
    size_t want = cap / 2 < sizeof(in) ? cap / 2 : sizeof(in);
    if (want < 64)
        return -LX_EINVAL;
    ssize_t n = _readx(((struct qdir *)o)->fd, in, want, _IO_XTYPE_READDIR, NULL, 0);
    if (n < 0)
        return lx_err(errno);
    size_t used = 0;
    for (ssize_t off = 0; off < n;) {
        const struct dirent *d = (const struct dirent *)(in + off);
        if (d->d_reclen <= 0)
            break;
        size_t namelen = (size_t)d->d_namelen;
        size_t rec = (offsetof(struct lx_dirent64, d_name) + namelen + 1 + 7) & ~(size_t)7;
        struct lx_dirent64 *e = (struct lx_dirent64 *)(out + used);
        e->d_ino = (uint64_t)d->d_ino;
        e->d_off = (int64_t)d->d_offset;
        e->d_reclen = (uint16_t)rec;
        e->d_type = LX_DT_UNKNOWN; /* callers then stat(), as Linux allows */
        memcpy(e->d_name, d->d_name, namelen);
        e->d_name[namelen] = '\0';
        used += rec;
        off += d->d_reclen;
    }
    return (long)used;
}

static void qdir_rewind(struct lx_fdobj *o) { lseek(((struct qdir *)o)->fd, 0, SEEK_SET); }

static void qdir_release(struct lx_fdobj *o)
{
    lx_fd_close_internal(((struct qdir *)o)->fd);
    free(o);
}

static const struct lx_fdops qdir_ops = {
    .getdents = qdir_getdents, .rewind = qdir_rewind, .release = qdir_release};

static struct lx_fdobj *qdir_attach(int fd)
{
    struct qdir *q = calloc(1, sizeof(*q));
    if (!q)
        return NULL;
    q->fd = openat(fd, ".", O_RDONLY | O_CLOEXEC);
    struct stat st;
    if (q->fd < 0 && errno == ENOTDIR && fstat(fd, &st) == 0 && S_ISDIR(st.st_mode))
        q->fd = fcntl(fd, F_DUPFD_CLOEXEC, 0); /* not O_DIRECTORY: list it as it is */
    if (q->fd < 0) {
        free(q);
        return NULL;
    }
    q->fd = lx_fd_hide(q->fd);
    q->obj.ops = &qdir_ops;
    q->obj.refs = 2; /* the descriptor's, and the caller's */
    lx_fd_set_obj(fd, &q->obj);
    return &q->obj;
}
#endif

long lx_sys_getdents64(long *a)
{
    int fd = (int)a[0];
    struct lx_fdobj *o = lx_fd_special(fd) ? lx_fd_obj(fd) : NULL;
#if LX_HOST_QNX
    if (!o && !(o = qdir_attach(fd)))
        return lx_err(errno);
#else
    if (!o) {
        lx_lazy_ready((void *)a[1], (size_t)a[2]);
        LX_RET(syscall(SYS_getdents64, fd, (void *)a[1], (size_t)a[2])); /* Linux test host */
    }
#endif
    long r = o->ops->getdents ? o->ops->getdents(o, (void *)a[1], (size_t)a[2]) : -LX_ENOTDIR;
    lx_fdobj_put(o);
    return r;
}

/* After a chroot that leaves the working directory outside the new root,
 * Linux's getcwd gives its old path behind "(unreachable)" (and the C
 * library takes that as ENOENT). Relative paths still work from it. */
static char cwd_lost[PATH_MAX];

long lx_sys_getcwd(long *a)
{
    char tmp[PATH_MAX + 16];
    const char *cwd = lx_proc.cwd;
    if (cwd_lost[0]) {
        snprintf(tmp, sizeof(tmp), "(unreachable)%s", cwd_lost);
        cwd = tmp;
    } else if (!lx_proc.root_len) {
        if (!getcwd(tmp, sizeof(tmp)))
            return lx_err(errno);
        cwd = tmp;
    }
    size_t n = strlen(cwd) + 1;
    if (n > (size_t)a[1])
        return -LX_ERANGE;
    memcpy((char *)a[0], cwd, n);
    return (long)n; /* the raw syscall returns the length */
}

long lx_sys_chdir(long *a)
{
    struct lx_hpath hp;
    LX_RESOLVE(LX_AT_FDCWD, a[0], 0, hp);
    if (hp.proc && lx_proc.root_len) { /* generated: the host waits at the root */
        struct stat st;
        long e = lx_procfs_stat(hp.guest, 0, &st);
        if (e)
            return e;
        if (!S_ISDIR(st.st_mode))
            return -LX_ENOTDIR;
        snprintf(hp.path, sizeof(hp.path), "%s", lx_proc.root);
    }
    if (chdir(hp.path) < 0)
        return lx_err(errno);
    if (lx_proc.root_len)
        memcpy(lx_proc.cwd, hp.guest, strlen(hp.guest) + 1);
    cwd_lost[0] = '\0';
    return 0;
}

long lx_sys_fchdir(long *a)
{
    const char *g = lx_fd_path((int)a[0]);
    if (lx_proc.root_len && g && lx_procfs_path(g)) {
        long b[6] = {(long)g, 0, 0, 0, 0, 0};
        return lx_sys_chdir(b);
    }
    if (fchdir((int)a[0]) < 0)
        return lx_err(errno);
    if (lx_proc.root_len && g)
        memcpy(lx_proc.cwd, g, strlen(g) + 1);
    cwd_lost[0] = '\0';
    return 0;
}

/* chroot: the guest root moves to the directory; the working directory
 * stays where it is (seen through the QNX-root mount if it is now outside
 * the root). Later execs keep the new root (qsl-exec -r). */
long lx_sys_chroot(long *a)
{
    struct lx_hpath hp;
    LX_RESOLVE(LX_AT_FDCWD, a[0], 0, hp);
    struct stat st;
    if (stat(hp.path, &st) < 0)
        return lx_err(errno);
    if (!S_ISDIR(st.st_mode))
        return -LX_ENOTDIR;
    long v = lx_view_access(&st, 1, 1); /* search permission, before privilege (as Linux) */
    if (v < 0)
        return v;
    if (faccessat(AT_FDCWD, hp.path, X_OK, AT_EACCESS) < 0) /* as the effective user */
        return lx_err(errno);
    if (!lx_cred_root())
        return -LX_EPERM;
    char *r = realpath(hp.path, NULL);
    if (!r)
        return lx_err(errno);
    char was[PATH_MAX], hcwd[PATH_MAX];
    snprintf(was, sizeof(was), "%s", cwd_lost[0] ? cwd_lost : lx_proc.cwd);
    size_t rl = strlen(r);
    int outside = getcwd(hcwd, sizeof(hcwd)) && strcmp(r, "/") != 0 &&
                  !(strncmp(hcwd, r, rl) == 0 && (hcwd[rl] == '/' || !hcwd[rl]));
    lx_mount_reroot(hp.guest); /* the mounts below the new root stay, under it */
    lx_path_init(r);
    if (outside)
        snprintf(cwd_lost, sizeof(cwd_lost), "%s", was);
    else
        cwd_lost[0] = '\0';
    lx_path_changed(); /* what is remembered under the old root is not true here */
    free(r);
    return 0;
}

/* sendfile: copy through a buffer (QNX has no sendfile). */
static long do_sendfile(long *a)
{
    int out = (int)a[0], in = (int)a[1];
    int64_t *offp = (int64_t *)a[2];
    size_t count = (size_t)a[3], done = 0;
    int fi = fcntl(in, F_GETFL), fo = fcntl(out, F_GETFL);
    if (fi < 0 || (fi & O_ACCMODE) == O_WRONLY || LX_FD_OPATH(in) || fo < 0 || (fo & O_ACCMODE) == O_RDONLY ||
        LX_FD_OPATH(out))
        return -LX_EBADF;
    if (offp) /* Linux writes the offset back, whatever was sent: EFAULT if it cannot */
        *(volatile int64_t *)offp = *(volatile int64_t *)offp;
    char buf[16384];
    while (done < count) {
        size_t want = count - done < sizeof(buf) ? count - done : sizeof(buf);
        ssize_t n = offp ? pread(in, buf, want, (off_t)*offp) : read(in, buf, want);
        if (n <= 0) {
            if (n < 0 && done == 0)
                return lx_err(errno);
            break;
        }
        io_done(in, buf, (size_t)n, offp ? (off_t)*offp : -1, n, 0);
        ssize_t w = write(out, buf, (size_t)n);
        io_done(out, buf, (size_t)n, -1, w, 1);
        if (w < 0) {
            int e = errno;
            if (e == ENOBUFS && (fo & O_NONBLOCK)) /* a full datagram socket (see write) */
                e = EAGAIN;
            if (!offp)
                lseek(in, (off_t)-n, SEEK_CUR); /* not sent: still to be read */
            if (done == 0)
                return lx_err(e);
            break;
        }
        if (offp)
            *offp += w;
        done += (size_t)w;
        if (w < n) {
            if (!offp)
                lseek(in, (off_t)(w - n), SEEK_CUR);
            break;
        }
    }
    return (long)done;
}

long lx_sys_sendfile(long *a)
{
    long r = do_sendfile(a);
    LX_IO_DONE((int)a[0]); /* edge-triggered epoll entries re-arm */
    LX_IO_DONE((int)a[1]);
    return r;
}

/* copy_file_range: between regular files, like sendfile with offsets on
 * both sides. Within one file the ranges must not overlap. */
long lx_sys_copy_file_range(long *a)
{
    int in = (int)a[0], out = (int)a[2];
    int64_t *inp = (int64_t *)a[1], *outp = (int64_t *)a[3];
    size_t len = (size_t)a[4], done = 0;
    struct stat si, so;
    if (a[5])
        return -LX_EINVAL;
    if (fstat(in, &si) < 0 || fstat(out, &so) < 0)
        return lx_err(errno);
    if (S_ISDIR(si.st_mode) || S_ISDIR(so.st_mode))
        return -LX_EISDIR;
    if (!S_ISREG(si.st_mode) || !S_ISREG(so.st_mode))
        return -LX_EINVAL;
    off_t ip = inp ? (off_t)*inp : lseek(in, 0, SEEK_CUR), op = outp ? (off_t)*outp : lseek(out, 0, SEEK_CUR);
    if (ip < 0 || op < 0)
        return -LX_EINVAL;
    int fl = fcntl(out, F_GETFL);
    if (fl >= 0 && (fl & O_APPEND))
        return -LX_EBADF;
    if (si.st_dev == so.st_dev && si.st_ino == so.st_ino && (uint64_t)ip < (uint64_t)op + len &&
        (uint64_t)op < (uint64_t)ip + len)
        return -LX_EINVAL;
    char buf[32768];
    while (done < len) {
        size_t want = len - done < sizeof(buf) ? len - done : sizeof(buf);
        ssize_t n = pread(in, buf, want, ip + (off_t)done);
        io_done(in, buf, want, ip + (off_t)done, n, 0);
        ssize_t w = n > 0 ? pwrite(out, buf, (size_t)n, op + (off_t)done) : n;
        io_done(out, buf, want, op + (off_t)done, w, 1);
        if (w < 0 && !done)
            return lx_err(errno);
        if (w <= 0)
            break;
        done += (size_t)w;
    }
    if (inp)
        *inp = ip + (off_t)done;
    else
        lseek(in, ip + (off_t)done, SEEK_SET);
    if (outp)
        *outp = op + (off_t)done;
    else
        lseek(out, op + (off_t)done, SEEK_SET);
    return (long)done;
}

/* splice and vmsplice move pages between descriptors, which QNX does not
 * do: they copy, with Linux's rules (one end of splice a pipe, no offset on
 * a pipe end). Like Linux's, a splice moves what is there, up to len, in
 * one go. tee, which would have to read a pipe without emptying it, says
 * EINVAL, what callers take as "copy it yourself". */
static int is_pipe(int fd)
{
    struct stat st;
    return fstat(fd, &st) == 0 && S_ISFIFO(st.st_mode);
}

#define LX_SPLICE_F_NONBLOCK 2

long lx_sys_splice(long *a)
{
    int in = (int)a[0], out = (int)a[2];
    int64_t *inp = (int64_t *)a[1], *outp = (int64_t *)a[3];
    size_t len = (size_t)a[4];
    int fi = fcntl(in, F_GETFL), fo = fcntl(out, F_GETFL);
    if (fi < 0 || fo < 0 || (fi & O_ACCMODE) == O_WRONLY || (fo & O_ACCMODE) == O_RDONLY ||
        LX_FD_OPATH(in) || LX_FD_OPATH(out) || LX_FD_RDONLY(out))
        return -LX_EBADF;
    if (a[5] & ~0xfL)
        return -LX_EINVAL;
    int pin = is_pipe(in), pout = is_pipe(out);
    if (lx_fd_special(out) && pin && !lx_fd_special(in) && !outp) {
        /* Into an object that takes writes (a /proc file that keeps them):
         * what the pipe holds, up to len, through the object. */
        struct lx_fdobj *o = lx_fd_obj(out);
        long r = -LX_EINVAL; /* eventfd, signalfd and the like: no splice_write */
        if (lx_procfs_setting(o) && len) {
            char b[4096];
            int nb_in = (a[5] & LX_SPLICE_F_NONBLOCK) && !(fi & O_NONBLOCK);
            if (nb_in)
                fcntl(in, F_SETFL, fi | O_NONBLOCK);
            ssize_t n = read(in, b, len < sizeof(b) ? len : sizeof(b));
            int e = errno;
            if (nb_in)
                fcntl(in, F_SETFL, fi);
            r = n < 0 ? lx_err(e) : n == 0 ? 0 : o->ops->write(o, out, b, (size_t)n);
        } else if (lx_procfs_setting(o)) {
            r = 0;
        }
        if (o)
            lx_fdobj_put(o);
        return r;
    }
    if (lx_fd_special(in) || lx_fd_special(out)) /* eventfd, epoll and the like: no splicing */
        return -LX_EINVAL;
    if (!pin && !pout)
        return -LX_EINVAL;
    struct stat est; /* the other end: a file, a socket or a device */
    if (fstat(pin ? out : in, &est) < 0 || (!S_ISREG(est.st_mode) && !S_ISSOCK(est.st_mode) &&
        !S_ISCHR(est.st_mode) && !S_ISFIFO(est.st_mode)))
        return -LX_EINVAL;
    if ((pin && inp) || (pout && outp))
        return -LX_ESPIPE;
    if ((fo & O_APPEND) && !pout)
        return -LX_EINVAL;
    if (len == 0)
        return 0;
    off_t ioff = inp ? (off_t)*inp : -1, ooff = outp ? (off_t)*outp : -1;
    if ((inp && ioff < 0) || (outp && ooff < 0))
        return -LX_EINVAL;
    /* In pieces, each read only once the output will take it: data read from
     * a pipe or socket cannot be put back. Into a pipe or socket a piece is
     * 2K, which it takes whenever it polls writable (QNX's PIPE_BUF and
     * socket low-water mark are larger); the first piece waits for room
     * unless the output is non-blocking (EAGAIN), later ones end the call.
     * SPLICE_F_NONBLOCK makes the pipe end, either one, non-blocking. */
    struct stat ost;
    int stream = fstat(out, &ost) == 0 && !S_ISREG(ost.st_mode) && !S_ISBLK(ost.st_mode);
    char buf[65536];
    size_t piece = stream ? 2048 : sizeof(buf), total = 0;
    int flag_nb = (a[5] & LX_SPLICE_F_NONBLOCK) != 0;
    int nb_in = flag_nb && pin && !(fi & O_NONBLOCK);
    int out_nb = (fo & O_NONBLOCK) || (flag_nb && pout);
    long err = 0;
    while (total < len) {
        if (stream && (total || out_nb)) {
            struct pollfd po = {.fd = out, .events = POLLOUT};
            if (poll(&po, 1, 0) != 1 || !(po.revents & POLLOUT)) {
                if (!total)
                    err = (po.revents & (POLLERR | POLLHUP)) ? -LX_EPIPE : -LX_EAGAIN;
                break;
            }
        }
        if (total) {
            struct pollfd pi = {.fd = in, .events = POLLIN};
            if (poll(&pi, 1, 0) != 1 || !(pi.revents & POLLIN))
                break;
        }
        size_t want = len - total < piece ? len - total : piece;
        if (nb_in)
            fcntl(in, F_SETFL, fi | O_NONBLOCK);
        ssize_t n = inp ? pread(in, buf, want, ioff + (off_t)total) : read(in, buf, want);
        int e = errno;
        if (nb_in)
            fcntl(in, F_SETFL, fi);
        if (n <= 0) {
            if (n < 0 && !total)
                err = e == ENOTCONN ? -LX_EINVAL : lx_err(e); /* (an unconnected socket, as Linux) */
            break;
        }
        LX_IO_DONE(in);
        size_t done = 0;
        while (done < (size_t)n) {
            ssize_t w = outp ? pwrite(out, buf + done, (size_t)n - done, ooff + (off_t)(total + done))
                             : write(out, buf + done, (size_t)n - done);
            if (w < 0) {
                if (!total && !done) /* nothing moved */
                    err = lx_err(errno);
                break;
            }
            done += (size_t)w;
        }
        LX_IO_DONE(out);
        total += done;
        if (inp)
            *inp = ioff + (off_t)total; /* what was written: the rest is read again */
        else if (done < (size_t)n && !pin && S_ISREG(est.st_mode))
            lseek(in, -(off_t)((size_t)n - done), SEEK_CUR);
        if (outp)
            *outp = ooff + (off_t)total;
        if (done < (size_t)n)
            break; /* (from a pipe or socket the rest is lost: only an output that
                    * failed after polling writable, or an error such as EPIPE) */
    }
    return err ? err : (long)total;
}

long lx_sys_tee(long *a)
{
    if (fcntl((int)a[0], F_GETFD) < 0 || fcntl((int)a[1], F_GETFD) < 0)
        return -LX_EBADF;
    return -LX_EINVAL;
}

/* vmsplice: the guest's memory into a pipe (writev) or out of one (readv). */
long lx_sys_vmsplice(long *a)
{
    int fd = (int)a[0], fl = fcntl(fd, F_GETFL);
    if (fl < 0 || !is_pipe(fd) || LX_FD_OPATH(fd))
        return -LX_EBADF;
    if (a[3] & ~0xfL || a[2] < 0 || a[2] > LX_IOV_MAX)
        return -LX_EINVAL;
    if (a[2] == 0)
        return 0;
    const struct iovec *iov = (const struct iovec *)a[1];
    lx_lazy_ready_iov(iov, (size_t)a[2]);
    int nonblock = (a[3] & LX_SPLICE_F_NONBLOCK) || (fl & O_NONBLOCK);
    long r;
    int e;
    if ((fl & O_ACCMODE) == O_RDONLY) {
        if (nonblock && !(fl & O_NONBLOCK))
            fcntl(fd, F_SETFL, fl | O_NONBLOCK);
        r = readv(fd, iov, (int)a[2]);
        e = errno;
        if (nonblock && !(fl & O_NONBLOCK))
            fcntl(fd, F_SETFL, fl);
    } else {
        /* Into the pipe what fits, as Linux: a blocking call waits only
         * while nothing does (a writev would wait for all of it, and the
         * reader is often this caller, after the call). */
        for (;;) {
            if (!(fl & O_NONBLOCK))
                fcntl(fd, F_SETFL, fl | O_NONBLOCK);
            r = writev(fd, iov, (int)a[2]);
            e = errno;
            if (!(fl & O_NONBLOCK))
                fcntl(fd, F_SETFL, fl);
            if (r >= 0 || e != EAGAIN || nonblock)
                break;
            struct pollfd pf = {.fd = fd, .events = POLLOUT};
            if (poll(&pf, 1, -1) < 0) {
                e = errno;
                break;
            }
        }
    }
    LX_IO_DONE(fd);
    return r < 0 ? lx_err(e) : r;
}

long lx_sys_readahead(long *a)
{
    struct stat st;
    int fl = fcntl((int)a[0], F_GETFL);
    if (fl < 0 || LX_FD_OPATH((int)a[0]) || (fl & O_ACCMODE) == O_WRONLY)
        return -LX_EBADF;
    if (lx_fd_special((int)a[0]) || fstat((int)a[0], &st) < 0)
        return -LX_EINVAL;
    return S_ISREG(st.st_mode) ? 0 : -LX_EINVAL; /* the host reads ahead by itself */
}

long lx_sys_syncfs(long *a)
{
    if (fcntl((int)a[0], F_GETFD) < 0)
        return -LX_EBADF;
    sync();
    return 0;
}

long lx_sys_flock(long *a)
{
    int op = 0;
    long kind = a[1] & ~(long)LX_LOCK_NB; /* exactly one of SH, EX, UN, as Linux wants */
    if (kind != LX_LOCK_SH && kind != LX_LOCK_EX && kind != LX_LOCK_UN)
        return fcntl((int)a[0], F_GETFD) < 0 ? -LX_EBADF : -LX_EINVAL;
    if (a[1] & LX_LOCK_SH) op |= LOCK_SH;
    if (a[1] & LX_LOCK_EX) op |= LOCK_EX;
    if (a[1] & LX_LOCK_UN) op |= LOCK_UN;
    if (a[1] & LX_LOCK_NB) op |= LOCK_NB;
    LX_RET(flock((int)a[0], op));
}

/* fallocate: allocation as posix_fallocate (or growing the file where the
 * host cannot), KEEP_SIZE alone as a no-op, and holes and zero ranges by
 * writing zeros. Collapsing and inserting ranges are not done. */
static long write_zeros(int fd, off_t off, off_t len)
{
    static const char zero[65536];
    while (len > 0) {
        size_t n = len < (off_t)sizeof(zero) ? (size_t)len : sizeof(zero);
        ssize_t w = pwrite(fd, zero, n, off);
        if (w < 0)
            return lx_err(errno);
        off += w;
        len -= w;
    }
    return 0;
}

long lx_sys_fallocate(long *a)
{
    int fd = (int)a[0];
    long mode = a[1];
    off_t off = (off_t)a[2], len = (off_t)a[3];
    if (off < 0 || len <= 0)
        return -LX_EINVAL;
    int fl = fcntl(fd, F_GETFL);
    if (fl < 0 || (fl & O_ACCMODE) == O_RDONLY || LX_FD_RDONLY(fd))
        return -LX_EBADF;
    struct stat st;
    if (fstat(fd, &st) < 0)
        return lx_err(errno);
    if (S_ISFIFO(st.st_mode) || S_ISSOCK(st.st_mode))
        return -LX_ESPIPE;
    if (S_ISDIR(st.st_mode))
        return -LX_EISDIR;
#ifdef S_ISNAM
    if (S_ISNAM(st.st_mode)) /* a QNX shared memory object: a memfd */
        st.st_mode = (st.st_mode & ~S_IFMT) | S_IFREG;
#endif
    if (!S_ISREG(st.st_mode))
        return -LX_ENODEV;
    if (!(mode & 1) && (uint64_t)off + (uint64_t)len > (uint64_t)st.st_size) { /* not FALLOC_FL_KEEP_SIZE */
        long e = lx_fsize_check((uint64_t)off + (uint64_t)len);
        if (e)
            return e;
    }
    if (off > INT64_MAX - len)
        return -LX_EFBIG;
    if (lx_seals_on) {
        long e = lx_seal_check_fallocate(fd, mode, off, len);
        if (e)
            return e;
    }
    off_t end = off + len, size = st.st_size;
    switch (mode) {
    case 0: {
        int r = posix_fallocate(fd, off, len);
        if (r == 0)
            return 0;
        if (r != EOPNOTSUPP && r != ENOSYS && r != EINVAL && r != ENODEV) /* ENODEV: QNX shared memory */
            return lx_err(r);
        return end > size && ftruncate(fd, end) < 0 ? lx_err(errno) : 0;
    }
    case 1: /* KEEP_SIZE */
        return 0;
    case 3: /* PUNCH_HOLE | KEEP_SIZE */
        return off < size ? write_zeros(fd, off, (end < size ? end : size) - off) : 0;
    case 0x10: /* ZERO_RANGE */
    case 0x11: /* ZERO_RANGE | KEEP_SIZE */
        if (mode & 1)
            end = end < size ? end : size;
        return end > off ? write_zeros(fd, off, end - off) : 0;
    default:
        return -LX_EOPNOTSUPP;
    }
}

long lx_sys_fdatasync(long *a) { return sync_fd((int)a[0], 1); }

/* sync_file_range: starting writeback is a hint; waiting means syncing. */
long lx_sys_sync_file_range(long *a)
{
    struct stat st;
    if (fstat((int)a[0], &st) < 0)
        return -LX_EBADF;
    if (a[3] & ~7L || a[1] < 0 || a[2] < 0 || a[1] > INT64_MAX - a[2])
        return -LX_EINVAL;
    if (!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode) && !S_ISBLK(st.st_mode) && !S_ISLNK(st.st_mode))
        return -LX_ESPIPE;
    if (a[3] & 5) /* SYNC_FILE_RANGE_WAIT_BEFORE / _WAIT_AFTER */
        return sync_fd((int)a[0], 1);
    return 0;
}
long lx_sys_sync(long *a) { (void)a; sync(); return 0; }

/* memfd_create: an unnamed shared memory object, or (on the Linux test host)
 * an unlinked temporary file. Programs write it, map it, pass it on, and
 * exec /proc/self/fd/N. */
long lx_sys_memfd_create(long *a)
{
    if (!a[0])
        return -LX_EFAULT;
    if (strnlen((const char *)a[0], 250) > 249) /* "memfd:" and the name fit NAME_MAX */
        return -LX_EINVAL;
    if (a[1] & ~0x1bL) /* MFD_CLOEXEC, _ALLOW_SEALING, _NOEXEC_SEAL, _EXEC */
        return -LX_EINVAL;
#if LX_HOST_QNX
    /* Shared memory: a mapping of it and read/write see the same bytes. */
    int fd = shm_open(SHM_ANON, O_RDWR | O_CREAT | ((a[1] & 1) ? O_CLOEXEC : 0), 0700);
    if (fd < 0)
        return lx_err(errno);
    if (!(a[1] & 1))
        fcntl(fd, F_SETFD, 0); /* shm_open sets FD_CLOEXEC */
#else
    char path[] = "/tmp/.qsl-memfd-XXXXXX";
    int fd = mkostemp(path, (a[1] & 1) ? O_CLOEXEC : 0);
    if (fd < 0)
        return lx_err(errno);
    unlink(path);
    fchmod(fd, 0700); /* executable, as Linux memfds are (apk runs scripts from them) */
#endif
    lx_seal_created(fd, a[1]);
    return fd;
}

/* posix_fadvise: advice only, with Linux's argument checks. */
long lx_sys_fadvise64(long *a)
{
    struct stat st;
    if (fstat((int)a[0], &st) < 0)
        return -LX_EBADF;
    if (S_ISFIFO(st.st_mode) || S_ISSOCK(st.st_mode))
        return -LX_ESPIPE;
    if (a[3] < 0 || a[3] > 5 || a[2] < 0) /* POSIX_FADV_NORMAL .. NOREUSE */
        return -LX_EINVAL;
    return 0;
}
