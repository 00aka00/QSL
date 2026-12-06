/* memfd seals: fcntl(F_ADD_SEALS / F_GET_SEALS) and what they forbid.
 *
 * A memfd is a QNX anonymous shared memory object (a temporary file on the
 * Linux test host); the host knows nothing of seals. They live here, keyed
 * by the object's device and inode, so every descriptor for it (dup'ed or
 * reopened through /proc/self/fd) sees the same ones; an entry goes when
 * the object's last descriptor and mapping do. A memfd made without
 * MFD_ALLOW_SEALING starts sealed against sealing, as on Linux.
 *
 * Descriptors of memfds carry a mark (LX_FD_MEMFD): the write calls,
 * ftruncate, fallocate and shared mappings ask check_* below only for
 * those, and only once a seal that forbids something exists. Shared
 * mappings of memfds are remembered (a few dozen) so that F_SEAL_WRITE is
 * refused while one is writable (EBUSY) and a read-only one cannot be made
 * writable later.
 *
 * Seals are per process: a forked child has copies, an exec'ed program and
 * a process that is passed the descriptor none. Writes through splice,
 * sendfile and copy_file_range are not checked. */
#include "lx_sys.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define SEAL_SEAL 1
#define SEAL_SHRINK 2
#define SEAL_GROW 4
#define SEAL_WRITE 8
#define SEAL_FUTURE_WRITE 16
#define SEAL_EXEC 32
#define SEAL_ALL 63

#define NOBJ 128
#define NMAP 64

static struct obj {
    dev_t dev;
    ino_t ino;
    int seals;
    int used;
    unsigned age;
} objs[NOBJ];

static struct map {
    uintptr_t lo, hi;
    int obj;      /* index into objs; -1: free */
    int writable; /* mapped with PROT_WRITE */
} maps[NMAP];

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static unsigned clock_;
volatile int lx_seals_on;   /* a seal that forbids something exists */
volatile int lx_seals_maps; /* a memfd exists: watch shared mappings */

static void maps_init(void)
{
    static int done;
    if (!done) {
        for (int i = 0; i < NMAP; i++)
            maps[i].obj = -1;
        done = 1;
    }
}

static int find_id(dev_t dev, ino_t ino)
{
    for (int i = 0; i < NOBJ; i++)
        if (objs[i].used && objs[i].dev == dev && objs[i].ino == ino)
            return i;
    return -1;
}

/* The memfd behind a descriptor: its index, or -1. Under the lock. */
static int find(int fd)
{
    struct stat st;
    if (!LX_FD_MEMFD(fd) || fstat(fd, &st) < 0)
        return -1;
    return find_id(st.st_dev, st.st_ino);
}

void lx_seal_created(int fd, long mfd_flags)
{
    struct stat st;
    if ((unsigned)fd >= LX_FD_TRACK || fstat(fd, &st) < 0)
        return;
    lx_fd_opath[fd] |= 4;
    pthread_mutex_lock(&lock);
    maps_init();
    int slot = find_id(st.st_dev, st.st_ino); /* an inode used again: a new object */
    for (int i = 0; slot < 0 && i < NOBJ; i++)
        if (!objs[i].used)
            slot = i;
    if (slot < 0) { /* full: the oldest goes (and its seals with it) */
        slot = 0;
        for (int i = 1; i < NOBJ; i++)
            if (objs[i].age < objs[slot].age)
                slot = i;
    }
    for (int i = 0; i < NMAP; i++)
        if (maps[i].obj == slot)
            maps[i].obj = -1;
    objs[slot].dev = st.st_dev;
    objs[slot].ino = st.st_ino;
    objs[slot].used = 1;
    objs[slot].age = ++clock_;
    /* MFD_ALLOW_SEALING (2) or MFD_NOEXEC_SEAL (8, which seals exec) */
    objs[slot].seals = (mfd_flags & 0xa) ? ((mfd_flags & 8) ? SEAL_EXEC : 0) : SEAL_SEAL;
    lx_seals_maps = 1;
    pthread_mutex_unlock(&lock);
}

/* A memfd descriptor is going (before the host closes it): with its object's
 * last descriptor and mapping, the entry goes. */
void lx_seal_fd_gone(int fd)
{
    struct stat st, o;
    if (fstat(fd, &st) < 0)
        return;
    for (int i = 0; i < LX_FD_TRACK; i++)
        if (i != fd && LX_FD_MEMFD(i) && fstat(i, &o) == 0 && o.st_dev == st.st_dev && o.st_ino == st.st_ino)
            return;
    pthread_mutex_lock(&lock);
    maps_init();
    int k = find_id(st.st_dev, st.st_ino);
    for (int m = 0; k >= 0 && m < NMAP; m++)
        if (maps[m].obj == k)
            k = -1; /* still mapped: its seals still count */
    if (k >= 0)
        objs[k].used = 0;
    pthread_mutex_unlock(&lock);
}

long lx_seal_fcntl(int fd, int add, long seals)
{
    pthread_mutex_lock(&lock);
    maps_init();
    int i = find(fd);
    long r;
    if (i < 0) {
        r = fcntl(fd, F_GETFD) < 0 ? -LX_EBADF : -LX_EINVAL;
    } else if (!add) {
        r = objs[i].seals;
    } else if ((unsigned long)seals & ~(unsigned long)SEAL_ALL) {
        r = -LX_EINVAL;
    } else if ((fcntl(fd, F_GETFL) & O_ACCMODE) == O_RDONLY || LX_FD_RDONLY(fd)) {
        r = -LX_EPERM; /* only a writable descriptor seals */
    } else if (objs[i].seals & SEAL_SEAL) {
        r = -LX_EPERM;
    } else {
        r = 0;
        if ((seals & SEAL_WRITE) && !(objs[i].seals & SEAL_WRITE))
            for (int m = 0; m < NMAP; m++)
                if (maps[m].obj == i && maps[m].writable)
                    r = -LX_EBUSY;
        if (r == 0) {
            objs[i].seals |= (int)seals;
            if (seals & (SEAL_SHRINK | SEAL_GROW | SEAL_WRITE | SEAL_FUTURE_WRITE))
                lx_seals_on = 1;
        }
    }
    pthread_mutex_unlock(&lock);
    return r;
}

static int seals_of(int fd)
{
    if (!LX_FD_MEMFD(fd))
        return 0;
    pthread_mutex_lock(&lock);
    int i = find(fd);
    int s = i < 0 ? 0 : objs[i].seals;
    pthread_mutex_unlock(&lock);
    return s;
}

/* A write of len bytes at off (-1: the file position). */
long lx_seal_check_write(int fd, off_t off, size_t len)
{
    int s = seals_of(fd);
    if (s & (SEAL_WRITE | SEAL_FUTURE_WRITE))
        return -LX_EPERM;
    if ((s & SEAL_GROW) && len) {
        struct stat st;
        if (fstat(fd, &st) < 0)
            return 0;
        if (off < 0)
            off = (fcntl(fd, F_GETFL) & O_APPEND) ? st.st_size : lseek(fd, 0, SEEK_CUR);
        if (off >= 0 && (uint64_t)off + len > (uint64_t)st.st_size)
            return -LX_EPERM;
    }
    return 0;
}

long lx_seal_check_size(int fd, off_t size)
{
    int s = seals_of(fd);
    struct stat st;
    if (!(s & (SEAL_SHRINK | SEAL_GROW)) || fstat(fd, &st) < 0)
        return 0;
    if (((s & SEAL_SHRINK) && size < st.st_size) || ((s & SEAL_GROW) && size > st.st_size))
        return -LX_EPERM;
    return 0;
}

long lx_seal_check_fallocate(int fd, long mode, off_t off, off_t len)
{
    int s = seals_of(fd);
    struct stat st;
    if (mode & 2) /* PUNCH_HOLE: a write of zeros */
        return (s & (SEAL_WRITE | SEAL_FUTURE_WRITE)) ? -LX_EPERM : 0;
    if ((s & SEAL_GROW) && fstat(fd, &st) == 0 && (uint64_t)off + (uint64_t)len > (uint64_t)st.st_size)
        return -LX_EPERM;
    return 0;
}

/* Before a shared mapping of fd. */
long lx_seal_check_map(int fd, int writable)
{
    return writable && (seals_of(fd) & (SEAL_WRITE | SEAL_FUTURE_WRITE)) ? -LX_EPERM : 0;
}

/* After a shared mapping of fd at [lo, lo+len). */
void lx_seal_mapped(int fd, uintptr_t lo, size_t len, int writable)
{
    if (!LX_FD_MEMFD(fd))
        return;
    pthread_mutex_lock(&lock);
    maps_init();
    int i = find(fd);
    for (int m = 0; i >= 0 && m < NMAP; m++)
        if (maps[m].obj < 0) {
            maps[m] = (struct map){lo, lo + len, i, writable};
            break;
        }
    pthread_mutex_unlock(&lock);
}

/* [lo, lo+len) unmapped, or mapped over: what mappings it covers are gone,
 * those it cuts lose that end (one it splits stays whole: it errs toward
 * "still mapped"). */
void lx_seal_unmapped(uintptr_t lo, size_t len)
{
    uintptr_t hi = lo + len;
    pthread_mutex_lock(&lock);
    maps_init();
    for (int m = 0; m < NMAP; m++) {
        struct map *p = &maps[m];
        if (p->obj < 0 || p->hi <= lo || hi <= p->lo)
            continue;
        if (lo <= p->lo && p->hi <= hi)
            p->obj = -1;
        else if (lo <= p->lo)
            p->lo = hi;
        else if (p->hi <= hi)
            p->hi = lo;
    }
    pthread_mutex_unlock(&lock);
}

void lx_seal_fork(int phase)
{
    if (phase == LX_FORK_PREPARE)
        pthread_mutex_lock(&lock);
    else if (phase == LX_FORK_PARENT)
        pthread_mutex_unlock(&lock);
    else
        pthread_mutex_init(&lock, NULL);
}

/* mprotect of [lo, lo+len) to writable: not a shared read-only mapping of
 * a memfd sealed against writes (EACCES, as Linux). */
long lx_seal_check_protect(uintptr_t lo, size_t len)
{
    long r = 0;
    pthread_mutex_lock(&lock);
    maps_init();
    for (int m = 0; m < NMAP; m++)
        if (maps[m].obj >= 0 && !maps[m].writable && maps[m].lo < lo + len && lo < maps[m].hi &&
            (objs[maps[m].obj].seals & (SEAL_WRITE | SEAL_FUTURE_WRITE)))
            r = -LX_EACCES;
    pthread_mutex_unlock(&lock);
    return r;
}
