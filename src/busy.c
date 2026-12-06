/*
 * What one process does with a file that another may be told of: Linux's
 * ETXTBSY, and the core dump bit of a wait status.
 *
 * ETXTBSY: a file that a process runs cannot be opened for writing, and a
 * file open for writing cannot be run. QNX has neither rule. The runtime
 * keeps both in a table in shared memory, one for each QNX user (as the
 * thread ids', pid.c): each program records its executable as it starts,
 * and each regular file opened for writing is recorded with its
 * descriptor until that is closed. An entry of a process that died, or of
 * one that has since run another program, counts for nothing. Only what
 * QSL processes of the same user do is known, which is the usual case:
 * replacing a program while it runs, a build that runs what it is still
 * writing.
 *
 * How a process died: one that a signal kills with a core dump (the
 * runtime catches those signals to know, signal.c), or by a signal the host
 * lacks, leaves a note in the same table, and its parent's wait finds it.
 */
#include "lx_sys.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define FB_MAGIC 0x71736c64u
#define LEASES 64
#define FB_SLOTS 4096
#define FB_WINDOW 64 /* the slots a file's entries go in, from its hash */
#define CORE_SLOTS 256
#define LOCKWAITS 128
#define EXEC_SLOTS 8192 /* QNX pids: generation << 13 | slot */
#define FD_EXEC (-1)

struct fbent {
    int32_t pid;    /* host pid; 0 free, negative while being filled */
    int32_t fd;     /* the descriptor open for writing, or FD_EXEC */
    uint64_t dev, ino;
};

static struct fbtab {
    uint32_t magic, ready;
    struct fbent e[FB_SLOTS];
    int32_t core[CORE_SLOTS]; /* host pids that left a note (negative while it is written) */
    int8_t how[CORE_SLOTS];
    uint64_t rss[CORE_SLOTS]; /* its maxrss, children included (KiB) */
    struct lease {
        int32_t pid;        /* holder's host pid; 0 free, negative while being filled */
        int32_t fd;
        uint64_t dev, ino;
        int32_t type;       /* LX_F_RDLCK or LX_F_WRLCK */
        int32_t breaking;   /* -1 not; else the type it is to become (LX_F_UNLCK, LX_F_RDLCK) */
        int32_t sig;        /* to tell the holder: 0 for SIGIO */
    } lease[LEASES];
    int32_t break_time;     /* /proc/sys/fs/lease-break-time; 0: the default, 45 s */
    int32_t mq_queues_max;  /* /proc/sys/fs/mqueue/queues_max; 0: the default, 256 */
    struct { int32_t pid, holder; } lockwait[LOCKWAITS]; /* blocked in F_SETLKW, on whom */
    struct execent {
        int32_t pid;        /* host pid running execve, 0 none */
        int32_t pad;
        uint64_t owed;      /* signals sent meanwhile (below) */
    } execing[EXEC_SLOTS];  /* by host pid modulo, QNX's slot */
} *fb;
static pthread_once_t fb_once = PTHREAD_ONCE_INIT;
static struct lease *lease_of(int fd);
static int32_t lease_sig[LX_FD_TRACK]; /* F_SETSIG, for leases */
static uint16_t mine[LX_FD_TRACK]; /* descriptors with an entry: its slot + 1 */

static int exists(pid_t p) { return kill(p, 0) == 0 || errno == EPERM; }

static void fb_attach(void)
{
    char name[40];
    snprintf(name, sizeof(name), "/qsl-files-7.%u", (unsigned)lx_euid());
    int fd = shm_open(name, O_RDWR | O_CREAT | O_EXCL, 0600);
    int creator = fd >= 0;
    if (!creator)
        fd = shm_open(name, O_RDWR, 0);
    if (fd < 0)
        return;
    struct stat st;
    if (creator) {
        fchmod(fd, 0600);
        if (ftruncate(fd, sizeof(struct fbtab)) < 0) {
            close(fd);
            shm_unlink(name);
            return;
        }
    } else { /* its creator may still be sizing it */
        for (int i = 0; i < 1000 && (fstat(fd, &st) < 0 || (size_t)st.st_size < sizeof(struct fbtab)); i++)
            usleep(1000);
        if (fstat(fd, &st) < 0 || (size_t)st.st_size < sizeof(struct fbtab)) {
            close(fd);
            return;
        }
    }
    void *p = mmap(NULL, sizeof(struct fbtab), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (p == MAP_FAILED)
        return;
    struct fbtab *t = p;
    if (creator) {
        t->magic = FB_MAGIC;
        __atomic_store_n(&t->ready, 1, __ATOMIC_RELEASE);
    } else {
        for (int i = 0; i < 1000 && !__atomic_load_n(&t->ready, __ATOMIC_ACQUIRE); i++)
            usleep(1000);
        if (!__atomic_load_n(&t->ready, __ATOMIC_ACQUIRE) || t->magic != FB_MAGIC) {
            munmap(p, sizeof(struct fbtab));
            return;
        }
    }
    fb = t;
}

static unsigned window(uint64_t dev, uint64_t ino)
{
    uint64_t h = (ino * 0x9e3779b97f4a7c15ull) ^ (dev * 0xc2b2ae3d27d4eb4full);
    return (unsigned)(h >> 40) % FB_SLOTS;
}

static int add(int32_t fd, uint64_t dev, uint64_t ino)
{
    pthread_once(&fb_once, fb_attach);
    if (!fb)
        return 0;
    int32_t me = getpid();
    unsigned w = window(dev, ino);
    for (int pass = 0; pass < 2; pass++)
        for (unsigned k = 0; k < FB_WINDOW; k++) {
            struct fbent *e = &fb->e[(w + k) % FB_SLOTS];
            int32_t o = __atomic_load_n(&e->pid, __ATOMIC_RELAXED);
            if (o == 0 || (pass == 1 && o > 0 && o != me && !exists(o))) {
                if (__atomic_compare_exchange_n(&e->pid, &o, -me, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                    e->fd = fd;
                    e->dev = dev;
                    e->ino = ino;
                    __atomic_store_n(&e->pid, me, __ATOMIC_RELEASE);
                    return (int)((w + k) % FB_SLOTS) + 1;
                }
            }
        }
    return 0; /* full: the rule is not kept for this one */
}

/* Is there an entry for the file, of the kind asked for, of a live
 * process (or a descriptor of this one still open on it)? */
static int busy(uint64_t dev, uint64_t ino, int exec)
{
    pthread_once(&fb_once, fb_attach);
    if (!fb)
        return 0;
    int32_t me = getpid();
    unsigned w = window(dev, ino);
    int e0 = errno, r = 0;
    for (unsigned k = 0; k < FB_WINDOW && !r; k++) {
        struct fbent *e = &fb->e[(w + k) % FB_SLOTS];
        int32_t o = __atomic_load_n(&e->pid, __ATOMIC_ACQUIRE);
        if (o <= 0 || e->dev != dev || e->ino != ino || (e->fd == FD_EXEC) != exec)
            continue;
        if (o != me) {
            r = exists(o);
        } else if (exec) {
            r = 1;
        } else { /* our own descriptor: still that file, still for writing? */
            struct stat st;
            int fl = fcntl(e->fd, F_GETFL);
            r = fl >= 0 && (fl & O_ACCMODE) != O_RDONLY && fstat(e->fd, &st) == 0 &&
                (uint64_t)st.st_dev == dev && (uint64_t)st.st_ino == ino;
        }
    }
    errno = e0;
    return r;
}

void lx_busy_started(int prog_fd)
{
    pthread_once(&fb_once, fb_attach);
    if (!fb)
        return;
    /* What this pid recorded is from before an execve: that program is
     * gone, and its descriptors are closed or no longer known. */
    int32_t me = getpid();
    for (int i = 0; i < FB_SLOTS; i++)
        if (__atomic_load_n(&fb->e[i].pid, __ATOMIC_RELAXED) == me)
            __atomic_store_n(&fb->e[i].pid, 0, __ATOMIC_RELEASE);
    struct stat st;
    if (prog_fd >= 0 && fstat(prog_fd, &st) == 0)
        add(FD_EXEC, (uint64_t)st.st_dev, (uint64_t)st.st_ino);
}

long lx_busy_open_write(int fd, int writes)
{
    struct stat st;
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode))
        return 0;
    if (busy((uint64_t)st.st_dev, (uint64_t)st.st_ino, 1))
        return -LX_ETXTBSY;
    if (writes && fd >= 0 && fd < LX_FD_TRACK)
        mine[fd] = (uint16_t)add(fd, (uint64_t)st.st_dev, (uint64_t)st.st_ino);
    return 0;
}

long lx_busy_exec_check(int fd)
{
    struct stat st;
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode))
        return 0;
    return busy((uint64_t)st.st_dev, (uint64_t)st.st_ino, 0) ? -LX_ETXTBSY : 0;
}

void lx_busy_fd_gone(int fd)
{
    if (fd >= 0 && fd < LX_FD_TRACK && lease_sig[fd])
        lease_sig[fd] = 0;
    if (fb) { /* a lease goes with the descriptor */
        struct lease *l = lease_of(fd);
        if (l)
            __atomic_store_n(&l->pid, 0, __ATOMIC_RELEASE);
    }
    if (fd < 0 || fd >= LX_FD_TRACK || !mine[fd] || !fb)
        return;
    struct fbent *e = &fb->e[mine[fd] - 1];
    mine[fd] = 0;
    int32_t o = getpid();
    if (e->fd == fd)
        __atomic_compare_exchange_n(&e->pid, &o, 0, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
}

void lx_busy_dup(int from, int to)
{
    struct stat st;
    if (from < 0 || from >= LX_FD_TRACK || to < 0 || to >= LX_FD_TRACK || !mine[from] || fstat(to, &st) < 0)
        return;
    mine[to] = (uint16_t)add(to, (uint64_t)st.st_dev, (uint64_t)st.st_ino);
}

/* ---- file leases -------------------------------------------------------- */

/* F_SETLEASE: a process that holds a lease on a file is told (SIGIO, or
 * the signal F_SETSIG chose) when another opens the file in a way the
 * lease does not allow (any open for a write lease, an open for writing or
 * a truncation for a read lease), and that open waits until the holder
 * gives the lease up or makes it a read lease, or until
 * /proc/sys/fs/lease-break-time has passed, when the lease is broken. As
 * with ETXTBSY, what other QSL processes of the same user do is known. */
#define LX_F_RDLCK 0
#define LX_F_WRLCK 1
#define LX_F_UNLCK 2



static struct lease *lease_of(int fd)
{
    if (!fb)
        return NULL;
    int32_t me = getpid();
    for (int i = 0; i < LEASES; i++)
        if (__atomic_load_n(&fb->lease[i].pid, __ATOMIC_ACQUIRE) == me && fb->lease[i].fd == fd)
            return &fb->lease[i];
    return NULL;
}

int lx_lease_get(int fd)
{
    pthread_once(&fb_once, fb_attach);
    struct lease *l = lease_of(fd);
    if (!l)
        return LX_F_UNLCK;
    int b = __atomic_load_n(&l->breaking, __ATOMIC_ACQUIRE);
    return b >= 0 ? b : l->type; /* while broken: what it is to become */
}

/* Is the file open elsewhere, other than by `fd`: by another descriptor
 * of this process, or (as far as is known) for writing by another one? */
static int open_elsewhere(int fd, const struct stat *st, int writers_only)
{
    struct stat o;
    for (int i = 0; i < lx_fd_soft && i < LX_FD_TRACK; i++) {
        if (i == fd || !lx_fd_path(i) || fstat(i, &o) < 0 || o.st_dev != st->st_dev || o.st_ino != st->st_ino)
            continue;
        if (!writers_only || (fcntl(i, F_GETFL) & O_ACCMODE) != O_RDONLY)
            return 1;
    }
    int32_t me = getpid();
    unsigned w = window((uint64_t)st->st_dev, (uint64_t)st->st_ino);
    for (unsigned k = 0; k < FB_WINDOW; k++) {
        struct fbent *e = &fb->e[(w + k) % FB_SLOTS];
        int32_t p = __atomic_load_n(&e->pid, __ATOMIC_ACQUIRE);
        if (p > 0 && p != me && e->fd != FD_EXEC && e->dev == (uint64_t)st->st_dev && e->ino == (uint64_t)st->st_ino &&
            exists(p))
            return 1;
    }
    return 0;
}

long lx_lease_set(int fd, long type)
{
    pthread_once(&fb_once, fb_attach);
    if (type != LX_F_RDLCK && type != LX_F_WRLCK && type != LX_F_UNLCK)
        return -LX_EINVAL;
    struct stat st;
    if (fstat(fd, &st) < 0)
        return lx_err(errno);
    if (!S_ISREG(st.st_mode))
        return -LX_EINVAL;
    struct lease *l = fb ? lease_of(fd) : NULL;
    if (type == LX_F_UNLCK) {
        if (l)
            __atomic_store_n(&l->pid, 0, __ATOMIC_RELEASE);
        return 0;
    }
    if (!fb)
        return -LX_ENOLCK;
    uint32_t fu, fg, mine_uid = lx_fsid_differs(&fu, &fg) ? fu : lx_proc.ident.view ? lx_proc.ident.euid : (uint32_t)lx_euid();
    if (lx_uid_to_guest(st.st_uid) != mine_uid && !lx_cap_has(28 /* CAP_LEASE */))
        return -LX_EACCES;
    int acc = fcntl(fd, F_GETFL) & O_ACCMODE;
    if (type == LX_F_RDLCK && (acc != O_RDONLY || open_elsewhere(fd, &st, 1)))
        return -LX_EAGAIN; /* a read lease: on a read-only descriptor, no writers */
    if (type == LX_F_WRLCK && open_elsewhere(fd, &st, 0))
        return -LX_EAGAIN; /* a write lease: nobody else has it open */
    if (l) { /* a change, also the holder's answer to a break */
        int32_t to = __atomic_load_n(&l->breaking, __ATOMIC_ACQUIRE);
        if ((to == LX_F_UNLCK && type != LX_F_UNLCK) || (to == LX_F_RDLCK && type == LX_F_WRLCK))
            return -LX_EAGAIN; /* no more than what the break leaves */
        l->type = (int32_t)type;
        __atomic_store_n(&l->breaking, -1, __ATOMIC_RELEASE);
        return 0;
    }
    int32_t me = getpid();
    for (int pass = 0; pass < 2; pass++)
        for (int i = 0; i < LEASES; i++) {
            int32_t o = __atomic_load_n(&fb->lease[i].pid, __ATOMIC_RELAXED);
            if ((o == 0 || (pass == 1 && o > 0 && o != me && !exists(o))) &&
                __atomic_compare_exchange_n(&fb->lease[i].pid, &o, -me, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                l = &fb->lease[i];
                l->fd = fd;
                l->dev = (uint64_t)st.st_dev;
                l->ino = (uint64_t)st.st_ino;
                l->type = (int32_t)type;
                l->breaking = -1;
                l->sig = fd < LX_FD_TRACK ? lease_sig[fd] : 0;
                __atomic_store_n(&l->pid, me, __ATOMIC_RELEASE);
                return 0;
            }
        }
    return -LX_ENOLCK;
}

void lx_lease_setsig(int fd, int sig)
{
    if (fd >= 0 && fd < LX_FD_TRACK)
        lease_sig[fd] = sig;
    pthread_once(&fb_once, fb_attach);
    struct lease *l = lease_of(fd);
    if (l)
        l->sig = sig;
}

int lx_lease_getsig(int fd) { return fd >= 0 && fd < LX_FD_TRACK ? lease_sig[fd] : 0; }

int lx_lease_break_time(void)
{
    pthread_once(&fb_once, fb_attach);
    return !fb || !fb->break_time ? 45 : fb->break_time < 0 ? 0 : fb->break_time;
}

/* /proc/sys/fs/mqueue/queues_max, which sys_mq.c applies: kept here so
 * that every process (of this user) sees one setting. */
int lx_mq_queues_max(void)
{
    pthread_once(&fb_once, fb_attach);
    return !fb || !fb->mq_queues_max ? 256 : fb->mq_queues_max < 0 ? 0 : fb->mq_queues_max;
}

long lx_mq_set_queues_max(const char *text)
{
    pthread_once(&fb_once, fb_attach);
    char *end;
    long v = strtol(text, &end, 10);
    if (end == text || v < 0 || v > 65536)
        return -LX_EINVAL;
    if (fb)
        fb->mq_queues_max = v ? (int32_t)v : -1;
    return 0;
}

long lx_lease_set_break_time(const char *text)
{
    pthread_once(&fb_once, fb_attach);
    char *end;
    long v = strtol(text, &end, 10);
    if (end == text || v < 0 || v > 100000)
        return -LX_EINVAL;
    if (fb)
        fb->break_time = v ? (int32_t)v : -1; /* 0 breaks at once */
    return 0;
}

/* An open (writes: for writing, or a truncation) of the file `fd` names:
 * break the leases it conflicts with, waiting as Linux's open does. */
long lx_lease_break(int fd, int writes, int nonblock)
{
    pthread_once(&fb_once, fb_attach);
    if (!fb)
        return 0;
    int any = 0; /* (no lease anywhere, as nearly always: no fstat either) */
    for (int i = 0; i < LEASES && !any; i++)
        any = __atomic_load_n(&fb->lease[i].pid, __ATOMIC_ACQUIRE) != 0;
    if (!any)
        return 0;
    struct stat st;
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode))
        return 0;
    int32_t me = getpid();
    long waited_ms = 0;
    for (;;) {
        int conflict = 0;
        for (int i = 0; i < LEASES; i++) {
            struct lease *l = &fb->lease[i];
            int32_t p = __atomic_load_n(&l->pid, __ATOMIC_ACQUIRE);
            if (p <= 0 || l->dev != (uint64_t)st.st_dev || l->ino != (uint64_t)st.st_ino || (p == me && l->fd == fd))
                continue;
            if (!exists(p)) {
                __atomic_compare_exchange_n(&l->pid, &p, 0, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
                continue;
            }
            int32_t want = writes ? LX_F_UNLCK : LX_F_RDLCK;
            if (l->type == LX_F_RDLCK && !writes)
                continue; /* readers share a read lease */
            conflict = 1;
            int32_t was = -1;
            if (__atomic_compare_exchange_n(&l->breaking, &was, want, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                int sig = l->sig ? lx_sig_to_host(l->sig) : SIGIO;
                if (sig)
                    kill(p, sig); /* the lease breaker's signal */
            } else if (was == LX_F_RDLCK && want == LX_F_UNLCK) {
                __atomic_store_n(&l->breaking, want, __ATOMIC_RELEASE);
            }
            if (waited_ms >= (long)lx_lease_break_time() * 1000 || fb->break_time < 0) {
                __atomic_compare_exchange_n(&l->pid, &p, 0, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED); /* broken */
                continue;
            }
        }
        if (!conflict)
            return 0;
        if (nonblock)
            return -LX_EAGAIN;
        if (waited_ms >= (long)lx_lease_break_time() * 1000 + 100)
            return 0;
        usleep(10000);
        waited_ms += 10;
    }
}

/* ---- record-lock deadlocks ------------------------------------------------ */

/* A process about to wait for a record lock that host process `holder`
 * holds: EDEADLK if the holder waits, through others, for this process
 * (Linux's posix_locks_deadlock), else it is noted as waiting. Returns the
 * note's slot + 1 (0 if none could be made), or -LX_EDEADLK. */
long lx_lock_wait_begin(int holder)
{
    pthread_once(&fb_once, fb_attach);
    if (!fb || holder <= 0)
        return 0;
    int32_t me = getpid(), at = holder;
    for (int step = 0; step < LOCKWAITS && at != me; step++) {
        int32_t next = 0;
        for (int i = 0; i < LOCKWAITS && !next; i++)
            if (__atomic_load_n(&fb->lockwait[i].pid, __ATOMIC_ACQUIRE) == at)
                next = fb->lockwait[i].holder;
        if (!next || (next != me && !exists(next)))
            break;
        at = next;
    }
    if (at == me)
        return -LX_EDEADLK;
    for (int pass = 0; pass < 2; pass++)
        for (int i = 0; i < LOCKWAITS; i++) {
            int32_t o = __atomic_load_n(&fb->lockwait[i].pid, __ATOMIC_RELAXED);
            if ((o == 0 || (pass == 1 && o > 0 && !exists(o))) &&
                __atomic_compare_exchange_n(&fb->lockwait[i].pid, &o, -me, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                fb->lockwait[i].holder = holder;
                __atomic_store_n(&fb->lockwait[i].pid, me, __ATOMIC_RELEASE);
                return i + 1;
            }
        }
    return 0;
}

/* Whether the wait could turn into a deadlock later, when a lock in the
 * way goes and another one is then in the way (Linux checks again each
 * time the waiter wakes): someone waits for this process, or the holder
 * itself waits. Such a wait looks again from time to time
 * (lx_lock_wait_update) rather than sleeping in the host. */
int lx_lock_wait_risky(int holder)
{
    if (!fb)
        return 0;
    int32_t me = getpid();
    for (int i = 0; i < LOCKWAITS; i++) {
        int32_t p = __atomic_load_n(&fb->lockwait[i].pid, __ATOMIC_ACQUIRE);
        if (p > 0 && p != me && (fb->lockwait[i].holder == me || p == holder) && exists(p))
            return 1;
    }
    return 0;
}

/* The one in the way now is `holder`: -LX_EDEADLK if that closes a loop,
 * else the note (updated). */
long lx_lock_wait_update(long note, int holder)
{
    if (!fb || note <= 0 || note > LOCKWAITS || holder <= 0)
        return note;
    int32_t me = getpid(), at = holder;
    for (int step = 0; step < LOCKWAITS && at != me; step++) {
        int32_t next = 0;
        for (int i = 0; i < LOCKWAITS && !next; i++)
            if (__atomic_load_n(&fb->lockwait[i].pid, __ATOMIC_ACQUIRE) == at)
                next = fb->lockwait[i].holder;
        if (!next || (next != me && !exists(next)))
            break;
        at = next;
    }
    if (at == me)
        return -LX_EDEADLK;
    fb->lockwait[note - 1].holder = holder;
    return note;
}

void lx_lock_wait_end(long note)
{
    if (fb && note > 0 && note <= LOCKWAITS)
        __atomic_store_n(&fb->lockwait[note - 1].pid, 0, __ATOMIC_RELEASE);
}

/* ---- how a process died -------------------------------------------------- */

/* A process that a signal kills leaves a note when its parent cannot
 * tell all from the host's status: that it dumped core, or the guest's
 * signal when the host had none to kill it with (it dies of SIGKILL).
 * On QNX every exit leaves one (lx_sig 0), for its maxrss: the host's
 * getrusage has none. */
void lx_death_note(int lx_sig, int core)
{
    uint64_t rss = lx_rss_peak(1);
    pthread_once(&fb_once, fb_attach);
    if (!fb)
        return;
    int32_t me = getpid();
    for (int pass = 0; pass < 2; pass++)
        for (int i = 0; i < CORE_SLOTS; i++) {
            int32_t o = __atomic_load_n(&fb->core[i], __ATOMIC_RELAXED);
            if ((o == 0 || (pass == 1 && o != me && !exists(o))) &&
                __atomic_compare_exchange_n(&fb->core[i], &o, -me, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                fb->how[i] = (int8_t)(lx_sig | (core ? 0x80 : 0));
                fb->rss[i] = rss;
                __atomic_store_n(&fb->core[i], me, __ATOMIC_RELEASE);
                return;
            }
        }
}

/* That child's note: -1 if none, else the guest's signal (0: the host's
 * stands) | 0x80 if it dumped core. Taken, unless kept (WNOWAIT): then
 * its maxrss counts among the children's. */
int lx_death_take(int host_pid, int keep)
{
    pthread_once(&fb_once, fb_attach);
    if (!fb || host_pid <= 0)
        return -1;
    for (int i = 0; i < CORE_SLOTS; i++) {
        int32_t o = host_pid;
        if (__atomic_load_n(&fb->core[i], __ATOMIC_ACQUIRE) != host_pid)
            continue;
        int how = (uint8_t)fb->how[i];
        uint64_t rss = fb->rss[i];
        if (keep)
            return how;
        if (__atomic_compare_exchange_n(&fb->core[i], &o, 0, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
            lx_rss_child(rss);
            return how;
        }
    }
    return -1;
}

/* Signals sent while a process runs execve. QNX drops a signal that comes
 * after the old program's descriptors are closed and before the new one
 * starts (natively too: a parent that waits for a close-on-exec pipe's end
 * of file, as Python's subprocess does, then sends SIGTERM, finds its child
 * alive). A QSL process that execs marks its slot; a QSL sender of the
 * same user that sees the mark adds the signal to it rather than sending
 * it; the new program takes what was added as it starts (the old one, if
 * the execve failed) and raises it itself. The word: EXEC_ON while the
 * execve runs, and bit s-1 for Linux signal s (1 to 63). */
#define EXEC_ON (1ull << 63)

static struct execent *exec_slot(pid_t p)
{
    return fb ? &fb->execing[(uint32_t)p % EXEC_SLOTS] : NULL;
}

void lx_exec_owed_begin(uint64_t pending)
{
    pthread_once(&fb_once, fb_attach);
    struct execent *x = exec_slot(getpid());
    if (!x)
        return;
    __atomic_store_n(&x->owed, EXEC_ON | (pending & ~EXEC_ON), __ATOMIC_RELAXED);
    __atomic_store_n(&x->pid, (int32_t)getpid(), __ATOMIC_RELEASE);
}

uint64_t lx_exec_owed_end(void)
{
    struct execent *x = exec_slot(getpid());
    if (!x || __atomic_load_n(&x->pid, __ATOMIC_ACQUIRE) != (int32_t)getpid())
        return 0;
    uint64_t w = __atomic_exchange_n(&x->owed, 0, __ATOMIC_ACQ_REL);
    __atomic_store_n(&x->pid, 0, __ATOMIC_RELEASE);
    return (w & EXEC_ON) ? w & ~EXEC_ON : 0;
}

int lx_exec_owed_add(pid_t target, int lx_sig)
{
    pthread_once(&fb_once, fb_attach);
    struct execent *x = exec_slot(target);
    if (!x || lx_sig < 1 || lx_sig > 63 || __atomic_load_n(&x->pid, __ATOMIC_ACQUIRE) != (int32_t)target)
        return 0;
    uint64_t w = __atomic_load_n(&x->owed, __ATOMIC_ACQUIRE);
    while (w & EXEC_ON)
        if (__atomic_compare_exchange_n(&x->owed, &w, w | (1ull << (lx_sig - 1)), 0, __ATOMIC_ACQ_REL,
                                        __ATOMIC_ACQUIRE))
            return 1;
    return 0;
}
