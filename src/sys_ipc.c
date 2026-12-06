/* System V IPC: shared memory segments, semaphore sets, message queues.
 *
 * QNX has none (its libc carries the headers only), so the runtime keeps
 * them, in a registry in host shared memory that the QSL processes map,
 * as the kernel keeps them for every Linux process. A process-shared
 * robust mutex guards it. Objects outlive the processes that made them,
 * as on Linux, until IPC_RMID (or the host's reboot).
 *
 *  - A segment is a host shared memory object (/dev/shmem/qsl-sysv-...),
 *    mapped by shmat. Attachments are counted per process in the registry,
 *    so fork, exec and exit keep shm_nattch right; a process that dies
 *    without exiting (SIGKILL) is noticed by its pid and dropped.
 *  - Semaphores and messages live in the registry itself. A caller that
 *    must wait takes a waiter slot with a process-shared semaphore; any
 *    change to the object posts the slots waiting on it, and the waiter
 *    looks again. A guest signal posts the slot as it posts a futex
 *    waiter's (signal.c), so semop, msgsnd and msgrcv end with EINTR, never
 *    restarted, as on Linux. SEM_UNDO adjustments are applied when the
 *    process exits (or, if it was killed, when its death is noticed).
 *
 * Permissions are checked against the guest's credentials, by Linux's
 * rules (root holds CAP_IPC_OWNER). There is one registry per QNX user,
 * open to that user's processes alone (see the registry below), so the
 * checks keep guests of one user honest, not a hostile host program out.
 *
 * Limits (reported in /proc/sys/kernel and IPC_INFO): 128 segments of up
 * to 4 GiB, 128 semaphore sets of up to 250, 32 queues of 16 KiB.
 */
#define _GNU_SOURCE /* Linux host: sem_clockwait */
#include "lx_sys.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <semaphore.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* ---- Linux's interface ---------------------------------------------------- */

#define LX_IPC_PRIVATE 0
#define LX_IPC_CREAT 01000
#define LX_IPC_EXCL 02000
#define LX_IPC_NOWAIT 04000
#define LX_IPC_RMID 0
#define LX_IPC_SET 1
#define LX_IPC_STAT 2
#define LX_IPC_INFO 3
#define LX_IPC_64 0x100
#define LX_SHM_RDONLY 010000
#define LX_SHM_RND 020000
#define LX_SHM_REMAP 040000
#define LX_SHM_EXEC 0100000
#define LX_SHM_LOCK 11
#define LX_SHM_UNLOCK 12
#define LX_SHM_STAT 13
#define LX_SHM_INFO 14
#define LX_SHM_STAT_ANY 15
#define LX_SHM_DEST 01000
#define LX_SHM_LOCKED 02000
#define LX_GETPID 11
#define LX_GETVAL 12
#define LX_GETALL 13
#define LX_GETNCNT 14
#define LX_GETZCNT 15
#define LX_SETVAL 16
#define LX_SETALL 17
#define LX_SEM_STAT 18
#define LX_SEM_INFO 19
#define LX_SEM_STAT_ANY 20
#define LX_SEM_UNDO 0x1000
#define LX_MSG_STAT 11
#define LX_MSG_INFO 12
#define LX_MSG_STAT_ANY 13
#define LX_MSG_NOERROR 010000
#define LX_MSG_EXCEPT 020000
#define LX_MSG_COPY 040000

struct lx_ipc64_perm {
    int32_t key;
    uint32_t uid, gid, cuid, cgid, mode;
    uint16_t seq, pad2;
    uint64_t unused1, unused2;
};

struct lx_shmid64_ds {
    struct lx_ipc64_perm perm;
    uint64_t segsz;
    int64_t atime, dtime, ctime;
    int32_t cpid, lpid;
    uint64_t nattch, unused4, unused5;
};

struct lx_shminfo64 { uint64_t shmmax, shmmin, shmmni, shmseg, shmall, unused[4]; };
struct lx_shm_info {
    int32_t used_ids;
    uint64_t shm_tot, shm_rss, shm_swp, swap_attempts, swap_successes;
};

#if defined(__x86_64__) /* x86's own layout */
struct lx_semid64_ds {
    struct lx_ipc64_perm perm;
    int64_t otime;
    uint64_t unused1;
    int64_t ctime;
    uint64_t unused2, nsems, unused3, unused4;
};
#else
struct lx_semid64_ds {
    struct lx_ipc64_perm perm;
    int64_t otime, ctime;
    uint64_t nsems, unused3, unused4;
};
#endif

struct lx_seminfo { int32_t semmap, semmni, semmns, semmnu, semmsl, semopm, semume, semusz, semvmx, semaem; };
struct lx_sembuf { uint16_t num; int16_t op; int16_t flg; };

struct lx_msqid64_ds {
    struct lx_ipc64_perm perm;
    int64_t stime, rtime, ctime;
    uint64_t cbytes, qnum, qbytes;
    int32_t lspid, lrpid;
    uint64_t unused4, unused5;
};

struct lx_msginfo {
    int32_t msgpool, msgmap, msgmax, msgmnb, msgmni, msgssz, msgtql;
    uint16_t msgseg;
};

/* ---- limits ----------------------------------------------------------------- */

#define SHMMNI 128
#define SHMMAX (4ull << 30)
#define SHMALL (8ull << 30 >> 12) /* pages */
#define SHMLBA 4096
#define SEMMNI 128
#define SEMMSL 250
#define SEMMNS (SEMMNI * SEMMSL)
#define SEMOPM 500
#define SEMVMX 32767
#define SEMAEM SEMVMX
#define MSGMNI 32
#define MSGMAX 8192
#define MSGMNB 16384
#define MSG_ARENA 65536 /* a queue's storage: its bytes, its headers */
#define NWAIT 256
#define NATT 1024
#define NUNDO 1024
#define NLOCAL 256 /* attachments per process */
#define SEQ_MUL 32768 /* id = seq * SEQ_MUL + index, as Linux's */

/* ---- the registry ----------------------------------------------------------- */

/* One registry for each QNX user, readable and writable by that user
 * alone: its contents are trusted by every process that maps it (they index
 * arrays with its fields and wait on its lock), so it is shared only among
 * processes that could reach into each other anyway. Linux programs of
 * different QNX users therefore do not see each other's System V objects. */
#define REG_NAME (reg_name())
#define REG_MAGIC 0x71737631u

static const char *reg_name(void)
{
    static char name[40];
    if (!name[0])
        snprintf(name, sizeof(name), "/qsl-sysv-3.%u", (unsigned)lx_euid());
    return name;
}

enum { K_SHM = 1, K_SEM, K_MSG };

struct perm {
    int32_t key;
    uint32_t uid, gid, cuid, cgid, mode;
    uint16_t seq;
    uint8_t live;
};

struct shmseg {
    struct perm p;
    uint64_t size;
    int64_t atime, dtime, ctime;
    int32_t cpid, lpid;
};

struct sem1 { int32_t val, pid; };

struct semset {
    struct perm p;
    int32_t nsems;
    int64_t otime, ctime;
    struct sem1 s[SEMMSL];
};

struct msgrec { int64_t type; uint32_t len, pad; }; /* then the text, to 8 bytes */

struct msgq {
    struct perm p;
    int64_t stime, rtime, ctime;
    uint64_t cbytes, qnum, qbytes;
    int32_t lspid, lrpid;
    uint32_t used; /* arena bytes */
    unsigned char arena[MSG_ARENA];
};

enum { W_FREE, W_ARMED, W_POSTED };
struct waiter {
    int32_t state, pid, kind, idx, semnum, zero;
    sem_t sem;
};

struct att { int32_t pid, idx, count; uint16_t seq; };
struct undo { int32_t pid, idx, adj; uint16_t seq, num; };

/* The tunable limits, at most the tables' sizes (root writes them in
 * /proc/sys/kernel, as LTP does). */
struct limits {
    uint64_t shmmax, shmall;
    int32_t shmmni, msgmax, msgmnb, msgmni;
    int32_t sem[4]; /* semmsl, semmns, semopm, semmni */
};
static const struct limits lim_default = {SHMMAX, SHMALL, SHMMNI, MSGMAX, MSGMNB, MSGMNI,
                                          {SEMMSL, SEMMNS, SEMOPM, SEMMNI}};

struct reg {
    uint32_t magic, size, ready;
    pthread_mutex_t mu;
    struct shmseg shm[SHMMNI];
    struct semset sem[SEMMNI];
    struct msgq msg[MSGMNI];
    struct waiter w[NWAIT];
    struct att att[NATT];
    struct undo undo[NUNDO];
    struct limits lim; /* /proc/sys/kernel: shm*, msg*, sem */
};

static struct reg *R;
static pthread_once_t reg_once = PTHREAD_ONCE_INIT;

/* This process's attachments, for shmdt (inherited by fork, as the
 * mappings are). Changed under the registry lock. */
static struct {
    uintptr_t addr;
    size_t len;
    int idx;
    uint16_t seq;
} local[NLOCAL];
static int nlocal;

static void reg_attach(void)
{
    int fd = shm_open(REG_NAME, O_RDWR | O_CREAT | O_EXCL, 0600);
    int creator = fd >= 0;
    if (!creator)
        fd = shm_open(REG_NAME, O_RDWR, 0);
    if (fd < 0) {
        LXLOG(1, "System V IPC: no registry (%s)", strerror(errno));
        return;
    }
    struct stat st;
    if (creator) {
        fchmod(fd, 0600); /* whatever the umask */
        if (ftruncate(fd, sizeof(struct reg)) < 0) {
            close(fd);
            shm_unlink(REG_NAME);
            return;
        }
    } else {
        for (int i = 0; i < 1000 && (fstat(fd, &st) < 0 || (size_t)st.st_size < sizeof(struct reg)); i++)
            usleep(1000);
        if (fstat(fd, &st) < 0 || (size_t)st.st_size < sizeof(struct reg)) {
            close(fd);
            LXLOG(1, "System V IPC: the registry is of another size (another QSL version)");
            return;
        }
    }
    void *p = mmap(NULL, sizeof(struct reg), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (p == MAP_FAILED)
        return;
    struct reg *r = p;
    if (creator) {
        pthread_mutexattr_t ma;
        pthread_mutexattr_init(&ma);
        pthread_mutexattr_setpshared(&ma, PTHREAD_PROCESS_SHARED);
        pthread_mutexattr_setrobust(&ma, PTHREAD_MUTEX_ROBUST);
        pthread_mutex_init(&r->mu, &ma);
        pthread_mutexattr_destroy(&ma);
        for (int i = 0; i < NWAIT; i++)
            sem_init(&r->w[i].sem, 1, 0);
        r->magic = REG_MAGIC;
        r->size = sizeof(struct reg);
        r->lim = lim_default;
        __atomic_store_n(&r->ready, 1, __ATOMIC_RELEASE);
    } else {
        for (int i = 0; i < 1000 && !__atomic_load_n(&r->ready, __ATOMIC_ACQUIRE); i++)
            usleep(1000);
        if (!__atomic_load_n(&r->ready, __ATOMIC_ACQUIRE) || r->magic != REG_MAGIC ||
            r->size != sizeof(struct reg)) {
            munmap(p, sizeof(struct reg));
            LXLOG(1, "System V IPC: the registry is another QSL version's");
            return;
        }
    }
    R = r;
}

static int reg_lock(void)
{
    pthread_once(&reg_once, reg_attach);
    if (!R)
        return -LX_ENOSYS;
    int e = pthread_mutex_lock(&R->mu);
    if (e == EOWNERDEAD) /* its holder died; every change is made whole before it unlocks */
        pthread_mutex_consistent(&R->mu);
    return 0;
}

static void reg_unlock(void) { pthread_mutex_unlock(&R->mu); }

#define L (R->lim)

static int alive(int pid) { return pid == getpid() || kill(pid, 0) == 0 || errno == EPERM; }

static int64_t now(void) { return (int64_t)time(NULL); }

/* ---- credentials and permissions ------------------------------------------ */

static uint32_t cur_euid(void) { long a[6] = {0}; return (uint32_t)lx_sys_geteuid(a); }
static uint32_t cur_egid(void) { long a[6] = {0}; return (uint32_t)lx_sys_getegid(a); }

static int in_group(uint32_t g)
{
    if (g == cur_egid())
        return 1;
    uint32_t list[64];
    long a[6] = {64, (long)list};
    long n = lx_sys_getgroups(a);
    for (long i = 0; i < n; i++)
        if (list[i] == g)
            return 1;
    return 0;
}

/* Linux's ipcperms: `flag` holds rwx bits as in a mode. */
static int perm_ok(const struct perm *p, int flag)
{
    if (lx_cred_root())
        return 1;
    int req = (flag >> 6 | flag >> 3 | flag) & 7;
    uint32_t granted = p->mode, euid = cur_euid();
    if (euid == p->cuid || euid == p->uid)
        granted >>= 6;
    else if (in_group(p->cgid) || in_group(p->gid))
        granted >>= 3;
    return !(req & ~granted & 7);
}

static int owner(const struct perm *p)
{
    uint32_t euid = cur_euid();
    return lx_cred_root() || euid == p->cuid || euid == p->uid;
}

static void perm_new(struct perm *p, int key, int flg)
{
    p->key = key;
    p->uid = p->cuid = cur_euid();
    p->gid = p->cgid = cur_egid();
    p->mode = (uint32_t)flg & 0777;
    p->seq++;
    p->live = 1;
}

static void perm_out(const struct perm *p, int idx, struct lx_ipc64_perm *o)
{
    (void)idx;
    memset(o, 0, sizeof(*o));
    o->key = p->key;
    o->uid = p->uid;
    o->gid = p->gid;
    o->cuid = p->cuid;
    o->cgid = p->cgid;
    o->mode = p->mode;
    o->seq = p->seq;
}

static void perm_set(struct perm *p, const struct lx_ipc64_perm *in)
{
    p->uid = in->uid;
    p->gid = in->gid;
    p->mode = (p->mode & ~0777u) | (in->mode & 0777);
}

static int ipc_id(const struct perm *p, int idx) { return (int)p->seq * SEQ_MUL + idx; }

/* The index of a live object with this id, or -1. */
static int find_id(const void *base, size_t stride, int n, long id)
{
    if (id < 0)
        return -1;
    int idx = (int)(id % SEQ_MUL);
    if (idx >= n)
        return -1;
    const struct perm *p = (const struct perm *)((const char *)base + (size_t)idx * stride);
    return p->live && p->seq == (uint16_t)(id / SEQ_MUL) ? idx : -1;
}

static int find_key(const void *base, size_t stride, int n, int key)
{
    for (int i = 0; i < n; i++) {
        const struct perm *p = (const struct perm *)((const char *)base + (size_t)i * stride);
        if (p->live && p->key == key)
            return i;
    }
    return -1;
}

static int find_free(const void *base, size_t stride, int n)
{
    for (int i = 0; i < n; i++)
        if (!((const struct perm *)((const char *)base + (size_t)i * stride))->live)
            return i;
    return -1;
}

static int max_idx(const void *base, size_t stride, int n)
{
    int m = 0;
    for (int i = 0; i < n; i++)
        if (((const struct perm *)((const char *)base + (size_t)i * stride))->live)
            m = i;
    return m;
}

/* The lookup every *get call does. Returns the index (found or made by
 * `create`), or -errno. */
static long ipc_get(const void *base, size_t stride, int n, int key, int flg,
                    long (*check)(int idx, long arg), long arg, long (*create)(int idx, int key, int flg, long arg))
{
    int idx = key == LX_IPC_PRIVATE ? -1 : find_key(base, stride, n, key);
    if (idx >= 0) {
        if ((flg & LX_IPC_CREAT) && (flg & LX_IPC_EXCL))
            return -LX_EEXIST;
        long e = check ? check(idx, arg) : 0;
        if (e)
            return e;
        if (!perm_ok((const struct perm *)((const char *)base + (size_t)idx * stride), flg & 0777))
            return -LX_EACCES;
        return idx;
    }
    if (key != LX_IPC_PRIVATE && !(flg & LX_IPC_CREAT))
        return -LX_ENOENT;
    idx = find_free(base, stride, n);
    if (idx < 0)
        return -LX_ENOSPC;
    long e = create(idx, key, flg, arg);
    return e < 0 ? e : idx;
}

/* ---- waiting ---------------------------------------------------------------- */

static void wake_all(int kind, int idx)
{
    for (int i = 0; i < NWAIT; i++) {
        struct waiter *w = &R->w[i];
        if (w->state == W_ARMED && w->kind == kind && w->idx == idx) {
            w->state = W_POSTED;
            sem_post(&w->sem);
        }
    }
}

static int count_waiters(int kind, int idx, int semnum, int zero)
{
    int n = 0;
    for (int i = 0; i < NWAIT; i++) {
        struct waiter *w = &R->w[i];
        if (w->state == W_ARMED && w->kind == kind && w->idx == idx && w->semnum == semnum &&
            w->zero == zero && alive(w->pid))
            n++;
    }
    return n;
}

static int deadline_in(const struct lx_timespec *rel, struct timespec *at)
{
    if (rel->tv_sec < 0 || rel->tv_nsec < 0 || rel->tv_nsec >= 1000000000)
        return -1;
    clock_gettime(CLOCK_MONOTONIC, at);
    at->tv_sec += rel->tv_sec;
    at->tv_nsec += rel->tv_nsec;
    if (at->tv_nsec >= 1000000000) {
        at->tv_sec++;
        at->tv_nsec -= 1000000000;
    }
    return 0;
}

static int sem_wait_mono(sem_t *s, const struct timespec *at)
{
#ifdef __QNX__
    return sem_timedwait_monotonic(s, at);
#else
    return sem_clockwait(s, CLOCK_MONOTONIC, at);
#endif
}

/* Called and returns with the registry locked: wait for a change to the
 * object, a signal or the deadline. 0 (look again), -EINTR or -EAGAIN
 * (the deadline passed). */
static long wait_change(int kind, int idx, int semnum, int zero, const struct timespec *at)
{
    struct waiter *w = NULL;
    for (int pass = 0; pass < 2 && !w; pass++)
        for (int i = 0; i < NWAIT && !w; i++)
            if (R->w[i].state == W_FREE || (pass == 1 && !alive(R->w[i].pid)))
                w = &R->w[i];
    struct lx_thread *t = lx_thread_self();
    if (!w) { /* all slots taken: wait in a short slice instead */
        reg_unlock();
        lx_signal_block_begin(t);
        if (!(t->pending & ~t->sigmask))
            usleep(2000);
        lx_signal_block_end();
        reg_lock();
        if (t->pending & ~t->sigmask)
            return -LX_EINTR;
        struct timespec n;
        clock_gettime(CLOCK_MONOTONIC, &n);
        return at && (n.tv_sec > at->tv_sec || (n.tv_sec == at->tv_sec && n.tv_nsec >= at->tv_nsec))
                   ? -LX_EAGAIN : 0;
    }
    while (sem_trywait(&w->sem) == 0)
        ;
    w->pid = getpid();
    w->kind = kind;
    w->idx = idx;
    w->semnum = semnum;
    w->zero = zero;
    w->state = W_ARMED;
    reg_unlock();

    t->futex_wait_sem = &w->sem; /* a guest signal posts it (signal.c) */
    t->futex_waiting = 1;
    lx_signal_block_begin(t);
    int err = 0;
    if (!(t->pending & ~t->sigmask)) {
        int r = at ? sem_wait_mono(&w->sem, at) : sem_wait(&w->sem);
        err = r < 0 ? errno : 0;
    }
    lx_signal_block_end();
    t->futex_waiting = 0;
    t->futex_wait_sem = NULL;

    reg_lock();
    int woken = w->state == W_POSTED;
    w->state = W_FREE;
    while (sem_trywait(&w->sem) == 0)
        ;
    if (woken)
        return 0;
    if (t->pending & ~t->sigmask)
        return -LX_EINTR;
    return err == ETIMEDOUT ? -LX_EAGAIN : 0;
}

/* ---- shared memory ------------------------------------------------------------ */

static void shm_name(int idx, uint16_t seq, char *out, size_t cap)
{
    snprintf(out, cap, "/qsl-sysv-shm.%u-%d-%u", (unsigned)lx_euid(), idx, (unsigned)seq);
}

static uint64_t shm_nattch(int idx)
{
    uint64_t n = 0;
    uint16_t seq = R->shm[idx].p.seq;
    for (int i = 0; i < NATT; i++) {
        struct att *a = &R->att[i];
        if (!a->count || a->idx != idx || a->seq != seq)
            continue;
        if (!alive(a->pid)) {
            a->count = 0; /* it died without exiting */
            continue;
        }
        n += (uint64_t)a->count;
    }
    return n;
}

static void att_add(int pid, int idx, uint16_t seq, int delta)
{
    struct att *free_one = NULL;
    for (int i = 0; i < NATT; i++) {
        struct att *a = &R->att[i];
        if (a->count && a->pid == pid && a->idx == idx && a->seq == seq) {
            a->count += delta;
            return;
        }
        if (!a->count && !free_one)
            free_one = a;
    }
    if (delta > 0 && free_one)
        *free_one = (struct att){pid, idx, delta, seq};
}

/* Free a removed segment once nothing has it attached. */
static void shm_reap(int idx)
{
    struct shmseg *s = &R->shm[idx];
    if (!s->p.live || !(s->p.mode & LX_SHM_DEST) || shm_nattch(idx))
        return;
    char name[64];
    shm_name(idx, s->p.seq, name, sizeof(name));
    shm_unlink(name);
    s->p.live = 0;
}

static void shm_reap_all(void)
{
    for (int i = 0; i < SHMMNI; i++)
        shm_reap(i);
}

static uint64_t shm_pages_total(void)
{
    uint64_t n = 0;
    for (int i = 0; i < SHMMNI; i++)
        if (R->shm[i].p.live)
            n += (R->shm[i].size + 4095) / 4096;
    return n;
}

static long shm_check(int idx, long size)
{
    return (uint64_t)size > R->shm[idx].size ? -LX_EINVAL : 0;
}

static long shm_create(int idx, int key, int flg, long size)
{
    if (flg & 04000) /* SHM_HUGETLB: no hugetlbfs (/proc/config.gz) */
        return -LX_EINVAL;
    if (size < 1 || (uint64_t)size > L.shmmax)
        return -LX_EINVAL;
    if (idx >= L.shmmni || shm_pages_total() + ((uint64_t)size + 4095) / 4096 > L.shmall)
        return -LX_ENOSPC;
    struct shmseg *s = &R->shm[idx];
    char name[64];
    shm_name(idx, (uint16_t)(s->p.seq + 1), name, sizeof(name));
    int fd = shm_open(name, O_RDWR | O_CREAT | O_EXCL, 0600);
    if (fd < 0 && errno == EEXIST) { /* left by a registry before this one */
        shm_unlink(name);
        fd = shm_open(name, O_RDWR | O_CREAT | O_EXCL, 0600);
    }
    if (fd < 0)
        return lx_err(errno);
    fchmod(fd, 0600);
    if (ftruncate(fd, (off_t)size) < 0) {
        close(fd);
        shm_unlink(name);
        return -LX_ENOMEM;
    }
    close(fd);
    perm_new(&s->p, key, flg);
    s->size = (uint64_t)size;
    s->atime = s->dtime = 0;
    s->ctime = now();
    s->cpid = getpid();
    s->lpid = 0;
    return 0;
}

long lx_sys_shmget(long *a)
{
    int key = (int)a[0], flg = (int)a[2];
    long size = (long)a[1];
    long e = reg_lock();
    if (e)
        return e;
    shm_reap_all();
    long idx = ipc_get(R->shm, sizeof(R->shm[0]), SHMMNI, key, flg, shm_check, size, shm_create);
    long r = idx < 0 ? idx : ipc_id(&R->shm[idx].p, (int)idx);
    reg_unlock();
    return r;
}

long lx_sys_shmat(long *a)
{
    long id = a[0];
    uintptr_t addr = (uintptr_t)a[1];
    int flg = (int)a[2];
    if (addr & (SHMLBA - 1)) {
        if (!(flg & LX_SHM_RND))
            return -LX_EINVAL;
        addr &= ~(uintptr_t)(SHMLBA - 1);
    }
    if (!addr && (flg & LX_SHM_REMAP))
        return -LX_EINVAL;
    long e = reg_lock();
    if (e)
        return e;
    int idx = find_id(R->shm, sizeof(R->shm[0]), SHMMNI, id);
    long r;
    if (idx < 0) {
        r = -LX_EINVAL;
        goto out;
    }
    struct shmseg *s = &R->shm[idx];
    int ro = (flg & LX_SHM_RDONLY) != 0;
    if (!perm_ok(&s->p, ro ? 0444 : 0666) || ((flg & LX_SHM_EXEC) && !perm_ok(&s->p, 0111))) {
        r = -LX_EACCES;
        goto out;
    }
    if (nlocal == NLOCAL) {
        r = -LX_EMFILE;
        goto out;
    }
    char name[64];
    shm_name(idx, s->p.seq, name, sizeof(name));
    int fd = shm_open(name, ro ? O_RDONLY : O_RDWR, 0);
    if (fd < 0) {
        r = -LX_EIDRM;
        goto out;
    }
    size_t len = (size_t)((s->size + 4095) & ~4095ull);
    long prot = LX_PROT_READ | (ro ? 0 : LX_PROT_WRITE) | ((flg & LX_SHM_EXEC) ? LX_PROT_EXEC : 0);
    long flags = LX_MAP_SHARED;
    if (addr)
        flags |= (flg & LX_SHM_REMAP) ? LX_MAP_FIXED : LX_MAP_FIXED_NOREPLACE;
    long m[6] = {(long)addr, (long)len, prot, flags, fd, 0};
    r = lx_sys_mmap(m);
    close(fd);
    if (r == -LX_EEXIST)
        r = -LX_EINVAL;
    if (r < 0 && r > -4096)
        goto out;
    local[nlocal++] = (typeof(local[0])){(uintptr_t)r, len, idx, s->p.seq};
    att_add(getpid(), idx, s->p.seq, 1);
    s->atime = now();
    s->lpid = getpid();
out:
    reg_unlock();
    return r;
}

long lx_sys_shmdt(long *a)
{
    uintptr_t addr = (uintptr_t)a[0];
    long e = reg_lock();
    if (e)
        return e;
    long r = -LX_EINVAL;
    for (int i = 0; i < nlocal; i++) {
        if (local[i].addr != addr)
            continue;
        long m[6] = {(long)addr, (long)local[i].len};
        lx_sys_munmap(m);
        int idx = local[i].idx;
        uint16_t seq = local[i].seq;
        local[i] = local[--nlocal];
        att_add(getpid(), idx, seq, -1);
        struct shmseg *s = &R->shm[idx];
        if (s->p.live && s->p.seq == seq) {
            s->dtime = now();
            s->lpid = getpid();
            shm_reap(idx);
        }
        r = 0;
        break;
    }
    reg_unlock();
    return r;
}

static void shm_out(int idx, struct lx_shmid64_ds *o)
{
    struct shmseg *s = &R->shm[idx];
    memset(o, 0, sizeof(*o));
    perm_out(&s->p, idx, &o->perm);
    o->segsz = s->size;
    o->atime = s->atime;
    o->dtime = s->dtime;
    o->ctime = s->ctime;
    o->cpid = (int32_t)lx_pid_out(s->cpid);
    o->lpid = (int32_t)lx_pid_out(s->lpid);
    o->nattch = shm_nattch(idx);
}

long lx_sys_shmctl(long *a)
{
    long id = a[0];
    int cmd = (int)a[1] & ~LX_IPC_64;
    void *buf = (void *)a[2];
    union {
        struct lx_shminfo64 info;
        struct lx_shm_info usage;
        struct lx_shmid64_ds ds;
    } o;
    size_t olen = 0;
    struct lx_shmid64_ds in;
    if (cmd == LX_IPC_SET)
        memcpy(&in, buf, sizeof(in)); /* guest memory only with no lock held (EFAULT) */
    long e = reg_lock();
    if (e)
        return e;
    long r = 0;
    shm_reap_all();
    switch (cmd) {
    case LX_IPC_INFO: {
        o.info = (struct lx_shminfo64){L.shmmax, 1, (uint64_t)L.shmmni, NLOCAL, L.shmall, {0}};
        olen = sizeof(o.info);
        r = max_idx(R->shm, sizeof(R->shm[0]), SHMMNI);
        goto out;
    }
    case LX_SHM_INFO: {
        memset(&o.usage, 0, sizeof(o.usage));
        for (int k = 0; k < SHMMNI; k++)
            if (R->shm[k].p.live)
                o.usage.used_ids++;
        o.usage.shm_tot = o.usage.shm_rss = shm_pages_total();
        olen = sizeof(o.usage);
        r = max_idx(R->shm, sizeof(R->shm[0]), SHMMNI);
        goto out;
    }
    case LX_SHM_STAT:
    case LX_SHM_STAT_ANY: {
        id = id < 0 ? -1 : id % SEQ_MUL; /* an index; an id's own is taken */
        if (id < 0 || id >= SHMMNI || !R->shm[id].p.live) {
            r = -LX_EINVAL;
            goto out;
        }
        if (cmd == LX_SHM_STAT && !perm_ok(&R->shm[id].p, 0444)) {
            r = -LX_EACCES;
            goto out;
        }
        shm_out((int)id, &o.ds);
        olen = sizeof(o.ds);
        r = ipc_id(&R->shm[id].p, (int)id);
        goto out;
    }
    }
    int idx = find_id(R->shm, sizeof(R->shm[0]), SHMMNI, id);
    if (idx < 0) {
        r = -LX_EINVAL;
        goto out;
    }
    struct shmseg *s = &R->shm[idx];
    switch (cmd) {
    case LX_IPC_STAT: {
        if (!perm_ok(&s->p, 0444)) {
            r = -LX_EACCES;
            break;
        }
        shm_out(idx, &o.ds);
        olen = sizeof(o.ds);
        break;
    }
    case LX_IPC_SET: {
        if (!owner(&s->p)) {
            r = -LX_EPERM;
            break;
        }
        perm_set(&s->p, &in.perm);
        s->ctime = now();
        break;
    }
    case LX_IPC_RMID:
        if (!owner(&s->p)) {
            r = -LX_EPERM;
            break;
        }
        s->p.mode |= LX_SHM_DEST;
        s->p.key = LX_IPC_PRIVATE; /* as Linux: the key is free again */
        shm_reap(idx);
        break;
    case LX_SHM_LOCK:
    case LX_SHM_UNLOCK:
        if (!owner(&s->p)) {
            r = -LX_EPERM;
            break;
        }
        if (cmd == LX_SHM_LOCK)
            s->p.mode |= LX_SHM_LOCKED;
        else
            s->p.mode &= ~(uint32_t)LX_SHM_LOCKED;
        break;
    default:
        r = -LX_EINVAL;
    }
out:
    reg_unlock();
    if (r >= 0 && olen)
        memcpy(buf, &o, olen);
    return r;
}

/* ---- semaphores --------------------------------------------------------------- */

static void undo_drop(int idx, uint16_t seq, int num) /* num < 0: the whole set */
{
    for (int i = 0; i < NUNDO; i++) {
        struct undo *u = &R->undo[i];
        if (u->pid && u->idx == idx && u->seq == seq && (num < 0 || u->num == num))
            u->pid = 0;
    }
}

/* Apply and drop the adjustments of processes that are gone (`pid` 0) or
 * of this one (`pid`, at exit). */
static void undo_apply(int pid)
{
    int checked = 0;
    for (int i = 0; i < NUNDO; i++) {
        struct undo *u = &R->undo[i];
        if (!u->pid)
            continue;
        if (pid ? u->pid != pid : (u->pid == getpid() || (u->pid == checked) || alive(u->pid)))
            continue;
        checked = u->pid;
        struct semset *s = &R->sem[u->idx];
        if (s->p.live && s->p.seq == u->seq && u->num < s->nsems) {
            int v = s->s[u->num].val + u->adj;
            s->s[u->num].val = v < 0 ? 0 : v > SEMVMX ? SEMVMX : v;
            s->s[u->num].pid = u->pid;
            wake_all(K_SEM, u->idx);
        }
        u->pid = 0;
    }
}

static long sem_check(int idx, long nsems) { return nsems > R->sem[idx].nsems ? -LX_EINVAL : 0; }

static long sem_create(int idx, int key, int flg, long nsems)
{
    if (nsems < 1)
        return -LX_EINVAL;
    int total = 0;
    for (int i = 0; i < SEMMNI; i++)
        if (R->sem[i].p.live)
            total += R->sem[i].nsems;
    if (idx >= L.sem[3] || total + nsems > L.sem[1])
        return -LX_ENOSPC;
    struct semset *s = &R->sem[idx];
    perm_new(&s->p, key, flg);
    s->nsems = (int)nsems;
    memset(s->s, 0, sizeof(s->s));
    s->otime = 0;
    s->ctime = now();
    return 0;
}

long lx_sys_semget(long *a)
{
    int key = (int)a[0], flg = (int)a[2];
    long nsems = (int)a[1];
    if (nsems < 0 || nsems > SEMMSL)
        return -LX_EINVAL;
    long e = reg_lock();
    if (e)
        return e;
    undo_apply(0);
    if (nsems > L.sem[0]) {
        reg_unlock();
        return -LX_EINVAL;
    }
    long idx = ipc_get(R->sem, sizeof(R->sem[0]), SEMMNI, key, flg, sem_check, nsems, sem_create);
    long r = idx < 0 ? idx : ipc_id(&R->sem[idx].p, (int)idx);
    reg_unlock();
    return r;
}

static void sem_out(int idx, struct lx_semid64_ds *o)
{
    struct semset *s = &R->sem[idx];
    memset(o, 0, sizeof(*o));
    perm_out(&s->p, idx, &o->perm);
    o->otime = s->otime;
    o->ctime = s->ctime;
    o->nsems = (uint64_t)s->nsems;
}

static void sem_info(struct lx_seminfo *i, int usage)
{
    *i = (struct lx_seminfo){L.sem[1], L.sem[3], L.sem[1], L.sem[1], L.sem[0], L.sem[2], L.sem[2], 20, SEMVMX, SEMAEM};
    if (usage) { /* SEM_INFO: sets and semaphores in use */
        i->semusz = i->semaem = 0;
        for (int k = 0; k < SEMMNI; k++)
            if (R->sem[k].p.live) {
                i->semusz++;
                i->semaem += R->sem[k].nsems;
            }
    }
}

long lx_sys_semctl(long *a)
{
    long id = a[0];
    int num = (int)a[1], cmd = (int)a[2] & ~LX_IPC_64;
    void *buf = (void *)a[3];
    union {
        struct lx_seminfo info;
        struct lx_semid64_ds ds;
        uint16_t vals[SEMMSL];
    } o, in;
    size_t olen = 0;
    int nsets = 0;
    /* Guest memory only with no lock held (a fault is EFAULT). SETALL's
     * length is the set's: read it, then the values, then check again. */
    if (cmd == LX_IPC_SET)
        memcpy(&in.ds, buf, sizeof(in.ds));
    long e = reg_lock();
    if (e)
        return e;
    if (cmd == LX_SETALL) {
        int idx = find_id(R->sem, sizeof(R->sem[0]), SEMMNI, id);
        nsets = idx < 0 ? 0 : R->sem[idx].nsems;
        reg_unlock();
        if (nsets)
            memcpy(in.vals, buf, sizeof(uint16_t) * (size_t)nsets);
        reg_lock();
    }
    undo_apply(0);
    long r = 0;
    switch (cmd) {
    case LX_IPC_INFO:
    case LX_SEM_INFO:
        sem_info(&o.info, cmd == LX_SEM_INFO);
        olen = sizeof(o.info);
        r = max_idx(R->sem, sizeof(R->sem[0]), SEMMNI);
        goto out;
    case LX_SEM_STAT:
    case LX_SEM_STAT_ANY:
        id = id < 0 ? -1 : id % SEQ_MUL; /* an index; an id's own is taken */
        if (id < 0 || id >= SEMMNI || !R->sem[id].p.live) {
            r = -LX_EINVAL;
            goto out;
        }
        if (cmd == LX_SEM_STAT && !perm_ok(&R->sem[id].p, 0444)) {
            r = -LX_EACCES;
            goto out;
        }
        sem_out((int)id, &o.ds);
        olen = sizeof(o.ds);
        r = ipc_id(&R->sem[id].p, (int)id);
        goto out;
    }
    int idx = find_id(R->sem, sizeof(R->sem[0]), SEMMNI, id);
    if (idx < 0) {
        r = -LX_EINVAL;
        goto out;
    }
    struct semset *s = &R->sem[idx];
    switch (cmd) {
    case LX_IPC_STAT:
        if (!perm_ok(&s->p, 0444)) {
            r = -LX_EACCES;
            break;
        }
        sem_out(idx, &o.ds);
        olen = sizeof(o.ds);
        break;
    case LX_IPC_SET:
        if (!owner(&s->p)) {
            r = -LX_EPERM;
            break;
        }
        perm_set(&s->p, &in.ds.perm);
        s->ctime = now();
        break;
    case LX_IPC_RMID:
        if (!owner(&s->p)) {
            r = -LX_EPERM;
            break;
        }
        s->p.live = 0;
        undo_drop(idx, s->p.seq, -1);
        wake_all(K_SEM, idx);
        break;
    case LX_GETVAL:
    case LX_GETPID:
    case LX_GETNCNT:
    case LX_GETZCNT:
        if (num < 0 || num >= s->nsems) {
            r = -LX_EINVAL;
            break;
        }
        if (!perm_ok(&s->p, 0444)) {
            r = -LX_EACCES;
            break;
        }
        r = cmd == LX_GETVAL   ? s->s[num].val
            : cmd == LX_GETPID ? lx_pid_out(s->s[num].pid)
                               : count_waiters(K_SEM, idx, num, cmd == LX_GETZCNT);
        break;
    case LX_GETALL:
        if (!perm_ok(&s->p, 0444)) {
            r = -LX_EACCES;
            break;
        }
        for (int i = 0; i < s->nsems; i++)
            o.vals[i] = (uint16_t)s->s[i].val;
        olen = sizeof(uint16_t) * (size_t)s->nsems;
        break;
    case LX_SETVAL: {
        if (num < 0 || num >= s->nsems) {
            r = -LX_EINVAL;
            break;
        }
        if (!perm_ok(&s->p, 0222)) {
            r = -LX_EACCES;
            break;
        }
        int v = (int)(long)buf; /* union semun's val, passed in the register */
        if (v < 0 || v > SEMVMX) {
            r = -LX_ERANGE;
            break;
        }
        s->s[num].val = v;
        s->s[num].pid = getpid();
        undo_drop(idx, s->p.seq, num);
        s->ctime = now();
        wake_all(K_SEM, idx);
        break;
    }
    case LX_SETALL:
        if (!perm_ok(&s->p, 0222)) {
            r = -LX_EACCES;
            break;
        }
        if (s->nsems != nsets) { /* changed while we read the values */
            r = -LX_EIDRM;
            break;
        }
        for (int i = 0; i < s->nsems; i++)
            if (in.vals[i] > SEMVMX) {
                r = -LX_ERANGE;
                goto out;
            }
        for (int i = 0; i < s->nsems; i++) {
            s->s[i].val = in.vals[i];
            s->s[i].pid = getpid();
        }
        undo_drop(idx, s->p.seq, -1);
        s->ctime = now();
        wake_all(K_SEM, idx);
        break;
    default:
        r = -LX_EINVAL;
    }
out:
    reg_unlock();
    if (r >= 0 && olen)
        memcpy(buf, &o, olen);
    return r;
}

static struct undo *undo_find(int idx, uint16_t seq, int num, int make)
{
    struct undo *free_one = NULL;
    int pid = getpid();
    for (int i = 0; i < NUNDO; i++) {
        struct undo *u = &R->undo[i];
        if (u->pid == pid && u->idx == idx && u->seq == seq && u->num == num)
            return u;
        if (!u->pid && !free_one)
            free_one = u;
    }
    if (!make || !free_one)
        return NULL;
    *free_one = (struct undo){pid, idx, 0, seq, (uint16_t)num};
    return free_one;
}

/* Try the operations as one: 0 (done), 1 (op `*blocked` must wait) or -errno. */
static long sem_try(int idx, const struct lx_sembuf *ops, int n, int *blocked)
{
    struct semset *s = &R->sem[idx];
    int val[SEMMSL];
    for (int i = 0; i < s->nsems; i++)
        val[i] = s->s[i].val;
    for (int i = 0; i < n; i++) {
        int v = val[ops[i].num] + ops[i].op;
        if (ops[i].op == 0 ? val[ops[i].num] != 0 : v < 0) {
            *blocked = i;
            return 1;
        }
        if (v > SEMVMX)
            return -LX_ERANGE;
        if (ops[i].flg & LX_SEM_UNDO) {
            struct undo *u = undo_find(idx, s->p.seq, ops[i].num, 0);
            int adj = (u ? u->adj : 0) - ops[i].op;
            if (adj < -SEMAEM - 1 || adj > SEMAEM)
                return -LX_ERANGE;
        }
        val[ops[i].num] = v;
    }
    for (int i = 0; i < n; i++) {
        if ((ops[i].flg & LX_SEM_UNDO) && ops[i].op) {
            struct undo *u = undo_find(idx, s->p.seq, ops[i].num, 1);
            if (!u)
                return -LX_ENOSPC;
        }
    }
    int pid = getpid(), changed = 0;
    for (int i = 0; i < n; i++) {
        struct sem1 *m = &s->s[ops[i].num];
        changed |= ops[i].op != 0;
        m->val += ops[i].op;
        m->pid = pid;
        if ((ops[i].flg & LX_SEM_UNDO) && ops[i].op)
            undo_find(idx, s->p.seq, ops[i].num, 1)->adj -= ops[i].op; /* made above */
    }
    /* Adjustments back at zero give their entry up: only now, as two
     * operations of one call may share an entry. */
    for (int i = 0; i < n; i++) {
        struct undo *u = (ops[i].flg & LX_SEM_UNDO) ? undo_find(idx, s->p.seq, ops[i].num, 0) : NULL;
        if (u && !u->adj)
            u->pid = 0;
    }
    s->otime = now();
    if (changed)
        wake_all(K_SEM, idx);
    return 0;
}

static long do_semop(long id, const struct lx_sembuf *gops, long nsops, const struct lx_timespec *timeout)
{
    if (nsops < 1)
        return -LX_EINVAL;
    if (nsops > SEMOPM)
        return -LX_E2BIG;
    struct lx_sembuf ops[SEMOPM];
    memcpy(ops, gops, sizeof(ops[0]) * (size_t)nsops);
    struct timespec at, *atp = NULL;
    if (timeout) {
        if (deadline_in(timeout, &at) < 0)
            return -LX_EINVAL;
        atp = &at;
    }
    int max = 0, alter = 0;
    for (long i = 0; i < nsops; i++) {
        if (ops[i].num > max)
            max = ops[i].num;
        alter |= ops[i].op != 0;
    }
    long e = reg_lock();
    if (e)
        return e;
    int idx = find_id(R->sem, sizeof(R->sem[0]), SEMMNI, id);
    long r;
    if (idx < 0) {
        r = -LX_EINVAL;
        goto out;
    }
    uint16_t seq = R->sem[idx].p.seq;
    if (nsops > L.sem[2]) {
        r = -LX_E2BIG;
        goto out;
    }
    if (max >= R->sem[idx].nsems) {
        r = -LX_EFBIG;
        goto out;
    }
    if (!perm_ok(&R->sem[idx].p, alter ? 0222 : 0444)) {
        r = -LX_EACCES;
        goto out;
    }
    for (;;) {
        int blocked = 0;
        r = sem_try(idx, ops, (int)nsops, &blocked);
        if (r != 1)
            break;
        if (ops[blocked].flg & LX_IPC_NOWAIT) {
            r = -LX_EAGAIN;
            break;
        }
        undo_apply(0); /* a holder that was killed may be what we wait for */
        r = sem_try(idx, ops, (int)nsops, &blocked);
        if (r != 1)
            break;
        r = wait_change(K_SEM, idx, ops[blocked].num, ops[blocked].op == 0, atp);
        if (!R->sem[idx].p.live || R->sem[idx].p.seq != seq) {
            r = -LX_EIDRM;
            break;
        }
        if (r < 0)
            break;
    }
out:
    reg_unlock();
    return r;
}

long lx_sys_semop(long *a) { return do_semop(a[0], (const struct lx_sembuf *)a[1], a[2], NULL); }

long lx_sys_semtimedop(long *a)
{
    return do_semop(a[0], (const struct lx_sembuf *)a[1], a[2], (const struct lx_timespec *)a[3]);
}

/* ---- message queues ----------------------------------------------------------- */

static size_t rec_size(size_t len) { return sizeof(struct msgrec) + ((len + 7) & ~(size_t)7); }

static long msg_create(int idx, int key, int flg, long arg)
{
    (void)arg;
    if (idx >= L.msgmni)
        return -LX_ENOSPC;
    struct msgq *q = &R->msg[idx];
    perm_new(&q->p, key, flg);
    q->stime = q->rtime = 0;
    q->ctime = now();
    q->cbytes = q->qnum = 0;
    q->qbytes = (uint64_t)L.msgmnb;
    q->lspid = q->lrpid = 0;
    q->used = 0;
    return 0;
}

long lx_sys_msgget(long *a)
{
    int key = (int)a[0], flg = (int)a[1];
    long e = reg_lock();
    if (e)
        return e;
    long idx = ipc_get(R->msg, sizeof(R->msg[0]), MSGMNI, key, flg, NULL, 0, msg_create);
    long r = idx < 0 ? idx : ipc_id(&R->msg[idx].p, (int)idx);
    reg_unlock();
    return r;
}

long lx_sys_msgsnd(long *a)
{
    long id = a[0];
    const unsigned char *gp = (const unsigned char *)a[1];
    long sz = a[2];
    int flg = (int)a[3];
    if (sz < 0 || sz > MSGMAX)
        return -LX_EINVAL;
    int64_t type;
    memcpy(&type, gp, sizeof(type));
    if (type < 1)
        return -LX_EINVAL;
    unsigned char text[MSGMAX];
    memcpy(text, gp + sizeof(int64_t), (size_t)sz);
    long e = reg_lock();
    if (e)
        return e;
    int idx = find_id(R->msg, sizeof(R->msg[0]), MSGMNI, id);
    long r;
    if (idx < 0) {
        r = -LX_EINVAL;
        goto out;
    }
    uint16_t seq = R->msg[idx].p.seq;
    if (sz > L.msgmax) {
        r = -LX_EINVAL;
        goto out;
    }
    if (!perm_ok(&R->msg[idx].p, 0222)) {
        r = -LX_EACCES;
        goto out;
    }
    for (;;) {
        struct msgq *q = &R->msg[idx];
        size_t rs = rec_size((size_t)sz);
        if (q->cbytes + (uint64_t)sz <= q->qbytes && q->qnum + 1 <= q->qbytes && q->used + rs <= MSG_ARENA) {
            struct msgrec h = {type, (uint32_t)sz, 0};
            memcpy(q->arena + q->used, &h, sizeof(h));
            memcpy(q->arena + q->used + sizeof(h), text, (size_t)sz);
            q->used += (uint32_t)rs;
            q->cbytes += (uint64_t)sz;
            q->qnum++;
            q->lspid = getpid();
            q->stime = now();
            wake_all(K_MSG, idx);
            r = 0;
            break;
        }
        if (flg & LX_IPC_NOWAIT) {
            r = -LX_EAGAIN;
            break;
        }
        r = wait_change(K_MSG, idx, 0, 0, NULL);
        if (!R->msg[idx].p.live || R->msg[idx].p.seq != seq) {
            r = -LX_EIDRM;
            break;
        }
        if (r < 0)
            break;
    }
out:
    reg_unlock();
    return r;
}

/* The offset of the message msgrcv takes, or -1. */
static long msg_pick(const struct msgq *q, long typ, int except)
{
    long best = -1;
    int64_t best_type = 0;
    int64_t lim = typ == LONG_MIN ? INT64_MAX : -typ;
    for (uint32_t off = 0; off < q->used;) {
        struct msgrec h;
        memcpy(&h, q->arena + off, sizeof(h));
        if (typ == 0)
            return off;
        if (typ > 0 && (except ? h.type != typ : h.type == typ))
            return off;
        if (typ < 0 && h.type <= lim && (best < 0 || h.type < best_type)) {
            best = off;
            best_type = h.type;
        }
        off += (uint32_t)rec_size(h.len);
    }
    return best;
}

long lx_sys_msgrcv(long *a)
{
    long id = a[0];
    unsigned char *gp = (unsigned char *)a[1];
    long sz = a[2], typ = a[3];
    int flg = (int)a[4];
    if (sz < 0)
        return -LX_EINVAL;
    if (flg & LX_MSG_COPY)
        return -LX_ENOSYS; /* CONFIG_CHECKPOINT_RESTORE is off (/proc/config.gz) */
    unsigned char text[MSGMAX];
    int64_t type = 0;
    long e = reg_lock();
    if (e)
        return e;
    int idx = find_id(R->msg, sizeof(R->msg[0]), MSGMNI, id);
    long r;
    if (idx < 0) {
        r = -LX_EINVAL;
        goto out;
    }
    uint16_t seq = R->msg[idx].p.seq;
    if (!perm_ok(&R->msg[idx].p, 0444)) {
        r = -LX_EACCES;
        goto out;
    }
    for (;;) {
        struct msgq *q = &R->msg[idx];
        long off = msg_pick(q, typ, (flg & LX_MSG_EXCEPT) != 0);
        if (off >= 0) {
            struct msgrec h;
            memcpy(&h, q->arena + off, sizeof(h));
            if ((long)h.len > sz && !(flg & LX_MSG_NOERROR)) {
                r = -LX_E2BIG;
                break;
            }
            size_t n = (long)h.len < sz ? h.len : (size_t)sz;
            memcpy(text, q->arena + off + sizeof(h), n);
            type = h.type;
            size_t rs = rec_size(h.len);
            memmove(q->arena + off, q->arena + off + rs, q->used - (size_t)off - rs);
            q->used -= (uint32_t)rs;
            q->cbytes -= h.len;
            q->qnum--;
            q->lrpid = getpid();
            q->rtime = now();
            wake_all(K_MSG, idx);
            r = (long)n;
            break;
        }
        if (flg & LX_IPC_NOWAIT) {
            r = -LX_ENOMSG;
            break;
        }
        r = wait_change(K_MSG, idx, 0, 0, NULL);
        if (!R->msg[idx].p.live || R->msg[idx].p.seq != seq) {
            r = -LX_EIDRM;
            break;
        }
        if (r < 0)
            break;
    }
out:
    reg_unlock();
    if (r >= 0) {
        memcpy(gp, &type, sizeof(type));
        memcpy(gp + sizeof(int64_t), text, (size_t)r);
    }
    return r;
}

static void msg_out(int idx, struct lx_msqid64_ds *o)
{
    struct msgq *q = &R->msg[idx];
    memset(o, 0, sizeof(*o));
    perm_out(&q->p, idx, &o->perm);
    o->stime = q->stime;
    o->rtime = q->rtime;
    o->ctime = q->ctime;
    o->cbytes = q->cbytes;
    o->qnum = q->qnum;
    o->qbytes = q->qbytes;
    o->lspid = (int32_t)lx_pid_out(q->lspid);
    o->lrpid = (int32_t)lx_pid_out(q->lrpid);
}

long lx_sys_msgctl(long *a)
{
    long id = a[0];
    int cmd = (int)a[1] & ~LX_IPC_64;
    void *buf = (void *)a[2];
    union {
        struct lx_msginfo info;
        struct lx_msqid64_ds ds;
    } o;
    size_t olen = 0;
    struct lx_msqid64_ds in;
    if (cmd == LX_IPC_SET)
        memcpy(&in, buf, sizeof(in)); /* guest memory only with no lock held (EFAULT) */
    long e = reg_lock();
    if (e)
        return e;
    long r = 0;
    switch (cmd) {
    case LX_IPC_INFO:
    case LX_MSG_INFO:
        o.info = (struct lx_msginfo){L.msgmni * L.msgmnb / 1024, L.msgmnb, L.msgmax, L.msgmnb, L.msgmni, 16, L.msgmnb, 0xffff};
        if (cmd == LX_MSG_INFO) { /* queues, messages and bytes in use */
            o.info.msgpool = o.info.msgmap = o.info.msgtql = 0;
            for (int k = 0; k < MSGMNI; k++)
                if (R->msg[k].p.live) {
                    o.info.msgpool++;
                    o.info.msgmap += (int)R->msg[k].qnum;
                    o.info.msgtql += (int)R->msg[k].cbytes;
                }
        }
        olen = sizeof(o.info);
        r = max_idx(R->msg, sizeof(R->msg[0]), MSGMNI);
        goto out;
    case LX_MSG_STAT:
    case LX_MSG_STAT_ANY:
        id = id < 0 ? -1 : id % SEQ_MUL; /* an index; an id's own is taken */
        if (id < 0 || id >= MSGMNI || !R->msg[id].p.live) {
            r = -LX_EINVAL;
            goto out;
        }
        if (cmd == LX_MSG_STAT && !perm_ok(&R->msg[id].p, 0444)) {
            r = -LX_EACCES;
            goto out;
        }
        msg_out((int)id, &o.ds);
        olen = sizeof(o.ds);
        r = ipc_id(&R->msg[id].p, (int)id);
        goto out;
    }
    int idx = find_id(R->msg, sizeof(R->msg[0]), MSGMNI, id);
    if (idx < 0) {
        r = -LX_EINVAL;
        goto out;
    }
    struct msgq *q = &R->msg[idx];
    switch (cmd) {
    case LX_IPC_STAT:
        if (!perm_ok(&q->p, 0444)) {
            r = -LX_EACCES;
            break;
        }
        msg_out(idx, &o.ds);
        olen = sizeof(o.ds);
        break;
    case LX_IPC_SET:
        if (!owner(&q->p)) {
            r = -LX_EPERM;
            break;
        }
        if (in.qbytes > (uint64_t)L.msgmnb && !lx_cred_root()) {
            r = -LX_EPERM;
            break;
        }
        perm_set(&q->p, &in.perm);
        q->qbytes = in.qbytes;
        q->ctime = now();
        wake_all(K_MSG, idx);
        break;
    case LX_IPC_RMID:
        if (!owner(&q->p)) {
            r = -LX_EPERM;
            break;
        }
        q->p.live = 0;
        wake_all(K_MSG, idx);
        break;
    default:
        r = -LX_EINVAL;
    }
out:
    reg_unlock();
    if (r >= 0 && olen)
        memcpy(buf, &o, olen);
    return r;
}

/* ---- process lifetime --------------------------------------------------------- */

/* A forked child has its parent's attachments (the mappings came along). */
void lx_sysv_after_fork(void)
{
    if (!R || !nlocal)
        return;
    reg_lock();
    int k = 0;
    for (int i = 0; i < nlocal; i++) {
        struct shmseg *s = &R->shm[local[i].idx];
        if (!s->p.live || s->p.seq != local[i].seq)
            continue;
        att_add(getpid(), local[i].idx, local[i].seq, 1);
        local[k++] = local[i];
    }
    nlocal = k;
    reg_unlock();
}

/* execve drops the attachments (`leaving`); if it fails they are back. */
void lx_sysv_exec(int leaving)
{
    if (!R || !nlocal)
        return;
    reg_lock();
    for (int i = 0; i < nlocal; i++)
        att_add(getpid(), local[i].idx, local[i].seq, leaving ? -1 : 1);
    if (leaving)
        shm_reap_all();
    reg_unlock();
}

void lx_sysv_exit(void)
{
    if (!R)
        return;
    reg_lock();
    for (int i = 0; i < nlocal; i++)
        att_add(getpid(), local[i].idx, local[i].seq, -1);
    nlocal = 0;
    shm_reap_all();
    undo_apply(getpid());
    reg_unlock();
}

/* ---- /proc/sysvipc ----------------------------------------------------------- */

size_t lx_sysv_proc(int which, char *out, size_t cap)
{
    size_t n = 0;
#define OUT(...)                                                                     \
    do {                                                                             \
        int k_ = snprintf(out + n, n < cap ? cap - n : 0, __VA_ARGS__);              \
        if (k_ > 0)                                                                  \
            n += (size_t)k_;                                                         \
    } while (0)
    if (which == K_SHM)
        OUT("       key      shmid perms                  size  cpid  lpid nattch   uid   gid  cuid  cgid"
            "      atime      dtime      ctime                   rss                  swap\n");
    else if (which == K_SEM)
        OUT("       key      semid perms      nsems   uid   gid  cuid  cgid      otime      ctime\n");
    else
        OUT("       key      msqid perms      cbytes       qnum lspid lrpid   uid   gid  cuid  cgid"
            "      stime      rtime      ctime\n");
    if (reg_lock())
        return n < cap ? n : cap;
    if (which == K_SHM) {
        shm_reap_all();
        for (int i = 0; i < SHMMNI; i++) {
            struct shmseg *s = &R->shm[i];
            if (s->p.live)
                OUT("%10d %10d  %4o %21llu %5d %5d  %5llu %5u %5u %5u %5u %10lld %10lld %10lld %21llu %21d\n",
                    s->p.key, ipc_id(&s->p, i), s->p.mode, (unsigned long long)s->size, (int)lx_pid_out(s->cpid), (int)lx_pid_out(s->lpid),
                    (unsigned long long)shm_nattch(i), s->p.uid, s->p.gid, s->p.cuid, s->p.cgid,
                    (long long)s->atime, (long long)s->dtime, (long long)s->ctime,
                    (unsigned long long)(s->size + 4095) / 4096 * 4096, 0);
        }
    } else if (which == K_SEM) {
        for (int i = 0; i < SEMMNI; i++) {
            struct semset *s = &R->sem[i];
            if (s->p.live)
                OUT("%10d %10d  %4o %10d %5u %5u %5u %5u %10lld %10lld\n", s->p.key, ipc_id(&s->p, i),
                    s->p.mode, s->nsems, s->p.uid, s->p.gid, s->p.cuid, s->p.cgid, (long long)s->otime,
                    (long long)s->ctime);
        }
    } else {
        for (int i = 0; i < MSGMNI; i++) {
            struct msgq *q = &R->msg[i];
            if (q->p.live)
                OUT("%10d %10d  %4o  %10llu %10llu %5d %5d %5u %5u %5u %5u %10lld %10lld %10lld\n", q->p.key,
                    ipc_id(&q->p, i), q->p.mode, (unsigned long long)q->cbytes, (unsigned long long)q->qnum,
                    (int)lx_pid_out(q->lspid), (int)lx_pid_out(q->lrpid), q->p.uid, q->p.gid, q->p.cuid, q->p.cgid, (long long)q->stime,
                    (long long)q->rtime, (long long)q->ctime);
        }
    }
    reg_unlock();
#undef OUT
    return n < cap ? n : cap;
}

/* ---- /proc/sys/kernel ---------------------------------------------------------- */

/* Read (`set` NULL: the value into `out`) or set one of the limits. */
long lx_sysv_tunable(const char *name, const char *set, char *out, size_t cap)
{
    long e = reg_lock();
    if (e)
        return e;
    struct limits l = L;
    long r = 0;
    if (!set) {
        if (strcmp(name, "sem") == 0)
            snprintf(out, cap, "%d\t%d\t%d\t%d\n", l.sem[0], l.sem[1], l.sem[2], l.sem[3]);
        else if (strcmp(name, "shmmax") == 0 || strcmp(name, "shmall") == 0)
            snprintf(out, cap, "%llu\n", (unsigned long long)(name[3] == 'm' ? l.shmmax : l.shmall));
        else
            snprintf(out, cap, "%d\n", strcmp(name, "shmmni") == 0   ? l.shmmni
                                         : strcmp(name, "msgmax") == 0 ? l.msgmax
                                         : strcmp(name, "msgmnb") == 0 ? l.msgmnb
                                                                       : l.msgmni);
        goto out;
    }
    if (!lx_cred_root()) {
        r = -LX_EACCES;
        goto out;
    }
    unsigned long long v = 0;
    int s[4];
    if (strcmp(name, "sem") == 0) {
        if (sscanf(set, "%d %d %d %d", &s[0], &s[1], &s[2], &s[3]) != 4 || s[0] < 1 || s[0] > SEMMSL ||
            s[1] < 1 || s[1] > SEMMNS || s[2] < 1 || s[2] > SEMOPM || s[3] < 1 || s[3] > SEMMNI) {
            r = -LX_EINVAL;
            goto out;
        }
        memcpy(l.sem, s, sizeof(s));
    } else if (sscanf(set, "%llu", &v) != 1 || v < 1) {
        r = -LX_EINVAL;
        goto out;
    } else if (strcmp(name, "shmmax") == 0) {
        l.shmmax = v;
    } else if (strcmp(name, "shmall") == 0) {
        l.shmall = v;
    } else if (v > (strcmp(name, "shmmni") == 0   ? SHMMNI
                    : strcmp(name, "msgmax") == 0 ? MSGMAX
                    : strcmp(name, "msgmnb") == 0 ? MSG_ARENA / 2
                                                  : MSGMNI)) {
        r = -LX_EINVAL; /* past what the registry holds */
        goto out;
    } else {
        int32_t *f = strcmp(name, "shmmni") == 0   ? &l.shmmni
                     : strcmp(name, "msgmax") == 0 ? &l.msgmax
                     : strcmp(name, "msgmnb") == 0 ? &l.msgmnb
                                                   : &l.msgmni;
        *f = (int32_t)v;
    }
    L = l;
out:
    reg_unlock();
    return r;
}
