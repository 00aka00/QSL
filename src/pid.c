/*
 * Process and thread ids between the guest and the host.
 *
 * QNX numbers a process gen << 13 | slot, the slot's generation counting
 * the processes it has held, so on a busy system its pids soon pass 2^30.
 * Linux's stay below (pid_max is at most 2^22), and robust and
 * priority-inheritance mutexes keep the owner's thread id in the low 30
 * bits of the lock word: with a larger id they see an owner that died.
 *
 * Processes: the guest sees a host pid's low 29 bits. A slot holds one
 * process at a time, so no two live processes share a guest pid, and a
 * guest pid names one of four host pids: whichever exists. Ids from 2^30
 * up are the host's own (what native QNX tools print) and pass through.
 *
 * Threads other than a process's first: ids from 2^29 to 2^30, so that
 * they are never another process's pid, handed out from a table in shared
 * memory (one for each QNX user, as the shared futexes', futex.c) that
 * records each one's process. A thread gives its id back when it ends;
 * those of a process that died are taken back by the next one to look,
 * and those left by threads that execve ended, by the new program's first
 * thread. Without the table, a thread's id is the pid plus a count.
 */
#include "qsl.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define PID_BITS 0x1fffffffL /* the guest's part of a host pid */
#define TID_BASE 0x20000000L
#define TID_SLOTS 65536
#define TID_MAGIC 0x71736c74u
#define NO_PID ((pid_t)0x7fffffff) /* slot 8191: never one QNX hands out first */

long lx_pid_out(long host)
{
    return host > 0 ? host & PID_BITS : host;
}

/* Does host process `p` (group `-p`) exist? A zombie does: its slot is
 * still taken. */
static int exists(pid_t p)
{
    return kill(p, 0) == 0 || errno == EPERM;
}

/* ---- the thread id table ------------------------------------------------ */

static struct tidtab {
    uint32_t magic, ready;
    int32_t owner[TID_SLOTS]; /* host pid, 0 free */
} *tt;
static pthread_once_t tt_once = PTHREAD_ONCE_INIT;

static void tt_attach(void)
{
    char name[40];
    snprintf(name, sizeof(name), "/qsl-tids-1.%u", (unsigned)lx_euid());
    int fd = shm_open(name, O_RDWR | O_CREAT | O_EXCL, 0600);
    int creator = fd >= 0;
    if (!creator)
        fd = shm_open(name, O_RDWR, 0);
    if (fd < 0)
        return;
    struct stat st;
    if (creator) {
        fchmod(fd, 0600);
        if (ftruncate(fd, sizeof(struct tidtab)) < 0) {
            close(fd);
            shm_unlink(name);
            return;
        }
    } else { /* its creator may still be sizing it */
        for (int i = 0; i < 1000 && (fstat(fd, &st) < 0 || (size_t)st.st_size < sizeof(struct tidtab)); i++)
            usleep(1000);
        if (fstat(fd, &st) < 0 || (size_t)st.st_size < sizeof(struct tidtab)) {
            close(fd);
            return;
        }
    }
    void *p = mmap(NULL, sizeof(struct tidtab), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (p == MAP_FAILED)
        return;
    struct tidtab *t = p;
    if (creator) {
        t->magic = TID_MAGIC;
        __atomic_store_n(&t->ready, 1, __ATOMIC_RELEASE);
    } else {
        for (int i = 0; i < 1000 && !__atomic_load_n(&t->ready, __ATOMIC_ACQUIRE); i++)
            usleep(1000);
        if (!__atomic_load_n(&t->ready, __ATOMIC_ACQUIRE) || t->magic != TID_MAGIC) {
            munmap(p, sizeof(struct tidtab));
            return;
        }
    }
    /* Ids this pid still holds are from before an execve: its threads are
     * gone. (A forked child shares the parent's attachment, not this.) */
    pid_t me = getpid();
    for (int i = 0; i < TID_SLOTS; i++)
        if (__atomic_load_n(&t->owner[i], __ATOMIC_RELAXED) == me)
            __atomic_store_n(&t->owner[i], 0, __ATOMIC_RELEASE);
    tt = t;
}

int lx_tid_alloc(void)
{
    pthread_once(&tt_once, tt_attach);
    if (!tt)
        return 0;
    static unsigned hint; /* where to look first: processes start apart */
    pid_t me = getpid();
    unsigned start = __atomic_load_n(&hint, __ATOMIC_RELAXED);
    if (!start)
        start = (unsigned)me * 2654435761u;
    for (int pass = 0; pass < 2; pass++)
        for (unsigned k = 0; k < TID_SLOTS; k++) {
            unsigned i = (start + k) % TID_SLOTS;
            int32_t o = __atomic_load_n(&tt->owner[i], __ATOMIC_RELAXED);
            if (o == 0 || (pass == 1 && o != me && !exists(o))) {
                if (__atomic_compare_exchange_n(&tt->owner[i], &o, me, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                    __atomic_store_n(&hint, i + 1 ? i + 1 : 1, __ATOMIC_RELAXED);
                    return (int)(TID_BASE + i);
                }
            }
        }
    return 0;
}

void lx_tid_free(int tid)
{
    if (!tt || tid < TID_BASE || tid >= TID_BASE + TID_SLOTS)
        return;
    int32_t me = getpid();
    __atomic_compare_exchange_n(&tt->owner[tid - TID_BASE], &me, 0, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
}

/* The process of another process's thread, NO_PID if none. */
static pid_t tid_owner(long tid)
{
    pthread_once(&tt_once, tt_attach);
    if (!tt || tid >= TID_BASE + TID_SLOTS)
        return NO_PID;
    int32_t o = __atomic_load_n(&tt->owner[tid - TID_BASE], __ATOMIC_ACQUIRE);
    int e = errno;
    pid_t r = o > 0 && exists(o) ? o : NO_PID;
    errno = e;
    return r;
}

/* ---- guest ids to host ones -------------------------------------------- */

static pid_t unfold(long guest, int group)
{
    if (guest <= 0 || guest > 0x3fffffffL)
        return (pid_t)guest; /* 0, negatives as they are; host ids above */
    if (guest >= TID_BASE) {
        /* A thread: on Linux its id also names its process (not a group). */
        if (group)
            return NO_PID;
        return lx_thread_find((int)guest) ? getpid() : tid_owner(guest);
    }
    /* (Not getppid() or getpgrp(): on QNX each asks the process manager,
     * which costs more than the kill(0) below.) */
    pid_t self = getpid();
    if (!group && lx_pid_out(self) == guest)
        return self;
    /* The four candidates, this process's high bits first: processes made
     * about the same time share them. */
    int e = errno;
    long mine = (long)self & ~PID_BITS;
    pid_t r = (pid_t)(guest | mine);
    for (long k = 0; k < 4; k++) {
        pid_t c = (pid_t)(guest | (mine ^ (k << 29)));
        if (exists(group ? -c : c)) {
            r = c;
            break;
        }
    }
    errno = e;
    return r;
}

pid_t lx_pid_in(long guest)
{
    return unfold(guest, 0);
}

pid_t lx_pgid_in(long guest)
{
    return unfold(guest, 1);
}

/* A pid argument of kill, wait4 and the like: a process, 0 or -1 as they
 * are, a process group as its negation. */
pid_t lx_pid_arg(long guest)
{
    if (guest > 0)
        return lx_pid_in(guest);
    if (guest < -1 && guest >= -0x3fffffffL)
        return -lx_pgid_in(-guest);
    return (pid_t)guest;
}
