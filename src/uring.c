/* io_uring: submission and completion rings shared with the program.
 *
 * io_uring_setup makes the rings in an anonymous shared memory object, and
 * an mmap of the ring descriptor maps that object, so the program and the
 * runtime see the same rings. io_uring_enter takes the submitted entries
 * and carries each out with the handler of the plain call (read, sendmsg,
 * openat, statx ...): on files, and on anything that is ready, right away.
 * What would wait (a read from a socket or pipe with nothing to read, a
 * poll, a timeout, an accept) goes to a worker thread per ring, which
 * waits for all of them with one poll and finishes each when it can. Linked
 * entries run in order: what follows one that waits waits with it.
 *
 * SQPOLL: there is no kernel thread to look at the submission ring, so
 * IORING_SQ_NEED_WAKEUP stays set, and liburing (and every program that
 * follows the protocol) calls io_uring_enter to submit. Buffer selection,
 * multishot receive and accept, zero-copy sends, futex and waitid
 * operations are not offered; IORING_REGISTER_PROBE says so, and they
 * complete with -EINVAL, as on a kernel without them.
 */
#define _GNU_SOURCE
#include "lx_sys.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <semaphore.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* ---- the ABI (linux/io_uring.h) ---------------------------------------------- */

struct sqe {
    uint8_t opcode, flags;
    uint16_t ioprio;
    int32_t fd;
    uint64_t off;        /* or addr2 */
    uint64_t addr;       /* or splice_off_in */
    uint32_t len;
    uint32_t op_flags;   /* rw_flags, poll32_events, msg_flags, timeout_flags, ... */
    uint64_t user_data;
    uint16_t buf_index, personality;
    int32_t file_index;  /* or splice_fd_in, addr_len */
    uint64_t addr3, pad2;
};

struct cqe {
    uint64_t user_data;
    int32_t res;
    uint32_t flags;
};

enum {
    OP_NOP, OP_READV, OP_WRITEV, OP_FSYNC, OP_READ_FIXED, OP_WRITE_FIXED, OP_POLL_ADD, OP_POLL_REMOVE,
    OP_SYNC_FILE_RANGE, OP_SENDMSG, OP_RECVMSG, OP_TIMEOUT, OP_TIMEOUT_REMOVE, OP_ACCEPT, OP_ASYNC_CANCEL,
    OP_LINK_TIMEOUT, OP_CONNECT, OP_FALLOCATE, OP_OPENAT, OP_CLOSE, OP_FILES_UPDATE, OP_STATX, OP_READ,
    OP_WRITE, OP_FADVISE, OP_MADVISE, OP_SEND, OP_RECV, OP_OPENAT2, OP_EPOLL_CTL, OP_SPLICE,
    OP_PROVIDE_BUFFERS, OP_REMOVE_BUFFERS, OP_TEE, OP_SHUTDOWN, OP_RENAMEAT, OP_UNLINKAT, OP_MKDIRAT,
    OP_SYMLINKAT, OP_LINKAT, OP_MSG_RING, OP_FSETXATTR, OP_SETXATTR, OP_FGETXATTR, OP_GETXATTR, OP_SOCKET,
    OP_URING_CMD, OP_SEND_ZC, OP_SENDMSG_ZC, OP_READ_MULTISHOT, OP_WAITID, OP_FUTEX_WAIT, OP_FUTEX_WAKE,
    OP_FUTEX_WAITV, OP_FIXED_FD_INSTALL, OP_FTRUNCATE, OP_BIND, OP_LISTEN, OP_LAST
};

/* sqe flags */
#define SQE_FIXED_FILE 1
#define SQE_IO_DRAIN 2
#define SQE_IO_LINK 4
#define SQE_IO_HARDLINK 8
#define SQE_ASYNC 16
#define SQE_BUFFER_SELECT 32
#define SQE_CQE_SKIP_SUCCESS 64

/* setup flags */
#define SETUP_IOPOLL 1u
#define SETUP_SQPOLL 2u
#define SETUP_SQ_AFF 4u
#define SETUP_CQSIZE 8u
#define SETUP_CLAMP 16u
#define SETUP_ATTACH_WQ 32u
#define SETUP_R_DISABLED 64u
#define SETUP_SUBMIT_ALL 128u
#define SETUP_COOP_TASKRUN 256u
#define SETUP_TASKRUN_FLAG 512u
#define SETUP_SQE128 1024u
#define SETUP_CQE32 2048u
#define SETUP_SINGLE_ISSUER 4096u
#define SETUP_DEFER_TASKRUN 8192u
#define SETUP_NO_SQARRAY 65536u
#define SETUP_KNOWN (SETUP_IOPOLL | SETUP_SQPOLL | SETUP_SQ_AFF | SETUP_CQSIZE | SETUP_CLAMP | SETUP_ATTACH_WQ | \
                     SETUP_R_DISABLED | SETUP_SUBMIT_ALL | SETUP_COOP_TASKRUN | SETUP_TASKRUN_FLAG |             \
                     SETUP_SQE128 | SETUP_CQE32 | SETUP_SINGLE_ISSUER | SETUP_DEFER_TASKRUN | SETUP_NO_SQARRAY)

#define FEAT_SINGLE_MMAP 1u
#define FEAT_NODROP 2u
#define FEAT_SUBMIT_STABLE 4u
#define FEAT_RW_CUR_POS 8u
#define FEAT_CUR_PERSONALITY 16u
#define FEAT_FAST_POLL 32u
#define FEAT_POLL_32BITS 64u
#define FEAT_SQPOLL_NONFIXED 128u
#define FEAT_EXT_ARG 256u
#define FEAT_NATIVE_WORKERS 512u
#define FEAT_CQE_SKIP 2048u
#define FEAT_LINKED_FILE 4096u

#define ENTER_GETEVENTS 1u
#define ENTER_SQ_WAKEUP 2u
#define ENTER_SQ_WAIT 4u
#define ENTER_EXT_ARG 8u
#define ENTER_REGISTERED_RING 16u

#define SQ_NEED_WAKEUP 1u
#define SQ_CQ_OVERFLOW 2u

#define CQE_F_MORE 2u

#define OFF_SQ_RING 0ull
#define OFF_CQ_RING 0x8000000ull
#define OFF_SQES 0x10000000ull

#define LX_MSG_DONTWAIT 0x40
#define POLL_ADD_MULTI 1u
#define TIMEOUT_ABS 1u
#define TIMEOUT_ETIME_SUCCESS 32u
#define FSYNC_DATASYNC 1u
#define CANCEL_ALL 1u
#define CANCEL_FD 2u
#define CANCEL_ANY 4u

struct sqring_off {
    uint32_t head, tail, ring_mask, ring_entries, flags, dropped, array, resv1;
    uint64_t user_addr;
};
struct cqring_off {
    uint32_t head, tail, ring_mask, ring_entries, overflow, cqes, flags, resv1;
    uint64_t user_addr;
};
struct params {
    uint32_t sq_entries, cq_entries, flags, sq_thread_cpu, sq_thread_idle, features, wq_fd, resv[3];
    struct sqring_off sq_off;
    struct cqring_off cq_off;
};

/* The rings, in one region: */
enum {
    R_SQ_HEAD = 0, R_SQ_TAIL = 4, R_CQ_HEAD = 8, R_CQ_TAIL = 12, R_SQ_MASK = 16, R_CQ_MASK = 20,
    R_SQ_ENTRIES = 24, R_CQ_ENTRIES = 28, R_SQ_DROPPED = 32, R_SQ_FLAGS = 36, R_CQ_FLAGS = 40,
    R_CQ_OVERFLOW = 44, R_CQES = 64
};

/* ---- the ring object ------------------------------------------------------------ */

struct job {
    struct sqe s;
    int fd;                 /* resolved (fixed files), or -1 */
    short wait;             /* host poll events it waits for; 0: a timer only */
    int64_t deadline;       /* CLOCK_MONOTONIC ns, 0: none */
    unsigned count, seen;   /* OP_TIMEOUT: completions to wait for, seen so far */
    int connecting;         /* OP_CONNECT in progress */
    uint32_t posted;        /* multishot poll: CQ tail after its last event */
    struct job *rest;       /* linked entries that follow it */
    struct job *timeout;    /* its LINK_TIMEOUT */
    struct job *next;
};

struct ovf {
    struct cqe c;
    struct ovf *next;
};

struct ring {
    struct lx_fdobj obj;
    int signal_fd;              /* runtime end of the pair */
    int guest_fd;               /* a runtime copy of the guest's end, for waiting */
    int mem_fd;
    unsigned char *mem;
    size_t rings_size, sqes_off, total;
    unsigned sq_entries, cq_entries, sqe_size, cqe_size;
    uint32_t flags;
    int enabled;
    pthread_mutex_t lock;       /* the completion ring, the jobs, the overflow */
    struct job *jobs;           /* waiting, oldest first */
    struct ovf *ovf, **ovf_tail;
    int eventfd, eventfd_async;
    int *files;
    unsigned nfiles;
    int worker, dying, wake[2];
    sem_t gone;
    unsigned personalities;
};

static inline uint32_t *R32(struct ring *r, unsigned off) { return (uint32_t *)(r->mem + off); }

static int64_t now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}

static void worker_kick(struct ring *r)
{
    if (r->worker)
        (void)!write(r->wake[1], "x", 1);
}

/* Under r->lock. */
static void post_locked(struct ring *r, uint64_t ud, int32_t res, uint32_t flags, int async)
{
    uint32_t head = __atomic_load_n(R32(r, R_CQ_HEAD), __ATOMIC_ACQUIRE);
    uint32_t tail = *R32(r, R_CQ_TAIL);
    if (r->ovf || tail - head >= r->cq_entries) {
        struct ovf *o = malloc(sizeof(*o));
        if (!o) {
            __atomic_add_fetch(R32(r, R_CQ_OVERFLOW), 1, __ATOMIC_RELAXED);
            return;
        }
        o->c = (struct cqe){ud, res, flags};
        o->next = NULL;
        *r->ovf_tail = o;
        r->ovf_tail = &o->next;
        __atomic_or_fetch(R32(r, R_SQ_FLAGS), SQ_CQ_OVERFLOW, __ATOMIC_RELEASE);
    } else {
        struct cqe *c = (struct cqe *)(r->mem + R_CQES + (size_t)(tail & (r->cq_entries - 1)) * r->cqe_size);
        memset(c, 0, r->cqe_size);
        *c = (struct cqe){ud, res, flags};
        __atomic_store_n(R32(r, R_CQ_TAIL), tail + 1, __ATOMIC_RELEASE);
    }
    send(r->signal_fd, "x", 1, MSG_DONTWAIT);
    if (r->eventfd >= 0 && (async || !r->eventfd_async)) {
        uint64_t one = 1;
        long b[6] = {r->eventfd, (long)&one, 8, 0, 0, 0};
        lx_dispatch(LX_NR_write, b);
    }
    /* OP_TIMEOUT with a count: one more completion seen */
    for (struct job *j = r->jobs; j; j = j->next)
        if (j->s.opcode == OP_TIMEOUT && j->count && ++j->seen >= j->count) {
            j->deadline = 1; /* due now: the worker completes it with 0 */
            worker_kick(r);
        }
}

static void post(struct ring *r, uint64_t ud, int32_t res, uint32_t flags, int async)
{
    pthread_mutex_lock(&r->lock);
    post_locked(r, ud, res, flags, async);
    pthread_mutex_unlock(&r->lock);
}

static void flush_overflow(struct ring *r)
{
    pthread_mutex_lock(&r->lock);
    while (r->ovf) {
        uint32_t head = __atomic_load_n(R32(r, R_CQ_HEAD), __ATOMIC_ACQUIRE);
        uint32_t tail = *R32(r, R_CQ_TAIL);
        if (tail - head >= r->cq_entries)
            break;
        struct ovf *o = r->ovf;
        r->ovf = o->next;
        if (!r->ovf)
            r->ovf_tail = &r->ovf;
        struct cqe *c = (struct cqe *)(r->mem + R_CQES + (size_t)(tail & (r->cq_entries - 1)) * r->cqe_size);
        memset(c, 0, r->cqe_size);
        *c = o->c;
        __atomic_store_n(R32(r, R_CQ_TAIL), tail + 1, __ATOMIC_RELEASE);
        free(o);
    }
    if (!r->ovf)
        __atomic_and_fetch(R32(r, R_SQ_FLAGS), ~SQ_CQ_OVERFLOW, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&r->lock);
}

static unsigned cq_ready(struct ring *r)
{
    return __atomic_load_n(R32(r, R_CQ_TAIL), __ATOMIC_ACQUIRE) - __atomic_load_n(R32(r, R_CQ_HEAD), __ATOMIC_ACQUIRE);
}

/* The readiness byte on the guest's end means "completions to look at":
 * taken off while the ring is empty (sys_event.c asks before it polls). */
static void settle(struct ring *r)
{
    char buf[64];
    if (cq_ready(r) == 0 && !r->ovf)
        while (recv(r->guest_fd, buf, sizeof(buf), MSG_DONTWAIT) > 0)
            ;
}

/* ---- carrying out one entry ---------------------------------------------------- */

enum { DONE, WAIT };

static int is_file(int fd)
{
    struct stat st;
    return fstat(fd, &st) == 0 && (S_ISREG(st.st_mode) || S_ISDIR(st.st_mode) || S_ISBLK(st.st_mode));
}

static int ready(int fd, short ev)
{
    struct pollfd p = {fd, ev, 0};
    return poll(&p, 1, 0) > 0;
}

static long sys(long nr, long a0, long a1, long a2, long a3, long a4, long a5)
{
    long b[6] = {a0, a1, a2, a3, a4, a5};
    return lx_dispatch(nr, b);
}

static long rw(struct job *j, int writing)
{
    const struct sqe *s = &j->s;
    int vec = s->opcode == OP_READV || s->opcode == OP_WRITEV;
    if (vec)
        return sys(writing ? LX_NR_pwritev2 : LX_NR_preadv2, j->fd, (long)s->addr, s->len, (long)s->off, 0,
                   s->op_flags);
    if (s->op_flags)
        return -LX_EINVAL;
    if (s->off == UINT64_MAX)
        return sys(writing ? LX_NR_write : LX_NR_read, j->fd, (long)s->addr, s->len, 0, 0, 0);
    return sys(writing ? LX_NR_pwrite64 : LX_NR_pread64, j->fd, (long)s->addr, s->len, (long)s->off, 0, 0);
}

static long xattr(const struct sqe *s, int fd)
{
    const char *name = (const char *)s->addr, *path = (const char *)s->addr3;
    long value = (long)s->off;
    switch (s->opcode) {
    case OP_FSETXATTR: return sys(LX_NR_fsetxattr, fd, (long)name, value, s->len, s->op_flags, 0);
    case OP_SETXATTR: return sys(LX_NR_setxattr, (long)path, (long)name, value, s->len, s->op_flags, 0);
    case OP_FGETXATTR: return sys(LX_NR_fgetxattr, fd, (long)name, value, s->len, 0, 0);
    default: return sys(LX_NR_getxattr, (long)path, (long)name, value, s->len, 0, 0);
    }
}

/* The operations that may wait, tried without waiting: WAIT if they would. */
static int try_io(struct job *j, long *res, int first)
{
    const struct sqe *s = &j->s;
    short ev = 0;
    switch (s->opcode) {
    case OP_READ: case OP_READV: case OP_READ_FIXED: case OP_RECV: case OP_RECVMSG: case OP_ACCEPT:
        ev = POLLIN;
        break;
    case OP_WRITE: case OP_WRITEV: case OP_WRITE_FIXED: case OP_SEND: case OP_SENDMSG:
        ev = POLLOUT;
        break;
    }
    int file = (s->opcode == OP_READ || s->opcode == OP_READV || s->opcode == OP_READ_FIXED ||
                s->opcode == OP_WRITE || s->opcode == OP_WRITEV || s->opcode == OP_WRITE_FIXED) && is_file(j->fd);
    if (!file && !ready(j->fd, ev)) {
        j->wait = ev;
        return WAIT;
    }
    switch (s->opcode) {
    case OP_READ: case OP_READV: case OP_READ_FIXED: *res = rw(j, 0); break;
    case OP_WRITE: case OP_WRITEV: case OP_WRITE_FIXED: *res = rw(j, 1); break;
    case OP_RECV: *res = sys(LX_NR_recvfrom, j->fd, (long)s->addr, s->len, s->op_flags | LX_MSG_DONTWAIT, 0, 0); break;
    case OP_SEND: *res = sys(LX_NR_sendto, j->fd, (long)s->addr, s->len, s->op_flags | LX_MSG_DONTWAIT, 0, 0); break;
    case OP_RECVMSG: *res = sys(LX_NR_recvmsg, j->fd, (long)s->addr, s->op_flags | LX_MSG_DONTWAIT, 0, 0, 0); break;
    case OP_SENDMSG: *res = sys(LX_NR_sendmsg, j->fd, (long)s->addr, s->op_flags | LX_MSG_DONTWAIT, 0, 0, 0); break;
    case OP_ACCEPT: {
        int nb = fcntl(j->fd, F_GETFL);
        if (nb >= 0 && !(nb & O_NONBLOCK))
            fcntl(j->fd, F_SETFL, nb | O_NONBLOCK);
        *res = sys(LX_NR_accept4, j->fd, (long)s->addr, (long)s->off, s->op_flags, 0, 0);
        if (nb >= 0 && !(nb & O_NONBLOCK))
            fcntl(j->fd, F_SETFL, nb);
        break;
    }
    }
    (void)first;
    if (*res == -LX_EAGAIN && !file) {
        j->wait = ev;
        return WAIT;
    }
    return DONE;
}

/* Start one entry: DONE with *res, or WAIT (j->wait, j->deadline set). */
static int start(struct ring *r, struct job *j, long *res)
{
    const struct sqe *s = &j->s;
    j->fd = s->fd;
    if (s->flags & SQE_FIXED_FILE) {
        if ((unsigned)s->fd >= r->nfiles || r->files[s->fd] < 0) {
            *res = -LX_EBADF;
            return DONE;
        }
        j->fd = r->files[s->fd];
    }
    if (s->flags & SQE_BUFFER_SELECT) {
        *res = -LX_EINVAL;
        return DONE;
    }
    switch (s->opcode) {
    case OP_NOP:
        *res = 0;
        return DONE;
    case OP_READ: case OP_READV: case OP_READ_FIXED: case OP_WRITE: case OP_WRITEV: case OP_WRITE_FIXED:
    case OP_RECV: case OP_SEND: case OP_RECVMSG: case OP_SENDMSG:
        if ((s->opcode == OP_RECV || s->opcode == OP_RECVMSG) && (s->ioprio & 2)) { /* RECV_MULTISHOT */
            *res = -LX_EINVAL;
            return DONE;
        }
        return try_io(j, res, 1);
    case OP_ACCEPT:
        if (s->ioprio || s->file_index) { /* multishot, direct descriptors */
            *res = -LX_EINVAL;
            return DONE;
        }
        return try_io(j, res, 1);
    case OP_CONNECT:
        *res = sys(LX_NR_connect, j->fd, (long)s->addr, (long)s->off, 0, 0, 0);
        if (*res == -LX_EINPROGRESS) {
            j->connecting = 1;
            j->wait = POLLOUT;
            return WAIT;
        }
        return DONE;
    case OP_POLL_ADD: {
        uint32_t lx = s->op_flags;
        struct pollfd p = {j->fd, lx_poll_to_host(lx), 0};
        if (poll(&p, 1, 0) > 0 && !(s->len & POLL_ADD_MULTI)) {
            *res = (long)(lx_poll_from_host(p.revents) & (lx | 0x18));
            return DONE;
        }
        j->wait = p.events ? p.events : POLLIN;
        return WAIT;
    }
    case OP_TIMEOUT: {
        if (s->len != 1 || !s->addr) {
            *res = -LX_EINVAL;
            return DONE;
        }
        const struct lx_timespec *ts = (const struct lx_timespec *)s->addr;
        int64_t ns = ts->tv_sec * 1000000000 + ts->tv_nsec;
        if (s->op_flags & TIMEOUT_ABS) {
            struct timespec m, rt;
            int clk = (s->op_flags >> 2) & 3; /* BOOTTIME 4, REALTIME 8 */
            clock_gettime(CLOCK_MONOTONIC, &m);
            if (clk & 2) {
                clock_gettime(CLOCK_REALTIME, &rt);
                ns -= (int64_t)rt.tv_sec * 1000000000 + rt.tv_nsec;
            } else {
                ns -= (int64_t)m.tv_sec * 1000000000 + m.tv_nsec;
            }
        }
        j->deadline = now_ns() + (ns > 0 ? ns : 0);
        if (j->deadline <= 1)
            j->deadline = 2;
        j->count = (unsigned)s->off;
        j->fd = -1;
        return WAIT;
    }
    case OP_POLL_REMOVE: case OP_ASYNC_CANCEL: case OP_TIMEOUT_REMOVE:
        *res = -LX_ENOENT; /* (cancel() below handles them) */
        return DONE;
    case OP_LINK_TIMEOUT:
        *res = -LX_EINVAL; /* only right after a linked entry */
        return DONE;
    case OP_FSYNC:
        if (s->op_flags & ~FSYNC_DATASYNC) {
            *res = -LX_EINVAL;
            return DONE;
        }
        *res = sys((s->op_flags & FSYNC_DATASYNC) ? LX_NR_fdatasync : LX_NR_fsync, j->fd, 0, 0, 0, 0, 0);
        return DONE;
    case OP_SYNC_FILE_RANGE:
        *res = sys(LX_NR_sync_file_range, j->fd, (long)s->off, s->len, s->op_flags, 0, 0);
        return DONE;
    case OP_FALLOCATE:
        *res = sys(LX_NR_fallocate, j->fd, s->len, (long)s->off, (long)s->addr, 0, 0);
        return DONE;
    case OP_OPENAT:
        if (s->file_index) {
            *res = -LX_EINVAL;
            return DONE;
        }
        *res = sys(LX_NR_openat, s->fd, (long)s->addr, s->op_flags, s->len, 0, 0);
        return DONE;
    case OP_OPENAT2: {
        const uint64_t *how = (const uint64_t *)s->off; /* flags, mode, resolve */
        if (s->file_index || !how || s->len < 24) {
            *res = -LX_EINVAL;
            return DONE;
        }
        if (how[2]) {
            *res = -LX_EINVAL; /* RESOLVE_* restrictions are not offered */
            return DONE;
        }
        *res = sys(LX_NR_openat, s->fd, (long)s->addr, (long)how[0], (long)how[1], 0, 0);
        return DONE;
    }
    case OP_CLOSE:
        if (s->file_index || (s->flags & SQE_FIXED_FILE)) {
            *res = -LX_EINVAL;
            return DONE;
        }
        if (lx_fd_peek(s->fd) == &r->obj) {
            *res = -LX_EBADF;
            return DONE;
        }
        *res = sys(LX_NR_close, s->fd, 0, 0, 0, 0, 0);
        return DONE;
    case OP_STATX:
        *res = sys(LX_NR_statx, s->fd, (long)s->addr, s->op_flags, s->len, (long)s->off, 0);
        return DONE;
    case OP_FADVISE:
        *res = sys(LX_NR_fadvise64, j->fd, (long)s->off, s->len, s->op_flags, 0, 0);
        return DONE;
    case OP_MADVISE:
        *res = sys(LX_NR_madvise, (long)s->addr, s->len, s->op_flags, 0, 0, 0);
        return DONE;
    case OP_EPOLL_CTL:
        *res = sys(LX_NR_epoll_ctl, j->fd, s->len, (long)s->off, (long)s->addr, 0, 0);
        return DONE;
    case OP_SPLICE: {
        int64_t in_off = (int64_t)s->addr, out_off = (int64_t)s->off;
        *res = sys(LX_NR_splice, s->file_index, in_off == -1 ? 0 : (long)&in_off, j->fd,
                   out_off == -1 ? 0 : (long)&out_off, s->len, s->op_flags & ~0x80000000u);
        return DONE;
    }
    case OP_TEE:
        *res = sys(LX_NR_tee, s->file_index, j->fd, s->len, s->op_flags & ~0x80000000u, 0, 0);
        return DONE;
    case OP_SHUTDOWN:
        *res = sys(LX_NR_shutdown, j->fd, s->len, 0, 0, 0, 0);
        return DONE;
    case OP_RENAMEAT:
        *res = sys(LX_NR_renameat2, s->fd, (long)s->addr, (int)s->len, (long)s->off, s->op_flags, 0);
        return DONE;
    case OP_UNLINKAT:
        *res = sys(LX_NR_unlinkat, s->fd, (long)s->addr, s->op_flags, 0, 0, 0);
        return DONE;
    case OP_MKDIRAT:
        *res = sys(LX_NR_mkdirat, s->fd, (long)s->addr, s->len, 0, 0, 0);
        return DONE;
    case OP_SYMLINKAT:
        *res = sys(LX_NR_symlinkat, (long)s->addr, s->fd, (long)s->off, 0, 0, 0);
        return DONE;
    case OP_LINKAT:
        *res = sys(LX_NR_linkat, s->fd, (long)s->addr, (int)s->len, (long)s->off, s->op_flags, 0);
        return DONE;
    case OP_FSETXATTR: case OP_SETXATTR: case OP_FGETXATTR: case OP_GETXATTR:
        *res = xattr(s, j->fd);
        return DONE;
    case OP_SOCKET:
        if (s->op_flags || s->file_index) {
            *res = -LX_EINVAL;
            return DONE;
        }
        *res = sys(LX_NR_socket, s->fd, (long)s->off, s->len, 0, 0, 0);
        return DONE;
    case OP_FTRUNCATE:
        *res = sys(LX_NR_ftruncate, j->fd, (long)s->off, 0, 0, 0, 0);
        return DONE;
    case OP_BIND:
        *res = sys(LX_NR_bind, j->fd, (long)s->addr, (long)s->off, 0, 0, 0);
        return DONE;
    case OP_LISTEN:
        *res = sys(LX_NR_listen, j->fd, s->len, 0, 0, 0, 0);
        return DONE;
    case OP_FILES_UPDATE: {
        const int32_t *fds = (const int32_t *)s->addr;
        unsigned at = (unsigned)s->off, n = 0;
        pthread_mutex_lock(&r->lock);
        for (; n < s->len && at + n < r->nfiles; n++)
            if (fds[n] != -2) /* IORING_REGISTER_FILES_SKIP */
                r->files[at + n] = fds[n];
        pthread_mutex_unlock(&r->lock);
        *res = n ? (long)n : -LX_EINVAL;
        return DONE;
    }
    default:
        *res = -LX_EINVAL;
        return DONE;
    }
}

/* A waiting job whose descriptor is ready (or whose time is up): DONE with
 * *res, or WAIT again. */
static int resume(struct job *j, short revents, int timed_out, long *res)
{
    const struct sqe *s = &j->s;
    if (timed_out) {
        *res = s->opcode == OP_TIMEOUT ? ((j->count && j->seen >= j->count) ? 0 : -LX_ETIME) : -LX_ECANCELED;
        if (s->opcode == OP_TIMEOUT && *res == -LX_ETIME && (s->op_flags & TIMEOUT_ETIME_SUCCESS))
            *res = 0;
        return DONE;
    }
    if (s->opcode == OP_POLL_ADD) {
        *res = (long)(lx_poll_from_host(revents) & (s->op_flags | 0x18));
        return DONE;
    }
    if (j->connecting) {
        int err = 0;
        socklen_t len = sizeof(err);
        getsockopt(j->fd, SOL_SOCKET, SO_ERROR, &err, &len);
        *res = err ? lx_err(err) : 0;
        return DONE;
    }
    return try_io(j, res, 0);
}

/* ---- submission ------------------------------------------------------------ */

static void worker_start(struct ring *r);

/* After an entry finished with res: the rest of its chain. */
static void run_chain(struct ring *r, struct job *j, int async);

static void finish(struct ring *r, struct job *j, long res, int async)
{
    const struct sqe *s = &j->s;
    if (!((s->flags & SQE_CQE_SKIP_SUCCESS) && res >= 0))
        post(r, s->user_data, (int32_t)res, 0, async);
    if (j->timeout) { /* it ended before its link timeout */
        post(r, j->timeout->s.user_data, -LX_ECANCELED, 0, async);
        free(j->timeout);
        j->timeout = NULL;
    }
    struct job *rest = j->rest;
    j->rest = NULL;
    if (rest) {
        if (res < 0 && !(s->flags & SQE_IO_HARDLINK)) { /* a broken chain */
            while (rest) {
                struct job *n = rest->rest;
                post(r, rest->s.user_data, -LX_ECANCELED, 0, async);
                free(rest->timeout);
                free(rest);
                rest = n;
            }
        } else {
            run_chain(r, rest, async);
        }
    }
    free(j);
}

/* Enqueue a waiting job (and kick the worker). */
static void park(struct ring *r, struct job *j)
{
    if (j->timeout && !j->deadline) {
        const struct lx_timespec *ts = (const struct lx_timespec *)j->timeout->s.addr;
        j->deadline = now_ns() + (ts ? ts->tv_sec * 1000000000 + ts->tv_nsec : 0);
    }
    pthread_mutex_lock(&r->lock);
    j->next = NULL;
    struct job **pp = &r->jobs;
    while (*pp)
        pp = &(*pp)->next;
    *pp = j;
    pthread_mutex_unlock(&r->lock);
    worker_start(r);
    worker_kick(r);
}

static void run_chain(struct ring *r, struct job *j, int async)
{
    long res = 0;
    if (start(r, j, &res) == WAIT)
        park(r, j);
    else
        finish(r, j, res, async);
}

/* Cancel waiting jobs that match: the number cancelled. */
static int cancel(struct ring *r, uint64_t ud, int fd, unsigned flags, int only_op)
{
    int n = 0;
    pthread_mutex_lock(&r->lock);
    struct job **pp = &r->jobs, *gone = NULL;
    while (*pp) {
        struct job *j = *pp;
        int match = (flags & CANCEL_ANY) ? 1 : (flags & CANCEL_FD) ? j->fd == fd : j->s.user_data == ud;
        if (only_op >= 0 && j->s.opcode != only_op)
            match = 0;
        if (match) {
            *pp = j->next;
            j->next = gone;
            gone = j;
            n++;
            if (!(flags & (CANCEL_ALL | CANCEL_ANY)))
                break;
        } else {
            pp = &j->next;
        }
    }
    pthread_mutex_unlock(&r->lock);
    while (gone) {
        struct job *j = gone;
        gone = j->next;
        finish(r, j, -LX_ECANCELED, 0);
    }
    return n;
}

static long take_sqe(struct ring *r, uint32_t idx, struct job **out)
{
    if (idx >= r->sq_entries)
        return -1;
    struct job *j = calloc(1, sizeof(*j));
    if (!j)
        return -LX_ENOMEM;
    memcpy(&j->s, r->mem + r->sqes_off + (size_t)idx * r->sqe_size, sizeof(j->s));
    j->fd = -1;
    *out = j;
    return 0;
}

static long submit(struct ring *r, unsigned want)
{
    uint32_t head = *R32(r, R_SQ_HEAD);
    uint32_t tail = __atomic_load_n(R32(r, R_SQ_TAIL), __ATOMIC_ACQUIRE);
    unsigned avail = tail - head, done = 0;
    if (r->flags & SETUP_SQPOLL)
        want = avail;
    if (want > avail)
        want = avail;
    uint32_t *array = (uint32_t *)(r->mem + R_CQES + (size_t)r->cq_entries * r->cqe_size);
    struct job *chain = NULL, **link = &chain;
    while (done < want) {
        uint32_t slot = (head + done) & (r->sq_entries - 1);
        uint32_t idx = (r->flags & SETUP_NO_SQARRAY) ? slot : __atomic_load_n(&array[slot], __ATOMIC_RELAXED);
        struct job *j = NULL;
        long e = take_sqe(r, idx, &j);
        done++;
        if (e == -1) {
            __atomic_add_fetch(R32(r, R_SQ_DROPPED), 1, __ATOMIC_RELAXED);
            continue;
        }
        if (e < 0) {
            done--;
            break;
        }
        uint8_t op = j->s.opcode;
        if (op == OP_POLL_REMOVE || op == OP_ASYNC_CANCEL || op == OP_TIMEOUT_REMOVE) {
            int only = op == OP_POLL_REMOVE ? OP_POLL_ADD : op == OP_TIMEOUT_REMOVE ? OP_TIMEOUT : -1;
            unsigned cf = op == OP_ASYNC_CANCEL ? j->s.op_flags : 0;
            if (op == OP_TIMEOUT_REMOVE && j->s.op_flags) { /* updates are not offered */
                post(r, j->s.user_data, -LX_EINVAL, 0, 0);
                free(j);
                continue;
            }
            int n = cancel(r, j->s.addr, j->s.fd, cf, only);
            long res = n ? ((cf & (CANCEL_ALL | CANCEL_ANY)) ? n : 0) : -LX_ENOENT;
            if (!((j->s.flags & SQE_CQE_SKIP_SUCCESS) && res >= 0))
                post(r, j->s.user_data, (int32_t)res, 0, 0);
            free(j);
            continue;
        }
        if (op == OP_LINK_TIMEOUT) {
            /* belongs to the entry before it in the chain being built */
            struct job *prev = chain;
            while (prev && prev->rest)
                prev = prev->rest;
            if (!prev || prev->timeout) {
                post(r, j->s.user_data, -LX_EINVAL, 0, 0);
                free(j);
            } else {
                prev->timeout = j;
            }
            if (j->s.flags & (SQE_IO_LINK | SQE_IO_HARDLINK))
                continue;
        } else {
            *link = j;
            link = &j->rest;
            if (j->s.flags & (SQE_IO_LINK | SQE_IO_HARDLINK))
                continue;
        }
        if (j->s.flags & SQE_IO_DRAIN) { /* wait for everything before it */
            for (;;) {
                pthread_mutex_lock(&r->lock);
                int busy = r->jobs != NULL;
                pthread_mutex_unlock(&r->lock);
                if (!busy)
                    break;
                struct timespec d = {0, 1000000};
                nanosleep(&d, NULL);
            }
        }
        struct job *c = chain;
        chain = NULL;
        link = &chain;
        if (c)
            run_chain(r, c, 0);
    }
    if (chain) /* a chain that the submission ended in the middle of */
        run_chain(r, chain, 0);
    __atomic_store_n(R32(r, R_SQ_HEAD), head + done, __ATOMIC_RELEASE);
    return done;
}

/* ---- the worker ------------------------------------------------------------------ */

static void *work(void *arg)
{
    struct ring *r = arg;
    for (;;) {
        pthread_mutex_lock(&r->lock);
        if (r->dying) {
            pthread_mutex_unlock(&r->lock);
            break;
        }
        int n = 1;
        for (struct job *j = r->jobs; j; j = j->next)
            n++;
        struct pollfd *pf = calloc((size_t)n, sizeof(*pf));
        struct job **jv = calloc((size_t)n, sizeof(*jv));
        int64_t next = 0, now = now_ns();
        int k = 1;
        if (pf && jv) {
            pf[0].fd = r->wake[0];
            pf[0].events = POLLIN;
            uint32_t head = __atomic_load_n(R32(r, R_CQ_HEAD), __ATOMIC_ACQUIRE);
            for (struct job *j = r->jobs; j; j = j->next, k++) {
                jv[k] = j;
                pf[k].fd = j->wait && j->fd >= 0 ? j->fd : -1;
                pf[k].events = j->wait;
                if (j->posted && (int32_t)(head - j->posted) < 0) {
                    /* a multishot poll whose last event is still unread: Linux
                     * reports new readiness, not readiness that lasts */
                    pf[k].fd = -1;
                    if (!next || now + 5000000 < next)
                        next = now + 5000000;
                } else {
                    j->posted = 0;
                }
                if (j->deadline && (!next || j->deadline < next))
                    next = j->deadline;
            }
        }
        pthread_mutex_unlock(&r->lock);
        if (!pf || !jv) {
            free(pf);
            free(jv);
            struct timespec d = {0, 10000000};
            nanosleep(&d, NULL);
            continue;
        }
        int timeout = next ? (int)((next - now + 999999) / 1000000) : -1;
        if (next && timeout < 0)
            timeout = 0;
        int got = poll(pf, (nfds_t)k, timeout);
        if (got > 0 && (pf[0].revents & POLLIN)) {
            char buf[64];
            while (read(r->wake[0], buf, sizeof(buf)) == (ssize_t)sizeof(buf))
                ;
        }
        now = now_ns();
        for (int i = 1; i < k; i++) {
            struct job *j = jv[i];
            int due = j->deadline && j->deadline <= now;
            if (!due && !(got > 0 && pf[i].revents))
                continue;
            /* still waiting (not cancelled meanwhile)? take it off the list */
            pthread_mutex_lock(&r->lock);
            struct job **pp = &r->jobs;
            while (*pp && *pp != j)
                pp = &(*pp)->next;
            int mine = *pp == j;
            if (mine)
                *pp = j->next;
            pthread_mutex_unlock(&r->lock);
            if (!mine)
                continue;
            long res = 0;
            int timed_out = due && !(got > 0 && pf[i].revents);
            if (timed_out && j->timeout) { /* the link timeout fired: the entry is cancelled */
                post(r, j->timeout->s.user_data, -LX_ETIME, 0, 1);
                free(j->timeout);
                j->timeout = NULL;
            }
            if (resume(j, pf[i].revents, timed_out, &res) == WAIT) {
                pthread_mutex_lock(&r->lock);
                j->next = r->jobs;
                r->jobs = j;
                pthread_mutex_unlock(&r->lock);
                continue;
            }
            if (j->s.opcode == OP_POLL_ADD && (j->s.len & POLL_ADD_MULTI) && !timed_out) {
                pthread_mutex_lock(&r->lock);
                post_locked(r, j->s.user_data, (int32_t)res, CQE_F_MORE, 1);
                j->posted = *R32(r, R_CQ_TAIL);
                j->next = r->jobs;
                r->jobs = j;
                pthread_mutex_unlock(&r->lock);
                continue;
            }
            finish(r, j, res, 1);
        }
        free(pf);
        free(jv);
    }
    sem_post(&r->gone);
    return NULL;
}

static void worker_start(struct ring *r)
{
    pthread_mutex_lock(&r->lock);
    if (!r->worker && !r->dying && pipe(r->wake) == 0) {
        r->wake[0] = lx_fd_hide(r->wake[0]);
        r->wake[1] = lx_fd_hide(r->wake[1]);
        fcntl(r->wake[0], F_SETFL, O_NONBLOCK);
        fcntl(r->wake[1], F_SETFL, O_NONBLOCK);
        fcntl(r->wake[0], F_SETFD, FD_CLOEXEC);
        fcntl(r->wake[1], F_SETFD, FD_CLOEXEC);
        if (lx_thread_helper(work, r) == 0) {
            r->worker = 1;
        } else {
            lx_fd_close_internal(r->wake[0]);
            lx_fd_close_internal(r->wake[1]);
        }
    }
    pthread_mutex_unlock(&r->lock);
}

/* ---- the descriptor ------------------------------------------------------------- */

static long ring_rw(struct lx_fdobj *o, int fd, void *buf, size_t len) { return -LX_EINVAL; }
static long ring_wr(struct lx_fdobj *o, int fd, const void *buf, size_t len) { return -LX_EINVAL; }

static void ring_release(struct lx_fdobj *o)
{
    struct ring *r = (struct ring *)o;
    pthread_mutex_lock(&r->lock);
    r->dying = 1;
    int had = r->worker;
    pthread_mutex_unlock(&r->lock);
    if (had) {
        (void)!write(r->wake[1], "x", 1);
        sem_wait(&r->gone);
        lx_fd_close_internal(r->wake[0]);
        lx_fd_close_internal(r->wake[1]);
    }
    while (r->jobs) {
        struct job *j = r->jobs;
        r->jobs = j->next;
        while (j) {
            struct job *n = j->rest;
            free(j->timeout);
            free(j);
            j = n;
        }
    }
    while (r->ovf) {
        struct ovf *v = r->ovf;
        r->ovf = v->next;
        free(v);
    }
    munmap(r->mem, r->total);
    lx_fd_close_internal(r->mem_fd);
    lx_fd_close_internal(r->signal_fd);
    lx_fd_close_internal(r->guest_fd);
    free(r->files);
    sem_destroy(&r->gone);
    pthread_mutex_destroy(&r->lock);
    free(r);
}

/* A forked child has the rings (shared) but not the worker, nor its jobs. */
static void ring_after_fork(struct lx_fdobj *o)
{
    struct ring *r = (struct ring *)o;
    pthread_mutex_init(&r->lock, NULL);
    r->jobs = NULL;
    r->worker = 0;
}

static const struct lx_fdops ring_ops = {
    .read = ring_rw, .write = ring_wr, .release = ring_release, .after_fork = ring_after_fork};

static struct ring *get_ring(int fd)
{
    struct lx_fdobj *o = lx_fd_special(fd) ? lx_fd_obj(fd) : NULL;
    if (o && o->ops != &ring_ops) {
        lx_fdobj_put(o);
        o = NULL;
    }
    return (struct ring *)o;
}

void lx_uring_settle(int fd)
{
    if (!lx_fd_has_ops(fd, &ring_ops))
        return;
    struct ring *r = get_ring(fd);
    if (r) {
        settle(r);
        lx_fdobj_put(&r->obj);
    }
}

int lx_uring_mmap(int fd, uint64_t off, size_t len, int *mfd, off_t *moff)
{
    if (!lx_fd_has_ops(fd, &ring_ops))
        return 0;
    struct ring *r = get_ring(fd);
    if (!r)
        return 0;
    int ok = 1;
    if ((off == OFF_SQ_RING || off == OFF_CQ_RING) && len <= r->rings_size)
        *moff = 0;
    else if (off == OFF_SQES && len <= r->total - r->sqes_off)
        *moff = (off_t)r->sqes_off;
    else
        ok = -1;
    *mfd = r->mem_fd;
    lx_fdobj_put(&r->obj);
    return ok;
}

static unsigned pow2(unsigned v)
{
    unsigned p = 1;
    while (p < v)
        p <<= 1;
    return p;
}

static int anon_shm(void)
{
#if LX_HOST_QNX
    return shm_open(SHM_ANON, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
#else
    char path[] = "/tmp/.qsl-uring-XXXXXX";
    int fd = mkostemp(path, O_CLOEXEC);
    if (fd >= 0)
        unlink(path);
    return fd;
#endif
}

long lx_sys_io_uring_setup(long *a)
{
    unsigned entries = (unsigned)a[0];
    struct params *p = (struct params *)a[1];
    if (!p)
        return -LX_EFAULT;
    if ((p->flags & ~SETUP_KNOWN) || p->resv[0] || p->resv[1] || p->resv[2])
        return -LX_EINVAL;
    if (entries == 0)
        return -LX_EINVAL;
    if (entries > 32768) {
        if (!(p->flags & SETUP_CLAMP))
            return -LX_EINVAL;
        entries = 32768;
    }
    unsigned sq = pow2(entries), cq = 2 * sq;
    if (p->flags & SETUP_CQSIZE) {
        if (!p->cq_entries)
            return -LX_EINVAL;
        unsigned want = p->cq_entries;
        if (want > 65536) {
            if (!(p->flags & SETUP_CLAMP))
                return -LX_EINVAL;
            want = 65536;
        }
        cq = pow2(want);
        if (cq < sq)
            return -LX_EINVAL;
    }
    struct ring *r = calloc(1, sizeof(*r));
    if (!r)
        return -LX_ENOMEM;
    r->sq_entries = sq;
    r->cq_entries = cq;
    r->sqe_size = (p->flags & SETUP_SQE128) ? 128 : 64;
    r->cqe_size = (p->flags & SETUP_CQE32) ? 32 : 16;
    r->flags = p->flags;
    r->enabled = !(p->flags & SETUP_R_DISABLED);
    r->eventfd = -1;
    size_t page = (size_t)lx_pagesize();
    size_t array_off = R_CQES + (size_t)cq * r->cqe_size;
    r->rings_size = array_off + ((p->flags & SETUP_NO_SQARRAY) ? 0 : (size_t)sq * 4);
    r->sqes_off = (r->rings_size + page - 1) & ~(page - 1);
    r->total = r->sqes_off + (((size_t)sq * r->sqe_size + page - 1) & ~(page - 1));
    int mfd = anon_shm();
    if (mfd < 0) {
        free(r);
        return -LX_ENOMEM;
    }
    r->mem_fd = lx_fd_hide(mfd);
    if (ftruncate(r->mem_fd, (off_t)r->total) < 0 ||
        (r->mem = mmap(NULL, r->total, PROT_READ | PROT_WRITE, MAP_SHARED, r->mem_fd, 0)) == MAP_FAILED) {
        lx_fd_close_internal(r->mem_fd);
        free(r);
        return -LX_ENOMEM;
    }
    memset(r->mem, 0, r->total);
    *R32(r, R_SQ_MASK) = sq - 1;
    *R32(r, R_CQ_MASK) = cq - 1;
    *R32(r, R_SQ_ENTRIES) = sq;
    *R32(r, R_CQ_ENTRIES) = cq;
    if (p->flags & SETUP_SQPOLL)
        *R32(r, R_SQ_FLAGS) = SQ_NEED_WAKEUP;
    int fds[2];
    if (lx_event_pair(fds, LX_O_CLOEXEC) < 0) {
        munmap(r->mem, r->total);
        lx_fd_close_internal(r->mem_fd);
        free(r);
        return -LX_ENOMEM;
    }
    r->signal_fd = fds[1];
    r->guest_fd = lx_fd_dup_internal(fds[0]);
    if (r->guest_fd < 0) {
        lx_fd_close_internal(fds[1]);
        close(fds[0]);
        munmap(r->mem, r->total);
        lx_fd_close_internal(r->mem_fd);
        free(r);
        return -LX_ENOMEM;
    }
    r->ovf_tail = &r->ovf;
    pthread_mutex_init(&r->lock, NULL);
    sem_init(&r->gone, 0, 0);
    r->obj.ops = &ring_ops;
    r->obj.refs = 1;

    p->sq_entries = sq;
    p->cq_entries = cq;
    p->features = FEAT_SINGLE_MMAP | FEAT_NODROP | FEAT_SUBMIT_STABLE | FEAT_RW_CUR_POS | FEAT_CUR_PERSONALITY |
                  FEAT_FAST_POLL | FEAT_POLL_32BITS | FEAT_SQPOLL_NONFIXED | FEAT_EXT_ARG | FEAT_NATIVE_WORKERS |
                  FEAT_CQE_SKIP | FEAT_LINKED_FILE;
    p->sq_off = (struct sqring_off){R_SQ_HEAD, R_SQ_TAIL, R_SQ_MASK, R_SQ_ENTRIES, R_SQ_FLAGS, R_SQ_DROPPED,
                                    (p->flags & SETUP_NO_SQARRAY) ? 0 : (uint32_t)array_off, 0, 0};
    p->cq_off = (struct cqring_off){R_CQ_HEAD, R_CQ_TAIL, R_CQ_MASK, R_CQ_ENTRIES, R_CQ_OVERFLOW, R_CQES,
                                    R_CQ_FLAGS, 0, 0};
    lx_fd_set_obj(fds[0], &r->obj);
    return fds[0];
}

/* ---- io_uring_enter --------------------------------------------------------------- */

#define REG_RINGS 16
static int reg_ring_fds[REG_RINGS] = {-1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1};

long lx_sys_io_uring_enter(long *a)
{
    int fd = (int)a[0];
    unsigned to_submit = (unsigned)a[1], min_complete = (unsigned)a[2], flags = (unsigned)a[3];
    if (flags & ~(ENTER_GETEVENTS | ENTER_SQ_WAKEUP | ENTER_SQ_WAIT | ENTER_EXT_ARG | ENTER_REGISTERED_RING))
        return -LX_EINVAL;
    if (flags & ENTER_REGISTERED_RING) {
        if ((unsigned)fd >= REG_RINGS || reg_ring_fds[fd] < 0)
            return -LX_EINVAL;
        fd = reg_ring_fds[fd];
    }
    struct ring *r = get_ring(fd);
    if (!r)
        return lx_fd_special(fd) || fcntl(fd, F_GETFD) >= 0 ? -LX_EOPNOTSUPP : -LX_EBADF;
    long ret = 0;
    if (!r->enabled) {
        lx_fdobj_put(&r->obj);
        return -LX_EBADFD;
    }
    const uint64_t *sigmask = NULL;
    const struct lx_timespec *ts = NULL;
    if (flags & ENTER_EXT_ARG) {
        const struct { uint64_t sigmask; uint32_t sigmask_sz, pad; uint64_t ts; } *ea = (const void *)a[4];
        if (a[5] != 24 || !ea) {
            lx_fdobj_put(&r->obj);
            return -LX_EINVAL;
        }
        sigmask = (const uint64_t *)(uintptr_t)ea->sigmask;
        ts = (const struct lx_timespec *)(uintptr_t)ea->ts;
    } else if (a[4]) {
        sigmask = (const uint64_t *)a[4];
    }
    if (to_submit || (r->flags & SETUP_SQPOLL))
        ret = submit(r, to_submit);
    flush_overflow(r);
    if ((flags & ENTER_GETEVENTS) && min_complete) {
        struct lx_thread *t = lx_thread_self();
        int64_t end = ts ? now_ns() + ts->tv_sec * 1000000000 + ts->tv_nsec : 0;
        for (;;) {
            flush_overflow(r);
            if (cq_ready(r) >= min_complete)
                break;
            int left = -1;
            if (ts) {
                int64_t ns = end - now_ns();
                if (ns <= 0) {
                    if (!ret)
                        ret = -LX_ETIME;
                    break;
                }
                left = (int)((ns + 999999) / 1000000);
            }
            struct pollfd pf = {r->guest_fd, POLLIN, 0};
            lx_signal_block_begin(t);
            int intr = (sigmask && lx_signal_wait_mask(t, *sigmask)) || (t->pending & ~t->sigmask);
            int n = intr ? -1 : poll(&pf, 1, left);
            lx_signal_block_end();
            if (n < 0) {
                if (!ret)
                    ret = -LX_EINTR;
                break;
            }
            if (n > 0) {
                char buf[64];
                while (recv(r->guest_fd, buf, sizeof(buf), MSG_DONTWAIT) > 0)
                    ;
            }
        }
    }
    if (cq_ready(r) || r->ovf)
        send(r->signal_fd, "x", 1, MSG_DONTWAIT);
    else
        settle(r);
    lx_fdobj_put(&r->obj);
    return ret;
}

/* ---- io_uring_register -------------------------------------------------------------- */

struct probe_op {
    uint8_t op, resv;
    uint16_t flags;
    uint32_t resv2;
};

static int supported(int op)
{
    switch (op) {
    case OP_PROVIDE_BUFFERS: case OP_REMOVE_BUFFERS: case OP_MSG_RING: case OP_URING_CMD: case OP_SEND_ZC:
    case OP_SENDMSG_ZC: case OP_READ_MULTISHOT: case OP_WAITID: case OP_FUTEX_WAIT: case OP_FUTEX_WAKE:
    case OP_FUTEX_WAITV: case OP_FIXED_FD_INSTALL:
        return 0;
    }
    return op < OP_LAST;
}

long lx_sys_io_uring_register(long *a)
{
    int fd = (int)a[0];
    unsigned op = (unsigned)a[1] & ~0x80000000u; /* IORING_REGISTER_USE_REGISTERED_RING */
    void *arg = (void *)a[2];
    unsigned nr = (unsigned)a[3];
    if ((unsigned)a[1] & 0x80000000u) {
        if ((unsigned)fd >= REG_RINGS || reg_ring_fds[fd] < 0)
            return -LX_EINVAL;
        fd = reg_ring_fds[fd];
    }
    struct ring *r = get_ring(fd);
    if (!r)
        return -LX_EBADF;
    long ret = 0;
    switch (op) {
    case 0: case 15: /* REGISTER_BUFFERS(2): fixed reads and writes use the addresses as they are */
    case 1: /* UNREGISTER_BUFFERS */
    case 16: /* REGISTER_BUFFERS_UPDATE */
        break;
    case 2: case 13: { /* REGISTER_FILES(2) */
        const int32_t *fds = op == 2 ? arg : (const int32_t *)(uintptr_t)((const uint64_t *)arg)[2];
        if (op == 13)
            nr = (unsigned)((const uint32_t *)arg)[0];
        if (!nr || nr > 65536) {
            ret = -LX_EINVAL;
            break;
        }
        int *t = malloc(nr * sizeof(int));
        if (!t) {
            ret = -LX_ENOMEM;
            break;
        }
        for (unsigned i = 0; i < nr; i++)
            t[i] = fds ? fds[i] : -1;
        pthread_mutex_lock(&r->lock);
        if (r->files) {
            pthread_mutex_unlock(&r->lock);
            free(t);
            ret = -LX_EBUSY;
            break;
        }
        r->files = t;
        r->nfiles = nr;
        pthread_mutex_unlock(&r->lock);
        break;
    }
    case 3: /* UNREGISTER_FILES */
        pthread_mutex_lock(&r->lock);
        if (!r->files)
            ret = -LX_ENXIO;
        free(r->files);
        r->files = NULL;
        r->nfiles = 0;
        pthread_mutex_unlock(&r->lock);
        break;
    case 6: case 14: { /* REGISTER_FILES_UPDATE(2) */
        /* io_uring_files_update {offset, resv, fds}; rsrc_update2 {offset,
         * resv, data, tags, nr, resv2} */
        const uint32_t *u = arg;
        unsigned at = u[0];
        const int32_t *fds = (const int32_t *)(uintptr_t)((const uint64_t *)arg)[1];
        if (op == 14)
            nr = u[6];
        pthread_mutex_lock(&r->lock);
        unsigned n = 0;
        for (; n < nr && at + n < r->nfiles; n++)
            if (fds[n] != -2)
                r->files[at + n] = fds[n];
        pthread_mutex_unlock(&r->lock);
        ret = r->files ? (long)n : -LX_ENXIO;
        break;
    }
    case 4: case 7: /* REGISTER_EVENTFD(_ASYNC) */
        if (nr != 1) {
            ret = -LX_EINVAL;
            break;
        }
        if (r->eventfd >= 0) {
            ret = -LX_EBUSY;
            break;
        }
        r->eventfd = *(const int32_t *)arg;
        r->eventfd_async = op == 7;
        break;
    case 5: /* UNREGISTER_EVENTFD */
        ret = r->eventfd >= 0 ? 0 : -LX_ENXIO;
        r->eventfd = -1;
        break;
    case 8: { /* REGISTER_PROBE */
        unsigned char *pr = arg;
        if (!pr || nr > 256) {
            ret = -LX_EINVAL;
            break;
        }
        memset(pr, 0, 16 + (size_t)nr * sizeof(struct probe_op));
        pr[0] = OP_LAST - 1; /* last_op */
        pr[1] = (unsigned char)(nr < OP_LAST ? nr : OP_LAST);
        struct probe_op *ops = (struct probe_op *)(pr + 16);
        for (unsigned i = 0; i < nr && i < OP_LAST; i++) {
            ops[i].op = (uint8_t)i;
            ops[i].flags = supported((int)i) ? 1 : 0;
        }
        break;
    }
    case 9: /* REGISTER_PERSONALITY */
        ret = ++r->personalities;
        break;
    case 10: /* UNREGISTER_PERSONALITY */
        break;
    case 12: /* REGISTER_ENABLE_RINGS */
        if (r->enabled)
            ret = -LX_EBADFD;
        r->enabled = 1;
        break;
    case 11: /* REGISTER_RESTRICTIONS: accepted, not enforced */
        break;
    case 17: case 18: case 19: /* io-wq affinity and workers: nothing to set */
        if (op == 19 && arg)
            memset(arg, 0, 8);
        break;
    case 20: case 21: { /* (UN)REGISTER_RING_FDS */
        struct upd { uint32_t offset, resv; uint64_t data; } *u = arg;
        unsigned done = 0;
        for (unsigned i = 0; i < nr; i++) {
            if (op == 20) {
                unsigned at = u[i].offset;
                if (at == 0xffffffffu)
                    for (at = 0; at < REG_RINGS && reg_ring_fds[at] >= 0; at++)
                        ;
                if (at >= REG_RINGS)
                    break;
                reg_ring_fds[at] = (int)u[i].data;
                u[i].offset = at;
            } else if (u[i].offset < REG_RINGS) {
                reg_ring_fds[u[i].offset] = -1;
            }
            done++;
        }
        ret = done ? (long)done : -LX_EINVAL;
        break;
    }
    default:
        ret = -LX_EINVAL;
    }
    lx_fdobj_put(&r->obj);
    return ret;
}
