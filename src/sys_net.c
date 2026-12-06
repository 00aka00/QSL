/* Sockets. QNX has BSD sockets, so the work is translation at the boundary:
 *
 *   - socket addresses: Linux starts with a 16-bit family, BSD with a
 *     length byte and a family byte, and family numbers differ (AF_INET6);
 *   - AF_UNIX paths are guest paths, resolved inside the guest root;
 *     abstract names (leading NUL, Linux-only) become hidden files in /tmp;
 *   - option levels and names (SOL_SOCKET is 1 on Linux, 0xffff on BSD);
 *   - message flags, struct msghdr and control messages (SCM_RIGHTS).
 */
#define _GNU_SOURCE /* Linux host: pipe2, mkostemp, accept4 */
#include "netif.h"

#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

/* Linux values (include/linux/socket.h and friends). */
#define LX_SOCK_NONBLOCK 04000
#define LX_SOCK_CLOEXEC 02000000
#define LX_SOL_SOCKET 1
#define LX_SCM_RIGHTS 1
#define LX_SCM_CREDENTIALS 2
#define LX_SO_PASSCRED 16

struct lx_ucred {
    int32_t pid;
    uint32_t uid, gid;
};

#ifdef __QNX__
#include <net/if_dl.h>
#include <sys/ucred.h>
#define HOST_CMSG_TTL IP_RECVTTL
#define HOST_CMSG_TOS IP_RECVTOS
#else
#define HOST_CMSG_TTL IP_TTL
#define HOST_CMSG_TOS IP_TOS
#endif

/* ---- families and addresses ----------------------------------------------- */

static int family_to_host(int f)
{
    switch (f) {
    case LX_AF_UNIX: return AF_UNIX;
    case LX_AF_INET: return AF_INET;
    case LX_AF_INET6: return AF_INET6;
    case 0: return AF_UNSPEC;
    default: return -1;
    }
}

static int family_from_host(int f)
{
    if (f == AF_UNIX) return LX_AF_UNIX;
    if (f == AF_INET) return LX_AF_INET;
    if (f == AF_INET6) return LX_AF_INET6;
    return f == AF_UNSPEC ? 0 : f;
}

#define LX_SUN_PATH 108
#define ABSTRACT_DIR "/tmp/.qsl-abstract-"

/* Abstract names (leading NUL) become hidden files in /tmp named after the
 * name: hex, then "z<count>" for trailing NULs (callers often pass the
 * whole zero-padded sun_path). A name too long for the host's sun_path is
 * named by a hash instead, and this process remembers which name it was,
 * for getsockname. */
static struct { uint64_t hash; size_t len; char name[LX_SUN_PATH]; } long_names[16];
static unsigned long_next;
static pthread_mutex_t long_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t cork_lock = PTHREAD_MUTEX_INITIALIZER; /* MSG_MORE, below */

void lx_net_fork(int phase)
{
    if (phase == LX_FORK_PREPARE) {
        pthread_mutex_lock(&long_lock);
        pthread_mutex_lock(&cork_lock);
    } else if (phase == LX_FORK_PARENT) {
        pthread_mutex_unlock(&cork_lock);
        pthread_mutex_unlock(&long_lock);
    } else {
        pthread_mutex_init(&long_lock, NULL);
        pthread_mutex_init(&cork_lock, NULL);
    }
}

static uint64_t name_hash(const char *s, size_t n)
{
    uint64_t h = 0xcbf29ce484222325ull; /* FNV-1a */
    for (size_t i = 0; i < n; i++)
        h = (h ^ (unsigned char)s[i]) * 0x100000001b3ull;
    return h;
}

static void abstract_to_host(const char *name, size_t len, char *out, size_t cap)
{
    size_t end = len;
    while (end > 1 && name[end - 1] == '\0')
        end--;
    size_t zeros = len - end;
    int n = snprintf(out, cap, "%s", ABSTRACT_DIR);
    char tail[24] = "";
    if (zeros)
        snprintf(tail, sizeof(tail), "z%zu", zeros);
    if ((size_t)n + 2 * (end - 1) + strlen(tail) < cap) {
        for (size_t i = 1; i < end; i++)
            n += snprintf(out + n, cap - (size_t)n, "%02x", (unsigned char)name[i]);
        snprintf(out + n, cap - (size_t)n, "%s", tail);
        return;
    }
    uint64_t h = name_hash(name, len);
    snprintf(out + n, cap - (size_t)n, "#%016llx", (unsigned long long)h);
    pthread_mutex_lock(&long_lock);
    unsigned i = long_next++ % 16;
    long_names[i].hash = h;
    long_names[i].len = len < LX_SUN_PATH ? len : LX_SUN_PATH;
    memcpy(long_names[i].name, name, long_names[i].len);
    pthread_mutex_unlock(&long_lock);
}

/* The abstract name for the part of a host path after ABSTRACT_DIR. */
static size_t abstract_from_host(const char *p, char *out, size_t cap)
{
    if (p[0] == '#') {
        unsigned long long h = strtoull(p + 1, NULL, 16);
        size_t n = 0;
        pthread_mutex_lock(&long_lock);
        for (int i = 0; i < 16 && !n; i++)
            if (long_names[i].len && long_names[i].hash == h) {
                n = long_names[i].len < cap ? long_names[i].len : cap;
                memcpy(out, long_names[i].name, n);
            }
        pthread_mutex_unlock(&long_lock);
        if (n)
            return n;
    }
    size_t n = 1;
    out[0] = '\0';
    for (; p[0] && p[1] && p[0] != 'z' && n < cap; p += 2) {
        unsigned v;
        sscanf(p, "%2x", &v);
        out[n++] = (char)v;
    }
    if (p[0] == 'z')
        for (unsigned long z = strtoul(p + 1, NULL, 10); z > 0 && n < cap; z--)
            out[n++] = '\0';
    return n;
}

/* Is the file left for an abstract name no longer its socket's? Asked with
 * a datagram socket, which disturbs nobody: a live stream socket there
 * answers that the type is wrong, a live datagram socket accepts, and only
 * a file with no socket behind it refuses. */
static int abstract_stale(const char *path)
{
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(sa.sun_path))
        return 1;
    strcpy(sa.sun_path, path);
    int s = socket(AF_UNIX, SOCK_DGRAM, 0);
    if (s < 0)
        return 1;
    int r = connect(s, (struct sockaddr *)&sa, sizeof(sa)), e = errno;
    close(s);
    return r < 0 && (e == ECONNREFUSED || e == ENOENT);
}

/* Host path for a Linux AF_UNIX name (path or abstract). */
static long unix_to_host(const char *name, size_t len, int creating, char *out, size_t cap)
{
    if (len == 0)
        return -LX_EINVAL;
    if (name[0] == '\0') {
        abstract_to_host(name, len, out, cap);
        if (creating && abstract_stale(out))
            unlink(out); /* abstract names vanish with their socket; files do not */
        return 0;
    }
    char path[LX_SUN_PATH + 1];
    size_t n = strnlen(name, len < LX_SUN_PATH ? len : LX_SUN_PATH);
    memcpy(path, name, n);
    path[n] = '\0';
    struct lx_hpath hp;
    long e = lx_path_resolve(LX_AT_FDCWD, path, creating ? LX_PATH_NOFOLLOW : 0, &hp);
    if (e)
        return e;
    if (snprintf(out, cap, "%s", hp.path) >= (int)cap)
        return -LX_ENAMETOOLONG;
    return 0;
}

/* Guest view of a host AF_UNIX path. */
static size_t unix_from_host(const char *host, char *out, size_t cap)
{
    /* By the last component: the host may report /tmp resolved (QNX gives
     * /data/var/tmp/...). */
    const char *base = strrchr(host, '/');
    size_t al = strlen(ABSTRACT_DIR) - strlen("/tmp/");
    if (base && strncmp(base + 1, ABSTRACT_DIR + strlen("/tmp/"), al) == 0)
        return abstract_from_host(base + 1 + al, out, cap);
    const char *g = host;
    if (lx_proc.root_len && strncmp(host, lx_proc.root, lx_proc.root_len) == 0 &&
        host[lx_proc.root_len] == '/')
        g = host + lx_proc.root_len;
    size_t n = strlen(g);
    if (n + 1 > cap)
        n = cap - 1;
    memcpy(out, g, n);
    out[n] = '\0';
    return n + 1;
}

/* Linux sockaddr -> host. */
static long addr_in(const void *ga, uint32_t glen, struct sockaddr_storage *h, socklen_t *hlen)
{
    if (glen < 2 || glen > sizeof(struct sockaddr_storage))
        return -LX_EINVAL;
    uint16_t fam;
    memcpy(&fam, ga, 2);
    int hf = family_to_host(fam);
    if (hf < 0)
        return -LX_EAFNOSUPPORT;
    memset(h, 0, sizeof(*h));
    if (hf == AF_UNIX) {
        struct sockaddr_un *u = (struct sockaddr_un *)h;
        long e = unix_to_host((const char *)ga + 2, glen - 2, 0, u->sun_path, sizeof(u->sun_path));
        if (e)
            return e;
        u->sun_family = AF_UNIX;
        *hlen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + strlen(u->sun_path) + 1);
    } else {
        /* Callers may pass a larger union than the family needs; BSD wants
         * the exact length. */
        uint32_t full = hf == AF_INET ? sizeof(struct sockaddr_in) : hf == AF_INET6 ? sizeof(struct sockaddr_in6) : glen;
        if (glen > full)
            glen = full;
        memcpy((char *)h + offsetof(struct sockaddr, sa_data), (const char *)ga + 2, glen - 2);
        h->ss_family = (sa_family_t)hf;
        *hlen = (socklen_t)(glen - 2 + offsetof(struct sockaddr, sa_data));
    }
#if LX_HOST_QNX
    h->ss_len = (uint8_t)*hlen;
#endif
    return 0;
}

/* host sockaddr -> Linux, into a buffer of *glen bytes; *glen gets the
 * full length (as the kernel reports it, even if truncated). */
static void addr_out(const struct sockaddr *h, socklen_t hlen, void *ga, uint32_t *glen)
{
    if (!ga || !glen)
        return;
    if (hlen < 2) { /* no address (a connected socket's recvmsg) */
        *glen = 0;
        return;
    }
    unsigned char buf[2 + LX_SUN_PATH + 64];
    size_t n;
    uint16_t fam = (uint16_t)family_from_host(h->sa_family);
    memcpy(buf, &fam, 2);
    if (h->sa_family == AF_UNIX) {
        const struct sockaddr_un *u = (const struct sockaddr_un *)h;
        size_t plen = hlen > offsetof(struct sockaddr_un, sun_path)
                          ? hlen - offsetof(struct sockaddr_un, sun_path) : 0;
        char path[sizeof(u->sun_path) + 1];
        memcpy(path, u->sun_path, plen < sizeof(u->sun_path) ? plen : sizeof(u->sun_path));
        path[plen < sizeof(u->sun_path) ? plen : sizeof(u->sun_path)] = '\0';
        n = 2 + (plen ? unix_from_host(path, (char *)buf + 2, LX_SUN_PATH) : 0);
    } else {
        size_t data = hlen > offsetof(struct sockaddr, sa_data) ? hlen - offsetof(struct sockaddr, sa_data) : 0;
        if (data > sizeof(buf) - 2)
            data = sizeof(buf) - 2;
        memcpy(buf + 2, (const char *)h + offsetof(struct sockaddr, sa_data), data);
        n = 2 + data;
    }
    memcpy(ga, buf, n < *glen ? n : *glen);
    *glen = (uint32_t)n;
}

/* Descriptors with an emulated object: sockets of its own kind (netlink.c),
 * or no socket at all. */
static long special_call(long *a, int call)
{
    struct lx_fdobj *o = lx_fd_obj((int)a[0]);
    if (!o)
        return -LX_EBADF; /* closed since */
    long r = o->ops->sock ? o->ops->sock(o, (int)a[0], call, a) : -LX_ENOTSOCK;
    lx_fdobj_put(o);
    return r;
}

#define SOCK_SPECIAL(a, call)                       \
    do {                                            \
        if (lx_fd_special((int)(a)[0]) && !sock_plain) \
            return special_call((a), (call));       \
    } while (0)

static __thread int sock_plain; /* (ICMP echo sockets, at the end) */
static long ping_socket(int fam, long type, int proto);

/* ---- sockets ------------------------------------------------------------------ */

/* SOCK_CLOEXEC and SOCK_NONBLOCK as the host's, given at creation, so
 * no fork in another thread sees the descriptor without them. */
static int host_type_flags(long type)
{
    return ((type & LX_SOCK_CLOEXEC) ? SOCK_CLOEXEC : 0) | ((type & LX_SOCK_NONBLOCK) ? SOCK_NONBLOCK : 0);
}

/* Linux's checks of a socket's type and protocol, before the host sees
 * them (it answers others, or none). 0 to go on. */
static long sock_check(int fam, long type, long proto)
{
    int t = (int)(type & 0xf);
    if ((type & ~(long)(0xf | LX_SOCK_CLOEXEC | LX_SOCK_NONBLOCK)) ||
        (t != SOCK_STREAM && t != SOCK_DGRAM && t != SOCK_RAW && t != SOCK_SEQPACKET && t != 10))
        return -LX_EINVAL;
    if (fam == AF_UNIX)
        return proto != 0 && proto != 1 ? -LX_EPROTONOSUPPORT : t == 10 ? -LX_ESOCKTNOSUPPORT : 0;
    if (fam != AF_INET && fam != AF_INET6)
        return 0;
    switch (t) {
    case SOCK_STREAM:
        return proto == 0 || proto == 6 || proto == 262 ? 0 : -LX_EPROTONOSUPPORT; /* TCP, MPTCP */
    case SOCK_DGRAM:
        return proto == 0 || proto == 17 || proto == 136 || proto == 1 || proto == 58 ? 0 : -LX_EPROTONOSUPPORT;
    case SOCK_RAW:
        return proto <= 0 || proto > 255 ? -LX_EPROTONOSUPPORT : 0;
    default:
        return proto == 132 ? 0 : -LX_EPROTONOSUPPORT; /* SCTP only */
    }
}

/* Linux gives an AF_UNIX stream socket 208K of buffer each way, QNX 8K:
 * programs that write ahead of their own reads (or splice into a socket of
 * their own) would block on QNX. Linux's sizes, where the host allows. */
static void unix_bufs(int fd, int type)
{
    if (type != SOCK_STREAM && type != SOCK_SEQPACKET)
        return;
    int sz = 212992;
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sz, sizeof(sz));
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &sz, sizeof(sz));
}

/* IPV6_ADDRFORM: an IPv6 socket connected to an IPv4 peer that is to be
 * an IPv4 socket from now on. QNX has no such option; the runtime keeps
 * the wish for when the socket is disconnected (connect, below). */
static unsigned char addrform4[LX_FD_TRACK];

long lx_sys_socket(long *a)
{
    if (a[0] == LX_AF_NETLINK)
        return lx_netlink_socket(a[1], a[2]);
    int fam = family_to_host((int)a[0]);
    if (fam < 0 || fam == AF_UNSPEC)
        return -LX_EAFNOSUPPORT;
    long chk = sock_check(fam, a[1], a[2]);
    if (chk)
        return chk;
    int type = (int)(a[1] & 0xf); /* SOCK_STREAM/DGRAM/RAW/SEQPACKET: same values */
    if (type == SOCK_DGRAM && ((fam == AF_INET && a[2] == 1) || (fam == AF_INET6 && a[2] == 58)))
        return ping_socket(fam, a[1], (int)a[2]);
    int fd = socket(fam, type | host_type_flags(a[1]), (int)a[2]);
    if (fd < 0)
        return type == SOCK_RAW && errno == EACCES ? -LX_EPERM : lx_err(errno);
    if (fam == AF_UNIX)
        unix_bufs(fd, type);
    if (fam == AF_INET6) { /* Linux's default (bindv6only 0): [::] takes IPv4 too; BSD's is 1 */
        int off = 0;
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof(off));
    }
    if (fd < LX_FD_TRACK)
        addrform4[fd] = 0;
    return fd;
}

long lx_sys_socketpair(long *a)
{
    int fam = family_to_host((int)a[0]);
    if (fam < 0 || fam == AF_UNSPEC)
        return -LX_EAFNOSUPPORT;
    long chk = sock_check(fam, a[1], a[2]);
    if (chk)
        return chk;
    if (fam != AF_UNIX) /* IP sockets come one at a time */
        return -LX_EOPNOTSUPP;
    ((volatile int *)a[3])[1] = -1; /* EFAULT now, not with two sockets made */
    int sv[2];
    if (socketpair(fam, (int)(a[1] & 0xf) | host_type_flags(a[1]), (int)a[2], sv) < 0)
        return lx_err(errno);
    if (lx_fd_guest_pair(sv) < 0)
        return -LX_EMFILE;
    for (int i = 0; i < 2; i++) { /* both ends, whatever the host did with the second */
        if (a[1] & LX_SOCK_NONBLOCK)
            fcntl(sv[i], F_SETFL, fcntl(sv[i], F_GETFL) | O_NONBLOCK);
        if (a[1] & LX_SOCK_CLOEXEC)
            fcntl(sv[i], F_SETFD, FD_CLOEXEC);
        unix_bufs(sv[i], (int)(a[1] & 0xf));
        lx_fd_set_pair(sv[i], getpid()); /* for SO_PEERCRED */
    }
    ((int *)a[3])[0] = sv[0];
    ((int *)a[3])[1] = sv[1];
    return 0;
}

/* An address of another family than the socket's: Linux refuses it with
 * EAFNOSUPPORT for IP sockets and EINVAL for AF_UNIX ones (AF_UNSPEC is
 * left to the host). 0 if it matches or cannot be told. */
static long family_mismatch(int fd, uint16_t fam)
{
    struct sockaddr_storage s;
    socklen_t l = sizeof(s);
    memset(&s, 0, sizeof(s));
    if (fam == LX_AF_UNSPEC || getsockname(fd, (struct sockaddr *)&s, &l) < 0)
        return 0;
    int mine = s.ss_family == AF_UNIX ? LX_AF_UNIX : s.ss_family == AF_INET ? LX_AF_INET
             : s.ss_family == AF_INET6 ? LX_AF_INET6 : -1;
    if (mine < 0 || mine == fam)
        return 0;
    return mine == LX_AF_UNIX ? -LX_EINVAL : -LX_EAFNOSUPPORT;
}

long lx_sys_bind(long *a)
{
    SOCK_SPECIAL(a, LX_SOCK_BIND);
    struct sockaddr_storage h;
    socklen_t hl;
    uint16_t fam = 0;
    if (a[2] >= 2)
        memcpy(&fam, (const void *)a[1], 2);
    long e = a[2] >= 2 ? family_mismatch((int)a[0], fam) : 0;
    if (e)
        return e;
    if (fam == LX_AF_UNIX) { /* bind creates the path: do not follow a link */
        struct sockaddr_un *u = (struct sockaddr_un *)&h;
        memset(&h, 0, sizeof(h));
        e = unix_to_host((const char *)a[1] + 2, (size_t)a[2] - 2, 1, u->sun_path, sizeof(u->sun_path));
        u->sun_family = AF_UNIX;
        hl = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + strlen(u->sun_path) + 1);
#if LX_HOST_QNX
        u->sun_len = (uint8_t)hl;
#endif
    } else {
        e = addr_in((const void *)a[1], (uint32_t)a[2], &h, &hl);
    }
    if (e)
        return e;
#if LX_HOST_QNX
    /* A raw socket has no port, and Linux ignores one given to bind; QNX
     * compares the whole address with the interface's and finds none
     * (traceroute binds its ICMP socket to the address a UDP socket got). */
    int type = 0;
    socklen_t tl = sizeof(type);
    if ((fam == LX_AF_INET || fam == LX_AF_INET6) &&
        getsockopt((int)a[0], SOL_SOCKET, SO_TYPE, &type, &tl) == 0 && (type & 0xf) == SOCK_RAW) {
        if (h.ss_family == AF_INET)
            ((struct sockaddr_in *)&h)->sin_port = 0;
        else if (h.ss_family == AF_INET6)
            ((struct sockaddr_in6 *)&h)->sin6_port = 0;
    }
#endif
    if (bind((int)a[0], (struct sockaddr *)&h, hl) < 0)
        return lx_err(errno);
    if (fam == LX_AF_UNIX)
        lx_view_own(AT_FDCWD, ((struct sockaddr_un *)&h)->sun_path, -1);
    return 0;
}

/* connect to AF_UNSPEC on a connection-mode socket: Linux breaks the
 * connection off (with a reset, as tcp_disconnect) and the socket may be
 * bound and connected or made to listen again. QNX refuses (EISCONN); a
 * new socket of the same kind takes the descriptor's place instead. */
static long disconnect(int fd)
{
    int type = 0;
    socklen_t tl = sizeof(type);
    struct sockaddr_storage me;
    socklen_t ml = sizeof(me);
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &tl) < 0 || getsockname(fd, (struct sockaddr *)&me, &ml) < 0)
        return lx_err(errno);
    type &= 0xf;
    if (type != SOCK_STREAM || (me.ss_family != AF_INET && me.ss_family != AF_INET6))
        return -2; /* the host's to answer */
    int fam = me.ss_family == AF_INET6 && fd < LX_FD_TRACK && addrform4[fd] ? AF_INET : me.ss_family;
    int fl = fcntl(fd, F_GETFL), fdf = fcntl(fd, F_GETFD);
    int n = socket(fam, SOCK_STREAM, IPPROTO_TCP);
    if (n < 0)
        return lx_err(errno);
    if (fam == AF_INET6) {
        int off = 0;
        setsockopt(n, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof(off));
    }
    struct linger lg = {1, 0}; /* the old connection ends with a reset */
    setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));
    if (fl >= 0)
        fcntl(n, F_SETFL, fl & O_NONBLOCK);
    int r = dup2(n, fd);
    int e = errno;
    close(n);
    if (r < 0)
        return lx_err(e);
    if (fdf >= 0)
        fcntl(fd, F_SETFD, fdf);
    if (fd < LX_FD_TRACK)
        addrform4[fd] = 0;
    return 0;
}

long lx_sys_connect(long *a)
{
    SOCK_SPECIAL(a, LX_SOCK_CONNECT);
    int fd = (int)a[0];
    struct sockaddr_storage h;
    socklen_t hl;
    uint16_t fam = 0xffff;
    if (a[2] >= 2 && a[1])
        memcpy(&fam, (const void *)a[1], 2);
    if (fam == LX_AF_UNSPEC) {
        long d = disconnect(fd);
        if (d != -2)
            return d;
    }
    long e = addr_in((const void *)a[1], (uint32_t)a[2], &h, &hl);
    if (e)
        return e;
    if (connect(fd, (struct sockaddr *)&h, hl) == 0)
        return 0;
    /* A blocking connect restarted after a signal: Linux goes on waiting
     * for the connection the first call started; the host says EALREADY. */
    if (errno != EALREADY || (fcntl(fd, F_GETFL) & O_NONBLOCK))
        return lx_err(errno);
    struct pollfd p = {.fd = fd, .events = POLLOUT};
    if (poll(&p, 1, -1) < 0)
        return lx_err(errno);
    int err = 0;
    socklen_t el = sizeof(err);
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el) < 0)
        return lx_err(errno);
    return err ? lx_err(err) : 0;
}

static long sock_err(int fd, int e);

long lx_sys_listen(long *a)
{
    SOCK_SPECIAL(a, LX_SOCK_LISTEN);
    if (listen((int)a[0], (int)a[1]) < 0)
        return sock_err((int)a[0], errno);
    return 0;
}

long lx_sys_accept4(long *a)
{
    SOCK_SPECIAL(a, LX_SOCK_ACCEPT);
    if (a[3] & ~(LX_SOCK_CLOEXEC | LX_SOCK_NONBLOCK))
        return -LX_EINVAL;
    struct sockaddr_storage h;
    socklen_t hl = sizeof(h);
    int fd = accept4((int)a[0], (struct sockaddr *)&h, &hl, host_type_flags(a[3]));
    LX_IO_DONE((int)a[0]);
    if (fd < 0)
        return lx_err(errno);
    /* Linux's accepted socket does not inherit O_NONBLOCK (BSD's does). */
    int fl = fcntl(fd, F_GETFL);
    if (fl >= 0 && (fl & O_NONBLOCK) && !(a[3] & LX_SOCK_NONBLOCK))
        fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
    addr_out((struct sockaddr *)&h, hl, (void *)a[1], (uint32_t *)a[2]);
    if (fd < LX_FD_TRACK)
        addrform4[fd] = 0;
    return fd;
}

long lx_sys_accept(long *a)
{
    long b[6] = {a[0], a[1], a[2], 0, 0, 0};
    return lx_sys_accept4(b);
}

static long name_call(int (*fn)(int, struct sockaddr *, socklen_t *), long *a, int call)
{
    /* The length is checked after the descriptor, as Linux does: NULL
     * faults, a negative one is invalid. */
    if (fcntl((int)a[0], F_GETFD) < 0)
        return -LX_EBADF;
    if (!a[2])
        return -LX_EFAULT;
    if (*(const int32_t *)a[2] < 0)
        return -LX_EINVAL;
    if (!a[1] && *(const int32_t *)a[2] > 0)
        return -LX_EFAULT; /* nowhere to put the address */
    SOCK_SPECIAL(a, call);
    struct sockaddr_storage h;
    socklen_t hl = sizeof(h);
    if (fn((int)a[0], (struct sockaddr *)&h, &hl) < 0)
        return lx_err(errno);
    addr_out((struct sockaddr *)&h, hl, (void *)a[1], (uint32_t *)a[2]);
    return 0;
}

long lx_sys_getsockname(long *a) { return name_call(getsockname, a, LX_SOCK_GETSOCKNAME); }
long lx_sys_getpeername(long *a) { return name_call(getpeername, a, LX_SOCK_GETPEERNAME); }
long lx_sys_shutdown(long *a)
{
    SOCK_SPECIAL(a, LX_SOCK_SHUTDOWN);
    LX_RET(shutdown((int)a[0], (int)a[1]));
}

/* ---- message flags -------------------------------------------------------------- */

static const struct {
    int lx, host;
} msgflags[] = {
    {0x1, MSG_OOB},      {0x2, MSG_PEEK},       {0x4, MSG_DONTROUTE}, {0x8, MSG_CTRUNC},
    {0x20, MSG_TRUNC},   {0x40, MSG_DONTWAIT},  {0x80, MSG_EOR},      {0x100, MSG_WAITALL},
#ifdef MSG_NOSIGNAL
    {0x4000, MSG_NOSIGNAL},
#endif
};

static int msgflags_to_host(long f)
{
    int h = 0;
    for (size_t i = 0; i < sizeof(msgflags) / sizeof(msgflags[0]); i++)
        if (f & msgflags[i].lx)
            h |= msgflags[i].host;
    return h;
}

static int msgflags_from_host(int h)
{
    int f = 0;
    for (size_t i = 0; i < sizeof(msgflags) / sizeof(msgflags[0]); i++)
        if (h & msgflags[i].host)
            f |= msgflags[i].lx;
    return f;
}

/* Without MSG_NOSIGNAL on the host, a write to a broken socket raises
 * SIGPIPE; Linux programs pass MSG_NOSIGNAL to avoid exactly that. */
static void nosigpipe(long lxflags, int on, sigset_t *old)
{
#ifndef MSG_NOSIGNAL
    if (lxflags & 0x4000) {
        if (on) {
            sigset_t s;
            sigemptyset(&s);
            sigaddset(&s, SIGPIPE);
            pthread_sigmask(SIG_BLOCK, &s, old);
        } else {
            struct timespec zero = {0, 0};
            sigset_t s;
            sigemptyset(&s);
            sigaddset(&s, SIGPIPE);
            sigtimedwait(&s, NULL, &zero);
            pthread_sigmask(SIG_SETMASK, old, NULL);
        }
    }
#else
    (void)lxflags; (void)on; (void)old;
#endif
}

#define LX_MSG_OOB 0x1
#define LX_MSG_ERRQUEUE 0x2000

/* An error from a send or receive call: QNX answers EBADF for a descriptor
 * that is no socket, Linux ENOTSOCK. */
static long sock_err(int fd, int e)
{
    if (e == ENOBUFS && (fcntl(fd, F_GETFL) & O_NONBLOCK)) /* a full datagram socket (see write) */
        return -LX_EAGAIN;
    if ((e == EBADF || e == ENOSYS || e == ENOTTY) && fcntl(fd, F_GETFD) >= 0)
        return -LX_ENOTSOCK;
    return lx_err(e);
}

/* Flags QNX would take without the meaning Linux gives them: MSG_OOB on
 * anything but a stream (EOPNOTSUPP), MSG_ERRQUEUE (there is no error
 * queue: nothing in it, EAGAIN). 0 to go on. */
static long flag_check(int fd, long flags)
{
    if (!(flags & (LX_MSG_OOB | LX_MSG_ERRQUEUE)))
        return 0;
    int type;
    socklen_t tl = sizeof(type);
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &tl) < 0)
        return sock_err(fd, errno);
    if (flags & LX_MSG_ERRQUEUE)
        return -LX_EAGAIN;
    return (type & 0xf) == SOCK_STREAM ? 0 : -LX_EOPNOTSUPP; /* QNX adds the creation flags */
}

/* MSG_MORE on a datagram socket (QNX has none): the data waits in the
 * runtime and goes out with the next send without the flag, as one
 * datagram, to the address the first part named. Per descriptor (a dup
 * has its own); dropped when the descriptor closes. A stream takes the
 * flag as the hint it is and sends at once. */
#define LX_MSG_MORE 0x8000
#define CORK_MAX 65507

static struct cork {
    char *buf;
    size_t n;
    struct sockaddr_storage to;
    socklen_t tl;
} *corks[LX_FD_TRACK]; /* (made when first needed: a process's memory is committed on QNX) */
void lx_net_fd_gone(int fd)
{
    if (fd < 0 || fd >= LX_FD_TRACK || !corks[fd])
        return;
    pthread_mutex_lock(&cork_lock); /* the cork itself stays: a send may still hold it */
    free(corks[fd]->buf);
    corks[fd]->buf = NULL;
    corks[fd]->n = 0;
    pthread_mutex_unlock(&cork_lock);
}

static int is_dgram(int fd)
{
    int type;
    socklen_t tl = sizeof(type);
    return getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &tl) == 0 && (type & 0xf) == SOCK_DGRAM;
}

/* 1 when MSG_MORE or held data make it the runtime's send, with *r its
 * result; 0 to send as usual. */
static int cork_send(int fd, long flags, const struct iovec *iov, size_t n, const struct sockaddr *to,
                     socklen_t tl, long *r)
{
    if (fd < 0 || fd >= LX_FD_TRACK || (!(flags & LX_MSG_MORE) && !(corks[fd] && corks[fd]->buf)) || !is_dgram(fd))
        return 0;
    size_t len = 0;
    for (size_t i = 0; i < n; i++)
        len += iov[i].iov_len;
    pthread_mutex_lock(&cork_lock);
    struct cork *c = corks[fd] ? corks[fd] : (corks[fd] = calloc(1, sizeof(struct cork)));
    if (!c) {
        pthread_mutex_unlock(&cork_lock);
        *r = -LX_ENOMEM;
        return 1;
    }
    if (c->n + len > CORK_MAX) {
        pthread_mutex_unlock(&cork_lock);
        *r = -LX_EMSGSIZE;
        return 1;
    }
    char *nb = malloc(c->n + len + 1);
    if (!nb) {
        pthread_mutex_unlock(&cork_lock);
        *r = -LX_ENOMEM;
        return 1;
    }
    size_t at = c->n;
    if (at)
        memcpy(nb, c->buf, at);
    pthread_mutex_unlock(&cork_lock);
    for (size_t i = 0; i < n; i++) { /* EFAULT here leaves the held data as it was */
        memcpy(nb + at, iov[i].iov_base, iov[i].iov_len);
        at += iov[i].iov_len;
    }
    pthread_mutex_lock(&cork_lock);
    if (!c->buf && to) {
        memcpy(&c->to, to, tl);
        c->tl = tl;
    } else if (!c->buf) {
        c->tl = 0;
    }
    free(c->buf);
    c->buf = nb;
    c->n = at;
    if (flags & LX_MSG_MORE) {
        pthread_mutex_unlock(&cork_lock);
        *r = (long)len;
        return 1;
    }
    char *out = c->buf;
    size_t on = c->n;
    struct sockaddr_storage dst = c->to;
    socklen_t dl = c->tl;
    c->buf = NULL;
    c->n = 0;
    pthread_mutex_unlock(&cork_lock);
    ssize_t w = sendto(fd, out, on, msgflags_to_host(flags), dl ? (struct sockaddr *)&dst : NULL, dl);
    if (w < 0 && errno == EISCONN && dl)
        w = sendto(fd, out, on, msgflags_to_host(flags), NULL, 0);
    *r = w < 0 ? sock_err(fd, errno) : (long)len;
    free(out);
    LX_IO_DONE(fd);
    return 1;
}

long lx_sys_sendto(long *a)
{
    SOCK_SPECIAL(a, LX_SOCK_SENDTO);
    long fe = flag_check((int)a[0], a[3]);
    if (fe)
        return fe;
    struct sockaddr_storage h;
    socklen_t hl = 0;
    int to = a[4] != 0;
    if (to) {
        long e = addr_in((const void *)a[4], (uint32_t)a[5], &h, &hl);
        if (e)
            return e;
        /* A stream ignores the address on Linux: one not connected is a
         * broken pipe (a BSD stack would connect it to the address). */
        int type;
        socklen_t tl = sizeof(type);
        struct sockaddr_storage peer;
        socklen_t pl = sizeof(peer);
        if (getsockopt((int)a[0], SOL_SOCKET, SO_TYPE, &type, &tl) == 0 && (type & 0xf) == SOCK_STREAM) {
            if (getpeername((int)a[0], (struct sockaddr *)&peer, &pl) < 0) {
                if (!(a[3] & 0x4000)) /* MSG_NOSIGNAL */
                    lx_signal_raise(lx_thread_self(), 13 /* SIGPIPE */, NULL);
                return -LX_EPIPE;
            }
            to = 0; /* to the peer */
            hl = 0;
        }
    }
    long cr;
    struct iovec one;
    one.iov_base = (void *)a[1];
    one.iov_len = (size_t)a[2];
    if (cork_send((int)a[0], a[3], &one, 1, to ? (struct sockaddr *)&h : NULL, hl, &cr))
        return cr;
    sigset_t old;
    nosigpipe(a[3], 1, &old);
    lx_lazy_ready((const void *)a[1], (size_t)a[2]);
    ssize_t r = sendto((int)a[0], (const void *)a[1], (size_t)a[2], msgflags_to_host(a[3]),
                       to ? (struct sockaddr *)&h : NULL, hl);
    /* An address for a connected socket: Linux ignores it on a stream and
     * sends a datagram there (traceroute names the peer it connected to);
     * BSD stacks refuse with EISCONN. To the peer, then. */
    if (r < 0 && errno == EISCONN && to)
        r = sendto((int)a[0], (const void *)a[1], (size_t)a[2], msgflags_to_host(a[3]), NULL, 0);
    int e = errno;
    nosigpipe(a[3], 0, &old);
    LX_IO_DONE((int)a[0]);
    return r < 0 ? sock_err((int)a[0], e) : r;
}

long lx_sys_recvfrom(long *a)
{
    SOCK_SPECIAL(a, LX_SOCK_RECVFROM);
    long fe = flag_check((int)a[0], a[3]);
    if (fe)
        return fe;
    if (a[4] && a[5] && *(const int32_t *)a[5] < 0)
        return -LX_EINVAL; /* a negative address length */
    struct sockaddr_storage h;
    socklen_t hl = sizeof(h);
    lx_lazy_ready((void *)a[1], (size_t)a[2]);
    ssize_t r = recvfrom((int)a[0], (void *)a[1], (size_t)a[2], msgflags_to_host(a[3]),
                         a[4] ? (struct sockaddr *)&h : NULL, a[4] ? &hl : NULL);
    int e = errno;
    LX_IO_DONE((int)a[0]);
    if (r < 0)
        return sock_err((int)a[0], e);
    if (a[4] && hl)
        addr_out((struct sockaddr *)&h, hl, (void *)a[4], (uint32_t *)a[5]);
    else if (a[5])
        *(uint32_t *)a[5] = 0;
    return r;
}

/* ---- sendmsg / recvmsg ------------------------------------------------------------- */

struct lx_cmsghdr {
    uint64_t len;
    int32_t level;
    int32_t type;
};
#define LX_CMSG_ALIGN(n) (((n) + 7) & ~(size_t)7)
#define LX_CMSG_HDR LX_CMSG_ALIGN(sizeof(struct lx_cmsghdr))

/* Carried: SCM_RIGHTS (descriptors), and what UDP servers ask for with each
 * datagram: the address it was sent to and the interface it came in on
 * (IP_PKTINFO, two messages on BSD), TTL, TOS and their IPv6 counterparts.
 * SCM_CREDENTIALS arrive where the receiver set SO_PASSCRED: the host fills
 * in who sent the message, so what the sender attached is not needed.
 * Other control messages are dropped. */
#define LX_IP_TOS 1
#define LX_IP_TTL 2
#define LX_IP_PKTINFO 8
#define LX_IPV6_PKTINFO 50
#define LX_IPV6_HOPLIMIT 52
#define LX_IPV6_TCLASS 67

struct lx_pktinfo { /* struct in_pktinfo */
    int32_t ifindex;
    struct in_addr spec_dst, addr;
};

static char *cmsg_put(char *buf, size_t cap, size_t *out, int level, int type, const void *data, size_t len)
{
    if (len > cap || CMSG_SPACE(len) > cap - *out)
        return NULL;
    struct cmsghdr *h = (struct cmsghdr *)(buf + *out);
    memset(h, 0, CMSG_SPACE(len));
    h->cmsg_len = CMSG_LEN(len);
    h->cmsg_level = level;
    h->cmsg_type = type;
    memcpy(CMSG_DATA(h), data, len);
    *out += CMSG_SPACE(len);
    return buf;
}

/* The host's length, or CMSG_BAD for a message that does not fit the
 * buffer the guest gave (EINVAL, as on Linux). */
#define CMSG_BAD ((size_t)-1)

static size_t cmsg_to_host(const struct lx_msghdr *m, char *buf, size_t cap)
{
    size_t out = 0, off = 0, total = m->control ? m->controllen : 0;
    const char *base = (const char *)(uintptr_t)m->control;
    /* Every length here is the guest's: compared with what is left, never
     * added to a pointer first (a huge one would wrap). */
    while (total - off >= sizeof(struct lx_cmsghdr)) {
        const struct lx_cmsghdr *c = (const struct lx_cmsghdr *)(base + off);
        size_t len = c->len, left = total - off;
        if (len < LX_CMSG_HDR || len > left)
            return CMSG_BAD;
        const void *data = base + off + LX_CMSG_HDR;
        size_t n = len - LX_CMSG_HDR;
        char *done = buf;
        if (c->level == LX_SOL_SOCKET && c->type == LX_SCM_RIGHTS) {
            done = cmsg_put(buf, cap, &out, SOL_SOCKET, SCM_RIGHTS, data, n);
        } else if (c->level == IPPROTO_IP && c->type == LX_IP_PKTINFO && n >= sizeof(struct lx_pktinfo)) {
            struct lx_pktinfo pi;
            memcpy(&pi, data, sizeof(pi));
#ifdef IP_SENDSRCADDR
            if (pi.spec_dst.s_addr) /* BSD chooses the interface by the source address */
                done = cmsg_put(buf, cap, &out, IPPROTO_IP, IP_SENDSRCADDR, &pi.spec_dst, sizeof(pi.spec_dst));
#else
            done = cmsg_put(buf, cap, &out, IPPROTO_IP, IP_PKTINFO, &pi, sizeof(pi));
#endif
        } else if (c->level == IPPROTO_IPV6 && c->type == LX_IPV6_PKTINFO && n >= sizeof(struct in6_pktinfo)) {
            done = cmsg_put(buf, cap, &out, IPPROTO_IPV6, IPV6_PKTINFO, data, sizeof(struct in6_pktinfo));
        }
        if (!done)
            return CMSG_BAD; /* more than one message carries */
        if (LX_CMSG_ALIGN(len) >= left)
            break;
        off += LX_CMSG_ALIGN(len);
    }
    return out;
}

/* A small control message for the guest. */
static void cmsg_give(struct lx_msghdr *m, size_t *out, int level, int type, const void *data, size_t len)
{
    size_t cap = m->controllen;
    if (cap < *out || cap - *out < LX_CMSG_HDR + len) {
        m->flags |= 0x8; /* MSG_CTRUNC */
        return;
    }
    char *dst = (char *)(uintptr_t)m->control + *out;
    struct lx_cmsghdr lc = {LX_CMSG_HDR + len, level, type};
    memcpy(dst, &lc, sizeof(lc));
    memcpy(dst + LX_CMSG_HDR, data, len);
    *out += LX_CMSG_ALIGN(LX_CMSG_HDR + len);
    if (*out > cap)
        *out = cap;
}

/* Who sent a message, in the guest's ids. */
static int cred_from_host(const struct cmsghdr *c, struct lx_ucred *out)
{
#ifdef __QNX__
    struct sockcred2 k;
    if (c->cmsg_type != SCM_CREDS2 || c->cmsg_len < CMSG_LEN(offsetof(struct sockcred2, sc_groups)))
        return 0;
    memcpy(&k, CMSG_DATA(c), offsetof(struct sockcred2, sc_groups));
    *out = (struct lx_ucred){k.sc_pid, k.sc_uid, k.sc_gid};
#else
    if (c->cmsg_type != SCM_CREDENTIALS || c->cmsg_len < CMSG_LEN(sizeof(*out)))
        return 0;
    memcpy(out, CMSG_DATA(c), sizeof(*out)); /* struct ucred */
#endif
    out->pid = (int32_t)lx_pid_out(out->pid);
    out->uid = lx_uid_to_guest(out->uid);
    out->gid = lx_gid_to_guest(out->gid);
    return 1;
}

static void cmsg_from_host(struct msghdr *h, struct lx_msghdr *m, int cloexec)
{
    size_t out = 0, cap = m->control ? m->controllen : 0;
    char *dst = (char *)(uintptr_t)m->control;
    struct lx_pktinfo pi = {0};
    int have_pi = 0;
    for (struct cmsghdr *c = h->msg_controllen ? CMSG_FIRSTHDR(h) : NULL; c; c = CMSG_NXTHDR(h, c)) {
        size_t data = c->cmsg_len - CMSG_LEN(0);
        const unsigned char *cd = CMSG_DATA(c);
        if (c->cmsg_level == IPPROTO_IP) {
#ifdef IP_RECVDSTADDR
            if (c->cmsg_type == IP_RECVDSTADDR) {
                memcpy(&pi.addr, cd, sizeof(pi.addr));
                pi.spec_dst = pi.addr;
                have_pi = 1;
            } else if (c->cmsg_type == IP_RECVIF) {
                pi.ifindex = ((const struct sockaddr_dl *)(const void *)cd)->sdl_index;
                have_pi = 1;
            }
#else
            if (c->cmsg_type == IP_PKTINFO) {
                memcpy(&pi, cd, sizeof(pi));
                have_pi = 1;
            }
#endif
            if (c->cmsg_type == HOST_CMSG_TTL) {
                int32_t ttl = cd[0];
                cmsg_give(m, &out, IPPROTO_IP, LX_IP_TTL, &ttl, sizeof(ttl));
            } else if (c->cmsg_type == HOST_CMSG_TOS) {
                cmsg_give(m, &out, IPPROTO_IP, LX_IP_TOS, cd, 1);
            }
            continue;
        }
        if (c->cmsg_level == IPPROTO_IPV6) {
            int t = c->cmsg_type == IPV6_PKTINFO ? LX_IPV6_PKTINFO : c->cmsg_type == IPV6_HOPLIMIT ? LX_IPV6_HOPLIMIT
                    : c->cmsg_type == IPV6_TCLASS ? LX_IPV6_TCLASS : 0;
            if (t)
                cmsg_give(m, &out, IPPROTO_IPV6, t, cd, data);
            continue;
        }
        struct lx_ucred cred;
        if (c->cmsg_level == SOL_SOCKET && cred_from_host(c, &cred))
            cmsg_give(m, &out, LX_SOL_SOCKET, LX_SCM_CREDENTIALS, &cred, sizeof(cred));
        if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS)
            continue;
        if (cloexec) /* (the host's own flag for it is not heeded on QNX) */
            for (size_t i = 0; i < data / sizeof(int); i++)
                fcntl(((const int *)(const void *)cd)[i], F_SETFD, FD_CLOEXEC);
        size_t room = cap - out > LX_CMSG_HDR ? (cap - out - LX_CMSG_HDR) & ~(sizeof(int) - 1) : 0;
        if (data > room) {
            /* As on Linux: the descriptors that fit are passed, the rest
             * closed (they are this process's by now), and MSG_CTRUNC set. */
            const int *fds = (const int *)(const void *)CMSG_DATA(c);
            for (size_t i = room / sizeof(int); i < data / sizeof(int); i++)
                close(fds[i]);
            m->flags |= 0x8; /* MSG_CTRUNC */
            data = room;
            if (!data)
                continue; /* (later messages' descriptors are closed too) */
        }
        struct lx_cmsghdr lc = {LX_CMSG_HDR + data, LX_SOL_SOCKET, LX_SCM_RIGHTS};
        memcpy(dst + out, &lc, sizeof(lc));
        memcpy(dst + out + LX_CMSG_HDR, CMSG_DATA(c), data);
        out += LX_CMSG_ALIGN(LX_CMSG_HDR + data);
    }
    if (have_pi)
        cmsg_give(m, &out, IPPROTO_IP, LX_IP_PKTINFO, &pi, sizeof(pi));
    m->controllen = out;
}

long lx_sys_sendmsg(long *a)
{
    SOCK_SPECIAL(a, LX_SOCK_SENDMSG);
    long fe = flag_check((int)a[0], a[2]);
    if (fe)
        return fe;
    struct lx_msghdr *m = (struct lx_msghdr *)a[1];
    struct sockaddr_storage addr;
    socklen_t al = 0;
    if (m->name) {
        long e = addr_in((const void *)(uintptr_t)m->name, m->namelen, &addr, &al);
        if (e)
            return e;
    }
    char ctl[512] __attribute__((aligned(8)));
    struct msghdr h;
    memset(&h, 0, sizeof(h));
    h.msg_name = m->name ? &addr : NULL;
    h.msg_namelen = al;
    h.msg_iov = (struct iovec *)(uintptr_t)m->iov; /* same layout */
    h.msg_iovlen = (int)m->iovlen;
    lx_lazy_ready_iov(h.msg_iov, m->iovlen <= 1024 ? m->iovlen : 0);
    size_t cl = cmsg_to_host(m, ctl, sizeof(ctl));
    if (cl == CMSG_BAD)
        return -LX_EINVAL;
    h.msg_controllen = (socklen_t)cl;
    h.msg_control = cl ? ctl : NULL;
    long cr;
    if (!cl && m->iovlen <= 1024 &&
        cork_send((int)a[0], a[2], h.msg_iov, m->iovlen, h.msg_name, al, &cr))
        return cr;
    sigset_t old;
    nosigpipe(a[2], 1, &old);
    ssize_t r = sendmsg((int)a[0], &h, msgflags_to_host(a[2]));
    if (r < 0 && errno == EISCONN && h.msg_name) { /* as sendto above */
        h.msg_name = NULL;
        h.msg_namelen = 0;
        r = sendmsg((int)a[0], &h, msgflags_to_host(a[2]));
    }
    int e = errno;
    nosigpipe(a[2], 0, &old);
    LX_IO_DONE((int)a[0]);
    return r < 0 ? sock_err((int)a[0], e) : r;
}

long lx_sys_recvmsg(long *a)
{
    SOCK_SPECIAL(a, LX_SOCK_RECVMSG);
    struct lx_msghdr *m = (struct lx_msghdr *)a[1];
    if (m->name && (int32_t)m->namelen < 0) /* the header first, then the flags */
        return -LX_EINVAL;
    long fe = flag_check((int)a[0], a[2]);
    if (fe)
        return fe;
    struct sockaddr_storage addr;
    char ctl[512] __attribute__((aligned(8)));
    struct msghdr h;
    memset(&h, 0, sizeof(h));
    h.msg_name = m->name ? &addr : NULL;
    h.msg_namelen = m->name ? sizeof(addr) : 0;
    h.msg_iov = (struct iovec *)(uintptr_t)m->iov;
    h.msg_iovlen = (int)m->iovlen;
    lx_lazy_ready_iov(h.msg_iov, m->iovlen <= 1024 ? m->iovlen : 0);
    h.msg_control = m->control ? ctl : NULL;
    h.msg_controllen = m->control ? sizeof(ctl) : 0;
    int hflags = msgflags_to_host(a[2]) | ((a[2] & 0x40000000) ? MSG_CMSG_CLOEXEC : 0);
    ssize_t r = recvmsg((int)a[0], &h, hflags);
    int e = errno;
    LX_IO_DONE((int)a[0]);
    if (r < 0)
        return sock_err((int)a[0], e);
    if (m->name)
        addr_out((struct sockaddr *)&addr, h.msg_namelen, (void *)(uintptr_t)m->name, &m->namelen);
    m->flags = msgflags_from_host(h.msg_flags);
    if (m->control)
        cmsg_from_host(&h, m, (a[2] & 0x40000000) != 0);
    return r;
}

struct lx_mmsghdr {
    struct lx_msghdr hdr;
    uint32_t len;
    uint32_t pad;
};

long lx_sys_sendmmsg(long *a)
{
    struct lx_mmsghdr *v = (struct lx_mmsghdr *)a[1];
    if (fcntl((int)a[0], F_GETFD) < 0 && !lx_fd_special((int)a[0]))
        return -LX_EBADF; /* before anything about the messages, as Linux */
    long n = 0, vlen = (unsigned)a[2] > 1024 ? 1024 : (long)(unsigned)a[2]; /* UIO_MAXIOV */
    for (; n < vlen; n++) {
        long b[6] = {a[0], (long)&v[n].hdr, a[3], 0, 0, 0};
        long r = lx_sys_sendmsg(b);
        if (r < 0)
            return n ? n : r;
        v[n].len = (uint32_t)r;
    }
    return n;
}

long lx_sys_recvmmsg(long *a)
{
    struct lx_mmsghdr *v = (struct lx_mmsghdr *)a[1];
    if (fcntl((int)a[0], F_GETFD) < 0 && !lx_fd_special((int)a[0]))
        return -LX_EBADF;
    /* The timeout: checked after each message, as Linux does. */
    struct timespec end = {0, 0};
    if (a[4]) {
        const int64_t *ts = (const int64_t *)a[4]; /* a bad address: EFAULT */
        if (ts[0] < 0 || ts[1] < 0 || ts[1] >= 1000000000)
            return -LX_EINVAL;
        clock_gettime(CLOCK_MONOTONIC, &end);
        end.tv_sec += (time_t)ts[0] + (end.tv_nsec + ts[1]) / 1000000000;
        end.tv_nsec = (end.tv_nsec + ts[1]) % 1000000000;
    }
    long n = 0, vlen = (unsigned)a[2] > 1024 ? 1024 : (long)(unsigned)a[2];
    for (; n < vlen; n++) {
        /* MSG_WAITFORONE: only the first message may block. */
        long flags = (n && (a[3] & 0x10000)) ? (a[3] | 0x40) : a[3];
        long b[6] = {a[0], (long)&v[n].hdr, flags & ~0x10000L, 0, 0, 0};
        long r = lx_sys_recvmsg(b);
        if (r < 0)
            return n ? n : r;
        v[n].len = (uint32_t)r;
        struct timespec now;
        if (a[4] && clock_gettime(CLOCK_MONOTONIC, &now) == 0 &&
            (now.tv_sec > end.tv_sec || (now.tv_sec == end.tv_sec && now.tv_nsec >= end.tv_nsec)))
            return n + 1;
    }
    return n;
}

/* ---- options ------------------------------------------------------------------------ */

struct optmap {
    int lx_level, lx_name, level, name;
};

#define OPT_PEERCRED (-1) /* answered by peercred() */

static const struct optmap opts[] = {
    {1, 17, SOL_SOCKET, OPT_PEERCRED},
    {1, 2, SOL_SOCKET, SO_REUSEADDR},   {1, 3, SOL_SOCKET, SO_TYPE},
    {1, 4, SOL_SOCKET, SO_ERROR},       {1, 5, SOL_SOCKET, SO_DONTROUTE},
    {1, 6, SOL_SOCKET, SO_BROADCAST},   {1, 7, SOL_SOCKET, SO_SNDBUF},
    {1, 8, SOL_SOCKET, SO_RCVBUF},      {1, 9, SOL_SOCKET, SO_KEEPALIVE},
    {1, 10, SOL_SOCKET, SO_OOBINLINE},  {1, 13, SOL_SOCKET, SO_LINGER},
    {1, 18, SOL_SOCKET, SO_RCVLOWAT},   {1, 19, SOL_SOCKET, SO_SNDLOWAT},
    {1, 20, SOL_SOCKET, SO_RCVTIMEO},   {1, 21, SOL_SOCKET, SO_SNDTIMEO},
    {1, 30, SOL_SOCKET, SO_ACCEPTCONN}, {1, 38, SOL_SOCKET, SO_PROTOCOL},
    {1, 39, SOL_SOCKET, SO_DOMAIN},
#ifdef __QNX__
    {1, LX_SO_PASSCRED, SOL_LOCAL, LOCAL_CREDS_PERSISTENT},
#else
    {1, LX_SO_PASSCRED, SOL_SOCKET, SO_PASSCRED},
#endif
#ifdef SO_REUSEPORT
    {1, 15, SOL_SOCKET, SO_REUSEPORT},
#endif
    {IPPROTO_TCP, 1, IPPROTO_TCP, TCP_NODELAY},
#ifdef TCP_KEEPIDLE
    {IPPROTO_TCP, 4, IPPROTO_TCP, TCP_KEEPIDLE},
#endif
#ifdef TCP_KEEPINTVL
    {IPPROTO_TCP, 5, IPPROTO_TCP, TCP_KEEPINTVL},
#endif
#ifdef TCP_KEEPCNT
    {IPPROTO_TCP, 6, IPPROTO_TCP, TCP_KEEPCNT},
#endif
    {IPPROTO_IP, 1, IPPROTO_IP, IP_TOS},
    {IPPROTO_IP, 2, IPPROTO_IP, IP_TTL},
    {IPPROTO_IP, 3, IPPROTO_IP, IP_HDRINCL},
    /* Multicast (mDNS, SSDP): struct ip_mreq / ip_mreqn and ipv6_mreq have
     * the same layout on both, and BSD takes a byte or an int for the TTL
     * and loop options, as Linux does. */
    {IPPROTO_IP, 32, IPPROTO_IP, IP_MULTICAST_IF},
    {IPPROTO_IP, 33, IPPROTO_IP, IP_MULTICAST_TTL},
    {IPPROTO_IP, 34, IPPROTO_IP, IP_MULTICAST_LOOP},
    {IPPROTO_IP, 35, IPPROTO_IP, IP_ADD_MEMBERSHIP},
    {IPPROTO_IP, 36, IPPROTO_IP, IP_DROP_MEMBERSHIP},
    {IPPROTO_IPV6, 16, IPPROTO_IPV6, IPV6_UNICAST_HOPS},
    {IPPROTO_IPV6, 17, IPPROTO_IPV6, IPV6_MULTICAST_IF},
    {IPPROTO_IPV6, 18, IPPROTO_IPV6, IPV6_MULTICAST_HOPS},
    {IPPROTO_IPV6, 19, IPPROTO_IPV6, IPV6_MULTICAST_LOOP},
    {IPPROTO_IPV6, 20, IPPROTO_IPV6, IPV6_JOIN_GROUP},
    {IPPROTO_IPV6, 21, IPPROTO_IPV6, IPV6_LEAVE_GROUP},
    {IPPROTO_IPV6, 26, IPPROTO_IPV6, IPV6_V6ONLY},
    {IPPROTO_IP, 12, IPPROTO_IP, IP_RECVTTL},
    {IPPROTO_IP, 13, IPPROTO_IP, IP_RECVTOS},
    {IPPROTO_IPV6, 49, IPPROTO_IPV6, IPV6_RECVPKTINFO},
    {IPPROTO_IPV6, 51, IPPROTO_IPV6, IPV6_RECVHOPLIMIT},
    {IPPROTO_IPV6, 66, IPPROTO_IPV6, IPV6_RECVTCLASS},
    {IPPROTO_IPV6, 67, IPPROTO_IPV6, IPV6_TCLASS},
};

/* Options that change what a socket does, which the runtime does not
 * translate (or the host lacks): refused, so the program knows. */
static int refused_opt(long level, long name)
{
    return (level == 1 && name == 25) ||             /* SO_BINDTODEVICE */
           (level == IPPROTO_IP && name == 19) ||    /* IP_TRANSPARENT */
           (level == IPPROTO_IPV6 && name == 50);    /* IPV6_PKTINFO: per message only */
}

static const struct optmap *find_opt(long level, long name)
{
    for (size_t i = 0; i < sizeof(opts) / sizeof(opts[0]); i++)
        if (opts[i].lx_level == level && opts[i].lx_name == name)
            return &opts[i];
    return NULL;
}

#define LX_MCAST_JOIN_GROUP 42
#define LX_MCAST_LEAVE_GROUP 45

/* MCAST_JOIN_GROUP / MCAST_LEAVE_GROUP (IPv4 and IPv6): struct group_req
 * is an interface index (the host's, as netif.c reports them) and a
 * sockaddr_storage, which on 64-bit Linux starts at offset 8. */
static long mcast_group(int fd, long level, long name, const unsigned char *v, long len)
{
#if defined(MCAST_JOIN_GROUP) && defined(MCAST_LEAVE_GROUP)
    if (len < 136) /* sizeof(struct group_req) */
        return -LX_EINVAL;
    struct group_req g;
    memset(&g, 0, sizeof(g));
    uint32_t ifx;
    memcpy(&ifx, v, 4);
    g.gr_interface = ifx;
    socklen_t hl = sizeof(g.gr_group);
    long e = addr_in(v + 8, 128, &g.gr_group, &hl);
    if (e)
        return e;
    if (setsockopt(fd, level == IPPROTO_IP ? IPPROTO_IP : IPPROTO_IPV6,
                   name == LX_MCAST_JOIN_GROUP ? MCAST_JOIN_GROUP : MCAST_LEAVE_GROUP, &g, sizeof(g)) == 0)
        return 0;
    /* BSD stacks keep multicast to datagram and raw sockets; Linux lets a
     * stream socket join too, to no effect, since TCP receives no
     * multicast. So a join there succeeds, and a socket that never became
     * a member is told so when it leaves. */
    int type;
    socklen_t tl = sizeof(type);
    if (errno == EOPNOTSUPP && getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &tl) == 0 && (type & 0xf) == SOCK_STREAM)
        return name == LX_MCAST_JOIN_GROUP ? 0 : -LX_EADDRNOTAVAIL;
    return lx_err(errno);
#else
    (void)fd, (void)level, (void)name, (void)v, (void)len;
    return -LX_ENOPROTOOPT;
#endif
}

/* Other options outside the table are accepted and ignored when set (they
 * tune behaviour QNX does not have) and unknown when read. */
long lx_sys_setsockopt(long *a)
{
    SOCK_SPECIAL(a, LX_SOCK_SETSOCKOPT);
    int stype;
    socklen_t stl = sizeof(stype);
    if (getsockopt((int)a[0], SOL_SOCKET, SO_TYPE, &stype, &stl) < 0) /* EBADF, ENOTSOCK first */
        return sock_err((int)a[0], errno);
    stype &= 0xf; /* QNX adds the creation flags */
    if ((int)a[2] < 0 || (a[1] == IPPROTO_TCP && stype != SOCK_STREAM) || (a[1] == IPPROTO_UDP && stype != SOCK_DGRAM) ||
        (a[1] != LX_SOL_SOCKET && a[1] != IPPROTO_IP && a[1] != IPPROTO_IPV6 && a[1] != IPPROTO_TCP &&
         a[1] != IPPROTO_UDP && a[1] != 255 && a[1] != 58 && a[1] != 132))
        return -LX_ENOPROTOOPT; /* as Linux: no such level or option for this socket */
    if (!a[3] && a[4] > 0)
        return -LX_EFAULT;
    if ((a[1] == IPPROTO_IP || a[1] == IPPROTO_IPV6) && (a[2] == LX_MCAST_JOIN_GROUP || a[2] == LX_MCAST_LEAVE_GROUP))
        return mcast_group((int)a[0], a[1], a[2], (const unsigned char *)a[3], a[4]);
    if (a[1] == IPPROTO_IPV6 && a[2] == 1 /* IPV6_ADDRFORM */) {
        struct sockaddr_in6 peer;
        socklen_t pl = sizeof(peer);
        int want = 0;
        if (a[4] < (long)sizeof(int))
            return -LX_EINVAL;
        memcpy(&want, (const void *)a[3], sizeof(int));
        /* Linux: an IPv6 TCP or UDP socket, connected, to a v4-mapped peer. */
        if (want != LX_AF_INET || getpeername((int)a[0], (struct sockaddr *)&peer, &pl) < 0 ||
            peer.sin6_family != AF_INET6 || !IN6_IS_ADDR_V4MAPPED(&peer.sin6_addr))
            return -LX_EINVAL;
        if ((int)a[0] < LX_FD_TRACK)
            addrform4[(int)a[0]] = 1;
        return 0;
    }
    const struct optmap *o = find_opt(a[1], a[2]);
    if (o && o->name == OPT_PEERCRED)
        return -LX_ENOPROTOOPT;
#ifdef __QNX__
    if (a[1] == LX_SOL_SOCKET && a[2] == LX_SO_PASSCRED) {
        if (a[4] < (long)sizeof(int))
            return -LX_EINVAL;
        LX_RET(setsockopt((int)a[0], SOL_LOCAL, LOCAL_CREDS_PERSISTENT, (const void *)a[3], sizeof(int)));
    }
#endif
    if (a[1] == IPPROTO_IP && a[2] == LX_IP_PKTINFO) {
        if (a[4] < (long)sizeof(int))
            return -LX_EINVAL;
#ifdef IP_RECVDSTADDR
        if (setsockopt((int)a[0], IPPROTO_IP, IP_RECVDSTADDR, (const void *)a[3], sizeof(int)) < 0)
            return lx_err(errno);
        LX_RET(setsockopt((int)a[0], IPPROTO_IP, IP_RECVIF, (const void *)a[3], sizeof(int)));
#else
        LX_RET(setsockopt((int)a[0], IPPROTO_IP, IP_PKTINFO, (const void *)a[3], sizeof(int)));
#endif
    }
    if (o)
        LX_RET(setsockopt((int)a[0], o->level, o->name, (const void *)a[3], (socklen_t)a[4]));
    int type;
    socklen_t tl = sizeof(type);
    if (getsockopt((int)a[0], SOL_SOCKET, SO_TYPE, &type, &tl) < 0) /* EBADF, ENOTSOCK */
        return lx_err(errno);
    if (refused_opt(a[1], a[2])) {
        LXLOG(1, "setsockopt(level %ld, option %ld) not supported", a[1], a[2]);
        return -LX_ENOPROTOOPT;
    }
    LXLOG(1, "setsockopt(level %ld, option %ld) ignored", a[1], a[2]);
    return 0;
}

/* SO_PEERCRED: struct ucred. */
static long peercred(int fd, void *out, uint32_t *len)
{
    struct lx_ucred c;
#ifdef __QNX__
    struct xucred x;
    socklen_t xl = sizeof(x);
    if (getsockopt(fd, SOL_LOCAL, LOCAL_PEERCRED, &x, &xl) == 0)
        c = (struct lx_ucred){x.cr_pid, x.cr_uid, x.cr_gid};
    else if (lx_fd_pair(fd)) /* a socketpair: QNX keeps nobody's */
        c = (struct lx_ucred){0, lx_euid(), getegid()};
    else
        return lx_err(errno);
#else
    socklen_t cl = sizeof(c);
    if (getsockopt(fd, SOL_SOCKET, 17, &c, &cl) < 0)
        return lx_err(errno);
#endif
    if (!c.pid) /* QNX has none for a socketpair */
        c.pid = lx_fd_pair(fd);
    c.pid = (int32_t)lx_pid_out(c.pid);
    c.uid = lx_uid_to_guest(c.uid);
    c.gid = lx_gid_to_guest(c.gid);
    size_t n = *len < sizeof(c) ? *len : sizeof(c);
    memcpy(out, &c, n);
    *len = (uint32_t)n;
    return 0;
}

/* BSD answers a flag with its bit (SO_KEEPALIVE: 8), Linux with 1. */
static int is_flag(const struct optmap *o)
{
    if (o->level == IPPROTO_TCP)
        return o->name == TCP_NODELAY;
    return o->level == SOL_SOCKET &&
           (o->name == SO_REUSEADDR || o->name == SO_DONTROUTE || o->name == SO_BROADCAST ||
            o->name == SO_KEEPALIVE || o->name == SO_OOBINLINE || o->name == SO_ACCEPTCONN
#ifdef SO_REUSEPORT
            || o->name == SO_REUSEPORT
#endif
           );
}

long lx_sys_getsockopt(long *a)
{
    SOCK_SPECIAL(a, LX_SOCK_GETSOCKOPT);
    /* Linux's order: the descriptor, the length (EFAULT, EINVAL), the
     * level (EOPNOTSUPP where the protocol has none such), the option
     * (ENOPROTOOPT), then the buffer (EFAULT). */
    int type;
    socklen_t tl = sizeof(type);
    if (getsockopt((int)a[0], SOL_SOCKET, SO_TYPE, &type, &tl) < 0)
        return sock_err((int)a[0], errno);
    type &= 0xf; /* QNX adds the creation flags */
    if (!a[4])
        return -LX_EFAULT;
    if (*(const int32_t *)a[4] < 0)
        return -LX_EINVAL;
    long lv = a[1];
    if (lv != LX_SOL_SOCKET && lv != IPPROTO_IP && lv != IPPROTO_IPV6 && lv != IPPROTO_TCP && lv != IPPROTO_UDP &&
        lv != IPPROTO_ICMPV6 && lv != 255 /* SOL_RAW */)
        return -LX_EOPNOTSUPP;
    if ((lv == IPPROTO_TCP && type != SOCK_STREAM) || (lv == IPPROTO_UDP && type != SOCK_DGRAM))
        return -LX_EOPNOTSUPP;
    const struct optmap *o = find_opt(a[1], a[2]);
    if (!o)
        return -LX_ENOPROTOOPT;
    if (!a[3] && *(const int32_t *)a[4] > 0)
        return -LX_EFAULT;
    socklen_t len = (socklen_t)*(uint32_t *)a[4];
    if (o->name == OPT_PEERCRED)
        return peercred((int)a[0], (void *)a[3], (uint32_t *)a[4]);
    if (getsockopt((int)a[0], o->level, o->name, (void *)a[3], &len) < 0)
        return lx_err(errno);
    if (o->level == SOL_SOCKET && o->name == SO_ERROR && len >= sizeof(int))
        *(int *)a[3] = (int)(-lx_err(*(int *)a[3]));      /* errno value */
    if (o->level == SOL_SOCKET && o->name == SO_TYPE && len >= sizeof(int))
        *(int *)a[3] = *(int *)a[3] & 0xf;
    if (o->level == SOL_SOCKET && o->name == SO_DOMAIN && len >= sizeof(int))
        *(int *)a[3] = family_from_host(*(int *)a[3]);
    if (is_flag(o) && len >= sizeof(int))
        *(int *)a[3] = *(int *)a[3] != 0;
    *(uint32_t *)a[4] = (uint32_t)len;
    return 0;
}

/* ---- ICMP echo sockets ----------------------------------------------------------
 * socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP) (and ICMPv6): Linux's "ping
 * sockets", which ping libraries use without privileges (Go's pro-bing,
 * Python's icmplib, fping, iputils first of all). The program sends echo
 * requests and receives the replies to them, without IP header; the kernel
 * puts the socket's identifier (its "port") in each request and keeps only
 * replies that carry it. QNX has raw ICMP sockets instead: one carries the
 * echo socket here, and this does the rest. Where the QNX user may not open
 * raw sockets, socket() fails with EACCES, as on Linux outside
 * net.ipv4.ping_group_range. */

struct pingsock {
    struct lx_fdobj obj;
    int v6;
    uint16_t id;
};

/* (sock_plain: SOCK_SPECIAL leaves the call to the plain handler) */

static uint16_t inet_sum(const unsigned char *p, size_t n)
{
    uint32_t s = 0;
    for (; n > 1; p += 2, n -= 2)
        s += (uint32_t)(p[0] << 8 | p[1]);
    if (n)
        s += (uint32_t)p[0] << 8;
    while (s >> 16)
        s = (s & 0xffff) + (s >> 16);
    return (uint16_t)~s;
}

static long ping_send(struct pingsock *ps, int fd, const void *buf, size_t len, long flags, const void *ga,
                      uint32_t glen)
{
    unsigned char pkt[65536];
    if (len < 8 || len > sizeof(pkt))
        return -LX_EINVAL;
    memcpy(pkt, buf, len);
    if (pkt[0] != (ps->v6 ? 128 : 8) || pkt[1] != 0) /* echo requests only, as Linux */
        return -LX_EINVAL;
    pkt[4] = (unsigned char)(ps->id >> 8);
    pkt[5] = (unsigned char)ps->id;
    if (!ps->v6) { /* (the host computes ICMPv6 checksums) */
        pkt[2] = pkt[3] = 0;
        uint16_t c = inet_sum(pkt, len);
        pkt[2] = (unsigned char)(c >> 8);
        pkt[3] = (unsigned char)c;
    }
    struct sockaddr_storage h;
    socklen_t hl = 0;
    if (ga) {
        long e = addr_in(ga, glen, &h, &hl);
        if (e)
            return e;
        if (h.ss_family == AF_INET)
            ((struct sockaddr_in *)&h)->sin_port = 0;
        else if (h.ss_family == AF_INET6)
            ((struct sockaddr_in6 *)&h)->sin6_port = 0;
    }
    ssize_t r = sendto(fd, pkt, len, msgflags_to_host(flags), ga ? (struct sockaddr *)&h : NULL, hl);
    return r < 0 ? lx_err(errno) : (long)len;
}

/* One reply to this socket into pkt: its ICMP length (the IP header taken
 * off), or -errno. Other ICMP messages the raw socket sees are dropped. */
static long ping_take(struct pingsock *ps, int fd, unsigned char *pkt, size_t cap, long flags,
                      struct sockaddr_storage *from, socklen_t *fl, struct msghdr *ctl)
{
    int hf = msgflags_to_host(flags & ~0x2L); /* (MSG_PEEK: see below) */
    for (;;) {
        ssize_t n;
        if (ctl) {
            struct iovec v;
            v.iov_base = pkt;
            v.iov_len = cap;
            ctl->msg_name = from;
            ctl->msg_namelen = sizeof(*from);
            ctl->msg_iov = &v;
            ctl->msg_iovlen = 1;
            n = recvmsg(fd, ctl, hf | ((flags & 0x2) ? MSG_PEEK : 0));
            *fl = ctl->msg_namelen;
        } else {
            *fl = sizeof(*from);
            n = recvfrom(fd, pkt, cap, hf | ((flags & 0x2) ? MSG_PEEK : 0), (struct sockaddr *)from, fl);
        }
        if (n < 0)
            return lx_err(errno);
        size_t off = 0;
        if (!ps->v6 && n >= 20)
            off = (size_t)(pkt[0] & 0xf) * 4;
        int ok = (size_t)n >= off + 8 && pkt[off] == (ps->v6 ? 129 : 0) &&
                 (uint16_t)(pkt[off + 4] << 8 | pkt[off + 5]) == ps->id;
        if (ok) {
            memmove(pkt, pkt + off, (size_t)n - off);
            return (long)((size_t)n - off);
        }
        if (flags & 0x2) /* a peeked message that is not ours: take it off */
            recv(fd, pkt, cap, MSG_DONTWAIT);
        if (flags & 0x40) { /* MSG_DONTWAIT: nothing of ours yet */
            struct pollfd p = {fd, POLLIN, 0};
            if (poll(&p, 1, 0) <= 0)
                return -LX_EAGAIN;
        }
    }
}

static void ping_addr_out(struct sockaddr_storage *h, socklen_t hl, void *ga, uint32_t *glen)
{
    if (h->ss_family == AF_INET)
        ((struct sockaddr_in *)h)->sin_port = 0;
    else if (h->ss_family == AF_INET6)
        ((struct sockaddr_in6 *)h)->sin6_port = 0;
    addr_out((struct sockaddr *)h, hl, ga, glen);
}

static long ping_recv(struct pingsock *ps, int fd, void *buf, size_t len, long flags, void *ga, uint32_t *glen)
{
    unsigned char pkt[65536];
    struct sockaddr_storage from;
    socklen_t fl;
    long n = ping_take(ps, fd, pkt, sizeof(pkt), flags, &from, &fl, NULL);
    if (n < 0)
        return n;
    memcpy(buf, pkt, (size_t)n < len ? (size_t)n : len);
    if (ga)
        ping_addr_out(&from, fl, ga, glen);
    return (flags & 0x20) ? n : ((size_t)n < len ? n : (long)len); /* MSG_TRUNC */
}

static long ping_sock(struct lx_fdobj *o, int fd, int call, long *a)
{
    struct pingsock *ps = (struct pingsock *)o;
    switch (call) {
    case LX_SOCK_BIND: {
        struct sockaddr_storage h;
        socklen_t hl;
        long e = addr_in((const void *)a[1], (uint32_t)a[2], &h, &hl);
        if (e)
            return e;
        uint16_t port = 0;
        if (h.ss_family == AF_INET) {
            port = ntohs(((struct sockaddr_in *)&h)->sin_port);
            ((struct sockaddr_in *)&h)->sin_port = 0;
        } else if (h.ss_family == AF_INET6) {
            port = ntohs(((struct sockaddr_in6 *)&h)->sin6_port);
            ((struct sockaddr_in6 *)&h)->sin6_port = 0;
        }
        if (bind(fd, (struct sockaddr *)&h, hl) < 0)
            return lx_err(errno);
        if (port)
            ps->id = port;
        return 0;
    }
    case LX_SOCK_GETSOCKNAME: {
        struct sockaddr_storage h;
        socklen_t hl = sizeof(h);
        if (getsockname(fd, (struct sockaddr *)&h, &hl) < 0)
            return lx_err(errno);
        if (h.ss_family == AF_INET)
            ((struct sockaddr_in *)&h)->sin_port = htons(ps->id);
        else if (h.ss_family == AF_INET6)
            ((struct sockaddr_in6 *)&h)->sin6_port = htons(ps->id);
        addr_out((struct sockaddr *)&h, hl, (void *)a[1], (uint32_t *)a[2]);
        return 0;
    }
    case LX_SOCK_SENDTO:
        return ping_send(ps, fd, (const void *)a[1], (size_t)a[2], a[3], (const void *)a[4], (uint32_t)a[5]);
    case LX_SOCK_RECVFROM:
        return ping_recv(ps, fd, (void *)a[1], (size_t)a[2], a[3], (void *)a[4], (uint32_t *)a[5]);
    case LX_SOCK_SENDMSG: {
        const struct lx_msghdr *m = (const struct lx_msghdr *)a[1];
        const struct iovec *v = (const struct iovec *)(uintptr_t)m->iov;
        unsigned char buf[65536];
        size_t n = 0;
        for (uint64_t i = 0; i < m->iovlen && n < sizeof(buf); i++) {
            size_t k = v[i].iov_len < sizeof(buf) - n ? v[i].iov_len : sizeof(buf) - n;
            memcpy(buf + n, v[i].iov_base, k);
            n += k;
        }
        return ping_send(ps, fd, buf, n, a[2], m->name ? (const void *)(uintptr_t)m->name : NULL, m->namelen);
    }
    case LX_SOCK_RECVMSG: {
        struct lx_msghdr *m = (struct lx_msghdr *)a[1];
        unsigned char pkt[65536];
        char ctl[512] __attribute__((aligned(8)));
        struct msghdr h;
        memset(&h, 0, sizeof(h));
        h.msg_control = m->control ? ctl : NULL;
        h.msg_controllen = m->control ? sizeof(ctl) : 0;
        struct sockaddr_storage from;
        socklen_t fl;
        long n = ping_take(ps, fd, pkt, sizeof(pkt), a[2], &from, &fl, &h);
        if (n < 0)
            return n;
        const struct iovec *v = (const struct iovec *)(uintptr_t)m->iov;
        size_t done = 0;
        for (uint64_t i = 0; i < m->iovlen && done < (size_t)n; i++) {
            size_t k = v[i].iov_len < (size_t)n - done ? v[i].iov_len : (size_t)n - done;
            memcpy(v[i].iov_base, pkt + done, k);
            done += k;
        }
        if (m->name)
            ping_addr_out(&from, fl, (void *)(uintptr_t)m->name, &m->namelen);
        m->flags = done < (size_t)n ? 0x20 : 0; /* MSG_TRUNC */
        if (m->control)
            cmsg_from_host(&h, m, 0);
        return (a[2] & 0x20) ? n : (long)done;
    }
    case LX_SOCK_LISTEN: case LX_SOCK_ACCEPT:
        return -LX_EOPNOTSUPP;
    default: { /* connect, options, names, shutdown: as for any socket */
        long (*const plain[])(long *) = {
            [LX_SOCK_CONNECT] = lx_sys_connect, [LX_SOCK_SHUTDOWN] = lx_sys_shutdown,
            [LX_SOCK_GETPEERNAME] = lx_sys_getpeername, [LX_SOCK_SETSOCKOPT] = lx_sys_setsockopt,
            [LX_SOCK_GETSOCKOPT] = lx_sys_getsockopt};
        if ((size_t)call >= sizeof(plain) / sizeof(plain[0]) || !plain[call])
            return -LX_EOPNOTSUPP;
        sock_plain = 1;
        long r = plain[call](a);
        sock_plain = 0;
        return r;
    }
    }
}

static long ping_read(struct lx_fdobj *o, int fd, void *buf, size_t len)
{
    int fl = fcntl(fd, F_GETFL);
    return ping_recv((struct pingsock *)o, fd, buf, len, (fl >= 0 && (fl & O_NONBLOCK)) ? 0x40 : 0, NULL, NULL);
}

static long ping_write(struct lx_fdobj *o, int fd, const void *buf, size_t len)
{
    return ping_send((struct pingsock *)o, fd, buf, len, 0, NULL, 0);
}

static void ping_release(struct lx_fdobj *o) { free(o); }

static const struct lx_fdops ping_ops = {
    .read = ping_read, .write = ping_write, .release = ping_release, .sock = ping_sock};

static long ping_socket(int fam, long type, int proto)
{
    int fd = socket(fam, SOCK_RAW | host_type_flags(type), proto);
    if (fd < 0)
        return errno == EPERM || errno == EACCES ? -LX_EACCES : lx_err(errno);
    struct pingsock *ps = calloc(1, sizeof(*ps));
    if (!ps) {
        close(fd);
        return -LX_ENOMEM;
    }
    static uint16_t next;
    ps->obj.ops = &ping_ops;
    ps->obj.refs = 1;
    ps->v6 = fam == AF_INET6;
    ps->id = (uint16_t)(getpid() * 31 + __atomic_add_fetch(&next, 1, __ATOMIC_RELAXED));
    if (!ps->id)
        ps->id = 1;
    lx_fd_set_obj(fd, &ps->obj);
    return fd;
}
