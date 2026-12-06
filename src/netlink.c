/* Netlink sockets. QNX has no netlink; what programs want from it is nearly
 * always the read-only part of rtnetlink: the list of interfaces, addresses
 * and routes (ip, Go's net.Interfaces, musl's getifaddrs, glibc's
 * getaddrinfo). Requests are answered at once, inside send, from netif.c;
 * anything that would change the configuration gets EPERM. A
 * NETLINK_KOBJECT_UEVENT socket (device hot-plug, for udev and libusb) can
 * be opened and never has anything to say.
 *
 * Like the other emulated objects (sys_event.c), a socket is one end of a
 * socket pair, which holds one byte exactly while a message is waiting, so
 * poll and epoll see it; the messages are in a queue here.
 */
#define _GNU_SOURCE
#include "netif.h"

#include <errno.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define NETLINK_ROUTE 0
#define NETLINK_KOBJECT_UEVENT 15

#define NLMSG_NOOP 1
#define NLMSG_ERROR 2
#define NLMSG_DONE 3
#define NLM_F_REQUEST 1
#define NLM_F_MULTI 2
#define NLM_F_ACK 4
#define NLM_F_DUMP 0x300

#define RTM_NEWLINK 16
#define RTM_GETLINK 18
#define RTM_NEWADDR 20
#define RTM_GETADDR 22
#define RTM_NEWROUTE 24
#define RTM_GETROUTE 26
#define RTM_GETNEIGH 30
#define RTM_GETRULE 34
#define RTM_GETQDISC 38

struct nlhdr {
    uint32_t len;
    uint16_t type, flags;
    uint32_t seq, pid;
};

struct sockaddr_nl_lx {
    uint16_t family, pad;
    uint32_t pid, groups;
};

struct msg {
    struct msg *next;
    size_t len;
    unsigned char data[];
};

struct nlsock {
    struct lx_fdobj obj;
    pthread_mutex_t lock;
    struct msg *head, **tail;
    int wake; /* the runtime's end of the pair */
    int type, protocol;
    uint32_t pid, groups;
};

/* ---- the queue --------------------------------------------------------------- */

static void push(struct nlsock *s, const void *data, size_t len)
{
    struct msg *m = malloc(sizeof(*m) + len);
    if (!m)
        return; /* as when the kernel's buffer overflows: the reply is lost */
    m->next = NULL;
    m->len = len;
    memcpy(m->data, data, len);
    pthread_mutex_lock(&s->lock);
    if (!s->head)
        send(s->wake, "x", 1, MSG_DONTWAIT);
    *s->tail = m;
    s->tail = &m->next;
    pthread_mutex_unlock(&s->lock);
}

static void drop_first(struct nlsock *s, int fd)
{
    struct msg *m = s->head;
    s->head = m->next;
    if (!s->head) {
        char c;
        s->tail = &s->head;
        recv(fd, &c, 1, MSG_DONTWAIT);
    }
    free(m);
}

/* One message into iov: its length (or what fitted, without MSG_TRUNC);
 * *cut says whether it was cut short. The copy is the guest's memory, so
 * the message leaves the queue only after it, and never under the lock. */
static long pull(struct nlsock *s, int fd, const struct iovec *iov, size_t n, long flags, int *cut)
{
    unsigned char *copy;
    size_t len;
    for (;;) {
        pthread_mutex_lock(&s->lock);
        if (s->head) {
            len = s->head->len;
            copy = malloc(len ? len : 1);
            if (copy)
                memcpy(copy, s->head->data, len);
            if (copy && !(flags & 0x2)) /* MSG_PEEK */
                drop_first(s, fd);
            pthread_mutex_unlock(&s->lock);
            break;
        }
        pthread_mutex_unlock(&s->lock);
        char c;
        if (recv(fd, &c, 1, MSG_PEEK | ((flags & 0x40) ? MSG_DONTWAIT : 0)) < 0)
            return lx_err(errno);
    }
    if (!copy)
        return -LX_ENOMEM;
    size_t done = 0;
    for (size_t i = 0; i < n && done < len; i++) {
        size_t k = iov[i].iov_len < len - done ? iov[i].iov_len : len - done;
        memcpy(iov[i].iov_base, copy + done, k);
        done += k;
    }
    free(copy);
    *cut = done < len;
    return (long)((flags & 0x20) ? len : done); /* MSG_TRUNC */
}

/* ---- building replies ----------------------------------------------------------- */

/* Messages collect in a buffer and leave as datagrams of at most a page,
 * as the kernel's do (some readers have no more room than that). */
struct out {
    struct nlsock *s;
    uint32_t seq;
    uint16_t flags;
    size_t n, msg; /* bytes used; start of the message being built */
    unsigned char b[4096];
};

static void flush(struct out *o)
{
    if (o->n)
        push(o->s, o->b, o->n);
    o->n = 0;
}

static void *put(struct out *o, const void *data, size_t len)
{
    void *p = o->b + o->n;
    if (o->n + len > sizeof(o->b))
        return NULL;
    if (data)
        memcpy(p, data, len);
    else
        memset(p, 0, len);
    o->n += len;
    while (o->n & 3 && o->n < sizeof(o->b))
        o->b[o->n++] = 0;
    return p;
}

#define MAX_MSG 1024 /* no message built here is longer */

static void begin(struct out *o, uint16_t type)
{
    if (o->n + MAX_MSG > sizeof(o->b))
        flush(o);
    o->msg = o->n;
    struct nlhdr h = {0, type, o->flags, o->seq, o->s->pid};
    put(o, &h, sizeof(h));
}

static void end(struct out *o)
{
    uint32_t len = (uint32_t)(o->n - o->msg);
    memcpy(o->b + o->msg, &len, sizeof(len));
}

static void attr(struct out *o, uint16_t type, const void *data, size_t len)
{
    uint16_t h[2] = {(uint16_t)(4 + len), type};
    put(o, h, 4);
    put(o, data, len);
}

static void attr32(struct out *o, uint16_t type, uint32_t v) { attr(o, type, &v, 4); }

static void put_link(struct out *o, const struct lx_netif *f)
{
    struct { uint8_t family, pad; uint16_t type; int32_t index; uint32_t flags, change; } i = {
        0, 0, (uint16_t)f->type, f->index, f->flags, 0};
    static const unsigned char ones[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    int loop = f->type == LX_ARPHRD_LOOPBACK;
    uint8_t state = loop ? 0 : (f->flags & 0x40) ? 6 : 2; /* IF_OPER_UNKNOWN, UP, DOWN */
    uint8_t zero = 0;
    const char *qdisc = loop ? "noqueue" : "fq_codel";
    begin(o, RTM_NEWLINK);
    put(o, &i, sizeof(i));
    attr(o, 3, f->name, strlen(f->name) + 1); /* IFLA_IFNAME */
    attr32(o, 13, 1000);                      /* IFLA_TXQLEN */
    attr(o, 16, &state, 1);                   /* IFLA_OPERSTATE */
    attr(o, 17, &zero, 1);                    /* IFLA_LINKMODE */
    attr32(o, 4, (uint32_t)f->mtu);           /* IFLA_MTU */
    attr32(o, 27, 0);                         /* IFLA_GROUP */
    attr32(o, 30, 0);                         /* IFLA_PROMISCUITY */
    attr32(o, 31, 1);                         /* IFLA_NUM_TX_QUEUES */
    attr32(o, 32, 1);                         /* IFLA_NUM_RX_QUEUES */
    uint8_t carrier = (f->flags & 0x40) != 0;
    attr(o, 33, &carrier, 1);                 /* IFLA_CARRIER */
    attr(o, 6, qdisc, strlen(qdisc) + 1);     /* IFLA_QDISC */
    if (f->maclen) {
        attr(o, 1, f->mac, 6);                /* IFLA_ADDRESS */
        attr(o, 2, loop ? f->mac : ones, 6);  /* IFLA_BROADCAST */
    }
    uint64_t st[24] = {f->rx_packets, f->tx_packets, f->rx_bytes, f->tx_bytes, f->rx_errors, f->tx_errors};
    uint32_t st32[24];
    for (int k = 0; k < 24; k++)
        st32[k] = (uint32_t)st[k];
    attr(o, 23, st, sizeof(st));              /* IFLA_STATS64 */
    attr(o, 7, st32, sizeof(st32));           /* IFLA_STATS */
    end(o);
}

static void put_addr(struct out *o, const struct lx_netif *f, const struct lx_netaddr *a)
{
    size_t len = a->family == LX_AF_INET ? 4 : 16;
    struct { uint8_t family, prefix, flags, scope; uint32_t index; } i = {
        (uint8_t)a->family, (uint8_t)a->prefix, 0x80 /* permanent */, (uint8_t)a->scope, (uint32_t)f->index};
    begin(o, RTM_NEWADDR);
    put(o, &i, sizeof(i));
    attr(o, 1, a->addr, len);                 /* IFA_ADDRESS */
    if (len == 4) {
        attr(o, 2, a->addr, len);             /* IFA_LOCAL */
        if (a->has_brd)
            attr(o, 4, a->brd, len);          /* IFA_BROADCAST */
        attr(o, 3, f->name, strlen(f->name) + 1); /* IFA_LABEL */
    }
    uint32_t forever[4] = {0xffffffffu, 0xffffffffu, 0, 0};
    attr(o, 6, forever, sizeof(forever));     /* IFA_CACHEINFO */
    attr32(o, 8, 0x80);                       /* IFA_FLAGS */
    end(o);
}

static void put_route(struct out *o, const struct lx_route *r, const unsigned char *src)
{
    size_t len = r->family == LX_AF_INET ? 4 : 16;
    struct { uint8_t family, dst, src, tos, table, protocol, scope, type; uint32_t flags; } i = {
        (uint8_t)r->family, (uint8_t)r->prefix, 0, 0, 254 /* main */, 3 /* boot */,
        r->has_gw ? LX_SCOPE_UNIVERSE : LX_SCOPE_LINK, 1 /* unicast */, 0};
    begin(o, RTM_NEWROUTE);
    put(o, &i, sizeof(i));
    attr32(o, 15, 254);                       /* RTA_TABLE */
    if (r->prefix)
        attr(o, 1, r->dst, len);              /* RTA_DST */
    if (r->has_gw)
        attr(o, 5, r->gw, len);               /* RTA_GATEWAY */
    if (src)
        attr(o, 7, src, len);                 /* RTA_PREFSRC */
    attr32(o, 4, (uint32_t)r->ifindex);       /* RTA_OIF */
    end(o);
}

static void put_error(struct out *o, int err, const struct nlhdr *req)
{
    flush(o);
    begin(o, NLMSG_ERROR);
    struct { int32_t err; struct nlhdr req; } e = {err, *req};
    put(o, &e, sizeof(e));
    end(o);
    flush(o);
}

/* ---- requests ---------------------------------------------------------------------- */

/* The attribute of the given type after a request's fixed part, or NULL. */
static const unsigned char *find_attr(const unsigned char *body, size_t len, size_t fixed, int type, size_t *alen)
{
    for (size_t p = fixed; p + 4 <= len;) {
        uint16_t h[2];
        memcpy(h, body + p, 4);
        if (h[0] < 4 || p + h[0] > len)
            return NULL;
        if ((h[1] & 0x3fff) == type) {
            *alen = h[0] - 4u;
            return body + p + 4;
        }
        p += (h[0] + 3u) & ~3u;
    }
    return NULL;
}

static int route_matches(const struct lx_route *r, const unsigned char *dst)
{
    for (int b = 0; b < r->prefix; b++)
        if ((r->dst[b / 8] ^ dst[b / 8]) & (0x80 >> (b % 8)))
            return 0;
    return 1;
}

/* "ip route get": the most specific route to one address. */
static int one_route(struct out *o, const struct lx_route *r, int n, const struct lx_netif *ifs, int nif,
                     int family, const unsigned char *dst)
{
    const struct lx_route *best = NULL;
    for (int i = 0; i < n; i++)
        if (r[i].family == family && route_matches(&r[i], dst) && (!best || r[i].prefix > best->prefix))
            best = &r[i];
    if (!best)
        return -LX_ENETUNREACH;
    struct lx_route a = *best;
    size_t len = family == LX_AF_INET ? 4 : 16;
    memcpy(a.dst, dst, len);
    a.prefix = (int)len * 8;
    const unsigned char *src = NULL;
    for (int i = 0; i < nif && !src; i++)
        for (int k = 0; k < ifs[i].naddrs && !src; k++)
            if (ifs[i].index == a.ifindex && ifs[i].addrs[k].family == family)
                src = ifs[i].addrs[k].addr;
    put_route(o, &a, src);
    return 0;
}

static int answer(struct out *o, const struct nlhdr *h, const unsigned char *body, size_t len)
{
    struct lx_netif *ifs = malloc(LX_NETIF_MAX * sizeof(*ifs));
    struct lx_route *rt = malloc(LX_ROUTE_MAX * sizeof(*rt));
    int dump = (h->flags & NLM_F_DUMP) == NLM_F_DUMP, family = len ? body[0] : 0, e = 0;
    if (!ifs || !rt) {
        free(ifs);
        free(rt);
        return -LX_ENOMEM;
    }
    int nif = lx_netif_list(ifs, LX_NETIF_MAX);
    size_t alen = 0;
    switch (h->type) {
    case RTM_GETLINK: {
        int32_t index = 0, found = 0;
        if (len >= 8)
            memcpy(&index, body + 4, 4);
        const char *name = (const char *)find_attr(body, len, 16, 3, &alen);
        if (!name)
            name = (const char *)find_attr(body, len, 16, 53, &alen); /* IFLA_ALT_IFNAME */
        for (int i = 0; i < nif; i++)
            if (dump || (index ? ifs[i].index == index : name && strncmp(ifs[i].name, name, alen) == 0)) {
                put_link(o, &ifs[i]);
                found = 1;
            }
        if (!found && !dump)
            e = -LX_ENODEV;
        break;
    }
    case RTM_GETADDR:
        for (int i = 0; i < nif; i++)
            for (int k = 0; k < ifs[i].naddrs; k++)
                if (!family || ifs[i].addrs[k].family == family)
                    put_addr(o, &ifs[i], &ifs[i].addrs[k]);
        break;
    case RTM_GETROUTE: {
        int n = lx_route_list(rt, LX_ROUTE_MAX);
        const unsigned char *dst = dump ? NULL : find_attr(body, len, 12, 1, &alen);
        if (dump)
            for (int i = 0; i < n; i++) {
                if (!family || rt[i].family == family)
                    put_route(o, &rt[i], NULL);
            }
        else if (!dst || alen != (family == LX_AF_INET6 ? 16u : 4u))
            e = -LX_EINVAL;
        else
            e = one_route(o, rt, n, ifs, nif, family == LX_AF_INET6 ? LX_AF_INET6 : LX_AF_INET, dst);
        break;
    }
    case RTM_GETNEIGH:
    case RTM_GETRULE:
    case RTM_GETQDISC:
        break; /* empty */
    default:
        /* Types come in fours: new, del, get, set. Reading something not
         * known here is not supported; the rest changes the host. */
        e = (h->type & 3) == 2 ? -LX_EOPNOTSUPP : -LX_EPERM;
    }
    free(ifs);
    free(rt);
    return e;
}

static void requests(struct nlsock *s, const unsigned char *p, size_t len)
{
    struct out *o = malloc(sizeof(*o));
    if (!o)
        return;
    for (size_t at = 0; at + sizeof(struct nlhdr) <= len;) {
        struct nlhdr h;
        memcpy(&h, p + at, sizeof(h));
        if (h.len < sizeof(h) || h.len > len - at)
            break;
        o->s = s;
        o->n = 0;
        o->seq = h.seq;
        int dump = (h.flags & NLM_F_DUMP) == NLM_F_DUMP && (h.type & 3) == 2;
        o->flags = dump ? NLM_F_MULTI : 0;
        if ((h.flags & NLM_F_REQUEST) && h.type >= 16) {
            int e = s->protocol == NETLINK_ROUTE ? answer(o, &h, p + at + sizeof(h), h.len - sizeof(h)) : -LX_EPERM;
            if (e) {
                put_error(o, e, &h);
            } else if (dump) {
                begin(o, NLMSG_DONE);
                put(o, NULL, 4);
                end(o);
            }
            flush(o);
            if (!e && !dump && (h.flags & NLM_F_ACK))
                put_error(o, 0, &h);
        }
        at += (h.len + 3u) & ~3u;
    }
    free(o);
}

/* ---- the socket ------------------------------------------------------------------------ */

static long nl_send(struct nlsock *s, const struct iovec *iov, size_t n)
{
    size_t len = 0;
    for (size_t i = 0; i < n; i++)
        len += iov[i].iov_len;
    if (len > 65536)
        return -LX_EMSGSIZE;
    unsigned char *b = malloc(len ? len : 1);
    if (!b)
        return -LX_ENOMEM;
    size_t at = 0;
    for (size_t i = 0; i < n; i++) {
        memcpy(b + at, iov[i].iov_base, iov[i].iov_len);
        at += iov[i].iov_len;
    }
    requests(s, b, len);
    free(b);
    return (long)len;
}

static void put_name(const struct nlsock *s, int own, void *out, uint32_t *len)
{
    if (!out || !len)
        return;
    struct sockaddr_nl_lx a = {LX_AF_NETLINK, 0, own ? s->pid : 0, own ? s->groups : 0};
    memcpy(out, &a, *len < sizeof(a) ? *len : sizeof(a));
    *len = sizeof(a);
}

static long nl_bind(struct nlsock *s, const void *addr, uint32_t len)
{
    struct sockaddr_nl_lx a;
    if (len < sizeof(a))
        return -LX_EINVAL;
    memcpy(&a, addr, sizeof(a));
    if (a.family != LX_AF_NETLINK)
        return -LX_EINVAL;
    if (a.pid)
        s->pid = a.pid;
    s->groups = a.groups;
    return 0;
}

static long nl_getsockopt(struct nlsock *s, int fd, long *a)
{
    uint32_t *len = (uint32_t *)a[4];
    int v = 0;
    if (a[1] == 1) { /* SOL_SOCKET */
        switch (a[2]) {
        case 3: v = s->type; break;           /* SO_TYPE */
        case 4: break;                        /* SO_ERROR */
        case 7: case 8: v = 212992; break;    /* SO_SNDBUF, SO_RCVBUF */
        case 38: v = s->protocol; break;      /* SO_PROTOCOL */
        case 39: v = LX_AF_NETLINK; break;    /* SO_DOMAIN */
        default: return -LX_ENOPROTOOPT;
        }
    } else {
        (void)fd;
        return -LX_ENOPROTOOPT;
    }
    memcpy((void *)a[3], &v, *len < sizeof(v) ? *len : sizeof(v));
    *len = sizeof(v);
    return 0;
}

static long nl_setsockopt(int fd, long *a)
{
    /* Timeouts act on the wait in pull(), which is a recv on the pair. */
    if (a[1] == 1 && (a[2] == 20 || a[2] == 21) && a[4] >= (long)sizeof(struct lx_timeval)) {
        struct lx_timeval l = *(const struct lx_timeval *)a[3];
        struct timeval tv = {.tv_sec = (time_t)l.tv_sec, .tv_usec = (suseconds_t)l.tv_usec};
        LX_RET(setsockopt(fd, SOL_SOCKET, a[2] == 20 ? SO_RCVTIMEO : SO_SNDTIMEO, &tv, sizeof(tv)));
    }
    return 0; /* buffer sizes, extended acks, strict checking: nothing to change */
}

static long nl_sock(struct lx_fdobj *obj, int fd, int call, long *a)
{
    struct nlsock *s = (struct nlsock *)obj;
    int cut = 0;
    switch (call) {
    case LX_SOCK_BIND: return nl_bind(s, (const void *)a[1], (uint32_t)a[2]);
    case LX_SOCK_CONNECT: return 0;
    case LX_SOCK_GETSOCKNAME: put_name(s, 1, (void *)a[1], (uint32_t *)a[2]); return 0;
    case LX_SOCK_GETPEERNAME: put_name(s, 0, (void *)a[1], (uint32_t *)a[2]); return 0;
    case LX_SOCK_GETSOCKOPT: return nl_getsockopt(s, fd, a);
    case LX_SOCK_SETSOCKOPT: return nl_setsockopt(fd, a);
    case LX_SOCK_SENDTO: {
        struct iovec v = {.iov_base = (void *)a[1], .iov_len = (size_t)a[2]};
        return nl_send(s, &v, 1);
    }
    case LX_SOCK_RECVFROM: {
        struct iovec v = {.iov_base = (void *)a[1], .iov_len = (size_t)a[2]};
        long r = pull(s, fd, &v, 1, a[3], &cut);
        if (r >= 0)
            put_name(s, 0, (void *)a[4], (uint32_t *)a[5]);
        return r;
    }
    case LX_SOCK_SENDMSG: {
        struct lx_msghdr *m = (struct lx_msghdr *)a[1];
        return m->iovlen > 1024 ? -LX_EMSGSIZE : nl_send(s, (const struct iovec *)(uintptr_t)m->iov, m->iovlen);
    }
    case LX_SOCK_RECVMSG: {
        struct lx_msghdr *m = (struct lx_msghdr *)a[1];
        if (m->iovlen > 1024)
            return -LX_EMSGSIZE;
        long r = pull(s, fd, (const struct iovec *)(uintptr_t)m->iov, m->iovlen, a[2], &cut);
        if (r < 0)
            return r;
        put_name(s, 0, (void *)(uintptr_t)m->name, &m->namelen);
        m->flags = cut ? 0x20 : 0; /* MSG_TRUNC */
        m->controllen = 0;
        return r;
    }
    default: return -LX_EOPNOTSUPP; /* listen, accept, shutdown */
    }
}

static long nl_read(struct lx_fdobj *o, int fd, void *buf, size_t len)
{
    struct iovec v = {.iov_base = buf, .iov_len = len};
    int cut;
    return pull((struct nlsock *)o, fd, &v, 1, 0, &cut);
}

static long nl_write(struct lx_fdobj *o, int fd, const void *buf, size_t len)
{
    (void)fd;
    struct iovec v = {.iov_base = (void *)buf, .iov_len = len};
    return nl_send((struct nlsock *)o, &v, 1);
}

static void nl_release(struct lx_fdobj *o)
{
    struct nlsock *s = (struct nlsock *)o;
    for (struct msg *m = s->head, *next; m; m = next) {
        next = m->next;
        free(m);
    }
    lx_fd_close_internal(s->wake);
    pthread_mutex_destroy(&s->lock);
    free(s);
}

static void nl_after_fork(struct lx_fdobj *o) { pthread_mutex_init(&((struct nlsock *)o)->lock, NULL); }

static const struct lx_fdops nl_ops = {
    .read = nl_read, .write = nl_write, .release = nl_release, .after_fork = nl_after_fork, .sock = nl_sock};

/* mq_notify's SIGEV_THREAD (sys_mq.c): the netlink socket that will be
 * told of a message, held until then, and the telling. */
struct lx_fdobj *lx_netlink_hold(int fd)
{
    struct lx_fdobj *o = lx_fd_obj(fd);
    if (o && o->ops != &nl_ops) {
        lx_fdobj_put(o);
        return NULL;
    }
    return o;
}

void lx_netlink_post(struct lx_fdobj *o, const void *data, size_t len)
{
    push((struct nlsock *)o, data, len);
}

long lx_netlink_socket(long type, long protocol)
{
    if ((type & 0xf) != SOCK_RAW && (type & 0xf) != SOCK_DGRAM)
        return -LX_ESOCKTNOSUPPORT;
    if (protocol != NETLINK_ROUTE && protocol != NETLINK_KOBJECT_UEVENT)
        return -LX_EPROTONOSUPPORT;
    static uint32_t next; /* port ids: the pid for the first, as the kernel picks */
    struct nlsock *s = calloc(1, sizeof(*s));
    if (!s)
        return -LX_ENOMEM;
    int fds[2];
    if (lx_event_pair(fds, type) < 0) {
        free(s);
        return lx_err(errno);
    }
    s->obj.ops = &nl_ops;
    s->obj.refs = 1;
    pthread_mutex_init(&s->lock, NULL);
    s->tail = &s->head;
    s->wake = fds[1];
    s->type = (int)(type & 0xf);
    s->protocol = (int)protocol;
    uint32_t k = __atomic_fetch_add(&next, 1, __ATOMIC_RELAXED);
    s->pid = k ? 0xf0000000u | (((uint32_t)lx_getpid() + k * 4096u) & 0x0fffffffu) : (uint32_t)lx_getpid();
    lx_fd_set_obj(fds[0], &s->obj);
    return fds[0];
}
