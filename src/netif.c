/* Network interfaces, their addresses and the routes, as Linux programs ask
 * for them: the SIOCGIF* ioctls and /proc/net here, rtnetlink in netlink.c.
 * The facts come from the host's getifaddrs() and, on QNX, the routing
 * table as sysctl() gives it. They are read only: nothing a guest does
 * changes the host's configuration.
 *
 * The loopback interface is "lo" to the guest, as every Linux program
 * expects; QNX calls it lo0.
 */
#define _GNU_SOURCE
#include "netif.h"

#include <errno.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#ifdef __QNX__
#include <net/if_dl.h>
#include <net/if_types.h>
#include <net/route.h>
#include <sys/sysctl.h>
#else
#include <linux/if_link.h>
#include <linux/if_packet.h>
#endif

/* ---- names and flags ------------------------------------------------------ */

static void name_to_guest(const char *host, char out[16])
{
    snprintf(out, 16, "%s", strcmp(host, "lo0") == 0 ? "lo" : host);
}

/* Linux and BSD agree on the flags below 0x400, not on the rest. */
static uint32_t flags_to_lx(unsigned f)
{
    uint32_t r = f & 0x3ff;
    if (f & IFF_MULTICAST)
        r |= 0x1000;
    if ((r & 0x41) == 0x41)
        r |= 0x10000; /* IFF_LOWER_UP */
    return r;
}

static int prefix_len(const unsigned char *m, int n)
{
    int len = 0;
    while (len < n * 8 && (m[len / 8] & (0x80 >> (len % 8))))
        len++;
    return len;
}

/* The address bytes of an IPv4 or IPv6 sockaddr; their number, or 0. */
static int addr_bytes(const struct sockaddr *sa, unsigned char out[16])
{
    memset(out, 0, 16);
    if (!sa)
        return 0;
    if (sa->sa_family == AF_INET) {
        memcpy(out, &((const struct sockaddr_in *)(const void *)sa)->sin_addr, 4);
        return 4;
    }
    if (sa->sa_family != AF_INET6)
        return 0;
    memcpy(out, &((const struct sockaddr_in6 *)(const void *)sa)->sin6_addr, 16);
    if (out[0] == 0xfe && (out[1] & 0xc0) == 0x80)
        out[2] = out[3] = 0; /* BSD kernels keep the interface number there */
    return 16;
}

/* ---- the host's interfaces -------------------------------------------------- */

static struct lx_netif *by_index(struct lx_netif *v, int n, int index)
{
    for (int i = 0; i < n; i++)
        if (v[i].index == index)
            return &v[i];
    return NULL;
}

static void link_facts(struct lx_netif *f, const struct ifaddrs *a)
{
#ifdef __QNX__
    const struct sockaddr_dl *dl = (const struct sockaddr_dl *)(const void *)a->ifa_addr;
    f->type = dl->sdl_type == IFT_LOOP ? LX_ARPHRD_LOOPBACK : dl->sdl_type == IFT_ETHER ? LX_ARPHRD_ETHER
                                                                                        : LX_ARPHRD_NONE;
    if (dl->sdl_alen == 6) {
        memcpy(f->mac, LLADDR(dl), 6);
        f->maclen = 6;
    }
    const struct if_data *d = a->ifa_data;
    if (d) {
        f->mtu = (int)d->ifi_mtu;
        f->rx_bytes = d->ifi_ibytes;
        f->rx_packets = d->ifi_ipackets;
        f->rx_errors = d->ifi_ierrors;
        f->tx_bytes = d->ifi_obytes;
        f->tx_packets = d->ifi_opackets;
        f->tx_errors = d->ifi_oerrors;
    }
#else
    const struct sockaddr_ll *ll = (const struct sockaddr_ll *)(const void *)a->ifa_addr;
    f->type = ll->sll_hatype;
    if (ll->sll_halen == 6) {
        memcpy(f->mac, ll->sll_addr, 6);
        f->maclen = 6;
    }
    const struct rtnl_link_stats *d = a->ifa_data;
    if (d) {
        f->rx_bytes = d->rx_bytes;
        f->rx_packets = d->rx_packets;
        f->rx_errors = d->rx_errors;
        f->tx_bytes = d->tx_bytes;
        f->tx_packets = d->tx_packets;
        f->tx_errors = d->tx_errors;
    }
#endif
    if (f->type == LX_ARPHRD_LOOPBACK)
        f->maclen = 6; /* all zero, as on Linux */
}

int lx_netif_list(struct lx_netif *v, int max)
{
    struct ifaddrs *all;
    if (getifaddrs(&all) < 0)
        return 0;
    int n = 0;
    for (struct ifaddrs *a = all; a; a = a->ifa_next) {
        int index = (int)if_nametoindex(a->ifa_name);
        struct lx_netif *f = by_index(v, n, index);
        if (!f) {
            if (n == max || index <= 0)
                continue;
            f = &v[n++];
            memset(f, 0, sizeof(*f));
            f->index = index;
            f->type = LX_ARPHRD_NONE;
            f->mtu = 1500;
            f->flags = flags_to_lx(a->ifa_flags);
            name_to_guest(a->ifa_name, f->name);
            snprintf(f->host, sizeof(f->host), "%s", a->ifa_name);
        }
        if (!a->ifa_addr)
            continue;
        if (a->ifa_addr->sa_family ==
#ifdef __QNX__
            AF_LINK
#else
            AF_PACKET
#endif
        ) {
            link_facts(f, a);
            continue;
        }
        unsigned char b[16];
        int len = addr_bytes(a->ifa_addr, b);
        if (!len || f->naddrs == LX_NETIF_ADDRS)
            continue;
        struct lx_netaddr *o = &f->addrs[f->naddrs++];
        memset(o, 0, sizeof(*o));
        o->family = len == 4 ? LX_AF_INET : LX_AF_INET6;
        memcpy(o->addr, b, 16);
        addr_bytes(a->ifa_netmask, b);
        if (a->ifa_netmask) { /* BSD may leave the mask's family out */
            const unsigned char *m = (const unsigned char *)a->ifa_netmask;
            if (len == 4)
                memcpy(b, m + offsetof(struct sockaddr_in, sin_addr), 4);
            else
                memcpy(b, m + offsetof(struct sockaddr_in6, sin6_addr), 16);
        }
        o->prefix = prefix_len(b, len);
        if (len == 4 && (a->ifa_flags & IFF_BROADCAST) && a->ifa_broadaddr)
            o->has_brd = addr_bytes(a->ifa_broadaddr, o->brd) == 4;
        o->scope = (f->flags & 8)                                  ? LX_SCOPE_HOST
                   : (o->addr[0] == 0xfe && o->addr[1] == 0x80 && len == 16) ? LX_SCOPE_LINK
                                                                   : LX_SCOPE_UNIVERSE;
    }
    freeifaddrs(all);
    /* Pseudo interfaces of the packet filter and the like: not shown. */
    int keep = 0;
    for (int i = 0; i < n; i++)
        if (v[i].type != LX_ARPHRD_NONE || v[i].naddrs)
            v[keep++] = v[i];
    n = keep;
#ifndef __QNX__
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    for (int i = 0; i < n && s >= 0; i++) {
        struct ifreq r;
        memset(&r, 0, sizeof(r));
        snprintf(r.ifr_name, sizeof(r.ifr_name), "%s", v[i].host);
        if (ioctl(s, SIOCGIFMTU, &r) == 0)
            v[i].mtu = r.ifr_mtu;
    }
    if (s >= 0)
        close(s);
#endif
    return n;
}

/* ---- routes -------------------------------------------------------------------- */

#ifdef __QNX__
#define SA_ROUND(n) ((n) > 0 ? (1 + (((size_t)(n) - 1) | (sizeof(long) - 1))) : sizeof(long))

int lx_route_list(struct lx_route *v, int max)
{
    int mib[6] = {CTL_NET, PF_ROUTE, 0, AF_UNSPEC, NET_RT_DUMP, 0};
    size_t len = 0;
    if (sysctl(mib, 6, NULL, &len, NULL, 0) < 0 || !len)
        return 0;
    len += len / 4 + 512; /* it may grow */
    char *buf = malloc(len);
    if (!buf || sysctl(mib, 6, buf, &len, NULL, 0) < 0) {
        free(buf);
        return 0;
    }
    int n = 0;
    for (char *p = buf; p + sizeof(struct rt_msghdr) <= buf + len && n < max;) {
        const struct rt_msghdr *h = (const struct rt_msghdr *)(const void *)p;
        if (!h->rtm_msglen)
            break;
        const char *s = (const char *)(h + 1), *end = p + h->rtm_msglen;
        const struct sockaddr *part[RTAX_MAX] = {0};
        for (int i = 0; i < RTAX_MAX && s < end; i++)
            if (h->rtm_addrs & (1 << i)) {
                part[i] = (const struct sockaddr *)(const void *)s;
                s += SA_ROUND(part[i]->sa_len);
            }
        struct lx_route *r = &v[n];
        memset(r, 0, sizeof(*r));
        int l = addr_bytes(part[RTAX_DST], r->dst);
        if (l && (h->rtm_flags & RTF_UP)) {
            r->family = l == 4 ? LX_AF_INET : LX_AF_INET6;
            r->ifindex = h->rtm_index;
            r->prefix = l * 8;
            if (!(h->rtm_flags & RTF_HOST)) {
                unsigned char m[16] = {0};
                const struct sockaddr *ms = part[RTAX_NETMASK];
                size_t off = l == 4 ? offsetof(struct sockaddr_in, sin_addr) : offsetof(struct sockaddr_in6, sin6_addr);
                if (ms && ms->sa_len > off) /* trailing zero bytes are left out */
                    memcpy(m, (const char *)ms + off, ms->sa_len - off < (size_t)l ? ms->sa_len - off : (size_t)l);
                r->prefix = prefix_len(m, l);
            }
            r->has_gw = (h->rtm_flags & RTF_GATEWAY) && addr_bytes(part[RTAX_GATEWAY], r->gw) == l;
            n++;
        }
        p += h->rtm_msglen;
    }
    free(buf);
    return n;
}
#else
/* The Linux test host: each address's own network, and no gateways. */
int lx_route_list(struct lx_route *v, int max)
{
    struct lx_netif *ifs = malloc(LX_NETIF_MAX * sizeof(*ifs));
    int n = 0, count = ifs ? lx_netif_list(ifs, LX_NETIF_MAX) : 0;
    for (int i = 0; i < count; i++)
        for (int k = 0; k < ifs[i].naddrs && n < max; k++) {
            const struct lx_netaddr *a = &ifs[i].addrs[k];
            if (a->family != LX_AF_INET || (ifs[i].flags & 8))
                continue;
            memset(&v[n], 0, sizeof(v[n]));
            v[n].family = a->family;
            v[n].prefix = a->prefix;
            v[n].ifindex = ifs[i].index;
            for (int b = 0; b < a->prefix; b++)
                v[n].dst[b / 8] |= a->addr[b / 8] & (0x80 >> (b % 8));
            n++;
        }
    free(ifs);
    return n;
}
#endif

/* ---- ioctls ---------------------------------------------------------------------- */

struct lx_ifreq {
    char name[16];
    union {
        struct { uint16_t family, port; unsigned char addr[4], zero[8]; } in;
        struct { uint16_t family; unsigned char data[14]; } hw;
        int16_t flags;
        int32_t value;
        unsigned char raw[24];
    } u;
};
_Static_assert(sizeof(struct lx_ifreq) == 40, "struct ifreq");

struct lx_ifconf {
    int32_t len, pad;
    uint64_t buf;
};

static void put_in(struct lx_ifreq *r, const unsigned char a[4])
{
    memset(&r->u, 0, sizeof(r->u));
    r->u.in.family = LX_AF_INET;
    memcpy(r->u.in.addr, a, 4);
}

static long get_conf(struct lx_ifconf *c, const struct lx_netif *v, int n)
{
    struct lx_ifreq *out = (struct lx_ifreq *)(uintptr_t)c->buf;
    int used = 0, room = out ? c->len / (int)sizeof(*out) : INT32_MAX;
    for (int i = 0; i < n; i++)
        for (int k = 0; k < v[i].naddrs && used < room; k++) {
            if (v[i].addrs[k].family != LX_AF_INET)
                continue;
            if (out) {
                struct lx_ifreq r;
                memset(&r, 0, sizeof(r));
                memcpy(r.name, v[i].name, sizeof(r.name));
                put_in(&r, v[i].addrs[k].addr);
                out[used] = r;
            }
            used++;
        }
    c->len = used * (int)sizeof(*out);
    return 0;
}

static long get_one(unsigned long req, struct lx_ifreq *r, const struct lx_netif *v, int n)
{
    const struct lx_netif *f = NULL;
    for (int i = 0; i < n && !f; i++)
        if (req == LX_SIOCGIFNAME ? v[i].index == r->u.value : strncmp(v[i].name, r->name, sizeof(r->name)) == 0)
            f = &v[i];
    if (!f)
        return -LX_ENODEV;
    const struct lx_netaddr *a = NULL;
    for (int k = 0; k < f->naddrs && !a; k++)
        if (f->addrs[k].family == LX_AF_INET)
            a = &f->addrs[k];
    unsigned char mask[4] = {0};
    switch (req) {
    case LX_SIOCGIFNAME:
        memcpy(r->name, f->name, sizeof(r->name));
        return 0;
    case LX_SIOCGIFFLAGS: r->u.flags = (int16_t)f->flags; return 0;
    case LX_SIOCGIFINDEX: r->u.value = f->index; return 0;
    case LX_SIOCGIFMTU: r->u.value = f->mtu; return 0;
    case LX_SIOCGIFMETRIC: r->u.value = 0; return 0;
    case LX_SIOCGIFTXQLEN: r->u.value = 1000; return 0;
    case LX_SIOCGIFHWADDR:
        memset(&r->u, 0, sizeof(r->u));
        r->u.hw.family = (uint16_t)f->type;
        memcpy(r->u.hw.data, f->mac, 6);
        return 0;
    }
    if (!a)
        return -LX_EADDRNOTAVAIL;
    switch (req) {
    case LX_SIOCGIFADDR: put_in(r, a->addr); return 0;
    case LX_SIOCGIFBRDADDR: put_in(r, a->brd); return 0;
    case LX_SIOCGIFDSTADDR: put_in(r, a->addr); return 0;
    default: /* LX_SIOCGIFNETMASK */
        for (int b = 0; b < a->prefix; b++)
            mask[b / 8] |= (unsigned char)(0x80 >> (b % 8));
        put_in(r, mask);
        return 0;
    }
}

int lx_netif_ioctl(unsigned long req, void *arg, long *ret)
{
    switch (req) {
    case LX_SIOCGIFCONF: case LX_SIOCGIFNAME: case LX_SIOCGIFFLAGS: case LX_SIOCGIFADDR:
    case LX_SIOCGIFDSTADDR: case LX_SIOCGIFBRDADDR: case LX_SIOCGIFNETMASK: case LX_SIOCGIFMETRIC:
    case LX_SIOCGIFMTU: case LX_SIOCGIFHWADDR: case LX_SIOCGIFINDEX: case LX_SIOCGIFTXQLEN:
        break;
    default:
        if (req < 0x8910 || req > 0x89ff)
            return 0;
        (void)*(volatile char *)arg; /* Linux reads the request first: EFAULT */
        *ret = -LX_EPERM; /* the rest of the range changes the configuration */
        return 1;
    }
    struct lx_netif *v = malloc(LX_NETIF_MAX * sizeof(*v));
    if (!v) {
        *ret = -LX_ENOMEM;
        return 1;
    }
    int n = lx_netif_list(v, LX_NETIF_MAX);
    if (req == LX_SIOCGIFCONF) {
        struct lx_ifconf c;
        memcpy(&c, arg, sizeof(c));
        *ret = get_conf(&c, v, n);
        memcpy(arg, &c, sizeof(c));
    } else {
        struct lx_ifreq r;
        memcpy(&r, arg, sizeof(r));
        *ret = get_one(req, &r, v, n);
        if (!*ret)
            memcpy(arg, &r, sizeof(r));
    }
    free(v);
    return 1;
}

/* ---- /proc/net ----------------------------------------------------------------- */

static const char *if_name(const struct lx_netif *v, int n, int index)
{
    for (int i = 0; i < n; i++)
        if (v[i].index == index)
            return v[i].name;
    return "*";
}

static uint32_t le32(const unsigned char *p)
{
    uint32_t w;
    memcpy(&w, p, 4); /* the kernel prints the address as a host-order word */
    return w;
}

size_t lx_netif_proc(int which, char *out, size_t cap)
{
    struct lx_netif *v = malloc(LX_NETIF_MAX * sizeof(*v));
    struct lx_route *r = malloc(LX_ROUTE_MAX * sizeof(*r));
    size_t o = 0;
    int n = v ? lx_netif_list(v, LX_NETIF_MAX) : 0;
#define PUT(...)                                                              \
    do {                                                                      \
        int _n = snprintf(out + o, cap - o, __VA_ARGS__);                     \
        o += _n > 0 && (size_t)_n < cap - o ? (size_t)_n : 0;                 \
    } while (0)
    switch (which) {
    case LX_PROC_NET_DEV:
        PUT("Inter-|   Receive                                                |  Transmit\n"
            " face |bytes    packets errs drop fifo frame compressed multicast|"
            "bytes    packets errs drop fifo colls carrier compressed\n");
        for (int i = 0; i < n; i++)
            PUT("%6s: %7llu %7llu %4llu    0    0     0          0         0 %8llu %7llu %4llu    0    0     0       0          0\n",
                v[i].name, v[i].rx_bytes, v[i].rx_packets, v[i].rx_errors, v[i].tx_bytes, v[i].tx_packets, v[i].tx_errors);
        break;
    case LX_PROC_NET_ROUTE: {
        PUT("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n");
        int m = r ? lx_route_list(r, LX_ROUTE_MAX) : 0;
        for (int i = 0; i < m; i++) {
            if (r[i].family != LX_AF_INET)
                continue;
            unsigned char mask[4] = {0};
            for (int b = 0; b < r[i].prefix; b++)
                mask[b / 8] |= (unsigned char)(0x80 >> (b % 8));
            PUT("%s\t%08X\t%08X\t%04X\t0\t0\t0\t%08X\t0\t0\t0\n", if_name(v, n, r[i].ifindex), le32(r[i].dst),
                le32(r[i].gw), 1 | (r[i].has_gw ? 2 : 0) | (r[i].prefix == 32 ? 4 : 0), le32(mask));
        }
        break;
    }
    case LX_PROC_NET_IF_INET6:
        for (int i = 0; i < n; i++)
            for (int k = 0; k < v[i].naddrs; k++) {
                const struct lx_netaddr *a = &v[i].addrs[k];
                if (a->family != LX_AF_INET6)
                    continue;
                for (int b = 0; b < 16; b++)
                    PUT("%02x", a->addr[b]);
                PUT(" %02x %02x %02x 80 %8s\n", v[i].index, a->prefix,
                    a->scope == LX_SCOPE_HOST ? 0x10 : a->scope == LX_SCOPE_LINK ? 0x20 : 0, v[i].name);
            }
        break;
    }
#undef PUT
    free(v);
    free(r);
    return o;
}
