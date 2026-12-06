/* Network interfaces and routes of the host, in Linux terms (netif.c). */
#ifndef LX_NETIF_H
#define LX_NETIF_H

#include "lx_sys.h"

#define LX_AF_UNSPEC 0
#define LX_AF_UNIX 1
#define LX_AF_INET 2
#define LX_AF_INET6 10
#define LX_AF_NETLINK 16

#define LX_ARPHRD_ETHER 1
#define LX_ARPHRD_LOOPBACK 772
#define LX_ARPHRD_NONE 0xfffe

#define LX_SCOPE_UNIVERSE 0
#define LX_SCOPE_LINK 253
#define LX_SCOPE_HOST 254

#define LX_SIOCGIFNAME 0x8910
#define LX_SIOCGIFCONF 0x8912
#define LX_SIOCGIFFLAGS 0x8913
#define LX_SIOCGIFADDR 0x8915
#define LX_SIOCGIFDSTADDR 0x8917
#define LX_SIOCGIFBRDADDR 0x8919
#define LX_SIOCGIFNETMASK 0x891b
#define LX_SIOCGIFMETRIC 0x891d
#define LX_SIOCGIFMTU 0x8921
#define LX_SIOCGIFHWADDR 0x8927
#define LX_SIOCGIFINDEX 0x8933
#define LX_SIOCGIFTXQLEN 0x8942

#define LX_NETIF_MAX 32
#define LX_NETIF_ADDRS 8
#define LX_ROUTE_MAX 128

struct lx_netaddr {
    int family, prefix, scope, has_brd; /* LX_AF_*, LX_SCOPE_* */
    unsigned char addr[16], brd[16];
};

struct lx_netif {
    int index, mtu, type, maclen, naddrs; /* type: LX_ARPHRD_* */
    uint32_t flags;                       /* Linux IFF_* */
    char name[16], host[32];              /* as the guest and the host call it */
    unsigned char mac[8];
    unsigned long long rx_bytes, rx_packets, rx_errors, tx_bytes, tx_packets, tx_errors;
    struct lx_netaddr addrs[LX_NETIF_ADDRS];
};

struct lx_route {
    int family, prefix, has_gw, ifindex;
    unsigned char dst[16], gw[16];
};

int lx_netif_list(struct lx_netif *out, int max); /* the number filled in */
int lx_route_list(struct lx_route *out, int max);

/* struct msghdr as Linux lays it out. */
struct lx_msghdr {
    uint64_t name;
    uint32_t namelen;
    uint32_t pad1;
    uint64_t iov;
    uint64_t iovlen;
    uint64_t control;
    uint64_t controllen;
    int32_t flags;
    int32_t pad2;
};

/* netlink.c: a new netlink socket's descriptor, or -LX_Exxx. */
long lx_netlink_socket(long type, long protocol);

#endif
