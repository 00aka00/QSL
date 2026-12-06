/* Guest test for networking: the interfaces as ioctl, netlink and /proc
 * show them, socket options, TCP, UDP and Unix sockets over the loopback,
 * poll and epoll on them. Needs nothing but the loopback interface. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;

static void check(int ok, const char *what)
{
    printf("%s: %s\n", what, ok ? "ok" : "FAIL");
    if (!ok)
        failures++;
}

static void test_interfaces(void)
{
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq r;
    memset(&r, 0, sizeof(r));
    strcpy(r.ifr_name, "lo");
    int ok = ioctl(s, SIOCGIFINDEX, &r) == 0 && r.ifr_ifindex > 0;
    int lo = r.ifr_ifindex;
    char name[IF_NAMESIZE] = "";
    ok = ok && if_indextoname((unsigned)lo, name) && strcmp(name, "lo") == 0 && if_nametoindex("lo") == (unsigned)lo;
    check(ok, "net: the loopback interface and its index");
    ok = ioctl(s, SIOCGIFADDR, &r) == 0 &&
         ((struct sockaddr_in *)&r.ifr_addr)->sin_addr.s_addr == htonl(INADDR_LOOPBACK);
    ok = ok && ioctl(s, SIOCGIFFLAGS, &r) == 0 && (r.ifr_flags & IFF_LOOPBACK) && (r.ifr_flags & IFF_UP);
    ok = ok && ioctl(s, SIOCGIFMTU, &r) == 0 && r.ifr_mtu >= 1500;
    check(ok, "net: its address, flags and MTU");
    strcpy(r.ifr_name, "nosuch0");
    errno = 0;
    check(ioctl(s, SIOCGIFINDEX, &r) < 0 && errno == ENODEV, "net: no such interface");
    struct ifreq many[16];
    struct ifconf c = {.ifc_len = sizeof(many), .ifc_req = many};
    ok = ioctl(s, SIOCGIFCONF, &c) == 0 && c.ifc_len >= (int)sizeof(many[0]);
    check(ok, "net: SIOCGIFCONF");
    close(s);

    struct ifaddrs *list = NULL;
    int seen = 0;
    if (getifaddrs(&list) == 0)
        for (struct ifaddrs *a = list; a; a = a->ifa_next)
            if (a->ifa_addr && a->ifa_addr->sa_family == AF_INET && strcmp(a->ifa_name, "lo") == 0 &&
                ((struct sockaddr_in *)a->ifa_addr)->sin_addr.s_addr == htonl(INADDR_LOOPBACK))
                seen = 1;
    freeifaddrs(list);
    check(seen, "net: getifaddrs (over netlink)");

    /* The dump by hand: our sequence number and port, one NLMSG_DONE. */
    s = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    struct sockaddr_nl nl = {.nl_family = AF_NETLINK};
    struct {
        struct nlmsghdr h;
        struct rtgenmsg g;
    } q = {{NLMSG_LENGTH(sizeof(struct rtgenmsg)), RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP, 77, 0}, {AF_UNSPEC}};
    socklen_t sl = sizeof(nl);
    ok = s >= 0 && bind(s, (struct sockaddr *)&nl, sizeof(nl)) == 0 &&
         getsockname(s, (struct sockaddr *)&nl, &sl) == 0 && nl.nl_family == AF_NETLINK && nl.nl_pid != 0;
    ok = ok && send(s, &q, q.h.nlmsg_len, 0) == (ssize_t)q.h.nlmsg_len;
    struct pollfd pf = {.fd = s, .events = POLLIN};
    ok = ok && poll(&pf, 1, 2000) == 1 && (pf.revents & POLLIN);
    int links = 0, done = 0;
    while (ok && !done) {
        _Alignas(8) char buf[32768];
        ssize_t n = recv(s, buf, sizeof(buf), 0);
        ok = n > 0;
        for (struct nlmsghdr *h = (void *)buf; ok && NLMSG_OK(h, n); h = NLMSG_NEXT(h, n)) {
            ok = h->nlmsg_seq == 77 && h->nlmsg_pid == nl.nl_pid;
            links += h->nlmsg_type == RTM_NEWLINK;
            done |= h->nlmsg_type == NLMSG_DONE;
        }
    }
    check(ok && links >= 1, "net: a netlink dump");
    errno = 0;
    char b[16];
    check(recv(s, b, sizeof(b), MSG_DONTWAIT) < 0 && errno == EAGAIN, "net: a netlink socket is empty afterwards");
    /* Configuring the host's network is refused. */
    struct {
        struct nlmsghdr h;
        struct ifinfomsg i;
    } set = {{NLMSG_LENGTH(sizeof(struct ifinfomsg)), RTM_SETLINK, NLM_F_REQUEST | NLM_F_ACK, 78, 0},
             {.ifi_index = lo, .ifi_change = 0}};
    set.i.ifi_flags = 0;
    _Alignas(8) char buf[4096];
    ssize_t n = -1;
    if (send(s, &set, set.h.nlmsg_len, 0) > 0)
        n = recv(s, buf, sizeof(buf), 0);
    struct nlmsghdr *h = (void *)buf;
    check(n >= (ssize_t)NLMSG_LENGTH(4) && h->nlmsg_type == NLMSG_ERROR &&
              (getuid() == 0 || ((struct nlmsgerr *)NLMSG_DATA(h))->error == -EPERM),
          "net: a netlink error reply");
    close(s);
}

static void test_proc(void)
{
    static const char *const files[] = {"/proc/net/dev", "/proc/net/route", "/proc/net/tcp", "/proc/net/udp"};
    int ok = 1;
    for (int i = 0; i < 4; i++) {
        char line[512];
        FILE *f = fopen(files[i], "r");
        ok = ok && f && fgets(line, sizeof(line), f) && strlen(line) > 20;
        if (f)
            fclose(f);
    }
    check(ok, "net: /proc/net");
}

static struct sockaddr_in loopback(int port)
{
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons((uint16_t)port)};
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return a;
}

static int opt(int s, int level, int name)
{
    int v = -1;
    socklen_t l = sizeof(v);
    return getsockopt(s, level, name, &v, &l) == 0 && l == sizeof(v) ? v : -1;
}

static void *echo(void *arg)
{
    int l = *(int *)arg, c = accept4(l, NULL, NULL, SOCK_CLOEXEC);
    char b[4096];
    ssize_t n;
    while ((n = read(c, b, sizeof(b))) > 0)
        if (write(c, b, (size_t)n) != n)
            break;
    close(c);
    return NULL;
}

static void test_tcp(void)
{
    int l = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0), one = 1;
    check(opt(l, SOL_SOCKET, SO_TYPE) == SOCK_STREAM && opt(l, SOL_SOCKET, SO_DOMAIN) == AF_INET &&
              opt(l, SOL_SOCKET, SO_PROTOCOL) == IPPROTO_TCP && opt(l, SOL_SOCKET, SO_ACCEPTCONN) == 0 &&
              opt(l, SOL_SOCKET, SO_ERROR) == 0,
          "net: SO_TYPE, SO_DOMAIN, SO_PROTOCOL");
    struct sockaddr_in a = loopback(0);
    socklen_t al = sizeof(a);
    int ok = setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) == 0 &&
             bind(l, (struct sockaddr *)&a, sizeof(a)) == 0 && listen(l, 4) == 0 &&
             getsockname(l, (struct sockaddr *)&a, &al) == 0 && al == sizeof(a) && a.sin_port != 0 &&
             opt(l, SOL_SOCKET, SO_ACCEPTCONN) == 1;
    check(ok, "net: bind, listen, getsockname");

    pthread_t th;
    pthread_create(&th, NULL, echo, &l);
    int c = socket(AF_INET, SOCK_STREAM, 0);
    fcntl(c, F_SETFL, fcntl(c, F_GETFL) | O_NONBLOCK);
    int r = connect(c, (struct sockaddr *)&a, sizeof(a));
    ok = r == 0 || errno == EINPROGRESS;
    struct pollfd pf = {.fd = c, .events = POLLOUT};
    ok = ok && poll(&pf, 1, 5000) == 1 && (pf.revents & POLLOUT) && opt(c, SOL_SOCKET, SO_ERROR) == 0;
    check(ok, "net: a non-blocking connect");
    struct sockaddr_in peer;
    socklen_t pl = sizeof(peer);
    ok = getpeername(c, (struct sockaddr *)&peer, &pl) == 0 && peer.sin_port == a.sin_port;
    ok = ok && setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)) == 0 && opt(c, IPPROTO_TCP, TCP_NODELAY) == 1 &&
         setsockopt(c, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one)) == 0 && opt(c, SOL_SOCKET, SO_KEEPALIVE) == 1;
    check(ok, "net: getpeername, TCP options");

    char b[8];
    errno = 0;
    ok = recv(c, b, sizeof(b), 0) < 0 && errno == EAGAIN;
    int ep = epoll_create1(EPOLL_CLOEXEC);
    struct epoll_event ev = {.events = EPOLLIN, .data.u64 = 42}, got = {0};
    ok = ok && epoll_ctl(ep, EPOLL_CTL_ADD, c, &ev) == 0 && epoll_wait(ep, &got, 1, 0) == 0;
    ok = ok && send(c, "ping", 4, MSG_NOSIGNAL) == 4 && epoll_wait(ep, &got, 1, 5000) == 1 && got.data.u64 == 42 &&
         (got.events & EPOLLIN);
    ok = ok && recv(c, b, sizeof(b), MSG_PEEK) == 4 && recv(c, b, sizeof(b), 0) == 4 && memcmp(b, "ping", 4) == 0;
    check(ok, "net: epoll, MSG_PEEK, an echo");
    shutdown(c, SHUT_WR);
    ok = epoll_wait(ep, &got, 1, 5000) == 1 && read(c, b, sizeof(b)) == 0;
    check(ok, "net: end of file after shutdown");
    pthread_join(th, NULL);
    close(ep);
    close(c);
    close(l);
    c = socket(AF_INET, SOCK_STREAM, 0);
    errno = 0;
    check(connect(c, (struct sockaddr *)&a, sizeof(a)) < 0 && errno == ECONNREFUSED, "net: connection refused");
    close(c);
}

static void test_udp(void)
{
    int a = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0), b = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in sa = loopback(0), from;
    socklen_t l = sizeof(sa), fl = sizeof(from);
    int ok = bind(a, (struct sockaddr *)&sa, sizeof(sa)) == 0 && getsockname(a, (struct sockaddr *)&sa, &l) == 0 &&
             opt(a, SOL_SOCKET, SO_PROTOCOL) == IPPROTO_UDP;
    struct iovec iv[2] = {{"da", 2}, {"tagram", 6}};
    /* A name longer than an address is allowed. */
    struct sockaddr_storage big;
    memset(&big, 0, sizeof(big));
    memcpy(&big, &sa, sizeof(sa));
    struct msghdr m = {.msg_name = &big, .msg_namelen = sizeof(big), .msg_iov = iv, .msg_iovlen = 2};
    ok = ok && sendmsg(b, &m, 0) == 8;
    struct pollfd pf = {.fd = a, .events = POLLIN};
    char buf[4];
    ok = ok && poll(&pf, 1, 5000) == 1;
    ssize_t n = recvfrom(a, buf, sizeof(buf), MSG_TRUNC, (struct sockaddr *)&from, &fl);
    check(ok && n == 8 && memcmp(buf, "data", 4) == 0 && from.sin_family == AF_INET &&
              from.sin_addr.s_addr == htonl(INADDR_LOOPBACK),
          "net: UDP, sendmsg, MSG_TRUNC");
    errno = 0;
    check(recv(a, buf, 4, 0) < 0 && errno == EAGAIN, "net: a UDP socket is empty afterwards");

    struct mmsghdr mm[3];
    struct iovec mv[3];
    char t[3][8];
    memset(mm, 0, sizeof(mm));
    connect(b, (struct sockaddr *)&sa, sizeof(sa));

    /* IP_PKTINFO: where a datagram was sent to. */
    int one = 1;
    union {
        struct cmsghdr h;
        char space[256];
    } ctl;
    struct iovec v1 = {buf, sizeof(buf)};
    struct msghdr pm = {.msg_iov = &v1, .msg_iovlen = 1, .msg_control = &ctl, .msg_controllen = sizeof(ctl)};
    ok = setsockopt(a, IPPROTO_IP, IP_PKTINFO, &one, sizeof(one)) == 0 && send(b, "pkt", 3, 0) == 3 &&
         poll(&pf, 1, 5000) == 1 && recvmsg(a, &pm, 0) == 3;
    struct in_pktinfo pi = {0};
    for (struct cmsghdr *c = ok ? CMSG_FIRSTHDR(&pm) : NULL; c; c = CMSG_NXTHDR(&pm, c))
        if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_PKTINFO)
            memcpy(&pi, CMSG_DATA(c), sizeof(pi));
    check(ok && pi.ipi_addr.s_addr == htonl(INADDR_LOOPBACK) && pi.ipi_ifindex == (int)if_nametoindex("lo"),
          "net: IP_PKTINFO");
    for (int i = 0; i < 3; i++) {
        snprintf(t[i], sizeof(t[i]), "msg%d", i);
        mv[i] = (struct iovec){t[i], 5};
        mm[i].msg_hdr.msg_iov = &mv[i];
        mm[i].msg_hdr.msg_iovlen = 1;
    }
    ok = sendmmsg(b, mm, 3, 0) == 3 && poll(&pf, 1, 5000) == 1;
    usleep(50000);
    memset(t, 0, sizeof(t));
    ok = ok && recvmmsg(a, mm, 3, MSG_DONTWAIT, NULL) == 3 && strcmp(t[2], "msg2") == 0 && mm[2].msg_len == 5;
    check(ok, "net: sendmmsg and recvmmsg");
    close(a);
    close(b);
}

/* MCAST_JOIN_GROUP / MCAST_LEAVE_GROUP: a real membership, which a second
 * join finds and a second leave does not. */
static void test_multicast(void)
{
    struct group_req g;
    memset(&g, 0, sizeof(g));
    g.gr_interface = if_nametoindex("lo");
    struct sockaddr_in *ga = (struct sockaddr_in *)&g.gr_group;
    ga->sin_family = AF_INET;
    ga->sin_addr.s_addr = inet_addr("239.255.12.34");
    int u = socket(AF_INET, SOCK_DGRAM, 0), t = socket(AF_INET, SOCK_STREAM, 0);
    int ok = setsockopt(u, IPPROTO_IP, MCAST_JOIN_GROUP, &g, sizeof(g)) == 0;
    if (!ok && errno == ENOPROTOOPT) { /* qemu-user on the Linux test host has no such option */
        printf("net: MCAST_JOIN_GROUP: not on this host (skipped)\n");
        close(u);
        close(t);
        return;
    }
    ok = ok && setsockopt(u, IPPROTO_IP, MCAST_JOIN_GROUP, &g, sizeof(g)) < 0 && errno == EADDRINUSE;
    ok = ok && setsockopt(u, IPPROTO_IP, MCAST_LEAVE_GROUP, &g, sizeof(g)) == 0;
    ok = ok && setsockopt(u, IPPROTO_IP, MCAST_LEAVE_GROUP, &g, sizeof(g)) < 0 && errno == EADDRNOTAVAIL;
    ok = ok && setsockopt(t, IPPROTO_IP, MCAST_LEAVE_GROUP, &g, sizeof(g)) < 0 && errno == EADDRNOTAVAIL;
    check(ok, "net: MCAST_JOIN_GROUP and MCAST_LEAVE_GROUP");
    close(u);
    close(t);
}

static void test_unix(void)
{
    char path[64];
    snprintf(path, sizeof(path), "net-test.%d.sock", (int)getpid());
    struct sockaddr_un u = {.sun_family = AF_UNIX};
    strcpy(u.sun_path, path);
    int l = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    int ok = bind(l, (struct sockaddr *)&u, sizeof(u)) == 0 && listen(l, 2) == 0;
    pid_t pid = fork();
    if (pid == 0) {
        int c = socket(AF_UNIX, SOCK_STREAM, 0);
        if (connect(c, (struct sockaddr *)&u, sizeof(u)) < 0)
            _exit(1);
        char b = 0;
        _exit(read(c, &b, 1) == 1 && b == 'k' ? 0 : 2);
    }
    int c = accept(l, NULL, NULL), st = -1;
    struct ucred cr = {0};
    socklen_t cl = sizeof(cr);
    ok = ok && c >= 0 && getsockopt(c, SOL_SOCKET, SO_PEERCRED, &cr, &cl) == 0 && cr.uid == getuid() && cr.pid == pid;
    ok = ok && write(c, "k", 1) == 1;
    waitpid(pid, &st, 0);
    check(ok && st == 0, "net: a Unix socket with a name, SO_PEERCRED");
    close(c);
    close(l);
    unlink(path);

    /* Who sent a datagram (as service managers ask). */
    int sv[2], pfd[2], one = 1, got = 0;
    ok = socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) == 0 &&
         setsockopt(sv[1], SOL_SOCKET, SO_PASSCRED, &one, sizeof(one)) == 0;
    cl = sizeof(got);
    ok = ok && getsockopt(sv[1], SOL_SOCKET, SO_PASSCRED, &got, &cl) == 0 && got == 1;
    pid = fork();
    if (pid == 0)
        _exit(send(sv[0], "READY=1", 7, 0) != 7);
    char word[8];
    char space[CMSG_SPACE(sizeof(struct ucred))] __attribute__((aligned(8)));
    struct iovec wv = {word, sizeof(word)};
    struct msghdr wm = {.msg_iov = &wv, .msg_iovlen = 1, .msg_control = space, .msg_controllen = sizeof(space)};
    ok = ok && recvmsg(sv[1], &wm, 0) == 7;
    struct cmsghdr *ch = ok ? CMSG_FIRSTHDR(&wm) : NULL;
    ok = ch && ch->cmsg_level == SOL_SOCKET && ch->cmsg_type == SCM_CREDENTIALS;
    if (ok)
        memcpy(&cr, CMSG_DATA(ch), sizeof(cr));
    check(ok && cr.pid == pid && cr.uid == getuid() && cr.gid == getgid(), "net: SO_PASSCRED, SCM_CREDENTIALS");
    waitpid(pid, &st, 0);
    close(sv[0]);
    close(sv[1]);

    /* A descriptor travels over a socket pair. */
    ok = socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0 && pipe(pfd) == 0;
    union {
        struct cmsghdr h;
        char space[CMSG_SPACE(sizeof(int))];
    } ctl;
    struct iovec iv = {"f", 1};
    struct msghdr m = {.msg_iov = &iv, .msg_iovlen = 1, .msg_control = &ctl, .msg_controllen = sizeof(ctl)};
    memset(&ctl, 0, sizeof(ctl));
    ctl.h.cmsg_len = CMSG_LEN(sizeof(int));
    ctl.h.cmsg_level = SOL_SOCKET;
    ctl.h.cmsg_type = SCM_RIGHTS;
    memcpy(CMSG_DATA(&ctl.h), &pfd[1], sizeof(int));
    ok = ok && sendmsg(sv[0], &m, 0) == 1;
    char b = 0;
    iv.iov_base = &b;
    memset(&ctl, 0, sizeof(ctl));
    m.msg_controllen = sizeof(ctl);
    ok = ok && recvmsg(sv[1], &m, MSG_CMSG_CLOEXEC) == 1 && m.msg_controllen >= CMSG_LEN(sizeof(int)) &&
         ctl.h.cmsg_type == SCM_RIGHTS;
    int fd = -1;
    memcpy(&fd, CMSG_DATA(&ctl.h), sizeof(int));
    ok = ok && fd >= 0 && (fcntl(fd, F_GETFD) & FD_CLOEXEC) && write(fd, "z", 1) == 1 && read(pfd[0], &b, 1) == 1 &&
         b == 'z';
    check(ok, "net: SCM_RIGHTS");
    close(fd);
    close(sv[0]);
    errno = 0;
    check(send(sv[1], "x", 1, MSG_NOSIGNAL) < 0 && errno == EPIPE, "net: MSG_NOSIGNAL and EPIPE");
    close(sv[1]);
    close(pfd[0]);
    close(pfd[1]);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    test_interfaces();
    test_proc();
    test_tcp();
    test_udp();
    test_multicast();
    test_unix();
    printf(failures ? "net: %d FAILED\n" : "net: all ok\n", failures);
    return failures != 0;
}
