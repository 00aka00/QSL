/* Terminals: Linux struct termios <-> host termios, window size, process
 * groups, and pseudo-terminals. */
#define _GNU_SOURCE /* posix_openpt and friends on Linux hosts */
#include "lx_sys.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <unistd.h>

struct flagmap { uint32_t lx; tcflag_t host; };

static const struct flagmap iflags[] = {
    {0000001, IGNBRK}, {0000002, BRKINT}, {0000004, IGNPAR}, {0000010, PARMRK},
    {0000020, INPCK},  {0000040, ISTRIP}, {0000100, INLCR},  {0000200, IGNCR},
    {0000400, ICRNL},  {0002000, IXON},   {0004000, IXANY},  {0010000, IXOFF},
#ifdef IMAXBEL
    {0020000, IMAXBEL},
#endif
};
static const struct flagmap oflags[] = {
    {0000001, OPOST},
#ifdef ONLCR
    {0000004, ONLCR},
#endif
#ifdef OCRNL
    {0000010, OCRNL},
#endif
};
static const struct flagmap cflags[] = {
    {0000100, CSTOPB}, {0000200, CREAD}, {0000400, PARENB}, {0001000, PARODD},
    {0002000, HUPCL},  {0004000, CLOCAL},
};
static const struct flagmap lflags[] = {
    {0000001, ISIG},   {0000002, ICANON}, {0000010, ECHO},   {0000020, ECHOE},
    {0000040, ECHOK},  {0000100, ECHONL}, {0000200, NOFLSH}, {0000400, TOSTOP},
#ifdef ECHOCTL
    {0001000, ECHOCTL},
#endif
#ifdef ECHOKE
    {0004000, ECHOKE},
#endif
    {0100000, IEXTEN},
};

#define N(a) (sizeof(a) / sizeof((a)[0]))

static uint32_t to_lx(const struct flagmap *m, size_t n, tcflag_t h)
{
    uint32_t r = 0;
    for (size_t i = 0; i < n; i++)
        if (h & m[i].host)
            r |= m[i].lx;
    return r;
}

static tcflag_t to_host(const struct flagmap *m, size_t n, uint32_t l)
{
    tcflag_t r = 0;
    for (size_t i = 0; i < n; i++)
        if (l & m[i].lx)
            r |= m[i].host;
    return r;
}

/* Linux c_cc indices and the matching host ones. */
static const struct { int lx; int host; } ccmap[] = {
    {0, VINTR}, {1, VQUIT}, {2, VERASE}, {3, VKILL}, {4, VEOF}, {5, VTIME}, {6, VMIN},
    {8, VSTART}, {9, VSTOP}, {10, VSUSP}, {11, VEOL},
#ifdef VREPRINT
    {12, VREPRINT},
#endif
#ifdef VWERASE
    {14, VWERASE},
#endif
#ifdef VLNEXT
    {15, VLNEXT},
#endif
};

static void termios_to_lx(const struct termios *h, struct lx_termios *l)
{
    memset(l, 0, sizeof(*l));
    l->c_iflag = to_lx(iflags, N(iflags), h->c_iflag);
    l->c_oflag = to_lx(oflags, N(oflags), h->c_oflag);
    l->c_cflag = to_lx(cflags, N(cflags), h->c_cflag) | 0000017 /* B38400 */;
    switch (h->c_cflag & CSIZE) {
    case CS5: break;
    case CS6: l->c_cflag |= 0000020; break;
    case CS7: l->c_cflag |= 0000040; break;
    default: l->c_cflag |= 0000060; break;
    }
    l->c_lflag = to_lx(lflags, N(lflags), h->c_lflag);
    for (size_t i = 0; i < N(ccmap); i++)
        l->c_cc[ccmap[i].lx] = h->c_cc[ccmap[i].host];
}

static void termios_from_lx(const struct lx_termios *l, struct termios *h)
{
    /* Start from the current settings so host-only bits are kept. */
    h->c_iflag = to_host(iflags, N(iflags), l->c_iflag);
    h->c_oflag = to_host(oflags, N(oflags), l->c_oflag);
    h->c_cflag = (h->c_cflag & ~(tcflag_t)(CSIZE | CSTOPB | CREAD | PARENB | PARODD | HUPCL | CLOCAL)) |
                 to_host(cflags, N(cflags), l->c_cflag);
    switch (l->c_cflag & 0000060) {
    case 0000000: h->c_cflag |= CS5; break;
    case 0000020: h->c_cflag |= CS6; break;
    case 0000040: h->c_cflag |= CS7; break;
    default: h->c_cflag |= CS8; break;
    }
    h->c_lflag = to_host(lflags, N(lflags), l->c_lflag);
    for (size_t i = 0; i < N(ccmap); i++)
        h->c_cc[ccmap[i].host] = l->c_cc[ccmap[i].lx];
}

/* ---- pseudo-terminals ---------------------------------------------------
 * Linux programs open /dev/ptmx and reach the slave as /dev/pts/N. The
 * master comes from the host's posix_openpt(). When the host names its
 * slaves /dev/pts/N too (Linux), N is the host's number and paths pass
 * through; otherwise (QNX: /dev/ttyp0 ...) N indexes a table of host names
 * that the path resolver consults. Host names are reused by the host, so
 * the table only grows to the number of distinct terminals. */
#define PTY_MAX 64
#define PTY_NAME 32
static char pty_names[PTY_MAX][PTY_NAME];
static pthread_mutex_t pty_lock = PTHREAD_MUTEX_INITIALIZER;

void lx_tty_fork(int phase)
{
    if (phase == LX_FORK_PREPARE)
        pthread_mutex_lock(&pty_lock);
    else if (phase == LX_FORK_PARENT)
        pthread_mutex_unlock(&pty_lock);
    else
        pthread_mutex_init(&pty_lock, NULL);
}

/* The guest's N for a master, or -1. */
static int pty_number(int fd)
{
    pthread_mutex_lock(&pty_lock);
    const char *name = ptsname(fd); /* static buffer: under the lock */
    int n = -1;
    if (name && sscanf(name, "/dev/pts/%d", &n) != 1) {
        n = -1;
        for (int i = 0; i < PTY_MAX && n < 0; i++) {
            if (!pty_names[i][0])
                snprintf(pty_names[i], PTY_NAME, "%s", name);
            if (strcmp(pty_names[i], name) == 0)
                n = i;
        }
    }
    pthread_mutex_unlock(&pty_lock);
    return n;
}

const char *lx_pty_host(const char *guest)
{
    char *end;
    /* The kernel log: nothing to read (dmesg shows an empty log), and what
     * init scripts write to it goes nowhere. (Not the Linux test host's
     * own log either: the guest has no kernel to read about.) */
    if (strcmp(guest, "/dev/kmsg") == 0)
        return "/dev/null";
    if (strncmp(guest, "/dev/pts/", 9) != 0)
        return NULL;
    long n = strtol(guest + 9, &end, 10);
    if (end == guest + 9 || *end || n < 0 || n >= PTY_MAX)
        return NULL;
    const char *name = pty_names[n];
    return __atomic_load_n(&name[0], __ATOMIC_ACQUIRE) ? name : NULL;
}

int lx_pty_open(long lx_flags)
{
    int hf = lx_oflags_to_host(lx_flags);
    lx_fd_cloexec_begin(); /* no fork before it is marked */
    int fd = posix_openpt((hf & ~(O_CLOEXEC | O_NONBLOCK)) | O_RDWR);
    if (fd >= 0 && (hf & O_CLOEXEC))
        fcntl(fd, F_SETFD, FD_CLOEXEC);
    lx_fd_cloexec_end();
    if (fd < 0)
        return -1;
    if (grantpt(fd) < 0 || pty_number(fd) < 0 ||
        ((hf & O_NONBLOCK) && fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK) < 0)) {
        int e = errno;
        close(fd);
        errno = e;
        return -1;
    }
    return fd;
}

static long pty_ioctl(int fd, unsigned long req, long arg)
{
    switch (req) {
    case LX_TIOCGPTN: {
        int n = pty_number(fd);
        if (n < 0)
            return -LX_ENOTTY;
        *(int *)arg = n;
        return 0;
    }
    case LX_TIOCSPTLCK: /* the host cannot lock a slave again */
        return *(const int *)arg ? 0 : (unlockpt(fd) < 0 ? lx_err(errno) : 0);
    case LX_TIOCGPTPEER: {
        pthread_mutex_lock(&pty_lock);
        const char *name = ptsname(fd);
        int s = name ? open(name, lx_oflags_to_host(arg) | O_NOCTTY) : -1;
        int e = name ? errno : ENOTTY;
        pthread_mutex_unlock(&pty_lock);
        return s < 0 ? lx_err(e) : s;
    }
    }
    return -LX_ENOTTY;
}

/* Returns 1 and sets *ret if the request is a terminal ioctl we handle. */
int lx_tty_ioctl(int fd, unsigned long req, long arg, long *ret)
{
    switch (req) {
    case LX_TIOCGPTN:
    case LX_TIOCSPTLCK:
    case LX_TIOCGPTPEER:
        *ret = pty_ioctl(fd, req, arg);
        return 1;
#ifdef TIOCSCTTY
    case LX_TIOCSCTTY:
        *ret = ioctl(fd, TIOCSCTTY, (int)arg) < 0 ? lx_err(errno) : 0;
        return 1;
#endif
#ifdef TIOCNOTTY
    case LX_TIOCNOTTY:
        *ret = ioctl(fd, TIOCNOTTY, 0) < 0 ? lx_err(errno) : 0;
        return 1;
#endif
    case LX_TCGETS: {
        struct termios t;
        if (tcgetattr(fd, &t) < 0) {
            *ret = lx_err(errno);
            return 1;
        }
        termios_to_lx(&t, (struct lx_termios *)arg);
        *ret = 0;
        return 1;
    }
    case LX_TCSETS:
    case LX_TCSETSW:
    case LX_TCSETSF: {
        struct termios t;
        if (tcgetattr(fd, &t) < 0) {
            *ret = lx_err(errno);
            return 1;
        }
        termios_from_lx((const struct lx_termios *)arg, &t);
        int when = req == LX_TCSETS ? TCSANOW : req == LX_TCSETSW ? TCSADRAIN : TCSAFLUSH;
        *ret = tcsetattr(fd, when, &t) < 0 ? lx_err(errno) : 0;
        return 1;
    }
    case 0x5405: /* TCGETA, TCSETA, TCSETAW, TCSETAF: SysV's struct termio, */
    case 0x5406: /* 16-bit flags and 8 control characters */
    case 0x5407:
    case 0x5408: {
        struct termios t;
        struct lx_termios l;
        struct { uint16_t f[4]; uint8_t line, cc[8]; } *o = (void *)arg;
        if (tcgetattr(fd, &t) < 0) {
            *ret = lx_err(errno);
            return 1;
        }
        if (!arg) {
            *ret = -LX_EFAULT;
            return 1;
        }
        termios_to_lx(&t, &l);
        if (req == 0x5405) {
            o->f[0] = (uint16_t)l.c_iflag, o->f[1] = (uint16_t)l.c_oflag;
            o->f[2] = (uint16_t)l.c_cflag, o->f[3] = (uint16_t)l.c_lflag;
            o->line = l.c_line;
            memcpy(o->cc, l.c_cc, 8);
            *ret = 0;
            return 1;
        }
        l.c_iflag = (l.c_iflag & 0xffff0000u) | o->f[0];
        l.c_oflag = (l.c_oflag & 0xffff0000u) | o->f[1];
        l.c_cflag = (l.c_cflag & 0xffff0000u) | o->f[2];
        l.c_lflag = (l.c_lflag & 0xffff0000u) | o->f[3];
        l.c_line = o->line;
        memcpy(l.c_cc, o->cc, 8);
        termios_from_lx(&l, &t);
        int when = req == 0x5406 ? TCSANOW : req == 0x5407 ? TCSADRAIN : TCSAFLUSH;
        *ret = tcsetattr(fd, when, &t) < 0 ? lx_err(errno) : 0;
        return 1;
    }
    case LX_TIOCGWINSZ: {
        struct winsize ws;
        if (ioctl(fd, TIOCGWINSZ, &ws) < 0) {
            *ret = lx_err(errno);
            return 1;
        }
        struct lx_winsize *o = (struct lx_winsize *)arg;
        o->ws_row = ws.ws_row;
        o->ws_col = ws.ws_col;
        o->ws_xpixel = ws.ws_xpixel;
        o->ws_ypixel = ws.ws_ypixel;
        *ret = 0;
        return 1;
    }
    case LX_TIOCSWINSZ: {
        const struct lx_winsize *i = (const struct lx_winsize *)arg;
        struct winsize ws = {.ws_row = i->ws_row, .ws_col = i->ws_col,
                             .ws_xpixel = i->ws_xpixel, .ws_ypixel = i->ws_ypixel};
        *ret = ioctl(fd, TIOCSWINSZ, &ws) < 0 ? lx_err(errno) : 0;
        return 1;
    }
    case LX_TIOCGPGRP: {
        pid_t pg = tcgetpgrp(fd);
        if (pg < 0) {
            *ret = lx_err(errno);
            return 1;
        }
        *(int *)arg = (int)lx_pid_out(pg);
        *ret = 0;
        return 1;
    }
    case LX_TIOCSPGRP:
        *ret = tcsetpgrp(fd, lx_pgid_in(*(int *)arg)) < 0 ? lx_err(errno) : 0;
        return 1;
    case LX_FIONREAD: {
        int n = 0;
        *ret = ioctl(fd, FIONREAD, &n) < 0 ? lx_err(errno) : 0;
        if (*ret == 0)
            *(int *)arg = n;
        return 1;
    }
    case LX_FIOCLEX:
    case LX_FIONCLEX:
        *ret = fcntl(fd, F_SETFD, req == LX_FIOCLEX ? FD_CLOEXEC : 0) < 0 ? lx_err(errno) : 0;
        return 1;
    case LX_FIOASYNC: {
        /* SIGIO on readiness (nginx's master asks for it on the channels
         * to its workers). The host delivers it for some kinds of
         * descriptor; for the rest the request is accepted and no signal
         * comes, which callers that also poll, as nginx does, never notice. */
        int on = *(int *)arg;
        if (ioctl(fd, FIOASYNC, &on) < 0) {
            if (fcntl(fd, F_GETFD) < 0) {
                *ret = -LX_EBADF;
                return 1;
            }
            LXLOG(1, "FIOASYNC on fd %d: no SIGIO from this host (%s)", fd, strerror(errno));
        }
        *ret = 0;
        return 1;
    }
    case LX_FIONBIO: {
        int on = *(int *)arg;
        int fl = fcntl(fd, F_GETFL);
        if (fl < 0) {
            *ret = lx_err(errno);
            return 1;
        }
        fl = on ? (fl | O_NONBLOCK) : (fl & ~O_NONBLOCK);
        *ret = fcntl(fd, F_SETFL, fl) < 0 ? lx_err(errno) : 0;
        return 1;
    }
    }
    return 0;
}
