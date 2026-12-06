/* Logging and host-errno -> Linux-errno translation. */
#include "qsl.h"
#include "lx_linux.h"

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>

struct lx_proc lx_proc = {.patch = 1, .fast = 1};

static int log_fd = -1; /* with -v: a copy of stderr the program does not know about */
static dev_t err_dev;
static ino_t err_ino;

/* Without -v there is no copy: it would keep the pipe open that a program
 * which goes into the background has closed, and whoever reads that pipe
 * (a shell's `x=$(daemon)`) would wait for it forever. */
void lx_log_init(void)
{
    struct stat st;
    if (lx_proc.verbose)
        log_fd = lx_fd_dup_internal(2);
    else if (fstat(2, &st) == 0) {
        err_dev = st.st_dev;
        err_ino = st.st_ino;
    }
}

/* Where messages go: stderr, unless the program made something else of it. */
static int log_to(void)
{
    struct stat st;
    if (log_fd >= 0)
        return log_fd;
    return fstat(2, &st) == 0 && st.st_dev == err_dev && st.st_ino == err_ino ? 2 : -1;
}

static void vlog(const char *fmt, va_list ap)
{
    char buf[1024];
    int n = snprintf(buf, sizeof(buf), "qsl: ");
    n += vsnprintf(buf + n, sizeof(buf) - (size_t)n, fmt, ap);
    if (n > (int)sizeof(buf) - 2)
        n = (int)sizeof(buf) - 2;
    buf[n++] = '\n';
    ssize_t r = write(log_to(), buf, (size_t)n); /* plain write: fine in the trap handler */
    (void)r;
}

void lx_log(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vlog(fmt, ap);
    va_end(ap);
}

_Noreturn void lx_die(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vlog(fmt, ap);
    va_end(ap);
    _exit(127);
}

size_t lx_page_size_v;

long lx_page_size_ask(void)
{
    long p = sysconf(_SC_PAGESIZE);
    if (p <= 0)
        p = 4096;
    __atomic_store_n(&lx_page_size_v, (size_t)p, __ATOMIC_RELAXED);
    return p;
}

long lx_err(int e)
{
    int l;
    switch (e) {
    case 0: return 0;
    case EPERM: l = LX_EPERM; break;
    case ENOENT: l = LX_ENOENT; break;
    case ESRCH: l = LX_ESRCH; break;
    case EINTR: l = LX_EINTR; break;
    case EIO: l = LX_EIO; break;
    case ENXIO: l = LX_ENXIO; break;
    case E2BIG: l = LX_E2BIG; break;
    case ENOEXEC: l = LX_ENOEXEC; break;
    case EBADF: l = LX_EBADF; break;
    case ECHILD: l = LX_ECHILD; break;
    case EAGAIN: l = LX_EAGAIN; break;
#if defined(EWOULDBLOCK) && EWOULDBLOCK != EAGAIN
    case EWOULDBLOCK: l = LX_EAGAIN; break;
#endif
    case ENOMEM: l = LX_ENOMEM; break;
    case EACCES: l = LX_EACCES; break;
    case EFAULT: l = LX_EFAULT; break;
    case EBUSY: l = LX_EBUSY; break;
    case EEXIST: l = LX_EEXIST; break;
    case EXDEV: l = LX_EXDEV; break;
    case ENODEV: l = LX_ENODEV; break;
    case ENOTDIR: l = LX_ENOTDIR; break;
    case EISDIR: l = LX_EISDIR; break;
    case EINVAL: l = LX_EINVAL; break;
    case ENFILE: l = LX_ENFILE; break;
    case EMFILE: l = LX_EMFILE; break;
    case ENOTTY: l = LX_ENOTTY; break;
    case ETXTBSY: l = LX_ETXTBSY; break;
    case EFBIG: l = LX_EFBIG; break;
    case ENOSPC: l = LX_ENOSPC; break;
    case ESPIPE: l = LX_ESPIPE; break;
    case EROFS: l = LX_EROFS; break;
    case EMLINK: l = LX_EMLINK; break;
    case EPIPE: l = LX_EPIPE; break;
    case EDOM: l = LX_EDOM; break;
    case ERANGE: l = LX_ERANGE; break;
    case EDEADLK: l = LX_EDEADLK; break;
    case ENAMETOOLONG: l = LX_ENAMETOOLONG; break;
    case ENOLCK: l = LX_ENOLCK; break;
    case ENOSYS: l = LX_ENOSYS; break;
    case ENOTEMPTY: l = LX_ENOTEMPTY; break;
    case ELOOP: l = LX_ELOOP; break;
    case ENOMSG: l = LX_ENOMSG; break;
    case EIDRM: l = LX_EIDRM; break;
    case EOVERFLOW: l = LX_EOVERFLOW; break;
    case EILSEQ: l = LX_EILSEQ; break;
    case ENOTSOCK: l = LX_ENOTSOCK; break;
    case EDESTADDRREQ: l = LX_EDESTADDRREQ; break;
    case EMSGSIZE: l = LX_EMSGSIZE; break;
    case EPROTOTYPE: l = LX_EPROTOTYPE; break;
    case ENOPROTOOPT: l = LX_ENOPROTOOPT; break;
    case EPROTONOSUPPORT: l = LX_EPROTONOSUPPORT; break;
    case EOPNOTSUPP: l = LX_EOPNOTSUPP; break;
#if defined(ENOTSUP) && ENOTSUP != EOPNOTSUPP
    case ENOTSUP: l = LX_EOPNOTSUPP; break;
#endif
    case EAFNOSUPPORT: l = LX_EAFNOSUPPORT; break;
    case EADDRINUSE: l = LX_EADDRINUSE; break;
    case EADDRNOTAVAIL: l = LX_EADDRNOTAVAIL; break;
    case ENETDOWN: l = LX_ENETDOWN; break;
    case ENETUNREACH: l = LX_ENETUNREACH; break;
    case ECONNABORTED: l = LX_ECONNABORTED; break;
    case ECONNRESET: l = LX_ECONNRESET; break;
    case ENOBUFS: l = LX_ENOBUFS; break;
    case EISCONN: l = LX_EISCONN; break;
    case ENOTCONN: l = LX_ENOTCONN; break;
    case ESHUTDOWN: l = LX_ESHUTDOWN; break;
    case ETIMEDOUT: l = LX_ETIMEDOUT; break;
    case ECONNREFUSED: l = LX_ECONNREFUSED; break;
    case EHOSTUNREACH: l = LX_EHOSTUNREACH; break;
    case EALREADY: l = LX_EALREADY; break;
    case EINPROGRESS: l = LX_EINPROGRESS; break;
    case ESTALE: l = LX_ESTALE; break;
    case ECANCELED: l = LX_ECANCELED; break;
    case ENOTBLK: l = LX_ENOTBLK; break;
    case ENODATA: l = LX_ENODATA; break;
    case ETIME: l = LX_ETIME; break;
    case ENOSR: l = LX_ENOSR; break;
    case ENOSTR: l = LX_ENOSTR; break;
    case EREMOTE: l = LX_EREMOTE; break;
    case ENOLINK: l = LX_ENOLINK; break;
    case EPROTO: l = LX_EPROTO; break;
    case EMULTIHOP: l = LX_EMULTIHOP; break;
    case EBADMSG: l = LX_EBADMSG; break;
    case EUSERS: l = LX_EUSERS; break;
    case ESOCKTNOSUPPORT: l = LX_ESOCKTNOSUPPORT; break;
    case EPFNOSUPPORT: l = LX_EPFNOSUPPORT; break;
    case ENETRESET: l = LX_ENETRESET; break;
    case EHOSTDOWN: l = LX_EHOSTDOWN; break;
    case EDQUOT: l = LX_EDQUOT; break;
    case EOWNERDEAD: l = LX_EOWNERDEAD; break;
    case ENOTRECOVERABLE: l = LX_ENOTRECOVERABLE; break;
    default:
        LXLOG(1, "unmapped host errno %d, returning EIO", e);
        l = LX_EIO;
    }
    return -l;
}
