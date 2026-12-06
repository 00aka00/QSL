/* State carried across execve to the next qsl-exec, as tagged records. */
#define _GNU_SOURCE /* mkostemp */
/* What a program keeps across execve that the next qsl-exec's command line
 * does not say (exec_guest in sys_proc.c), such as no_new_privs, seccomp
 * filters, the host name it set and its mount table. They are records in
 * an anonymous file, whose descriptor the next qsl-exec is given and reads
 * once. */
#include "lx_sys.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

struct rec {
    uint32_t tag, len;
};

void lx_carry_put(struct lx_carry *c, uint32_t tag, const void *data, size_t len)
{
    size_t need = c->len + sizeof(struct rec) + ((len + 7) & ~(size_t)7);
    if (c->oom)
        return;
    if (need > c->cap) {
        size_t cap = c->cap ? c->cap : 1024;
        while (cap < need)
            cap *= 2;
        unsigned char *p = realloc(c->p, cap);
        if (!p) {
            c->oom = 1;
            return;
        }
        c->p = p;
        c->cap = cap;
    }
    struct rec r = {tag, (uint32_t)len};
    memcpy(c->p + c->len, &r, sizeof(r));
    if (len)
        memcpy(c->p + c->len + sizeof(r), data, len);
    memset(c->p + c->len + sizeof(r) + len, 0, need - c->len - sizeof(r) - len);
    c->len = need;
}

static int anon_file(void)
{
#if LX_HOST_QNX
    return shm_open(SHM_ANON, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
#else
    char path[] = "/tmp/.qsl-carry-XXXXXX";
    int fd = mkostemp(path, O_CLOEXEC);
    if (fd >= 0)
        unlink(path);
    return fd;
#endif
}

int lx_carry_save(void)
{
    struct lx_carry c = {0};
    lx_misc_carry(&c);
    lx_seccomp_carry(&c);
    lx_path_carry(&c);
    lx_trace_carry(&c);
    lx_fd_carry(&c);
    int ffd = lx_futex_table_fd();
    if (ffd >= 0)
        lx_carry_put(&c, LX_CARRY_FUTEX, &ffd, sizeof(ffd));
    if (c.oom || !c.len) {
        free(c.p);
        return c.oom ? -2 : -1;
    }
    int fd = anon_file();
    if (fd >= 0) {
        fd = lx_fd_hide(fd);
        size_t done = 0;
        while (done < c.len) {
            ssize_t n = write(fd, c.p + done, c.len - done);
            if (n < 0 && errno == EINTR)
                continue;
            if (n <= 0)
                break;
            done += (size_t)n;
        }
        if (done != c.len) {
            lx_fd_close_internal(fd);
            fd = -2;
        }
    } else {
        fd = -2;
    }
    free(c.p);
    return fd;
}

void lx_carry_load(int fd, struct lx_thread *t)
{
    struct stat st;
    if (fstat(fd, &st) < 0 || st.st_size <= 0) {
        close(fd);
        return;
    }
    size_t len = (size_t)st.st_size;
    unsigned char *p = malloc(len);
    if (!p || lx_read_full(fd, p, len, 0) < 0)
        lx_die("cannot read what the old program carried across execve");
    close(fd);
    for (size_t at = 0; at + sizeof(struct rec) <= len;) {
        struct rec r;
        memcpy(&r, p + at, sizeof(r));
        const unsigned char *d = p + at + sizeof(r);
        if (r.len > len - at - sizeof(r))
            break;
        switch (r.tag) {
        case LX_CARRY_SECCOMP_STRICT:
        case LX_CARRY_SECCOMP_FILTER:
            lx_seccomp_carry_in(t, (int)r.tag, d, r.len);
            break;
        case LX_CARRY_MOUNTS:
            lx_path_carry_in((int)r.tag, d, r.len);
            break;
        case LX_CARRY_TRACE:
            lx_trace_carry_in(d, r.len);
            break;
        case LX_CARRY_PAIRS:
            lx_fd_carry_in(d, r.len);
            break;
        case LX_CARRY_FUTEX:
            lx_futex_carry_in(d, r.len);
            break;
        default:
            lx_misc_carry_in((int)r.tag, d, r.len);
            break;
        }
        at += sizeof(r) + ((r.len + 7) & ~(size_t)7);
    }
    free(p);
}
