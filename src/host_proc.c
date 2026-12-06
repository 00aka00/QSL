/* Host process and system information for the Linux /proc view (procfs.c).
 *
 * QNX: process records come from devctl(DCMD_PROC_INFO) on /proc/<pid>/as,
 * argv from the process's initial stack, free memory from the size of
 * /proc (a QNX convention). The structure names follow <sys/procfs.h>.
 * Linux (the test host): the same records parsed from the host's /proc.
 */
#include "qsl.h"

#include <ctype.h>
#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>


#if LX_HOST_QNX
#include <devctl.h>
#include <sys/neutrino.h>
#include <sys/procfs.h>
#include <sys/syspage.h>
#include <sys/wait.h>
#include <signal.h>
#endif

int lx_host_pids(int *pids, int max)
{
    DIR *d = opendir("/proc");
    if (!d)
        return 0;
    int n = 0;
    struct dirent *e;
    while (n < max && (e = readdir(d)) != NULL)
        if (isdigit((unsigned char)e->d_name[0]))
            pids[n++] = atoi(e->d_name);
    closedir(d);
    return n;
}

uint64_t lx_host_uptime_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec;
}

#if LX_HOST_QNX

/* procfs_info.start_time is wall-clock time. */
static uint64_t boot_epoch_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec - lx_host_uptime_ns();
}

/* This process's own /proc/<pid>/as. QNX lets a process open its own only
 * as root, and not once it has changed its user (an open descriptor goes on
 * working; an inherited one is the parent's): so it is opened when first
 * needed, and before a change of user (nv_setres, sys_proc.c), and kept
 * (not at every start and fork: an open costs a message). Without it
 * a process that dropped root would see no shared mappings, and its shared
 * futexes would stay in the process. */
static int self_fd = -1;
static pid_t self_pid;

void lx_host_self_open(void)
{
    if (self_pid == getpid() && (self_fd >= 0 || lx_euid() != 0)) /* (not again in vain) */
        return;
    if (self_fd >= 0)
        lx_fd_close_internal(self_fd); /* the parent's */
    self_pid = getpid();
    int fd = open("/proc/self/as", O_RDONLY | O_CLOEXEC);
    self_fd = fd >= 0 ? lx_fd_hide(fd) : -1;
}

int lx_host_self_view(void)
{
    lx_host_self_open();
    return self_fd >= 0;
}

static int as_open(int pid)
{
    if (pid == getpid()) {
        lx_host_self_open();
        if (self_fd >= 0)
            return fcntl(self_fd, F_DUPFD_CLOEXEC, 0);
        errno = EPERM; /* its path would be refused the same way */
        return -1;
    }
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/as", pid);
    return open(path, O_RDONLY | O_CLOEXEC);
}

/* Mapped and resident bytes: DCMD_PROC_PAGEDATA lists the mappings split
 * by page attributes, PG_HWMAPPED marking the pages present. */
static void as_mem(int fd, uint64_t *vsize, uint64_t *rss)
{
    *vsize = *rss = 0;
    int num = 0;
    if (devctl(fd, DCMD_PROC_PAGEDATA, NULL, 0, &num) != EOK || num <= 0)
        return;
    num += 64;
    procfs_mapinfo *mi = malloc((size_t)num * sizeof(*mi));
    int got = 0;
    if (mi && devctl(fd, DCMD_PROC_PAGEDATA, mi, (int)((size_t)num * sizeof(*mi)), &got) == EOK) {
        if (got > num)
            got = num;
        for (int i = 0; i < got; i++) {
            *vsize += mi[i].size;
            if (mi[i].flags & PG_HWMAPPED)
                *rss += mi[i].size;
        }
    }
    free(mi);
}

/* This process's resident bytes, from its own view kept open (no copy of
 * the descriptor, no other question): -1 if it has none. */
int lx_host_rss_self(uint64_t *rss)
{
    uint64_t vsize;
    lx_host_self_open();
    if (self_fd < 0)
        return -1;
    as_mem(self_fd, &vsize, rss);
    return 0;
}

int lx_host_proc(int pid, struct lx_hproc *p)
{
    int fd = as_open(pid);
    if (fd < 0 && pid == getpid()) { /* only root may open it: what this process knows */
        struct timespec cpu;
        memset(p, 0, sizeof(*p));
        p->pid = pid;
        p->ppid = getppid();
        p->pgrp = getpgid(0);
        p->sid = getsid(0);
        p->nthreads = 1;
        p->uid = getuid();
        p->gid = getgid();
        p->state = 'R';
        p->prio = 20;
        if (clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &cpu) == 0)
            p->utime_ns = (uint64_t)cpu.tv_sec * 1000000000u + (uint64_t)cpu.tv_nsec;
        return 0;
    }
    if (fd < 0) {
        /* A zombie has no address space to open. One of ours is still
         * there to wait for: report it as Linux does (state Z). */
        siginfo_t si;
        memset(&si, 0, sizeof(si));
        if (waitid(P_PID, (id_t)pid, &si, WEXITED | WNOHANG | WNOWAIT) < 0 || si.si_pid != pid)
            return -1;
        memset(p, 0, sizeof(*p));
        p->pid = pid;
        p->ppid = getpid();
        p->pgrp = getpgid(0);
        p->sid = getsid(0);
        p->state = 'Z';
        p->prio = 20;
        p->uid = getuid();
        p->gid = getgid();
        return 0;
    }
    procfs_info info;
    int r = devctl(fd, DCMD_PROC_INFO, &info, sizeof(info), NULL);
    uint64_t vsize = 0, rss = 0;
    if (r == EOK)
        as_mem(fd, &vsize, &rss);
    close(fd);
    if (r != EOK)
        return -1;
    memset(p, 0, sizeof(*p));
    p->vsize = vsize;
    p->rss = rss;
    p->pid = info.pid;
    p->ppid = info.parent;
    p->pgrp = info.pgrp;
    p->sid = info.sid;
    p->nthreads = info.num_threads;
    p->uid = info.uid;
    p->gid = info.gid;
    p->state = (info.flags & _NTO_PF_ZOMBIE) ? 'Z' : 'S';
    p->prio = 20;
    p->start_ns = info.start_time - boot_epoch_ns();
    p->utime_ns = info.utime;
    p->stime_ns = info.stime;
    p->cutime_ns = info.cutime;
    p->cstime_ns = info.cstime;
    return 0;
}

/* argv from the initial stack: argc, then argv pointers (as pidin does). */
ssize_t lx_host_cmdline(int pid, char *buf, size_t cap)
{
    int fd = as_open(pid);
    if (fd < 0)
        return -1;
    procfs_info info;
    ssize_t n = -1;
    uint64_t argc, argv[64];
    if (devctl(fd, DCMD_PROC_INFO, &info, sizeof(info), NULL) == EOK &&
        pread(fd, &argc, sizeof(argc), (off_t)info.initial_stack) == sizeof(argc) && argc < 64 &&
        pread(fd, argv, argc * 8, (off_t)info.initial_stack + 8) == (ssize_t)(argc * 8)) {
        n = 0;
        for (uint64_t i = 0; i < argc && (size_t)n < cap; i++) {
            ssize_t r = pread(fd, buf + n, cap - (size_t)n, (off_t)argv[i]);
            if (r <= 0)
                break;
            size_t len = strnlen(buf + n, (size_t)r);
            n += (ssize_t)len + ((size_t)n + len < cap ? 1 : 0);
        }
    }
    close(fd);
    return n;
}

/* Installed memory: the "ram" ranges of the system page's address space
 * table (what pidin info adds up; sysconf has no figure for it). */
static uint64_t ram_total(void)
{
    const struct asinfo_entry *as = SYSPAGE_ENTRY(asinfo);
    const char *names = SYSPAGE_ENTRY(strings)->data;
    size_t n = SYSPAGE_ENTRY_SIZE(asinfo) / sizeof(*as);
    uint64_t total = 0;
    for (size_t i = 0; i < n; i++)
        if (strcmp(names + as[i].name, "ram") == 0)
            total += as[i].end - as[i].start + 1;
    return total;
}

void lx_host_mem(struct lx_hmem *m)
{
    memset(m, 0, sizeof(*m));
    m->total = ram_total();
    struct stat st;
    if (stat("/proc", &st) == 0) /* QNX: free memory */
        m->free = (uint64_t)st.st_size;
    if (m->total < m->free)
        m->total = m->free; /* never less than what is free: tools subtract */
    m->available = m->free;
}

/* The first threads of procnto are the idle threads, one per CPU: the time
 * they ran is the time that CPU had nothing to do, the rest is all shown as
 * user time (QNX does not split it system-wide). */
void lx_host_cpu(struct lx_hcpu *c)
{
    memset(c, 0, sizeof(*c));
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    c->ncpu = n > 0 ? (int)n : 1;
    uint64_t all = lx_host_uptime_ns() * (uint64_t)c->ncpu;
    int fd = open("/proc/1/as", O_RDONLY | O_CLOEXEC);
    for (int i = 1; fd >= 0 && i <= c->ncpu; i++) {
        procfs_status st;
        memset(&st, 0, sizeof(st));
        st.tid = (pthread_t)i;
        if (devctl(fd, DCMD_PROC_TIDSTATUS, &st, sizeof(st), NULL) == EOK && (int)st.tid == i)
            c->idle_ns += st.sutime;
    }
    if (fd >= 0)
        close(fd);
    if (!c->idle_ns || c->idle_ns > all) /* not told: idle */
        c->idle_ns = all;
    c->user_ns = all - c->idle_ns;
}

uint32_t lx_host_midr(int cpu)
{
    return cpu >= 0 && cpu < (int)_syspage_ptr->num_cpu ? SYSPAGE_ARRAY_IDX(cpuinfo, cpu)->cpu : 0;
}

void lx_host_loadavg(double l[3]) { l[0] = l[1] = l[2] = 0; }

/* Without procnto's list: what the runtime knows, the program and the main
 * thread's stack (which glibc's pthread_getattr_np looks for). */
static int known_maps(int (*fn)(void *ctx, const struct lx_hmap *m), void *ctx)
{
    struct lx_hmap m;
    memset(&m, 0, sizeof(m));
    m.start = lx_proc.exe_lo;
    m.end = lx_proc.exe_hi;
    m.prot = PROT_READ | PROT_EXEC;
    if ((size_t)snprintf(m.path, sizeof(m.path), "%s%s", lx_proc.root, lx_proc.exe) >= sizeof(m.path))
        m.path[0] = 0;
    if (m.end > m.start && fn(ctx, &m))
        return 0;
    memset(&m, 0, sizeof(m));
    m.start = lx_proc.stack_lo;
    m.end = lx_proc.stack_hi;
    m.prot = PROT_READ | PROT_WRITE;
    m.anon = 1;
    if (m.end > m.start && fn(ctx, &m))
        return 0;
    lx_filemap_each(fn, ctx); /* shared file mappings: shared futexes are keyed by them */
    return 0;
}

/* The address space from procnto: DCMD_PROC_MAPINFO lists the mappings
 * (flags carry MAP_* and PROT_*), DCMD_PROC_MAPDEBUG names the object
 * mapped at an address. */
int lx_host_map_each(int (*fn)(void *ctx, const struct lx_hmap *m), void *ctx, int paths)
{
    int fd = as_open(getpid());
    if (fd < 0) /* QNX shows its own address space only to root */
        return known_maps(fn, ctx);
    int num = 0;
    if (devctl(fd, DCMD_PROC_MAPINFO, NULL, 0, &num) != EOK || num <= 0) {
        close(fd);
        return -1;
    }
    num += 32; /* room for mappings made meanwhile */
    procfs_mapinfo *mi = malloc((size_t)num * sizeof(*mi));
    int got = 0;
    if (!mi || devctl(fd, DCMD_PROC_MAPINFO, mi, (int)((size_t)num * sizeof(*mi)), &got) != EOK) {
        free(mi);
        close(fd);
        return -1;
    }
    if (got > num)
        got = num;
    struct lx_hmap m;
    for (int i = 0; i < got; i++) {
        memset(&m, 0, sizeof(m));
        m.start = (uintptr_t)mi[i].vaddr;
        m.end = (uintptr_t)(mi[i].vaddr + mi[i].size);
        m.prot = (int)(mi[i].flags & (PROT_READ | PROT_WRITE | PROT_EXEC));
        m.shared = (mi[i].flags & MAP_TYPE) == MAP_SHARED;
        m.anon = (mi[i].flags & MAP_ANON) != 0;
        m.offset = (uint64_t)mi[i].offset;
        m.ino = (uint64_t)mi[i].ino;
        m.dev = (unsigned long)mi[i].dev;
        if (paths && !m.anon) {
            struct {
                procfs_debuginfo info;
                char buf[sizeof(m.path)];
            } d;
            memset(&d, 0, sizeof(d));
            d.info.vaddr = mi[i].vaddr;
            if (devctl(fd, DCMD_PROC_MAPDEBUG, &d, sizeof(d), NULL) == EOK)
                snprintf(m.path, sizeof(m.path), "%s", d.info.path);
        }
        if (fn(ctx, &m))
            break;
    }
    free(mi);
    close(fd);
    return 0;
}

#else /* Linux test host */

void lx_host_self_open(void) {}
int lx_host_self_view(void) { return 1; } /* the host's /proc/self/maps */
int lx_host_rss_self(uint64_t *rss)
{
    struct lx_hproc p;
    if (lx_host_proc(getpid(), &p) < 0)
        return -1;
    *rss = p.rss;
    return 0;
}

/* Read a small file into `buf`; returns the length or -1. */
static ssize_t slurp(const char *path, char *buf, size_t cap)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    size_t n = 0;
    ssize_t r;
    while (n < cap && (r = read(fd, buf + n, cap - n)) > 0)
        n += (size_t)r;
    close(fd);
    return (ssize_t)n;
}

int lx_host_proc(int pid, struct lx_hproc *p)
{
    char path[64], buf[1024];
    snprintf(path, sizeof(path), "/proc/%d/stat", pid);
    ssize_t n = slurp(path, buf, sizeof(buf) - 1);
    if (n <= 0)
        return -1;
    buf[n] = '\0';
    const char *s = strrchr(buf, ')'); /* comm may hold spaces */
    if (!s)
        return -1;
    memset(p, 0, sizeof(*p));
    p->pid = pid;
    unsigned long long ut, st, start, vsize;
    long rss, prio, nice, threads;
    if (sscanf(s + 2, "%c %d %d %d %*d %*d %*u %*u %*u %*u %*u %llu %llu %*d %*d %ld %ld %ld %*d %llu %llu %ld",
               &p->state, &p->ppid, &p->pgrp, &p->sid, &ut, &st, &prio, &nice, &threads, &start, &vsize,
               &rss) != 12)
        return -1;
    long hz = sysconf(_SC_CLK_TCK), page = lx_pagesize();
    p->utime_ns = ut * 1000000000ull / (unsigned long long)hz;
    p->stime_ns = st * 1000000000ull / (unsigned long long)hz;
    p->start_ns = start * 1000000000ull / (unsigned long long)hz;
    p->prio = (int)prio;
    p->nice = (int)nice;
    p->nthreads = (int)threads;
    p->vsize = vsize;
    p->rss = (uint64_t)rss * (uint64_t)page;
    struct stat sb;
    snprintf(path, sizeof(path), "/proc/%d", pid);
    if (stat(path, &sb) == 0) {
        p->uid = sb.st_uid;
        p->gid = sb.st_gid;
    }
    return 0;
}

ssize_t lx_host_cmdline(int pid, char *buf, size_t cap)
{
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/cmdline", pid);
    return slurp(path, buf, cap);
}

static uint64_t meminfo_kb(const char *text, const char *key)
{
    const char *p = strstr(text, key);
    return p ? strtoull(p + strlen(key), NULL, 10) * 1024 : 0;
}

void lx_host_mem(struct lx_hmem *m)
{
    char buf[4096];
    ssize_t n = slurp("/proc/meminfo", buf, sizeof(buf) - 1);
    buf[n > 0 ? n : 0] = '\0';
    m->total = meminfo_kb(buf, "MemTotal:");
    m->free = meminfo_kb(buf, "MemFree:");
    m->available = meminfo_kb(buf, "MemAvailable:");
    m->cached = meminfo_kb(buf, "Cached:");
    m->swap_total = meminfo_kb(buf, "SwapTotal:");
    m->swap_free = meminfo_kb(buf, "SwapFree:");
}

uint32_t lx_host_midr(int cpu) { (void)cpu; return 0x410fd083; } /* a Cortex-A72 */

void lx_host_cpu(struct lx_hcpu *c)
{
    memset(c, 0, sizeof(*c));
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    c->ncpu = n > 0 ? (int)n : 1;
    char buf[512];
    ssize_t r = slurp("/proc/stat", buf, sizeof(buf) - 1);
    unsigned long long u, ni, s, id;
    if (r > 0) {
        buf[r] = '\0';
        if (sscanf(buf, "cpu %llu %llu %llu %llu", &u, &ni, &s, &id) == 4) {
            unsigned long long tick = 1000000000ull / (unsigned long long)sysconf(_SC_CLK_TCK);
            c->user_ns = (u + ni) * tick;
            c->sys_ns = s * tick;
            c->idle_ns = id * tick;
        }
    }
}

void lx_host_loadavg(double l[3])
{
    char buf[128];
    ssize_t r = slurp("/proc/loadavg", buf, sizeof(buf) - 1);
    l[0] = l[1] = l[2] = 0;
    if (r > 0) {
        buf[r] = '\0';
        sscanf(buf, "%lf %lf %lf", &l[0], &l[1], &l[2]);
    }
}

int lx_host_map_each(int (*fn)(void *ctx, const struct lx_hmap *m), void *ctx, int paths)
{
    FILE *f = fopen("/proc/self/maps", "re");
    if (!f)
        return -1;
    char line[512];
    struct lx_hmap m;
    while (fgets(line, sizeof(line), f)) {
        unsigned long s, e, off, ino;
        char perms[8] = "", dev[16] = "";
        int pos = 0;
        if (sscanf(line, "%lx-%lx %7s %lx %15s %lu %n", &s, &e, perms, &off, dev, &ino, &pos) < 6)
            continue;
        memset(&m, 0, sizeof(m));
        m.start = s;
        m.end = e;
        m.prot = (perms[0] == 'r' ? PROT_READ : 0) | (perms[1] == 'w' ? PROT_WRITE : 0) |
                 (perms[2] == 'x' ? PROT_EXEC : 0);
        m.shared = perms[3] == 's';
        m.anon = ino == 0;
        m.offset = off;
        m.ino = ino;
        unsigned dmaj = 0, dmin = 0;
        if (sscanf(dev, "%x:%x", &dmaj, &dmin) == 2)
            m.dev = (unsigned long)dmaj << 8 | dmin;
        if (paths && pos) {
            snprintf(m.path, sizeof(m.path), "%s", line + pos);
            m.path[strcspn(m.path, "\n")] = '\0';
        }
        if (fn(ctx, &m))
            break;
    }
    fclose(f);
    return 0;
}

#endif
