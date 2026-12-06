/* The Linux /proc view, generated inside each process, and the little of
 * /sys that programs read (CPUs, network interfaces).
 *
 * QNX has its own /proc with a different layout, so guest paths below
 * /proc are answered here: files are generated when opened (into an
 * unlinked temporary file, so read, fstat and mmap simply work),
 * directories are listed through a descriptor object, and links are
 * answered by readlink. Host facts come from host_proc.c.
 *
 * A QSL process is a host process running qsl-exec; its Linux name,
 * command line and executable are taken from the qsl-exec command line
 * ("qsl-exec [options] [-a ARGV0] -- PROGRAM ARGS"), so ps shows the Linux
 * programs. Other host processes appear as they are.
 */
#define _GNU_SOURCE /* Linux host: pipe2, mkostemp, accept4 */
#include "netif.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define KERNEL_RELEASE LX_KERNEL_RELEASE
#define HZ 100

/* ---- output buffer ------------------------------------------------------ */

struct buf {
    char *p;
    size_t n, cap;
};

static void bput(struct buf *b, const char *s, size_t n)
{
    if (b->n + n + 1 > b->cap) {
        size_t cap = b->cap ? b->cap : 1024;
        while (cap < b->n + n + 1)
            cap *= 2;
        char *p = realloc(b->p, cap);
        if (!p)
            return;
        b->p = p;
        b->cap = cap;
    }
    memcpy(b->p + b->n, s, n);
    b->n += n;
    b->p[b->n] = '\0';
}

__attribute__((format(printf, 2, 3))) static void bprintf(struct buf *b, const char *fmt, ...)
{
    char tmp[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n > 0)
        bput(b, tmp, (size_t)n < sizeof(tmp) ? (size_t)n : sizeof(tmp) - 1);
}

/* ---- the Linux view of a process ----------------------------------------- */

struct pview {
    int pid;
    int self;
    struct lx_hproc hp;
    char comm[16];
    char exe[PATH_MAX];      /* guest path when known */
    char cmd[4096];          /* NUL-separated argv */
    size_t cmdlen;
    int arg;                 /* /sys: the CPU, or the interface's index */
};

static const char *base_name(const char *p)
{
    const char *s = strrchr(p, '/');
    return s ? s + 1 : p;
}

/* Turn a qsl-exec command line into the guest's; leave others alone. */
static void guest_cmdline(struct pview *v, const char *host, size_t len)
{
    const char *arg[256];
    int n = 0;
    for (size_t i = 0; i < len && n < 256; i += strlen(host + i) + 1)
        arg[n++] = host + i;
    /* qemu-user (the Linux test host) may come first, with the program
     * path and then the preserved argv[0]: take the last match. */
    int q = -1;
    for (int i = 0; i < n && i < 3; i++)
        if (strcmp(base_name(arg[i]), "qsl-exec") == 0 || strcmp(base_name(arg[i]), base_name(lx_proc.self)) == 0)
            q = i;
    int prog = -1;
    const char *argv0 = NULL, *comm = NULL;
    for (int i = q + 1; q >= 0 && i < n; i++) {
        if (strcmp(arg[i], "-a") == 0 && i + 1 < n)
            argv0 = arg[++i];
        else if (strcmp(arg[i], "-C") == 0 && i + 1 < n)
            comm = arg[++i]; /* the name execve was given (sys_proc.c) */
        else if (strlen(arg[i]) == 2 && arg[i][0] == '-' && strchr("ricmpTwE", arg[i][1]))
            i++; /* main.c's options with a value */
        else if (strcmp(arg[i], "--") == 0 || arg[i][0] != '-') {
            prog = arg[i][0] == '-' ? i + 1 : i;
            break;
        }
    }
    v->cmdlen = 0;
    if (prog < 0 || prog >= n) { /* not a QSL process */
        size_t m = len < sizeof(v->cmd) ? len : sizeof(v->cmd);
        memcpy(v->cmd, host, m);
        v->cmdlen = m;
        snprintf(v->exe, sizeof(v->exe), "%s", n ? arg[0] : "");
        snprintf(v->comm, sizeof(v->comm), "%s", n ? base_name(arg[0]) : "?");
        return;
    }
    snprintf(v->exe, sizeof(v->exe), "%s", arg[prog]);
    snprintf(v->comm, sizeof(v->comm), "%s", comm ? comm : base_name(arg[prog]));
    for (int i = prog; i < n; i++) {
        const char *s = i == prog && argv0 ? argv0 : arg[i];
        size_t m = strlen(s) + 1;
        if (v->cmdlen + m > sizeof(v->cmd))
            break;
        memcpy(v->cmd + v->cmdlen, s, m);
        v->cmdlen += m;
    }
}

static int pview_load(struct pview *v, int pid)
{
    memset(v, 0, sizeof(*v));
    if (lx_host_proc(pid, &v->hp) < 0)
        return -1;
    v->self = pid == getpid();
    /* The guest's ids from here on (pid.c). */
    v->pid = (int)lx_pid_out(pid);
    v->hp.ppid = (int)lx_pid_out(v->hp.ppid);
    v->hp.pgrp = (int)lx_pid_out(v->hp.pgrp);
    v->hp.sid = (int)lx_pid_out(v->hp.sid);
    char host[4096];
    ssize_t n = lx_host_cmdline(pid, host, sizeof(host));
    guest_cmdline(v, host, n > 0 ? (size_t)n : 0);
    if (v->self) {
        snprintf(v->exe, sizeof(v->exe), "%s", lx_proc.exe);
        lx_proc_comm(v->comm); /* PR_SET_NAME shows here */
    }
    return 0;
}

/* ---- generated files ---------------------------------------------------- */

typedef void gen_fn(struct buf *b, const struct pview *v);

static unsigned long long ticks(uint64_t ns) { return (unsigned long long)(ns / (1000000000u / HZ)); }

static void gen_stat_pid(struct buf *b, const struct pview *v)
{
    long page = lx_pagesize();
    bprintf(b, "%d (%s) %c %d %d %d 0 -1 4194304 0 0 0 0 %llu %llu 0 0 %d %d %d 0 %llu %llu %llu "
               "18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n",
            v->pid, v->comm, v->hp.state, v->hp.ppid, v->hp.pgrp, v->hp.sid,
            ticks(v->hp.utime_ns), ticks(v->hp.stime_ns), v->hp.prio, v->hp.nice,
            v->hp.nthreads ? v->hp.nthreads : 1, ticks(v->hp.start_ns),
            (unsigned long long)v->hp.vsize, (unsigned long long)(v->hp.rss / (uint64_t)page));
}

static void gen_status(struct buf *b, const struct pview *v)
{
    static const char *names[] = {"R (running)", "S (sleeping)", "D (disk sleep)", "T (stopped)",
                                  "Z (zombie)"};
    const char *st = names[1];
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++)
        if (names[i][0] == v->hp.state)
            st = names[i];
    uint32_t uid = lx_uid_to_guest(v->hp.uid), gid = lx_gid_to_guest(v->hp.gid);
    if (v->self && lx_proc.ident.view) {
        uid = lx_proc.ident.euid;
        gid = lx_proc.ident.egid;
    }
    bprintf(b, "Name:\t%s\nUmask:\t0022\nState:\t%s\nTgid:\t%d\nNgid:\t0\nPid:\t%d\nPPid:\t%d\n"
               "TracerPid:\t0\nUid:\t%u\t%u\t%u\t%u\nGid:\t%u\t%u\t%u\t%u\nFDSize:\t256\nGroups:\t\n",
            v->comm, st, v->pid, v->pid, v->hp.ppid, uid, uid, uid, uid, gid, gid, gid, gid);
    unsigned long long lck = v->self ? (unsigned long long)lx_mm_locked_bytes(v->hp.vsize) / 1024 : 0;
    bprintf(b, "VmPeak:\t%8llu kB\nVmSize:\t%8llu kB\nVmLck:\t%8llu kB\nVmPin:\t       0 kB\n"
               "VmHWM:\t%8llu kB\nVmRSS:\t%8llu kB\nVmSwap:\t       0 kB\n",
            (unsigned long long)v->hp.vsize / 1024, (unsigned long long)v->hp.vsize / 1024, lck,
            (unsigned long long)v->hp.rss / 1024, (unsigned long long)v->hp.rss / 1024);
    bprintf(b, "Threads:\t%d\n"
               "SigQ:\t0/0\nSigPnd:\t0000000000000000\nShdPnd:\t0000000000000000\n"
               "SigBlk:\t%016llx\nSigIgn:\t0000000000000000\nSigCgt:\t0000000000000000\n"
               "CapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\n"
               "NoNewPrivs:\t%d\nSeccomp:\t%d\nSeccomp_filters:\t%d\n"
               "voluntary_ctxt_switches:\t0\nnonvoluntary_ctxt_switches:\t0\n",
            v->hp.nthreads ? v->hp.nthreads : 1, v->self ? (unsigned long long)lx_thread_self()->sigmask : 0ull,
            v->self ? lx_no_new_privs() : 0, v->self ? lx_seccomp_mode() : 0, v->self ? lx_seccomp_filters() : 0);
}

static void gen_statm(struct buf *b, const struct pview *v)
{
    unsigned long long page = (unsigned long long)lx_pagesize();
    bprintf(b, "%llu %llu 0 0 0 0 0\n", (unsigned long long)v->hp.vsize / page,
            (unsigned long long)v->hp.rss / page);
}

static void gen_cmdline(struct buf *b, const struct pview *v) { bput(b, v->cmd, v->cmdlen); }
static void gen_comm(struct buf *b, const struct pview *v) { bprintf(b, "%s\n", v->comm); }
static void gen_empty(struct buf *b, const struct pview *v) { (void)b; (void)v; }
static void gen_zero(struct buf *b, const struct pview *v) { (void)v; bput(b, "0\n", 2); }
static void gen_cgroup(struct buf *b, const struct pview *v) { (void)v; bput(b, "0::/\n", 5); }

/* /proc/self/maps: the host's mappings with the guest's protections (memory
 * not yet committed is PROT_NONE on the host: lazy.c), neighbours that then
 * look alike joined, and the names Linux gives. */
struct maps {
    struct buf *b;
    struct lx_hmap last;
    int last_locked;
    int smaps;              /* 1: /proc/self/smaps, each with its sizes; 2: smaps_rollup */
    uint64_t sum[4];        /* size, rss, anonymous, locked */
};

/* Bytes of [lo, hi) the program has touched: lazy.c's memory once given,
 * all else (QNX pages nothing out, and maps files whole). */
static uint64_t resident(uintptr_t lo, uintptr_t hi)
{
    uint64_t n = 0;
    for (uintptr_t at = lo; at < hi;) {
        int untouched, prot;
        size_t k = lx_lazy_span(at, hi - at, &untouched, &prot);
        if (!untouched)
            n += k;
        at += k;
    }
    return n;
}

static void put_sizes(struct maps *c, const struct lx_hmap *m)
{
    uint64_t size = m->end - m->start, rss = m->prot == PROT_NONE ? 0 : resident(m->start, m->end);
    uint64_t anon = m->anon && !m->shared ? rss : 0, lck = lx_mm_locked_in(m->start, m->end);
    c->sum[0] += size, c->sum[1] += rss, c->sum[2] += anon, c->sum[3] += lck;
    if (c->smaps != 1)
        return;
    struct buf *b = c->b;
    unsigned long long kr = rss / 1024, ka = anon / 1024;
    bprintf(b, "Size:           %8llu kB\nKernelPageSize:        4 kB\nMMUPageSize:           4 kB\n"
               "Rss:            %8llu kB\nPss:            %8llu kB\nPss_Dirty:      %8llu kB\n",
            (unsigned long long)size / 1024, kr, kr, ka);
    bprintf(b, "Shared_Clean:   %8llu kB\nShared_Dirty:          0 kB\nPrivate_Clean:  %8llu kB\n"
               "Private_Dirty:  %8llu kB\nReferenced:     %8llu kB\nAnonymous:      %8llu kB\n",
            m->shared ? kr : 0ULL, !m->shared && !anon ? kr : 0ULL, ka, kr, ka);
    bprintf(b, "KSM:                   0 kB\nLazyFree:              0 kB\nAnonHugePages:         0 kB\n"
               "ShmemPmdMapped:        0 kB\nFilePmdMapped:         0 kB\nShared_Hugetlb:        0 kB\n"
               "Private_Hugetlb:       0 kB\nSwap:                  0 kB\nSwapPss:               0 kB\n"
               "Locked:         %8llu kB\nTHPeligible:    0\nVmFlags:%s%s%s%s mr mw me%s%s%s\n",
            (unsigned long long)lck / 1024, (m->prot & PROT_READ) ? " rd" : "", (m->prot & PROT_WRITE) ? " wr" : "",
            (m->prot & PROT_EXEC) ? " ex" : "", m->shared ? " sh" : "", m->shared ? " ms" : "", lck ? " lo" : "",
            m->anon && !m->shared ? " ac" : "");
}

static void put_map(struct maps *c, const struct lx_hmap *m)
{
    struct buf *b = c->b;
    if (c->smaps == 2) {
        put_sizes(c, m);
        return;
    }
    const char *path = m->path; /* files in the guest root by their guest names */
    if (lx_proc.root_len && strncmp(path, lx_proc.root, lx_proc.root_len) == 0 && path[lx_proc.root_len] == '/')
        path += lx_proc.root_len;
    if (m->anon && m->start >= lx_proc.exe_lo && m->end <= lx_proc.exe_hi)
        path = lx_proc.exe;
    else if (m->anon && m->start >= lx_proc.brk_start && m->end <= lx_proc.brk_mapped)
        path = "[heap]";
    else if (m->anon && m->start >= lx_proc.stack_lo && m->end <= lx_proc.stack_hi)
        path = "[stack]";
    bprintf(b, "%08lx-%08lx %c%c%c%c %08llx %02lx:%02lx %llu%s%s\n", (unsigned long)m->start,
            (unsigned long)m->end, (m->prot & PROT_READ) ? 'r' : '-', (m->prot & PROT_WRITE) ? 'w' : '-',
            (m->prot & PROT_EXEC) ? 'x' : '-', m->shared ? 's' : 'p', (unsigned long long)m->offset,
            (m->dev >> 8) & 0xff, m->dev & 0xff, (unsigned long long)m->ino,
            path[0] ? "                    " : "", path);
    if (c->smaps)
        put_sizes(c, m);
}

static void add_run(struct maps *c, const struct lx_hmap *m, int locked)
{
    struct lx_hmap *l = &c->last;
    if (l->end == m->start && l->end && l->anon && m->anon && l->prot == m->prot && l->shared == m->shared &&
        c->last_locked == locked && m->start != lx_proc.stack_lo && m->start != lx_proc.brk_start) {
        l->end = m->end;
        return;
    }
    if (l->end)
        put_map(c, l);
    *l = *m;
    c->last_locked = locked;
}

/* A mapping, in pieces where it is locked and where not, as Linux keeps
 * them apart. */
static void add_map(struct maps *c, const struct lx_hmap *m)
{
    for (struct lx_hmap part = *m; part.start < m->end; part.start = part.end) {
        int locked;
        part.end = lx_mm_lock_run(part.start, m->end, &locked);
        if (part.start != m->start && !m->anon)
            part.offset = m->offset + (part.start - m->start);
        add_run(c, &part, locked);
    }
}

static int one_map(void *ctx, const struct lx_hmap *m)
{
    if (!m->anon || m->shared || m->prot) {
        add_map(ctx, m);
        return 0;
    }
    for (struct lx_hmap part = *m; part.start < m->end; part.start = part.end) {
        int untouched, prot;
        part.end = part.start + lx_lazy_span(part.start, m->end - part.start, &untouched, &prot);
        part.prot = untouched ? prot : PROT_NONE;
        add_map(ctx, &part);
    }
    return 0;
}

static void maps_of(struct buf *b, const struct pview *v, int smaps)
{
    if (!v->self)
        return;
    struct maps c = {.b = b, .smaps = smaps};
    lx_host_map_each(one_map, &c, 1);
    if (c.last.end)
        put_map(&c, &c.last);
    if (smaps != 2)
        return;
    unsigned long long r = c.sum[1] / 1024, a = c.sum[2] / 1024, l = c.sum[3] / 1024;
    bprintf(b, "00400000-ffffffffff601000 ---p 00000000 00:00 0                          [rollup]\n"
               "Rss:            %8llu kB\nPss:            %8llu kB\nPss_Dirty:      %8llu kB\n"
               "Pss_Anon:       %8llu kB\nPss_File:       %8llu kB\nPss_Shmem:             0 kB\n"
               "Shared_Clean:          0 kB\nShared_Dirty:          0 kB\nPrivate_Clean:  %8llu kB\n"
               "Private_Dirty:  %8llu kB\nReferenced:     %8llu kB\nAnonymous:      %8llu kB\n"
               "KSM:                   0 kB\nLazyFree:              0 kB\nAnonHugePages:         0 kB\n"
               "ShmemPmdMapped:        0 kB\nFilePmdMapped:         0 kB\nShared_Hugetlb:        0 kB\n"
               "Private_Hugetlb:       0 kB\nSwap:                  0 kB\nSwapPss:               0 kB\n"
               "Locked:         %8llu kB\n",
            r, r, a, a, r - a, r - a, a, r, a, l);
}

static void gen_maps(struct buf *b, const struct pview *v) { maps_of(b, v, 0); }
static void gen_smaps(struct buf *b, const struct pview *v) { maps_of(b, v, 1); }
static void gen_smaps_rollup(struct buf *b, const struct pview *v) { maps_of(b, v, 2); }

/* The built-in mounts, then the guest's own (path.c, mount.c). */
static void gen_mounts(struct buf *b, const struct pview *v)
{
    (void)v;
    bprintf(b, "/ / ext4 rw,relatime 0 0\nproc /proc proc rw,nosuid,nodev,noexec 0 0\n"
               "devfs /dev devtmpfs rw,nosuid 0 0\nqnx /mnt/qnx qnx6 rw 0 0\nsysfs /sys sysfs ro,nosuid 0 0\n");
    for (int i = 0; i < lx_mount_count(); i++) {
        const struct lx_mount *m = lx_mount_get(i);
        bprintf(b, "%s %s %s %s 0 0\n", m->source[0] ? m->source : "none", m->guest, m->fstype[0] ? m->fstype : "none",
                m->ro ? "ro" : "rw");
    }
}

static void gen_mountinfo(struct buf *b, const struct pview *v)
{
    (void)v;
    bprintf(b, "1 0 0:1 / / rw,relatime - ext4 qsl rw\n2 1 0:2 / /proc rw,nosuid - proc proc rw\n"
               "3 1 0:3 / /dev rw,nosuid - devtmpfs devfs rw\n4 1 0:4 / /mnt/qnx rw - qnx6 qnx rw\n"
               "5 1 0:5 / /sys ro,nosuid - sysfs sysfs ro\n");
    for (int i = 0; i < lx_mount_count(); i++) {
        const struct lx_mount *m = lx_mount_get(i);
        bprintf(b, "%d 1 0:%d %s %s %s - %s %s %s\n", 6 + i, 6 + i, m->kind == LX_MNT_HOST && m->source[0] == '/' ? m->source : "/",
                m->guest, m->ro ? "ro" : "rw", m->fstype[0] ? m->fstype : "none", m->source[0] ? m->source : "none",
                m->ro ? "ro" : "rw");
    }
}

/* User namespace maps (sys_proc.c). */
static void gen_uid_map(struct buf *b, const struct pview *v)
{
    char s[64];
    lx_userns_show(0, s, sizeof(s));
    bprintf(b, "%s", v->self ? s : "         0          0 4294967295\n");
}
static void gen_gid_map(struct buf *b, const struct pview *v)
{
    char s[64];
    lx_userns_show(1, s, sizeof(s));
    bprintf(b, "%s", v->self ? s : "         0          0 4294967295\n");
}
static void gen_setgroups(struct buf *b, const struct pview *v)
{
    char s[16];
    lx_userns_show(2, s, sizeof(s));
    bprintf(b, "%s", v->self ? s : "allow\n");
}
static long set_uid_map(const char *t) { return lx_userns_map(0, t); }
static long set_gid_map(const char *t) { return lx_userns_map(1, t); }

static void gen_meminfo(struct buf *b, const struct pview *v)
{
    (void)v;
    struct lx_hmem m;
    lx_host_mem(&m);
    unsigned long long k = 1024;
    bprintf(b, "MemTotal:       %8llu kB\nMemFree:        %8llu kB\nMemAvailable:   %8llu kB\n"
               "Buffers:        %8llu kB\nCached:         %8llu kB\nSwapCached:     %8llu kB\n"
               "SwapTotal:      %8llu kB\nSwapFree:       %8llu kB\nShmem:          %8llu kB\n"
               "SReclaimable:   %8llu kB\n",
            (unsigned long long)m.total / k, (unsigned long long)m.free / k,
            (unsigned long long)(m.available ? m.available : m.free) / k, 0ull,
            (unsigned long long)m.cached / k, 0ull, (unsigned long long)m.swap_total / k,
            (unsigned long long)m.swap_free / k, 0ull, 0ull);
}

static void gen_cpuinfo(struct buf *b, const struct pview *v)
{
    (void)v;
    struct lx_hcpu c;
    lx_host_cpu(&c);
    for (int i = 0; i < c.ncpu; i++) {
#if defined(__aarch64__)
        static const struct { int bit; const char *name; } caps[] = {
            {0, "fp"}, {1, "asimd"}, {3, "aes"}, {4, "pmull"}, {5, "sha1"}, {6, "sha2"}, {7, "crc32"},
            {8, "atomics"}, {17, "sha3"}, {21, "sha512"},
        };
        uintptr_t have = lx_hwcap();
        uint32_t midr = lx_host_midr(i);
        bprintf(b, "processor\t: %d\nBogoMIPS\t: 100.00\nFeatures\t:", i);
        for (size_t k = 0; k < sizeof(caps) / sizeof(caps[0]); k++)
            if (have & (1ul << caps[k].bit))
                bprintf(b, " %s", caps[k].name);
        bprintf(b, "\nCPU implementer\t: 0x%02x\nCPU architecture: 8\nCPU variant\t: 0x%x\n"
                   "CPU part\t: 0x%03x\nCPU revision\t: %u\n\n",
                midr >> 24, (midr >> 20) & 15, (midr >> 4) & 0xfff, midr & 15);
#else
        bprintf(b, "processor\t: %d\nvendor_id\t: QNX\nmodel name\t: x86_64 (QNX OS)\nflags\t\t: fpu sse sse2\n\n", i);
#endif
    }
}

static void gen_stat(struct buf *b, const struct pview *v)
{
    (void)v;
    struct lx_hcpu c;
    lx_host_cpu(&c);
    bprintf(b, "cpu  %llu 0 %llu %llu 0 0 0 0 0 0\n", ticks(c.user_ns), ticks(c.sys_ns), ticks(c.idle_ns));
    for (int i = 0; i < c.ncpu; i++)
        bprintf(b, "cpu%d %llu 0 %llu %llu 0 0 0 0 0 0\n", i, ticks(c.user_ns / (uint64_t)c.ncpu),
                ticks(c.sys_ns / (uint64_t)c.ncpu), ticks(c.idle_ns / (uint64_t)c.ncpu));
    struct timespec now;
    clock_gettime(CLOCK_REALTIME, &now);
    int pids[4096];
    bprintf(b, "intr 0\nctxt 0\nbtime %llu\nprocesses %d\nprocs_running 1\nprocs_blocked 0\n",
            (unsigned long long)now.tv_sec - lx_host_uptime_ns() / 1000000000u, lx_host_pids(pids, 4096));
}

static void gen_uptime(struct buf *b, const struct pview *v)
{
    (void)v;
    struct lx_hcpu c;
    lx_host_cpu(&c);
    bprintf(b, "%.2f %.2f\n", ((double)lx_host_uptime_ns() + (double)lx_timens_boot_ns()) / 1e9, (double)c.idle_ns / 1e9);
}

static void gen_loadavg(struct buf *b, const struct pview *v)
{
    (void)v;
    double l[3];
    lx_host_loadavg(l);
    int pids[4096];
    bprintf(b, "%.2f %.2f %.2f 1/%d %d\n", l[0], l[1], l[2], lx_host_pids(pids, 4096), lx_getpid());
}

static void gen_version(struct buf *b, const struct pview *v)
{
    (void)v;
    bprintf(b, "Linux version " KERNEL_RELEASE " (qsl) #1 SMP QSL on QNX OS 8.0\n");
}

static void gen_filesystems(struct buf *b, const struct pview *v)
{
    (void)v;
    bprintf(b, "nodev\tsysfs\nnodev\ttmpfs\nnodev\tproc\nnodev\tdevtmpfs\nnodev\tdevpts\nnodev\tramfs\n"
               "nodev\tmqueue\n\text4\n\tqnx6\n");
}

static void gen_pipe_max(struct buf *b, const struct pview *v) { (void)v; bprintf(b, "%d\n", lx_pipe_max); }
/* File leases (F_SETLEASE): carried out (busy.c). */
static void gen_leases(struct buf *b, const struct pview *v) { (void)v; bprintf(b, "1\n"); }
/* inotify's limits: Linux's defaults (QNX's fsevmgr has its own, unseen). */
static void gen_ino_events(struct buf *b, const struct pview *v) { (void)v; bprintf(b, "16384\n"); }
static void gen_ino_instances(struct buf *b, const struct pview *v) { (void)v; bprintf(b, "128\n"); }
static void gen_ino_watches(struct buf *b, const struct pview *v) { (void)v; bprintf(b, "8192\n"); }
/* Linux's message queue limits (sys_mq.c applies the defaults). */
static void gen_mq_queues(struct buf *b, const struct pview *v) { (void)v; bprintf(b, "%d\n", lx_mq_queues_max()); }
static void gen_mq_msg_max(struct buf *b, const struct pview *v) { (void)v; bprintf(b, "10\n"); }
static void gen_mq_size_max(struct buf *b, const struct pview *v) { (void)v; bprintf(b, "8192\n"); }
static void gen_mq_msg_def(struct buf *b, const struct pview *v) { (void)v; bprintf(b, "10\n"); }
static void gen_mq_size_def(struct buf *b, const struct pview *v) { (void)v; bprintf(b, "8192\n"); }
static void gen_kcmdline(struct buf *b, const struct pview *v) { (void)v; bprintf(b, "qsl\n"); }

/* System V IPC: its limits (sys_ipc.c keeps them) and its objects. */
static void gen_ipc_limit(struct buf *b, const char *name)
{
    char s[64];
    if (lx_sysv_tunable(name, NULL, s, sizeof(s)) == 0)
        bprintf(b, "%s", s);
}
/* Each limit: its file, and a setter that keeps a root's write. */
#define IPC_LIMIT(n)                                                                    \
    static void gen_##n(struct buf *b, const struct pview *v) { (void)v; gen_ipc_limit(b, #n); } \
    static long set_##n(const char *t) { return lx_sysv_tunable(#n, t, NULL, 0); }
IPC_LIMIT(shmmax)
IPC_LIMIT(shmall)
IPC_LIMIT(shmmni)
IPC_LIMIT(sem)
IPC_LIMIT(msgmax)
IPC_LIMIT(msgmnb)
IPC_LIMIT(msgmni)
#undef IPC_LIMIT

static void gen_sysvipc(struct buf *b, int which)
{
    size_t cap = 64 * 1024;
    char *s = malloc(cap);
    if (!s)
        return;
    bput(b, s, lx_sysv_proc(which, s, cap));
    free(s);
}
static void gen_sysv_shm(struct buf *b, const struct pview *v) { (void)v; gen_sysvipc(b, 1); }
static void gen_sysv_sem(struct buf *b, const struct pview *v) { (void)v; gen_sysvipc(b, 2); }
static void gen_sysv_msg(struct buf *b, const struct pview *v) { (void)v; gen_sysvipc(b, 3); }

/* /proc/config.gz: the configuration of the kernel QSL stands in for, so
 * programs and test suites that check for a feature there (LTP does)
 * see what QSL really provides: "=y" for what it carries out, "is not
 * set" for the rest of what they commonly ask about. Gzip with stored
 * (uncompressed) deflate blocks, which zcat reads like any other. */
static const char *const kconfig_y[] = {
    "64BIT", "MMU", "SMP", "MULTIUSER", "FUTEX", "EPOLL", "SIGNALFD", "TIMERFD", "EVENTFD",
    "INOTIFY_USER", "MEMFD_CREATE", "PROC_FS", "UNIX", "INET", "IPV6", "NET", "POSIX_TIMERS",
    "HIGH_RES_TIMERS", "FILE_LOCKING", "SHMEM", "TTY", "UNIX98_PTYS", "BINFMT_ELF",
    "BINFMT_SCRIPT", "PROC_SYSCTL", "PREEMPT_NONE", "POSIX_MQUEUE", "SYSVIPC",
    "AIO", "IO_URING", "SECCOMP", "SECCOMP_FILTER", "CROSS_MEMORY_ATTACH",
    "FHANDLE", "TMPFS", "TIME_NS",
};
static const char *const kconfig_n[] = {
    "BPF_SYSCALL", "USER_NS", "PID_NS", "NET_NS", "UTS_NS", "IPC_NS", "CGROUPS", "MODULES",
    "KEYS", "FANOTIFY", "DNOTIFY", "USERFAULTFD", "SWAP", "QUOTA", "QFMT_V2",
    "BSD_PROCESS_ACCT", "CHECKPOINT_RESTORE", "BLK_DEV_LOOP", "BLK_DEV_RAM",
    "MANDATORY_FILE_LOCKING", "FS_VERITY", "TLS", "MEMORY_FAILURE", "HUGETLBFS", "KASAN", "KCSAN",
    "UBSAN", "PROVE_LOCKING", "LATENCYTOP", "TRACING", "FTRACE", "KPROBES", "PERF_EVENTS",
    "LANDLOCK", "SECURITY_LANDLOCK", "CRYPTO_USER_API",
};

static uint32_t crc32_update(uint32_t c, const unsigned char *p, size_t n)
{
    c = ~c;
    while (n--) {
        c ^= *p++;
        for (int k = 0; k < 8; k++)
            c = (c >> 1) ^ (0xedb88320u & (0u - (c & 1)));
    }
    return ~c;
}

static void gen_config_gz(struct buf *b, const struct pview *v)
{
    (void)v;
    struct buf t = {0};
    bprintf(&t, "#\n# Linux/" LX_ARCH_NAME " " KERNEL_RELEASE " Kernel Configuration\n"
                "# as provided by QSL, the QNX Subsystem for Linux\n#\n");
    for (size_t i = 0; i < sizeof(kconfig_y) / sizeof(kconfig_y[0]); i++)
        bprintf(&t, "CONFIG_%s=y\n", kconfig_y[i]);
    for (size_t i = 0; i < sizeof(kconfig_n) / sizeof(kconfig_n[0]); i++)
        bprintf(&t, "# CONFIG_%s is not set\n", kconfig_n[i]);
    static const unsigned char head[10] = {0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3};
    bput(b, (const char *)head, sizeof(head));
    size_t off = 0;
    do {
        size_t n = t.n - off > 65535 ? 65535 : t.n - off;
        unsigned char h[5] = {off + n == t.n, (unsigned char)n, (unsigned char)(n >> 8),
                              (unsigned char)~n, (unsigned char)(~n >> 8)};
        bput(b, (const char *)h, 5);
        bput(b, t.p + off, n);
        off += n;
    } while (off < t.n);
    uint32_t crc = crc32_update(0, (const unsigned char *)t.p, t.n), len = (uint32_t)t.n;
    unsigned char tail[8] = {(unsigned char)crc, (unsigned char)(crc >> 8), (unsigned char)(crc >> 16),
                             (unsigned char)(crc >> 24), (unsigned char)len, (unsigned char)(len >> 8),
                             (unsigned char)(len >> 16), (unsigned char)(len >> 24)};
    bput(b, (const char *)tail, 8);
    free(t.p);
}

static void gen_osrelease(struct buf *b, const struct pview *v) { (void)v; bprintf(b, KERNEL_RELEASE "\n"); }
static void gen_ostype(struct buf *b, const struct pview *v) { (void)v; bprintf(b, "Linux\n"); }
/* QNX's process ids go far past Linux's: the width ps reserves follows. */
static void gen_pid_max(struct buf *b, const struct pview *v) { (void)v; bprintf(b, "1073741824\n"); }
static void gen_somaxconn(struct buf *b, const struct pview *v) { (void)v; bprintf(b, "4096\n"); }
static void gen_file_max(struct buf *b, const struct pview *v) { (void)v; bprintf(b, "1048576\n"); }
static void gen_cap_last(struct buf *b, const struct pview *v) { (void)v; bprintf(b, "40\n"); }
static void gen_ngroups(struct buf *b, const struct pview *v) { (void)v; bprintf(b, "65536\n"); }
/* Linux's default: memory pages / 32 (a thread's 16K stack in 1/8 of it). */
static void gen_threads_max(struct buf *b, const struct pview *v)
{
    (void)v;
    long pages = sysconf(_SC_PHYS_PAGES), page = lx_pagesize();
    long n = pages > 0 && page > 0 ? pages / (8 * 16384 / page) : 16384;
    bprintf(b, "%ld\n", n < 20 ? 20 : n > 0x3fffffff ? 0x3fffffff : n);
}

static void gen_net(struct buf *b, int which)
{
    char *t = malloc(32768);
    if (t)
        bput(b, t, lx_netif_proc(which, t, 32768));
    free(t);
}
static void gen_net_dev(struct buf *b, const struct pview *v) { (void)v; gen_net(b, LX_PROC_NET_DEV); }
static void gen_net_route(struct buf *b, const struct pview *v) { (void)v; gen_net(b, LX_PROC_NET_ROUTE); }
static void gen_net_inet6(struct buf *b, const struct pview *v) { (void)v; gen_net(b, LX_PROC_NET_IF_INET6); }

/* The socket tables: QNX's connections are not listed, only the headings
 * programs expect to find. */
static void gen_net_inet(struct buf *b, const struct pview *v)
{
    (void)v;
    bprintf(b, "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n");
}
static void gen_net_unix(struct buf *b, const struct pview *v)
{
    (void)v;
    bprintf(b, "Num       RefCount Protocol Flags    Type St Inode Path\n");
}
static void gen_net_arp(struct buf *b, const struct pview *v)
{
    (void)v;
    bprintf(b, "IP address       HW type     Flags       HW address            Mask     Device\n");
}

/* What uname says: the names sethostname and setdomainname gave, and the
 * version string. */
static void gen_uts(struct buf *b, int which)
{
    struct lx_utsname u;
    long a[6] = {(long)&u, 0, 0, 0, 0, 0};
    if (lx_sys_uname(a) != 0)
        return;
    bprintf(b, "%s\n", which == 0 ? u.nodename : which == 1 ? u.domainname : u.version);
}
static void gen_hostname(struct buf *b, const struct pview *v) { (void)v; gen_uts(b, 0); }
static void gen_domainname(struct buf *b, const struct pview *v) { (void)v; gen_uts(b, 1); }
static void gen_kversion(struct buf *b, const struct pview *v) { (void)v; gen_uts(b, 2); }
static void gen_printk(struct buf *b, const struct pview *v) { (void)v; bprintf(b, "4\t4\t1\t7\n"); }
static void gen_core_pattern(struct buf *b, const struct pview *v) { (void)v; bprintf(b, "core\n"); }
static void gen_pipe_soft(struct buf *b, const struct pview *v) { (void)v; bprintf(b, "16384\n"); }
static void gen_lease_break(struct buf *b, const struct pview *v) { (void)v; bprintf(b, "%d\n", lx_lease_break_time()); }
static void gen_map_count(struct buf *b, const struct pview *v) { (void)v; bprintf(b, "65530\n"); }
/* The pool is full, as on Linux since 5.18 (and RNDGETENTCNT says the same). */
static void gen_entropy(struct buf *b, const struct pview *v) { (void)v; bprintf(b, "256\n"); }

static void gen_uuid(struct buf *b, const struct pview *v)
{
    (void)v;
    unsigned char r[16];
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0 || read(fd, r, sizeof(r)) != (ssize_t)sizeof(r))
        memset(r, 0x5a, sizeof(r));
    if (fd >= 0)
        close(fd);
    r[6] = (unsigned char)((r[6] & 0x0f) | 0x40);
    r[8] = (unsigned char)((r[8] & 0x3f) | 0x80);
    bprintf(b, "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x\n", r[0], r[1],
            r[2], r[3], r[4], r[5], r[6], r[7], r[8], r[9], r[10], r[11], r[12], r[13], r[14], r[15]);
}

/* The same until the system restarts (service managers and journals tell
 * boots apart by it). QNX: a random one kept in a memory object, which goes
 * with the boot; the Linux test host: its own. */
static void gen_boot_id(struct buf *b, const struct pview *v)
{
    char id[40] = "";
#if LX_HOST_QNX
    for (int tries = 0; tries < 100 && strlen(id) != 36; tries++) {
        int fd = shm_open("/qsl-boot-id", O_RDWR | O_CREAT | O_EXCL, 0444);
        if (fd >= 0) { /* the first: make it */
            struct buf t = {0};
            gen_uuid(&t, v);
            if (t.p && t.n >= 36) {
                memcpy(id, t.p, 36);
                id[36] = 0;
                if (write(fd, id, 36) != 36)
                    id[0] = 0;
            }
            free(t.p);
            close(fd);
            break;
        }
        if ((fd = shm_open("/qsl-boot-id", O_RDONLY, 0)) >= 0) {
            ssize_t n = pread(fd, id, 36, 0);
            id[n > 0 ? n : 0] = 0;
            close(fd);
        }
        if (strlen(id) != 36) {
            struct timespec d = {0, 1000000};
            nanosleep(&d, NULL);
        }
    }
#else
    int fd = open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t n = read(fd, id, 36);
        id[n > 0 ? n : 0] = 0;
        close(fd);
    }
#endif
    if (strlen(id) == 36)
        bprintf(b, "%s\n", id);
    else
        gen_uuid(b, v);
}

/* ---- links -------------------------------------------------------------- */

typedef int link_fn(char *out, size_t cap, const struct pview *v);

static int link_exe(char *out, size_t cap, const struct pview *v) { return snprintf(out, cap, "%s", v->exe); }

/* /proc/PID/ns: the time namespaces (sys_misc.c), which a program can
 * join, and the other kinds' ids (entry arg: LX_NS_*), which tell it
 * whether two processes share one. Another process's are shown as the
 * initial ones (a child that shares this one's new namespace too). */
static const char *const ns_names[LX_NS_KINDS] = {"cgroup", "ipc", "mnt", "net", "pid", "user", "uts"};

static int link_ns(char *out, size_t cap, const struct pview *v)
{
    int k = v->arg;
    uint64_t id = v->self ? lx_ns_id(k) : lx_ns_init_id(k);
    return snprintf(out, cap, "%s:[%llu]", ns_names[k], (unsigned long long)id);
}

static int link_ns_time(char *out, size_t cap, const struct pview *v)
{
    struct lx_timens cur = {4026531834ull, 0, 0};
    if (v->self)
        lx_timens_get(&cur, NULL);
    return snprintf(out, cap, "time:[%llu]", (unsigned long long)cur.id);
}

static int link_ns_time_kids(char *out, size_t cap, const struct pview *v)
{
    struct lx_timens kids = {4026531834ull, 0, 0};
    if (v->self)
        lx_timens_get(NULL, &kids);
    return snprintf(out, cap, "time:[%llu]", (unsigned long long)kids.id);
}

static void gen_timens_offsets(struct buf *b, const struct pview *v)
{
    struct lx_timens kids = {0, 0, 0};
    if (v && v->self)
        lx_timens_get(NULL, &kids);
    bprintf(b, "monotonic %lld %lld\nboottime %lld %lld\n", (long long)(kids.mono_ns / 1000000000),
            (long long)(kids.mono_ns % 1000000000), (long long)(kids.boot_ns / 1000000000),
            (long long)(kids.boot_ns % 1000000000));
}
static int link_root(char *out, size_t cap, const struct pview *v) { (void)v; return snprintf(out, cap, "/"); }
static int link_cwd(char *out, size_t cap, const struct pview *v)
{
    return snprintf(out, cap, "%s", v->self ? lx_proc.cwd : "/");
}

/* ---- the tree ----------------------------------------------------------- */

typedef long set_fn(const char *text); /* a write to the calling process's file */

struct entry {
    const char *name;   /* relative path; directories are implied */
    gen_fn *gen;        /* file */
    link_fn *link;      /* or link */
    int arg;            /* for pview.arg (/sys) */
};

/* oom_score_adj: kept, so that it reads back (LTP, systemd and daemons set
 * it); QNX has no OOM killer to tell. Inherited by children, as on Linux. */
static long oom_score_adj;

static void gen_oom_score_adj(struct buf *b, const struct pview *v)
{
    bprintf(b, "%ld\n", v && v->self ? oom_score_adj : 0L);
}

static long set_oom_score_adj(const char *text)
{
    char *end;
    long v = strtol(text, &end, 10);
    while (*end == '\n' || *end == ' ')
        end++;
    if (end == text || *end || v < -1000 || v > 1000)
        return -LX_EINVAL;
    oom_score_adj = v;
    return 0;
}

/* /proc/sys/fs/pipe-max-size: what F_SETPIPE_SZ allows without
 * CAP_SYS_RESOURCE. At least a page, rounded up to a power of two of
 * pages, as Linux; QNX's pipes stay 64K whatever it says. */
static long set_pipe_max(const char *text)
{
    char *end;
    long v = strtol(text, &end, 10);
    while (*end == '\n' || *end == ' ')
        end++;
    if (end == text || *end || v < 1 || v > (1L << 30))
        return -LX_EINVAL;
    long size = 4096;
    while (size < v)
        size *= 2;
    lx_pipe_max = (int)size;
    return 0;
}

/* /proc/sys/kernel/hostname and domainname: sethostname, setdomainname. */
static long set_uts(const char *text, long (*call)(long *))
{
    size_t n = strlen(text);
    while (n && (text[n - 1] == '\n' || text[n - 1] == ' '))
        n--;
    long a[6] = {(long)text, (long)n, 0, 0, 0, 0};
    return call(a);
}
static long set_hostname(const char *t) { return set_uts(t, lx_sys_sethostname); }
static long set_domainname(const char *t) { return set_uts(t, lx_sys_setdomainname); }

/* Files that keep what the calling process writes; writes to any other
 * file vanish. */
static const struct {
    gen_fn *gen;
    set_fn *set;
} setters[] = {{gen_oom_score_adj, set_oom_score_adj}, {gen_lease_break, lx_lease_set_break_time}, {gen_mq_queues, lx_mq_set_queues_max}, {gen_timens_offsets, lx_timens_set_offsets}, {gen_shmmax, set_shmmax}, {gen_shmall, set_shmall},
               {gen_shmmni, set_shmmni},             {gen_sem, set_sem},       {gen_msgmax, set_msgmax},
               {gen_msgmnb, set_msgmnb},             {gen_msgmni, set_msgmni},
               {gen_uid_map, set_uid_map},           {gen_gid_map, set_gid_map},
               {gen_setgroups, lx_userns_setgroups}, {gen_pipe_max, set_pipe_max},
               {gen_hostname, set_hostname},         {gen_domainname, set_domainname}};

static set_fn *setter(const struct entry *e)
{
    for (size_t i = 0; e && i < sizeof(setters) / sizeof(setters[0]); i++)
        if (setters[i].gen == e->gen)
            return setters[i].set;
    return NULL;
}

static const struct entry top[] = {
    {"meminfo", gen_meminfo, NULL, 0},       {"cpuinfo", gen_cpuinfo, NULL, 0},
    {"stat", gen_stat, NULL, 0},             {"uptime", gen_uptime, NULL, 0},
    {"loadavg", gen_loadavg, NULL, 0},       {"version", gen_version, NULL, 0},
    {"filesystems", gen_filesystems, NULL, 0}, {"mounts", gen_mounts, NULL, 0},
    {"sys/kernel/osrelease", gen_osrelease, NULL, 0}, {"sys/kernel/ostype", gen_ostype, NULL, 0},
    {"sys/kernel/hostname", gen_hostname, NULL, 0},   {"sys/kernel/pid_max", gen_pid_max, NULL, 0},
    {"sys/kernel/threads-max", gen_threads_max, NULL, 0},
    {"sys/kernel/ngroups_max", gen_ngroups, NULL, 0}, {"sys/kernel/cap_last_cap", gen_cap_last, NULL, 0},
    {"sys/kernel/random/uuid", gen_uuid, NULL, 0},    {"sys/kernel/random/boot_id", gen_boot_id, NULL, 0},
    {"sys/kernel/random/entropy_avail", gen_entropy, NULL, 0}, {"sys/kernel/random/poolsize", gen_entropy, NULL, 0},
    {"sys/vm/overcommit_memory", gen_zero, NULL, 0},  {"sys/fs/file-max", gen_file_max, NULL, 0},
    {"sys/kernel/tainted", gen_zero, NULL, 0},
    {"sys/kernel/domainname", gen_domainname, NULL, 0}, {"sys/kernel/version", gen_kversion, NULL, 0},
    {"sys/kernel/printk", gen_printk, NULL, 0},       {"sys/kernel/core_pattern", gen_core_pattern, NULL, 0},
    {"sys/fs/pipe-user-pages-soft", gen_pipe_soft, NULL, 0}, {"sys/fs/pipe-user-pages-hard", gen_zero, NULL, 0},
    {"sys/fs/lease-break-time", gen_lease_break, NULL, 0}, {"sys/vm/max_map_count", gen_map_count, NULL, 0},
    {"sys/fs/pipe-max-size", gen_pipe_max, NULL, 0},  {"sys/fs/leases-enable", gen_leases, NULL, 0},  {"cmdline", gen_kcmdline, NULL, 0},
    {"config.gz", gen_config_gz, NULL, 0},
    {"sys/fs/inotify/max_queued_events", gen_ino_events, NULL, 0},
    {"sys/fs/inotify/max_user_instances", gen_ino_instances, NULL, 0},
    {"sys/fs/inotify/max_user_watches", gen_ino_watches, NULL, 0},
    {"sys/fs/mqueue/queues_max", gen_mq_queues, NULL, 0}, {"sys/fs/mqueue/msg_max", gen_mq_msg_max, NULL, 0},
    {"sys/fs/mqueue/msgsize_max", gen_mq_size_max, NULL, 0},
    {"sys/fs/mqueue/msg_default", gen_mq_msg_def, NULL, 0},
    {"sys/fs/mqueue/msgsize_default", gen_mq_size_def, NULL, 0},
    {"sys/net/core/somaxconn", gen_somaxconn, NULL, 0},
    {"net/dev", gen_net_dev, NULL, 0},                {"net/route", gen_net_route, NULL, 0},
    {"net/if_inet6", gen_net_inet6, NULL, 0},         {"net/arp", gen_net_arp, NULL, 0},
    {"net/tcp", gen_net_inet, NULL, 0},               {"net/tcp6", gen_net_inet, NULL, 0},
    {"net/udp", gen_net_inet, NULL, 0},               {"net/udp6", gen_net_inet, NULL, 0},
    {"net/raw", gen_net_inet, NULL, 0},               {"net/raw6", gen_net_inet, NULL, 0},
    {"net/unix", gen_net_unix, NULL, 0},
    {"sys/kernel/shmmax", gen_shmmax, NULL, 0},       {"sys/kernel/shmall", gen_shmall, NULL, 0},
    {"sys/kernel/shmmni", gen_shmmni, NULL, 0},       {"sys/kernel/sem", gen_sem, NULL, 0},
    {"sys/kernel/msgmax", gen_msgmax, NULL, 0},       {"sys/kernel/msgmnb", gen_msgmnb, NULL, 0},
    {"sys/kernel/msgmni", gen_msgmni, NULL, 0},
    {"sysvipc/shm", gen_sysv_shm, NULL, 0},           {"sysvipc/sem", gen_sysv_sem, NULL, 0},
    {"sysvipc/msg", gen_sysv_msg, NULL, 0},
};

static const struct entry per_pid[] = {
    {"stat", gen_stat_pid, NULL, 0},   {"status", gen_status, NULL, 0}, {"statm", gen_statm, NULL, 0},
    {"cmdline", gen_cmdline, NULL, 0}, {"comm", gen_comm, NULL, 0},     {"environ", gen_empty, NULL, 0},
    {"maps", gen_maps, NULL, 0},       {"smaps", gen_smaps, NULL, 0},   {"smaps_rollup", gen_smaps_rollup, NULL, 0},
    {"pagemap", gen_empty, NULL, 0},   {"mem", gen_empty, NULL, 0},
    {"mounts", gen_mounts, NULL, 0},   {"mountinfo", gen_mountinfo, NULL, 0},
    {"cgroup", gen_cgroup, NULL, 0},   {"oom_score_adj", gen_oom_score_adj, NULL, 0},
    {"uid_map", gen_uid_map, NULL, 0}, {"gid_map", gen_gid_map, NULL, 0}, {"setgroups", gen_setgroups, NULL, 0},
    {"exe", NULL, link_exe, 0},        {"cwd", NULL, link_cwd, 0},      {"root", NULL, link_root, 0},
    {"ns/time", NULL, link_ns_time, 0}, {"ns/time_for_children", NULL, link_ns_time_kids, 0},
    {"ns/cgroup", NULL, link_ns, LX_NS_CGROUP}, {"ns/ipc", NULL, link_ns, LX_NS_IPC},
    {"ns/mnt", NULL, link_ns, LX_NS_MNT},       {"ns/net", NULL, link_ns, LX_NS_NET},
    {"ns/pid", NULL, link_ns, LX_NS_PID},       {"ns/pid_for_children", NULL, link_ns, LX_NS_PID},
    {"ns/user", NULL, link_ns, LX_NS_USER},     {"ns/uts", NULL, link_ns, LX_NS_UTS},
    {"timens_offsets", gen_timens_offsets, NULL, 0},
};

#define N(a) (sizeof(a) / sizeof((a)[0]))

/* ---- /sys ------------------------------------------------------------------ */

static void gen_sys_cpus(struct buf *b, const struct pview *v)
{
    (void)v;
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    if (n > 1)
        bprintf(b, "0-%ld\n", n - 1);
    else
        bprintf(b, "0\n");
}
static void gen_sys_newline(struct buf *b, const struct pview *v) { (void)v; bput(b, "\n", 1); }
static void gen_sys_arg(struct buf *b, const struct pview *v) { bprintf(b, "%d\n", v->arg); }
static void gen_sys_zero(struct buf *b, const struct pview *v) { (void)v; bput(b, "0\n", 2); }
static void gen_sys_one(struct buf *b, const struct pview *v) { (void)v; bput(b, "1\n", 2); }
static void gen_sys_thp(struct buf *b, const struct pview *v) { (void)v; bprintf(b, "always madvise [never]\n"); }
static void gen_sys_thp_size(struct buf *b, const struct pview *v) { (void)v; bprintf(b, "2097152\n"); }

enum { NET_ADDRESS, NET_MTU, NET_FLAGS, NET_TYPE, NET_STATE, NET_CARRIER, NET_RXB, NET_RXP, NET_TXB, NET_TXP };

static void sys_net(struct buf *b, const struct pview *v, int what)
{
    struct lx_netif *ifs = malloc(LX_NETIF_MAX * sizeof(*ifs));
    int n = ifs ? lx_netif_list(ifs, LX_NETIF_MAX) : 0;
    for (int i = 0; i < n; i++) {
        const struct lx_netif *f = &ifs[i];
        if (f->index != v->arg)
            continue;
        int up = (f->flags & 0x40) != 0;
        switch (what) {
        case NET_ADDRESS:
            bprintf(b, "%02x:%02x:%02x:%02x:%02x:%02x\n", f->mac[0], f->mac[1], f->mac[2], f->mac[3], f->mac[4], f->mac[5]);
            break;
        case NET_MTU: bprintf(b, "%d\n", f->mtu); break;
        case NET_FLAGS: bprintf(b, "0x%x\n", f->flags & 0xffff); break;
        case NET_TYPE: bprintf(b, "%d\n", f->type); break;
        case NET_STATE: bprintf(b, "%s\n", f->type == LX_ARPHRD_LOOPBACK ? "unknown" : up ? "up" : "down"); break;
        case NET_CARRIER: bprintf(b, "%d\n", up); break;
        case NET_RXB: bprintf(b, "%llu\n", f->rx_bytes); break;
        case NET_RXP: bprintf(b, "%llu\n", f->rx_packets); break;
        case NET_TXB: bprintf(b, "%llu\n", f->tx_bytes); break;
        case NET_TXP: bprintf(b, "%llu\n", f->tx_packets); break;
        }
    }
    free(ifs);
}
static void gen_net_address(struct buf *b, const struct pview *v) { sys_net(b, v, NET_ADDRESS); }
static void gen_net_mtu(struct buf *b, const struct pview *v) { sys_net(b, v, NET_MTU); }
static void gen_net_flags(struct buf *b, const struct pview *v) { sys_net(b, v, NET_FLAGS); }
static void gen_net_type(struct buf *b, const struct pview *v) { sys_net(b, v, NET_TYPE); }
static void gen_net_state(struct buf *b, const struct pview *v) { sys_net(b, v, NET_STATE); }
static void gen_net_carrier(struct buf *b, const struct pview *v) { sys_net(b, v, NET_CARRIER); }
static void gen_net_rxb(struct buf *b, const struct pview *v) { sys_net(b, v, NET_RXB); }
static void gen_net_rxp(struct buf *b, const struct pview *v) { sys_net(b, v, NET_RXP); }
static void gen_net_txb(struct buf *b, const struct pview *v) { sys_net(b, v, NET_TXB); }
static void gen_net_txp(struct buf *b, const struct pview *v) { sys_net(b, v, NET_TXP); }

static const struct entry sys_fixed[] = {
    {"devices/system/cpu/online", gen_sys_cpus, NULL, 0},
    {"devices/system/cpu/possible", gen_sys_cpus, NULL, 0},
    {"devices/system/cpu/present", gen_sys_cpus, NULL, 0},
    {"devices/system/cpu/offline", gen_sys_newline, NULL, 0},
    {"devices/system/cpu/isolated", gen_sys_newline, NULL, 0},
    {"devices/system/cpu/kernel_max", gen_sys_arg, NULL, 255},
    {"devices/system/node/online", gen_sys_zero, NULL, 0},
    {"devices/system/node/possible", gen_sys_zero, NULL, 0},
    {"devices/system/node/node0/cpulist", gen_sys_cpus, NULL, 0},
    {"kernel/mm/transparent_hugepage/enabled", gen_sys_thp, NULL, 0},
    {"kernel/mm/transparent_hugepage/hpage_pmd_size", gen_sys_thp_size, NULL, 0},
};

static const struct entry sys_cpu[] = { /* below devices/system/cpu/cpuN */
    {"online", gen_sys_one, NULL, 0},
    {"topology/core_id", gen_sys_arg, NULL, 0},
    {"topology/physical_package_id", gen_sys_zero, NULL, 0},
    {"topology/thread_siblings_list", gen_sys_arg, NULL, 0},
    {"topology/core_cpus_list", gen_sys_arg, NULL, 0},
    {"topology/core_siblings_list", gen_sys_cpus, NULL, 0},
    {"topology/package_cpus_list", gen_sys_cpus, NULL, 0},
};

static const struct entry sys_if[] = { /* below class/net/NAME */
    {"address", gen_net_address, NULL, 0},   {"mtu", gen_net_mtu, NULL, 0},
    {"flags", gen_net_flags, NULL, 0},       {"type", gen_net_type, NULL, 0},
    {"operstate", gen_net_state, NULL, 0},   {"carrier", gen_net_carrier, NULL, 0},
    {"ifindex", gen_sys_arg, NULL, 0},       {"iflink", gen_sys_arg, NULL, 0},
    {"statistics/rx_bytes", gen_net_rxb, NULL, 0}, {"statistics/rx_packets", gen_net_rxp, NULL, 0},
    {"statistics/tx_bytes", gen_net_txb, NULL, 0}, {"statistics/tx_packets", gen_net_txp, NULL, 0},
};

/* The /sys tree: the fixed files, and those of each CPU and of each network
 * interface there is when it is first looked at. */
static struct entry *sys_tab;
static size_t sys_n;
static pthread_once_t sys_once = PTHREAD_ONCE_INIT;

static void sys_add(const struct entry *t, size_t n, const char *dir, int arg)
{
    struct entry *more = realloc(sys_tab, (sys_n + n) * sizeof(*more));
    if (!more)
        return;
    sys_tab = more;
    for (size_t i = 0; i < n; i++) {
        size_t len = strlen(dir) + strlen(t[i].name) + 2;
        char *name = malloc(len);
        if (!name)
            return;
        snprintf(name, len, "%s%s%s", dir, *dir ? "/" : "", t[i].name);
        more[sys_n] = t[i];
        more[sys_n].name = name;
        if (arg >= 0)
            more[sys_n].arg = arg;
        sys_n++;
    }
}

static void sys_build(void)
{
    char dir[64];
    sys_add(sys_fixed, N(sys_fixed), "", -1);
    long cpus = sysconf(_SC_NPROCESSORS_ONLN);
    for (int c = 0; c < cpus; c++) {
        snprintf(dir, sizeof(dir), "devices/system/cpu/cpu%d", c);
        sys_add(sys_cpu, N(sys_cpu), dir, c);
    }
    struct lx_netif *ifs = malloc(LX_NETIF_MAX * sizeof(*ifs));
    int n = ifs ? lx_netif_list(ifs, LX_NETIF_MAX) : 0;
    for (int i = 0; i < n; i++) {
        snprintf(dir, sizeof(dir), "class/net/%s", ifs[i].name);
        sys_add(sys_if, N(sys_if), dir, ifs[i].index);
    }
    free(ifs);
}

/* ---- looking up --------------------------------------------------------------- */

enum kind { K_NONE, K_DIR, K_FILE, K_LINK };
enum dir { D_TOP, D_PID, D_FD, D_TASK, D_SYS, D_FDINFO };

/* A resolved /proc or /sys path. */
struct node {
    enum kind kind;
    enum dir dir;               /* for K_DIR: which listing */
    char sub[128];              /* for D_TOP, D_SYS: the directory inside the table */
    const struct entry *e;      /* for K_FILE / K_LINK from a table */
    int pid;                    /* inside /proc/<pid> */
    int fd;                     /* /proc/<pid>/fd/<fd>, else -1 */
    int fdinfo;                 /* /proc/<pid>/fdinfo/<fd> (fd) */
    int self_link;              /* /proc/self itself */
};

/* Look `rel` up in a table: an entry, or an implied directory. */
static enum kind table_find(const struct entry *t, size_t n, const char *rel, const struct entry **e)
{
    size_t len = strlen(rel);
    for (size_t i = 0; i < n; i++) {
        if (strcmp(t[i].name, rel) == 0) {
            *e = &t[i];
            return t[i].gen ? K_FILE : K_LINK;
        }
        if (strncmp(t[i].name, rel, len) == 0 && t[i].name[len] == '/')
            return K_DIR;
    }
    return K_NONE;
}

static int is_number(const char *s, int *out)
{
    char *end;
    long v = strtol(s, &end, 10);
    if (end == s || (*end && *end != '/') || v < 0 || v > INT32_MAX)
        return 0;
    *out = (int)v;
    return 1;
}

static int pid_alive(int pid)
{
    struct lx_hproc hp;
    if (pid == getpid()) /* (no view of itself to open: glibc reads /proc/self/exe at every start) */
        return 1;
    return lx_host_proc(pid, &hp) == 0;
}

static int lookup(const char *guest, struct node *nd)
{
    memset(nd, 0, sizeof(*nd));
    nd->fd = -1;
    int sys = strncmp(guest, "/sys", 4) == 0;
    const char *rel = guest + (sys ? 4 : 5); /* after "/sys" or "/proc" */
    while (*rel == '/')
        rel++;
    char path[PATH_MAX];
    snprintf(path, sizeof(path), "%s", rel);
    size_t len = strlen(path);
    while (len && path[len - 1] == '/')
        path[--len] = '\0';
    if (sys) {
        pthread_once(&sys_once, sys_build);
        nd->dir = D_SYS;
        if ((size_t)snprintf(nd->sub, sizeof(nd->sub), "%s", path) >= sizeof(nd->sub))
            return -LX_ENOENT;
        nd->kind = len ? table_find(sys_tab, sys_n, path, &nd->e) : K_DIR;
        return nd->kind == K_NONE ? -LX_ENOENT : 0;
    }
    if (!len) {
        nd->kind = K_DIR;
        nd->dir = D_TOP;
        return 0;
    }

    char *rest = strchr(path, '/');
    if (rest)
        *rest++ = '\0';
    int pid;
    if (strcmp(path, "self") == 0 || strcmp(path, "thread-self") == 0) {
        pid = getpid();
        if (!rest) {
            nd->kind = K_LINK;
            nd->self_link = 1;
            return 0;
        }
    } else if (is_number(path, &pid)) {
        pid = lx_pid_in(pid);
        if (pid == 0 || !pid_alive(pid))
            return -LX_ENOENT;
    } else {
        if (rest)
            rest[-1] = '/';
        nd->kind = table_find(top, N(top), path, &nd->e);
        nd->dir = D_TOP;
        if ((size_t)snprintf(nd->sub, sizeof(nd->sub), "%s", path) >= sizeof(nd->sub))
            return -LX_ENOENT;
        return nd->kind == K_NONE ? -LX_ENOENT : 0;
    }

    nd->pid = pid;
    if (!rest || !*rest) {
        nd->kind = K_DIR;
        nd->dir = D_PID;
        return 0;
    }
    /* task/<tid>/... shows the process again; tids belong to it. */
    if (strncmp(rest, "task", 4) == 0 && (rest[4] == '/' || !rest[4])) {
        char *t = rest + 4;
        while (*t == '/')
            t++;
        if (!*t) {
            nd->kind = K_DIR;
            nd->dir = D_TASK;
            return 0;
        }
        char *end;
        long tid = strtol(t, &end, 10);
        if (end == t || (*end && *end != '/') || tid <= 0)
            return -LX_ENOENT;
        if (pid == getpid() && tid != lx_pid_out(pid) && !lx_thread_find((int)tid))
            return -LX_ENOENT; /* a thread of this process that has ended */
        char *after = strchr(t, '/');
        rest = after ? after + 1 : t + strlen(t);
        if (!*rest) {
            nd->kind = K_DIR;
            nd->dir = D_PID;
            return 0;
        }
    }
    int info = strncmp(rest, "fdinfo", 6) == 0 && (rest[6] == '/' || !rest[6]);
    if (info || (strncmp(rest, "fd", 2) == 0 && (rest[2] == '/' || !rest[2]))) {
        const char *f = rest + (info ? 6 : 2);
        while (*f == '/')
            f++;
        if (!*f) {
            nd->kind = K_DIR;
            nd->dir = info ? D_FDINFO : D_FD;
            return 0;
        }
        if (pid != getpid() || !is_number(f, &nd->fd) || fcntl(nd->fd, F_GETFD) < 0 ||
            lx_fd_internal(nd->fd))
            return -LX_ENOENT;
        nd->kind = info ? K_FILE : K_LINK;
        nd->fdinfo = info;
        return 0;
    }
    nd->kind = table_find(per_pid, N(per_pid), rest, &nd->e);
    return nd->kind == K_NONE || nd->kind == K_DIR ? -LX_ENOENT : 0;
}

/* What /proc/self/fd/N points to, as the guest sees it. */
static int fd_link(int fd, char *out, size_t cap)
{
    struct stat st;
    if (fstat(fd, &st) < 0)
        return -1;
    if (S_ISFIFO(st.st_mode))
        return snprintf(out, cap, "pipe:[%llu]", (unsigned long long)st.st_ino);
#ifdef S_ISSOCK
    if (S_ISSOCK(st.st_mode))
        return snprintf(out, cap, "socket:[%llu]", (unsigned long long)st.st_ino);
#endif
    const char *g = lx_fd_path(fd);
    if (g)
        return snprintf(out, cap, "%s", g);
    char tty[PATH_MAX];
    if (isatty(fd) && ttyname_r(fd, tty, sizeof(tty)) == 0)
        return snprintf(out, cap, "%s", tty);
    return snprintf(out, cap, "anon_inode:[%llu]", (unsigned long long)st.st_ino);
}

static int node_link(const struct node *nd, char *out, size_t cap)
{
    if (nd->self_link)
        return snprintf(out, cap, "%d", lx_getpid());
    if (nd->fd >= 0)
        return fd_link(nd->fd, out, cap);
    struct pview v;
    if (nd->pid == getpid()) { /* its own links need nothing from the host (glibc reads exe at every start) */
        memset(&v, 0, sizeof(v));
        v.self = 1;
        v.pid = (int)lx_getpid();
        snprintf(v.exe, sizeof(v.exe), "%s", lx_proc.exe);
    } else if (pview_load(&v, nd->pid) < 0) {
        return -1;
    }
    v.arg = nd->e->arg;
    return nd->e->link(out, cap, &v);
}

/* ---- directory listings ---------------------------------------------------- */

struct pdir {
    struct lx_fdobj obj;
    struct buf list;        /* records: type byte, name, NUL */
    size_t pos;
    uint64_t ino;
};

static void add(struct buf *b, int type, const char *name)
{
    char t = (char)type;
    bput(b, &t, 1);
    bput(b, name, strlen(name) + 1);
}

static void list_table(struct buf *b, const struct entry *t, size_t n, const char *sub)
{
    size_t len = strlen(sub);
    for (size_t i = 0; i < n; i++) {
        const char *name = t[i].name;
        if (len && (strncmp(name, sub, len) != 0 || name[len] != '/'))
            continue;
        name += len ? len + 1 : 0;
        const char *slash = strchr(name, '/');
        char comp[128];
        snprintf(comp, sizeof(comp), "%.*s", slash ? (int)(slash - name) : (int)strlen(name), name);
        int dup = 0; /* an implied directory is listed once */
        for (size_t j = 0; j < i && !dup; j++) {
            const char *o = t[j].name;
            if (len && (strncmp(o, sub, len) != 0 || o[len] != '/'))
                continue;
            o += len ? len + 1 : 0;
            dup = strncmp(o, comp, strlen(comp)) == 0 && (o[strlen(comp)] == '/' || !o[strlen(comp)]);
        }
        if (!dup)
            add(b, slash ? LX_DT_DIR : t[i].gen ? LX_DT_REG : LX_DT_LNK, comp);
    }
}

static void list_dir(const struct node *nd, struct buf *b)
{
    char num[16];
    add(b, LX_DT_DIR, ".");
    add(b, LX_DT_DIR, "..");
    switch (nd->dir) {
    case D_TOP:
        if (!nd->sub[0]) {
            add(b, LX_DT_LNK, "self");
            add(b, LX_DT_LNK, "thread-self");
            int pids[4096];
            int n = lx_host_pids(pids, 4096);
            for (int i = 0; i < n; i++) {
                snprintf(num, sizeof(num), "%d", (int)lx_pid_out(pids[i]));
                add(b, LX_DT_DIR, num);
            }
        }
        list_table(b, top, N(top), nd->sub);
        break;
    case D_SYS:
        list_table(b, sys_tab, sys_n, nd->sub);
        break;
    case D_PID:
        list_table(b, per_pid, N(per_pid), "");
        add(b, LX_DT_DIR, "fd");
        add(b, LX_DT_DIR, "fdinfo");
        add(b, LX_DT_DIR, "task");
        break;
    case D_TASK:
        snprintf(num, sizeof(num), "%d", (int)lx_pid_out(nd->pid));
        add(b, LX_DT_DIR, num);
        break;
    case D_FD:
    case D_FDINFO:
        if (nd->pid != getpid())
            break;
        for (int fd = 0; fd < LX_FD_TRACK; fd++) {
            if (fcntl(fd, F_GETFD) < 0 || lx_fd_internal(fd))
                continue;
            snprintf(num, sizeof(num), "%d", fd);
            add(b, nd->dir == D_FD ? LX_DT_LNK : LX_DT_REG, num);
        }
        break;
    }
}

static long pdir_getdents(struct lx_fdobj *o, void *out, size_t cap)
{
    struct pdir *d = (struct pdir *)o;
    size_t used = 0;
    while (d->pos < d->list.n) {
        const char *rec = d->list.p + d->pos;
        size_t namelen = strlen(rec + 1);
        size_t reclen = (offsetof(struct lx_dirent64, d_name) + namelen + 1 + 7) & ~(size_t)7;
        if (used + reclen > cap)
            break;
        struct lx_dirent64 *e = (struct lx_dirent64 *)((char *)out + used);
        e->d_ino = d->ino + d->pos;
        e->d_off = (int64_t)(d->pos + 2 + namelen);
        e->d_reclen = (uint16_t)reclen;
        e->d_type = (uint8_t)rec[0];
        memcpy(e->d_name, rec + 1, namelen + 1);
        used += reclen;
        d->pos += 2 + namelen;
    }
    if (!used && d->pos < d->list.n)
        return -LX_EINVAL;
    return (long)used;
}

static void pdir_rewind(struct lx_fdobj *o) { ((struct pdir *)o)->pos = 0; }

static void pdir_release(struct lx_fdobj *o)
{
    struct pdir *d = (struct pdir *)o;
    free(d->list.p);
    free(d);
}

static const struct lx_fdops pdir_ops = {.release = pdir_release, .getdents = pdir_getdents, .rewind = pdir_rewind};

/* /proc/self/pagemap: 8 bytes for each virtual page, read at the file
 * position (page number times 8), generated as read. A page is present
 * (bit 63) where mapped and, for lazy.c's memory, touched; bit 61 marks
 * file and shared pages, bit 56 private ones present. The frame number is
 * 0, as Linux shows it to the unprivileged. */
struct pmap {
    struct lx_fdobj obj;
};

struct pm_fill {
    uint64_t *out;
    uintptr_t lo, hi; /* the pages asked for */
};

static int pm_one(void *ctx, const struct lx_hmap *m)
{
    struct pm_fill *f = ctx;
    uintptr_t a = m->start > f->lo ? m->start : f->lo, z = m->end < f->hi ? m->end : f->hi;
    while (a < z) {
        int untouched = 0, prot = m->prot;
        size_t n = z - a;
        if (m->anon && !m->shared)
            n = lx_lazy_span(a, n, &untouched, &prot);
        uint64_t v = 0;
        if (!untouched && m->prot != PROT_NONE)
            v = 1ULL << 63 | (m->anon && !m->shared ? 1ULL << 56 : 1ULL << 61);
        for (uintptr_t p = a; p < a + n; p += 4096)
            f->out[(p - f->lo) / 4096] = v;
        a += n;
    }
    return 0;
}

static long pmap_read(struct lx_fdobj *o, int fd, void *buf, size_t len)
{
    (void)o;
    off_t pos = lseek(fd, 0, SEEK_CUR);
    if (pos < 0)
        return lx_err(errno);
    if ((pos | len) & 7)
        return -LX_EINVAL;
    if (len > 65536 * 8)
        len = 65536 * 8;
    uint64_t first = (uint64_t)pos / 8, top = UINTPTR_MAX / 4096;
    if (first >= top)
        return 0;
    if (len / 8 > top - first)
        len = (top - first) * 8;
    uint64_t *out = calloc(1, len ? len : 1);
    if (!out)
        return -LX_ENOMEM;
    struct pm_fill f = {out, (uintptr_t)(first * 4096), (uintptr_t)((first + len / 8) * 4096)};
    lx_host_map_each(pm_one, &f, 0);
    memcpy(buf, out, len); /* EFAULT as the guest's own fault */
    free(out);
    lseek(fd, pos + (off_t)len, SEEK_SET);
    return (long)len;
}

static void pmap_release(struct lx_fdobj *o) { free(o); }

static const struct lx_fdops pmap_ops = {.read = pmap_read, .release = pmap_release};

/* /proc/<pid>/mem: the process's memory at the file position (an address).
 * The caller's own is copied directly. A page it may not write, of a
 * private mapping (a debugger's breakpoint in code), takes the write as
 * with Linux's FOLL_FORCE: made writable for the copy (copy-on-write: the
 * file never sees it), then given its protection back, which the host's
 * list of mappings tells (QNX's own /proc/self/as refuses such writes).
 * Never into a shared mapping (Linux would write the file only where the
 * mapping could have been made writable). Another process's memory goes
 * through the host's view of it (lx_trace_mem). Unmapped: EIO. */
struct pmem {
    struct lx_fdobj obj;
    int pid;      /* guest pid */
    uint64_t pos; /* an address: past what a file position may be on the host */
};

struct prot_find {
    uintptr_t at, end;
    int shared, prot, found;
};

static int prot_one(void *ctx, const struct lx_hmap *m)
{
    struct prot_find *f = ctx;
    if (f->at < m->start || f->at >= m->end)
        return 0;
    f->found = 1;
    f->shared = m->shared;
    f->prot = m->prot;
    f->end = m->end;
    return 1;
}

static long copy_out(void *ctx)
{
    void **c = ctx;
    memcpy(c[0], c[1], (size_t)c[2]);
    return 0;
}

static long force_write(uintptr_t addr, const void *buf, size_t len)
{
    struct prot_find f = {.at = addr};
    if (lx_host_map_each(prot_one, &f, 0) < 0 || !f.found || f.shared || !(f.prot & PROT_READ))
        return -LX_EIO;
    if (len > f.end - addr)
        len = f.end - addr; /* the rest is another mapping's: a short write */
    uintptr_t ps = (uintptr_t)lx_pagesize();
    uintptr_t lo = addr & ~(ps - 1), hi = (addr + len + ps - 1) & ~(ps - 1);
    if (lx_lazy_protect((void *)lo, hi - lo, f.prot | PROT_WRITE) < 0)
        return -LX_EIO;
    void *c[3] = {(void *)addr, (void *)buf, (void *)len};
    long r = lx_guest_try(copy_out, c);
    if (f.prot & PROT_EXEC)
        lx_patch_region((void *)lo, hi - lo); /* code written: its system calls too */
    lx_lazy_protect((void *)lo, hi - lo, f.prot);
    return r < 0 ? -LX_EIO : (long)len;
}

static long pmem_io(struct lx_fdobj *o, int fd, void *buf, size_t len, int write)
{
    (void)fd;
    struct pmem *pm = (struct pmem *)o;
    uint64_t pos = __atomic_load_n(&pm->pos, __ATOMIC_RELAXED);
    if (len > (1u << 20))
        len = 1u << 20;
    if (!len)
        return 0;
    long r = lx_trace_mem(pm->pid, (uintptr_t)pos, buf, len, write);
    if (r == -LX_EFAULT && write && pm->pid == lx_getpid())
        r = force_write((uintptr_t)pos, buf, len);
    if (r == -LX_EFAULT)
        r = -LX_EIO;
    if (r > 0)
        __atomic_store_n(&pm->pos, pos + (uint64_t)r, __ATOMIC_RELAXED);
    return r;
}

static long pmem_read(struct lx_fdobj *o, int fd, void *buf, size_t len) { return pmem_io(o, fd, buf, len, 0); }
static long pmem_write(struct lx_fdobj *o, int fd, const void *buf, size_t len)
{
    return LX_FD_RDONLY(fd) ? -LX_EBADF : pmem_io(o, fd, (void *)buf, len, 1);
}
static void pmem_release(struct lx_fdobj *o) { free(o); }

/* Linux's mem_lseek: SEEK_SET and SEEK_CUR, any address. */
static long pmem_seek(struct lx_fdobj *o, long off, int whence)
{
    struct pmem *pm = (struct pmem *)o;
    if (whence == SEEK_SET)
        __atomic_store_n(&pm->pos, (uint64_t)off, __ATOMIC_RELAXED);
    else if (whence == SEEK_CUR)
        __atomic_add_fetch(&pm->pos, (uint64_t)off, __ATOMIC_RELAXED);
    else
        return -LX_EINVAL;
    return (long)__atomic_load_n(&pm->pos, __ATOMIC_RELAXED);
}

static const struct lx_fdops pmem_ops = {
    .read = pmem_read, .write = pmem_write, .release = pmem_release, .seek = pmem_seek};

/* Objects that read and write at the file position (pread and pwrite move
 * it there and back, sys_fs.c). */
int lx_procfs_positional(const struct lx_fdobj *o) { return o && (o->ops == &pmap_ops || o->ops == &pmem_ops); }

/* A writable /proc file of the calling process: each write() is one
 * setting, as with the kernel's own. */
struct pset {
    struct lx_fdobj obj;
    set_fn *set;
};

static long pset_write(struct lx_fdobj *o, int fd, const void *buf, size_t len)
{
    (void)fd;
    char text[64];
    if (len >= sizeof(text))
        return -LX_EINVAL;
    memcpy(text, buf, len);
    text[len] = '\0';
    long r = ((struct pset *)o)->set(text);
    return r < 0 ? r : (long)len;
}

static void pset_release(struct lx_fdobj *o) { free(o); }

static const struct lx_fdops pset_ops = {.write = pset_write, .release = pset_release};

int lx_procfs_setting(const struct lx_fdobj *o) { return o && o->ops == &pset_ops; }

/* ---- entry points ------------------------------------------------------------ */

int lx_procfs_path(const char *guest)
{
    size_t n = strncmp(guest, "/proc", 5) == 0 ? 5 : strncmp(guest, "/sys", 4) == 0 ? 4 : 0;
    return n && (guest[n] == '/' || guest[n] == '\0');
}

/* /proc/self/fdinfo/N: what every descriptor shows, then what its kind
 * adds (lx_fdops.fdinfo). */
static void gen_fdinfo(struct buf *b, int fd)
{
    struct stat st;
    off_t pos = lseek(fd, 0, SEEK_CUR);
    int fl = fcntl(fd, F_GETFL), fdf = fcntl(fd, F_GETFD);
    long lf = fl < 0 ? 0 : lx_oflags_from_host(fl);
    if (fdf >= 0 && (fdf & FD_CLOEXEC))
        lf |= LX_O_CLOEXEC;
    bprintf(b, "pos:\t%lld\nflags:\t0%lo\nmnt_id:\t%d\nino:\t%llu\n", (long long)(pos < 0 ? 0 : pos), lf,
            fstat(fd, &st) == 0 && st.st_dev ? 1 : 0, fstat(fd, &st) == 0 ? (unsigned long long)st.st_ino : 0ULL);
    struct lx_fdobj *o = lx_fd_obj(fd);
    if (o) {
        if (o->ops->fdinfo) {
            char extra[4096] = "";
            o->ops->fdinfo(o, fd, extra, sizeof(extra));
            bprintf(b, "%s", extra);
        }
        lx_fdobj_put(o);
    }
}

static int buf_fd(struct buf *bp, int cloexec);

static int open_file(const struct node *nd, int cloexec)
{
    struct buf b = {0};
    if (nd->fdinfo) {
        gen_fdinfo(&b, nd->fd);
    } else if (nd->kind == K_FILE) {
        struct pview v, *vp = NULL;
        if (nd->pid) {
            if (pview_load(&v, nd->pid) < 0)
                return -LX_ENOENT;
            vp = &v;
        } else if (nd->dir == D_SYS) {
            memset(&v, 0, sizeof(v));
            v.arg = nd->e->arg;
            vp = &v;
        }
        nd->e->gen(&b, vp);
    }
    return buf_fd(&b, cloexec);
}

/* What was generated, as a read-only descriptor of an unlinked file. */
static int buf_fd(struct buf *bp, int cloexec)
{
    struct buf b = *bp;
    char path[] = "/tmp/.qsl-proc-XXXXXX";
    int fd = mkostemp(path, cloexec ? O_CLOEXEC : 0);
    if (fd < 0) {
        free(b.p);
        return lx_err(errno);
    }
    /* The guest's descriptor reads only, as on Linux (writes, splice into
     * it: EBADF); it takes the lowest number, the writer's. */
    int rfd = open(path, O_RDONLY | (cloexec ? O_CLOEXEC : 0));
    unlink(path);
    if (b.n && write(fd, b.p, b.n) != (ssize_t)b.n) {
        free(b.p);
        close(fd);
        if (rfd >= 0)
            close(rfd);
        return -LX_EIO;
    }
    free(b.p);
    if (rfd >= 0) {
        close(fd);
        int low = fcntl(rfd, cloexec ? F_DUPFD_CLOEXEC : F_DUPFD, 0);
        if (low >= 0) {
            close(rfd);
            rfd = low;
        }
        return rfd;
    }
    lseek(fd, 0, SEEK_SET);
    return fd;
}

/* A namespace's file, as Linux's nsfs shows it: its id is its inode. */
static void ns_stat(uint64_t id, struct stat *st)
{
    memset(st, 0, sizeof(*st));
    st->st_mode = S_IFREG | 0444;
    st->st_nlink = 1;
    st->st_ino = (ino_t)id;
    st->st_dev = 4; /* nsfs's 0:4 */
    st->st_blksize = 4096;
}

int lx_procfs_ns_fd(const char *kind, uint64_t id, int cloexec)
{
    struct buf nb = {0};
    bprintf(&nb, "qsl-ns %s %llu\n", kind, (unsigned long long)id);
    int fd = buf_fd(&nb, cloexec);
    if (fd >= 0) {
        char p[64];
        snprintf(p, sizeof(p), "/proc/%ld/ns/%s", lx_pid_out(getpid()), kind);
        lx_fd_set_path(fd, p);
    }
    return fd;
}

int lx_procfs_ns_of(int fd, char kind[24], uint64_t *id, struct stat *st)
{
    const char *g = lx_fd_path(fd);
    if (!g || strncmp(g, "/proc/", 6) || !strstr(g, "/ns/"))
        return 0;
    char b[96];
    ssize_t n = pread(fd, b, sizeof(b) - 1, 0);
    unsigned long long v;
    if (n <= 0)
        return 0;
    b[n] = 0;
    if (sscanf(b, "qsl-ns %23s %llu", kind, &v) != 2)
        return 0;
    *id = v;
    if (st)
        ns_stat(v, st);
    return 1;
}

long lx_procfs_open(const char *guest, long flags)
{
    struct node nd;
    long e = lookup(guest, &nd);
    if (e)
        return e;
    int cloexec = (flags & LX_O_CLOEXEC) != 0;
    if (nd.kind == K_LINK) {
        if (nd.self_link) {
            char p[64];
            snprintf(p, sizeof(p), "/proc/%d", lx_getpid());
            return lx_procfs_open(p, flags);
        }
        if (nd.fd >= 0) { /* reopen: by path when known, else the same file */
            const char *g = lx_fd_path(nd.fd);
            if (g) {
                long b[6] = {LX_AT_FDCWD, (long)g, flags, 0, 0, 0};
                return lx_sys_openat(b);
            }
            if ((flags & LX_O_TRUNC) && (flags & LX_O_ACCMODE) != LX_O_RDONLY) { /* as an open would */
                long e = lx_seals_on ? lx_seal_check_size(nd.fd, 0) : 0;
                if (e || ftruncate(nd.fd, 0) < 0)
                    return e ? e : lx_err(errno);
            }
            int fd = fcntl(nd.fd, cloexec ? F_DUPFD_CLOEXEC : F_DUPFD, 0);
            if (fd >= 0 && fd < LX_FD_TRACK && LX_FD_MEMFD(nd.fd))
                lx_fd_opath[fd] |= 4;
            if (fd >= 0 && fd < LX_FD_TRACK && (flags & LX_O_ACCMODE) == LX_O_RDONLY)
                lx_fd_opath[fd] |= 2; /* the duplicate stays writable underneath */
            return fd < 0 ? lx_err(errno) : fd;
        }
        char target[PATH_MAX];
        if (node_link(&nd, target, sizeof(target)) < 0)
            return -LX_ENOENT;
        unsigned long long id;
        if (sscanf(target, "time:[%llu]", &id) == 1) { /* a namespace: what setns needs */
            struct lx_timens cur, kids, *ns = &cur;
            lx_timens_get(&cur, &kids);
            if (kids.id == id)
                ns = &kids;
            struct buf nb = {0};
            bprintf(&nb, "qsl-ns time %llu %lld %lld\n", id, (long long)ns->mono_ns, (long long)ns->boot_ns);
            int fd = buf_fd(&nb, cloexec);
            if (fd >= 0)
                lx_fd_set_path(fd, guest);
            return fd;
        }
        char kind[24];
        if (sscanf(target, "%23[a-z_]:[%llu]", kind, &id) == 2 && lx_ns_kind(kind) >= 0)
            return lx_procfs_ns_fd(kind, id, cloexec);
        long b[6] = {LX_AT_FDCWD, (long)target, flags, 0, 0, 0};
        return lx_sys_openat(b);
    }
    if (nd.kind == K_FILE && !nd.fdinfo && nd.e && strcmp(nd.e->name, "mem") == 0) {
        if (flags & LX_O_DIRECTORY)
            return -LX_ENOTDIR;
        char path[] = "/tmp/.qsl-proc-XXXXXX"; /* (an empty file stands for it) */
        int fd = mkostemp(path, cloexec ? O_CLOEXEC : 0);
        if (fd < 0)
            return lx_err(errno);
        unlink(path);
        struct pmem *pm = calloc(1, sizeof(*pm));
        if (!pm) {
            close(fd);
            return -LX_ENOMEM;
        }
        pm->obj.ops = &pmem_ops;
        pm->obj.refs = 1;
        pm->pid = nd.pid && nd.pid != getpid() ? (int)lx_pid_out(nd.pid) : lx_getpid();
        lx_fd_set_obj(fd, &pm->obj);
        lx_fd_set_path(fd, guest);
        if ((flags & LX_O_ACCMODE) == LX_O_RDONLY && fd < LX_FD_TRACK)
            lx_fd_opath[fd] |= 2; /* reads only, as opened */
        return fd;
    }
    if ((flags & LX_O_ACCMODE) != LX_O_RDONLY) {
        if (nd.kind == K_DIR)
            return -LX_EISDIR;
        if (nd.fdinfo)
            return -LX_EACCES;
        /* Tuning knobs and the like: accept the write and ignore it, unless
         * the file keeps it (setters). */
        int fd = open("/dev/null", O_WRONLY | (cloexec ? O_CLOEXEC : 0));
        if (fd < 0)
            return lx_err(errno);
        set_fn *set = nd.kind == K_FILE ? setter(nd.e) : NULL;
        if (set && (!nd.pid || nd.pid == getpid())) {
            struct pset *ps = calloc(1, sizeof(*ps));
            if (!ps) {
                close(fd);
                return -LX_ENOMEM;
            }
            ps->obj.ops = &pset_ops;
            ps->obj.refs = 1;
            ps->set = set;
            lx_fd_set_obj(fd, &ps->obj);
        }
        return fd;
    }
    if (nd.kind == K_FILE) {
        if (flags & LX_O_DIRECTORY)
            return -LX_ENOTDIR;
        int fd = open_file(&nd, cloexec);
        if (fd < 0)
            return fd;
        lx_fd_set_path(fd, guest);
        if (!nd.fdinfo && nd.e && strcmp(nd.e->name, "pagemap") == 0 && (!nd.pid || nd.pid == getpid())) {
            struct pmap *pm = calloc(1, sizeof(*pm));
            if (!pm) {
                close(fd);
                return -LX_ENOMEM;
            }
            pm->obj.ops = &pmap_ops;
            pm->obj.refs = 1;
            lx_fd_set_obj(fd, &pm->obj);
        }
        return fd;
    }

    struct pdir *d = calloc(1, sizeof(*d));
    if (!d)
        return -LX_ENOMEM;
    list_dir(&nd, &d->list);
    d->obj.ops = &pdir_ops;
    d->obj.refs = 1;
    d->ino = (uint64_t)nd.pid << 20 | (uint64_t)nd.dir << 16;
    int fd = open("/", O_RDONLY | O_DIRECTORY | (cloexec ? O_CLOEXEC : 0));
    if (fd < 0) {
        pdir_release(&d->obj);
        return lx_err(errno);
    }
    lx_fd_set_obj(fd, &d->obj);
    lx_fd_set_path(fd, guest);
    return fd;
}

long lx_procfs_stat(const char *guest, int nofollow, struct stat *st)
{
    struct node nd;
    long e = lookup(guest, &nd);
    if (e)
        return e;
    if (nd.kind == K_LINK && !nofollow) {
        char target[PATH_MAX];
        if (nd.self_link) {
            snprintf(target, sizeof(target), "/proc/%d", lx_getpid());
            return lx_procfs_stat(target, 0, st);
        }
        if (nd.fd >= 0)
            return fstat(nd.fd, st) < 0 ? lx_err(errno) : 0;
        if (node_link(&nd, target, sizeof(target)) < 0)
            return -LX_ENOENT;
        char kind[24];
        unsigned long long id;
        if (sscanf(target, "%23[a-z_]:[%llu]", kind, &id) == 2 && (lx_ns_kind(kind) >= 0 || !strcmp(kind, "time"))) {
            ns_stat(id, st); /* a namespace (nsfs) */
            return 0;
        }
        struct lx_hpath hp;
        long r = lx_path_resolve(LX_AT_FDCWD, target, 0, &hp);
        if (r)
            return r;
        return stat(hp.path, st) < 0 ? lx_err(errno) : 0;
    }
    memset(st, 0, sizeof(*st));
    st->st_mode = nd.kind == K_DIR ? (S_IFDIR | 0555) : nd.kind == K_LINK ? (S_IFLNK | 0777) : (S_IFREG | 0444);
    st->st_nlink = nd.kind == K_DIR ? 2 : 1;
    uint64_t h = 5381; /* a stable inode number per path */
    for (const char *c = guest; *c; c++)
        h = h * 33 + (unsigned char)*c;
    st->st_ino = (ino_t)(h & 0x7fffffff);
    st->st_blksize = 1024;
    struct lx_hproc hp;
    if (nd.pid && lx_host_proc(nd.pid, &hp) == 0) {
        st->st_uid = hp.uid;
        st->st_gid = hp.gid;
    } else {
        st->st_uid = getuid();
        st->st_gid = getgid();
    }
    struct timespec now;
    clock_gettime(CLOCK_REALTIME, &now);
    st->st_atime = st->st_mtime = st->st_ctime = now.tv_sec;
    return 0;
}

long lx_procfs_readlink(const char *guest, char *out, size_t cap)
{
    struct node nd;
    long e = lookup(guest, &nd);
    if (e)
        return e;
    if (nd.kind != K_LINK)
        return -LX_EINVAL;
    char target[PATH_MAX];
    int n = node_link(&nd, target, sizeof(target));
    if (n < 0)
        return -LX_ENOENT;
    size_t m = (size_t)n < cap ? (size_t)n : cap;
    memcpy(out, target, m);
    return (long)m;
}
