/* Scheduling, system information, limits, time, timers, randomness. */
#include "lx_sys.h"

#include <errno.h>
#include <pthread.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/time.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>


long lx_sys_sched_yield(long *a) { (void)a; sched_yield(); return 0; }

/* ---- system information ------------------------------------------------ */

#define TIMENS_INIT 4026531834ull /* the initial namespace's, as on Linux */
static struct lx_timens tns_cur = {TIMENS_INIT, 0, 0}, tns_kids = {TIMENS_INIT, 0, 0};
static int tns_used; /* a process is in tns_kids: its offsets are fixed */

/* maxrss figures (lx_rss_peak, below), in KiB */
static uint64_t rss_self_kib, rss_kids_kib, rss_when_ns __attribute__((unused));
static uint64_t rss_cpu0_ns; /* the CPU time the program started with (the runtime's own start) */
static uint64_t rss_grown_seen; /* lx_anon_grown at the last sample */

static struct {
    char host[65], domain[65];
    int has_host, has_domain;   /* set by the guest (perhaps to "") */
} uts;

long lx_sys_uname(long *a)
{
    struct lx_utsname *u = (struct lx_utsname *)a[0];
    struct utsname h;
    memset(u, 0, sizeof(*u));
    strcpy(u->sysname, "Linux");
    if (uts.has_host)
        memcpy(u->nodename, uts.host, sizeof(uts.host));
    else if (uname(&h) == 0)
        memcpy(u->nodename, h.nodename, strnlen(h.nodename, sizeof(u->nodename) - 1));
    else
        strcpy(u->nodename, "qnx");
    /* A recent kernel version keeps libcs from disabling features. */
    strcpy(u->release, LX_KERNEL_RELEASE);
    strcpy(u->version, "#1 SMP qsl on QNX OS 8.0");
    strcpy(u->machine, LX_ARCH_NAME);
    strcpy(u->domainname, uts.has_domain ? uts.domain : "(none)");
    return 0;
}

/* sethostname / setdomainname: the name this program and the ones it
 * starts see, not QNX's (as if each Linux process tree had its own UTS
 * namespace, which is what unshare(CLONE_NEWUTS) asks for anyway). */
static long set_name(char *dst, int *has, const char *src, long len)
{
    if (len < 0 || len > 64)
        return -LX_EINVAL;
    if (!lx_cred_root())
        return -LX_EPERM;
    char tmp[65] = {0};
    memcpy(tmp, src, (size_t)len);
    memcpy(dst, tmp, sizeof(tmp));
    *has = 1;
    return 0;
}

long lx_sys_sethostname(long *a) { return set_name(uts.host, &uts.has_host, (const char *)a[0], a[1]); }
long lx_sys_setdomainname(long *a) { return set_name(uts.domain, &uts.has_domain, (const char *)a[0], a[1]); }


/* The execution domain: Linux keeps whatever value is set and returns
 * the old one (0xffffffff only asks). Kept for the process; the flags
 * (ADDR_NO_RANDOMIZE, UNAME26, ...) change nothing here. */
static unsigned long persona;

long lx_sys_personality(long *a)
{
    unsigned long old = persona;
    if ((unsigned int)a[0] != 0xffffffffu)
        persona = (unsigned int)a[0];
    return (long)old;
}

/* syslog(2), the kernel log (dmesg, klogctl): there is no Linux kernel
 * writing one, so it is empty; the console controls change nothing. */
/* vhangup: the controlling terminal is not hung up here; CAP_SYS_TTY_CONFIG
 * (26) is asked for, as on Linux. */
long lx_sys_vhangup(long *a)
{
    (void)a;
    return lx_cap_has(26) ? 0 : -LX_EPERM;
}

long lx_sys_syslog(long *a)
{
    switch (a[0]) {
    case 0: case 1: case 9:                      /* CLOSE, OPEN, SIZE_UNREAD */
        return 0;
    case 2: case 4:                              /* READ, READ_CLEAR: CAP_SYSLOG (34) */
        if (!lx_cap_has(34) && !lx_cap_has(21))
            return -LX_EPERM;
        /* fall through */
    case 3:                                      /* READ_ALL */
        if ((int)a[2] < 0 || !a[1]) /* len is an int */
            return -LX_EINVAL;
        return 0;
    case 10:                                     /* SIZE_BUFFER */
        return 1 << 14;
    case 5: case 6: case 7:                      /* CLEAR, CONSOLE_OFF, CONSOLE_ON */
        return lx_cred_root() ? 0 : -LX_EPERM;
    case 8:                                      /* CONSOLE_LEVEL */
        if ((int)a[2] < 1 || (int)a[2] > 8)
            return -LX_EINVAL;
        return lx_cred_root() ? 0 : -LX_EPERM;
    default:
        return -LX_EINVAL;
    }
}

long lx_sys_sysinfo(long *a)
{
    struct lx_sysinfo *s = (struct lx_sysinfo *)a[0];
    memset(s, 0, sizeof(*s));
    s->uptime = (int64_t)((lx_host_uptime_ns() + tns_cur.boot_ns) / 1000000000);
    struct lx_hmem m;
    lx_host_mem(&m);
    s->totalram = m.total;
    s->freeram = m.free;
    s->totalswap = m.swap_total;
    s->freeswap = m.swap_free;
    int pids[4096];
    s->procs = (uint16_t)lx_host_pids(pids, 4096);
    s->mem_unit = 1;
    return 0;
}

/* reboot: checked as Linux checks it; Ctrl-Alt-Del's setting is accepted,
 * but a distribution does not restart or stop the QNX system (EPERM). */
long lx_sys_reboot(long *a)
{
    if (!lx_cap_has(22)) /* CAP_SYS_BOOT */
        return -LX_EPERM;
    uint32_t m2 = (uint32_t)a[1], cmd = (uint32_t)a[2];
    if ((uint32_t)a[0] != 0xfee1deadu ||
        (m2 != 672274793u && m2 != 85072278u && m2 != 369367448u && m2 != 537993216u))
        return -LX_EINVAL;
    switch (cmd) {
    case 0x89abcdefu: /* LINUX_REBOOT_CMD_CAD_ON */
    case 0x00000000u: /* CAD_OFF */
        return 0;
    case 0x01234567u: /* RESTART */
    case 0xcdef0123u: /* HALT */
    case 0x4321fedcu: /* POWER_OFF */
    case 0xa1b2c3d4u: /* RESTART2 */
    case 0xd000fce2u: /* SW_SUSPEND */
        return -LX_EPERM;
    case 0x45584543u: /* KEXEC: nothing loaded (kexec_load is not there) */
    default:
        return -LX_EINVAL;
    }
}

void lx_proc_comm(char out[16])
{
    struct lx_thread *m = lx_thread_find(lx_getpid()); /* the main thread */
    const char *name = m && m->comm[0] ? m->comm : lx_proc.comm0[0] ? lx_proc.comm0 : strrchr(lx_proc.exe, '/');
    name = name ? (name[0] == '/' ? name + 1 : name) : lx_proc.exe;
    size_t n = strnlen(name, 15);
    memcpy(out, name, n);
    out[n] = '\0';
}

/* prctl. Settings with no QNX counterpart are kept so that they read back
 * as set (programs check), but have no effect: the parent-death signal,
 * subreaper, timer slack, THP. no_new_privs lets a program without root
 * install seccomp filters, and stays across execve. Capabilities follow
 * capget (sys_proc.c). */
static struct {
    long pdeathsig, keepcaps, subreaper, no_new_privs, thp_disable, securebits;
    long timerslack, timerslack_default; /* the default: what the parent had at fork */
} pr = {.timerslack = 50000, .timerslack_default = 50000};

int lx_no_new_privs(void) { return pr.no_new_privs != 0; }
int lx_keepcaps(void) { return pr.keepcaps != 0; }

static struct lx_rlimit64 limits[LX_RLIM_NLIMITS]; /* below */
static unsigned limits_set;
static struct {
    uint32_t id[LX_NS_KINDS]; /* namespaces (below); 0: the initial one */
    uint32_t user_owner;
} nsk;

void lx_misc_carry(struct lx_carry *c)
{
    if (pr.no_new_privs)
        lx_carry_put(c, LX_CARRY_NNP, NULL, 0);
    if (uts.has_host)
        lx_carry_put(c, LX_CARRY_HOSTNAME, uts.host, sizeof(uts.host));
    if (uts.has_domain)
        lx_carry_put(c, LX_CARRY_DOMAINNAME, uts.domain, sizeof(uts.domain));
    lx_rss_peak(1);
    uint64_t rss[2] = {rss_self_kib, rss_kids_kib}; /* kept across execve */
    if (rss[0] || rss[1])
        lx_carry_put(c, LX_CARRY_RUSAGE, rss, sizeof(rss));
    if (tns_kids.id != TIMENS_INIT) /* the new program is in the children's namespace */
        lx_carry_put(c, LX_CARRY_TIMENS, &tns_kids, sizeof(tns_kids));
    for (int k = 0; k < LX_NS_KINDS; k++)
        if (nsk.id[k]) {
            lx_carry_put(c, LX_CARRY_NSIDS, &nsk, sizeof(nsk));
            break;
        }
    if (limits_set) { /* rlimits are kept across execve */
        struct {
            unsigned set;
            struct lx_rlimit64 l[LX_RLIM_NLIMITS];
        } k;
        k.set = limits_set;
        memcpy(k.l, limits, sizeof(limits));
        lx_carry_put(c, LX_CARRY_LIMITS, &k, sizeof(k));
    }
}

void lx_misc_carry_in(int tag, const void *data, size_t len)
{
    if (tag == LX_CARRY_NNP)
        pr.no_new_privs = 1;
    else if (tag == LX_CARRY_RUSAGE && len == 2 * sizeof(uint64_t))
    {
        memcpy(&rss_self_kib, data, 8);
        memcpy(&rss_kids_kib, (const char *)data + 8, 8);
    }
    else if (tag == LX_CARRY_NSIDS && len == sizeof(nsk))
        memcpy(&nsk, data, len);
    else if (tag == LX_CARRY_TIMENS && len == sizeof(tns_kids))
        memcpy(&tns_kids, data, len), tns_cur = tns_kids, tns_used = 1;
    else if (tag == LX_CARRY_HOSTNAME && len == sizeof(uts.host))
        memcpy(uts.host, data, len), uts.host[64] = 0, uts.has_host = 1;
    else if (tag == LX_CARRY_DOMAINNAME && len == sizeof(uts.domain))
        memcpy(uts.domain, data, len), uts.domain[64] = 0, uts.has_domain = 1;
    else if (tag == LX_CARRY_LIMITS && len == sizeof(unsigned) + 4 + sizeof(limits)) {
        memcpy(&limits_set, data, sizeof(unsigned));
        memcpy(limits, (const char *)data + 8, sizeof(limits));
        if (limits_set & (1u << LX_RLIMIT_NOFILE))
            lx_fd_soft = limits[LX_RLIMIT_NOFILE].rlim_cur < (uint64_t)lx_fd_base
                             ? (int)limits[LX_RLIMIT_NOFILE].rlim_cur : lx_fd_base;
#if LX_HOST_QNX
        if (limits_set & (1u << LX_RLIMIT_FSIZE))
            lx_fsize_lim = limits[LX_RLIMIT_FSIZE].rlim_cur;
#endif
    }
}

long lx_sys_prctl(long *a)
{
    struct lx_thread *t = lx_thread_self();
    switch (a[0]) {
    case LX_PR_SET_NAME: {
        const char *s = (const char *)a[1];
        size_t n = strnlen(s, sizeof(t->comm) - 1);
        memcpy(t->comm, s, n);
        t->comm[n] = '\0';
        return 0;
    }
    case LX_PR_GET_NAME:
        if (t->comm[0])
            memcpy((char *)a[1], t->comm, sizeof(t->comm));
        else
            lx_proc_comm((char *)a[1]);
        return 0;
    case LX_PR_SET_PDEATHSIG:
        if (a[1] < 0 || a[1] > LX_NSIG)
            return -LX_EINVAL;
        pr.pdeathsig = a[1];
        return 0;
    case LX_PR_GET_PDEATHSIG:
        *(int *)a[1] = (int)pr.pdeathsig;
        return 0;
    case LX_PR_GET_DUMPABLE:
        return 1;
    case LX_PR_SET_DUMPABLE:
        return a[1] == 0 || a[1] == 1 ? 0 : -LX_EINVAL;
    case LX_PR_GET_KEEPCAPS:
        return pr.keepcaps;
    case LX_PR_SET_KEEPCAPS:
        if (a[1] != 0 && a[1] != 1)
            return -LX_EINVAL;
        pr.keepcaps = a[1];
        return 0;
    case LX_PR_CAPBSET_READ:
        return lx_cap_bset(0, a[1]);
    case LX_PR_CAPBSET_DROP:
        return lx_cap_bset(1, a[1]);
    case LX_PR_SET_TIMERSLACK:
        pr.timerslack = a[1] > 0 ? a[1] : pr.timerslack_default;
        return 0;
    case LX_PR_GET_TIMERSLACK:
        return pr.timerslack;
    case LX_PR_SET_CHILD_SUBREAPER:
        pr.subreaper = a[1] != 0;
        return 0;
    case LX_PR_GET_CHILD_SUBREAPER:
        *(int *)a[1] = (int)pr.subreaper;
        return 0;
    case LX_PR_SET_NO_NEW_PRIVS:
        if (a[1] != 1 || a[2] || a[3] || a[4])
            return -LX_EINVAL;
        pr.no_new_privs = 1;
        return 0;
    case LX_PR_GET_NO_NEW_PRIVS:
        return a[1] || a[2] || a[3] || a[4] ? -LX_EINVAL : pr.no_new_privs;
    case LX_PR_GET_SECCOMP:
        return lx_seccomp_prctl(0, 0, 0);
    case LX_PR_SET_SECCOMP:
        return lx_seccomp_prctl(1, a[1], a[2]);
    case LX_PR_SET_THP_DISABLE:
        if (a[2] || a[3] || a[4])
            return -LX_EINVAL;
        pr.thp_disable = a[1] != 0;
        return 0;
    case LX_PR_GET_THP_DISABLE:
        return a[1] || a[2] || a[3] || a[4] ? -LX_EINVAL : pr.thp_disable;
    case LX_PR_CAP_AMBIENT: /* the ambient set stays empty */
        if (a[1] == LX_PR_CAP_AMBIENT_CLEAR_ALL)
            return a[2] || a[3] || a[4] ? -LX_EINVAL : 0;
        if (a[3] || a[4] || (unsigned long)a[2] > 40)
            return -LX_EINVAL;
        switch (a[1]) {
        case LX_PR_CAP_AMBIENT_IS_SET:
        case 3: /* LOWER */
            return 0;
        case 2: /* RAISE: not in the inheritable set */
            return -LX_EPERM;
        default:
            return -LX_EINVAL;
        }
    case 27: /* PR_GET_SECUREBITS */
        return pr.securebits;
    case 28: /* PR_SET_SECUREBITS: kept, not acted on */
        if (!lx_cap_has(8)) /* CAP_SETPCAP */
            return -LX_EPERM;
        if ((unsigned long)a[1] & ~0xffUL)
            return -LX_EINVAL;
        pr.securebits = a[1];
        return 0;
    default:
        LXLOG(1, "prctl option %ld not supported", a[0]);
        return -LX_EINVAL;
    }
}

/* x86_64 only: thread pointer setup. Not supported: guests run on aarch64. */
long lx_sys_arch_prctl(long *a)
{
    LXLOG(1, "arch_prctl(%#lx, %#lx) not supported", a[0], a[1]);
    return -LX_EINVAL;
}

static int rlimit_to_host(long r)
{
    switch (r) {
    case LX_RLIMIT_CPU: return RLIMIT_CPU;
    case LX_RLIMIT_FSIZE: return RLIMIT_FSIZE;
    case LX_RLIMIT_DATA: return RLIMIT_DATA;
    case LX_RLIMIT_STACK: return RLIMIT_STACK;
    case LX_RLIMIT_CORE: return RLIMIT_CORE;
    case LX_RLIMIT_NOFILE: return RLIMIT_NOFILE;
#ifdef RLIMIT_AS
    case LX_RLIMIT_AS: return RLIMIT_AS;
#endif
#ifdef RLIMIT_NPROC
    case LX_RLIMIT_NPROC: return RLIMIT_NPROC;
#endif
#ifdef RLIMIT_MEMLOCK
    case LX_RLIMIT_MEMLOCK: return RLIMIT_MEMLOCK;
#endif
    default: return -1;
    }
}

static uint64_t rl_to_lx(rlim_t v) { return v == RLIM_INFINITY ? LX_RLIM_INFINITY : (uint64_t)v; }
static rlim_t rl_to_host(uint64_t v) { return v == LX_RLIM_INFINITY ? RLIM_INFINITY : (rlim_t)v; }

/* Limits the guest set. Those on file size, core dumps and CPU time are the
 * host's own; the one on descriptors is kept by fd.c, below the runtime's;
 * the rest only read back (what they would limit includes the runtime). */
static struct lx_rlimit64 limits[LX_RLIM_NLIMITS];
static unsigned limits_set;

static long limit_get(long res, struct lx_rlimit64 *o)
{
    if (res < 0 || res >= LX_RLIM_NLIMITS)
        return -LX_EINVAL;
    if (limits_set & (1u << res)) {
        *o = limits[res];
        return 0;
    }
    int host = rlimit_to_host(res);
    struct rlimit r;
    if (res == LX_RLIMIT_RTPRIO || res == LX_RLIMIT_NICE) { /* what sched.c allows */
        o->rlim_cur = o->rlim_max =
            (uint64_t)(res == LX_RLIMIT_RTPRIO ? lx_sched_rtprio_limit() : lx_sched_nice_limit());
    } else if (res == LX_RLIMIT_NOFILE) { /* the slots above are the runtime's */
        o->rlim_cur = (uint64_t)lx_fd_soft;
        o->rlim_max = (uint64_t)lx_fd_base;
    } else if (host < 0 || getrlimit(host, &r) < 0) {
        o->rlim_cur = o->rlim_max = LX_RLIM_INFINITY;
    } else {
        o->rlim_cur = rl_to_lx(r.rlim_cur);
        o->rlim_max = rl_to_lx(r.rlim_max);
    }
    return 0;
}

/* RLIMIT_FSIZE: QNX has none (setrlimit says EINVAL, writes go on), so the
 * write calls apply it (sys_fs.c). */
uint64_t lx_fsize_lim = LX_RLIM_INFINITY;

#if LX_HOST_QNX
/* QNX raises SIGXCPU at the soft RLIMIT_CPU but does nothing at the hard
 * one, where Linux kills (SIGKILL), and its CPU-time timers do not fire:
 * with a hard limit set, a host thread looks at the process's CPU time
 * ten times a second. */
static uint64_t cpu_hard = LX_RLIM_INFINITY;
static int cpu_watching;
static pthread_mutex_t cpu_lock = PTHREAD_MUTEX_INITIALIZER;

static void *cpu_watch(void *unused)
{
    (void)unused;
    sigset_t all;
    sigfillset(&all);
    pthread_sigmask(SIG_BLOCK, &all, NULL);
    for (;;) {
        pthread_mutex_lock(&cpu_lock);
        uint64_t hard = cpu_hard;
        if (hard == LX_RLIM_INFINITY)
            cpu_watching = 0;
        pthread_mutex_unlock(&cpu_lock);
        if (hard == LX_RLIM_INFINITY)
            return NULL;
        struct timespec cpu;
        if (clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &cpu) == 0 && (uint64_t)cpu.tv_sec >= hard)
            kill(getpid(), SIGKILL);
        struct timespec tick = {0, 100000000};
        nanosleep(&tick, NULL);
    }
}

static void cpu_watch_set(uint64_t hard)
{
    pthread_mutex_lock(&cpu_lock);
    cpu_hard = hard;
    if (hard != LX_RLIM_INFINITY && !cpu_watching) {
        pthread_t t;
        pthread_attr_t at;
        pthread_attr_init(&at);
        pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
        if (pthread_create(&t, &at, cpu_watch, NULL) == 0)
            cpu_watching = 1;
        pthread_attr_destroy(&at);
    }
    pthread_mutex_unlock(&cpu_lock);
}
#endif

static long limit_set(long res, const struct lx_rlimit64 *n, const struct lx_rlimit64 *old)
{
    if (n->rlim_cur > n->rlim_max)
        return -LX_EINVAL;
    if (n->rlim_max > old->rlim_max && (res == LX_RLIMIT_NOFILE || !lx_cred_root()))
        return -LX_EPERM;
    if (res == LX_RLIMIT_NOFILE)
        lx_fd_soft = (int)n->rlim_cur;
#if LX_HOST_QNX
    else if (res == LX_RLIMIT_FSIZE)
        lx_fsize_lim = n->rlim_cur;
#endif
    else if (res == LX_RLIMIT_CORE || res == LX_RLIMIT_FSIZE || res == LX_RLIMIT_CPU) {
        struct rlimit h = {rl_to_host(n->rlim_cur), rl_to_host(n->rlim_max)};
        if (setrlimit(rlimit_to_host(res), &h) < 0)
            return lx_err(errno);
#if LX_HOST_QNX
        if (res == LX_RLIMIT_CPU)
            cpu_watch_set(n->rlim_max);
#endif
    }
    limits[res] = *n;
    limits_set |= 1u << res;
    return 0;
}

uint64_t lx_rlimit_cur(int res)
{
    struct lx_rlimit64 o;
    return limit_get(res, &o) ? LX_RLIM_INFINITY : o.rlim_cur;
}

long lx_sys_prlimit64(long *a)
{
    if (a[0] != 0 && a[0] != lx_getpid())
        return kill(lx_pid_in(a[0]), 0) < 0 && errno == ESRCH ? -LX_ESRCH : -LX_EPERM;
    struct lx_rlimit64 old, n;
    if (a[2])
        n = *(const struct lx_rlimit64 *)a[2];
    long e = limit_get(a[1], &old);
    if (!e && a[2])
        e = limit_set(a[1], &n, &old);
    if (!e && a[3])
        *(struct lx_rlimit64 *)a[3] = old;
    return e;
}

long lx_sys_getrlimit(long *a)
{
    long b[6] = {0, a[0], 0, a[1], 0, 0};
    return lx_sys_prlimit64(b);
}

long lx_sys_setrlimit(long *a)
{
    long b[6] = {0, a[0], a[1], 0, 0, 0};
    return a[1] ? lx_sys_prlimit64(b) : -LX_EFAULT;
}

/* The host's times and peak; the counters it does not keep stay zero. */
/* maxrss. Linux keeps the peak resident size of a process, and the
 * largest of its waited-for children's (theirs including their own
 * children's), across execve; a forked child starts with its parent's peak
 * and no children's. QNX's getrusage has neither: the peak is sampled from
 * the host's figure (at most every 5 ms, and as the process exits or
 * execs), the children's comes in their exit notes (busy.c). Sampling
 * walks the whole address space (DCMD_PROC_PAGEDATA): at an exit or execve
 * it is skipped once there is a figure, unless the runtime has committed
 * another MiB of anonymous memory for the program since the last sample
 * (QNX commits memory when it is mapped or made accessible, always through
 * the runtime) or the program has used 100 ms of CPU since it started: a
 * fork child that execs or exits at once keeps its parent's peak, as
 * Linux's starts with it. */

static uint64_t cpu_ns(void)
{
    struct timespec cpu = {1, 0};
    clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &cpu);
    return (uint64_t)cpu.tv_sec * 1000000000u + (uint64_t)cpu.tv_nsec;
}

void lx_rss_program_starts(void)
{
    rss_cpu0_ns = cpu_ns();
    rss_grown_seen = __atomic_load_n(&lx_anon_grown, __ATOMIC_RELAXED); /* (the runtime's own start) */
}

uint64_t lx_rss_peak(int with_children)
{
#if LX_HOST_QNX
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t now = (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec;
    int sample = now - rss_when_ns > 5000000u;
    uint64_t grown = __atomic_load_n(&lx_anon_grown, __ATOMIC_RELAXED);
    if (with_children)
        sample = !rss_self_kib || grown - rss_grown_seen >= (1u << 20) || cpu_ns() - rss_cpu0_ns >= 100000000u;
    uint64_t rss;
    if (sample && lx_host_rss_self(&rss) == 0) {
        rss_when_ns = now;
        rss_grown_seen = grown;
        if (rss / 1024 > rss_self_kib)
            rss_self_kib = rss / 1024;
    }
#endif
    return with_children && rss_kids_kib > rss_self_kib ? rss_kids_kib : rss_self_kib;
}

void lx_rss_child(uint64_t kib)
{
    if (kib > rss_kids_kib)
        rss_kids_kib = kib;
}

long lx_sys_getrusage(long *a)
{
    int who;
    switch ((int)a[0]) {
    case 0: who = RUSAGE_SELF; break;
    case -1: who = RUSAGE_CHILDREN; break;
#ifdef RUSAGE_THREAD
    case 1: who = RUSAGE_THREAD; break;
#else
    case 1: who = RUSAGE_SELF; break; /* no per-thread figures on this host */
#endif
    default: return -LX_EINVAL;
    }
    struct rusage h;
    struct lx_rusage o;
    memset(&o, 0, sizeof(o));
    if (getrusage(who, &h) == 0) {
        o.utime.tv_sec = h.ru_utime.tv_sec;
        o.utime.tv_usec = h.ru_utime.tv_usec;
        o.stime.tv_sec = h.ru_stime.tv_sec;
        o.stime.tv_usec = h.ru_stime.tv_usec;
        o.maxrss = h.ru_maxrss;
    }
#if LX_HOST_QNX
    /* The host's process record has the times: its own, and its waited-for
     * children's. */
    struct lx_hproc hp;
    if ((int)a[0] != 1 && lx_host_proc(getpid(), &hp) == 0) {
        uint64_t u = a[0] ? hp.cutime_ns : hp.utime_ns, s = a[0] ? hp.cstime_ns : hp.stime_ns;
        o.utime.tv_sec = (int64_t)(u / 1000000000u);
        o.utime.tv_usec = (int64_t)(u % 1000000000u / 1000);
        o.stime.tv_sec = (int64_t)(s / 1000000000u);
        o.stime.tv_usec = (int64_t)(s % 1000000000u / 1000);
    }
    o.maxrss = (int64_t)((int)a[0] < 0 ? rss_kids_kib : lx_rss_peak(0));
#endif
    struct timespec ts;
    if ((int)a[0] >= 0 && !o.utime.tv_sec && !o.utime.tv_usec && !o.stime.tv_sec && !o.stime.tv_usec &&
        clock_gettime(a[0] ? CLOCK_THREAD_CPUTIME_ID : CLOCK_PROCESS_CPUTIME_ID, &ts) == 0) {
        o.utime.tv_sec = ts.tv_sec; /* a host that fills in no times: its CPU clock, all as user time */
        o.utime.tv_usec = ts.tv_nsec / 1000;
    }
    *(struct lx_rusage *)a[1] = o;
    return 0;
}

/* struct tms: CPU times in ticks of 10 ms (Linux's USER_HZ). */
long lx_sys_times(long *a)
{
    if (a[0]) {
        struct lx_rusage r, k;
        long b[6] = {0, (long)&r, 0, 0, 0, 0}, c[6] = {-1, (long)&k, 0, 0, 0, 0};
        lx_sys_getrusage(b); /* with its stand-in for a host that fills in no times */
        lx_sys_getrusage(c);
        int64_t *o = (int64_t *)a[0];
        o[0] = r.utime.tv_sec * 100 + r.utime.tv_usec / 10000;
        o[1] = r.stime.tv_sec * 100 + r.stime.tv_usec / 10000;
        o[2] = k.utime.tv_sec * 100 + k.utime.tv_usec / 10000;
        o[3] = k.stime.tv_sec * 100 + k.stime.tv_usec / 10000;
    }
    return (long)(lx_host_uptime_ns() / 10000000u);
}

/* ---- time -------------------------------------------------------------- */

/* Time namespaces (CLONE_NEWTIME): offsets to CLOCK_MONOTONIC and
 * CLOCK_BOOTTIME (and their variants), applied here, where every clock
 * call comes (there is no vDSO). unshare makes a namespace for the
 * children, whose offsets /proc/self/timens_offsets sets until a process
 * is in it; the children of a fork, and this process after an execve, are
 * in it. A namespace is its id and offsets: the descriptor of
 * /proc/self/ns/time carries both, for setns. */

static int64_t tns_off(long lxclk)
{
    switch (lxclk) {
    case LX_CLOCK_MONOTONIC: case LX_CLOCK_MONOTONIC_RAW: case LX_CLOCK_MONOTONIC_COARSE:
        return tns_cur.mono_ns;
    case LX_CLOCK_BOOTTIME: case 9: /* CLOCK_BOOTTIME_ALARM */
        return tns_cur.boot_ns;
    default:
        return 0;
    }
}

int64_t lx_timens_boot_ns(void) { return tns_cur.boot_ns; }

/* A host time of `lxclk` as the guest sees it (dir 1), or back (dir -1). */
void lx_timens_adjust(long lxclk, struct timespec *ts, int dir)
{
    int64_t off = tns_off(lxclk);
    if (!off)
        return;
    int64_t ns = (int64_t)ts->tv_sec * 1000000000 + ts->tv_nsec + dir * off;
    if (ns < 0)
        ns = 0;
    ts->tv_sec = ns / 1000000000;
    ts->tv_nsec = ns % 1000000000;
}

void lx_timens_get(struct lx_timens *cur, struct lx_timens *kids)
{
    if (cur)
        *cur = tns_cur;
    if (kids)
        *kids = tns_kids;
}

void lx_timens_unshare(void)
{
    uint64_t id;
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    id = TIMENS_INIT + 16 + (((uint64_t)getpid() * 2654435761u) ^ (uint64_t)t.tv_nsec) % 1000000;
    tns_kids = (struct lx_timens){id, 0, 0};
    tns_used = 0;
}

/* /proc/self/timens_offsets: "<clock> <seconds> <nanoseconds>" lines,
 * the clock monotonic or boottime, by name or number. */
long lx_timens_set_offsets(const char *text)
{
    if (tns_kids.id == tns_cur.id || tns_used)
        return -LX_EACCES; /* not a new namespace, or one a process is in */
    struct lx_timens n = tns_kids;
    for (const char *p = text; *p;) {
        char name[16];
        long long s, nsec;
        int used = 0;
        while (*p == '\n' || *p == ' ')
            p++;
        if (!*p)
            break;
        if (sscanf(p, "%15s %lld %lld%n", name, &s, &nsec, &used) != 3)
            return -LX_EINVAL;
        if (nsec < 0 || nsec >= 1000000000 || s > 4000000000LL * 365 || s < -4000000000LL * 365)
            return -LX_EINVAL;
        int64_t v = (int64_t)s * 1000000000 + nsec;
        if (!strcmp(name, "monotonic") || !strcmp(name, "1"))
            n.mono_ns = v;
        else if (!strcmp(name, "boottime") || !strcmp(name, "7"))
            n.boot_ns = v;
        else
            return -LX_EINVAL;
        p += used;
    }
    /* No clock may read below zero in the namespace. */
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    int64_t base = (int64_t)now.tv_sec * 1000000000 + now.tv_nsec;
    if (base + n.mono_ns < 0 || base + n.boot_ns < 0)
        return -LX_ERANGE;
    tns_kids = n;
    return 0;
}

/* setns into the namespace a descriptor of /proc/PID/ns/time names. */
long lx_timens_setns(const struct lx_timens *ns)
{
    if (!lx_cap_has(21 /* CAP_SYS_ADMIN */))
        return -LX_EPERM;
    tns_cur = tns_kids = *ns;
    tns_used = 1;
    return 0;
}

/* The other kinds: the ids of a Linux kernel's initial namespaces, and a
 * new id for each kind this process unshared (a new one is this process's
 * and its children's; others cannot see it). Kept across execve. */
static const struct {
    const char *name;
    unsigned long flag;
    uint32_t init;
} ns_kinds[LX_NS_KINDS] = {
    [LX_NS_CGROUP] = {"cgroup", 0x02000000ul, 4026531835u}, [LX_NS_IPC] = {"ipc", 0x08000000ul, 4026531839u},
    [LX_NS_MNT] = {"mnt", 0x00020000ul, 4026531841u},       [LX_NS_NET] = {"net", 0x40000000ul, 4026531840u},
    [LX_NS_PID] = {"pid", 0x20000000ul, 4026531836u},       [LX_NS_USER] = {"user", 0x10000000ul, 4026531837u},
    [LX_NS_UTS] = {"uts", 0x04000000ul, 4026531838u},
};
int lx_ns_kind(const char *name)
{
    if (!strcmp(name, "pid_for_children"))
        return LX_NS_PID;
    for (int k = 0; k < LX_NS_KINDS; k++)
        if (!strcmp(name, ns_kinds[k].name))
            return k;
    return -1;
}

unsigned long lx_ns_flag(int kind) { return ns_kinds[kind].flag; }
uint64_t lx_ns_id(int kind) { return nsk.id[kind] ? nsk.id[kind] : ns_kinds[kind].init; }
uint64_t lx_ns_init_id(int kind) { return ns_kinds[kind].init; }
int lx_ns_initial(int kind) { return !nsk.id[kind]; }
uint32_t lx_ns_user_owner(void) { return nsk.user_owner; }

void lx_ns_renew(unsigned long flags)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    uint32_t h = (uint32_t)getpid() * 2654435761u ^ (uint32_t)t.tv_nsec;
    for (int k = 0; k < LX_NS_KINDS; k++) {
        if (!(flags & ns_kinds[k].flag))
            continue;
        if (k == LX_NS_USER)
            nsk.user_owner = (uint32_t)lx_sys_geteuid(NULL);
        h = h * 1103515245u + 12345u;
        nsk.id[k] = 4026532000u + h % 200000000u; /* past the initial ones */
    }
}

/* A Linux clock id as the host's, or -EINVAL. Negative ids are CPU-time
 * clocks (clock_getcpuclockid, pthread_getcpuclockid): ~pid << 3, plus 4
 * for a thread, plus the kind (0-2). */
long lx_clock_id(long c, clockid_t *out)
{
    if (c < 0) {
        long id = ~(c >> 3);
        if ((c & 3) == 3)
            return -LX_EINVAL;
        if (c & 4) { /* a thread of this process */
            struct lx_thread *t = id ? lx_thread_find((int)id) : lx_thread_self();
            if (!t)
                return -LX_EINVAL;
            if (t == lx_thread_self())
                *out = CLOCK_THREAD_CPUTIME_ID;
            else if (pthread_getcpuclockid(t->pt, out) != 0)
                return -LX_EINVAL;
            return 0;
        }
        if (id == 0 || id == lx_getpid())
            *out = CLOCK_PROCESS_CPUTIME_ID;
        else if (clock_getcpuclockid(lx_pid_in(id), out) != 0)
            return -LX_EINVAL;
        return 0;
    }
    switch (c) {
    case LX_CLOCK_REALTIME:
    case LX_CLOCK_REALTIME_COARSE:
    case 8:  /* CLOCK_REALTIME_ALARM */
    case 11: /* CLOCK_TAI: no TAI offset set, as on a fresh Linux */
        *out = CLOCK_REALTIME;
        return 0;
    case LX_CLOCK_MONOTONIC:
    case LX_CLOCK_MONOTONIC_RAW:
    case LX_CLOCK_MONOTONIC_COARSE:
    case LX_CLOCK_BOOTTIME:
    case 9: /* CLOCK_BOOTTIME_ALARM */
        *out = CLOCK_MONOTONIC;
        return 0;
    case LX_CLOCK_PROCESS_CPUTIME_ID: *out = CLOCK_PROCESS_CPUTIME_ID; return 0;
    case LX_CLOCK_THREAD_CPUTIME_ID: *out = CLOCK_THREAD_CPUTIME_ID; return 0;
    default: return -LX_EINVAL;
    }
}

long lx_sys_clock_gettime(long *a)
{
    clockid_t c;
    long e = lx_clock_id(a[0], &c);
    if (e)
        return e;
    struct timespec ts;
    if (clock_gettime(c, &ts) < 0)
        return lx_err(errno);
    lx_timens_adjust(a[0], &ts, 1);
    struct lx_timespec *o = (struct lx_timespec *)a[1];
    o->tv_sec = ts.tv_sec;
    o->tv_nsec = ts.tv_nsec;
    return 0;
}

long lx_sys_clock_getres(long *a)
{
    clockid_t c;
    long e = lx_clock_id(a[0], &c);
    if (e)
        return e;
    struct timespec ts;
    if (clock_getres(c, &ts) < 0)
        return lx_err(errno);
    if (a[1]) {
        struct lx_timespec *o = (struct lx_timespec *)a[1];
        o->tv_sec = ts.tv_sec;
        o->tv_nsec = ts.tv_nsec;
    }
    return 0;
}

long lx_sys_clock_settime(long *a)
{
    clockid_t c;
    long e = lx_clock_id(a[0], &c);
    if (e)
        return e;
    const struct lx_timespec *in = (const struct lx_timespec *)a[1];
    if (c != CLOCK_REALTIME || in->tv_nsec < 0 || in->tv_nsec >= 1000000000 || in->tv_sec < 0)
        return -LX_EINVAL;
    if (!lx_cred_root())
        return -LX_EPERM;
    struct timespec ts = {.tv_sec = in->tv_sec, .tv_nsec = in->tv_nsec};
    LX_RET(clock_settime(CLOCK_REALTIME, &ts));
}

long lx_sys_clock_nanosleep(long *a)
{
    clockid_t c;
    long e = lx_clock_id(a[0], &c);
    if (e)
        return e;
    if (c == CLOCK_THREAD_CPUTIME_ID)
        return -LX_EOPNOTSUPP; /* as Linux: no sleeping on one's own CPU time */
    const struct lx_timespec *in = (const struct lx_timespec *)a[2];
    if (in->tv_nsec < 0 || in->tv_nsec >= 1000000000 || in->tv_sec < 0)
        return -LX_EINVAL;
    struct timespec req = {.tv_sec = in->tv_sec, .tv_nsec = in->tv_nsec}, rem;
    int flags = (a[1] & LX_TIMER_ABSTIME) ? TIMER_ABSTIME : 0;
    if (flags)
        lx_timens_adjust(a[0], &req, -1);
    int r = clock_nanosleep(c, flags, &req, &rem);
    if (r == EINTR && a[3] && !flags) {
        struct lx_timespec *o = (struct lx_timespec *)a[3];
        o->tv_sec = rem.tv_sec;
        o->tv_nsec = rem.tv_nsec;
    }
    return r ? lx_err(r) : 0; /* clock_nanosleep returns the error number */
}

/* adjtimex: the host clock is not disciplined from here. The state the
 * guest sets is kept and read back; ADJ_SETOFFSET steps the clock. */
struct lx_timex {
    uint32_t modes;
    int32_t pad0;
    int64_t offset, freq, maxerror, esterror;
    int32_t status, pad1;
    int64_t constant, precision, tolerance;
    struct lx_timeval time;
    int64_t tick, ppsfreq, jitter;
    int32_t shift, pad2;
    int64_t stabil, jitcnt, calcnt, errcnt, stbcnt;
    int32_t tai;
    int32_t pad3[11];
};
_Static_assert(sizeof(struct lx_timex) == 208, "struct timex");

#define ADJ_OFFSET 0x0001
#define ADJ_FREQUENCY 0x0002
#define ADJ_MAXERROR 0x0004
#define ADJ_ESTERROR 0x0008
#define ADJ_STATUS 0x0010
#define ADJ_TIMECONST 0x0020
#define ADJ_TAI 0x0080
#define ADJ_SETOFFSET 0x0100
#define ADJ_MICRO 0x1000
#define ADJ_NANO 0x2000
#define ADJ_TICK 0x4000
#define ADJ_ADJTIME 0x8000
#define ADJ_OFFSET_SINGLESHOT 0x8001
#define ADJ_OFFSET_SS_READ 0xa001
#define STA_UNSYNC 0x0040
#define STA_NANO 0x2000
#define STA_RONLY 0xff00 /* set by the kernel only (PPS state, NANO, MODE, CLK) */

static struct {
    int64_t offset, freq, maxerror, esterror, constant, tick;
    int32_t status, tai;
} tx = {0, 0, 16000000, 16000000, 2, 10000, STA_UNSYNC, 0};
static pthread_mutex_t tx_lock = PTHREAD_MUTEX_INITIALIZER;

void lx_misc_fork(int phase)
{
    if (phase == LX_FORK_PREPARE) {
        /* The child starts with this process's peak: taken here once,
         * not by every child as it exits (lx_rss_peak). */
        if (!rss_self_kib)
            lx_rss_peak(0);
        pthread_mutex_lock(&tx_lock);
    } else if (phase == LX_FORK_PARENT) {
        tns_used = 1; /* the child is in the children's time namespace */
        pthread_mutex_unlock(&tx_lock);
    } else {
        pthread_mutex_init(&tx_lock, NULL);
        rss_kids_kib = 0; /* a new process: no children yet */
        rss_cpu0_ns = 0;  /* and its CPU time starts at 0 */
        tns_cur = tns_kids;
        tns_used = 1;
        /* As Linux's fork: no parent-death signal, not a subreaper, and the
         * timer slack the parent had becomes the default. */
        pr.pdeathsig = 0;
        pr.subreaper = 0;
        pr.timerslack_default = pr.timerslack;
#if LX_HOST_QNX
        pthread_mutex_init(&cpu_lock, NULL); /* the watcher was the parent's */
        cpu_watching = 0;
        if (cpu_hard != LX_RLIM_INFINITY)
            cpu_watch_set(cpu_hard);
#endif
    }
}

static long do_adjtimex(struct lx_timex *t)
{
    struct lx_timex in = *t;
    uint32_t m = in.modes;
    if (m & ADJ_ADJTIME) {
        if ((m & ADJ_OFFSET_SINGLESHOT) != ADJ_OFFSET_SINGLESHOT || (m & ~(uint32_t)ADJ_OFFSET_SS_READ))
            return -LX_EINVAL;
        if (m != ADJ_OFFSET_SS_READ && !lx_cred_root())
            return -LX_EPERM;
    } else {
        if (m && !lx_cred_root())
            return -LX_EPERM;
        if ((m & ADJ_TICK) && (in.tick < 900000 / 100 || in.tick > 1100000 / 100))
            return -LX_EINVAL;
        if ((m & ADJ_SETOFFSET) &&
            (in.time.tv_usec < 0 || in.time.tv_usec >= ((m & ADJ_NANO) ? 1000000000 : 1000000)))
            return -LX_EINVAL;
    }
    pthread_mutex_lock(&tx_lock);
    if (!(m & ADJ_ADJTIME)) {
        if (m & ADJ_NANO)
            tx.status |= STA_NANO;
        if (m & ADJ_MICRO)
            tx.status &= ~STA_NANO;
        if (m & ADJ_STATUS)
            tx.status = (tx.status & STA_RONLY) | (in.status & ~STA_RONLY);
        if (m & ADJ_FREQUENCY)
            tx.freq = in.freq;
        if (m & ADJ_MAXERROR)
            tx.maxerror = in.maxerror;
        if (m & ADJ_ESTERROR)
            tx.esterror = in.esterror;
        if (m & ADJ_TIMECONST)
            tx.constant = in.constant;
        if (m & ADJ_TAI)
            tx.tai = (int32_t)in.constant;
        if (m & ADJ_OFFSET)
            tx.offset = in.offset;
        if (m & ADJ_TICK)
            tx.tick = in.tick;
        if (m & ADJ_SETOFFSET) {
            struct timespec now;
            clock_gettime(CLOCK_REALTIME, &now);
            int64_t ns = (int64_t)now.tv_sec * 1000000000 + now.tv_nsec + in.time.tv_sec * 1000000000LL +
                         in.time.tv_usec * ((m & ADJ_NANO) ? 1 : 1000);
            now.tv_sec = ns / 1000000000;
            now.tv_nsec = ns % 1000000000;
            if (clock_settime(CLOCK_REALTIME, &now) < 0) {
                long err = lx_err(errno);
                pthread_mutex_unlock(&tx_lock);
                return err;
            }
        }
    }
    struct timespec now;
    clock_gettime(CLOCK_REALTIME, &now);
    struct lx_timex o;
    memset(&o, 0, sizeof(o));
    o.modes = in.modes;
    o.offset = tx.offset;
    o.freq = tx.freq;
    o.maxerror = tx.maxerror;
    o.esterror = tx.esterror;
    o.status = tx.status;
    o.constant = tx.constant;
    o.precision = 1;
    o.tolerance = 32768000; /* 500 ppm */
    o.time.tv_sec = now.tv_sec;
    o.time.tv_usec = (tx.status & STA_NANO) ? now.tv_nsec : now.tv_nsec / 1000;
    o.tick = tx.tick;
    o.tai = tx.tai;
    int state = (tx.status & STA_UNSYNC) ? 5 : 0; /* TIME_ERROR, TIME_OK */
    pthread_mutex_unlock(&tx_lock);
    *t = o;
    return state;
}

long lx_sys_adjtimex(long *a) { return do_adjtimex((struct lx_timex *)a[0]); }

long lx_sys_clock_adjtime(long *a)
{
    clockid_t c;
    long e = lx_clock_id(a[0], &c);
    if (e)
        return e;
    if (a[0] != LX_CLOCK_REALTIME)
        return -LX_EOPNOTSUPP;
    return do_adjtimex((struct lx_timex *)a[1]);
}

long lx_sys_nanosleep(long *a)
{
    long b[6] = {LX_CLOCK_MONOTONIC, 0, a[0], a[1], 0, 0};
    return lx_sys_clock_nanosleep(b);
}

long lx_sys_gettimeofday(long *a)
{
    if (a[0]) {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        struct lx_timeval *tv = (struct lx_timeval *)a[0];
        tv->tv_sec = ts.tv_sec;
        tv->tv_usec = ts.tv_nsec / 1000;
    }
    if (a[1]) { /* struct timezone: UTC, as the kernel keeps it unless told */
        int32_t *tz = (int32_t *)a[1];
        tz[0] = 0;
        tz[1] = 0;
    }
    return 0;
}

/* getrandom: the host's /dev/urandom (on QNX the random resource manager),
 * through one descriptor kept in the runtime's band. Opening it for every
 * call costs several times the read itself, and OpenSSL, Python and hash
 * tables ask often. A forked child shares the descriptor, which is fine
 * for a device with no position. */
static int random_fd = -1;
static pthread_once_t random_once = PTHREAD_ONCE_INIT;

static void random_open(void)
{
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd >= 0)
        random_fd = lx_fd_hide(fd);
}

long lx_sys_getrandom(long *a)
{
    /* GRND_NONBLOCK, GRND_RANDOM, GRND_INSECURE; the last two exclude each
     * other. The host's source never blocks, so all read the same. */
    unsigned int fl = (unsigned int)a[2];
    if ((fl & ~7u) || (fl & 6u) == 6u)
        return -LX_EINVAL;
    pthread_once(&random_once, random_open);
    if (random_fd < 0)
        return -LX_ENOSYS; /* callers then try /dev/urandom themselves */
    lx_lazy_ready((void *)a[0], (size_t)a[1]);
    LX_RET(read(random_fd, (void *)a[0], (size_t)a[1]));
}

/* ---- interval timers ---------------------------------------------------- */

static int itimer_to_host(long w)
{
    switch (w) {
    case LX_ITIMER_REAL: return ITIMER_REAL;
    case LX_ITIMER_VIRTUAL: return ITIMER_VIRTUAL;
    case LX_ITIMER_PROF: return ITIMER_PROF;
    default: return -1;
    }
}

static void itv_to_lx(const struct itimerval *h, struct lx_itimerval *l)
{
    l->it_interval.tv_sec = h->it_interval.tv_sec;
    l->it_interval.tv_usec = h->it_interval.tv_usec;
    l->it_value.tv_sec = h->it_value.tv_sec;
    l->it_value.tv_usec = h->it_value.tv_usec;
}

#if LX_HOST_QNX
/* ITIMER_VIRTUAL and ITIMER_PROF (profilers: gprof, Go's pprof), which QNX
 * lacks. QNX allows one timer on a process's CPU-time clock, so both share
 * it: each keeps its expiry in CPU time, the timer is set for the earlier,
 * and when it fires (the runtime's own signal, lx_itimer_fire) the ones
 * due raise SIGVTALRM or SIGPROF and go round again. Both count user and
 * system time, which QNX keeps as one figure; QNX checks such timers at
 * its own pace, so they fire less evenly than on Linux. Not inherited by a
 * fork, as on Linux. */
static timer_t cpu_tm;
static int cpu_tm_made;
static int64_t it_exp[2], it_int[2]; /* CPU-time ns; an expiry of 0: off */
static uint32_t it_lock;

static int64_t cpu_now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts);
    return (int64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}

static int it_trylock(void)
{
    uint32_t z = 0;
    return __atomic_compare_exchange_n(&it_lock, &z, 1, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED);
}
static void it_unlock(void) { __atomic_store_n(&it_lock, 0, __ATOMIC_RELEASE); }

/* Under the lock: raise what is due, then set the timer for what is next. */
static void it_run(void)
{
    int64_t now = cpu_now(), next = 0;
    for (int i = 0; i < 2; i++) {
        if (it_exp[i] && it_exp[i] <= now) {
            lx_signal_raise(NULL, i ? LX_SIGPROF : LX_SIGVTALRM, NULL);
            it_exp[i] = it_int[i] ? it_exp[i] + it_int[i] * ((now - it_exp[i]) / it_int[i] + 1) : 0;
        }
        if (it_exp[i] && (!next || it_exp[i] < next))
            next = it_exp[i];
    }
    struct itimerspec s = {{0, 0}, {0, 0}};
    if (next) {
        int64_t d = next - now;
        s.it_value.tv_sec = d / 1000000000;
        s.it_value.tv_nsec = d % 1000000000;
    }
    timer_settime(cpu_tm, 0, &s, NULL);
}

/* The shared timer fired (signal.c, in a handler). */
void lx_itimer_fire(void)
{
    if (!it_trylock())
        return; /* a setitimer is under way, and it looks again when done */
    it_run();
    it_unlock();
}

void lx_itimer_after_fork(void)
{
    cpu_tm_made = 0;
    it_exp[0] = it_exp[1] = it_int[0] = it_int[1] = 0;
    it_unlock();
}

static int64_t tv_ns(const struct lx_timeval *v) { return (int64_t)v->tv_sec * 1000000000 + (int64_t)v->tv_usec * 1000; }

static void ns_tv(int64_t ns, struct lx_timeval *v)
{
    ns = (ns + 999) / 1000; /* microseconds, rounded up as Linux does */
    v->tv_sec = ns / 1000000;
    v->tv_usec = ns % 1000000;
}

static long cpu_itimer(int i, const struct lx_itimerval *nv, struct lx_itimerval *ov)
{
    if (nv && (nv->it_value.tv_usec < 0 || nv->it_value.tv_usec >= 1000000 || nv->it_interval.tv_usec < 0 ||
               nv->it_interval.tv_usec >= 1000000 || nv->it_value.tv_sec < 0 || nv->it_interval.tv_sec < 0))
        return -LX_EINVAL;
    /* The runtime's signal is blocked here, so its handler cannot find
     * the lock taken by this thread. */
    sigset_t own, old;
    sigemptyset(&own);
    sigaddset(&own, lx_signal_own());
    pthread_sigmask(SIG_BLOCK, &own, &old);
    while (!it_trylock())
        sched_yield();
    long r = 0;
    if (!cpu_tm_made) {
        struct sigevent ev;
        memset(&ev, 0, sizeof(ev));
        ev.sigev_notify = SIGEV_SIGNAL;
        ev.sigev_signo = lx_signal_own();
        ev.sigev_value.sival_int = LX_ITIMER_COOKIE;
        cpu_tm_made = timer_create(CLOCK_PROCESS_CPUTIME_ID, &ev, &cpu_tm) == 0;
    }
    if (!cpu_tm_made) {
        r = nv ? -LX_EINVAL : 0;
        if (ov)
            memset(ov, 0, sizeof(*ov));
    } else {
        int64_t now = cpu_now();
        if (ov) {
            ns_tv(it_exp[i] ? (it_exp[i] > now ? it_exp[i] - now : 1000) : 0, &ov->it_value);
            ns_tv(it_int[i], &ov->it_interval);
        }
        if (nv) {
            int64_t v = tv_ns(&nv->it_value);
            it_exp[i] = v ? now + v : 0;
            it_int[i] = tv_ns(&nv->it_interval);
        }
        /* Also for a getitimer: the timer may have fired while the lock was
         * held here (or on another thread), and lx_itimer_fire gave up. */
        it_run();
    }
    it_unlock();
    pthread_sigmask(SIG_SETMASK, &old, NULL);
    return r;
}
#else
void lx_itimer_after_fork(void) {} /* the Linux test host's kernel has them all */
#endif

long lx_sys_getitimer(long *a)
{
#if LX_HOST_QNX
    if (a[0] == LX_ITIMER_VIRTUAL || a[0] == LX_ITIMER_PROF) {
        struct lx_itimerval v;
        long e = cpu_itimer(a[0] == LX_ITIMER_PROF, NULL, &v);
        if (e)
            return e;
        *(struct lx_itimerval *)a[1] = v; /* may fault: EFAULT */
        return 0;
    }
#endif
    int w = itimer_to_host(a[0]);
    if (w < 0)
        return -LX_EINVAL;
    struct itimerval h;
    if (getitimer(w, &h) < 0) {
        if (errno != EINVAL)
            return lx_err(errno);
        memset(&h, 0, sizeof(h)); /* QNX: a process that never set one; Linux: all zero */
    }
    itv_to_lx(&h, (struct lx_itimerval *)a[1]);
    return 0;
}

long lx_sys_setitimer(long *a)
{
#if LX_HOST_QNX
    if (a[0] == LX_ITIMER_VIRTUAL || a[0] == LX_ITIMER_PROF) {
        struct lx_itimerval nv = {{0, 0}, {0, 0}}, ov;
        if (a[1])
            nv = *(const struct lx_itimerval *)a[1]; /* may fault: EFAULT */
        long e = cpu_itimer(a[0] == LX_ITIMER_PROF, &nv, &ov);
        if (e)
            return e;
        if (a[2])
            *(struct lx_itimerval *)a[2] = ov;
        return 0;
    }
#endif
    int w = itimer_to_host(a[0]);
    if (w < 0)
        return -LX_EINVAL;
    struct itimerval h = {0}, old;
    if (a[1]) {
        const struct lx_itimerval *l = (const struct lx_itimerval *)a[1];
        h.it_interval.tv_sec = (time_t)l->it_interval.tv_sec;
        h.it_interval.tv_usec = (suseconds_t)l->it_interval.tv_usec;
        h.it_value.tv_sec = (time_t)l->it_value.tv_sec;
        h.it_value.tv_usec = (suseconds_t)l->it_value.tv_usec;
    }
    if (setitimer(w, &h, &old) < 0)
        return lx_err(errno);
    if (a[2])
        itv_to_lx(&old, (struct lx_itimerval *)a[2]);
    return 0;
}

long lx_sys_alarm(long *a) { return alarm((unsigned)a[0]); }
