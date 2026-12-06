/* Scheduling and resource controls: how a Linux workload shares a QNX
 * system with real-time work.
 *
 *   CPUs      `qsl-exec -m CPUS` confines the guest to those CPUs with a
 *             QNX runmask, inherited by its threads and children, so a
 *             Linux build or browser never runs on the cores a control loop
 *             owns. sched_setaffinity narrows it further, never wider; what
 *             the guest sees in sched_getaffinity is what it may use.
 *   Priority  Linux's policies map onto QNX priorities around the priority
 *             qsl-exec started at (the base): SCHED_OTHER runs at the base,
 *             lowered by a positive nice value; SCHED_FIFO and SCHED_RR at
 *             base + their priority (1-99). `-p MAX` is the highest QNX
 *             priority the guest may take (default: the base, so a Linux
 *             program cannot raise itself above what started it). Above it
 *             a request fails with EPERM, as a Linux kernel refuses one over
 *             RLIMIT_RTPRIO, which the guest is told is MAX - base.
 *   Abilities The QNX abilities a Linux program never needs are denied and
 *             locked for qsl-exec and everything it starts: I/O privileges,
 *             interrupts, physical and special memory, setting the clock,
 *             rebooting, power and CPU modes, path-space registration,
 *             tracing and debugging other processes. Root inside a distro
 *             then cannot reach the hardware or the QNX system around it;
 *             priorities above 63 (QNX's unprivileged limit) are allowed
 *             only up to MAX. (`-U` keeps the abilities, for debugging.)
 *
 * Threads are the guest's own: other processes' scheduling is not changed
 * (EPERM), as under a Linux user without CAP_SYS_NICE.
 */
#define _GNU_SOURCE /* Linux host: CPU_SET, pthread_*affinity_np */
#include "lx_sys.h"

#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#ifdef __QNX__
#include <dlfcn.h>
#include <sys/neutrino.h>
#include <sys/procmgr.h>
#include <sys/syspage.h>
#endif

#define LX_SCHED_OTHER 0
#define LX_SCHED_FIFO 1
#define LX_SCHED_RR 2
#define LX_SCHED_BATCH 3
#define LX_SCHED_IDLE 5
#define LX_SCHED_DEADLINE 6
#define LX_SCHED_RESET_ON_FORK 0x40000000
#define LX_PRIO_PROCESS 0
#define LX_PRIO_PGRP 1
#define LX_PRIO_USER 2
#define MAX_CPUS 64

static int base_prio = 10, max_prio = 10;
static uint64_t allowed = ~0ull; /* CPUs the guest may use (bit n = CPU n) */

static int ncpus(void)
{
#ifdef __QNX__
    int n = _syspage_ptr->num_cpu;
#else
    int n = (int)sysconf(_SC_NPROCESSORS_ONLN);
#endif
    return n < 1 ? 1 : n > MAX_CPUS ? MAX_CPUS : n;
}

static uint64_t all_cpus(void) { return ncpus() == 64 ? ~0ull : (1ull << ncpus()) - 1; }

/* ---- the host side ------------------------------------------------------ */

/* Set (mask != 0) and read a thread's CPUs; the inherit mask follows, so
 * the threads and processes it starts get the same. */
static int host_runmask(pthread_t pt, uint64_t *mask)
{
#ifdef __QNX__
    int n = RMSK_SIZE(ncpus());
    struct {
        int size;
        unsigned words[2 * ((MAX_CPUS + 31) / 32)];
    } rm;
    memset(&rm, 0, sizeof(rm));
    rm.size = n;
    unsigned *run = rm.words, *inherit = rm.words + n;
    for (int c = 0; c < ncpus(); c++)
        if (*mask & (1ull << c)) {
            RMSK_SET(c, run);
            RMSK_SET(c, inherit);
        }
    if (ThreadCtlExt(0, (int)pt, _NTO_TCTL_RUNMASK_GET_AND_SET_INHERIT, &rm) == -1)
        return errno;
    if (!*mask) { /* all zero: only read */
        for (int c = 0; c < ncpus(); c++)
            if (RMSK_ISSET(c, run))
                *mask |= 1ull << c;
    }
    return 0;
#else
    cpu_set_t s;
    CPU_ZERO(&s);
    if (*mask) {
        for (int c = 0; c < ncpus(); c++)
            if (*mask & (1ull << c))
                CPU_SET(c, &s);
        return pthread_setaffinity_np(pt, sizeof(s), &s);
    }
    int e = pthread_getaffinity_np(pt, sizeof(s), &s);
    for (int c = 0; !e && c < ncpus(); c++)
        if (CPU_ISSET(c, &s))
            *mask |= 1ull << c;
    return e;
#endif
}

static int host_prio_now(void)
{
    struct sched_param sp;
    int pol;
    if (pthread_getschedparam(pthread_self(), &pol, &sp) != 0)
        return 10;
    return sp.sched_priority;
}

#ifdef __QNX__
static void lock_abilities(void)
{
    const unsigned deny = PROCMGR_ADN_ROOT | PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK |
                          PROCMGR_AOP_INHERIT_YES;
    const unsigned ids[] = {
        PROCMGR_AID_IO,          PROCMGR_AID_INTERRUPT,      PROCMGR_AID_MEM_PHYS,
        PROCMGR_AID_MEM_ADD,     PROCMGR_AID_MEM_SPECIAL,    PROCMGR_AID_MEM_PEER,
        PROCMGR_AID_CLOCKSET,    PROCMGR_AID_REBOOT,         PROCMGR_AID_POWER,
        PROCMGR_AID_CPUMODE,     PROCMGR_AID_RUNSTATE,       PROCMGR_AID_RUNSTATE_BURST,
        PROCMGR_AID_CONFSET,     PROCMGR_AID_RSRCDBMGR,      PROCMGR_AID_PATHSPACE,
        PROCMGR_AID_TRACE,       PROCMGR_AID_XPROCESS_DEBUG, PROCMGR_AID_XPROCESS_MEM_READ,
        PROCMGR_AID_HYP,         PROCMGR_AID_PRIVREG,        PROCMGR_AID_MOUNTIFS,
        PROCMGR_AID_SWAP,        PROCMGR_AID_KPIPE_CREATE,   PROCMGR_AID_APS_ROOT,
    };
    for (size_t i = 0; i < sizeof(ids) / sizeof(ids[0]); i++) {
        int e = procmgr_ability(0, deny | ids[i], PROCMGR_AID_EOL);
        if (e != EOK)
            LXLOG(1, "could not lock QNX ability %u: %s", ids[i], strerror(e));
    }
    /* Priorities above QNX's unprivileged limit: only up to max_prio. */
    int e = max_prio > 63
                ? procmgr_ability(0, PROCMGR_ADN_ROOT | PROCMGR_ADN_NONROOT | PROCMGR_AOP_ALLOW |
                                         PROCMGR_AOP_SUBRANGE | PROCMGR_AOP_LOCK | PROCMGR_AOP_INHERIT_YES |
                                         PROCMGR_AID_PRIORITY,
                                  (uint64_t)64, (uint64_t)max_prio, PROCMGR_AID_EOL)
                : procmgr_ability(0, deny | PROCMGR_AID_PRIORITY, PROCMGR_AID_EOL);
    if (e != EOK)
        LXLOG(1, "could not limit QNX priorities: %s", strerror(e));
}

/* QNX security policies (secpol). On a system running one, the Linux
 * programs run in a type of their own: `-T TYPE` names it, or the policy
 * derives it from the type qsl-exec was started in, for the name "linux"
 * (`derive_type console_t linux linux_guest_t;`). The type's rules then
 * decide its abilities and which resource managers (by channel type) it
 * may reach, enforced by the kernel and procnto rather than by QSL.
 * libsecpol is looked up at run time: images without it run without a
 * policy. */
#define SECPOL_TYPE_NAME_FLAG 1u /* secpol.h: SECPOL_TYPE_NAME */
static int enter_secpol_type(const char *want)
{
    void *h = dlopen("libsecpol.so.1", RTLD_NOW | RTLD_LOCAL);
    if (!h) {
        if (want)
            lx_die("-T %s: this system has no security policy library (libsecpol.so.1)", want);
        return 0;
    }
    int (*transition)(void *, const char *, uint32_t) =
        (int (*)(void *, const char *, uint32_t))dlsym(h, "secpol_transition_type");
    uint32_t (*cur)(void) = (uint32_t(*)(void))dlsym(h, "secpol_type_id");
    const char *(*name_of)(void *, uint32_t) = (const char *(*)(void *, uint32_t))dlsym(h, "secpol_get_type_name");
    if (!transition) {
        dlclose(h);
        return 0;
    }
    if (transition(NULL, want ? want : "linux", want ? SECPOL_TYPE_NAME_FLAG : 0) == 0) {
        uint32_t id = cur ? cur() : 0;
        const char *n = want ? want : name_of ? name_of(NULL, id) : NULL;
        if (n)
            LXLOG(1, "security policy: running in type %s", n);
        else
            LXLOG(1, "security policy: running in the type derived for \"linux\" (id %u)", id);
        return 1; /* h stays open: the policy file is mapped through it */
    }
    int e = errno;
    if (want)
        lx_die("-T %s: cannot switch to this security type: %s", want, strerror(e));
    if (e != ENOTSUP)
        LXLOG(1, "security policy: no type derived for \"linux\" (%s): locking abilities instead",
              strerror(e));
    dlclose(h);
    return 0;
}
#endif

/* `cpus`: NULL, "0x3" (a mask) or "2,3" / "2-3" (a list); `prio`: NULL,
 * "MAX" or, from execve, "MAX:BASE". */
void lx_sched_init(const char *cpus, const char *prio, int keep_abilities, const char *secpol_type)
{
    base_prio = host_prio_now();
    max_prio = base_prio;
    if (prio) {
        int m, b;
        int n = sscanf(prio, "%d:%d", &m, &b);
        if (n < 1 || m < 0 || m > 255)
            lx_die("-p %s: a QNX priority (1-255) is expected", prio);
        max_prio = m;
        if (n == 2)
            base_prio = b;
    }
    if (max_prio < base_prio)
        max_prio = base_prio;

    allowed = all_cpus();
    if (cpus) {
        uint64_t m = 0;
        if (strncmp(cpus, "0x", 2) == 0) {
            m = strtoull(cpus + 2, NULL, 16);
        } else {
            for (const char *p = cpus; *p;) {
                char *end;
                long lo = strtol(p, &end, 10), hi = lo;
                if (end == p)
                    lx_die("-m %s: CPU numbers expected (0x3, 2,3 or 2-3)", cpus);
                if (*end == '-')
                    hi = strtol(end + 1, &end, 10);
                for (long c = lo; c <= hi && c < MAX_CPUS; c++)
                    if (c >= 0)
                        m |= 1ull << c;
                p = *end == ',' ? end + 1 : end;
                if (*end && *end != ',')
                    lx_die("-m %s: CPU numbers expected (0x3, 2,3 or 2-3)", cpus);
            }
        }
        m &= all_cpus();
        if (!m)
            lx_die("-m %s: none of these CPUs exists (%d online)", cpus, ncpus());
        int e = host_runmask(pthread_self(), &m);
        if (e)
            lx_die("-m %s: cannot set the runmask: %s", cpus, strerror(e));
        allowed = m;
    }
#ifdef __QNX__
    /* Under a security policy the policy's type decides the abilities (a
     * process in a type should not change its own); without one, lock
     * them. A program from execve keeps what it inherited (-U); `-T`
     * applies even with -U (the type's rules alone then hold). */
    int typed = (secpol_type || !keep_abilities) && enter_secpol_type(secpol_type);
    if (!keep_abilities && !typed)
        lock_abilities();
#else
    (void)keep_abilities;
    if (secpol_type)
        lx_die("-T %s: security policies are QNX's", secpol_type);
#endif
    LXLOG(1, "scheduling: QNX priority %d, at most %d; CPUs %#llx", base_prio, max_prio,
          (unsigned long long)allowed);
}

/* For execve: the options that keep these settings in the next program. */
void lx_sched_exec_args(char *cpus, size_t clen, char *prio, size_t plen)
{
    snprintf(cpus, clen, "0x%llx", (unsigned long long)allowed);
    snprintf(prio, plen, "%d:%d", max_prio, base_prio);
}

/* RLIMIT_RTPRIO and RLIMIT_NICE as the guest is told them. */
int lx_sched_rtprio_limit(void) { return max_prio - base_prio > 99 ? 99 : max_prio - base_prio; }
int lx_sched_nice_limit(void) { return 20 + (2 * (max_prio - base_prio) > 20 ? 20 : 2 * (max_prio - base_prio)); }

/* ---- the guest's view ----------------------------------------------------- */

/* The guest thread a Linux pid/tid names (0 = the caller), or NULL with
 * *err set. */
static struct lx_thread *target(long lid, long *err)
{
    int id = (int)lid; /* a pid_t: the register's upper half is not the guest's */
    if (id < 0) {
        *err = -LX_EINVAL;
        return NULL;
    }
    struct lx_thread *t = id ? lx_thread_find((int)id) : lx_thread_self();
    if (!t)
        *err = (kill(lx_pid_in(id), 0) == 0 || errno == EPERM) ? -LX_EPERM : -LX_ESRCH;
    return t;
}

/* A thread's Linux policy and priority, from its QNX ones. */
static void current(struct lx_thread *t, int *policy, int *prio)
{
    struct sched_param sp;
    int pol = SCHED_OTHER;
    if (pthread_getschedparam(t->pt, &pol, &sp) != 0)
        sp.sched_priority = base_prio;
    /* By the guest's own choice: QNX runs time-sharing threads as SCHED_RR
     * too (its default policy), so the host's policy cannot tell. */
    if (t->sched_policy == LX_SCHED_DEADLINE) {
        *policy = LX_SCHED_DEADLINE;
        *prio = 0;
    } else if (t->sched_policy == LX_SCHED_FIFO || t->sched_policy == LX_SCHED_RR) {
        *policy = t->sched_policy;
        int p = sp.sched_priority - base_prio;
        *prio = p < 1 ? 1 : p > 99 ? 99 : p;
    } else {
        *policy = t->sched_policy == LX_SCHED_BATCH || t->sched_policy == LX_SCHED_IDLE ? t->sched_policy
                                                                                      : LX_SCHED_OTHER;
        *prio = 0;
    }
}

/* The QNX priority for a time-sharing thread at a nice value. */
static int nice_prio(int nice)
{
    if (nice > 0)
        return base_prio - (nice * (base_prio - 1) + 18) / 19; /* nice 19: priority 1 */
    return base_prio + (-nice + 1) / 2;                        /* nice -20: base + 10 */
}

static long apply(struct lx_thread *t, int policy, int prio)
{
    struct sched_param sp;
    memset(&sp, 0, sizeof(sp));
    int hpol;
    switch (policy) {
    case LX_SCHED_FIFO:
    case LX_SCHED_RR:
        if (prio < 1 || prio > 99)
            return -LX_EINVAL;
        if (base_prio + prio > max_prio)
            return -LX_EPERM; /* over RLIMIT_RTPRIO */
        hpol = policy == LX_SCHED_FIFO ? SCHED_FIFO : SCHED_RR;
        sp.sched_priority = base_prio + prio;
        break;
    case LX_SCHED_DEADLINE: /* a nice value or the like: no bearing on a deadline thread */
        return 0;
    case LX_SCHED_OTHER:
    case LX_SCHED_BATCH:
    case LX_SCHED_IDLE:
        if (prio != 0)
            return -LX_EINVAL;
        hpol = SCHED_OTHER;
        sp.sched_priority = policy == LX_SCHED_IDLE ? 1 : nice_prio(t->nice);
        break;
    default:
        return -LX_EINVAL;
    }
#ifdef __QNX__
    int e = pthread_setschedparam(t->pt, hpol, &sp);
    if (e)
        return lx_err(e);
#else
    /* The Linux test host: real-time policies need privileges it may not
     * have; the guest's view is kept either way. */
    if (hpol == SCHED_OTHER)
        sp.sched_priority = 0;
    if (pthread_setschedparam(t->pt, hpol, &sp) != 0 && hpol != SCHED_OTHER)
        return -LX_EPERM;
#endif
    t->sched_policy = policy;
    return 0;
}

long lx_sys_sched_setscheduler(long *a)
{
    /* Linux's order: the arguments, then the process, then the permission. */
    if ((int)a[0] < 0 || !a[2])
        return -LX_EINVAL;
    int prio = *(const int *)a[2], pol = (int)a[1] & ~LX_SCHED_RESET_ON_FORK;
    int rt = pol == LX_SCHED_FIFO || pol == LX_SCHED_RR;
    if (!rt && pol != LX_SCHED_OTHER && pol != LX_SCHED_BATCH && pol != LX_SCHED_IDLE)
        return -LX_EINVAL;
    if (rt ? (prio < 1 || prio > 99) : prio != 0)
        return -LX_EINVAL;
    long err = 0;
    struct lx_thread *t = target(a[0], &err);
    if (!t)
        return err;
    return apply(t, pol, prio);
}

long lx_sys_sched_setparam(long *a)
{
    long err = 0;
    struct lx_thread *t = target(a[0], &err);
    if (!t)
        return err;
    if (!a[1])
        return -LX_EINVAL;
    int policy, prio;
    current(t, &policy, &prio);
    return apply(t, policy, *(const int *)a[1]);
}

/* Another process's policy and priority (anyone may ask, on Linux): from
 * the host's, by the rule current() follows for this one's threads, with
 * this process's base priority for theirs. 0, or a negative error. */
static long other_sched(long pid, int *policy, int *prio)
{
    struct sched_param sp;
    int pol = sched_getscheduler(lx_pid_in(pid));
    if (pol < 0 || sched_getparam(lx_pid_in(pid), &sp) < 0)
        return errno == ESRCH ? -LX_ESRCH : -LX_EPERM;
    int p = sp.sched_priority - base_prio;
    if ((pol == SCHED_FIFO || pol == SCHED_RR) && p > 0) {
        *policy = pol == SCHED_FIFO ? LX_SCHED_FIFO : LX_SCHED_RR;
        *prio = p > 99 ? 99 : p;
    } else {
        *policy = LX_SCHED_OTHER;
        *prio = 0;
    }
    return 0;
}

/* The policy and priority of the thread or process `id` names. */
static long query(long id, int *policy, int *prio)
{
    long err = 0;
    struct lx_thread *t = target(id, &err);
    if (t) {
        current(t, policy, prio);
        return 0;
    }
    return err == -LX_EPERM ? other_sched(id, policy, prio) : err;
}

long lx_sys_sched_getscheduler(long *a)
{
    int policy, prio;
    long err = query(a[0], &policy, &prio);
    return err ? err : policy;
}

long lx_sys_sched_getparam(long *a)
{
    if ((int)a[0] < 0 || !a[1])
        return -LX_EINVAL;
    int policy, prio;
    long err = query(a[0], &policy, &prio);
    if (err)
        return err;
    *(int *)a[1] = prio;
    return 0;
}

/* (SCHED_DEADLINE, 6, has the range 0..0 on Linux, though it cannot be set
 * here.) */
long lx_sys_sched_get_priority_max(long *a)
{
    return a[0] == LX_SCHED_FIFO || a[0] == LX_SCHED_RR ? 99
         : a[0] == LX_SCHED_OTHER || a[0] == LX_SCHED_BATCH || a[0] == LX_SCHED_IDLE || a[0] == 6 ? 0
                                                                                                   : -LX_EINVAL;
}

long lx_sys_sched_get_priority_min(long *a)
{
    return a[0] == LX_SCHED_FIFO || a[0] == LX_SCHED_RR ? 1
         : a[0] == LX_SCHED_OTHER || a[0] == LX_SCHED_BATCH || a[0] == LX_SCHED_IDLE || a[0] == 6 ? 0
                                                                                                   : -LX_EINVAL;
}

long lx_sys_sched_rr_get_interval(long *a)
{
    int policy, prio;
    long err = query(a[0], &policy, &prio);
    if (err)
        return err;
    struct timespec ts = {0, 0}; /* SCHED_FIFO runs until it yields: no slice */
    if (policy != LX_SCHED_FIFO)
        sched_rr_get_interval(0, &ts);
    struct lx_timespec *o = (struct lx_timespec *)a[1];
    o->tv_sec = ts.tv_sec;
    o->tv_nsec = ts.tv_nsec;
    return 0;
}

/* nice: per thread, as on Linux (PRIO_PROCESS names a tid). The kernel's
 * value is 20 - nice, so it is never negative. */
long lx_sys_getpriority(long *a)
{
    int who = (int)a[1];
    if (a[0] == LX_PRIO_PGRP || a[0] == LX_PRIO_USER) {
        /* This process's group or user: its own nice. Others' are not
         * known here; one that has no process is ESRCH, as on Linux. */
        int mine = who == 0 || (a[0] == LX_PRIO_PGRP ? who == (int)lx_pid_out(getpgrp()) : (uint32_t)who == lx_uid_to_guest(lx_euid()));
        if (mine)
            return 20 - lx_thread_self()->nice;
        if (who < 0 || (a[0] == LX_PRIO_PGRP && kill(-lx_pgid_in(who), 0) < 0 && errno == ESRCH))
            return -LX_ESRCH;
        return 20; /* nice 0, which is what they run at unless told otherwise */
    }
    if (a[0] != LX_PRIO_PROCESS)
        return -LX_EINVAL;
    if (who < 0)
        return -LX_ESRCH; /* no such process (Linux does not call it invalid) */
    long err = 0;
    struct lx_thread *t = target(who, &err);
    return t ? 20 - t->nice : err;
}

long lx_sys_setpriority(long *a)
{
    if (a[0] != LX_PRIO_PROCESS && a[0] != LX_PRIO_PGRP && a[0] != LX_PRIO_USER)
        return -LX_EINVAL;
    int who = (int)a[1];
    if (who < 0)
        return -LX_ESRCH;
    if (a[0] != LX_PRIO_PROCESS) { /* only this process's own group or user can be set here */
        int mine = who == 0 || (a[0] == LX_PRIO_PGRP ? who == (int)lx_pid_out(getpgrp()) : (uint32_t)who == lx_uid_to_guest(lx_euid()));
        if (!mine)
            return a[0] == LX_PRIO_PGRP && kill(-lx_pgid_in(who), 0) < 0 && errno == ESRCH ? -LX_ESRCH : -LX_EPERM;
    }
    long err = 0;
    struct lx_thread *t = a[0] == LX_PRIO_PROCESS ? target(a[1], &err) : lx_thread_self();
    if (!t)
        return err;
    int nice = (int)a[2] < -20 ? -20 : (int)a[2] > 19 ? 19 : (int)a[2];
    if (nice < 0 && base_prio + (-nice + 1) / 2 > max_prio)
        return -LX_EACCES; /* above the cap: as over RLIMIT_NICE */
    int old = t->nice;
    t->nice = nice;
    int policy, prio;
    current(t, &policy, &prio);
    if (policy == LX_SCHED_FIFO || policy == LX_SCHED_RR)
        return 0; /* kept for when it goes back to time-sharing */
    long r = apply(t, policy, 0);
    if (r)
        t->nice = old;
    return r;
}

long lx_sys_sched_getaffinity(long *a)
{
    long err = 0;
    struct lx_thread *t = target(a[0], &err);
    if (!t)
        return err;
    size_t len = (size_t)a[1];
    if (len < sizeof(unsigned long) || (len & (sizeof(unsigned long) - 1)))
        return -LX_EINVAL;
    uint64_t m = 0;
    if (host_runmask(t->pt, &m) != 0 || !m)
        m = allowed;
    m &= allowed;
    unsigned char *out = (unsigned char *)a[2];
    memset(out, 0, len);
    for (int c = 0; c < MAX_CPUS && (size_t)(c / 8) < len; c++)
        if (m & (1ull << c))
            out[c / 8] |= (unsigned char)(1u << (c % 8));
    return (long)(len < 8 ? len : 8);
}

long lx_sys_sched_setaffinity(long *a)
{
    long err = 0;
    struct lx_thread *t = target(a[0], &err);
    if (!t)
        return err;
    size_t len = (size_t)a[1];
    const unsigned char *in = (const unsigned char *)a[2];
    uint64_t m = 0;
    for (size_t i = 0; i < len && i < 8; i++)
        m |= (uint64_t)in[i] << (8 * i);
    m &= allowed; /* never beyond what qsl-exec was given */
    if (!m)
        return -LX_EINVAL;
    int e = host_runmask(t->pt, &m);
    return e ? lx_err(e) : 0;
}

long lx_sys_getcpu(long *a)
{
    int c = 0;
#ifdef __QNX__
    c = SchedGetCpuNum();
#else
    c = sched_getcpu();
#endif
    if (a[0])
        *(uint32_t *)a[0] = c < 0 ? 0 : (uint32_t)c;
    if (a[1])
        *(uint32_t *)a[1] = 0; /* one memory node */
    return 0;
}

/* sched_setattr and sched_getattr: the same policies and priorities through
 * one structure. SCHED_DEADLINE has no counterpart here: EINVAL, as from a
 * kernel without it. */

struct lx_sched_attr {
    uint32_t size, policy;
    uint64_t flags;
    int32_t nice;
    uint32_t priority;
    uint64_t runtime, deadline, period;
    uint32_t util_min, util_max;
};
#define ATTR_VER0 48
#define LX_SCHED_FLAG_RESET_ON_FORK 1

/* SCHED_DEADLINE as QNX's sporadic server (SCHED_SPORADIC): the thread
 * runs at the highest priority the guest may use for `runtime` of every
 * `period`, then at the one below until its budget is replenished. Not
 * earliest-deadline-first: the deadline is checked and kept, and the
 * budget is what is enforced. */
static long apply_deadline(struct lx_thread *t, const struct lx_sched_attr *s)
{
    uint64_t period = s->period ? s->period : s->deadline;
    if (s->runtime < 1024 || s->runtime > s->deadline || s->deadline > period || (period >> 63))
        return -LX_EINVAL;
    if (!lx_cap_has(23)) /* CAP_SYS_NICE */
        return -LX_EPERM;
#ifdef __QNX__
    struct sched_param sp;
    memset(&sp, 0, sizeof(sp));
    sp.sched_priority = max_prio > 2 ? max_prio : 2;
    sp.sched_ss_low_priority = base_prio < sp.sched_priority ? base_prio - 1 : sp.sched_priority - 1;
    if (sp.sched_ss_low_priority < 1)
        sp.sched_ss_low_priority = 1;
    sp.sched_ss_max_repl = 8;
    sp.sched_ss_repl_period.tv_sec = (time_t)(period / 1000000000u);
    sp.sched_ss_repl_period.tv_nsec = (long)(period % 1000000000u);
    sp.sched_ss_init_budget.tv_sec = (time_t)(s->runtime / 1000000000u);
    sp.sched_ss_init_budget.tv_nsec = (long)(s->runtime % 1000000000u);
    int e = pthread_setschedparam(t->pt, SCHED_SPORADIC, &sp);
    if (e)
        return e == EPERM ? -LX_EPERM : -LX_EINVAL;
#endif
    t->dl_runtime = s->runtime;
    t->dl_deadline = s->deadline;
    t->dl_period = period;
    t->sched_policy = LX_SCHED_DEADLINE;
    return 0;
}

long lx_sys_sched_setattr(long *a)
{
    struct lx_sched_attr *in = (struct lx_sched_attr *)a[1];
    if (!in || a[2])
        return -LX_EINVAL;
    uint32_t size = in->size ? in->size : ATTR_VER0;
    if (size < ATTR_VER0 || size > 4096) {
        in->size = sizeof(*in);
        return -LX_E2BIG;
    }
    long err = 0;
    struct lx_thread *t = target(a[0], &err);
    if (!t)
        return err;
    struct lx_sched_attr s = *in;
    if (s.flags & ~(uint64_t)LX_SCHED_FLAG_RESET_ON_FORK)
        return -LX_EINVAL;
    if (s.policy == LX_SCHED_DEADLINE)
        return apply_deadline(t, &s);
    if (s.policy == LX_SCHED_OTHER || s.policy == LX_SCHED_BATCH) {
        long b[6] = {LX_PRIO_PROCESS, a[0], s.nice, 0, 0, 0};
        err = lx_sys_setpriority(b);
        if (err)
            return err;
    }
    return apply(t, (int)s.policy, (int)s.priority);
}

long lx_sys_sched_getattr(long *a)
{
    if (!a[1] || a[2] < ATTR_VER0 || a[2] > 4096 || a[3])
        return -LX_EINVAL;
    long err = 0;
    struct lx_thread *t = target(a[0], &err);
    if (!t)
        return err;
    int policy, prio;
    current(t, &policy, &prio);
    struct lx_sched_attr o;
    memset(&o, 0, sizeof(o));
    o.size = a[2] < (long)sizeof(o) ? (uint32_t)a[2] : (uint32_t)sizeof(o);
    o.policy = (uint32_t)policy;
    o.priority = (uint32_t)prio;
    o.nice = t->nice;
    if (policy == LX_SCHED_DEADLINE) {
        o.runtime = t->dl_runtime;
        o.deadline = t->dl_deadline;
        o.period = t->dl_period;
    }
    memcpy((void *)a[1], &o, o.size);
    return 0;
}

/* I/O priorities: QNX orders I/O by the thread's priority, so the class and
 * level are only checked and read back (ionice, dpkg). */
static int ioprio;

long lx_sys_ioprio_set(long *a)
{
    if (a[0] < 1 || a[0] > 3 || ((a[2] >> 13) & 7) > 3 || (a[2] & 7) != (a[2] & 0x1fff))
        return -LX_EINVAL;
    if (((a[2] >> 13) & 7) == 0 && (a[2] & 0x1fff)) /* IOPRIO_CLASS_NONE takes no level */
        return -LX_EINVAL;
    if (((a[2] >> 13) & 7) == 1 && !lx_cred_root())
        return -LX_EPERM;
    ioprio = (int)a[2];
    return 0;
}

long lx_sys_ioprio_get(long *a) { return a[0] < 1 || a[0] > 3 ? -LX_EINVAL : ioprio; }
