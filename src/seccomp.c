/* seccomp: system call filters.
 *
 * Every guest system call reaches lx_dispatch, so a filter here is what it
 * is on Linux: a classic BPF program run over struct seccomp_data before
 * the call, whose answer allows it, fails it with an errno, raises SIGSYS
 * or kills. Sandboxes install them (Chromium, Firefox, Tor, OpenSSH's
 * privilege separation, systemd's SystemCallFilter=, container runtimes,
 * bubblewrap), and so do programs that harden themselves.
 *
 * As on Linux, filters belong to a thread and are inherited by the threads
 * and processes it makes and by the program it execs; each new filter is
 * run along with those before it, and the most severe answer wins. They
 * cannot be taken off. A filter is never freed: there are few, and a thread
 * that ends may share its list with others.
 *
 * What no tracer or listener can answer here (SECCOMP_RET_TRACE without
 * ptrace, SECCOMP_RET_USER_NOTIF) fails the call with ENOSYS, as Linux does
 * when nobody is attached. */
#include "lx_sys.h"

#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define RET_KILL_PROCESS 0x80000000u
#define RET_KILL_THREAD  0x00000000u
#define RET_TRAP         0x00030000u
#define RET_ERRNO        0x00050000u
#define RET_USER_NOTIF   0x7fc00000u
#define RET_TRACE        0x7ff00000u
#define RET_LOG          0x7ffc0000u
#define RET_ALLOW        0x7fff0000u
#define RET_ACTION_FULL  0xffff0000u
#define RET_DATA         0x0000ffffu

#define FLAG_TSYNC        1
#define FLAG_LOG          2
#define FLAG_SPEC_ALLOW   4
#define FLAG_NEW_LISTENER 8
#define FLAG_TSYNC_ESRCH  16
#define FLAG_WAIT_KILLABLE_RECV 32

#define MAX_INSNS 4096
#define MAX_PATH_INSNS 32768

#if defined(__aarch64__)
#define AUDIT_ARCH 0xc00000b7u
#else
#define AUDIT_ARCH 0xc000003eu
#endif

struct insn {
    uint16_t code;
    uint8_t jt, jf;
    uint32_t k;
};

struct lx_seccomp {
    const struct lx_seccomp *prev;
    unsigned len, path;        /* instructions in this one; in it and all before, as Linux counts */
    int log;
    struct insn prog[];
};

struct data {
    int32_t nr;
    uint32_t arch;
    uint64_t ip;
    uint64_t args[6];
};

/* BPF opcodes (linux/filter.h) */
enum {
    LD = 0x00, LDX = 0x01, ST = 0x02, STX = 0x03, ALU = 0x04, JMP = 0x05, RET = 0x06, MISC = 0x07,
    W = 0x00, H = 0x08, B = 0x10,
    IMM = 0x00, ABS = 0x20, IND = 0x40, MEM = 0x60, LEN = 0x80, MSH = 0xa0,
    ADD = 0x00, SUB = 0x10, MUL = 0x20, DIV = 0x30, OR = 0x40, AND = 0x50, LSH = 0x60, RSH = 0x70,
    NEG = 0x80, MOD = 0x90, XOR = 0xa0,
    JA = 0x00, JEQ = 0x10, JGT = 0x20, JGE = 0x30, JSET = 0x40,
    K = 0x00, X = 0x08, A = 0x10,
    TAX = 0x00, TXA = 0x80,
};

/* The checks Linux makes (seccomp_check_filter, bpf_check_classic): only
 * what a seccomp program may do, every jump inside it, a return at the end. */
static int valid(const struct insn *p, unsigned n)
{
    for (unsigned i = 0; i < n; i++) {
        uint16_t c = p[i].code;
        uint32_t k = p[i].k;
        switch (c) {
        case LD | W | ABS:
            if (k >= sizeof(struct data) || (k & 3))
                return 0;
            break;
        case LD | W | LEN: case LDX | W | LEN:
        case LD | IMM: case LDX | IMM:
        case MISC | TAX: case MISC | TXA:
        case RET | K: case RET | A:
        case ALU | ADD | K: case ALU | ADD | X: case ALU | SUB | K: case ALU | SUB | X:
        case ALU | MUL | K: case ALU | MUL | X: case ALU | DIV | X: case ALU | MOD | X:
        case ALU | AND | K: case ALU | AND | X: case ALU | OR | K: case ALU | OR | X:
        case ALU | XOR | K: case ALU | XOR | X: case ALU | NEG:
            break;
        case ALU | DIV | K: case ALU | MOD | K:
            if (!k)
                return 0;
            break;
        case ALU | LSH | K: case ALU | RSH | K:
            if (k >= 32)
                return 0;
            break;
        case ALU | LSH | X: case ALU | RSH | X:
            break;
        case LD | MEM: case LDX | MEM: case ST: case STX:
            if (k >= 16)
                return 0;
            break;
        case JMP | JA:
            if (k >= n - i - 1)
                return 0;
            break;
        case JMP | JEQ | K: case JMP | JEQ | X: case JMP | JGT | K: case JMP | JGT | X:
        case JMP | JGE | K: case JMP | JGE | X: case JMP | JSET | K: case JMP | JSET | X:
            if (i + 1 + p[i].jt >= n || i + 1 + p[i].jf >= n)
                return 0;
            break;
        default:
            return 0;
        }
    }
    return n && (p[n - 1].code & 7) == RET;
}

static uint32_t run(const struct insn *p, const struct data *d)
{
    uint32_t a = 0, x = 0, mem[16] = {0};
    const unsigned char *raw = (const unsigned char *)d;
    for (unsigned pc = 0;; pc++) {
        const struct insn *i = &p[pc];
        uint32_t k = i->k;
        switch (i->code) {
        case LD | W | ABS: memcpy(&a, raw + k, 4); break;
        case LD | W | LEN: a = sizeof(*d); break;
        case LDX | W | LEN: x = sizeof(*d); break;
        case LD | IMM: a = k; break;
        case LDX | IMM: x = k; break;
        case LD | MEM: a = mem[k]; break;
        case LDX | MEM: x = mem[k]; break;
        case ST: mem[k] = a; break;
        case STX: mem[k] = x; break;
        case MISC | TAX: x = a; break;
        case MISC | TXA: a = x; break;
        case ALU | ADD | K: a += k; break;
        case ALU | ADD | X: a += x; break;
        case ALU | SUB | K: a -= k; break;
        case ALU | SUB | X: a -= x; break;
        case ALU | MUL | K: a *= k; break;
        case ALU | MUL | X: a *= x; break;
        case ALU | DIV | K: a /= k; break;
        case ALU | DIV | X: if (!x) return 0; a /= x; break;  /* as Linux: the program returns 0 */
        case ALU | MOD | K: a %= k; break;
        case ALU | MOD | X: if (!x) return 0; a %= x; break;
        case ALU | AND | K: a &= k; break;
        case ALU | AND | X: a &= x; break;
        case ALU | OR | K: a |= k; break;
        case ALU | OR | X: a |= x; break;
        case ALU | XOR | K: a ^= k; break;
        case ALU | XOR | X: a ^= x; break;
        case ALU | LSH | K: a <<= k; break;
        case ALU | LSH | X: a = x < 32 ? a << x : 0; break;
        case ALU | RSH | K: a >>= k; break;
        case ALU | RSH | X: a = x < 32 ? a >> x : 0; break;
        case ALU | NEG: a = -a; break;
        case JMP | JA: pc += k; break;
        case JMP | JEQ | K: pc += a == k ? i->jt : i->jf; break;
        case JMP | JEQ | X: pc += a == x ? i->jt : i->jf; break;
        case JMP | JGT | K: pc += a > k ? i->jt : i->jf; break;
        case JMP | JGT | X: pc += a > x ? i->jt : i->jf; break;
        case JMP | JGE | K: pc += a >= k ? i->jt : i->jf; break;
        case JMP | JGE | X: pc += a >= x ? i->jt : i->jf; break;
        case JMP | JSET | K: pc += (a & k) ? i->jt : i->jf; break;
        case JMP | JSET | X: pc += (a & x) ? i->jt : i->jf; break;
        case RET | K: return k;
        case RET | A: return a;
        default: return RET_KILL_PROCESS; /* (valid() lets nothing else in) */
        }
    }
}

static int known_action(uint32_t act)
{
    switch (act) {
    case RET_KILL_PROCESS: case RET_KILL_THREAD: case RET_TRAP: case RET_ERRNO:
    case RET_USER_NOTIF: case RET_TRACE: case RET_LOG: case RET_ALLOW:
        return 1;
    }
    return 0;
}

/* Die of SIGSYS, as a process a filter killed does (with a core, where the
 * host makes one). */
static _Noreturn void die_sigsys(long nr)
{
    LXLOG(1, "seccomp: system call %ld killed the process", nr);
    lx_thread_robust_exit();
    signal(SIGSYS, SIG_DFL);
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, SIGSYS);
    sigprocmask(SIG_UNBLOCK, &s, NULL);
    raise(SIGSYS);
    _exit(128 + SIGSYS);
}

int lx_seccomp_check(struct lx_thread *t, long nr, const long a[6], long *ret)
{
    if (t->seccomp_mode == 1) { /* strict: read, write, exit, rt_sigreturn */
        if (nr == LX_NR_read || nr == LX_NR_write || nr == LX_NR_exit || nr == LX_NR_rt_sigreturn)
            return 0;
        LXLOG(1, "seccomp: system call %ld in strict mode", nr);
        lx_thread_robust_exit();
        kill(getpid(), SIGKILL);
        _exit(128 + SIGKILL);
    }
    struct data d = {(int32_t)nr, AUDIT_ARCH, 0, {0}}; /* (ip: the stub's caller is not known here) */
    for (int i = 0; i < 6; i++)
        d.args[i] = (uint64_t)a[i];
    uint32_t best = RET_ALLOW;
    for (const struct lx_seccomp *f = t->seccomp; f; f = f->prev) {
        uint32_t r = run(f->prog, &d);
        uint32_t act = r & RET_ACTION_FULL;
        if (!known_action(act))
            r = act = RET_KILL_PROCESS;
        if ((int32_t)act < (int32_t)(best & RET_ACTION_FULL))
            best = r;
    }
    uint32_t act = best & RET_ACTION_FULL, data = best & RET_DATA;
    switch (act) {
    case RET_ALLOW:
    case RET_LOG:
        return 0;
    case RET_ERRNO:
        *ret = -(long)(data > 4095 ? 4095 : data);
        return 1;
    case RET_TRAP: {
        if (lx_signal_ignored(LX_SIGSYS) || (t->sigmask & LX_SIGBIT(LX_SIGSYS)))
            die_sigsys(nr); /* forced, as Linux forces it */
        struct lx_siginfo si;
        memset(&si, 0, sizeof(si));
        si.si_signo = LX_SIGSYS;
        si.si_errno = (int32_t)data;
        si.si_code = 1; /* SYS_SECCOMP */
        /* _sigsys: call address, syscall number, arch */
        uint64_t call_addr = d.ip;
        int32_t sysno = (int32_t)nr;
        uint32_t arch = AUDIT_ARCH;
        memcpy(si.u.__raw, &call_addr, 8);
        memcpy(si.u.__raw + 8, &sysno, 4);
        memcpy(si.u.__raw + 12, &arch, 4);
        if (!lx_signal_raise(t, LX_SIGSYS, &si))
            die_sigsys(nr);
        *ret = -LX_ENOSYS;
        return 1;
    }
    case RET_TRACE:
    case RET_USER_NOTIF:
        *ret = -LX_ENOSYS;
        return 1;
    case RET_KILL_THREAD:
        if (!t->is_main) {
            LXLOG(1, "seccomp: system call %ld killed thread %d", nr, t->tid);
            lx_thread_exit(t, 0);
        }
        die_sigsys(nr);
    default:
        die_sigsys(nr);
    }
}

/* ---- installing ------------------------------------------------------------ */

struct sock_fprog_lx {
    uint16_t len;
    uint64_t filter; /* (padding before it, as in the C struct) */
};

static int tsync_one(struct lx_thread *o, void *ctx)
{
    struct lx_thread *t = ctx;
    o->seccomp = t->seccomp;
    o->seccomp_mode = t->seccomp_mode;
    return 0;
}

/* A new filter on the calling thread (and, with TSYNC, on all of them). */
static long add_filter(const struct insn *prog, unsigned n, long flags)
{
    struct lx_thread *t = lx_thread_self();
    if (n == 0 || n > MAX_INSNS)
        return -LX_EINVAL;
    if (!valid(prog, n))
        return -LX_EINVAL;
    if (!lx_no_new_privs() && !lx_cap_has(21)) /* CAP_SYS_ADMIN */
        return -LX_EACCES;
    if (t->seccomp_mode == 1)
        return -LX_EINVAL;
    unsigned path = n + 4 + (t->seccomp ? t->seccomp->path : 0);
    if (path > MAX_PATH_INSNS)
        return -LX_ENOMEM;
    struct lx_seccomp *f = malloc(sizeof(*f) + n * sizeof(struct insn));
    if (!f)
        return -LX_ENOMEM;
    memcpy(f->prog, prog, n * sizeof(struct insn));
    f->len = n;
    f->path = path;
    f->log = (flags & FLAG_LOG) != 0;
    f->prev = t->seccomp;
    t->seccomp = f;
    t->seccomp_mode = 2;
    if (flags & FLAG_TSYNC)
        lx_thread_each(tsync_one, t);
    return 0;
}

static long set_filter(long flags, const void *uargs)
{
    if (flags & ~(long)(FLAG_TSYNC | FLAG_LOG | FLAG_SPEC_ALLOW | FLAG_TSYNC_ESRCH | FLAG_NEW_LISTENER |
                        FLAG_WAIT_KILLABLE_RECV))
        return -LX_EINVAL;
    if (flags & FLAG_NEW_LISTENER)
        return -LX_EINVAL; /* no listener can be given (see above) */
    if (!uargs)
        return -LX_EFAULT;
    struct sock_fprog_lx fp;
    memcpy(&fp.len, uargs, 2);
    memcpy(&fp.filter, (const char *)uargs + 8, 8);
    if (fp.len == 0 || fp.len > MAX_INSNS)
        return -LX_EINVAL;
    struct insn *copy = malloc(fp.len * sizeof(struct insn));
    if (!copy)
        return -LX_ENOMEM;
    memcpy(copy, (const void *)(uintptr_t)fp.filter, fp.len * sizeof(struct insn));
    long r = add_filter(copy, fp.len, flags);
    free(copy);
    return r;
}

long lx_sys_seccomp(long *a)
{
    switch (a[0]) {
    case 0: /* SECCOMP_SET_MODE_STRICT */
        if (a[1] || a[2])
            return -LX_EINVAL;
        if (lx_thread_self()->seccomp_mode == 2)
            return -LX_EINVAL;
        lx_thread_self()->seccomp_mode = 1;
        return 0;
    case 1: /* SECCOMP_SET_MODE_FILTER */
        return set_filter(a[1], (const void *)a[2]);
    case 2: { /* SECCOMP_GET_ACTION_AVAIL */
        if (a[1] || !a[2])
            return -LX_EINVAL;
        uint32_t act = *(const uint32_t *)a[2];
        return known_action(act) && act != RET_USER_NOTIF ? 0 : -LX_EOPNOTSUPP;
    }
    case 3: { /* SECCOMP_GET_NOTIF_SIZES */
        if (a[1])
            return -LX_EINVAL;
        uint16_t sizes[3] = {80, 24, 64};
        memcpy((void *)a[2], sizes, sizeof(sizes));
        return 0;
    }
    default:
        return -LX_EINVAL;
    }
}

/* prctl(PR_GET_SECCOMP / PR_SET_SECCOMP) */
long lx_seccomp_prctl(int set, long mode, long arg)
{
    if (!set)
        return lx_thread_self()->seccomp_mode;
    if (mode == 1) {
        long b[6] = {0, 0, 0, 0, 0, 0};
        return lx_sys_seccomp(b);
    }
    if (mode == 2)
        return set_filter(0, (const void *)arg);
    return -LX_EINVAL;
}

/* ---- across execve (carry.c) ---------------------------------------------- */

static void put_chain(struct lx_carry *c, const struct lx_seccomp *f)
{
    if (!f)
        return;
    put_chain(c, f->prev); /* oldest first */
    uint32_t log = (uint32_t)f->log;
    unsigned char *p = malloc(4 + f->len * sizeof(struct insn));
    if (!p) {
        c->oom = 1;
        return;
    }
    memcpy(p, &log, 4);
    memcpy(p + 4, f->prog, f->len * sizeof(struct insn));
    lx_carry_put(c, LX_CARRY_SECCOMP_FILTER, p, 4 + f->len * sizeof(struct insn));
    free(p);
}

void lx_seccomp_carry(struct lx_carry *c)
{
    struct lx_thread *t = lx_thread_self();
    if (t->seccomp_mode == 1)
        lx_carry_put(c, LX_CARRY_SECCOMP_STRICT, NULL, 0);
    else if (t->seccomp_mode == 2)
        put_chain(c, t->seccomp);
}

/* In the new program, on its main thread: the filters as they were. Root
 * is not asked for again (the old program had the right to install them). */
void lx_seccomp_carry_in(struct lx_thread *t, int tag, const void *data, size_t len)
{
    if (tag == LX_CARRY_SECCOMP_STRICT) {
        t->seccomp_mode = 1;
        return;
    }
    if (len < 4 || (len - 4) % sizeof(struct insn))
        return;
    unsigned n = (unsigned)((len - 4) / sizeof(struct insn));
    struct lx_seccomp *f = malloc(sizeof(*f) + n * sizeof(struct insn));
    if (!f)
        lx_die("out of memory for the seccomp filters");
    uint32_t log;
    memcpy(&log, data, 4);
    memcpy(f->prog, (const char *)data + 4, n * sizeof(struct insn));
    if (!valid(f->prog, n))
        lx_die("a seccomp filter came through execve damaged");
    f->len = n;
    f->log = (int)log;
    f->prev = t->seccomp;
    f->path = n + 4 + (f->prev ? f->prev->path : 0);
    t->seccomp = f;
    t->seccomp_mode = 2;
}

/* For /proc/PID/status */
int lx_seccomp_mode(void) { return lx_thread_self()->seccomp_mode; }
int lx_seccomp_filters(void)
{
    int n = 0;
    for (const struct lx_seccomp *f = lx_thread_self()->seccomp; f; f = f->prev)
        n++;
    return n;
}
