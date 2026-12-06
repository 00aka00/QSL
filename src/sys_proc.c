/* Processes and threads: exit, ids, clone/fork/vfork, execve, wait4.
 *
 * clone with CLONE_VM|CLONE_THREAD starts a host thread (thread.c). Any
 * other clone is a fork: the host fork() runs inside the trap handler, so
 * the child returns from the same trap with 0. CLONE_VM|CLONE_VFORK (musl's
 * posix_spawn, vfork) is carried out as a fork with the requested stack,
 * which keeps the semantics programs rely on (exec or _exit in the child).
 * execve starts a fresh qsl on the new program.
 */
#define _GNU_SOURCE /* Linux host: pipe2 */
#include "lx_sys.h"
#include "lx_elf.h"

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

/* ---- exit and ids ------------------------------------------------------ */

static void vfork_child_exits(void);

long lx_sys_exit_group(long *a)
{
    if (__builtin_expect(lx_trace_on, 0))
        lx_trace_exit_group((int)a[0]);
    vfork_child_exits();
    lx_thread_robust_exit();
    lx_sysv_exit();
#if LX_HOST_QNX
    lx_death_note(0, 0); /* its maxrss, for the parent */
#endif
    _exit((int)a[0] & 0xff);
}

long lx_sys_exit(long *a)
{
    vfork_child_exits(); /* a vfork child has only this thread */
    if (__builtin_expect(lx_trace_on, 0))
        lx_trace_exit_thread(lx_thread_self(), (int)a[0]);
    lx_thread_exit(lx_thread_self(), (int)a[0] & 0xff);
}

long lx_sys_getpid(long *a) { (void)a; return lx_getpid(); }
long lx_sys_getppid(long *a) { (void)a; return lx_pid_out(getppid()); }
long lx_sys_gettid(long *a) { (void)a; return lx_thread_self()->tid; }

long lx_sys_set_tid_address(long *a)
{
    struct lx_thread *t = lx_thread_self();
    t->clear_tid = (int *)a[0];
    return t->tid;
}

/* Robust mutexes: the list of the locks a thread holds, which the runtime
 * walks when the thread or the process ends (thread.c). */
long lx_sys_set_robust_list(long *a)
{
    if (a[1] != sizeof(struct lx_robust_head))
        return -LX_EINVAL;
    lx_thread_self()->robust = (struct lx_robust_head *)a[0];
    return 0;
}

long lx_sys_get_robust_list(long *a)
{
    struct lx_thread *t = a[0] ? lx_thread_find((int)a[0]) : lx_thread_self();
    if (!t)
        return kill(lx_pid_in(a[0]), 0) == 0 || errno == EPERM ? -LX_EPERM : -LX_ESRCH;
    *(uint64_t *)a[1] = (uint64_t)(uintptr_t)t->robust;
    *(uint64_t *)a[2] = sizeof(struct lx_robust_head);
    return 0;
}

/* ---- identity ------------------------------------------------------------ */

#define ID_KEEP 0xffffffffu
#define ID (lx_proc.ident)

/* The QNX user, read once: under the view it does not change, and every stat asks. */
static uid_t host_uid;
static gid_t host_gid;

void lx_ident_init(uint32_t uid, uint32_t gid)
{
    ID.view = 1;
    host_uid = getuid();
    host_gid = getgid();
    ID.ruid = ID.euid = ID.suid = ID.base_uid = uid;
    ID.rgid = ID.egid = ID.sgid = ID.base_gid = gid;
}

/* The ids a program had when it called execve (qsl-exec -c). As on Linux,
 * the saved ids become the effective ones. */
void lx_ident_exec(uint32_t ruid, uint32_t euid, uint32_t rgid, uint32_t egid)
{
    if (!ID.view)
        return;
    ID.ruid = ruid;
    ID.euid = ID.suid = euid;
    ID.rgid = rgid;
    ID.egid = ID.sgid = egid;
}

uint32_t lx_uid_to_guest(uid_t u) { return ID.view && u == host_uid ? ID.base_uid : (uint32_t)u; }
uint32_t lx_gid_to_guest(gid_t g) { return ID.view && g == host_gid ? ID.base_gid : (uint32_t)g; }
uid_t lx_uid_to_host(uint32_t u) { return ID.view && u == ID.base_uid ? host_uid : (uid_t)u; }
gid_t lx_gid_to_host(uint32_t g) { return ID.view && g == ID.base_gid ? host_gid : (gid_t)g; }

/* A program that has become another user of the distribution (su, gosu, a
 * service that gives up root) expects that what it makes is that user's.
 * Where the QNX user is root, it is given to that user (lx_view_own);
 * elsewhere the QNX user's files appear as the current user's. */
static int other_user(void) { return ID.view && (ID.euid != ID.base_uid || ID.egid != ID.base_gid); }
int lx_view_gives(void) { return other_user() && host_uid == 0; }
uint32_t lx_owner_to_guest(uid_t u) { return other_user() && host_uid != 0 && u == host_uid ? ID.euid : lx_uid_to_guest(u); }
uint32_t lx_group_to_guest(gid_t g) { return other_user() && host_uid != 0 && g == host_gid ? ID.egid : lx_gid_to_guest(g); }

/* Give what was just made at `path` (or is open as `fd`) to its user. */
void lx_view_own(int dirfd, const char *path, int fd)
{
    struct stat st;
    if (!lx_view_gives() || (fd >= 0 ? fstat(fd, &st) : fstatat(dirfd, path, &st, AT_SYMLINK_NOFOLLOW)) < 0)
        return;
    uid_t u = st.st_uid == host_uid ? lx_uid_to_host(ID.euid) : (uid_t)-1;
    gid_t g = st.st_gid == host_gid ? lx_gid_to_host(ID.egid) : (gid_t)-1; /* (else a set-group-ID directory's) */
    if ((fd >= 0 ? fchown(fd, u, g) : fchownat(dirfd, path, u, g, AT_SYMLINK_NOFOLLOW)) < 0)
        LXLOG(1, "cannot give a new file to its user: %s", strerror(errno));
}

long lx_sys_getuid(long *a) { (void)a; return ID.view ? (long)ID.ruid : (long)getuid(); }
long lx_sys_geteuid(long *a) { (void)a; return ID.view ? (long)ID.euid : (long)lx_euid(); }
long lx_sys_getgid(long *a) { (void)a; return ID.view ? (long)ID.rgid : (long)getgid(); }
long lx_sys_getegid(long *a) { (void)a; return ID.view ? (long)ID.egid : (long)getegid(); }

/* Capabilities, as the identity view implies: a guest root (euid 0) starts
 * with all of them, anyone else with none, as on Linux without file
 * capabilities. From there they follow Linux's rules: capset, and what a
 * change of user ids does to them (giving up root clears them unless
 * PR_SET_KEEPCAPS keeps the permitted set; taking up root again restores
 * the effective set), and set*id asks for CAP_SETUID and CAP_SETGID. This
 * changes what the guest sees and may do to its view, not what the host
 * allows: QNX has abilities instead. */
#define CAP_V1 0x19980330u
#define CAP_V2 0x20071026u
#define CAP_V3 0x20080522u
#define CAP_ALL ((1ull << (LX_CAP_LAST_CAP + 1)) - 1)
#define CAP_SETGID 6
#define CAP_SETUID 7
#define CAP_SETPCAP 8
struct lx_cap_header { uint32_t version; int pid; };
struct lx_cap_data { uint32_t effective, permitted, inheritable; };
static struct { int set; uint64_t eff, perm, inh; } CAPS;
static uint64_t cap_bset = CAP_ALL; /* the bounding set; prctl drops from it */

int lx_cred_root(void) { return (ID.view ? ID.euid : (uint32_t)lx_euid()) == 0; }

static void caps_ensure(void)
{
    if (!CAPS.set) {
        CAPS.perm = CAPS.eff = lx_cred_root() ? CAP_ALL : 0;
        CAPS.inh = 0;
        CAPS.set = 1;
    }
}

static void caps_now(uint64_t *e, uint64_t *p, uint64_t *i)
{
    caps_ensure();
    *p = CAPS.perm;
    *e = CAPS.eff;
    *i = CAPS.inh;
}

int lx_cap_has(int cap)
{
    /* Without the view the host's root is the guest's, less what capset
     * has dropped. */
    if (!ID.view && lx_euid() != 0)
        return 0;
    caps_ensure();
    return (CAPS.eff >> cap) & 1;
}

/* What a change of uids does to the capabilities (capabilities(7)). */
static void caps_after_uid(uint32_t r, uint32_t e, uint32_t s)
{
    int had_root = r == 0 || e == 0 || s == 0;
    if (had_root && ID.ruid && ID.euid && ID.suid) {
        if (!lx_keepcaps())
            CAPS.perm = 0;
        CAPS.eff = 0;
    }
    if (e == 0 && ID.euid != 0)
        CAPS.eff = 0;
    if (e != 0 && ID.euid == 0)
        CAPS.eff = CAPS.perm;
}

static long cap_words(struct lx_cap_header *h)
{
    if (h->version == CAP_V1)
        return 1;
    if (h->version == CAP_V2 || h->version == CAP_V3)
        return 2;
    h->version = CAP_V3; /* tells the caller the version the runtime speaks */
    return 0;
}

long lx_sys_capget(long *a)
{
    struct lx_cap_header *h = (struct lx_cap_header *)a[0];
    struct lx_cap_data *d = (struct lx_cap_data *)a[1];
    long n = cap_words(h);
    if (!n)
        return d ? -LX_EINVAL : 0;
    if (h->pid < 0)
        return -LX_EINVAL;
    if (h->pid != 0 && h->pid != lx_getpid() && !lx_thread_find(h->pid) && kill(lx_pid_in(h->pid), 0) < 0)
        return -LX_ESRCH;
    if (!d)
        return 0;
    uint64_t e, p, i;
    caps_now(&e, &p, &i);
    for (long w = 0; w < n; w++)
        d[w] = (struct lx_cap_data){(uint32_t)(e >> (32 * w)), (uint32_t)(p >> (32 * w)),
                                    (uint32_t)(i >> (32 * w))};
    return 0;
}

long lx_sys_capset(long *a)
{
    struct lx_cap_header *h = (struct lx_cap_header *)a[0];
    const struct lx_cap_data *d = (const struct lx_cap_data *)a[1];
    long n = cap_words(h);
    if (!n)
        return -LX_EINVAL;
    if (h->pid != 0 && h->pid != lx_getpid() && h->pid != lx_thread_self()->tid)
        return -LX_EPERM; /* only one's own */
    uint64_t oe, op, oi;
    caps_now(&oe, &op, &oi);
    uint64_t ne = oe & ~0xffffffffull, np = op & ~0xffffffffull, ni = oi & ~0xffffffffull;
    if (n == 2)
        ne = np = ni = 0;
    for (long w = 0; w < n; w++) {
        ne |= (uint64_t)d[w].effective << (32 * w);
        np |= (uint64_t)d[w].permitted << (32 * w);
        ni |= (uint64_t)d[w].inheritable << (32 * w);
    }
    ne &= CAP_ALL, np &= CAP_ALL, ni &= CAP_ALL;
    if ((ni & ~(oi | op)) && !(oe & (1ull << CAP_SETPCAP)))
        return -LX_EPERM;
    if (ni & ~(oi | cap_bset)) /* even with CAP_SETPCAP */
        return -LX_EPERM;
    if ((np & ~op) || (ne & ~np))
        return -LX_EPERM;
    CAPS.set = 1, CAPS.eff = ne, CAPS.perm = np, CAPS.inh = ni;
    return 0;
}

/* ---- user namespaces --------------------------------------------------------
 * unshare(CLONE_NEWUSER): the guest's ids become the overflow id (65534)
 * until it writes /proc/self/uid_map and gid_map, and it holds every
 * capability inside. A map of one range is taken: the ids it maps the old
 * ones to are what the guest is from then on (`unshare -r` maps itself to
 * root), and the QNX user's files belong to whom the old view's id maps
 * to. Like the rest of the view, this is what the guest sees; QNX still
 * checks the QNX user. */
static struct {
    int in;                     /* inside a namespace of its own */
    uint32_t uid, gid;          /* the ids before (the parent namespace's) */
    uint32_t base_uid, base_gid;
    int umapped, gmapped, deny;
    uint32_t umap[3], gmap[3];  /* inside, outside, count */
} NS;

void lx_userns_enter(void)
{
    if (!ID.view)
        lx_ident_init(lx_euid(), getegid()), NS.base_uid = ID.base_uid, NS.base_gid = ID.base_gid;
    NS.in = 1;
    NS.uid = ID.euid;
    NS.gid = ID.egid;
    NS.base_uid = ID.base_uid;
    NS.base_gid = ID.base_gid;
    NS.umapped = NS.gmapped = NS.deny = 0;
    ID.ruid = ID.euid = ID.suid = 65534;
    ID.rgid = ID.egid = ID.sgid = 65534;
    ID.base_uid = ID.base_gid = 65534;
    CAPS.set = 1;
    CAPS.eff = CAPS.perm = CAP_ALL;
    CAPS.inh = 0;
}

static uint32_t map_one(const uint32_t m[3], uint32_t outside)
{
    return outside >= m[1] && outside - m[1] < m[2] ? m[0] + (outside - m[1]) : 65534;
}

/* A write to uid_map (gid = 0) or gid_map (gid = 1). */
long lx_userns_map(int gid, const char *text)
{
    unsigned in, out, count;
    if (!NS.in)
        return -LX_EPERM; /* the initial namespace's map is fixed */
    if (sscanf(text, "%u %u %u", &in, &out, &count) != 3 || !count)
        return -LX_EINVAL;
    if (gid ? NS.gmapped : NS.umapped)
        return -LX_EPERM; /* written once */
    uint32_t own = gid ? NS.gid : NS.uid;
    if (!(count == 1 && out == own) && !lx_cap_has(CAP_SETUID))
        return -LX_EPERM;
    if (gid && !NS.deny && !lx_cap_has(CAP_SETGID))
        return -LX_EPERM; /* setgroups must be denied first */
    uint32_t *m = gid ? NS.gmap : NS.umap;
    m[0] = in, m[1] = out, m[2] = count;
    if (gid) {
        NS.gmapped = 1;
        ID.rgid = ID.egid = ID.sgid = map_one(m, NS.gid);
        ID.base_gid = map_one(m, NS.base_gid);
    } else {
        NS.umapped = 1;
        ID.ruid = ID.euid = ID.suid = map_one(m, NS.uid);
        ID.base_uid = map_one(m, NS.base_uid);
    }
    return 0;
}

long lx_userns_setgroups(const char *text)
{
    if (!NS.in)
        return -LX_EPERM;
    if (strncmp(text, "deny", 4) == 0)
        NS.deny = 1;
    else if (strncmp(text, "allow", 5) == 0 && !NS.deny)
        NS.deny = 0;
    else
        return -LX_EINVAL;
    return 0;
}

/* What uid_map, gid_map and setgroups read. */
void lx_userns_show(int which, char *out, size_t cap)
{
    if (which == 2) {
        snprintf(out, cap, "%s\n", NS.in && NS.deny ? "deny" : "allow");
        return;
    }
    const uint32_t *m = which ? NS.gmap : NS.umap;
    if (!NS.in)
        snprintf(out, cap, "%10u %10u %10u\n", 0u, 0u, 4294967295u);
    else if (which ? NS.gmapped : NS.umapped)
        snprintf(out, cap, "%10u %10u %10u\n", m[0], m[1], m[2]);
    else
        out[0] = 0;
}

/* PR_CAPBSET_READ and PR_CAPBSET_DROP (sys_misc.c). */
long lx_cap_bset(int drop, long cap)
{
    if (cap < 0 || cap > LX_CAP_LAST_CAP)
        return -LX_EINVAL;
    if (!drop)
        return (cap_bset >> cap) & 1;
    uint64_t e, p, i;
    caps_now(&e, &p, &i);
    if (!(e & (1ull << CAP_SETPCAP)))
        return -LX_EPERM;
    cap_bset &= ~(1ull << cap);
    return 0;
}

/* Linux set*id rules, applied to the view: with CAP_SETUID (CAP_SETGID) the
 * guest may set anything; otherwise it may only switch among its real,
 * effective and saved ids. */
static long set_ids(uint32_t *r, uint32_t *e, uint32_t *sv, uint32_t nr, uint32_t ne, uint32_t ns, int cap)
{
    caps_ensure();
    int priv = (CAPS.eff >> cap) & 1;
    uint32_t v[3] = {nr, ne, ns};
    for (int i = 0; i < 3; i++)
        if (v[i] != ID_KEEP && !priv && v[i] != *r && v[i] != *e && v[i] != *sv)
            return -LX_EPERM;
    if (nr != ID_KEEP) *r = nr;
    if (ne != ID_KEEP) *e = ne;
    if (ns != ID_KEEP) *sv = ns;
    return 0;
}

/* Without the view the ids are the host's, but its saved ids cannot be
 * read or set apart from the others: this process keeps them, as Linux
 * would (the effective ones at start, and as each change leaves them),
 * and checks every change by Linux's rules before the host makes it. */
static int nv_init;
static uint32_t nv_suid, nv_sgid;

static void nv_ensure(void)
{
    if (!nv_init) {
        nv_suid = (uint32_t)lx_euid();
        nv_sgid = (uint32_t)getegid();
        nv_init = 1;
    }
}

/* setres[ug]id without the view. */
/* The host's effective uid. Asked once: on QNX lx_euid() is a kernel call,
 * and the uid changes only below (nv_setres) or with an execve. */
static int euid_known;
static uid_t euid_v;

uid_t lx_euid(void)
{
    if (!__atomic_load_n(&euid_known, __ATOMIC_ACQUIRE)) {
        euid_v = geteuid();
        __atomic_store_n(&euid_known, 1, __ATOMIC_RELEASE);
    }
    return euid_v;
}

static long nv_setres(int uid, uint32_t r, uint32_t e, uint32_t s)
{
    nv_ensure();
    uint32_t cr = uid ? (uint32_t)getuid() : (uint32_t)getgid();
    uint32_t ce = uid ? (uint32_t)lx_euid() : (uint32_t)getegid();
    uint32_t *cs = uid ? &nv_suid : &nv_sgid;
    if (!lx_cap_has(uid ? CAP_SETUID : CAP_SETGID)) {
        uint32_t v[3] = {r, e, s};
        for (int i = 0; i < 3; i++)
            if (v[i] != ID_KEEP && v[i] != cr && v[i] != ce && v[i] != *cs)
                return -LX_EPERM;
    }
    if (r != ID_KEEP || e != ID_KEEP) {
        lx_host_self_open(); /* its own /proc entry, while it may open it (host_proc.c) */
        if (uid)
            lx_path_keep_mounts(); /* and the mount table, named by the user (path.c) */
        int hr = uid ? setreuid(r == ID_KEEP ? (uid_t)-1 : (uid_t)r, e == ID_KEEP ? (uid_t)-1 : (uid_t)e)
                     : setregid(r == ID_KEEP ? (gid_t)-1 : (gid_t)r, e == ID_KEEP ? (gid_t)-1 : (gid_t)e);
        if (uid)
            __atomic_store_n(&euid_known, 0, __ATOMIC_RELAXED);
        if (hr < 0)
            return lx_err(errno);
    }
    if (s != ID_KEEP)
        *cs = s;
    return 0;
}

/* setre[ug]id without the view: the real id may become the effective
 * one, the effective any of the three; the saved one follows the new
 * effective one when the real one is set, or the effective one is set
 * to something other than the real one. */
static long nv_setre(int uid, uint32_t r, uint32_t e)
{
    nv_ensure();
    uint32_t cr = uid ? (uint32_t)getuid() : (uint32_t)getgid();
    uint32_t ce = uid ? (uint32_t)lx_euid() : (uint32_t)getegid();
    uint32_t cs = uid ? nv_suid : nv_sgid;
    if (!lx_cap_has(uid ? CAP_SETUID : CAP_SETGID) &&
        ((r != ID_KEEP && r != cr && r != ce) || (e != ID_KEEP && e != cr && e != ce && e != cs)))
        return -LX_EPERM;
    uint32_t ne = e != ID_KEEP ? e : ce;
    uint32_t ns = (r != ID_KEEP || (e != ID_KEEP && e != cr)) ? ne : ID_KEEP;
    return nv_setres(uid, r, e, ns);
}

/* set[ug]id without the view: privileged, all three; otherwise the
 * effective one, to the real or the saved one. */
static long nv_set(int uid, uint32_t v)
{
    nv_ensure();
    if (lx_cap_has(uid ? CAP_SETUID : CAP_SETGID))
        return nv_setres(uid, v, v, v);
    uint32_t cr = uid ? (uint32_t)getuid() : (uint32_t)getgid();
    if (v != cr && v != (uid ? nv_suid : nv_sgid))
        return -LX_EPERM;
    return nv_setres(uid, ID_KEEP, v, ID_KEEP);
}

long lx_sys_setresuid(long *a)
{
    if (!ID.view)
        return nv_setres(1, (uint32_t)a[0], (uint32_t)a[1], (uint32_t)a[2]);
    uint32_t r = ID.ruid, e = ID.euid, s = ID.suid;
    long ret = set_ids(&ID.ruid, &ID.euid, &ID.suid, (uint32_t)a[0], (uint32_t)a[1], (uint32_t)a[2], CAP_SETUID);
    if (ret == 0)
        caps_after_uid(r, e, s);
    return ret;
}

long lx_sys_setresgid(long *a)
{
    if (!ID.view)
        return nv_setres(0, (uint32_t)a[0], (uint32_t)a[1], (uint32_t)a[2]);
    return set_ids(&ID.rgid, &ID.egid, &ID.sgid, (uint32_t)a[0], (uint32_t)a[1], (uint32_t)a[2], CAP_SETGID);
}

long lx_sys_setreuid(long *a)
{
    if (!ID.view)
        return nv_setre(1, (uint32_t)a[0], (uint32_t)a[1]);
    long b[6] = {a[0], a[1], ID_KEEP, 0, 0, 0};
    return lx_sys_setresuid(b);
}

long lx_sys_setregid(long *a)
{
    if (!ID.view)
        return nv_setre(0, (uint32_t)a[0], (uint32_t)a[1]);
    long b[6] = {a[0], a[1], ID_KEEP, 0, 0, 0};
    return lx_sys_setresgid(b);
}

/* The file system ids: kept and reported as Linux's (permitted to be one of
 * the real, effective or saved ids, or anything with CAP_SETUID/SETGID),
 * following the effective id whenever that changes. QNX checks file access
 * with the effective id: open checks the mode bits for the fs ids first
 * where they differ (sys_fs.c). */
static struct {
    int set;
    uint32_t id, at; /* the fs id, and the effective id it was set under */
} fs_ids[2];         /* [1] user, [0] group */

static long set_fsid(int uid, uint32_t want)
{
    uint32_t r, e, s;
    if (ID.view) {
        r = uid ? ID.ruid : ID.rgid, e = uid ? ID.euid : ID.egid, s = uid ? ID.suid : ID.sgid;
    } else {
        nv_ensure();
        r = (uint32_t)(uid ? getuid() : getgid()), e = (uint32_t)(uid ? lx_euid() : getegid());
        s = uid ? nv_suid : nv_sgid;
    }
    uint32_t old = fs_ids[uid].set && fs_ids[uid].at == e ? fs_ids[uid].id : e;
    if (want == (uint32_t)-1)
        return (long)old;
    if (lx_cap_has(uid ? CAP_SETUID : CAP_SETGID) || want == r || want == e || want == s || want == old) {
        fs_ids[uid].id = want;
        fs_ids[uid].at = e;
        fs_ids[uid].set = 1;
    }
    return (long)old;
}

/* The fs ids where they differ from the effective ones (1), for the open
 * check in sys_fs.c, or 0. */
int lx_fsid_differs(uint32_t *fu, uint32_t *fg)
{
    if (!fs_ids[0].set && !fs_ids[1].set)
        return 0;
    uint32_t eu, eg;
    if (ID.view) {
        eu = ID.euid, eg = ID.egid;
    } else {
        eu = (uint32_t)lx_euid(), eg = (uint32_t)getegid();
    }
    *fu = fs_ids[1].set && fs_ids[1].at == eu ? fs_ids[1].id : eu;
    *fg = fs_ids[0].set && fs_ids[0].at == eg ? fs_ids[0].id : eg;
    return *fu != eu || *fg != eg;
}

long lx_sys_setfsuid(long *a) { return set_fsid(1, (uint32_t)a[0]); }
long lx_sys_setfsgid(long *a) { return set_fsid(0, (uint32_t)a[0]); }

long lx_sys_setuid(long *a)
{
    if (!ID.view)
        return nv_set(1, (uint32_t)a[0]);
    /* Privileged: all three ids; otherwise just the effective one. */
    int priv = lx_cap_has(CAP_SETUID);
    long b[6] = {priv ? a[0] : (long)ID_KEEP, a[0], priv ? a[0] : (long)ID_KEEP, 0, 0, 0};
    return lx_sys_setresuid(b);
}

long lx_sys_setgid(long *a)
{
    if (!ID.view)
        return nv_set(0, (uint32_t)a[0]);
    int priv = lx_cap_has(CAP_SETGID);
    long b[6] = {priv ? a[0] : (long)ID_KEEP, a[0], priv ? a[0] : (long)ID_KEEP, 0, 0, 0};
    return lx_sys_setresgid(b);
}

static void put_ids(long *a, uint32_t r, uint32_t e, uint32_t s)
{
    *(uint32_t *)a[0] = r;
    *(uint32_t *)a[1] = e;
    *(uint32_t *)a[2] = s;
}

long lx_sys_getresuid(long *a)
{
    nv_ensure();
    if (ID.view)
        put_ids(a, ID.ruid, ID.euid, ID.suid);
    else
        put_ids(a, getuid(), lx_euid(), nv_suid);
    return 0;
}

long lx_sys_getresgid(long *a)
{
    nv_ensure();
    if (ID.view)
        put_ids(a, ID.rgid, ID.egid, ID.sgid);
    else
        put_ids(a, getgid(), getegid(), nv_sgid);
    return 0;
}

long lx_sys_getgroups(long *a)
{
    if (ID.view) { /* the view has one group: the effective one */
        if (a[0] == 0)
            return 1;
        ((uint32_t *)a[1])[0] = ID.egid;
        return 1;
    }
    gid_t g[64];
    int n = getgroups(64, g);
    if (n < 0)
        return lx_err(errno);
    if (a[0] == 0)
        return n;
    if (a[0] < n)
        return -LX_EINVAL;
    for (int i = 0; i < n; i++)
        ((uint32_t *)a[1])[i] = (uint32_t)g[i];
    return n;
}

long lx_sys_setgroups(long *a)
{
    if (a[0] < 0 || a[0] > 65536) /* NGROUPS_MAX */
        return -LX_EINVAL;
    const volatile uint32_t *list = (const uint32_t *)a[1];
    for (long i = 0; i < a[0]; i++) /* the list is read before anything else: EFAULT */
        (void)list[i];
    if (!lx_cap_has(CAP_SETGID))
        return -LX_EPERM;
    if (ID.view) /* supplementary groups are part of the view only */
        return 0;
    if (a[0] > 64)
        return -LX_EINVAL; /* more than the host keeps */
    gid_t g[64];
    for (long i = 0; i < a[0]; i++)
        g[i] = ((const uint32_t *)a[1])[i];
    LX_RET(setgroups((int)a[0], g));
}

long lx_sys_setpgid(long *a)
{
    pid_t p = a[0] ? lx_pid_in(a[0]) : getpid();
    /* A new group is named after its leader, who may not have one yet. */
    pid_t g = a[1] == 0 ? 0 : a[1] == lx_pid_out(p) ? p : lx_pgid_in(a[1]);
    LX_RET(setpgid(p, g));
}

static long pid_ret(pid_t r) { return r < 0 ? lx_err(errno) : lx_pid_out(r); }

long lx_sys_getpgid(long *a) { return pid_ret(getpgid(lx_pid_in(a[0]))); }
long lx_sys_getsid(long *a) { return pid_ret(getsid(lx_pid_in(a[0]))); }
long lx_sys_setsid(long *a) { (void)a; return pid_ret(setsid()); }

/* ---- clone / fork ------------------------------------------------------- */

/* The runtime's locks around the host fork, every global one: a lock some
 * other thread held at the fork would stay held in the child for ever.
 * Where one module takes another's lock while holding its own (a timer
 * looking up its thread, epoll the descriptor table), the other's comes
 * later in this list; futex buckets, descriptor objects and the
 * notification channel, which hold no state a child keeps, are reset in
 * the child instead. */
static void fork_phase(int phase)
{
    void (*const mods[])(int) = {lx_timer_fork, lx_event_fork, lx_mm_fork, lx_filemap_fork, lx_lazy_fork, lx_tty_fork,
                                 lx_misc_fork, lx_net_fork, lx_ofd_fork, lx_seal_fork, lx_fd_fork, lx_thread_fork};
    int n = (int)(sizeof(mods) / sizeof(mods[0]));
    for (int i = 0; i < n; i++)
        mods[phase == LX_FORK_PREPARE ? i : n - 1 - i](phase);
}

/* vfork and CLONE_VM|CLONE_VFORK run as a fork, but a vfork child shares
 * its parent's memory until it execs or exits, and glibc's posix_spawn
 * relies on that: a child whose exec fails stores errno in the parent's
 * frame (just above the stack pointer at clone) before _exit. So, as on
 * Linux, the parent waits until the child has exec'd or exited, and a
 * child that exits without exec'ing sends back that stretch of stack; the
 * parent takes the bytes the child changed. */
#define VFORK_SPAN 8192

static int vfork_fd = -1;           /* in the child: to the parent, close-on-exec */
static uintptr_t vfork_lo, vfork_len;

struct span_ctx {
    uintptr_t at, end;
};

static int span_in(void *ctx, const struct lx_hmap *m)
{
    struct span_ctx *s = ctx;
    if (m->start <= s->at && s->at < m->end && (m->prot & PROT_READ) && (m->prot & PROT_WRITE)) {
        s->end = m->end;
        return 1;
    }
    return 0;
}

static void vfork_child_exits(void)
{
    if (vfork_fd < 0)
        return;
    const char *p = (const char *)vfork_lo;
    for (size_t done = 0; done < vfork_len;) {
        ssize_t n = write(vfork_fd, p + done, vfork_len - done);
        if (n <= 0)
            break;
        done += (size_t)n;
    }
    vfork_fd = -1;
}

static void vfork_parent_waits(int fd, uintptr_t lo, const unsigned char *before, size_t len)
{
    unsigned char after[VFORK_SPAN];
    size_t got = 0;
    for (;;) {
        ssize_t n = read(fd, after + got, len - got);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            break;
        got += (size_t)n;
        if (got == len)
            break;
    }
    lx_fd_close_internal(fd);
    if (got != len)
        return; /* exec'd (or died): nothing to take back */
    unsigned char *mem = (unsigned char *)lo;
    for (size_t i = 0; i < len; i++)
        if (after[i] != before[i])
            mem[i] = after[i];
}

static long do_fork(unsigned long flags, uintptr_t stack, int *ptid, int *ctid)
{
    struct lx_thread *t = lx_thread_self();
    if (t->sched_policy == 6) /* SCHED_DEADLINE: Linux lets it fork no child */
        return -LX_EAGAIN;
    int vfork = (flags & LX_CLONE_VFORK) != 0;
    int pipefd[2] = {-1, -1};
    unsigned char before[VFORK_SPAN];
    struct span_ctx span = {0, 0};
    if (vfork) {
        struct lx_cpu c;
        lx_cpu_from_uc(&c, t->uc);
        span.at = lx_cpu_get_sp(&c);
        if (lx_host_map_each(span_in, &span, 0) < 0 || !span.end || pipe2(pipefd, O_CLOEXEC) < 0) {
            vfork = 0;
        } else {
            if (span.end - span.at > VFORK_SPAN)
                span.end = span.at + VFORK_SPAN;
            memcpy(before, (const void *)span.at, span.end - span.at);
            pipefd[0] = lx_fd_hide(pipefd[0]);
            pipefd[1] = lx_fd_hide(pipefd[1]);
        }
    }
    if (__builtin_expect(lx_trace_on, 0))
        lx_trace_fork_prepare(flags);
    lx_futex_share_ready();
    fork_phase(LX_FORK_PREPARE);
    uint64_t pending = t->pending;
    pid_t pid = fork();
    int err = errno;
    fork_phase(pid == 0 ? LX_FORK_CHILD : LX_FORK_PARENT);
    if (pid < 0) {
        if (vfork) {
            lx_fd_close_internal(pipefd[0]);
            lx_fd_close_internal(pipefd[1]);
        }
        return lx_err(err);
    }
    if (pid > 0) {
        if (flags & LX_CLONE_PIDFD) {
            long fd = lx_pidfd_new(pid, 0);
            *ptid = fd >= 0 ? (int)lx_fd_guest(fd) : -1;
        } else if (flags & LX_CLONE_PARENT_SETTID) {
            *ptid = (int)lx_pid_out(pid);
        }
        if (vfork) {
            lx_fd_close_internal(pipefd[1]);
            vfork_parent_waits(pipefd[0], span.at, before, span.end - span.at);
        }
        if (__builtin_expect(lx_trace_on, 0))
            lx_trace_forked(pid);
        return lx_pid_out(pid);
    }
    if (vfork_fd >= 0) /* a vfork child's own child: not the one to report */
        lx_fd_close_internal(vfork_fd);
    vfork_fd = -1;
    if (vfork) {
        lx_fd_close_internal(pipefd[0]);
        vfork_fd = pipefd[1];
        vfork_lo = span.at;
        vfork_len = span.end - span.at;
    }
    lx_thread_after_fork(t);
    lx_futex_after_fork();
    lx_path_after_fork();
    lx_host_notify_after_fork();
    lx_sysv_after_fork();
    lx_signal_after_fork(pending);
    lx_itimer_after_fork();
    if (__builtin_expect(lx_trace_on, 0))
        lx_trace_fork_child();
    if (flags & LX_CLONE_CHILD_SETTID)
        *ctid = t->tid;
    if (flags & LX_CLONE_CHILD_CLEARTID)
        t->clear_tid = ctid;
    if (stack) { /* return 0 on the new stack */
        struct lx_cpu c;
        lx_cpu_from_uc(&c, t->uc);
        lx_cpu_set_sp(&c, stack);
        lx_cpu_after_syscall(&c, 0);
        lx_cpu_to_uc(t->uc, &c);
        t->uc_replaced = 1;
    }
    return 0;
}

long lx_sys_clone(long *a)
{
    unsigned long flags = (unsigned long)a[0];
    uintptr_t stack = (uintptr_t)a[1];
    int *ptid = (int *)a[2];
    uintptr_t tls = (uintptr_t)a[LX_CLONE_ARG_TLS];
    int *ctid = (int *)a[LX_CLONE_ARG_CTID];

    if ((flags & LX_CLONE_PIDFD) && (flags & (LX_CLONE_PARENT_SETTID | LX_CLONE_THREAD)))
        return -LX_EINVAL;
    if (!(flags & LX_CLONE_VM) || (flags & LX_CLONE_VFORK)) {
        /* new namespaces (bubblewrap, unshare --fork) come with the child */
        long e = lx_ns_check(flags);
        if (e)
            return e;
        long r = do_fork(flags, stack, ptid, ctid);
        if (r == 0)
            lx_ns_enter(flags);
        return r;
    }

    const unsigned long thread_flags = LX_CLONE_VM | LX_CLONE_FS | LX_CLONE_FILES |
                                       LX_CLONE_SIGHAND | LX_CLONE_THREAD;
    if ((flags & thread_flags) != thread_flags) {
        LXLOG(1, "clone flags %#lx not supported", flags);
        return -LX_EINVAL;
    }
    struct lx_thread *t = lx_thread_self();
    struct lx_cpu c;
    lx_cpu_from_uc(&c, t->uc);
    lx_cpu_after_syscall(&c, 0);
    if (stack)
        lx_cpu_set_sp(&c, stack);
    if (__builtin_expect(lx_trace_on, 0))
        lx_trace_fork_prepare(flags);
    long tid = lx_thread_create(&c, (flags & LX_CLONE_SETTLS) ? tls : lx_tls.guest_tp,
                                (flags & LX_CLONE_PARENT_SETTID) ? ptid : NULL,
                                (flags & LX_CLONE_CHILD_SETTID) ? ctid : NULL,
                                (flags & LX_CLONE_CHILD_CLEARTID) ? ctid : NULL);
    if (__builtin_expect(lx_trace_on, 0))
        lx_trace_forked(tid);
    return tid;
}

long lx_sys_fork(long *a)
{
    (void)a;
    return do_fork(0, 0, NULL, NULL);
}

long lx_sys_vfork(long *a)
{
    (void)a;
    return do_fork(LX_CLONE_VFORK, 0, NULL, NULL);
}

/* ---- execve ------------------------------------------------------------- */

/* The guest's dynamic-linker variables (LD_LIBRARY_PATH, LD_PRELOAD, ...)
 * name Linux libraries; the host's loader must not see them. For a new
 * qsl they travel renamed and main() restores them (`hide` = 1); a host
 * program does not get them at all (`hide` = 0). The array is used once,
 * right before execve; its strings are the guest's, except the renamed
 * ones, which are listed again after the terminating NULL so that
 * host_env_free() frees exactly those. The guest's memory is read through
 * before anything is allocated: a bad pointer leaks nothing. */
#define GUEST_LD "QSL_GUEST_"

static char **host_env(char *const *envp, int hide)
{
    int n = 0, nld = 0;
    for (; envp && envp[n]; n++)
        if (strncmp(envp[n], "LD_", 3) == 0)
            nld += strlen(envp[n]) > 0;
    char **out = calloc((size_t)n + (size_t)nld + 2, sizeof(char *));
    if (!out)
        return NULL;
    char **own = out + n + 1;
    int k = 0;
    for (int i = 0; i < n; i++) {
        if (strncmp(envp[i], "LD_", 3) != 0) {
            out[k++] = envp[i];
        } else if (hide) {
            size_t len = strlen(envp[i]) + sizeof(GUEST_LD);
            char *v = malloc(len);
            if (v) {
                snprintf(v, len, GUEST_LD "%s", envp[i]);
                out[k++] = *own++ = v;
            }
        }
    }
    return out;
}

static void host_env_free(char **env, char *const *envp)
{
    if (!env)
        return;
    int n = 0;
    while (envp && envp[n])
        n++;
    for (char **own = env + n + 1; *own; own++)
        free(*own);
    free(env);
}

void lx_env_restore(char **env)
{
    for (; env && *env; env++)
        if (strncmp(*env, GUEST_LD "LD_", sizeof(GUEST_LD) + 2) == 0)
            *env += sizeof(GUEST_LD) - 1;
}

/* Interop: is this ELF file a host program rather than a Linux one? QNX
 * programs name the QNX dynamic linker; a program for another machine
 * (on the Linux test host: the build machine's own) is left to the host
 * kernel too, which runs it or refuses it. */
static int host_program(int fd)
{
    lx_Elf64_Ehdr eh;
    if (pread(fd, &eh, sizeof(eh), 0) != (ssize_t)sizeof(eh))
        return 0;
    if (eh.e_ident[4] != LX_ELFCLASS64 || eh.e_machine != LX_EM_HOST)
        return 1;
    for (int i = 0; i < eh.e_phnum && i < 64; i++) {
        lx_Elf64_Phdr ph;
        char interp[64] = {0};
        if (pread(fd, &ph, sizeof(ph), (off_t)(eh.e_phoff + (uint64_t)i * sizeof(ph))) != (ssize_t)sizeof(ph))
            return 0;
        if (ph.p_type == LX_PT_INTERP &&
            pread(fd, interp, sizeof(interp) - 1, (off_t)ph.p_offset) > 0)
            return strstr(interp, "ldqnx") != NULL;
    }
    return 0;
}

/* A program file found for execve: open, and where it is. */
struct prog {
    struct lx_hpath hp;
    char exe[PATH_MAX]; /* its name for the new process */
    int fd;
    unsigned char head[256];
    ssize_t n;
};

static long prog_open(const char *path, struct prog *p)
{
    LX_RESOLVE(LX_AT_FDCWD, path, 0, p->hp);
    if (p->hp.missing)
        return -LX_ENOENT; /* (a shell's search through PATH: path.c's walk just looked) */
    int pid, fd, end = 0;
    if (p->hp.proc && ((sscanf(p->hp.guest, "/proc/self/fd/%d%n", &fd, &end) == 1 && !p->hp.guest[end]) ||
                       (sscanf(p->hp.guest, "/proc/%d/fd/%d%n", &pid, &fd, &end) == 2 && !p->hp.guest[end] &&
                        pid == lx_getpid()))) {
        p->fd = lx_fd_dup_internal(fd); /* a memfd, or a file with no name any more */
    } else {
        if (faccessat(p->hp.dirfd, p->hp.path, X_OK, 0) < 0)
            return lx_err(errno);
        int tmp = openat(p->hp.dirfd, p->hp.path, O_RDONLY | O_CLOEXEC);
        p->fd = tmp < 0 ? -1 : lx_fd_hide(tmp);
    }
    if (p->fd < 0)
        return lx_err(errno);
    long busy = lx_busy_exec_check(p->fd); /* open for writing somewhere */
    if (busy) {
        lx_fd_close_internal(p->fd);
        return busy;
    }
    p->n = pread(p->fd, p->head, sizeof(p->head) - 1, 0);
    if (p->n < 0) { /* a directory */
        lx_fd_close_internal(p->fd);
        return -LX_EACCES;
    }
    p->head[p->n] = 0;
    if (lx_proc.root_len) {
        strcpy(p->exe, p->hp.guest);
    } else if (!realpath(p->hp.path, p->exe)) {
        snprintf(p->exe, sizeof(p->exe), "%s", path);
    }
    return 0;
}

/* The interpreter and its optional argument from a "#!" line: 0, or -1 if
 * the line names none. They are strings inside the head. */
static int shebang(struct prog *p, char **interp, char **arg)
{
    char *s = (char *)p->head + 2, *nl = strchr(s, '\n');
    if (nl)
        *nl = 0;
    s += strspn(s, " \t");
    *interp = s;
    s += strcspn(s, " \t");
    *arg = NULL;
    if (*s) {
        *s++ = 0;
        s += strspn(s, " \t");
        for (size_t len = strlen(s); len && strchr(" \t\r", s[len - 1]);)
            s[--len] = 0;
        if (*s)
            *arg = s;
    }
    return **interp ? 0 : -1;
}

/* Open the program interpreter (ld.so) that an ELF file names: its
 * descriptor, -1 if it names none, or a -errno below that. */
static long interp_open(int fd)
{
    lx_Elf64_Ehdr eh;
    if (pread(fd, &eh, sizeof(eh), 0) != (ssize_t)sizeof(eh) || eh.e_phentsize != sizeof(lx_Elf64_Phdr))
        return -LX_ENOEXEC;
    for (int i = 0; i < eh.e_phnum && i < 64; i++) {
        lx_Elf64_Phdr ph;
        char path[PATH_MAX];
        if (pread(fd, &ph, sizeof(ph), (off_t)(eh.e_phoff + (uint64_t)i * sizeof(ph))) != (ssize_t)sizeof(ph))
            return -LX_ENOEXEC;
        if (ph.p_type != LX_PT_INTERP)
            continue;
        if (ph.p_filesz < 2 || ph.p_filesz >= sizeof(path) ||
            pread(fd, path, ph.p_filesz, (off_t)ph.p_offset) != (ssize_t)ph.p_filesz)
            return -LX_ENOEXEC;
        path[ph.p_filesz - 1] = 0;
        struct lx_hpath hp;
        LX_RESOLVE(LX_AT_FDCWD, path, 0, hp);
        int r = openat(hp.dirfd, hp.path, O_RDONLY | O_CLOEXEC);
        return r < 0 ? lx_err(errno) : lx_fd_hide(r);
    }
    return -1;
}

/* A QNX program: the host runs it, in the same cwd and descriptors. */
static long exec_host(const struct lx_hpath *hp, char *const *argv, char *const *envp)
{
    int argc = 0;
    while (argv[argc])
        argc++;
    char **env = host_env(envp, 0);
    char **hargv = calloc((size_t)argc + 1, sizeof(char *));
    if (!hargv) {
        host_env_free(env, envp);
        return -LX_ENOMEM;
    }
    for (int i = 0; i < argc; i++) { /* /mnt/qnx/... means the QNX path */
        const char *h = i ? lx_path_host_arg(argv[i]) : NULL;
        hargv[i] = h ? (char *)h : argv[i];
    }
    lx_sysv_exec(1);
    lx_signal_exec(1);
    lx_signal_block_begin(lx_thread_self());
    execve(hp->path, hargv, env ? env : envp);
    int e = errno;
    lx_signal_block_end();
    lx_signal_exec(0);
    lx_sysv_exec(0);
    host_env_free(env, envp);
    free(hargv);
    return lx_err(e);
}

/* Run the program in a new qsl-exec, which is told what this one knows:
 *   qsl-exec [-v...] [-r ROOT -w CWD] [-i UID:GID -c IDS] -m CPUS -p PRIO -U
 *            -E STATE -a ARGV0 -- PATH ARGV[1]...
 * STATE (lx_exec_state) is the descriptor band and limit, the descriptors
 * of the program file, its interpreter, the path cache and what carry.c
 * carries. The working directory, the guest's descriptors, ignored signals
 * and the signal mask carry over through the host execve. */
static const char *exec_name; /* what execve was given (lx_sys_execve) */

static long exec_guest(const struct prog *p, int interp, char *const *argv, char *const *envp)
{
    int argc = 0;
    while (argv[argc])
        argc++;
    char **env = host_env(envp, 1);
    enum { OPTS = 28 }; /* at most this many words before the guest's own arguments */
    char **hargv = calloc((size_t)argc + OPTS, sizeof(char *));
    if (!hargv) {
        host_env_free(env, envp);
        return -LX_ENOMEM;
    }
    int k = 0;
    hargv[k++] = lx_proc.self;
    for (int i = 0; i < lx_proc.verbose && i < 3; i++)
        hargv[k++] = "-v";
    if (lx_proc.root_len) {
        hargv[k++] = "-r";
        hargv[k++] = lx_proc.root;
        hargv[k++] = "-w";
        hargv[k++] = lx_proc.cwd;
    }
    char ident[32], ids[64];
    if (lx_proc.ident.view) {
        snprintf(ident, sizeof(ident), "%u:%u", lx_proc.ident.base_uid, lx_proc.ident.base_gid);
        hargv[k++] = "-i";
        hargv[k++] = ident;
        snprintf(ids, sizeof(ids), "%u,%u,%u,%u", ID.ruid, ID.euid, ID.rgid, ID.egid);
        hargv[k++] = "-c";
        hargv[k++] = ids;
    }
    if (!lx_proc.fast)
        hargv[k++] = "-s";
    /* The scheduling limits carry over; the locked abilities are inherited
     * (and stay locked), so the next qsl leaves them as they are. */
    char cpus[32], prio[32];
    lx_sched_exec_args(cpus, sizeof(cpus), prio, sizeof(prio));
    hargv[k++] = "-m";
    hargv[k++] = cpus;
    hargv[k++] = "-p";
    hargv[k++] = prio;
    hargv[k++] = "-U";
    char state[96];
    int names = lx_path_names_fd();
    int carry = lx_carry_save(); /* seccomp filters, no_new_privs, ...: carry.c */
    if (carry == -2) {
        host_env_free(env, envp);
        free(hargv);
        return -LX_ENOMEM; /* a filter that cannot follow must not be dropped */
    }
    snprintf(state, sizeof(state), "%d,%d,%d,%d,%d,%d", lx_fd_base, lx_fd_soft, p->fd, interp, names, carry);
    hargv[k++] = "-E";
    hargv[k++] = state;
    char comm[16];
    const char *base = exec_name ? strrchr(exec_name, '/') : NULL;
    snprintf(comm, sizeof(comm), "%.15s", base ? base + 1 : exec_name ? exec_name : p->exe);
    hargv[k++] = "-C"; /* as Linux names it: by the path given, a link's own name */
    hargv[k++] = comm;
    hargv[k++] = "-a";
    hargv[k++] = argc ? argv[0] : "";
    hargv[k++] = "--";
    hargv[k++] = (char *)p->exe;
    for (int i = 1; i < argc; i++)
        hargv[k++] = argv[i];
    hargv[k] = NULL;

    /* The new program starts with the guest's mask, not the runtime's. A
     * fork in another thread takes the table lock, so no child gets these
     * descriptors without close-on-exec. */
    const int keep[] = {p->fd, interp, names, carry};
    lx_sysv_exec(1); /* the new program has no segments attached */
    lx_signal_exec(1); /* ignored signals stay ignored */
    lx_signal_block_begin(lx_thread_self());
    lx_fd_cloexec_begin();
    for (int i = 0; i < 4; i++)
        if (keep[i] >= 0)
            fcntl(keep[i], F_SETFD, 0);
    /* Signals pending for the guest, and those sent from here on, go to
     * the new program (busy.c), which takes them as it starts. */
    uint64_t pend = lx_thread_self()->pending & ~LX_SIGBIT(64);
    lx_exec_owed_begin(pend);
    execve(lx_proc.self, hargv, env ? env : envp);
    int e = errno;
    lx_signal_owed(lx_exec_owed_end() & ~pend); /* still this program: what came meanwhile */
    for (int i = 0; i < 4; i++)
        if (keep[i] >= 0)
            fcntl(keep[i], F_SETFD, FD_CLOEXEC);
    lx_fd_cloexec_end();
    lx_signal_block_end();
    lx_signal_exec(0);
    lx_sysv_exec(0);
    if (carry >= 0)
        lx_fd_close_internal(carry);
    host_env_free(env, envp);
    free(hargv);
    return lx_err(e);
}

long lx_sys_execve(long *a)
{
    const char *path = (const char *)a[0];
    char *const *argv = (char *const *)a[1], *const *envp = (char *const *)a[2];
    static char *const none[] = {NULL};
    char **av = NULL; /* the command line a "#!" line makes */
    struct prog *p = calloc(1, sizeof(*p)), *script = NULL;
    if (!p)
        return -LX_ENOMEM;
    argv = argv ? argv : none;
    long r = prog_open(path, p);
    if (r < 0) {
        free(p);
        return r;
    }
    for (int depth = 0; p->n >= 2 && memcmp(p->head, "#!", 2) == 0; depth++) {
        char *interp, *arg;
        int argc = 0;
        while (argv[argc])
            argc++;
        char **nv = calloc((size_t)argc + 4, sizeof(char *));
        struct prog *next = calloc(1, sizeof(*next));
        r = !nv || !next ? -LX_ENOMEM : depth == 4 ? -LX_ELOOP : shebang(p, &interp, &arg) < 0 ? -LX_ENOEXEC
            : prog_open(interp, next);
        int k = 0;
        if (r == 0) {
            nv[k++] = strdup(interp);
            if (arg)
                nv[k++] = strdup(arg);
            /* A script with no name of its own goes by its descriptor,
             * which stays open for the interpreter. */
            nv[k++] = strdup(depth == 0 ? path : av[0]);
            for (int i = 1; i < argc; i++)
                nv[k++] = argv[i];
        }
        lx_fd_close_internal(p->fd);
        free(script);
        script = p;
        free(av); /* (the strings are few and the process is about to end) */
        argv = av = nv;
        p = next;
        if (r < 0)
            break;
    }
    int interp = -1;
    if (r == 0) {
        if (p->n < 4 || memcmp(p->head, "\177ELF", 4) != 0)
            r = -LX_ENOEXEC; /* shells then run the file as a script */
        else if (host_program(p->fd))
            r = exec_host(&p->hp, argv, envp);
        else if ((r = interp_open(p->fd)) >= -1) {
            exec_name = path;
            r = exec_guest(p, interp = (int)r, argv, envp);
            exec_name = NULL;
        }
        if (interp >= 0)
            lx_fd_close_internal(interp);
        lx_fd_close_internal(p->fd);
    }
    free(av);
    free(script);
    free(p);
    return r;
}

/* execveat: the program named relative to a descriptor, or (AT_EMPTY_PATH)
 * the descriptor's own file (fexecve). The runtime names programs by guest
 * path, which it keeps for descriptors inside a guest root; elsewhere a
 * relative execveat gives ENOSYS. */
long lx_sys_execveat(long *a)
{
    int dirfd = (int)a[0];
    const char *path = (const char *)a[1];
    long flags = a[4];
    char buf[PATH_MAX];
    if (flags & ~(long)(LX_AT_EMPTY_PATH | LX_AT_SYMLINK_NOFOLLOW))
        return -LX_EINVAL;
    if (!path)
        return -LX_EFAULT;
    if (!path[0] || (path[0] != '/' && dirfd != LX_AT_FDCWD)) {
        if (!path[0] && !(flags & LX_AT_EMPTY_PATH))
            return -LX_ENOENT;
        struct stat st;
        if (dirfd == LX_AT_FDCWD ? stat(".", &st) < 0 : fstat(dirfd, &st) < 0)
            return -LX_EBADF;
        if (path[0] && !S_ISDIR(st.st_mode))
            return -LX_ENOTDIR;
        const char *g = dirfd == LX_AT_FDCWD ? lx_proc.cwd : lx_fd_path(dirfd);
        char link[40];
        if (!g && path[0])
            return -LX_ENOSYS;
        if (!g) { /* a memfd */
            snprintf(link, sizeof(link), "/proc/self/fd/%d", dirfd);
            g = link;
        }
        if ((size_t)snprintf(buf, sizeof(buf), "%s%s%s", g, path[0] ? "/" : "", path) >= sizeof(buf))
            return -LX_ENAMETOOLONG;
        path = buf;
    }
    if (flags & LX_AT_SYMLINK_NOFOLLOW) {
        struct lx_hpath hp;
        struct stat st;
        LX_RESOLVE(LX_AT_FDCWD, path, LX_PATH_NOFOLLOW, hp);
        if (fstatat(hp.dirfd, hp.path, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISLNK(st.st_mode))
            return -LX_ELOOP;
    }
    long b[6] = {(long)path, a[2], a[3], 0, 0, 0};
    return lx_sys_execve(b);
}

/* ---- wait4 -------------------------------------------------------------- */

static int status_to_linux(int st)
{
    if (WIFEXITED(st))
        return (WEXITSTATUS(st) & 0xff) << 8;
    if (WIFSIGNALED(st)) {
        /* A host signal Linux lacks (SIGEMT and the like): killed all the
         * same, which status 0 would hide. */
        int s = lx_sig_from_host(WTERMSIG(st));
        if (!s)
            s = LX_SIGKILL;
#ifdef WCOREDUMP
        if (WCOREDUMP(st))
            s |= 0x80;
#endif
        return s;
    }
    if (WIFSTOPPED(st))
        return (lx_sig_from_host(WSTOPSIG(st)) << 8) | 0x7f;
#ifdef WIFCONTINUED
    if (WIFCONTINUED(st))
        return 0xffff;
#endif
    return 0;
}

/* What one child used, for wait4 and waitid: the host only keeps the sum
 * over all children waited for, so the difference over the wait is taken.
 * Threads that wait at the same time may see each other's share. */
static void children_usage(struct rusage *u)
{
#if LX_HOST_QNX
    struct lx_rusage k; /* the host's getrusage fills in nothing (sys_misc.c) */
    long b[6] = {-1, (long)&k, 0, 0, 0, 0};
    lx_sys_getrusage(b);
    memset(u, 0, sizeof(*u));
    u->ru_utime.tv_sec = (time_t)k.utime.tv_sec;
    u->ru_utime.tv_usec = (suseconds_t)k.utime.tv_usec;
    u->ru_stime.tv_sec = (time_t)k.stime.tv_sec;
    u->ru_stime.tv_usec = (suseconds_t)k.stime.tv_usec;
    u->ru_maxrss = (long)k.maxrss;
#else
    if (getrusage(RUSAGE_CHILDREN, u) < 0)
        memset(u, 0, sizeof(*u));
#endif
}

static struct lx_timeval tv_minus(struct timeval a, struct timeval b)
{
    int64_t us = ((int64_t)a.tv_sec - b.tv_sec) * 1000000 + (a.tv_usec - b.tv_usec);
    if (us < 0)
        us = 0;
    return (struct lx_timeval){.tv_sec = us / 1000000, .tv_usec = us % 1000000};
}

static void usage_since(const struct rusage *before, struct lx_rusage *o)
{
    struct rusage now;
    children_usage(&now);
    memset(o, 0, sizeof(*o));
    o->utime = tv_minus(now.ru_utime, before->ru_utime);
    o->stime = tv_minus(now.ru_stime, before->ru_stime);
    o->maxrss = now.ru_maxrss;
}

long lx_sys_wait4(long *a)
{
    if (a[2] & ~(long)(LX_WNOHANG | LX_WUNTRACED | LX_WCONTINUED | LX_WNOTHREAD | LX_WALL | LX_WCLONE))
        return -LX_EINVAL;
    if ((int)a[0] == INT32_MIN) /* its process group would be -INT_MIN */
        return -LX_ESRCH;
    int opts = 0;
    if (a[2] & LX_WNOHANG)
        opts |= WNOHANG;
    if (a[2] & LX_WUNTRACED)
        opts |= WUNTRACED;
#ifdef WCONTINUED
    if (a[2] & LX_WCONTINUED)
        opts |= WCONTINUED;
#endif
    /* A tracer: its tracees' stops and exits too (ptrace.c). The Linux
     * test host has no runtime signal to end a wait that a child's
     * PTRACE_TRACEME would need to end, so it polls, from the first wait
     * on (lx_trace_table makes the table). */
    struct rusage before;
    if (a[3])
        children_usage(&before);
#ifdef __QNX__
    int traces = lx_trace_is_tracer();
#else
    int traces = lx_trace_table();
#endif
    int st = 0;
    pid_t r = traces ? 0 : waitpid(lx_pid_arg((int)a[0]), &st, opts);
    int werr = errno; /* lx_trace_is_tracer may change errno */
    if (traces || (r < 0 && werr == EINTR && lx_trace_is_tracer())) { /* (a child became a tracee meanwhile) */
        int from_host;
        long tr = lx_trace_wait4(a, opts, status_to_linux, &from_host);
        if (a[3] && tr > 0) {
            if (from_host)
                usage_since(&before, (struct lx_rusage *)a[3]);
            else
                memset((void *)a[3], 0, sizeof(struct lx_rusage));
        }
        return tr;
    }
    if (r < 0)
        return lx_err(werr);
    int how = -1; /* the child's note (busy.c), taken as it is reaped */
    if (r > 0 && (WIFEXITED(st) || WIFSIGNALED(st))) {
        how = lx_death_take(r, 0);
        if (!WIFSIGNALED(st))
            how = -1;
    }
    if (a[1] && r > 0) {
        int ls = status_to_linux(st);
        if (how > 0 && (how & 0x7f))
            ls = (ls & ~0x7f) | (how & 0x7f); /* a signal the host lacks (busy.c) */
        if (how > 0 && (how & 0x80))
            ls |= 0x80; /* it dumped core */
        *(int32_t *)a[1] = ls;
    }
    if (a[3] && r > 0)
        usage_since(&before, (struct lx_rusage *)a[3]);
    return lx_pid_out(r);
}

long lx_sys_waitid(long *a)
{
    static const struct { long lx; int host; } kinds[] = {{0, P_ALL}, {1, P_PID}, {2, P_PGID}};
    int kind = -1, pid;
    for (size_t i = 0; i < sizeof(kinds) / sizeof(kinds[0]); i++)
        if (kinds[i].lx == a[0])
            kind = kinds[i].host;
    id_t id = (id_t)(a[0] == 1 ? lx_pid_in((int)a[1]) : a[0] == 2 ? lx_pgid_in((int)a[1]) : a[1]);
    if (a[0] == 3) { /* P_PIDFD: the process the pidfd stands for */
        if (!lx_pidfd_of((int)a[1], &pid))
            return -LX_EBADF;
        kind = P_PID;
        id = (id_t)pid;
    }
    long want = a[3] & (LX_WEXITED | LX_WUNTRACED | LX_WCONTINUED);
    if (kind < 0 || !want || (a[3] & ~(long)(LX_WNOHANG | LX_WUNTRACED | LX_WEXITED | LX_WCONTINUED |
                                             LX_WNOWAIT | LX_WNOTHREAD | LX_WALL | LX_WCLONE)))
        return -LX_EINVAL;
    if (a[0] == 1 && (int)a[1] <= 0)
        return -LX_EINVAL;
    if (a[0] == 2 && !a[1])
        id = (id_t)getpgrp();
    int opts = 0;
    /* A non-blocking pidfd (PIDFD_NONBLOCK): EAGAIN rather than a wait. */
    int nb_pidfd = a[0] == 3 && !(a[3] & LX_WNOHANG) && (fcntl((int)a[1], F_GETFL) & O_NONBLOCK);
    if ((a[3] & LX_WNOHANG) || nb_pidfd)
        opts |= WNOHANG;
    if (a[3] & LX_WEXITED)
        opts |= WEXITED;
    if (a[3] & LX_WUNTRACED)
        opts |= WSTOPPED;
    if (a[3] & LX_WCONTINUED)
        opts |= WCONTINUED;
    if (a[3] & LX_WNOWAIT)
        opts |= WNOWAIT;
    struct rusage before;
    if (a[4])
        children_usage(&before);
    siginfo_t si;
    memset(&si, 0, sizeof(si));
    if (waitid((idtype_t)kind, id, &si, opts) < 0)
        return lx_err(errno);
    int found = si.si_signo == SIGCHLD && si.si_pid > 0;
    if (nb_pidfd && !found)
        return -LX_EAGAIN;
    if (a[2]) {
        struct lx_siginfo *o = (struct lx_siginfo *)a[2];
        memset(o, 0, sizeof(*o));
        if (found) {
            o->si_signo = LX_SIGCHLD;
            o->si_code = si.si_code; /* CLD_* are the same on both */
            o->u.chld.pid = (int)lx_pid_out(si.si_pid);
            o->u.chld.uid = lx_uid_to_guest(si.si_uid);
            o->u.chld.status = si.si_code == CLD_EXITED                 ? si.si_status & 0xff
                               : lx_sig_from_host(si.si_status)            ? lx_sig_from_host(si.si_status)
                               : si.si_code == CLD_KILLED || si.si_code == CLD_DUMPED ? LX_SIGKILL
                                                                           : 0;
            int how = si.si_code == CLD_KILLED || si.si_code == CLD_DUMPED || si.si_code == CLD_EXITED
                          ? lx_death_take(si.si_pid, (a[3] & LX_WNOWAIT) != 0) : -1;
            if (si.si_code == CLD_EXITED)
                how = -1;
            if (how > 0 && (how & 0x7f))
                o->u.chld.status = how & 0x7f; /* a signal the host lacks (busy.c) */
            if (how > 0 && (how & 0x80))
                o->si_code = CLD_DUMPED;
        }
    }
    if (a[4] && found)
        usage_since(&before, (struct lx_rusage *)a[4]);
    return 0;
}
