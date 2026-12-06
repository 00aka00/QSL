/* qsl-exec: load a Linux ELF program (or #! script) and run it. The qsl
 * command (cli/qsl.c) manages distributions and starts this. */
#include "lx_sys.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

extern char **environ;

static void usage(void)
{
    fprintf(stderr,
            "usage: qsl-exec [-v]... [-r ROOT] [-i UID:GID] [-a ARGV0] [-m CPUS] [-p PRIO] [-T TYPE] [-U]\n"
            "                [-s] [-n]\n"
            "                PROGRAM [ARGS...]\n"
            "  -v       more logging (repeat for every syscall)\n"
            "  -r ROOT  guest root directory (a Linux distro tree)\n"
            "  -i U:G   ids the guest sees for the QNX user (e.g. 0:0, root)\n"
            "  -a ARGV0 argv[0] for the program (default: PROGRAM)\n"
            "  -m CPUS  run only on these CPUs (QNX runmask): 2,3 or 2-3 or 0xc\n"
            "  -p PRIO  highest QNX priority the program may take (default: the current one)\n"
            "  -T TYPE  run in this QNX security policy type (default: the type the policy\n"
            "           derives for \"linux\" from the current one, if there is one)\n"
            "  -U       keep every QNX ability and the security type (default: lock the\n"
            "           abilities Linux programs never need)\n"
            "  -s       slow path only: every syscall traps (for measurement)\n"
            "  -n       native mode: no patching or trapping (Linux host self-test)\n");
    exit(2);
}

/* Host path of this binary, for execve. */
static void find_self(const char *argv0)
{
#if LX_HOST_QNX
    int fd = open("/proc/self/exefile", O_RDONLY);
    if (fd >= 0) {
        ssize_t n = read(fd, lx_proc.self, sizeof(lx_proc.self) - 1);
        close(fd);
        if (n > 0) {
            lx_proc.self[n] = '\0';
            return;
        }
    }
#else
    ssize_t n = readlink("/proc/self/exe", lx_proc.self, sizeof(lx_proc.self) - 1);
    if (n > 0) {
        lx_proc.self[n] = '\0';
        return;
    }
#endif
    if (!realpath(argv0, lx_proc.self))
        lx_die("cannot find the qsl-exec binary");
}

/* Resolve a guest path to a host path for the loader. */
static void host_path(const char *guest, char *out, size_t cap, char *guest_out)
{
    struct lx_hpath hp;
    long e = lx_path_resolve(LX_AT_FDCWD, guest, 0, &hp);
    if (e)
        lx_die("%s: cannot resolve (errno %ld)", guest, -e);
    /* A descriptor link (/proc/self/fd/N of a memfd, as fexecve uses) has
     * no real path; it is opened as it is. */
    char *abs = realpath(hp.path, NULL);
    if (!abs && access(hp.path, F_OK) != 0)
        lx_die("%s: not found", guest);
    if ((size_t)snprintf(out, cap, "%s", abs ? abs : hp.path) >= cap)
        lx_die("path too long: %s", abs ? abs : hp.path);
    free(abs);
    if (guest_out)
        snprintf(guest_out, PATH_MAX, "%s", lx_proc.root_len ? hp.guest : out);
}

/* If `host` starts with "#!", rewrite the command line the way the Linux
 * kernel does: interpreter [one optional argument] script args...
 * Returns the new argv (the old argv[0] is dropped) or NULL. */
static char **shebang(const char *host, const char *guest, char **argv)
{
    char buf[256];
    int fd = open(host, O_RDONLY);
    if (fd < 0)
        return NULL;
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n < 2 || buf[0] != '#' || buf[1] != '!')
        return NULL;
    buf[n] = '\0';
    char *nl = strchr(buf, '\n');
    if (nl)
        *nl = '\0';
    char *p = buf + 2;
    while (*p == ' ' || *p == '\t')
        p++;
    char *interp = p;
    while (*p && *p != ' ' && *p != '\t')
        p++;
    char *arg = NULL;
    if (*p) {
        *p++ = '\0';
        while (*p == ' ' || *p == '\t')
            p++;
        size_t len = strlen(p);
        while (len && (p[len - 1] == ' ' || p[len - 1] == '\t' || p[len - 1] == '\r'))
            p[--len] = '\0';
        if (*p)
            arg = p;
    }
    if (!*interp)
        lx_die("%s: empty #! line", guest);

    int argc = 0;
    while (argv[argc])
        argc++;
    char **nv = calloc((size_t)argc + 3, sizeof(char *));
    if (!nv)
        lx_die("out of memory");
    int k = 0;
    nv[k++] = strdup(interp);
    if (arg)
        nv[k++] = strdup(arg);
    nv[k++] = (char *)guest;
    for (int i = 1; i < argc; i++)
        nv[k++] = argv[i];
    return nv;
}

int main(int argc, char **argv)
{
    const char *root = NULL, *argv0 = NULL, *cpus = NULL, *prio = NULL, *sectype = NULL, *cwd = NULL;
    int prog_fd = -1, interp_fd = -1, names_fd = -1, carry_fd = -1, resumed = 0;
    int keep_abilities = 0;
    int opt;
    unsigned ids[4];
    int have_ids = 0;
    while ((opt = getopt(argc, argv, "+vr:i:c:a:m:p:T:w:E:C:Usnh")) != -1) {
        switch (opt) {
        case 'v': lx_proc.verbose++; break;
        case 'r': root = optarg; break;
        case 'a': argv0 = optarg; break;
        case 'm': cpus = optarg; break;
        case 'p': prio = optarg; break;
        case 'U': keep_abilities = 1; break;
        case 'T': sectype = optarg; break;
        case 'i': {
            unsigned u, g;
            if (sscanf(optarg, "%u:%u", &u, &g) != 2)
                usage();
            lx_ident_init(u, g);
            break;
        }
        case 'c': /* from execve: the ids the program had */
            if (sscanf(optarg, "%u,%u,%u,%u", &ids[0], &ids[1], &ids[2], &ids[3]) != 4)
                usage();
            have_ids = 1;
            break;
        case 'w': cwd = optarg; break; /* from execve, like -c */
        case 'C': snprintf(lx_proc.comm0, sizeof(lx_proc.comm0), "%s", optarg); break; /* and its name */
        case 'E':                      /* and what it knew: exec_guest() in sys_proc.c */
            if (sscanf(optarg, "%d,%d,%d,%d,%d,%d", &lx_fd_base, &lx_fd_soft, &prog_fd, &interp_fd, &names_fd,
                       &carry_fd) != 6)
                usage();
            resumed = 1;
            break;
        case 's': lx_proc.fast = 0; break;
        case 'n': lx_proc.patch = 0; break;
        default: usage();
        }
    }
    if (have_ids)
        lx_ident_exec(ids[0], ids[1], ids[2], ids[3]);
    if (optind >= argc)
        usage();
    if (!resumed)
        lx_fd_limits_init();
    lx_log_init();
#if LX_HOST_QNX
    if (!lx_proc.patch)
        lx_die("-n only makes sense on a Linux host");
#endif
    if (resumed)
        snprintf(lx_proc.self, sizeof(lx_proc.self), "%s", argv[0]);
    else
        find_self(argv[0]);
    lx_sched_init(cpus, prio, keep_abilities, sectype);

    if (root && resumed && cwd) {
        lx_path_resume(root, cwd, names_fd);
    } else if (root) {
        char *r = realpath(root, NULL);
        if (!r)
            lx_die("bad root %s", root);
        lx_path_init(r);
        free(r);
    } else {
        lx_path_init(NULL);
    }

    char **gargv = argv + optind; /* guest argv; [0] is the program path */
    const char *prog = gargv[0];
    char host[PATH_MAX];
    struct lx_image exe, interp, *ip = NULL;
    if (resumed) {
        snprintf(lx_proc.exe, sizeof(lx_proc.exe), "%s", prog);
    } else {
        const char *base = strrchr(prog, '/'); /* a command's name is what it was called by (a link's) */
        snprintf(lx_proc.comm0, sizeof(lx_proc.comm0), "%s", base ? base + 1 : prog);
        host_path(prog, host, sizeof(host), lx_proc.exe);
        for (int depth = 0;; depth++) {
            char **nv = shebang(host, prog, gargv);
            if (!nv)
                break;
            if (depth == 4)
                lx_die("%s: too many levels of #! interpreters", prog);
            gargv = nv;
            prog = gargv[0];
            argv0 = NULL;
            host_path(prog, host, sizeof(host), lx_proc.exe);
        }
        prog_fd = open(host, O_RDONLY | O_CLOEXEC);
        if (prog_fd < 0)
            lx_die("cannot open %s: %s", host, strerror(errno));
    }
    int gargc = 0;
    while (gargv[gargc])
        gargc++;
    if (argv0) { /* in a copy: the host's argv stays as it was, for others to read the program from (procfs.c) */
        char **cp = malloc(((size_t)gargc + 1) * sizeof(char *));
        if (!cp)
            lx_die("out of memory");
        memcpy(cp, gargv, ((size_t)gargc + 1) * sizeof(char *));
        cp[0] = (char *)argv0;
        gargv = cp;
    }

    lx_dispatch_init(); /* (patching asks which calls trap) */
    lx_busy_started(prog_fd); /* writing it is ETXTBSY now (before the load closes it) */
    if (lx_elf_load(prog_fd, prog, &exe) < 0)
        lx_die("failed to load %s", prog);
    if (exe.interp[0]) {
        if (interp_fd < 0) {
            host_path(exe.interp, host, sizeof(host), NULL);
            interp_fd = open(host, O_RDONLY | O_CLOEXEC);
        }
        if (interp_fd < 0 || lx_elf_load(interp_fd, exe.interp, &interp) < 0)
            lx_die("failed to load the interpreter %s (use -r to select a distro root)", exe.interp);
        ip = &interp;
    }
    lx_proc.exe_lo = exe.lo;
    lx_proc.exe_hi = exe.hi;
    lx_proc.brk_start = lx_proc.brk_cur = lx_proc.brk_mapped = exe.hi;

    lx_env_restore(environ);
    uintptr_t sp = lx_build_stack(gargc, gargv, environ, &exe, ip, lx_proc.exe);
    if (lx_proc.patch) {
        /* The main thread's tid is the pid, as on Linux. */
        struct lx_thread *t = lx_thread_init(lx_getpid(), 1);
        if (!t)
            lx_die("cannot allocate the main thread context");
        lx_signal_init(t);
        lx_trap_install();
        if (carry_fd >= 0)
            lx_carry_load(carry_fd, t);
        lx_signal_owed(lx_exec_owed_end()); /* sent while the old program ran execve (busy.c) */
    } else if (carry_fd >= 0) {
        close(carry_fd);
    }
    uintptr_t entry = ip ? ip->entry : exe.entry;
    LXLOG(1, "entering guest at %#lx", (unsigned long)entry);
    lx_rss_program_starts(); /* (maxrss: what the runtime took to start does not count) */
    lx_trace_exec_start(entry, sp); /* a traced program: its tracer first */
    lx_enter(entry, sp);
}
