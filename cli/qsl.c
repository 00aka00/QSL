/* qsl: install Linux distributions and run them on QNX (the wsl.exe of QSL).
 *
 *   qsl [-d NAME] [-u USER] [--cd DIR] [COMMAND...]   shell or command
 *   qsl [-d NAME] -e PROGRAM [ARGS...]                run without a shell
 *   qsl --run NAME [ARGS...]                          a container image's program
 *   qsl --install NAME | --install docker:IMAGE[:TAG] [--name NAME]
 *   qsl --import NAME TARBALL | --export NAME TARBALL
 *   qsl --list | --list-online | --set-default NAME | --unregister NAME
 *
 * Distributions live in $QSL_HOME (default /data/qsl, or ~/.qsl when /data
 * is missing): distros/NAME/rootfs is the tree, distros/NAME/distro.conf
 * its settings (user=, cpus= for a runmask, max_priority= for the highest
 * QNX priority its programs may take), and `default` names the default
 * one. Programs run under qsl-exec, found next to this binary (or $QSL_EXEC).
 *
 * This is an ordinary host program. Downloads use curl or wget from the
 * host, and gzip unpacks; what is downloaded is checked against the
 * publisher's SHA-256 before anything is unpacked (untar.c, oci.c).
 */
#define _GNU_SOURCE
#include "cli.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <limits.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

#define DEFAULT_PATH "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

static char *unfinished; /* a distribution's directory to remove if this fails */

_Noreturn void die(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    fputs("qsl: ", stderr);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
    if (unfinished)
        remove_tree(unfinished);
    exit(1);
}

void say(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stdout, fmt, ap);
    fputc('\n', stdout);
    va_end(ap);
    fflush(stdout);
}

char *fmt(const char *f, ...)
{
    va_list ap;
    va_start(ap, f);
    char *s;
    if (vasprintf(&s, f, ap) < 0)
        die("out of memory");
    va_end(ap);
    return s;
}

static int is_dir(const char *p)
{
    struct stat s;
    return stat(p, &s) == 0 && S_ISDIR(s.st_mode);
}

void mkdirs(const char *path)
{
    char buf[PATH_MAX];
    snprintf(buf, sizeof(buf), "%s", path);
    for (char *p = buf + 1; *p; p++)
        if (*p == '/') {
            *p = '\0';
            mkdir(buf, 0755);
            *p = '/';
        }
    if (mkdir(buf, 0755) < 0 && errno != EEXIST)
        die("cannot create %s: %s", buf, strerror(errno));
}

/* ---- running host tools ------------------------------------------------------ */

/* Copy the QNX file `src` to DIR/NAME in a distribution's root. The tree
 * came from a tarball: DIR must be a real directory there and the file is
 * made anew, so that a link planted in the archive (etc -> /etc, or
 * resolv.conf -> some QNX file) cannot aim the copy outside the root. */
static void copy_into_root(const char *src, const char *root, const char *dir, const char *name)
{
    char *d = fmt("%s/%s", root, dir), *dst = fmt("%s/%s", d, name);
    struct stat st;
    int in = open(src, O_RDONLY);
    if (in < 0)
        return;
    if (lstat(d, &st) == 0 && S_ISDIR(st.st_mode)) {
        unlink(dst);
        int out = open(dst, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0644);
        if (out >= 0) {
            char buf[4096];
            ssize_t n;
            while ((n = read(in, buf, sizeof(buf))) > 0)
                if (write(out, buf, (size_t)n) != n)
                    break;
            close(out);
        }
    }
    close(in);
}

/* Run argv; with `out`, its stdout goes to that file. Returns the exit code. */
int run(char *const argv[], const char *out)
{
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    if (out)
        posix_spawn_file_actions_addopen(&fa, 1, out, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    pid_t pid;
    int r = posix_spawnp(&pid, argv[0], &fa, NULL, argv, environ);
    posix_spawn_file_actions_destroy(&fa);
    if (r)
        return -1;
    int st;
    while (waitpid(pid, &st, 0) < 0)
        if (errno != EINTR)
            return -1;
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

FILE *run_begin(char *const argv[], const char *in, int *pid)
{
    int p[2];
    if (pipe(p) < 0)
        return NULL;
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    if (in)
        posix_spawn_file_actions_addopen(&fa, 0, in, O_RDONLY, 0);
    posix_spawn_file_actions_adddup2(&fa, p[1], 1);
    posix_spawn_file_actions_addclose(&fa, p[0]);
    posix_spawn_file_actions_addclose(&fa, p[1]);
    pid_t pd;
    int r = posix_spawnp(&pd, argv[0], &fa, NULL, argv, environ);
    posix_spawn_file_actions_destroy(&fa);
    close(p[1]);
    if (r) {
        close(p[0]);
        return NULL;
    }
    *pid = (int)pd;
    return fdopen(p[0], "r");
}

int run_end(FILE *f, int pid)
{
    int st;
    fclose(f);
    while (waitpid(pid, &st, 0) < 0)
        if (errno != EINTR)
            return -1;
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

/* a | b, where a reads `in` (or nothing) and b writes `out` (or stdout). */
static int run_pipe(char *const a[], const char *in, char *const b[], const char *out)
{
    int p[2];
    if (pipe(p) < 0)
        return -1;
    posix_spawn_file_actions_t fa, fb;
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_init(&fb);
    if (in)
        posix_spawn_file_actions_addopen(&fa, 0, in, O_RDONLY, 0);
    posix_spawn_file_actions_adddup2(&fa, p[1], 1);
    posix_spawn_file_actions_addclose(&fa, p[0]);
    posix_spawn_file_actions_addclose(&fa, p[1]);
    posix_spawn_file_actions_adddup2(&fb, p[0], 0);
    posix_spawn_file_actions_addclose(&fb, p[0]);
    posix_spawn_file_actions_addclose(&fb, p[1]);
    if (out)
        posix_spawn_file_actions_addopen(&fb, 1, out, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    pid_t pa = -1, pb = -1;
    int ra = posix_spawnp(&pa, a[0], &fa, NULL, a, environ);
    int rb = posix_spawnp(&pb, b[0], &fb, NULL, b, environ);
    close(p[0]);
    close(p[1]);
    posix_spawn_file_actions_destroy(&fa);
    posix_spawn_file_actions_destroy(&fb);
    int sa = 1, sb = 1;
    if (!ra)
        waitpid(pa, &sa, 0);
    if (!rb)
        waitpid(pb, &sb, 0);
    return ra || rb || !WIFEXITED(sa) || WEXITSTATUS(sa) || !WIFEXITED(sb) ? -1 : WEXITSTATUS(sb);
}

void download(const char *url, const char *out)
{
    char *curl[] = {"curl", "-fSL", isatty(2) ? "--progress-bar" : "-s", "-o", (char *)out, (char *)url, NULL};
    char *wget[] = {"wget", "-q", "-O", (char *)out, (char *)url, NULL};
    if (run(curl, NULL) == 0 || run(wget, NULL) == 0)
        return;
    unlink(out);
    die("cannot download %s (needs curl or wget, and network access)", url);
}

int ends_with(const char *s, const char *suffix)
{
    size_t a = strlen(s), b = strlen(suffix);
    return a >= b && strcmp(s + a - b, suffix) == 0;
}

/* ---- the store ---------------------------------------------------------------- */

static char *home;

static void store_init(void)
{
    const char *h = getenv("QSL_HOME");
    if (h && *h)
        home = strdup(h);
    else if (is_dir("/data") && access("/data", W_OK) == 0)
        home = strdup("/data/qsl");
    else
        home = fmt("%s/.qsl", getenv("HOME") ? getenv("HOME") : "/tmp");
    char cwd[PATH_MAX];
    if (home[0] != '/' && getcwd(cwd, sizeof(cwd)))
        home = fmt("%s/%s", cwd, home);
}

static char *distro_dir(const char *name) { return fmt("%s/distros/%s", home, name); }
static char *rootfs_of(const char *name) { return fmt("%s/distros/%s/rootfs", home, name); }

static int valid_name(const char *n)
{
    if (!*n || strlen(n) > 64)
        return 0;
    for (const char *p = n; *p; p++)
        if (!(*p == '-' || *p == '_' || *p == '.' || (*p >= '0' && *p <= '9') ||
              (*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z')))
            return 0;
    return n[0] != '.';
}

/* The settings file is written last: a root without one is an interrupted
 * installation. */
static int exists(const char *name)
{
    char *d = rootfs_of(name), *c = fmt("%s/distro.conf", distro_dir(name));
    int r = is_dir(d) && access(c, F_OK) == 0;
    free(d);
    free(c);
    return r;
}

/* distro.conf: key=value lines. */
static char *conf_get(const char *name, const char *key)
{
    char *path = fmt("%s/distro.conf", distro_dir(name));
    FILE *f = fopen(path, "r");
    free(path);
    if (!f)
        return NULL;
    char line[512], *val = NULL;
    size_t kl = strlen(key);
    while (fgets(line, sizeof(line), f))
        if (strncmp(line, key, kl) == 0 && line[kl] == '=') {
            line[strcspn(line, "\n")] = '\0';
            val = strdup(line + kl + 1);
        }
    fclose(f);
    return val;
}

static char *default_distro(void)
{
    char *path = fmt("%s/default", home);
    FILE *f = fopen(path, "r");
    free(path);
    char buf[128] = "";
    if (f) {
        if (!fgets(buf, sizeof(buf), f))
            buf[0] = '\0';
        fclose(f);
    }
    buf[strcspn(buf, "\n")] = '\0';
    return buf[0] && exists(buf) ? strdup(buf) : NULL;
}

static void set_default(const char *name)
{
    char *path = fmt("%s/default", home);
    FILE *f = fopen(path, "w");
    if (!f || fprintf(f, "%s\n", name) < 0 || fclose(f) != 0)
        die("cannot write %s", path);
    free(path);
}

static int rm_entry(const char *p, const struct stat *s, int flag, struct FTW *ftw)
{
    (void)s; (void)ftw;
    if ((flag == FTW_DP ? rmdir(p) : unlink(p)) < 0 && errno != ENOENT)
        fprintf(stderr, "qsl: cannot remove %s: %s\n", p, strerror(errno));
    return 0;
}

static int open_dir(const char *p, const struct stat *s, int flag, struct FTW *ftw)
{
    (void)ftw;
    if ((flag == FTW_D || flag == FTW_DNR) && (s->st_mode & 0700) != 0700)
        chmod(p, 0700);
    return 0;
}

void remove_tree(const char *path)
{
    if (geteuid()) /* without root, nothing in an unwritable directory can go */
        nftw(path, open_dir, 32, FTW_PHYS);
    /* FTW_PHYS: never follow symlinks out of the tree. */
    nftw(path, rm_entry, 32, FTW_DEPTH | FTW_PHYS);
}

/* ---- commands -------------------------------------------------------------------- */

/* Make a distribution's directory: its root, empty. */
static char *new_root(const char *name)
{
    if (!valid_name(name))
        die("invalid distribution name '%s'", name);
    if (exists(name))
        die("a distribution named '%s' already exists", name);
    char *root = rootfs_of(name);
    if (is_dir(root)) {
        say("Removing what an interrupted installation left ...");
        remove_tree(distro_dir(name));
    }
    mkdirs(root);
    chmod(root, 0755);
    return root;
}

/* A file NAME in DIR of the root, unless there is one already. */
static void put_file(const char *root, const char *dir, const char *name, const char *text)
{
    char *d = fmt("%s/%s", root, dir), *path = fmt("%s/%s", d, name);
    struct stat st;
    if (lstat(d, &st) == 0 && S_ISDIR(st.st_mode) &&
        (lstat(path, &st) < 0 || (S_ISREG(st.st_mode) && st.st_size == 0))) {
        unlink(path);
        int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0644);
        if (fd >= 0) {
            if (write(fd, text, strlen(text)) < 0)
                unlink(path);
            close(fd);
        }
    }
    free(d);
    free(path);
}

/* QSL's systemctl (cli/systemctl.sh, built in): services without systemd. */
static const char systemctl_sh[] =
#include "systemctl.inc"
    ;

/* A real directory (no link on the way) under the root, made if missing. */
static int real_dir(const char *root, const char *rel)
{
    char path[PATH_MAX];
    if ((size_t)snprintf(path, sizeof(path), "%s/%s", root, rel) >= sizeof(path))
        return -1;
    for (char *p = path + strlen(root) + 1;; p++) {
        if (*p == '/' || !*p) {
            char c = *p;
            *p = '\0';
            struct stat st;
            if (lstat(path, &st) < 0 && (mkdir(path, 0755) < 0 || lstat(path, &st) < 0))
                return -1;
            if (!S_ISDIR(st.st_mode))
                return -1;
            *p = c;
            if (!c)
                return 0;
        }
    }
}

/* /usr/local/bin/systemctl and journalctl in a root: put there when missing,
 * replaced when they are an older QSL's ("qsl-systemctl" on the second line),
 * left alone otherwise. */
static void put_systemctl(const char *root)
{
    if (real_dir(root, "usr/local/bin") < 0)
        return;
    char *dst = fmt("%s/usr/local/bin/systemctl", root), *jc = fmt("%s/usr/local/bin/journalctl", root);
    size_t len = sizeof(systemctl_sh) - 1;
    struct stat st;
    int write_it = lstat(dst, &st) < 0;
    if (!write_it && S_ISREG(st.st_mode)) {
        int fd = open(dst, O_RDONLY | O_NOFOLLOW);
        char *old = malloc(len + 1);
        if (fd >= 0 && old) {
            ssize_t n = read(fd, old, len + 1);
            if (n > 0 && memmem(old, (size_t)n < 64 ? (size_t)n : 64, "\n# qsl-systemctl ", 17) &&
                ((size_t)n != len || memcmp(old, systemctl_sh, len) != 0))
                write_it = 1;
        }
        if (fd >= 0)
            close(fd);
        free(old);
    }
    if (write_it) {
        char *tmp = fmt("%s/usr/local/bin/.systemctl.%d", root, (int)getpid());
        unlink(tmp);
        int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0755);
        if (fd >= 0) {
            int ok = write(fd, systemctl_sh, len) == (ssize_t)len;
            fchmod(fd, 0755);
            close(fd);
            if (!ok || rename(tmp, dst) < 0)
                unlink(tmp);
        }
        free(tmp);
    }
    if (lstat(jc, &st) < 0)
        if (symlink("systemctl", jc) < 0) { /* (a read-only root: no matter) */
        }
    free(dst);
    free(jc);
}

/* The last touches to an unpacked root, and its settings file. Container
 * images come without the directories and files their engine would add. */
static void finish(const char *name, const char *source, const char *sha)
{
    static const struct {
        const char *dir;
        mode_t mode;
    } dirs[] = {{"dev", 0755}, {"proc", 0555}, {"sys", 0555}, {"mnt", 0755}, {"run", 0755}, {"etc", 0755},
                {"root", 0700}, {"tmp", 01777}};
    char *root = rootfs_of(name), host[64] = "qnx";
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++) {
        char *d = fmt("%s/%s", root, dirs[i].dir);
        if (mkdir(d, dirs[i].mode) == 0)
            chmod(d, dirs[i].mode);
        free(d);
    }
    gethostname(host, sizeof(host) - 1);
    put_file(root, "etc", "passwd", "root:x:0:0:root:/root:/bin/sh\n");
    put_file(root, "etc", "group", "root:x:0:\n");
    put_file(root, "etc", "hosts", fmt("127.0.0.1\tlocalhost\n::1\tlocalhost\n127.0.1.1\t%s\n", host));
    put_file(root, "etc", "hostname", fmt("%s\n", host));
    /* Name resolution inside the distro: the QNX configuration if any. */
    copy_into_root("/etc/resolv.conf", root, "etc", "resolv.conf");
    put_systemctl(root);

    char *conf = fmt("%s/distro.conf", distro_dir(name));
    FILE *f = fopen(conf, "w");
    if (!f)
        die("cannot write %s", conf);
    fprintf(f, "name=%s\nsource=%s\nuser=root\ncreated=%ld\n", name, source, (long)time(NULL));
    if (sha)
        fprintf(f, "sha256=%s\n", sha);
    fclose(f);

    char *def = default_distro();
    if (!def)
        set_default(name);
    say("Installed '%s'%s.", name, def ? "" : " (default)");
}

static void cmd_import(const char *name, const char *tarball, const char *source, const char *sha)
{
    char *root = new_root(name);
    say("Unpacking %s ...", tarball);
    static const struct {
        const char *suffix, *tool;
    } kinds[] = {{".gz", "gzip"}, {".tgz", "gzip"}, {".xz", "xz"}, {".zst", "zstd"}, {".bz2", "bzip2"}, {"", "cat"}};
    size_t k = 0;
    while (!ends_with(tarball, kinds[k].suffix))
        k++;
    char *argv[] = {(char *)kinds[k].tool, kinds[k].suffix[0] ? "-dc" : NULL, NULL};
    int pid, bad = -1, there = access(tarball, R_OK) == 0;
    FILE *f = there ? run_begin(argv, tarball, &pid) : NULL;
    if (f) {
        bad = untar(f, root, 0);
        bad |= run_end(f, pid);
    }
    if (bad) {
        remove_tree(distro_dir(name));
        if (!there)
            die("cannot read %s", tarball);
        die("unpacking %s failed%s%s", tarball, f ? "" : ": this needs ", f ? "" : argv[0]);
    }
    finish(name, source, sha);
}

/* The distribution's architecture is the one qsl-exec runs: ours. (QNX's
 * uname -m names the board, not the CPU.) */
static const char *arch_name(int debian)
{
#if defined(__aarch64__)
    const int arm = 1;
#else
    const int arm = 0;
#endif
    if (debian)
        return arm ? "arm64" : "amd64";
    return arm ? "aarch64" : "x86_64";
}

/* ---- container images ------------------------------------------------------------- */

/* A list of strings of the image's configuration, kept as the file NAME:
 * each ends with a NUL. */
static void save_list(const char *distro, const char *name, const struct json *list)
{
    if (!list || list->type != J_ARRAY || !list->child)
        return;
    char *path = fmt("%s/%s", distro_dir(distro), name);
    FILE *f = fopen(path, "w");
    for (struct json *s = list->child; f && s; s = s->next)
        if (s->type == J_STRING)
            fwrite(s->str, 1, strlen(s->str) + 1, f);
    if (!f || fclose(f) != 0)
        die("cannot write %s", path);
    free(path);
}

/* The strings saved as NAME, NULL at the end; none if there is no such file. */
static char **load_list(const char *distro, const char *name)
{
    char *path = fmt("%s/%s", distro_dir(distro), name), **v = calloc(1, sizeof(*v)), *s = NULL;
    FILE *f = fopen(path, "r");
    size_t n = 0, cap = 0;
    while (f && getdelim(&s, &cap, 0, f) > 0) {
        v = realloc(v, (n + 2) * sizeof(*v));
        if (!v)
            die("out of memory");
        v[n++] = strdup(s);
        v[n] = NULL;
    }
    if (f)
        fclose(f);
    free(s);
    free(path);
    return v;
}

static void cmd_image(const char *ref, const char *name)
{
    if (!name)
        name = image_default_name(ref);
    char *cache = fmt("%s/cache", home);
    mkdirs(cache);
    char *root = new_root(name);
    struct image img = {0};
    unfinished = distro_dir(name); /* (an interrupted one is removed by die) */
    say("Downloading %s ...", ref);
    image_fetch(ref, arch_name(1), cache, root, &img);
    unfinished = NULL;
    say("SHA-256 verified.");
    save_list(name, "image.env", json_get(img.config, "Env"));
    save_list(name, "image.entrypoint", json_get(img.config, "Entrypoint"));
    save_list(name, "image.cmd", json_get(img.config, "Cmd"));
    finish(name, img.source, NULL);
    const char *user = json_str(img.config, "User"), *dir = json_str(img.config, "WorkingDir");
    char *conf = fmt("%s/distro.conf", distro_dir(name));
    FILE *f = fopen(conf, "a");
    if (f && user && *user)
        fprintf(f, "user=%.*s\n", (int)strcspn(user, ":"), user);
    if (f && dir && *dir)
        fprintf(f, "workdir=%s\n", dir);
    if (f)
        fclose(f);
}

struct catalog {
    const char *name, *desc;
    const char *index;   /* printf pattern taking the architecture */
    int alpine;          /* index format: 1 Alpine YAML, 0 SHA256SUMS, -1 none: an image */
    const char *prefix, *suffix;
};

static const struct catalog catalog[] = {
    {"alpine", "Alpine Linux, latest stable (musl, BusyBox, apk)",
     "https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/%s/latest-releases.yaml", 1,
     "alpine-minirootfs-", ".tar.gz"},
    {"ubuntu", "Ubuntu 24.04 LTS base system (glibc, apt)",
     "https://cdimage.ubuntu.com/ubuntu-base/releases/24.04/release/SHA256SUMS", 0,
     "ubuntu-base-24.04", "-base-%s.tar.gz"},
    /* Container images: `index` is the reference. */
    {"debian", "Debian stable (glibc, apt)", "debian:stable-slim", -1, NULL, NULL},
    {"fedora", "Fedora (glibc, dnf)", "fedora:latest", -1, NULL, NULL},
    {"rocky", "Rocky Linux 9, compatible with RHEL (glibc, microdnf)", "rockylinux/rockylinux:9-minimal", -1, NULL, NULL},
    {"opensuse", "openSUSE Leap (glibc, zypper)", "opensuse/leap:latest", -1, NULL, NULL},
    {"void", "Void Linux (musl, xbps)", "ghcr.io/void-linux/void-musl-busybox:latest", -1, NULL, NULL},
    {"python", "Python on Debian, as Docker Hub has it", "python:3-slim", -1, NULL, NULL},
    {"node", "Node.js on Debian, as Docker Hub has it", "node:lts-slim", -1, NULL, NULL},
};

static void cmd_list_online(void)
{
    say("Distributions that can be installed with 'qsl --install NAME':\n");
    for (size_t i = 0; i < sizeof(catalog) / sizeof(catalog[0]); i++)
        say("  %-8s %s", catalog[i].name, catalog[i].desc);
    say("\nOr any container image for this architecture: qsl --install docker:IMAGE[:TAG]");
    say("(docker:redis, docker:nginx:alpine, docker:quay.io/centos/centos:stream9, ...)");
}

static void cmd_install(const char *what, const char *as)
{
    if (strncmp(what, "docker:", 7) == 0) {
        cmd_image(what + 7, as);
        return;
    }
    const char *name = as ? as : what;
    const struct catalog *c = NULL;
    for (size_t i = 0; i < sizeof(catalog) / sizeof(catalog[0]); i++)
        if (strcmp(catalog[i].name, what) == 0)
            c = &catalog[i];
    if (!c)
        die("unknown distribution '%s' (see qsl --list-online; a container image is docker:%s)", what, what);
    if (exists(name))
        die("'%s' is already installed", name);
    if (c->alpine < 0) {
        cmd_image(c->index, name);
        return;
    }

    char *cache = fmt("%s/cache", home);
    mkdirs(cache);
    char *index_url = fmt(c->index, arch_name(0));
    char *index = fmt("%s/%s.index", cache, name);
    say("Looking up the latest %s release ...", what);
    download(index_url, index);

    /* Find the file name and its published SHA-256 in the index. */
    char *suffix = fmt(c->suffix, arch_name(1));
    FILE *f = fopen(index, "r");
    if (!f)
        die("cannot read %s", index);
    char line[512], file[256] = "", sha[65] = "", pending[256] = "";
    while (fgets(line, sizeof(line), f)) {
        line[strcspn(line, "\r\n")] = '\0';
        if (c->alpine) { /* "  file: NAME" ... "  sha256: HEX" */
            char *v;
            if ((v = strstr(line, "file: ")) && strstr(v, c->prefix) && ends_with(v, c->suffix))
                snprintf(pending, sizeof(pending), "%s", v + 6);
            else if ((v = strstr(line, "sha256: ")) && pending[0] && !file[0]) {
                snprintf(file, sizeof(file), "%s", pending);
                snprintf(sha, sizeof(sha), "%.64s", v + 8);
            }
        } else { /* "HEX *NAME" or "HEX  NAME"; the last match is the newest */
            char hex[65], fn[256];
            if (sscanf(line, "%64s %255s", hex, fn) == 2) {
                const char *n = fn[0] == '*' ? fn + 1 : fn;
                if (strncmp(n, c->prefix, strlen(c->prefix)) == 0 && ends_with(n, suffix)) {
                    snprintf(file, sizeof(file), "%s", n);
                    snprintf(sha, sizeof(sha), "%s", hex);
                }
            }
        }
    }
    fclose(f);
    unlink(index);
    if (!file[0] || strlen(sha) != 64)
        die("no %s root filesystem for this architecture in %s", name, index_url);

    char *base = strdup(index_url);
    *strrchr(base, '/') = '\0';
    char *url = fmt("%s/%s", base, file);
    char *tarball = fmt("%s/%s", cache, file);
    say("Downloading %s ...", url);
    download(url, tarball);
    char got[65];
    sha256_file(tarball, got);
    if (strcmp(got, sha) != 0) {
        unlink(tarball);
        die("SHA-256 mismatch for %s: expected %s, got %s", file, sha, got);
    }
    say("SHA-256 verified.");
    cmd_import(name, tarball, url, sha);
    unlink(tarball); /* keep the store small */
}

static void cmd_export(const char *name, const char *tarball)
{
    if (!exists(name))
        die("no distribution named '%s'", name);
    char *root = rootfs_of(name);
    char *tar[] = {"tar", "-cf", "-", "-C", root, ".", NULL};
    int r;
    if (ends_with(tarball, ".gz") || ends_with(tarball, ".tgz")) {
        char *gz[] = {"gzip", "-c", NULL};
        r = run_pipe(tar, NULL, gz, tarball);
    } else {
        r = run(tar, tarball);
    }
    if (r != 0)
        die("exporting '%s' failed", name);
    say("Exported '%s' to %s.", name, tarball);
}

static void cmd_list(void)
{
    char *dir = fmt("%s/distros", home);
    DIR *d = opendir(dir);
    char *def = default_distro();
    int n = 0;
    if (d) {
        struct dirent *e;
        while ((e = readdir(d)))
            if (e->d_name[0] != '.' && exists(e->d_name)) {
                if (!n++)
                    say("Installed distributions:");
                char *src = conf_get(e->d_name, "source");
                say("  %s %-12s %s", def && strcmp(def, e->d_name) == 0 ? "*" : " ", e->d_name,
                    src ? src : "");
                free(src);
            }
        closedir(d);
    }
    if (!n)
        say("No distributions installed. Try: qsl --install alpine");
}

/* Any installed distribution, or NULL. */
static char *first_distro(void)
{
    char *dir = fmt("%s/distros", home), *found = NULL;
    DIR *d = opendir(dir);
    free(dir);
    if (!d)
        return NULL;
    struct dirent *e;
    while (!found && (e = readdir(d)))
        if (e->d_name[0] != '.' && exists(e->d_name))
            found = strdup(e->d_name);
    closedir(d);
    return found;
}

static void cmd_unregister(const char *name)
{
    if (!valid_name(name) || !exists(name))
        die("no distribution named '%s'", name);
    char *dir = distro_dir(name);
    remove_tree(dir);
    say("Removed '%s'.", name);
    if (!default_distro()) { /* it was the default: pick another, like wsl */
        char *next = first_distro();
        if (next) {
            set_default(next);
            say("'%s' is now the default.", next);
        } else {
            char *path = fmt("%s/default", home);
            unlink(path);
        }
    }
}

/* ---- running programs ---------------------------------------------------------------- */

struct pw {
    unsigned uid, gid;
    char home[256], shell[256];
};

/* Look the user up in the distro's /etc/passwd. */
static int lookup_user(const char *root, const char *user, struct pw *pw)
{
    char *path = fmt("%s/etc/passwd", root);
    FILE *f = fopen(path, "r");
    free(path);
    if (!f)
        return -1;
    char line[1024];
    int found = -1;
    while (found < 0 && fgets(line, sizeof(line), f)) {
        line[strcspn(line, "\n")] = '\0';
        char *field[7] = {0}, *p = line;
        for (int i = 0; i < 7 && p; i++) {
            field[i] = p;
            p = strchr(p, ':');
            if (p)
                *p++ = '\0';
        }
        if (field[6] && strcmp(field[0], user) == 0) {
            pw->uid = (unsigned)strtoul(field[2], NULL, 10);
            pw->gid = (unsigned)strtoul(field[3], NULL, 10);
            snprintf(pw->home, sizeof(pw->home), "%s", field[5][0] ? field[5] : "/");
            snprintf(pw->shell, sizeof(pw->shell), "%s", field[6][0] ? field[6] : "/bin/sh");
            found = 0;
        }
    }
    fclose(f);
    return found;
}

static const char *argv0;

/* Where this program is: what the system says, or else (QNX shows only root
 * its /proc/self/exefile) by argv[0] and PATH. */
static int find_self(char *self, size_t cap)
{
    ssize_t n = -1;
#if defined(__QNXNTO__)
    int fd = open("/proc/self/exefile", O_RDONLY);
    if (fd >= 0) {
        n = read(fd, self, cap - 1);
        close(fd);
    }
#else
    n = readlink("/proc/self/exe", self, cap - 1);
#endif
    if (n > 0) {
        self[n] = '\0';
        return 0;
    }
    if (strchr(argv0, '/'))
        return realpath(argv0, self) ? 0 : -1;
    char *path = strdup(getenv("PATH") ? getenv("PATH") : "");
    for (char *dir = strtok(path, ":"); dir; dir = strtok(NULL, ":")) {
        char *c = fmt("%s/%s", *dir ? dir : ".", argv0);
        int found = access(c, X_OK) == 0 && realpath(c, self);
        free(c);
        if (found)
            return 0;
    }
    return -1;
}

static char *runtime_path(void)
{
    const char *e = getenv("QSL_EXEC");
    if (e && *e)
        return strdup(e);
    char self[PATH_MAX];
    if (find_self(self, sizeof(self)) < 0)
        die("cannot find qsl-exec (set QSL_EXEC)");
    *strrchr(self, '/') = '\0';
    return fmt("%s/qsl-exec", self);
}

/* Find PROGRAM on the guest PATH; returns a guest path. */
static char *guest_which(const char *root, const char *search, const char *prog)
{
    if (strchr(prog, '/'))
        return strdup(prog);
    char *path = strdup(search);
    for (char *dir = strtok(path, ":"); dir; dir = strtok(NULL, ":")) {
        /* Symlinks (BusyBox applets) point at guest paths: a link counts. */
        char *host = fmt("%s%s/%s", root, dir, prog);
        struct stat st;
        int ok = lstat(host, &st) == 0 && (S_ISLNK(st.st_mode) || (S_ISREG(st.st_mode) && (st.st_mode & 0111)));
        free(host);
        if (ok)
            return fmt("%s/%s", dir, prog);
    }
    die("%s: command not found in the distribution", prog);
}

/* The QNX system's name servers may have changed since the installation. */
static void refresh_resolv(const char *root)
{
    struct stat ours, theirs;
    char *copy = fmt("%s/etc/resolv.conf", root);
    if (stat("/etc/resolv.conf", &ours) == 0 && (lstat(copy, &theirs) < 0 || theirs.st_mtime < ours.st_mtime))
        copy_into_root("/etc/resolv.conf", root, "etc", "resolv.conf");
    free(copy);
}

/* Scheduling limits: --cpus/--max-priority, else distro.conf's cpus= and
 * max_priority=, else none (qsl-exec's defaults). */
static const char *cpus_opt, *prio_opt;

static int verbose;          /* -v: for qsl-exec */
static char *env_opt[64];    /* --env NAME=VALUE */
static int n_env_opt;

/* The value of NAME among "NAME=value" strings, or NULL. */
static const char *list_get(char **v, const char *name)
{
    size_t n = strlen(name);
    for (; *v; v++)
        if (strncmp(*v, name, n) == 0 && (*v)[n] == '=')
            return *v + n + 1;
    return NULL;
}

/* Add NAME=value to an environment, in place of what it has for NAME. */
static void put_env(char **env, int *n, char *kv)
{
    size_t len = strcspn(kv, "=") + 1;
    for (int i = 0; i < *n; i++)
        if (strncmp(env[i], kv, len) == 0) {
            env[i] = kv;
            return;
        }
    env[(*n)++] = kv;
}

/* How to run: a command line for the shell, a program, or what the image's
 * maker set (its entry point, with our words or its default ones). */
enum { BY_SHELL, DIRECT, IMAGE };

static void cmd_run(const char *name, const char *user, const char *cd, int how, int argc, char **argv)
{
    char *def = NULL;
    if (!name && !(name = def = default_distro()))
        die("no default distribution. Try: qsl --install alpine");
    if (!exists(name))
        die("no distribution named '%s'", name);
    char *root = rootfs_of(name);
    char *conf_user = conf_get(name, "user");
    if (!user)
        user = conf_user ? conf_user : "root";
    struct pw pw;
    if (lookup_user(root, user, &pw) < 0) {
        char *end;
        memset(&pw, 0, sizeof(pw));
        pw.uid = pw.gid = (unsigned)strtoul(user, &end, 10);
        if (*end && strcmp(user, "root") != 0)
            die("no user '%s' in %s", user, name);
        strcpy(pw.home, pw.uid ? "/" : "/root");
        strcpy(pw.shell, "/bin/sh");
    }
    struct stat sh;
    if (lstat(fmt("%s%s", root, pw.shell), &sh) < 0)
        strcpy(pw.shell, "/bin/sh"); /* small images name a bash they do not have */
    char **ienv = load_list(name, "image.env");
    refresh_resolv(root);
    if (how != IMAGE) /* (a container image's program gets the image as it is) */
        put_systemctl(root);

    if (how == IMAGE) {
        char **entry = load_list(name, "image.entrypoint"), **cmd = argc ? argv : load_list(name, "image.cmd");
        int n = 0, m = 0;
        while (entry[n])
            n++;
        while (argc ? m < argc : cmd[m] != NULL)
            m++;
        if (n + m == 0)
            die("'%s' says nothing about what to run", name);
        char **all = calloc((size_t)(n + m) + 1, sizeof(*all));
        memcpy(all, entry, (size_t)n * sizeof(*all));
        memcpy(all + n, cmd, (size_t)m * sizeof(*all));
        argv = all;
        argc = n + m;
        if (!cd)
            cd = conf_get(name, "workdir");
        if (!cd)
            cd = "/";
    }

    /* Working directory: the user's home for a shell or with --cd ~;
     * otherwise the current QNX directory, as /mnt/qnx/... */
    if (!cd && argc == 0)
        cd = "~";
    if (cd) {
        const char *g = strcmp(cd, "~") == 0 ? pw.home : cd;
        if (g[0] != '/')
            die("--cd needs an absolute guest path or ~");
        char *host = fmt("%s%s", root, g);
        if (chdir(host) < 0 && chdir(root) < 0)
            die("cannot enter %s", root);
        free(host);
    }

    /* A clean Linux environment, keeping the terminal settings. */
    const char *path = list_get(ienv, "PATH") ? list_get(ienv, "PATH") : DEFAULT_PATH;
    int ne = 0;
    while (ienv[ne])
        ne++;
    char **env = calloc((size_t)(ne + n_env_opt) + 16, sizeof(*env));
    ne = 0;
    for (char **e = ienv; *e; e++)
        put_env(env, &ne, *e);
    const char *keep[] = {"TERM", "COLORTERM", "LANG", "LC_ALL", "TZ"};
    for (size_t i = 0; i < sizeof(keep) / sizeof(keep[0]); i++)
        if (getenv(keep[i]))
            put_env(env, &ne, fmt("%s=%s", keep[i], getenv(keep[i])));
    put_env(env, &ne, fmt("HOME=%s", pw.home));
    put_env(env, &ne, fmt("USER=%s", user));
    put_env(env, &ne, fmt("LOGNAME=%s", user));
    put_env(env, &ne, fmt("SHELL=%s", pw.shell));
    put_env(env, &ne, fmt("PATH=%s", path));
    put_env(env, &ne, fmt("QSL_DISTRO_NAME=%s", name));
    for (int i = 0; i < n_env_opt; i++)
        put_env(env, &ne, env_opt[i]);
    env[ne] = NULL;

    char **av = calloc((size_t)argc + 16, sizeof(char *));
    int k = 0;
    char *rt = runtime_path();
    av[k++] = rt; /* (qsl-exec finds itself by argv[0] where it may not read exefile) */
    for (int i = 0; i < verbose && i < 3; i++)
        av[k++] = "-v";
    av[k++] = "-r";
    av[k++] = root;
    av[k++] = "-i";
    av[k++] = fmt("%u:%u", pw.uid, pw.gid);
    const char *cpus = cpus_opt ? cpus_opt : conf_get(name, "cpus");
    const char *prio = prio_opt ? prio_opt : conf_get(name, "max_priority");
    if (cpus) {
        av[k++] = "-m";
        av[k++] = (char *)cpus;
    }
    if (prio) {
        av[k++] = "-p";
        av[k++] = (char *)prio;
    }
    if (argc == 0) { /* login shell: argv[0] is "-sh" */
        const char *base = strrchr(pw.shell, '/') ? strrchr(pw.shell, '/') + 1 : pw.shell;
        av[k++] = "-a";
        av[k++] = fmt("-%s", base);
        av[k++] = "--";
        av[k++] = pw.shell;
    } else if (how != BY_SHELL) {
        av[k++] = "--";
        av[k++] = guest_which(root, path, argv[0]);
        for (int i = 1; i < argc; i++)
            av[k++] = argv[i];
    } else { /* like wsl: the words become one command line for the shell */
        size_t len = 1;
        for (int i = 0; i < argc; i++)
            len += strlen(argv[i]) + 1;
        char *line = calloc(len, 1);
        for (int i = 0; i < argc; i++) {
            if (i)
                strcat(line, " ");
            strcat(line, argv[i]);
        }
        av[k++] = "--";
        av[k++] = pw.shell;
        av[k++] = "-c";
        av[k++] = line;
    }
    av[k] = NULL;
    execve(rt, av, env);
    die("cannot run %s: %s", rt, strerror(errno));
}

static _Noreturn void usage(int code)
{
    fprintf(code ? stderr : stdout,
            "usage: qsl [-d NAME] [-u USER] [--cd DIR] [COMMAND...]\n"
            "       qsl [-d NAME] [-u USER] -e PROGRAM [ARGS...]\n"
            "       qsl --run NAME [ARGS...]\n"
            "       qsl --install NAME | --install docker:IMAGE[:TAG] [--name NAME]\n"
            "       qsl --import NAME TARBALL | --export NAME TARBALL\n"
            "       qsl --list | --list-online | --set-default NAME | --unregister NAME\n"
            "\n"
            "Without a command, opens a login shell in the default distribution.\n"
            "  -d, --distribution NAME   use NAME instead of the default\n"
            "  -u, --user USER           run as USER (as the distribution sees it)\n"
            "      --cd DIR              start in DIR (a guest path, or ~)\n"
            "      --env NAME=VALUE      set an environment variable (may be repeated)\n"
            "      --cpus LIST           run only on these CPUs (QNX runmask), e.g. 2-3\n"
            "      --max-priority PRIO   highest QNX priority it may take (real-time policies)\n"
            "  -e, --exec                run PROGRAM directly, not through the shell\n"
            "      --run NAME            run what a container image was made to run\n"
            "  -v, --verbose             log what the runtime does (-vv: every system call)\n"
            "  -l, --list                list installed distributions\n"
            "Store: $QSL_HOME (default /data/qsl, or ~/.qsl).\n");
    exit(code);
}

int main(int argc, char **argv)
{
    argv0 = argv[0];
    store_init();
    const char *name = NULL, *user = NULL, *cd = NULL;
    int how = BY_SHELL, i = 1;
    for (; i < argc; i++) {
        const char *a = argv[i];
        const char *next = i + 1 < argc ? argv[i + 1] : NULL;
#define NEED(n) do { if (i + (n) >= argc) usage(2); } while (0)
        if (!strcmp(a, "--install")) {
            NEED(1);
            const char *as = i + 3 < argc && !strcmp(argv[i + 2], "--name") ? argv[i + 3] : NULL;
            if (argc - i != (as ? 4 : 2))
                usage(2);
            cmd_install(next, as);
            return 0;
        }
        if (!strcmp(a, "--import")) { NEED(2); cmd_import(next, argv[i + 2], argv[i + 2], NULL); return 0; }
        if (!strcmp(a, "--export")) { NEED(2); cmd_export(next, argv[i + 2]); return 0; }
        if (!strcmp(a, "-l") || !strcmp(a, "--list")) { cmd_list(); return 0; }
        if (!strcmp(a, "--list-online")) { cmd_list_online(); return 0; }
        if (!strcmp(a, "--set-default") || !strcmp(a, "-s")) {
            NEED(1);
            if (!exists(next))
                die("no distribution named '%s'", next);
            set_default(next);
            return 0;
        }
        if (!strcmp(a, "--unregister")) { NEED(1); cmd_unregister(next); return 0; }
        if (!strcmp(a, "-h") || !strcmp(a, "--help")) usage(0);
        if (!strcmp(a, "-d") || !strcmp(a, "--distribution")) { NEED(1); name = argv[++i]; continue; }
        if (!strcmp(a, "-u") || !strcmp(a, "--user")) { NEED(1); user = argv[++i]; continue; }
        if (!strcmp(a, "--cd")) { NEED(1); cd = argv[++i]; continue; }
        if (!strcmp(a, "--verbose")) { verbose++; continue; }
        if (a[0] == '-' && a[1] == 'v' && strspn(a + 1, "v") == strlen(a + 1)) {
            verbose += (int)strlen(a + 1);
            continue;
        }
        if (!strcmp(a, "--env")) {
            NEED(1);
            if (!strchr(next, '=') || n_env_opt == 64)
                usage(2);
            env_opt[n_env_opt++] = argv[++i];
            continue;
        }
        if (!strcmp(a, "--cpus")) { NEED(1); cpus_opt = argv[++i]; continue; }
        if (!strcmp(a, "--max-priority")) { NEED(1); prio_opt = argv[++i]; continue; }
        if (!strcmp(a, "-e") || !strcmp(a, "--exec")) { how = DIRECT; i++; break; }
        if (!strcmp(a, "--run")) {
            if (next && !name) {
                name = next;
                i++;
            }
            how = IMAGE;
            i++;
            break;
        }
        if (!strcmp(a, "--")) { i++; break; }
        if (a[0] == '-')
            usage(2);
        break;
#undef NEED
    }
    if (how == DIRECT && i >= argc)
        usage(2);
    cmd_run(name, user, cd, how, argc - i, argv + i);
    return 1;
}
