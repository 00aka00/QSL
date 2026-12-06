/* Unpacking a distribution. Archives come from the network, and are
 * unpacked by root on a QNX system, so this does not rely on whatever tar
 * the system has: every name in the archive, and every link on the way to
 * it, is taken as a path inside the new root (a link `etc -> /etc` in the
 * archive means the root's own /etc, as it will to the programs in it).
 *
 * Formats: ustar, with the GNU and pax extensions for long names and sizes.
 * Container image layers also carry ".wh.NAME" (remove NAME of the layers
 * below) and ".wh..wh..opq" (remove everything below in this directory).
 * Device nodes are left out: the runtime provides /dev.
 */
#include "cli.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

struct entry {
    char type;
    char name[PATH_MAX], link[PATH_MAX];
    uint64_t size;
    mode_t mode;
    uid_t uid;
    gid_t gid;
    time_t mtime;
};

struct dirmeta { /* directories get their mode and time when all is in them */
    char *path;
    mode_t mode;
    uid_t uid;
    gid_t gid;
    time_t mtime;
};

struct tar {
    FILE *f;
    const char *root;
    int layer, chown;
    struct dirmeta *dirs;
    size_t ndirs, capdirs;
    char prefix[PATH_MAX], prefix_host[PATH_MAX]; /* the last entry's directory, and where it is */
    char **added;       /* layer: what this layer put there, so that an opaque mark spares it */
    size_t nadded, capadded;
};

static int fail(const char *what, const char *name)
{
    fprintf(stderr, "qsl: %s: %s%s%s\n", name, what, errno ? ": " : "", errno ? strerror(errno) : "");
    return -1;
}

/* ---- names inside the root ------------------------------------------------------ */

/* The host path of the directory part of `name`, made if missing, and its
 * last component in *leaf. Links are followed inside the root. */
static int locate(const char *root, const char *name, char host[PATH_MAX], char leaf[NAME_MAX + 1])
{
    char rest[2 * PATH_MAX], done[PATH_MAX] = "";
    int links = 0;
    size_t n = strlen(name);
    while (n && name[n - 1] == '/')
        n--;
    const char *cut = name + n;
    while (cut > name && cut[-1] != '/')
        cut--;
    size_t ll = (size_t)(name + n - cut);
    if (ll > NAME_MAX || (size_t)(cut - name) >= sizeof(rest)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    memcpy(leaf, cut, ll);
    leaf[ll] = 0;
    if (strcmp(leaf, "..") == 0) {
        errno = EINVAL;
        return -1;
    }
    if (strcmp(leaf, ".") == 0)
        leaf[0] = 0;
    memcpy(rest, name, (size_t)(cut - name));
    rest[cut - name] = 0;

    for (char *p = rest; *p;) {
        p += strspn(p, "/");
        size_t len = strcspn(p, "/");
        if (!len)
            break;
        char comp[NAME_MAX + 1];
        if (len > NAME_MAX) {
            errno = ENAMETOOLONG;
            return -1;
        }
        memcpy(comp, p, len);
        comp[len] = 0;
        p += len;
        if (strcmp(comp, ".") == 0)
            continue;
        if (strcmp(comp, "..") == 0) {
            char *up = strrchr(done, '/');
            if (up)
                *up = 0;
            continue;
        }
        struct stat st;
        if ((size_t)snprintf(host, PATH_MAX, "%s%s/%s", root, done, comp) >= PATH_MAX) {
            errno = ENAMETOOLONG;
            return -1;
        }
        if (lstat(host, &st) < 0) {
            if (errno != ENOENT || mkdir(host, 0755) < 0)
                return -1;
        } else if (S_ISLNK(st.st_mode)) {
            char target[PATH_MAX], next[2 * PATH_MAX];
            ssize_t t = readlink(host, target, sizeof(target) - 1);
            if (t < 0 || ++links > 40) {
                errno = t < 0 ? errno : ELOOP;
                return -1;
            }
            target[t] = 0;
            if ((size_t)snprintf(next, sizeof(next), "%s/%s", target, p) >= sizeof(next)) {
                errno = ENAMETOOLONG;
                return -1;
            }
            if (target[0] == '/')
                done[0] = 0;
            strcpy(rest, next);
            p = rest;
            continue;
        } else if (!S_ISDIR(st.st_mode)) {
            if (unlink(host) < 0 || mkdir(host, 0755) < 0)
                return -1;
        }
        size_t d = strlen(done);
        snprintf(done + d, sizeof(done) - d, "/%s", comp);
    }
    if ((size_t)snprintf(host, PATH_MAX, "%s%s", root, done) >= PATH_MAX) {
        errno = ENAMETOOLONG;
        return -1;
    }
    return 0;
}

static int is_dir(const char *path)
{
    struct stat st;
    return lstat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

static void clear_way(struct tar *t, const char *path)
{
    t->prefix[0] = 0;
    if (is_dir(path))
        remove_tree(path);
    else
        unlink(path);
}

static int cmp(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }

/* Did this layer put `path`, or something below it, there? */
static int added(const struct tar *t, const char *path)
{
    size_t n = strlen(path);
    for (size_t i = 0; i < t->nadded; i++)
        if (strncmp(t->added[i], path, n) == 0 && (t->added[i][n] == 0 || t->added[i][n] == '/'))
            return 1;
    return 0;
}

static void opaque(struct tar *t, const char *dir)
{
    DIR *d = opendir(dir);
    struct dirent *e;
    char **names = NULL;
    size_t n = 0;
    while (d && (e = readdir(d)))
        if (strcmp(e->d_name, ".") && strcmp(e->d_name, "..")) {
            names = realloc(names, (n + 1) * sizeof(*names));
            if (!names)
                die("out of memory");
            names[n++] = fmt("%s/%s", dir, e->d_name);
        }
    if (d)
        closedir(d);
    qsort(names, n, sizeof(*names), cmp);
    for (size_t i = 0; i < n; i++) {
        if (!added(t, names[i]))
            clear_way(t, names[i]);
        else if (is_dir(names[i]))
            opaque(t, names[i]);
        free(names[i]);
    }
    free(names);
}

/* ---- reading the archive ------------------------------------------------------------ */

static uint64_t number(const unsigned char *p, size_t n)
{
    uint64_t v = 0;
    if (*p & 0x80) { /* GNU: binary */
        v = *p & 0x7f;
        for (size_t i = 1; i < n; i++)
            v = v << 8 | p[i];
        return v;
    }
    size_t i = 0;
    while (i < n && p[i] == ' ')
        i++;
    for (; i < n && p[i] >= '0' && p[i] <= '7'; i++)
        v = v * 8 + (uint64_t)(p[i] - '0');
    return v;
}

static int skip(struct tar *t, uint64_t n)
{
    char buf[16384];
    while (n) {
        size_t want = n < sizeof(buf) ? (size_t)n : sizeof(buf);
        if (fread(buf, 1, want, t->f) != want)
            return -1;
        n -= want;
    }
    return 0;
}

static uint64_t padding(uint64_t size) { return (512 - size % 512) % 512; }

/* The contents of an extension header, as a string. */
static char *contents(struct tar *t, uint64_t size)
{
    if (size > 1 << 20)
        return NULL;
    char *s = malloc((size_t)size + 1);
    if (!s || fread(s, 1, (size_t)size, t->f) != size || skip(t, padding(size)) < 0) {
        free(s);
        return NULL;
    }
    s[size] = 0;
    return s;
}

static int set(char dst[PATH_MAX], const char *v) { return (size_t)snprintf(dst, PATH_MAX, "%s", v) < PATH_MAX ? 0 : -1; }

/* "LEN key=value\n" records. */
static int pax(char *s, uint64_t size, struct entry *e, int *has)
{
    for (char *p = s, *end = s + size; p < end;) {
        char *q;
        unsigned long len = strtoul(p, &q, 10);
        if (*q != ' ' || len == 0 || len > (unsigned long)(end - p) || p + len <= q)
            return -1;
        p[len - 1] = 0;
        char *key = q + 1, *v = strchr(key, '=');
        if (!v)
            return -1;
        *v++ = 0;
        if (strcmp(key, "path") == 0) {
            *has |= 1;
            if (set(e->name, v) < 0)
                return -1;
        } else if (strcmp(key, "linkpath") == 0) {
            *has |= 2;
            if (set(e->link, v) < 0)
                return -1;
        } else if (strcmp(key, "size") == 0) {
            *has |= 4;
            e->size = strtoull(v, NULL, 10);
        } else if (strcmp(key, "mtime") == 0) {
            *has |= 8;
            e->mtime = (time_t)strtoll(v, NULL, 10);
        } else if (strcmp(key, "uid") == 0) {
            *has |= 16;
            e->uid = (uid_t)strtoul(v, NULL, 10);
        } else if (strcmp(key, "gid") == 0) {
            *has |= 32;
            e->gid = (gid_t)strtoul(v, NULL, 10);
        }
        p += len;
    }
    return 0;
}

/* The next entry: 1, 0 at the end, -1 if this is not a tar archive. */
static int next(struct tar *t, struct entry *e)
{
    int has = 0;
    for (;;) {
        unsigned char h[512];
        size_t got = fread(h, 1, 512, t->f);
        if (got == 0)
            return 0;
        if (got != 512)
            return -1;
        unsigned sum = 0, zero = 1;
        for (int i = 0; i < 512; i++) {
            sum += i >= 148 && i < 156 ? ' ' : h[i];
            zero &= !h[i];
        }
        if (zero)
            return 0;
        if (sum != number(h + 148, 8))
            return -1;
        uint64_t size = number(h + 124, 12);
        char type = (char)h[156];
        if (type == 'x' || type == 'L' || type == 'K' || type == 'g') {
            char *s = contents(t, size);
            int bad = !s;
            if (s && type == 'x')
                bad = pax(s, size, e, &has) < 0;
            else if (s && type == 'L')
                bad = set(e->name, s) < 0, has |= 1;
            else if (s && type == 'K')
                bad = set(e->link, s) < 0, has |= 2;
            free(s);
            if (bad)
                return -1;
            continue;
        }
        e->type = type;
        if (!(has & 1)) {
            int ustar = memcmp(h + 257, "ustar", 6) == 0 && h[345];
            snprintf(e->name, PATH_MAX, "%.*s%s%.100s", ustar ? 155 : 0, (char *)h + 345, ustar ? "/" : "", (char *)h);
        }
        if (!(has & 2))
            snprintf(e->link, PATH_MAX, "%.100s", (char *)h + 157);
        if (!(has & 4))
            e->size = size;
        if (!(has & 8))
            e->mtime = (time_t)number(h + 136, 12);
        if (!(has & 16))
            e->uid = (uid_t)number(h + 108, 8);
        if (!(has & 32))
            e->gid = (gid_t)number(h + 116, 8);
        e->mode = (mode_t)number(h + 100, 8) & 07777;
        if (strchr("123456", type) && type)
            e->size = 0;
        return 1;
    }
}

/* ---- making the files ----------------------------------------------------------------- */

static void times(const char *path, time_t mtime)
{
    struct timespec ts[2] = {{.tv_sec = mtime}, {.tv_sec = mtime}};
    utimensat(AT_FDCWD, path, ts, AT_SYMLINK_NOFOLLOW);
}

static int copy_out(struct tar *t, int fd, uint64_t size)
{
    char buf[65536];
    while (size) {
        size_t want = size < sizeof(buf) ? (size_t)size : sizeof(buf);
        if (fread(buf, 1, want, t->f) != want) {
            errno = 0;
            return -1;
        }
        if (fd >= 0 && write(fd, buf, want) != (ssize_t)want)
            return -1;
        size -= want;
    }
    return 0;
}

static int hard_link(struct tar *t, const struct entry *e, const char *path)
{
    char dir[PATH_MAX], leaf[NAME_MAX + 1], target[PATH_MAX];
    if (locate(t->root, e->link, dir, leaf) < 0 ||
        (size_t)snprintf(target, sizeof(target), "%s/%s", dir, leaf) >= sizeof(target))
        return -1;
    if (linkat(AT_FDCWD, target, AT_FDCWD, path, 0) == 0)
        return 0;
    int in = open(target, O_RDONLY | O_NOFOLLOW), out; /* no hard links here: a copy */
    if (in < 0)
        return -1;
    struct stat st;
    out = fstat(in, &st) < 0 ? -1 : open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    char buf[65536];
    ssize_t n = out < 0 ? -1 : 0;
    while (out >= 0 && (n = read(in, buf, sizeof(buf))) > 0)
        if (write(out, buf, (size_t)n) != n)
            break;
    if (out >= 0) {
        fchmod(out, st.st_mode & 07777);
        close(out);
    }
    close(in);
    return n == 0 ? 0 : -1;
}

static void remember_dir(struct tar *t, const char *path, const struct entry *e)
{
    if (t->ndirs == t->capdirs) {
        t->capdirs = t->capdirs ? 2 * t->capdirs : 256;
        t->dirs = realloc(t->dirs, t->capdirs * sizeof(*t->dirs));
        if (!t->dirs)
            die("out of memory");
    }
    t->dirs[t->ndirs++] = (struct dirmeta){strdup(path), e->mode, e->uid, e->gid, e->mtime};
}

static void remember_added(struct tar *t, const char *path)
{
    if (t->nadded == t->capadded) {
        t->capadded = t->capadded ? 2 * t->capadded : 1024;
        t->added = realloc(t->added, t->capadded * sizeof(*t->added));
        if (!t->added)
            die("out of memory");
    }
    t->added[t->nadded++] = strdup(path);
}

static int make(struct tar *t, const struct entry *e)
{
    char dir[PATH_MAX], leaf[NAME_MAX + 1], path[PATH_MAX];
    errno = 0;
    /* Entries come directory by directory: what the last one's directory
     * was found to be still holds, unless the entry between replaced it. */
    size_t plen = strrchr(e->name, '/') ? (size_t)(strrchr(e->name, '/') - e->name) + 1 : 0;
    size_t llen = strlen(e->name + plen);
    if (plen && llen && llen <= NAME_MAX && strcmp(e->name + plen, ".") && strcmp(e->name + plen, "..") &&
        strncmp(t->prefix, e->name, plen) == 0 && !t->prefix[plen]) {
        strcpy(dir, t->prefix_host);
        memcpy(leaf, e->name + plen, llen + 1);
    } else if (locate(t->root, e->name, dir, leaf) < 0) {
        return fail("cannot make the directories to it", e->name);
    } else if (e->name[plen]) {
        memcpy(t->prefix, e->name, plen);
        t->prefix[plen] = 0;
        strcpy(t->prefix_host, dir);
    }
    if (t->layer && strcmp(leaf, ".wh..wh..opq") == 0) {
        opaque(t, dir);
        return 0;
    }
    if (t->layer && strncmp(leaf, ".wh.", 4) == 0) {
        if (leaf[4] && strcmp(leaf + 4, ".") && strcmp(leaf + 4, "..") &&
            (size_t)snprintf(path, sizeof(path), "%s/%s", dir, leaf + 4) < sizeof(path))
            clear_way(t, path);
        return 0;
    }
    if (!leaf[0])
        snprintf(path, sizeof(path), "%s", dir);
    else if ((size_t)snprintf(path, sizeof(path), "%s/%s", dir, leaf) >= sizeof(path))
        return fail("the name is too long", e->name);

    int r = 0;
    switch (e->type) {
    case 0: case '0': case '7': {
        int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, e->mode & 0777);
        if (fd < 0 && errno == EEXIST) {
            clear_way(t, path);
            fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, e->mode & 0777);
        }
        if (fd < 0)
            return fail("cannot create it", e->name);
        if (copy_out(t, fd, e->size) < 0) {
            close(fd);
            return fail(errno ? "cannot write it" : "the archive ends early", e->name);
        }
        int own = t->chown && (e->uid || e->gid);
        if (own)
            (void)!fchown(fd, e->uid, e->gid);
        if (own || (e->mode & ~0777u))
            fchmod(fd, e->mode);
        close(fd);
        times(path, e->mtime);
        break;
    }
    case '1':
        clear_way(t, path);
        r = hard_link(t, e, path);
        break;
    case '2':
        r = symlink(e->link, path);
        if (r < 0 && errno == EEXIST) {
            clear_way(t, path);
            r = symlink(e->link, path);
        }
        if (r == 0 && t->chown && (e->uid || e->gid))
            (void)!fchownat(AT_FDCWD, path, e->uid, e->gid, AT_SYMLINK_NOFOLLOW);
        break;
    case '5':
        if (!is_dir(path)) {
            unlink(path);
            r = mkdir(path, 0755);
        }
        if (r == 0)
            remember_dir(t, path, e);
        break;
    case '6':
        clear_way(t, path);
        r = mkfifo(path, e->mode);
        break;
    case '3': case '4': /* devices */
        break;
    default:
        errno = 0;
        return fail("an entry of a type that is not supported", e->name);
    }
    if (r < 0)
        return fail("cannot create it", e->name);
    if (t->layer)
        remember_added(t, path);
    return 0;
}

int untar(FILE *f, const char *root, int layer)
{
    static struct tar t;
    t = (struct tar){.f = f, .root = root, .layer = layer, .chown = geteuid() == 0};
    static struct entry e;
    int r;
    mode_t mask = umask(0);
    while ((r = next(&t, &e)) == 1) {
        int file = e.type == 0 || e.type == '0' || e.type == '7';
        const char *base = strrchr(e.name, '/') ? strrchr(e.name, '/') + 1 : e.name;
        int mark = layer && strncmp(base, ".wh.", 4) == 0;
        if (make(&t, &e) < 0) {
            r = -2; /* make() printed why */
            break;
        }
        if (skip(&t, (file && !mark ? 0 : e.size) + padding(e.size)) < 0) {
            r = -1;
            break;
        }
    }
    if (r == -1)
        fprintf(stderr, "qsl: not a tar archive, or a damaged one\n");
    if (r == 0) /* read what follows the end mark, so that the sender can finish */
        while (fread(e.name, 1, sizeof(e.name), f) > 0)
            ;
    for (size_t i = t.ndirs; i-- > 0;) {
        if (t.chown)
            (void)!chown(t.dirs[i].path, t.dirs[i].uid, t.dirs[i].gid);
        /* The distribution's root user writes everywhere: where it runs as an
         * ordinary host user, its directories must allow that. */
        chmod(t.dirs[i].path, t.dirs[i].mode | (geteuid() ? 0700 : 0));
        times(t.dirs[i].path, t.dirs[i].mtime);
        free(t.dirs[i].path);
    }
    for (size_t i = 0; i < t.nadded; i++)
        free(t.added[i]);
    free(t.dirs);
    free(t.added);
    umask(mask);
    return r < 0 ? -1 : 0;
}
