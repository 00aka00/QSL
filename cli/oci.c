/* Container images as distributions: what `docker pull` does, with the
 * host's curl and gzip. An image is a list of layers (tar archives) that
 * are unpacked on top of each other; a registry serves them by their
 * SHA-256, which is checked for everything that is downloaded.
 */
#define _GNU_SOURCE
#include "cli.h"

#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

#define ACCEPT                                                       \
    "Accept: application/vnd.oci.image.index.v1+json, "              \
    "application/vnd.docker.distribution.manifest.list.v2+json, "    \
    "application/vnd.oci.image.manifest.v1+json, "                   \
    "application/vnd.docker.distribution.manifest.v2+json"

struct ref {
    char *registry, *name, *tag, *digest; /* digest: "sha256:...", or NULL */
};

struct pull {
    struct ref r;
    const char *cache;
    char *headers; /* a file: the Authorization line, if the registry wants one */
};

/* ---- references -------------------------------------------------------------------- */

static struct ref parse(const char *s)
{
    struct ref r = {0};
    char *t = strdup(s), *slash = strchr(t, '/');
    if (slash && (strcspn(t, ".:") < (size_t)(slash - t) || strncmp(t, "localhost/", 10) == 0)) {
        *slash = 0;
        r.registry = strdup(t);
        memmove(t, slash + 1, strlen(slash + 1) + 1);
    } else {
        r.registry = strdup("docker.io");
    }
    char *at = strchr(t, '@');
    if (at) {
        *at = 0;
        r.digest = strdup(at + 1);
    }
    char *last = strrchr(t, '/'), *colon = strchr(last ? last : t, ':');
    if (colon) {
        *colon = 0;
        r.tag = strdup(colon + 1);
    } else {
        r.tag = strdup("latest");
    }
    r.name = strcmp(r.registry, "docker.io") == 0 && !strchr(t, '/') ? fmt("library/%s", t) : strdup(t);
    free(t);
    const char *ok = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-/:";
    if (!*r.name || strspn(r.name, ok) != strlen(r.name) || strspn(r.tag, ok) != strlen(r.tag) ||
        strspn(r.registry, ok) != strlen(r.registry) || (r.digest && strspn(r.digest, ok) != strlen(r.digest)))
        die("'%s' is not an image reference", s);
    return r;
}

char *image_default_name(const char *s)
{
    struct ref r = parse(s);
    const char *base = strrchr(r.name, '/');
    base = base ? base + 1 : r.name;
    char *n = strcmp(r.tag, "latest") == 0 ? strdup(base) : fmt("%s-%s", base, r.tag);
    for (char *p = n; *p; p++)
        if (*p == ':' || *p == '/')
            *p = '-';
    return n;
}

/* ---- the registry ------------------------------------------------------------------- */

static char *read_file(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return NULL;
    size_t n = 0, cap = 1 << 16;
    char *s = malloc(cap + 1);
    for (size_t got; s && (got = fread(s + n, 1, cap - n, f)) > 0;) {
        n += got;
        if (n == cap)
            s = realloc(s, (cap *= 2) + 1);
    }
    fclose(f);
    if (!s)
        die("out of memory");
    s[n] = 0;
    return s;
}

static const char *host_of(const struct ref *r)
{
    return strcmp(r->registry, "docker.io") == 0 ? "registry-1.docker.io" : r->registry;
}

/* The value of NAME="value" in a WWW-Authenticate line. */
static char *param(const char *line, const char *name)
{
    char *key = fmt("%s=\"", name), *p = strcasestr(line, key), *v = NULL;
    if (p) {
        p += strlen(key);
        v = strndup(p, strcspn(p, "\""));
    }
    free(key);
    return v;
}

/* Registries hand out a token even to those who only read public images.
 * Who gives it is in the answer to a request without one. */
static void log_in(struct pull *p)
{
    char *answer = fmt("%s/auth", p->cache), *url = fmt("https://%s/v2/", host_of(&p->r));
    char *probe[] = {"curl", "-sSL", "-o", "/dev/null", "-D", answer, url, NULL};
    if (run(probe, NULL) != 0)
        die("cannot reach the registry %s (this needs curl and network access)", p->r.registry);
    char *text = read_file(answer), *bearer = text ? strcasestr(text, "www-authenticate: bearer ") : NULL;
    unlink(answer);
    FILE *f = fopen(p->headers, "w");
    if (!f)
        die("cannot write %s", p->headers);
    fprintf(f, "%s\n", ACCEPT);
    if (bearer) {
        bearer[strcspn(bearer, "\r\n")] = 0;
        char *realm = param(bearer, "realm"), *service = param(bearer, "service");
        if (!realm || strncmp(realm, "https://", 8) != 0)
            die("%s asks for a login this program does not know", p->r.registry);
        char *turl = fmt("%s?service=%s&scope=repository:%s:pull", realm, service ? service : "", p->r.name);
        char *get[] = {"curl", "-fsSL", "-o", answer, turl, NULL};
        if (run(get, NULL) != 0)
            die("%s gives no access to %s (is there such a public image?)", p->r.registry, p->r.name);
        char *body = read_file(answer);
        unlink(answer);
        struct json *j = body ? json_parse(body) : NULL;
        const char *token = json_str(j, "token") ? json_str(j, "token") : json_str(j, "access_token");
        if (!token)
            die("no token from %s", realm);
        fprintf(f, "Authorization: Bearer %s\n", token);
    }
    fclose(f);
    free(text);
}

static void check_digest(const char *file, const char *digest)
{
    char hex[65];
    if (strncmp(digest, "sha256:", 7) != 0 || strlen(digest) != 71)
        die("'%s' is not a SHA-256 digest", digest);
    sha256_file(file, hex);
    if (strcmp(hex, digest + 7) != 0) {
        unlink(file);
        die("SHA-256 mismatch: expected %s, got sha256:%s", digest, hex);
    }
}

/* KIND ("manifests", "blobs") / WHAT (a tag or a digest) into `out`. */
static int fetch(struct pull *p, const char *kind, const char *what, const char *out, int progress)
{
    char *url = fmt("https://%s/v2/%s/%s/%s", host_of(&p->r), p->r.name, kind, what);
    char *headers = fmt("@%s", p->headers);
    char *curl[] = {"curl", "-fSL", progress && isatty(2) ? "--progress-bar" : "-s", "--retry", "3", "-H", headers,
                    "-o", (char *)out, url, NULL};
    int r = run(curl, NULL);
    free(headers);
    free(url);
    if (r != 0)
        unlink(out);
    return r;
}

/* ---- pulling ------------------------------------------------------------------------- */

static struct json *manifest(struct pull *p, const char *what)
{
    char *file = fmt("%s/manifest", p->cache);
    if (fetch(p, "manifests", what, file, 0) != 0)
        die("no image %s/%s:%s", p->r.registry, p->r.name, what);
    if (strchr(what, ':'))
        check_digest(file, what);
    char *text = read_file(file);
    unlink(file);
    struct json *j = text ? json_parse(text) : NULL;
    if (!j)
        die("the registry's answer is no manifest");
    return j;
}

/* From a list of manifests, the one for Linux on this architecture. */
static const char *for_arch(const struct json *list, const char *arch)
{
    for (struct json *m = list->child; m; m = m->next) {
        struct json *pl = json_get(m, "platform");
        const char *os = json_str(pl, "os"), *a = json_str(pl, "architecture");
        if (os && a && strcmp(os, "linux") == 0 && strcmp(a, arch) == 0)
            return json_str(m, "digest");
    }
    return NULL;
}

static void unpack(const char *file, const char *media, const char *root)
{
    const char *tool = strstr(media, "zstd") ? "zstd" : strstr(media, "gzip") ? "gzip" : "cat";
    char *argv[] = {(char *)tool, strcmp(tool, "cat") ? "-dc" : NULL, NULL};
    int pid;
    FILE *f = run_begin(argv, file, &pid);
    if (!f)
        die("this image needs %s on the QNX side to unpack", tool);
    int bad = untar(f, root, 1);
    if (run_end(f, pid) != 0 || bad)
        die("unpacking a layer failed");
}

void image_fetch(const char *ref, const char *arch, const char *cache, const char *root, struct image *img)
{
    struct pull p = {.r = parse(ref), .cache = cache, .headers = fmt("%s/headers", cache)};
    umask(077); /* (the token) */
    log_in(&p);
    umask(022);
    const char *what = p.r.digest ? p.r.digest : p.r.tag;
    struct json *m = manifest(&p, what), *list = json_get(m, "manifests");
    if (list) {
        const char *d = for_arch(list, arch);
        if (!d)
            die("%s has no version for linux/%s", ref, arch);
        what = d;
        m = manifest(&p, d);
    }
    struct json *layers = json_get(m, "layers");
    const char *config = json_str(json_get(m, "config"), "digest");
    if (!layers || !config)
        die("%s is not a container image", ref);

    char *blob = fmt("%s/blob", cache);
    if (fetch(&p, "blobs", config, blob, 0) != 0)
        die("cannot download the image's configuration");
    check_digest(blob, config);
    char *text = read_file(blob);
    unlink(blob);
    struct json *c = text ? json_parse(text) : NULL;
    const char *a = json_str(c, "architecture");
    if (a && strcmp(a, arch) != 0)
        die("%s is for %s; this system runs %s", ref, a, arch);

    int n = 0, total = 0;
    for (struct json *l = layers->child; l; l = l->next)
        total++;
    for (struct json *l = layers->child; l; l = l->next) {
        const char *digest = json_str(l, "digest"), *media = json_str(l, "mediaType");
        if (!digest || !media)
            die("a layer without a digest");
        if (!strstr(media, "tar"))
            continue; /* an attestation or the like */
        struct json *size = json_get(l, "size");
        say("Layer %d of %d (%.1f MB)", ++n, total, size && size->str ? strtod(size->str, NULL) / 1e6 : 0.0);
        if (fetch(&p, "blobs", digest, blob, 1) != 0)
            die("cannot download layer %s", digest);
        check_digest(blob, digest);
        unpack(blob, media, root);
        unlink(blob);
    }
    unlink(p.headers);
    img->config = json_get(c, "config");
    img->source = strchr(what, ':') ? fmt("%s/%s:%s@%s", p.r.registry, p.r.name, p.r.tag, what)
                                    : fmt("%s/%s:%s", p.r.registry, p.r.name, p.r.tag);
}
