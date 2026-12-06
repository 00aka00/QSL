/* Shared by the parts of the qsl command. */
#ifndef QSL_CLI_H
#define QSL_CLI_H
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

_Noreturn void die(const char *fmt, ...);
void say(const char *fmt, ...);
char *fmt(const char *f, ...);          /* sprintf into a new string */
void mkdirs(const char *path);
void remove_tree(const char *path);     /* never through a symlink */
int ends_with(const char *s, const char *suffix);

void download(const char *url, const char *out);
int run(char *const argv[], const char *out);
/* Start argv with its standard input from `in` (or nothing): the stream of
 * its output, and its pid in *pid for run_end(), which closes the stream
 * and returns the exit code. */
FILE *run_begin(char *const argv[], const char *in, int *pid);
int run_end(FILE *f, int pid);

void sha256_file(const char *path, char hex[65]);

/* Unpack the tar archive in `f` below the directory `root`, from which
 * nothing in it can escape. A layer of a container image also says what to
 * remove of the layers below. 0, or -1 with a message printed. */
int untar(FILE *f, const char *root, int layer);

/* JSON, as much as a registry needs. Values live until the end. */
struct json {
    enum { J_NULL, J_OTHER, J_STRING, J_ARRAY, J_OBJECT } type;
    char *key, *str;            /* str: the string, or the number as written */
    struct json *child, *next;
};
struct json *json_parse(const char *text);                        /* NULL: not JSON */
struct json *json_get(const struct json *v, const char *key);      /* NULL is fine as v */
const char *json_str(const struct json *v, const char *key);       /* NULL: no such string */

/* Container images (oci.c). A reference is [REGISTRY/]NAME[:TAG|@DIGEST]. */
struct image {
    char *source;               /* the full reference, with the digest found */
    struct json *config;        /* its "config" object: Env, Entrypoint, Cmd, User, ... */
};
char *image_default_name(const char *ref);
void image_fetch(const char *ref, const char *arch, const char *cache, const char *root, struct image *img);

#endif
