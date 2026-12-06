/* A small JSON reader. */
#include "cli.h"

#include <stdlib.h>
#include <string.h>

#define MAX_DEPTH 64

static void space(const char **p) { *p += strspn(*p, " \t\r\n"); }

static int hex4(const char *p, unsigned *v)
{
    *v = 0;
    for (int i = 0; i < 4; i++) {
        const char *digits = "0123456789abcdef", *d = p[i] ? strchr(digits, p[i] | 32) : NULL;
        if (!d || (p[i] < '0') || (p[i] > '9' && p[i] < 'A'))
            return -1;
        *v = *v * 16 + (unsigned)(d - digits);
    }
    return 0;
}

static char *string(const char **p)
{
    if (**p != '"')
        return NULL;
    const char *s = *p + 1;
    char *out = malloc(strlen(s) + 1), *o = out; /* never longer than the text */
    while (out && *s && *s != '"') {
        if (*s != '\\') {
            *o++ = *s++;
            continue;
        }
        static const char from[] = "\"\\/bfnrt", to[] = "\"\\/\b\f\n\r\t";
        const char *e = s[1] ? strchr(from, s[1]) : NULL;
        unsigned c, low;
        if (e) {
            *o++ = to[e - from];
            s += 2;
        } else if (s[1] == 'u' && hex4(s + 2, &c) == 0) {
            s += 6;
            if (c >= 0xd800 && c < 0xdc00 && s[0] == '\\' && s[1] == 'u' && hex4(s + 2, &low) == 0) {
                c = 0x10000 + ((c - 0xd800) << 10) + ((low - 0xdc00) & 0x3ff);
                s += 6;
            }
            if (c < 0x80) {
                *o++ = (char)c;
            } else if (c < 0x800) {
                *o++ = (char)(0xc0 | c >> 6);
                *o++ = (char)(0x80 | (c & 63));
            } else if (c < 0x10000) {
                *o++ = (char)(0xe0 | c >> 12);
                *o++ = (char)(0x80 | (c >> 6 & 63));
                *o++ = (char)(0x80 | (c & 63));
            } else {
                *o++ = (char)(0xf0 | c >> 18);
                *o++ = (char)(0x80 | (c >> 12 & 63));
                *o++ = (char)(0x80 | (c >> 6 & 63));
                *o++ = (char)(0x80 | (c & 63));
            }
        } else {
            free(out);
            return NULL;
        }
    }
    if (!out || *s != '"') {
        free(out);
        return NULL;
    }
    *o = 0;
    *p = s + 1;
    return out;
}

static struct json *value(const char **p, int depth)
{
    space(p);
    struct json *v = calloc(1, sizeof(*v));
    if (!v || depth > MAX_DEPTH)
        return NULL;
    if (**p == '"') {
        v->type = J_STRING;
        return (v->str = string(p)) ? v : NULL;
    }
    if (**p == '{' || **p == '[') {
        int object = **p == '{';
        char end = object ? '}' : ']';
        struct json **tail = &v->child;
        v->type = object ? J_OBJECT : J_ARRAY;
        ++*p;
        space(p);
        if (**p == end) {
            ++*p;
            return v;
        }
        for (;;) {
            char *key = NULL;
            space(p);
            if (object) {
                key = string(p);
                space(p);
                if (!key || *(*p)++ != ':')
                    return NULL;
            }
            struct json *c = value(p, depth + 1);
            if (!c)
                return NULL;
            c->key = key;
            *tail = c;
            tail = &c->next;
            space(p);
            char sep = *(*p)++;
            if (sep == end)
                return v;
            if (sep != ',')
                return NULL;
        }
    }
    size_t n = strspn(*p, "+-.0123456789abcdefghijklmnopqrstuvwxyzE");
    if (!n)
        return NULL;
    v->str = strndup(*p, n);
    v->type = strcmp(v->str, "null") == 0 ? J_NULL : J_OTHER;
    *p += n;
    return v;
}

struct json *json_parse(const char *text) { return value(&text, 0); }

struct json *json_get(const struct json *v, const char *key)
{
    for (struct json *c = v && v->type == J_OBJECT ? v->child : NULL; c; c = c->next)
        if (strcmp(c->key, key) == 0)
            return c;
    return NULL;
}

const char *json_str(const struct json *v, const char *key)
{
    struct json *c = json_get(v, key);
    return c && c->type == J_STRING ? c->str : NULL;
}
