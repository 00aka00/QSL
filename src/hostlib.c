/* The QNX libraries with the socket calls and inotify, loaded when the
 * program first needs one. They are two of the three libraries qsl-exec
 * would be linked with, loading them takes about as long as everything else
 * a process needs to start, and most programs a shell runs never open a
 * socket. hostlib_aarch64.S has a stub for each function, which jumps
 * through this table; until the function is found, the table leads here.
 */
#include "qsl.h"

#if defined(__QNX__) && defined(__aarch64__)
#include <dlfcn.h>
#include <string.h>

/* In the order of the stubs. */
static const char *const names[] = {
#define F(name) #name,
#include "hostlib.h"
#undef F
};
#define N (sizeof(names) / sizeof(names[0]))
void *lx_hostlib_fn[N];

static int is_inotify(unsigned i) { return strncmp(names[i], "inotify_", 8) == 0; }

/* The first call of a library's function, i: find them all (a signal
 * handler may be the next to need one, and cannot call dlopen). Two threads
 * may both look; they find the same. */
void *lx_hostlib_find(unsigned i)
{
    static const char *const libs[] = {"libsocket.so.4", "libfsnotify.so.1"};
    void *lib = dlopen(libs[is_inotify(i)], RTLD_NOW | RTLD_LOCAL);
    for (unsigned k = 0; k < N; k++) {
        if (is_inotify(k) != is_inotify(i))
            continue;
        void *fn = lib ? dlsym(lib, names[k]) : NULL;
        if (!fn)
            lx_die("this QNX system has no %s: %s", names[k], dlerror());
        __atomic_store_n(&lx_hostlib_fn[k], fn, __ATOMIC_RELEASE);
    }
    return lx_hostlib_fn[i];
}
#endif
