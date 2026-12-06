/* A basic guest test: exercises argv/envp/auxv, TLS (errno), stdio, the heap
 * and a few syscalls. Built on Linux, run unchanged under qsl. */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    printf("Hello from Linux! argc=%d argv[0]=%s\n", argc, argv[0]);
    for (int i = 1; i < argc; i++)
        printf("  argv[%d]=%s\n", i, argv[i]);

    struct utsname u;
    if (uname(&u) == 0)
        printf("uname: %s %s %s\n", u.sysname, u.release, u.machine);

    printf("pid=%d pagesize=%lu AT_RANDOM=%s\n", (int)getpid(),
           (unsigned long)getauxval(AT_PAGESZ), getauxval(AT_RANDOM) ? "set" : "missing");

    char *heap = malloc(1 << 20);
    if (!heap) {
        puts("malloc failed");
        return 1;
    }
    memset(heap, 0x5a, 1 << 20);
    free(heap);
    puts("malloc 1 MiB: ok");

    errno = 0;
    if (access("/definitely/not/here", F_OK) < 0 && errno == ENOENT)
        puts("errno through TLS: ok");

    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    printf("monotonic clock: %lld s\n", (long long)ts.tv_sec);

    const char *home = getenv("HOME");
    printf("HOME=%s\n", home ? home : "(unset)");
    return 7; /* exit status is checked by the test script */
}
