/* Syscall round trip: N raw getpid calls, then N signal mask changes (as
 * libcs make around thread creation), reported in ns per call. Compare
 * qsl-exec (fast path), qsl-exec -s (every call traps) and the same
 * binary run natively. */
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static double ns_since(const struct timespec *a, long n)
{
    struct timespec b;
    clock_gettime(CLOCK_MONOTONIC, &b);
    return ((double)(b.tv_sec - a->tv_sec) * 1e9 + (double)(b.tv_nsec - a->tv_nsec)) / (double)n;
}

int main(int argc, char **argv)
{
    long n = argc > 1 ? atol(argv[1]) : 200000;
    struct timespec a;
    clock_gettime(CLOCK_MONOTONIC, &a);
    for (long i = 0; i < n; i++)
        syscall(SYS_getpid);
    printf("getpid: %.0f ns/call (%ld calls)\n", ns_since(&a, n), n);

    sigset_t set, old;
    sigemptyset(&set);
    sigaddset(&set, SIGUSR1);
    clock_gettime(CLOCK_MONOTONIC, &a);
    for (long i = 0; i < n / 2; i++) {
        sigprocmask(SIG_BLOCK, &set, &old);
        sigprocmask(SIG_SETMASK, &old, NULL);
    }
    printf("sigprocmask: %.0f ns/call\n", ns_since(&a, n));
    return 0;
}
