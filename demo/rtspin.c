/* rtspin: a Linux program that asks for the highest real-time priority
 * and then keeps every CPU busy, for the isolation demo
 * (demo/rt-isolation.sh). Built for Linux (static, aarch64) and run under
 * QSL.
 *
 *   rtspin [SECONDS] [PRIORITY]     (default 3 s, SCHED_FIFO 99)
 *
 * On a Linux box as root this starves everything below it. Under QSL the
 * request maps onto a QNX priority and qsl-exec's cap decides: refused
 * (EPERM) by default, granted up to `-p`, and confined to the CPUs of
 * `-m`. It prints what it got, then spins one thread per CPU it may use.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>

static double seconds = 3;
static int want = 99;

static double now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + ts.tv_nsec / 1e9;
}

static void *spin(void *arg)
{
    (void)arg;
    struct sched_param sp = {.sched_priority = want};
    if (want)
        pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp); /* as granted to main */
    double end = now() + seconds;
    volatile unsigned long n = 0;
    while (now() < end)
        n++;
    return NULL;
}

int main(int argc, char **argv)
{
    if (argc > 1)
        seconds = atof(argv[1]);
    if (argc > 2)
        want = atoi(argv[2]);
    struct sched_param sp = {.sched_priority = want};
    if (sched_setscheduler(0, SCHED_FIFO, &sp) == 0) {
        printf("rtspin: SCHED_FIFO %d granted\n", want);
    } else {
        /* As a well-behaved Linux program does: take what RLIMIT_RTPRIO allows. */
        struct rlimit rl;
        int e = errno, lim = getrlimit(RLIMIT_RTPRIO, &rl) == 0 ? (int)rl.rlim_cur : 0;
        printf("rtspin: SCHED_FIFO %d refused (%s), RLIMIT_RTPRIO %d\n", want, strerror(e), lim);
        sp.sched_priority = want = lim < want ? lim : 0;
        if (want > 0 && sched_setscheduler(0, SCHED_FIFO, &sp) == 0) {
            printf("rtspin: SCHED_FIFO %d granted instead\n", want);
        } else {
            printf("rtspin: spinning at normal priority\n");
            want = 0;
        }
    }
    cpu_set_t cpus;
    int n = 0;
    if (sched_getaffinity(0, sizeof(cpus), &cpus) == 0)
        n = CPU_COUNT(&cpus);
    if (n < 1)
        n = 1;
    printf("rtspin: %d CPU(s), spinning %.1f s\n", n, seconds);
    fflush(stdout);
    pthread_t t[64];
    for (int i = 0; i < n && i < 64; i++)
        pthread_create(&t[i], NULL, spin, NULL);
    for (int i = 0; i < n && i < 64; i++)
        pthread_join(t[i], NULL);
    return 0;
}
