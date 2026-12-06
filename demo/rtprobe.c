/* rtprobe: a native QNX real-time task that measures its own wakeup
 * latency, for the isolation demo (demo/rt-isolation.sh).
 *
 *   rtprobe [-p PRIO] [-c CPU] [-i PERIOD_US] [-n SAMPLES]
 *
 * A thread at FIFO priority PRIO (default 60), pinned to CPU (default: any),
 * sleeps until each absolute deadline of a PERIOD_US grid (default 1000)
 * and records how late it woke up. It prints the latency distribution:
 * the number to watch while Linux programs load the machine.
 */
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#ifdef __QNX__
#include <sys/neutrino.h>
#endif

static int prio = 60, cpu = -1;
static long period_us = 1000, samples = 5000;
static long *lat;

static int64_t now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}

static int cmp(const void *a, const void *b)
{
    long x = *(const long *)a, y = *(const long *)b;
    return x < y ? -1 : x > y;
}

static void *probe(void *arg)
{
    (void)arg;
#ifdef __QNX__
    if (cpu >= 0) {
        unsigned mask = 1u << cpu;
        if (ThreadCtl(_NTO_TCTL_RUNMASK, (void *)(uintptr_t)mask) == -1)
            perror("rtprobe: runmask");
    }
#endif
    struct timespec next;
    clock_gettime(CLOCK_MONOTONIC, &next);
    for (long i = 0; i < samples; i++) {
        next.tv_nsec += period_us * 1000;
        while (next.tv_nsec >= 1000000000) {
            next.tv_nsec -= 1000000000;
            next.tv_sec++;
        }
        while (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &next, NULL) == EINTR)
            ;
        int64_t late = now_ns() - ((int64_t)next.tv_sec * 1000000000 + next.tv_nsec);
        lat[i] = (long)(late / 1000); /* us */
    }
    return NULL;
}

int main(int argc, char **argv)
{
    int opt;
    while ((opt = getopt(argc, argv, "p:c:i:n:")) != -1) {
        switch (opt) {
        case 'p': prio = atoi(optarg); break;
        case 'c': cpu = atoi(optarg); break;
        case 'i': period_us = atol(optarg); break;
        case 'n': samples = atol(optarg); break;
        default:
            fprintf(stderr, "usage: rtprobe [-p PRIO] [-c CPU] [-i PERIOD_US] [-n SAMPLES]\n");
            return 2;
        }
    }
    lat = calloc((size_t)samples, sizeof(*lat));
    if (!lat)
        return 1;
    pthread_attr_t a;
    pthread_attr_init(&a);
    pthread_attr_setinheritsched(&a, PTHREAD_EXPLICIT_SCHED);
    pthread_attr_setschedpolicy(&a, SCHED_FIFO);
    struct sched_param sp = {.sched_priority = prio};
    pthread_attr_setschedparam(&a, &sp);
    pthread_t t;
    int r = pthread_create(&t, &a, probe, NULL);
    if (r) {
        fprintf(stderr, "rtprobe: priority %d: %s\n", prio, strerror(r));
        return 1;
    }
    pthread_join(t, NULL);
    qsort(lat, (size_t)samples, sizeof(*lat), cmp);
    long sum = 0;
    for (long i = 0; i < samples; i++)
        sum += lat[i];
    printf("rtprobe: prio %d, period %ld us, %ld samples: latency us  avg %ld  p50 %ld  p99 %ld  "
           "p99.9 %ld  max %ld\n",
           prio, period_us, samples, sum / samples, lat[samples / 2], lat[samples * 99 / 100],
           lat[samples * 999 / 1000], lat[samples - 1]);
    return 0;
}
