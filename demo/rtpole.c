/* rtpole: a native QNX control loop that keeps a pole upright on a cart,
 * for the isolation demo (demo/rt-pole.sh).
 *
 *   rtpole [-p PRIO] [-c CPU] [-i PERIOD_US] [-t SECONDS] [-a PHASE] [-o LOG]
 *
 * The pole and the cart are simulated; the loop is real. A thread at FIFO
 * priority PRIO (default 63), pinned to CPU, wakes every PERIOD_US (default
 * 1000), moves the simulation on by the time that has really passed with the
 * motor's last force still applied, and sets a new force. Woken in time it
 * walks the cart along a slow sine with the pole up. Kept from running, it
 * finds the pole where it fell. LOG gets a line every 1/120 s: time, cart
 * position (m), pole angle from upright (rad), 1 if the loop had run in the
 * last 50 ms.
 */
#include <errno.h>
#include <math.h>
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

#define G 9.81
#define CART 1.0   /* kg */
#define BOB 0.1    /* kg, at the end of a 1 m pole */
#define TRACK 1.15 /* m to either side */
#define STEP 0.0005
#define LOG_HZ 120

static int prio = 63, cpu = -1;
static long period_us = 1000;
static double seconds = 8, phase;
static const char *path;

static double x, v, th, w; /* cart position and speed, pole angle and rate */
static double longest, longest_at, fell = -1;
static struct { float t, x, th; int on; } *rec;
static long nrec, maxrec;

static double now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + ts.tv_nsec / 1e9;
}

/* Cart and pole for dt seconds under a constant force. */
static void plant(double force, double dt)
{
    double s = sin(th), c = cos(th);
    double a = (force - 0.6 * v + BOB * s * (w * w - G * c)) / (CART + BOB * s * s);
    w += (G * s - a * c - 0.25 * w) * dt;
    v += a * dt;
    th += w * dt;
    x += v * dt;
    if (fabs(x) > TRACK) { /* the stop at the end of the track */
        x = x > 0 ? TRACK : -TRACK;
        w += v * cos(th);  /* the pole keeps the speed the cart loses */
        v = 0;
    }
}

/* The force that takes the pole's tip along A sin(Wt): four poles at -3. */
static double control(double t)
{
    const double A = 0.42, W = 1.85;
    double k = t < 2 ? t / 2 : 1, q = W * t + phase, r[5];
    for (int i = 0; i < 5; i++)
        r[i] = k * A * pow(W, i) * sin(q + i * M_PI / 2);
    if (fabs(th) > 1.0)
        return 0; /* past saving */
    double y = x + sin(th) - r[0], y1 = v + w * cos(th) - r[1];
    double y2 = G * th - r[2], y3 = G * w - r[3];
    double y4 = r[4] - (81 * y + 108 * y1 + 54 * y2 + 12 * y3);
    double f = CART * (G * th - y4 / G) + BOB * G * th + 0.6 * v;
    return f > 25 ? 25 : f < -25 ? -25 : f;
}

static void *loop(void *arg)
{
    (void)arg;
#ifdef __QNX__
    if (cpu >= 0 && ThreadCtl(_NTO_TCTL_RUNMASK, (void *)(uintptr_t)(1u << cpu)) == -1)
        perror("rtpole: runmask");
#endif
    struct timespec next;
    clock_gettime(CLOCK_MONOTONIC, &next);
    double start = now(), sim = 0, woke = 0, force = 0;
    while (sim < seconds) {
        next.tv_nsec += period_us * 1000;
        while (next.tv_nsec >= 1000000000) {
            next.tv_nsec -= 1000000000;
            next.tv_sec++;
        }
        while (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &next, NULL) == EINTR)
            ;
        double t = now() - start;
        if (t - woke > longest) {
            longest = t - woke;
            longest_at = woke;
        }
        for (; sim + STEP <= t; sim += STEP) {
            plant(force, STEP);
            if (fell < 0 && fabs(th) > M_PI / 2)
                fell = sim;
            if (nrec < maxrec && sim * LOG_HZ >= nrec) {
                rec[nrec].t = (float)sim;
                rec[nrec].x = (float)x;
                rec[nrec].th = (float)th;
                rec[nrec++].on = sim - woke < 0.05;
            }
        }
        woke = t;
        force = control(t);
    }
    return NULL;
}

int main(int argc, char **argv)
{
    int opt;
    while ((opt = getopt(argc, argv, "p:c:i:t:a:o:")) != -1) {
        switch (opt) {
        case 'p': prio = atoi(optarg); break;
        case 'c': cpu = atoi(optarg); break;
        case 'i': period_us = atol(optarg); break;
        case 't': seconds = atof(optarg); break;
        case 'a': phase = atof(optarg); break;
        case 'o': path = optarg; break;
        default:
            fprintf(stderr, "usage: rtpole [-p PRIO] [-c CPU] [-i PERIOD_US] [-t SECONDS] [-a PHASE] [-o LOG]\n");
            return 2;
        }
    }
    maxrec = (long)(seconds * LOG_HZ) + LOG_HZ;
    rec = calloc((size_t)maxrec, sizeof(*rec));
    if (!rec)
        return 1;
    pthread_attr_t a;
    pthread_attr_init(&a);
    pthread_attr_setinheritsched(&a, PTHREAD_EXPLICIT_SCHED);
    pthread_attr_setschedpolicy(&a, SCHED_FIFO);
    struct sched_param sp = {.sched_priority = prio};
    pthread_attr_setschedparam(&a, &sp);
    pthread_t t;
    int r = pthread_create(&t, &a, loop, NULL);
    if (r) {
        fprintf(stderr, "rtpole: priority %d: %s\n", prio, strerror(r));
        return 1;
    }
    pthread_join(t, NULL);
    printf("rtpole: longest without a wake-up %.4f s, from %.4f s; ", longest, longest_at);
    if (fell < 0)
        printf("the pole stayed up\n");
    else
        printf("the pole fell at %.2f s\n", fell);
    if (path) {
        FILE *f = fopen(path, "w");
        if (!f) {
            perror(path);
            return 1;
        }
        for (long i = 0; i < nrec; i++)
            fprintf(f, "%.4f %.4f %.4f %d\n", rec[i].t, rec[i].x, rec[i].th, rec[i].on);
        fclose(f);
    }
    return 0;
}
