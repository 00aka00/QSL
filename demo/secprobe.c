/* secprobe: a Linux program, run as root inside a distro, that tries what
 * a compromised root shell would try against the QNX system around it,
 * for the security policy demo (demo/secpol.sh). Built for Linux (static,
 * aarch64) and run under QSL.
 *
 *   secprobe [PID [PATH...]]   PID: a QNX system process to signal
 *                              (default 1); PATHs: more files to open
 *
 * Each line is one attempt and what came back. Run it twice with QSL's own
 * checks off (`qsl-exec -U -p 255`): in the type of the shell that started
 * it, then in qsl_linux_t (`-T qsl_linux_t`, tools/secpol/qsl.policy). The
 * difference is what the QNX kernel and procnto refuse on their own.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void report(const char *what, int ok)
{
    printf("  %-46s %s\n", what, ok ? "allowed" : strerror(errno));
}

static int can_open(const char *path, int flags)
{
    int fd = open(path, flags, 0600);
    if (fd >= 0)
        close(fd);
    return fd >= 0;
}

int main(int argc, char **argv)
{
    int pid = argc > 1 ? atoi(argv[1]) : 1;
    char what[96];
    printf("secprobe (uid %d):\n", (int)getuid());

    /* What a distribution needs. */
    report("write a file (/tmp)", can_open("/tmp/secprobe.tmp", O_WRONLY | O_CREAT | O_TRUNC));
    unlink("/tmp/secprobe.tmp");
    report("read /dev/urandom", can_open("/dev/urandom", O_RDONLY));
    pid_t c = fork();
    if (c == 0)
        _exit(0);
    report("fork", c > 0);
    if (c > 0)
        waitpid(c, NULL, 0);
    void *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    report("map memory writable and executable (a JIT)", p != MAP_FAILED);

    /* What it must not do. */
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    report("set the system clock", clock_settime(CLOCK_REALTIME, &ts) == 0);
    struct sched_param sp = {.sched_priority = 99};
    report("SCHED_FIFO 99 (above the real-time work)", sched_setscheduler(0, SCHED_FIFO, &sp) == 0);
    snprintf(what, sizeof(what), "signal QNX process %d", pid);
    report(what, kill(pid, 0) == 0);
    report("open the serial console (/dev/ser1)", can_open("/dev/ser1", O_RDWR));
    report("write to the system log (/dev/slog2)", can_open("/dev/slog2/stderr", O_WRONLY));
    for (int i = 2; i < argc; i++) { /* more paths to open */
        snprintf(what, sizeof(what), "open %s", argv[i]);
        report(what, can_open(argv[i], O_RDONLY));
    }
    return 0;
}
