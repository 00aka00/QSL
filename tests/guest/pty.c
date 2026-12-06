/* Guest test for pseudo-terminals: the posix_openpt/grantpt/unlockpt/
 * ptsname sequence (Linux /dev/ptmx and /dev/pts/N), data in both
 * directions, and a child with the slave as its controlling terminal. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

int main(void)
{
    int m = posix_openpt(O_RDWR | O_NOCTTY);
    if (m < 0 || grantpt(m) < 0 || unlockpt(m) < 0) {
        perror("pty: master");
        return 1;
    }
    const char *name = ptsname(m);
    printf("pty: slave %s\n", name ? name : "(none)");
    if (!name || strncmp(name, "/dev/pts/", 9) != 0)
        return 1;

    /* The same question as musl puts it: the request as an int, whose sign
     * fills the upper half of the register. */
    unsigned n = ~0u;
    if (syscall(SYS_ioctl, m, (long)(int)TIOCGPTN, &n) != 0 || n != (unsigned)atoi(name + 9))
        return 1;

    pid_t pid = fork();
    if (pid == 0) {
        setsid();
        int s = open(name, O_RDWR); /* becomes the controlling terminal */
        if (s < 0)
            _exit(2);
        struct termios t;
        tcgetattr(s, &t);
        t.c_lflag &= ~(tcflag_t)ECHO;
        tcsetattr(s, TCSANOW, &t);
        dprintf(s, "R"); /* echo is off: the parent may write now */
        char buf[16] = {0};
        ssize_t n = read(s, buf, sizeof(buf) - 1); /* canonical: one line */
        dprintf(s, "child got %zd:%s", n, buf);
        _exit(isatty(s) ? 0 : 3);
    }
    char c = 0;
    while (c != 'R' && read(m, &c, 1) == 1)
        ;
    if (write(m, "ping\n", 5) != 5)
        return 1;
    char out[64] = {0};
    size_t got = 0;
    while (got < sizeof(out) - 1) {
        ssize_t n = read(m, out + got, sizeof(out) - 1 - got);
        if (n <= 0 || strchr(out, '\n'))
            break;
        got += (size_t)n;
    }
    int st;
    waitpid(pid, &st, 0);
    printf("pty: %s", out);
    int ok = WIFEXITED(st) && WEXITSTATUS(st) == 0 && strstr(out, "child got 5:ping");
    printf("pty: %s\n", ok ? "all ok" : "FAILED");
    return ok ? 0 : 1;
}
