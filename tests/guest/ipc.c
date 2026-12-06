/* Guest test for System V IPC: shared memory (across fork, with
 * shm_nattch), semaphores (blocking, SEM_UNDO at exit, interrupted by a
 * signal, timed) and message queues (types, blocking, removal), and
 * /proc/sysvipc, as PostgreSQL and ipcs use them. */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/msg.h>
#include <sys/sem.h>
#include <sys/shm.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int failures;

static void check(int ok, const char *what)
{
    printf("%s: %s\n", what, ok ? "ok" : "FAIL");
    if (!ok)
        failures++;
}

union semun {
    int val;
    struct semid_ds *buf;
    unsigned short *array;
};

static int in_proc(const char *file, int id)
{
    FILE *f = fopen(file, "r");
    if (!f)
        return 0;
    char line[512];
    int found = 0;
    fgets(line, sizeof(line), f); /* the header */
    while (fgets(line, sizeof(line), f)) {
        int key, got;
        if (sscanf(line, "%d %d", &key, &got) == 2 && got == id)
            found = 1;
    }
    fclose(f);
    return found;
}

static void test_shm(void)
{
    int id = shmget(IPC_PRIVATE, 10000, IPC_CREAT | 0600);
    check(id >= 0, "ipc: shmget");
    if (id < 0)
        return;
    char *p = shmat(id, NULL, 0);
    check(p != (char *)-1, "ipc: shmat");
    if (p == (char *)-1)
        return;
    check(p[0] == 0 && p[9999] == 0, "ipc: a new segment is zeroed");
    struct shmid_ds ds;
    check(shmctl(id, IPC_STAT, &ds) == 0 && ds.shm_segsz == 10000 && ds.shm_nattch == 1 &&
              ds.shm_cpid == getpid() && (ds.shm_perm.mode & 0777) == 0600,
          "ipc: IPC_STAT");

    /* A child inherits the attachment, writes through it and attaches
     * again; the parent sees the writes and the counts. */
    int go[2], done[2];
    pipe(go);
    pipe(done);
    pid_t c = fork();
    if (c == 0) {
        strcpy(p, "from the child");
        char *q = shmat(id, NULL, SHM_RDONLY);
        write(done[1], "x", 1);
        char b;
        read(go[0], &b, 1);
        _exit(q != (char *)-1 && strcmp(q, "from the child") == 0 ? 0 : 1);
    }
    char b;
    read(done[0], &b, 1);
    shmctl(id, IPC_STAT, &ds);
    check(strcmp(p, "from the child") == 0, "ipc: shared across fork");
    check(ds.shm_nattch == 3, "ipc: shm_nattch counts the child's attachments");
    if (ds.shm_nattch != 3)
        printf("ipc: nattch %lu\n", (unsigned long)ds.shm_nattch);
    write(go[1], "x", 1);
    int st;
    waitpid(c, &st, 0);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 0, "ipc: SHM_RDONLY attach in the child");
    shmctl(id, IPC_STAT, &ds);
    check(ds.shm_nattch == 1, "ipc: exit detaches");
    check(in_proc("/proc/sysvipc/shm", id), "ipc: /proc/sysvipc/shm lists it");

    /* Removed while attached: it stays usable until the last detach. */
    check(shmctl(id, IPC_RMID, NULL) == 0, "ipc: IPC_RMID");
    check(shmctl(id, IPC_STAT, &ds) == 0 && (ds.shm_perm.mode & SHM_DEST), "ipc: marked SHM_DEST");
    p[1] = 'y';
    check(shmdt(p) == 0, "ipc: shmdt");
    check(shmctl(id, IPC_STAT, &ds) < 0 && errno == EINVAL, "ipc: gone after the last detach");
    check(shmdt(p) < 0 && errno == EINVAL, "ipc: shmdt of no segment");

    /* Keys and errors. */
    key_t key = ftok("/", 'q');
    int k1 = shmget(key, 4096, IPC_CREAT | 0644);
    check(k1 >= 0 && shmget(key, 4096, 0) == k1, "ipc: a key finds its segment");
    check(shmget(key, 4096, IPC_CREAT | IPC_EXCL | 0644) < 0 && errno == EEXIST, "ipc: IPC_EXCL");
    check(shmget(key, 8192, 0) < 0 && errno == EINVAL, "ipc: bigger than the segment");
    shmctl(k1, IPC_RMID, NULL);
    check(shmget(key, 4096, 0) < 0 && errno == ENOENT, "ipc: removed key");
    check(shmget(IPC_PRIVATE, 0, IPC_CREAT | 0600) < 0 && errno == EINVAL, "ipc: size 0");
}

static void on_alarm(int s) { (void)s; }

static void test_sem(void)
{
    int id = semget(IPC_PRIVATE, 3, IPC_CREAT | 0600);
    check(id >= 0, "ipc: semget");
    if (id < 0)
        return;
    unsigned short init[3] = {1, 0, 5};
    union semun u = {.array = init};
    check(semctl(id, 0, SETALL, u) == 0, "ipc: SETALL");
    check(semctl(id, 2, GETVAL) == 5 && semctl(id, 0, GETPID) == getpid(), "ipc: GETVAL, GETPID");

    struct sembuf take = {0, -1, 0}, give = {0, 1, 0};
    check(semop(id, &take, 1) == 0 && semctl(id, 0, GETVAL) == 0, "ipc: semop takes");
    struct sembuf nb = {0, -1, IPC_NOWAIT};
    check(semop(id, &nb, 1) < 0 && errno == EAGAIN, "ipc: IPC_NOWAIT");

    /* A child blocks on the semaphore; GETNCNT sees it; a give wakes it. */
    pid_t c = fork();
    if (c == 0)
        _exit(semop(id, &take, 1) == 0 ? 0 : 1);
    int n = 0;
    for (int i = 0; i < 200 && (n = semctl(id, 0, GETNCNT)) != 1; i++)
        usleep(10000);
    check(n == 1, "ipc: GETNCNT counts a waiter");
    semop(id, &give, 1);
    int st;
    waitpid(c, &st, 0);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 0, "ipc: a waiter in another process is woken");

    /* Several operations at once: all or none. */
    struct sembuf two[2] = {{2, -5, 0}, {1, -1, IPC_NOWAIT}};
    check(semop(id, two, 2) < 0 && errno == EAGAIN && semctl(id, 2, GETVAL) == 5, "ipc: all or nothing");

    /* SEM_UNDO: the child's take is given back when it exits. */
    c = fork();
    if (c == 0) {
        struct sembuf t = {2, -2, SEM_UNDO};
        _exit(semop(id, &t, 1) == 0 && semctl(id, 2, GETVAL) == 3 ? 0 : 1);
    }
    waitpid(c, &st, 0);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 0 && semctl(id, 2, GETVAL) == 5, "ipc: SEM_UNDO at exit");

    /* Interrupted by a signal: EINTR, even with SA_RESTART. */
    struct sigaction sa = {.sa_handler = on_alarm, .sa_flags = SA_RESTART};
    sigaction(SIGALRM, &sa, NULL);
    alarm(1);
    int r = semop(id, &take, 1);
    check(r < 0 && errno == EINTR, "ipc: semop interrupted: EINTR");

    struct timespec ts = {0, 100 * 1000 * 1000};
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    r = semtimedop(id, &take, 1, &ts);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    long ms = (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;
    check(r < 0 && errno == EAGAIN && ms >= 90, "ipc: semtimedop times out");

    /* Two SEM_UNDO operations of one call on one semaphore: the first
     * brings this process's adjustment back to zero, the second needs it
     * again. */
    struct sembuf up_undo = {1, 1, SEM_UNDO};
    struct sembuf pair[2] = {{1, -1, SEM_UNDO}, {1, 1, SEM_UNDO}};
    int before = semctl(id, 1, GETVAL);
    int u1 = semop(id, &up_undo, 1);
    int u2 = semop(id, pair, 2);
    check(u1 == 0 && u2 == 0 && semctl(id, 1, GETVAL) == before + 1,
          "ipc: SEM_UNDO twice on one semaphore in one call");
    struct sembuf down_undo = {1, -1, SEM_UNDO};
    semop(id, &down_undo, 1);

    /* Removal wakes waiters with EIDRM. */
    c = fork();
    if (c == 0)
        _exit(semop(id, &take, 1) < 0 && errno == EIDRM ? 0 : 1);
    for (int i = 0; i < 200 && semctl(id, 0, GETNCNT) != 1; i++)
        usleep(10000);
    check(semctl(id, 0, IPC_RMID) == 0, "ipc: semctl IPC_RMID");
    waitpid(c, &st, 0);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 0, "ipc: removal wakes a waiter with EIDRM");
    check(semctl(id, 0, GETVAL) < 0 && errno == EINVAL, "ipc: removed set");
}

struct msg {
    long type;
    char text[64];
};

static void test_msg(void)
{
    int id = msgget(IPC_PRIVATE, IPC_CREAT | 0600);
    check(id >= 0, "ipc: msgget");
    if (id < 0)
        return;
    struct msg m = {2, "two"};
    msgsnd(id, &m, 4, 0);
    m = (struct msg){1, "one"};
    msgsnd(id, &m, 4, 0);
    m = (struct msg){3, "three"};
    msgsnd(id, &m, 6, 0);
    struct msqid_ds ds;
    check(msgctl(id, IPC_STAT, &ds) == 0 && ds.msg_qnum == 3 && ds.msg_cbytes == 14 &&
              ds.msg_lspid == getpid(),
          "ipc: msgsnd, IPC_STAT");
    struct msg r;
    check(msgrcv(id, &r, sizeof(r.text), 1, 0) == 4 && r.type == 1 && strcmp(r.text, "one") == 0,
          "ipc: msgrcv by type");
    check(msgrcv(id, &r, sizeof(r.text), -3, 0) == 4 && r.type == 2, "ipc: msgrcv lowest type");
    check(msgrcv(id, &r, 2, 0, 0) < 0 && errno == E2BIG, "ipc: E2BIG");
    check(msgrcv(id, &r, 2, 0, MSG_NOERROR) == 2 && r.type == 3, "ipc: MSG_NOERROR truncates");
    check(msgrcv(id, &r, sizeof(r.text), 0, IPC_NOWAIT) < 0 && errno == ENOMSG, "ipc: ENOMSG");

    /* A receiver in another process waits for its message. */
    pid_t c = fork();
    if (c == 0) {
        struct msg x;
        ssize_t n = msgrcv(id, &x, sizeof(x.text), 7, 0);
        _exit(n == 5 && strcmp(x.text, "late") == 0 ? 0 : 1);
    }
    usleep(50000);
    m = (struct msg){7, "late"};
    msgsnd(id, &m, 5, 0);
    int st;
    waitpid(c, &st, 0);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 0, "ipc: a blocked msgrcv gets its message");

    /* A full queue blocks the sender (or EAGAIN). */
    static struct {
        long type;
        char text[8192];
    } big = {1, {0}};
    int sent = 0;
    while (msgsnd(id, &big, sizeof(big.text), IPC_NOWAIT) == 0)
        sent++;
    check(sent == 2 && errno == EAGAIN, "ipc: msg_qbytes bounds the queue");
    check(in_proc("/proc/sysvipc/msg", id), "ipc: /proc/sysvipc/msg lists it");
    check(msgctl(id, IPC_RMID, NULL) == 0 && msgsnd(id, &m, 5, 0) < 0 && errno == EINVAL,
          "ipc: msgctl IPC_RMID");
}

int main(void)
{
    test_shm();
    test_sem();
    test_msg();
    printf("ipc: %s\n", failures ? "FAILED" : "all ok");
    return failures ? 1 : 0;
}
