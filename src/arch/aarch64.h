/* aarch64: Linux syscall numbers (asm-generic/unistd.h), struct stat layout,
 * and access to trapped registers. */
#ifndef LX_ARCH_AARCH64_H
#define LX_ARCH_AARCH64_H

#include <stdint.h>

/* svc #0 and the trap we replace it with: udf #0x4c58 ("LX"). */
#define LX_INSN_SVC0 0xd4000001u
#define LX_INSN_TRAP 0x00004c58u
#define LX_TRAP_LEN 4
/* udf #0x4c59: the thread trampoline executes it to load a complete guest
 * register set through the trap handler (thread.c). */
#define LX_INSN_RESUME 0x00004c59u
/* udf #0x4c5a: the fast path executes it to deliver signals that arrived
 * during a call; the call's caller is in x30 (fast_aarch64.S). */
#define LX_INSN_DELIVER 0x00004c5au
/* The guest's thread pointer accesses: mrs Xt, tpidr_el0 and msr
 * tpidr_el0, Xt (Xt in the low 5 bits). A site with no stub in range
 * becomes udf #(0x4d00 | msr << 5 | t), emulated by the trap handler. */
#define LX_INSN_MRS_TP 0xd53bd040u
#define LX_INSN_MSR_TP 0xd51bd040u
#define LX_INSN_TP_TRAP 0x00004d00u

/* Linux syscall numbers. -1 means "does not exist on this arch". */
#define LX_NR_setxattr 5
#define LX_NR_lsetxattr 6
#define LX_NR_fsetxattr 7
#define LX_NR_getxattr 8
#define LX_NR_lgetxattr 9
#define LX_NR_fgetxattr 10
#define LX_NR_listxattr 11
#define LX_NR_llistxattr 12
#define LX_NR_flistxattr 13
#define LX_NR_removexattr 14
#define LX_NR_lremovexattr 15
#define LX_NR_fremovexattr 16
#define LX_NR_getcwd 17
#define LX_NR_eventfd2 19
#define LX_NR_inotify_init1 26
#define LX_NR_inotify_add_watch 27
#define LX_NR_inotify_rm_watch 28
#define LX_NR_signalfd4 74
#define LX_NR_epoll_create1 20
#define LX_NR_epoll_ctl 21
#define LX_NR_epoll_pwait 22
#define LX_NR_dup 23
#define LX_NR_dup3 24
#define LX_NR_fcntl 25
#define LX_NR_ioctl 29
#define LX_NR_flock 32
#define LX_NR_mknodat 33
#define LX_NR_mkdirat 34
#define LX_NR_unlinkat 35
#define LX_NR_symlinkat 36
#define LX_NR_linkat 37
#define LX_NR_renameat 38
#define LX_NR_statfs 43
#define LX_NR_fstatfs 44
#define LX_NR_truncate 45
#define LX_NR_ftruncate 46
#define LX_NR_fallocate 47
#define LX_NR_faccessat 48
#define LX_NR_chdir 49
#define LX_NR_chroot 51
#define LX_NR_fchdir 50
#define LX_NR_fchmod 52
#define LX_NR_fchmodat 53
#define LX_NR_fchownat 54
#define LX_NR_fchown 55
#define LX_NR_openat 56
#define LX_NR_close 57
#define LX_NR_pipe2 59
#define LX_NR_getdents64 61
#define LX_NR_lseek 62
#define LX_NR_read 63
#define LX_NR_write 64
#define LX_NR_readv 65
#define LX_NR_writev 66
#define LX_NR_pread64 67
#define LX_NR_pwrite64 68
#define LX_NR_sendfile 71
#define LX_NR_pselect6 72
#define LX_NR_ppoll 73
#define LX_NR_readlinkat 78
#define LX_NR_newfstatat 79
#define LX_NR_fstat 80
#define LX_NR_sync 81
#define LX_NR_fsync 82
#define LX_NR_fdatasync 83
#define LX_NR_sync_file_range 84
#define LX_NR_timerfd_create 85
#define LX_NR_timerfd_settime 86
#define LX_NR_timerfd_gettime 87
#define LX_NR_utimensat 88
#define LX_NR_exit 93
#define LX_NR_exit_group 94
#define LX_NR_set_tid_address 96
#define LX_NR_futex 98
#define LX_NR_set_robust_list 99
#define LX_NR_nanosleep 101
#define LX_NR_getitimer 102
#define LX_NR_setitimer 103
#define LX_NR_timer_create 107
#define LX_NR_timer_gettime 108
#define LX_NR_timer_getoverrun 109
#define LX_NR_timer_settime 110
#define LX_NR_timer_delete 111
#define LX_NR_rt_sigqueueinfo 138
#define LX_NR_rt_tgsigqueueinfo 240
#define LX_NR_clock_settime 112
#define LX_NR_clock_gettime 113
#define LX_NR_clock_getres 114
#define LX_NR_clock_nanosleep 115
#define LX_NR_sched_setparam 118
#define LX_NR_sched_setscheduler 119
#define LX_NR_sched_getscheduler 120
#define LX_NR_sched_getparam 121
#define LX_NR_sched_setaffinity 122
#define LX_NR_sched_getaffinity 123
#define LX_NR_sched_get_priority_max 125
#define LX_NR_sched_get_priority_min 126
#define LX_NR_sched_rr_get_interval 127
#define LX_NR_setpriority 140
#define LX_NR_getpriority 141
#define LX_NR_sched_yield 124
#define LX_NR_kill 129
#define LX_NR_adjtimex 171
#define LX_NR_clock_adjtime 266
#define LX_NR_tkill 130
#define LX_NR_tgkill 131
#define LX_NR_sigaltstack 132
#define LX_NR_rt_sigsuspend 133
#define LX_NR_rt_sigtimedwait 137
#define LX_NR_rt_sigaction 134
#define LX_NR_rt_sigprocmask 135
#define LX_NR_rt_sigpending 136
#define LX_NR_rt_sigreturn 139
#define LX_NR_setregid 143
#define LX_NR_setgid 144
#define LX_NR_setreuid 145
#define LX_NR_setuid 146
#define LX_NR_setresuid 147
#define LX_NR_getresuid 148
#define LX_NR_setresgid 149
#define LX_NR_getresgid 150
#define LX_NR_setpgid 154
#define LX_NR_getpgid 155
#define LX_NR_getsid 156
#define LX_NR_setsid 157
#define LX_NR_getgroups 158
#define LX_NR_setgroups 159
#define LX_NR_uname 160
#define LX_NR_getrlimit 163
#define LX_NR_getrusage 165
#define LX_NR_umask 166
#define LX_NR_prctl 167
#define LX_NR_gettimeofday 169
#define LX_NR_getpid 172
#define LX_NR_getppid 173
#define LX_NR_getuid 174
#define LX_NR_geteuid 175
#define LX_NR_getgid 176
#define LX_NR_getegid 177
#define LX_NR_capget 90
#define LX_NR_capset 91
#define LX_NR_gettid 178
#define LX_NR_sysinfo 179
#define LX_NR_socket 198
#define LX_NR_socketpair 199
#define LX_NR_bind 200
#define LX_NR_listen 201
#define LX_NR_accept 202
#define LX_NR_connect 203
#define LX_NR_getsockname 204
#define LX_NR_getpeername 205
#define LX_NR_sendto 206
#define LX_NR_recvfrom 207
#define LX_NR_setsockopt 208
#define LX_NR_getsockopt 209
#define LX_NR_shutdown 210
#define LX_NR_sendmsg 211
#define LX_NR_recvmsg 212
#define LX_NR_brk 214
#define LX_NR_munmap 215
#define LX_NR_mremap 216
#define LX_NR_remap_file_pages 234
#define LX_NR_clone 220
#define LX_NR_execve 221
#define LX_NR_execveat 281
#define LX_NR_mmap 222
#define LX_NR_fadvise64 223
#define LX_NR_mprotect 226
#define LX_NR_msync 227
#define LX_NR_madvise 233
#define LX_NR_mlock 228
#define LX_NR_munlock 229
#define LX_NR_mlockall 230
#define LX_NR_munlockall 231
#define LX_NR_mlock2 284
#define LX_NR_personality 92
#define LX_NR_mq_open 180
#define LX_NR_mq_unlink 181
#define LX_NR_mq_timedsend 182
#define LX_NR_mq_timedreceive 183
#define LX_NR_mq_notify 184
#define LX_NR_mq_getsetattr 185
#define LX_NR_msgget 186
#define LX_NR_msgctl 187
#define LX_NR_msgrcv 188
#define LX_NR_msgsnd 189
#define LX_NR_semget 190
#define LX_NR_semctl 191
#define LX_NR_semtimedop 192
#define LX_NR_semop 193
#define LX_NR_shmget 194
#define LX_NR_shmctl 195
#define LX_NR_shmat 196
#define LX_NR_shmdt 197
#define LX_NR_mincore 232
#define LX_NR_mbind 235
#define LX_NR_get_mempolicy 236
#define LX_NR_set_mempolicy 237
#define LX_NR_accept4 242
#define LX_NR_recvmmsg 243
#define LX_NR_wait4 260
#define LX_NR_prlimit64 261
#define LX_NR_sendmmsg 269
#define LX_NR_renameat2 276
#define LX_NR_getrandom 278
#define LX_NR_memfd_create 279
#define LX_NR_membarrier 283
#define LX_NR_copy_file_range 285
#define LX_NR_preadv 69
#define LX_NR_pwritev 70
#define LX_NR_preadv2 286
#define LX_NR_pwritev2 287
#define LX_NR_statx 291
#define LX_NR_rseq 293
#define LX_NR_perf_event_open 241
#define LX_NR_fanotify_init 262
#define LX_NR_bpf 280
#define LX_NR_userfaultfd 282
#define LX_NR_io_uring_setup 425
#define LX_NR_pidfd_open 434
#define LX_NR_open_tree 428
#define LX_NR_fsopen 430
#define LX_NR_fspick 433
#define LX_NR_landlock_create_ruleset 444
#define LX_NR_memfd_secret 447
#define LX_NR_clone3 435
#define LX_NR_close_range 436
#define LX_NR_faccessat2 439
#define LX_NR_splice 76
#define LX_NR_tee 77
#define LX_NR_vmsplice 75
#define LX_NR_readahead 213
#define LX_NR_syncfs 267
#define LX_NR_fchmodat2 452
#define LX_NR_process_vm_readv 270
#define LX_NR_process_vm_writev 271
#define LX_NR_get_robust_list 100
#define LX_NR_waitid 95
#define LX_NR_setfsuid 151
#define LX_NR_setfsgid 152
#define LX_NR_epoll_pwait2 441
#define LX_NR_getcpu 168
#define LX_NR_times 153
#define LX_NR_sched_setattr 274
#define LX_NR_sched_getattr 275
#define LX_NR_ioprio_set 30
#define LX_NR_ioprio_get 31
#define LX_NR_setrlimit 164
#define LX_NR_pidfd_send_signal 424
#define LX_NR_pidfd_getfd 438
#define LX_NR_io_uring_enter 426
#define LX_NR_io_uring_register 427
#define LX_NR_io_setup 0
#define LX_NR_io_destroy 1
#define LX_NR_io_submit 2
#define LX_NR_io_cancel 3
#define LX_NR_io_getevents 4
#define LX_NR_io_pgetevents 292
#define LX_NR_fanotify_mark 263
#define LX_NR_name_to_handle_at 264
#define LX_NR_open_by_handle_at 265
#define LX_NR_seccomp 277
#define LX_NR_kcmp 272
#define LX_NR_openat2 437
#define LX_NR_landlock_add_rule 445
#define LX_NR_landlock_restrict_self 446
#define LX_NR_migrate_pages 238
#define LX_NR_move_pages 239
#define LX_NR_add_key 217
#define LX_NR_request_key 218
#define LX_NR_keyctl 219
#define LX_NR_pkey_alloc 289
#define LX_NR_pkey_free 290
#define LX_NR_pkey_mprotect 288
#define LX_NR_process_madvise 440
#define LX_NR_futex_waitv 449
#define LX_NR_cachestat 451
#define LX_NR_map_shadow_stack 453
#define LX_NR_futex_wake 454
#define LX_NR_futex_wait 455
#define LX_NR_futex_requeue 456
#define LX_NR_lsm_get_self_attr 459
#define LX_NR_lsm_set_self_attr 460
#define LX_NR_lsm_list_modules 461
#define LX_NR_quotactl 60
#define LX_NR_mount 40
#define LX_NR_umount2 39
#define LX_NR_pivot_root 41
#define LX_NR_move_mount 429
#define LX_NR_fsconfig 431
#define LX_NR_fsmount 432
#define LX_NR_mount_setattr 442
#define LX_NR_unshare 97
#define LX_NR_setns 268
#define LX_NR_ptrace 117
#define LX_NR_init_module 105
#define LX_NR_finit_module 273
#define LX_NR_delete_module 106
#define LX_NR_kexec_load 104
#define LX_NR_reboot 142
#define LX_NR_swapon 224
#define LX_NR_swapoff 225
#define LX_NR_acct 89
#define LX_NR_syslog 116
#define LX_NR_vhangup 58
#define LX_NR_sethostname 161
#define LX_NR_setdomainname 162
#define LX_NR_settimeofday 170
/* Legacy calls that aarch64 does not have. */
#define LX_NR_open (-1)
#define LX_NR_stat (-1)
#define LX_NR_lstat (-1)
#define LX_NR_access (-1)
#define LX_NR_pipe (-1)
#define LX_NR_dup2 (-1)
#define LX_NR_readlink (-1)
#define LX_NR_mkdir (-1)
#define LX_NR_unlink (-1)
#define LX_NR_rename (-1)
#define LX_NR_arch_prctl (-1)
#define LX_NR_fork (-1)
#define LX_NR_vfork (-1)
#define LX_NR_poll (-1)
#define LX_NR_eventfd (-1)
#define LX_NR_inotify_init (-1)
#define LX_NR_signalfd (-1)
#define LX_NR_epoll_wait (-1)
#define LX_NR_epoll_create (-1)
#define LX_NR_select (-1)
#define LX_NR_lchown (-1)
#define LX_NR_chown (-1)
#define LX_NR_chmod (-1)
#define LX_NR_symlink (-1)
#define LX_NR_link (-1)
#define LX_NR_alarm (-1)

/* clone(flags, stack, parent_tid, tls, child_tid) */
#define LX_CLONE_ARG_TLS 3
#define LX_CLONE_ARG_CTID 4

/* Linux open() flags that differ between architectures. */
#define LX_O_DIRECTORY 0040000
#define LX_O_NOFOLLOW 0100000
#define LX_O_DIRECT 0200000
#define LX_O_LARGEFILE 0400000

/* struct stat for asm-generic (aarch64), 128 bytes. */
struct lx_stat {
    uint64_t st_dev;
    uint64_t st_ino;
    uint32_t st_mode;
    uint32_t st_nlink;
    uint32_t st_uid;
    uint32_t st_gid;
    uint64_t st_rdev;
    uint64_t __pad1;
    int64_t st_size;
    int32_t st_blksize;
    int32_t __pad2;
    int64_t st_blocks;
    int64_t st_atime_sec;
    uint64_t st_atime_nsec;
    int64_t st_mtime_sec;
    uint64_t st_mtime_nsec;
    int64_t st_ctime_sec;
    uint64_t st_ctime_nsec;
    uint32_t __unused4;
    uint32_t __unused5;
};

/* Complete user-visible CPU state of a guest thread. */
struct lx_cpu {
    uint64_t x[31];
    uint64_t sp, pc, pstate;
    uint32_t fpsr, fpcr;
    __uint128_t v[32];
};

/* Register access inside the SIGILL handler, for the syscall path
 * (cpu_aarch64.c converts whole contexts).
 * QNX: ucontext_t.uc_mcontext.cpu is AARCH64_CPU_REGISTERS
 *      { gpr[32]; elr; pstate; } (<aarch64/context.h>). */
#if defined(__QNXNTO__) || defined(__QNX__)
#define LX_UC_ARG(uc, i) ((uc)->uc_mcontext.cpu.gpr[(i)])
#define LX_UC_NR(uc) ((uc)->uc_mcontext.cpu.gpr[8])
#define LX_UC_RET(uc) ((uc)->uc_mcontext.cpu.gpr[0])
#define LX_UC_PC(uc) ((uc)->uc_mcontext.cpu.elr)
#define LX_UC_SP(uc) ((uc)->uc_mcontext.cpu.gpr[31])
#else /* Linux aarch64, used only for host self-tests */
#define LX_UC_ARG(uc, i) ((uc)->uc_mcontext.regs[(i)])
#define LX_UC_NR(uc) ((uc)->uc_mcontext.regs[8])
#define LX_UC_RET(uc) ((uc)->uc_mcontext.regs[0])
#define LX_UC_PC(uc) ((uc)->uc_mcontext.pc)
#define LX_UC_SP(uc) ((uc)->uc_mcontext.sp)
#endif

#define LX_UC_GET_ARGS(uc, a)                  \
    do {                                       \
        for (int _i = 0; _i < 6; _i++)         \
            (a)[_i] = (long)LX_UC_ARG(uc, _i); \
    } while (0)

static inline int lx_is_trap(const void *pc) { return *(const uint32_t *)pc == LX_INSN_TRAP; }
static inline int lx_is_resume(const void *pc) { return *(const uint32_t *)pc == LX_INSN_RESUME; }
static inline int lx_is_deliver(const void *pc) { return *(const uint32_t *)pc == LX_INSN_DELIVER; }
void lx_cpu_deliver_resume(void *uc); /* cpu_aarch64.c */
/* Before a signal frame is built after a trap: if the next instruction is
 * an unconditional b (a stub's way back to the site), take it now, so
 * the frame shows the guest's own code. Taking it early changes nothing. */
void lx_cpu_skip_branch(void *uc);
static inline int lx_is_tp_trap(const void *pc) { return (*(const uint32_t *)pc & ~0x3fu) == LX_INSN_TP_TRAP; }

/* Emulate a guest thread pointer access whose site had no stub. */
#define lx_cpu_tp_trap(uc, tp)                                              \
    do {                                                                    \
        uint32_t _w = *(const uint32_t *)(uintptr_t)LX_UC_PC(uc), _t = _w & 31; \
        if (_w & 0x20)                                                      \
            (tp) = _t == 31 ? 0 : (uintptr_t)LX_UC_ARG(uc, _t);             \
        else if (_t != 31)                                                  \
            LX_UC_ARG(uc, _t) = (tp);                                       \
        LX_UC_PC(uc) += 4;                                                  \
    } while (0)

/* The host's thread pointer register (tpidr_el0); only ever read. */
static inline uintptr_t lx_tp_get(void)
{
    uintptr_t v;
    __asm__ volatile("mrs %0, tpidr_el0" : "=r"(v));
    return v;
}

#endif
