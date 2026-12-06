/* x86_64: Linux syscall numbers (arch/x86/entry/syscalls/syscall_64.tbl),
 * struct stat layout, and access to trapped registers. */
#ifndef LX_ARCH_X86_64_H
#define LX_ARCH_X86_64_H

#include <stdint.h>

/* syscall (0f 05) is replaced with ud2 (0f 0b): same length. Finding the
 * sites needs a disassembler; see patch.c. */
#define LX_TRAP_LEN 2

/* clone(flags, stack, parent_tid, child_tid, tls) */
#define LX_CLONE_ARG_TLS 4
#define LX_CLONE_ARG_CTID 3

/* General registers only: trapping is not implemented on x86_64 (cpu_x86_64.c). */
struct lx_cpu {
    uint64_t gpr[16];
    uint64_t rip, rflags;
};

#define LX_NR_read 0
#define LX_NR_write 1
#define LX_NR_open 2
#define LX_NR_close 3
#define LX_NR_stat 4
#define LX_NR_fstat 5
#define LX_NR_lstat 6
#define LX_NR_poll 7
#define LX_NR_lseek 8
#define LX_NR_mmap 9
#define LX_NR_mprotect 10
#define LX_NR_munmap 11
#define LX_NR_brk 12
#define LX_NR_rt_sigaction 13
#define LX_NR_rt_sigprocmask 14
#define LX_NR_rt_sigreturn 15
#define LX_NR_ioctl 16
#define LX_NR_pread64 17
#define LX_NR_pwrite64 18
#define LX_NR_readv 19
#define LX_NR_writev 20
#define LX_NR_access 21
#define LX_NR_pipe 22
#define LX_NR_select 23
#define LX_NR_sched_yield 24
#define LX_NR_mremap 25
#define LX_NR_remap_file_pages 216
#define LX_NR_msync 26
#define LX_NR_madvise 28
#define LX_NR_mlock 149
#define LX_NR_munlock 150
#define LX_NR_mlockall 151
#define LX_NR_munlockall 152
#define LX_NR_mlock2 325
#define LX_NR_personality 135
#define LX_NR_mq_open 240
#define LX_NR_mq_unlink 241
#define LX_NR_mq_timedsend 242
#define LX_NR_mq_timedreceive 243
#define LX_NR_mq_notify 244
#define LX_NR_mq_getsetattr 245
#define LX_NR_shmget 29
#define LX_NR_shmat 30
#define LX_NR_shmctl 31
#define LX_NR_semget 64
#define LX_NR_semop 65
#define LX_NR_semctl 66
#define LX_NR_shmdt 67
#define LX_NR_msgget 68
#define LX_NR_msgsnd 69
#define LX_NR_msgrcv 70
#define LX_NR_msgctl 71
#define LX_NR_semtimedop 220
#define LX_NR_mincore 27
#define LX_NR_dup 32
#define LX_NR_dup2 33
#define LX_NR_nanosleep 35
#define LX_NR_getitimer 36
#define LX_NR_alarm 37
#define LX_NR_setitimer 38
#define LX_NR_getpid 39
#define LX_NR_sendfile 40
#define LX_NR_socket 41
#define LX_NR_connect 42
#define LX_NR_accept 43
#define LX_NR_sendto 44
#define LX_NR_recvfrom 45
#define LX_NR_sendmsg 46
#define LX_NR_recvmsg 47
#define LX_NR_shutdown 48
#define LX_NR_bind 49
#define LX_NR_listen 50
#define LX_NR_getsockname 51
#define LX_NR_getpeername 52
#define LX_NR_socketpair 53
#define LX_NR_setsockopt 54
#define LX_NR_getsockopt 55
#define LX_NR_clone 56
#define LX_NR_fork 57
#define LX_NR_vfork 58
#define LX_NR_execve 59
#define LX_NR_execveat 322
#define LX_NR_exit 60
#define LX_NR_wait4 61
#define LX_NR_kill 62
#define LX_NR_uname 63
#define LX_NR_fcntl 72
#define LX_NR_flock 73
#define LX_NR_fsync 74
#define LX_NR_fdatasync 75
#define LX_NR_truncate 76
#define LX_NR_ftruncate 77
#define LX_NR_getcwd 79
#define LX_NR_chdir 80
#define LX_NR_chroot 161
#define LX_NR_fchdir 81
#define LX_NR_rename 82
#define LX_NR_mkdir 83
#define LX_NR_link 86
#define LX_NR_unlink 87
#define LX_NR_symlink 88
#define LX_NR_readlink 89
#define LX_NR_chmod 90
#define LX_NR_fchmod 91
#define LX_NR_chown 92
#define LX_NR_fchown 93
#define LX_NR_lchown 94
#define LX_NR_umask 95
#define LX_NR_gettimeofday 96
#define LX_NR_getrlimit 97
#define LX_NR_getrusage 98
#define LX_NR_sysinfo 99
#define LX_NR_getuid 102
#define LX_NR_getgid 104
#define LX_NR_setuid 105
#define LX_NR_setgid 106
#define LX_NR_geteuid 107
#define LX_NR_getegid 108
#define LX_NR_capget 125
#define LX_NR_capset 126
#define LX_NR_setpgid 109
#define LX_NR_getppid 110
#define LX_NR_setsid 112
#define LX_NR_setreuid 113
#define LX_NR_setregid 114
#define LX_NR_getgroups 115
#define LX_NR_setgroups 116
#define LX_NR_setresuid 117
#define LX_NR_getresuid 118
#define LX_NR_setresgid 119
#define LX_NR_getresgid 120
#define LX_NR_getpgid 121
#define LX_NR_getsid 124
#define LX_NR_rt_sigpending 127
#define LX_NR_rt_sigsuspend 130
#define LX_NR_rt_sigtimedwait 128
#define LX_NR_sigaltstack 131
#define LX_NR_statfs 137
#define LX_NR_fstatfs 138
#define LX_NR_prctl 157
#define LX_NR_arch_prctl 158
#define LX_NR_sync 162
#define LX_NR_gettid 186
#define LX_NR_setxattr 188
#define LX_NR_lsetxattr 189
#define LX_NR_fsetxattr 190
#define LX_NR_getxattr 191
#define LX_NR_lgetxattr 192
#define LX_NR_fgetxattr 193
#define LX_NR_listxattr 194
#define LX_NR_llistxattr 195
#define LX_NR_flistxattr 196
#define LX_NR_removexattr 197
#define LX_NR_lremovexattr 198
#define LX_NR_fremovexattr 199
#define LX_NR_tkill 200
#define LX_NR_futex 202
#define LX_NR_sched_getaffinity 204
#define LX_NR_sched_setaffinity 203
#define LX_NR_sched_setparam 142
#define LX_NR_sched_getparam 143
#define LX_NR_sched_setscheduler 144
#define LX_NR_sched_getscheduler 145
#define LX_NR_sched_get_priority_max 146
#define LX_NR_sched_get_priority_min 147
#define LX_NR_sched_rr_get_interval 148
#define LX_NR_getpriority 140
#define LX_NR_setpriority 141
#define LX_NR_epoll_create 213
#define LX_NR_getdents64 217
#define LX_NR_set_tid_address 218
#define LX_NR_fadvise64 221
#define LX_NR_timer_create 222
#define LX_NR_timer_settime 223
#define LX_NR_timer_gettime 224
#define LX_NR_timer_getoverrun 225
#define LX_NR_timer_delete 226
#define LX_NR_rt_sigqueueinfo 129
#define LX_NR_rt_tgsigqueueinfo 297
#define LX_NR_clock_settime 227
#define LX_NR_clock_gettime 228
#define LX_NR_clock_getres 229
#define LX_NR_clock_nanosleep 230
#define LX_NR_exit_group 231
#define LX_NR_adjtimex 159
#define LX_NR_clock_adjtime 305
#define LX_NR_epoll_wait 232
#define LX_NR_epoll_ctl 233
#define LX_NR_tgkill 234
#define LX_NR_openat 257
#define LX_NR_mkdirat 258
#define LX_NR_mknodat 259
#define LX_NR_fchownat 260
#define LX_NR_newfstatat 262
#define LX_NR_unlinkat 263
#define LX_NR_renameat 264
#define LX_NR_linkat 265
#define LX_NR_symlinkat 266
#define LX_NR_readlinkat 267
#define LX_NR_fchmodat 268
#define LX_NR_faccessat 269
#define LX_NR_pselect6 270
#define LX_NR_ppoll 271
#define LX_NR_set_robust_list 273
#define LX_NR_sync_file_range 277
#define LX_NR_utimensat 280
#define LX_NR_epoll_pwait 281
#define LX_NR_timerfd_create 283
#define LX_NR_eventfd 284
#define LX_NR_inotify_init 253
#define LX_NR_inotify_add_watch 254
#define LX_NR_inotify_rm_watch 255
#define LX_NR_signalfd 282
#define LX_NR_fallocate 285
#define LX_NR_timerfd_settime 286
#define LX_NR_timerfd_gettime 287
#define LX_NR_accept4 288
#define LX_NR_eventfd2 290
#define LX_NR_inotify_init1 294
#define LX_NR_signalfd4 289
#define LX_NR_epoll_create1 291
#define LX_NR_dup3 292
#define LX_NR_pipe2 293
#define LX_NR_recvmmsg 299
#define LX_NR_prlimit64 302
#define LX_NR_sendmmsg 307
#define LX_NR_renameat2 316
#define LX_NR_getrandom 318
#define LX_NR_memfd_create 319
#define LX_NR_mbind 237
#define LX_NR_set_mempolicy 238
#define LX_NR_get_mempolicy 239
#define LX_NR_membarrier 324
#define LX_NR_copy_file_range 326
#define LX_NR_preadv 295
#define LX_NR_pwritev 296
#define LX_NR_preadv2 327
#define LX_NR_pwritev2 328
#define LX_NR_statx 332
#define LX_NR_rseq 334
#define LX_NR_perf_event_open 298
#define LX_NR_fanotify_init 300
#define LX_NR_bpf 321
#define LX_NR_userfaultfd 323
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
#define LX_NR_splice 275
#define LX_NR_tee 276
#define LX_NR_vmsplice 278
#define LX_NR_readahead 187
#define LX_NR_syncfs 306
#define LX_NR_fchmodat2 452
#define LX_NR_process_vm_readv 310
#define LX_NR_process_vm_writev 311
#define LX_NR_get_robust_list 274
#define LX_NR_waitid 247
#define LX_NR_setfsuid 122
#define LX_NR_setfsgid 123
#define LX_NR_epoll_pwait2 441
#define LX_NR_getcpu 309
#define LX_NR_times 100
#define LX_NR_sched_setattr 314
#define LX_NR_sched_getattr 315
#define LX_NR_ioprio_set 251
#define LX_NR_ioprio_get 252
#define LX_NR_setrlimit 160
#define LX_NR_pidfd_send_signal 424
#define LX_NR_pidfd_getfd 438
#define LX_NR_io_uring_enter 426
#define LX_NR_io_uring_register 427
#define LX_NR_io_setup 206
#define LX_NR_io_destroy 207
#define LX_NR_io_submit 209
#define LX_NR_io_cancel 210
#define LX_NR_io_getevents 208
#define LX_NR_io_pgetevents 333
#define LX_NR_fanotify_mark 301
#define LX_NR_name_to_handle_at 303
#define LX_NR_open_by_handle_at 304
#define LX_NR_seccomp 317
#define LX_NR_kcmp 312
#define LX_NR_openat2 437
#define LX_NR_landlock_add_rule 445
#define LX_NR_landlock_restrict_self 446
#define LX_NR_migrate_pages 256
#define LX_NR_move_pages 279
#define LX_NR_add_key 248
#define LX_NR_request_key 249
#define LX_NR_keyctl 250
#define LX_NR_pkey_alloc 330
#define LX_NR_pkey_free 331
#define LX_NR_pkey_mprotect 329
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
#define LX_NR_quotactl 179
#define LX_NR_mount 165
#define LX_NR_umount2 166
#define LX_NR_pivot_root 155
#define LX_NR_move_mount 429
#define LX_NR_fsconfig 431
#define LX_NR_fsmount 432
#define LX_NR_mount_setattr 442
#define LX_NR_unshare 272
#define LX_NR_setns 308
#define LX_NR_ptrace 101
#define LX_NR_init_module 175
#define LX_NR_finit_module 313
#define LX_NR_delete_module 176
#define LX_NR_kexec_load 246
#define LX_NR_reboot 169
#define LX_NR_swapon 167
#define LX_NR_swapoff 168
#define LX_NR_acct 163
#define LX_NR_syslog 103
#define LX_NR_vhangup 153
#define LX_NR_sethostname 170
#define LX_NR_setdomainname 171
#define LX_NR_settimeofday 164

#define LX_O_DIRECTORY 0200000
#define LX_O_NOFOLLOW 0400000
#define LX_O_DIRECT 0040000
#define LX_O_LARGEFILE 0100000

/* struct stat for x86_64, 144 bytes. */
struct lx_stat {
    uint64_t st_dev;
    uint64_t st_ino;
    uint64_t st_nlink;
    uint32_t st_mode;
    uint32_t st_uid;
    uint32_t st_gid;
    int32_t __pad0;
    uint64_t st_rdev;
    int64_t st_size;
    int64_t st_blksize;
    int64_t st_blocks;
    int64_t st_atime_sec;
    uint64_t st_atime_nsec;
    int64_t st_mtime_sec;
    uint64_t st_mtime_nsec;
    int64_t st_ctime_sec;
    uint64_t st_ctime_nsec;
    int64_t __unused[3];
};

/* Register access inside the SIGILL handler.
 * QNX: ucontext_t.uc_mcontext.cpu is X86_64_CPU_REGISTERS (<x86_64/context.h>).
 * The field names below are unverified, as x86_64 trapping is not implemented. */
#if defined(__QNXNTO__) || defined(__QNX__)
#define LX_UC_NR(uc) ((uc)->uc_mcontext.cpu.rax)
#define LX_UC_RET(uc) ((uc)->uc_mcontext.cpu.rax)
#define LX_UC_PC(uc) ((uc)->uc_mcontext.cpu.rip)
#define LX_UC_A0(uc) ((uc)->uc_mcontext.cpu.rdi)
#define LX_UC_A1(uc) ((uc)->uc_mcontext.cpu.rsi)
#define LX_UC_A2(uc) ((uc)->uc_mcontext.cpu.rdx)
#define LX_UC_A3(uc) ((uc)->uc_mcontext.cpu.r10)
#define LX_UC_A4(uc) ((uc)->uc_mcontext.cpu.r8)
#define LX_UC_A5(uc) ((uc)->uc_mcontext.cpu.r9)
#define LX_UC_SP(uc) ((uc)->uc_mcontext.cpu.rsp)
#else
#define LX_UC_NR(uc) ((uc)->uc_mcontext.gregs[REG_RAX])
#define LX_UC_RET(uc) ((uc)->uc_mcontext.gregs[REG_RAX])
#define LX_UC_PC(uc) ((uc)->uc_mcontext.gregs[REG_RIP])
#define LX_UC_A0(uc) ((uc)->uc_mcontext.gregs[REG_RDI])
#define LX_UC_A1(uc) ((uc)->uc_mcontext.gregs[REG_RSI])
#define LX_UC_A2(uc) ((uc)->uc_mcontext.gregs[REG_RDX])
#define LX_UC_A3(uc) ((uc)->uc_mcontext.gregs[REG_R10])
#define LX_UC_A4(uc) ((uc)->uc_mcontext.gregs[REG_R8])
#define LX_UC_A5(uc) ((uc)->uc_mcontext.gregs[REG_R9])
#define LX_UC_SP(uc) ((uc)->uc_mcontext.gregs[REG_RSP])
#endif

#define LX_UC_GET_ARGS(uc, a)                                        \
    do {                                                             \
        (a)[0] = (long)LX_UC_A0(uc); (a)[1] = (long)LX_UC_A1(uc);    \
        (a)[2] = (long)LX_UC_A2(uc); (a)[3] = (long)LX_UC_A3(uc);    \
        (a)[4] = (long)LX_UC_A4(uc); (a)[5] = (long)LX_UC_A5(uc);    \
    } while (0)

static inline int lx_is_trap(const void *pc) /* ud2 */
{
    const unsigned char *p = pc;
    return p[0] == 0x0f && p[1] == 0x0b;
}
static inline int lx_is_resume(const void *pc) { (void)pc; return 0; }
static inline int lx_is_deliver(const void *pc) { (void)pc; return 0; }
#define lx_cpu_deliver_resume(uc) ((void)(uc))
#define lx_cpu_skip_branch(uc) ((void)(uc))
static inline int lx_is_tp_trap(const void *pc) { (void)pc; return 0; }
#define lx_cpu_tp_trap(uc, tp) ((void)(uc), (void)(tp))

/* The guest thread pointer (%fs base) is not handled on x86_64. */
static inline uintptr_t lx_tp_get(void) { return 0; }

#endif
