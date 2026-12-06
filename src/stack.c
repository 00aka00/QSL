/* Builds the initial stack a Linux program expects at its entry point:
 *
 *   sp ->  argc
 *          argv[0..argc-1], NULL
 *          envp[...], NULL
 *          auxv pairs ..., AT_NULL
 *          (padding, then the strings and AT_RANDOM bytes near the top)
 */
#include "lx_sys.h"
#include "lx_elf.h"

#include <fcntl.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#if defined(__QNX__)
#include <sys/syspage.h>
#elif defined(__linux__)
#include <sys/auxv.h>
#endif

/* AT_HWCAP: what the CPU can do, as Linux tells programs. OpenSSL, glibc
 * and most libraries with hand-written code choose it at run time from
 * these bits; with none set they fall back to plain C, several times slower
 * for hashing and encryption. Only what QSL carries across system calls
 * and signals is offered: FP/SIMD and what needs no state of its own, so
 * no SVE, and no HWCAP_CPUID (QNX does not emulate the ID registers). */
uintptr_t lx_hwcap(void)
{
#if defined(__aarch64__)
    enum {
        FP = 1 << 0, ASIMD = 1 << 1, AES = 1 << 3, PMULL = 1 << 4, SHA1 = 1 << 5, SHA2 = 1 << 6,
        CRC32 = 1 << 7, ATOMICS = 1 << 8, CPUID = 1 << 11, SHA3 = 1 << 17, SHA512 = 1 << 21,
        BELOW_SVE = (1 << 22) - 1,
    };
#if defined(__QNX__)
    /* What every CPU has: QNX's startup code records each one's features. */
    uint64_t f = ~(uint64_t)0;
    for (unsigned i = 0; i < _syspage_ptr->num_cpu; i++)
        f &= SYSPAGE_ARRAY_IDX(cpuinfo, i)->flags;
    uintptr_t c = 0;
    if (f & AARCH64_CPU_FLAG_SIMD) c |= FP | ASIMD;
    if (f & AARCH64_CPU_FLAG_AES) c |= AES;
    if (f & AARCH64_CPU_FLAG_PMULL) c |= PMULL;
    if (f & AARCH64_CPU_FLAG_SHA1) c |= SHA1;
    if (f & AARCH64_CPU_FLAG_SHA256) c |= SHA2;
    if (f & AARCH64_CPU_FLAG_SHA512) c |= SHA512;
    if (f & AARCH64_CPU_FLAG_SHA3) c |= SHA3;
    if (f & AARCH64_CPU_FLAG_LSE) c |= ATOMICS | CRC32; /* ARMv8.1, where CRC32 is no longer optional */
    return c;
#else
    return getauxval(AT_HWCAP) & BELOW_SVE & ~(uintptr_t)CPUID;
#endif
#else
    return 0;
#endif
}

#define LX_STACK_SIZE (8u << 20)
#define LX_STACK_GUARD (1u << 20)

static void fill_random(unsigned char *buf, size_t n)
{
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd >= 0) {
        ssize_t r = read(fd, buf, n);
        close(fd);
        if (r == (ssize_t)n)
            return;
    }
    /* Weak fallback: still better than all zeroes for stack canaries. */
    uintptr_t seed = (uintptr_t)buf ^ (uintptr_t)getpid() ^ (uintptr_t)&fd;
    for (size_t i = 0; i < n; i++) {
        seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
        buf[i] = (unsigned char)(seed >> 56);
    }
}

/* Copy a string just below *sp and return its new address. */
static char *push_str(char **sp, const char *s)
{
    size_t n = strlen(s) + 1;
    *sp -= n;
    memcpy(*sp, s, n);
    return *sp;
}

uintptr_t lx_build_stack(int argc, char **argv, char **envp,
                         const struct lx_image *exe,
                         const struct lx_image *interp,
                         const char *execfn)
{
    /* Below the stack, an inaccessible guard (Linux keeps a 1 MiB gap), so
     * that runaway recursion faults instead of writing over whatever
     * mapping lies below. */
    char *guard = mmap(NULL, LX_STACK_GUARD + LX_STACK_SIZE, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (guard == MAP_FAILED)
        lx_die("cannot allocate the guest stack");
    char *base = guard + LX_STACK_GUARD;
    if (lx_lazy_adopt(base, LX_STACK_SIZE, PROT_READ | PROT_WRITE) < 0)
        lx_die("cannot allocate the guest stack");
    lx_proc.stack_lo = (uintptr_t)base;
    lx_proc.stack_hi = (uintptr_t)base + LX_STACK_SIZE;
    char *top = base + LX_STACK_SIZE;
    char *sp = top;

    int envc = 0;
    while (envp && envp[envc])
        envc++;

    /* The top is written here, before faults are handled: the strings, the
     * pointers to them, and some room to start with. */
    size_t need = 65536 + 2 * strlen(execfn) + ((size_t)argc + (size_t)envc) * sizeof(char *);
    for (int i = 0; i < argc; i++)
        need += strlen(argv[i]) + 1;
    for (int i = 0; i < envc; i++)
        need += strlen(envp[i]) + 1;
    lx_lazy_ready(need < LX_STACK_SIZE ? top - need : base, need < LX_STACK_SIZE ? need : LX_STACK_SIZE);

    /* Strings go at the very top. */
    char *execfn_p = push_str(&sp, execfn);
    char *platform_p = push_str(&sp, LX_ARCH_NAME);
    char *argv_p[argc + 1];
    char *envp_p[envc + 1];
    for (int i = argc - 1; i >= 0; i--)
        argv_p[i] = push_str(&sp, argv[i]);
    for (int i = envc - 1; i >= 0; i--)
        envp_p[i] = push_str(&sp, envp[i]);
    sp -= 16;
    unsigned char *random_p = (unsigned char *)sp;
    fill_random(random_p, 16);

    uintptr_t auxv[][2] = {
        {LX_AT_PHDR, exe->phdr},
        {LX_AT_PHENT, exe->phent},
        {LX_AT_PHNUM, exe->phnum},
        {LX_AT_PAGESZ, (uintptr_t)lx_pagesize()},
        {LX_AT_BASE, interp ? interp->bias : 0},
        {LX_AT_FLAGS, 0},
        {LX_AT_ENTRY, exe->entry},
        {LX_AT_UID, (uintptr_t)lx_sys_getuid(NULL)},
        {LX_AT_EUID, (uintptr_t)lx_sys_geteuid(NULL)},
        {LX_AT_GID, (uintptr_t)lx_sys_getgid(NULL)},
        {LX_AT_EGID, (uintptr_t)lx_sys_getegid(NULL)},
        {LX_AT_SECURE, 0},
        {LX_AT_RANDOM, (uintptr_t)random_p},
        {LX_AT_HWCAP, lx_hwcap()},
        {LX_AT_HWCAP2, 0},
        {LX_AT_CLKTCK, 100},
        {LX_AT_PLATFORM, (uintptr_t)platform_p},
        {LX_AT_EXECFN, (uintptr_t)execfn_p},
        {LX_AT_NULL, 0},
    };
    size_t nwords = 1 + (size_t)argc + 1 + (size_t)envc + 1 + 2 * (sizeof(auxv) / sizeof(auxv[0]));

    /* The final sp must be 16-byte aligned. */
    sp = (char *)(((uintptr_t)sp - nwords * sizeof(uintptr_t)) & ~(uintptr_t)15);
    uintptr_t *w = (uintptr_t *)sp;
    *w++ = (uintptr_t)argc;
    for (int i = 0; i < argc; i++)
        *w++ = (uintptr_t)argv_p[i];
    *w++ = 0;
    for (int i = 0; i < envc; i++)
        *w++ = (uintptr_t)envp_p[i];
    *w++ = 0;
    for (size_t i = 0; i < sizeof(auxv) / sizeof(auxv[0]); i++) {
        *w++ = auxv[i][0];
        *w++ = auxv[i][1];
    }
    LXLOG(1, "guest stack %p-%p, sp %p, argc %d envc %d", (void *)base, (void *)top, (void *)sp,
          argc, envc);
    return (uintptr_t)sp;
}

_Noreturn void lx_enter(uintptr_t entry, uintptr_t sp)
{
#if defined(__aarch64__)
    /* x0 = 0: no rtld_fini to register. Clear the frame and link registers
     * so backtraces stop here. Fixed registers keep the operands out of x0. */
    register uintptr_t e __asm__("x16") = entry;
    register uintptr_t s __asm__("x17") = sp;
    __asm__ volatile(
        "mov sp, %1\n"
        "mov x0, #0\n"
        "mov x29, #0\n"
        "mov x30, #0\n"
        "br %0\n"
        :
        : "r"(e), "r"(s)
        : "memory");
#elif defined(__x86_64__)
    __asm__ volatile(
        "mov %1, %%rsp\n"
        "xor %%edx, %%edx\n" /* rdx = rtld_fini = NULL */
        "xor %%ebp, %%ebp\n"
        "jmp *%0\n"
        :
        : "a"(entry), "c"(sp)
        : "memory");
#endif
    __builtin_unreachable();
}
