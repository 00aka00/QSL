/* Rewrites the Linux instructions QNX cannot run as they are: syscalls,
 * and accesses to the thread pointer register (qsl.h, struct lx_tls).
 *
 * aarch64: each site becomes a branch to a stub of its own, in a chunk of
 * stubs mapped within branch range (+-128 MiB) of the code. An svc #0
 * stub calls lx_fast_entry (fast_aarch64.S shows the stub), which runs
 * most calls without a signal; for the others the stub executes the trap
 * instruction (the slow path, trap.c). An mrs/msr tpidr_el0 stub loads or
 * stores the guest's thread pointer in the runtime's TLS. A site with no
 * stub in range is rewritten into a trap instruction directly.
 *
 * Executable segments often hold read-only data too (.rodata shares the
 * R+X segment unless the program was linked with -z separate-code, which
 * Alpine's packages are not), and a data word can equal the syscall
 * instruction. So when a mapping comes from an ELF file with section
 * headers, only its SHF_EXECINSTR sections are scanned. */
#include "qsl.h"
#include "lx_elf.h"

#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

struct range {
    uint32_t *lo, *hi;
};

#if defined(__aarch64__)

#define VENEER_BYTES 16
#define BRANCH_RANGE ((intptr_t)128 << 20)

#define A64_MOVZ_X8 0x52800008u /* mov x8 or w8, #imm (any imm) */
#define A64_LDUR_BELOW_SP 0xf85003e0u /* ldur xN, [sp, #-imm] */
#define A64_LDUR_BELOW_SP_MASK 0xfff00fe0u
#define A64_B 0x14000000u
#define A64_BL 0x94000000u
#define A64_STP_X16_X30_PRE 0xa9bf7bf0u   /* stp x16, x30, [sp, #-16]! */
#define A64_LDP_X16_X30_POST 0xa8c17bf0u  /* ldp x16, x30, [sp], #16 */
#define A64_LDR_X16_LIT8 0x58000050u      /* ldr x16, .+8 */
#define A64_BR_X16 0xd61f0200u            /* br x16 */
#define A64_STR_PRE_SP16 0xf81f0fe0u      /* str xT, [sp, #-16]! */
#define A64_LDR_POST_SP16 0xf84107e0u     /* ldr xT, [sp], #16 */
#define A64_LDR_UOFF 0xf9400000u          /* ldr xT, [xN, #imm12 * 8] */
#define A64_STR_UOFF 0xf9000000u          /* str xT, [xN, #imm12 * 8] */

/* Sites, and the words of their stubs:
 *
 *   svc #0              see fast_aarch64.S (7 words)
 *   mrs xT, tpidr_el0   mrs xT, tpidr_el0; ldr xT, [xT, #OFF]; b P+4
 *   msr tpidr_el0, xT   str xS, [sp, #-16]!; mrs xS, tpidr_el0;
 *                       str xT, [xS, #OFF]; ldr xS, [sp], #16; b P+4
 *
 * OFF is where the runtime's TLS keeps the guest's thread pointer
 * (lx_tls.guest_tp); xS is x16, or x17 when xT is x16. AArch64 Linux has
 * no red zone, so the guest stack below sp is free. */
enum { SITE_NONE, SITE_SVC, SITE_MRS, SITE_MSR };
static const int stub_words[] = {0, 7, 3, 5};

static int site_kind(uint32_t w)
{
    if (w == LX_INSN_SVC0)
        return SITE_SVC;
    if ((w & ~31u) == LX_INSN_MRS_TP)
        return (w & 31) == 31 ? SITE_NONE : SITE_MRS; /* into xzr: harmless */
    if ((w & ~31u) == LX_INSN_MSR_TP)
        return SITE_MSR;
    return SITE_NONE;
}

static int reach(const void *from, const void *to)
{
    intptr_t d = (intptr_t)to - (intptr_t)from;
    return d >= -BRANCH_RANGE && d < BRANCH_RANGE;
}

static uint32_t branch(uint32_t op, const void *from, const void *to)
{
    return op | ((uint32_t)(((intptr_t)to - (intptr_t)from) >> 2) & 0x3ffffffu);
}

/* Map a chunk of `size` bytes from which [lo, hi) is within branch range.
 * Below the code first: above the main executable lies the program break. */
static char *chunk_map(uintptr_t lo, uintptr_t hi, size_t size)
{
    const uintptr_t mib = 1u << 20;
    const uintptr_t hints[] = {lo - size, lo - size - mib, lo - size - 16 * mib,
                               hi + 64 * mib, hi + 96 * mib, 0};
    for (size_t i = 0; i < sizeof(hints) / sizeof(hints[0]); i++) {
        if (i < 3 && lo < size + 16 * mib + 0x10000)
            continue; /* would wrap or land in the first pages */
        char *p = mmap((void *)hints[i], size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
        if (p == MAP_FAILED)
            continue;
        if (reach((void *)lo, p) && reach((void *)hi, p + size))
            return p;
        munmap(p, size);
    }
    return NULL;
}

/* Can the stub at `stub` serve the site at `site`? Every branch in it
 * must reach: to it, its final b back, and for svc the trap's b back. */
static int stub_fits(const uint32_t *stub, const uint32_t *site, int kind)
{
    return reach(site, stub) && reach(stub + stub_words[kind] - 1, site + 1) &&
           (kind != SITE_SVC || reach(stub + 3, site + 1));
}

static void stub_write(uint32_t *s, const uint32_t *site, int kind, const void *veneer, uint32_t off8)
{
    uint32_t t = *site & 31, x = t == 16 ? 17 : 16;
    switch (kind) {
    case SITE_SVC:
        s[0] = A64_STP_X16_X30_PRE;
        s[1] = branch(A64_BL, s + 1, veneer);
        s[2] = A64_LDP_X16_X30_POST;
        s[3] = branch(A64_B, s + 3, site + 1);
        s[4] = A64_LDP_X16_X30_POST;
        s[5] = LX_INSN_TRAP;
        s[6] = branch(A64_B, s + 6, site + 1);
        break;
    case SITE_MRS:
        s[0] = LX_INSN_MRS_TP | t;
        s[1] = A64_LDR_UOFF | off8 << 10 | t << 5 | t;
        s[2] = branch(A64_B, s + 2, site + 1);
        break;
    case SITE_MSR:
        s[0] = A64_STR_PRE_SP16 | x;
        s[1] = LX_INSN_MRS_TP | x;
        s[2] = A64_STR_UOFF | off8 << 10 | x << 5 | t;
        s[3] = A64_LDR_POST_SP16 | x;
        s[4] = branch(A64_B, s + 4, site + 1);
        break;
    }
}

/* The instruction a site gets when no stub serves it. */
static uint32_t site_trap(uint32_t w, int kind)
{
    if (kind == SITE_SVC)
        return LX_INSN_TRAP;
    return LX_INSN_TP_TRAP | (kind == SITE_MSR ? 0x20u : 0) | (w & 31);
}

/* Should a svc trap rather than get a stub? Stubs use the stack below sp,
 * which the kernel would leave alone, and some code depends on that:
 *   - what reads below sp right after the call (the start of a Go thread);
 *   - musl's detached threads, which unmap their own stack and exit.
 * And there is no use in a stub for a call that traps in any case, such as
 * that exit: the instructions before a svc usually say which call it makes
 * ("mov x8, #93"). A wrong answer costs time only. */
static int always_traps(const uint32_t *p)
{
    for (int i = 1; i <= 3 && ((uintptr_t)(p + i) & 0xfff) >= 4; i++) /* (in the same page) */
        if ((p[i] & A64_LDUR_BELOW_SP_MASK) == A64_LDUR_BELOW_SP)
            return 1;
    for (int i = 1; i <= 3 && ((uintptr_t)(p - i) & 0xfff) < 0xffc; i++) {
        uint32_t w = p[-i];
        if ((w & 0x7fe0001f) == A64_MOVZ_X8) {
            uint32_t nr = w >> 5 & 0xffff;
            return nr < LX_NR_MAX && !lx_fast_ok[nr];
        }
    }
    return 0;
}

/* Does a site get a stub? svc sites only with the fast path on. */
static int wants_stub(const uint32_t *p, int kind)
{
    return kind != SITE_SVC || (lx_proc.fast && !always_traps(p));
}

/* The sites of a mapping, found in one scan. */
struct sites {
    uint32_t **at;
    size_t n, cap, words; /* words: what their stubs take */
};

static void find_sites(const struct range *r, struct sites *s)
{
    for (uint32_t *p = r->lo; p < r->hi; p++) {
        if ((*p >> 25) != LX_INSN_SVC0 >> 25) /* the group svc, mrs and msr are in */
            continue;
        int kind = site_kind(*p);
        if (kind == SITE_NONE)
            continue;
        if (s->n == s->cap) {
            size_t cap = s->cap ? 2 * s->cap : 1024;
            uint32_t **at = realloc(s->at, cap * sizeof(*at));
            if (!at)
                lx_die("out of memory for %zu patch sites", cap);
            s->at = at;
            s->cap = cap;
        }
        s->at[s->n++] = p;
        if (wants_stub(p, kind))
            s->words += (size_t)stub_words[kind];
    }
}

/* One walk over the sites, in a fixed order, so that the same decisions
 * come out twice: first writing the stubs (`chunk` writable), then, once
 * the chunk is executable, pointing the sites at them. */
static size_t walk(const struct sites *v, char *chunk, uint32_t off8, int rewrite)
{
    uint32_t *s = chunk ? (uint32_t *)(chunk + VENEER_BYTES) : NULL;
    size_t trapped = 0;
    for (size_t i = 0; i < v->n; i++) {
        uint32_t *p = v->at[i];
        int kind = site_kind(*p);
        int wants = wants_stub(p, kind), stub = s && wants && stub_fits(s, p, kind);
        if (!rewrite) {
            if (stub)
                stub_write(s, p, kind, chunk, off8);
        } else {
            if (stub) {
                *p = branch(A64_B, p, s);
            } else {
                *p = site_trap(*p, kind);
                trapped += wants;
            }
            __builtin___clear_cache((char *)p, (char *)(p + 1));
            LXLOG(3, "patched %s at %p", kind == SITE_SVC ? "svc" : "tpidr_el0", (void *)p);
        }
        if (stub)
            s += stub_words[kind];
    }
    return trapped;
}

/* A64 instructions are 4 bytes and 4-byte aligned, so a word scan finds
 * every site exactly. A literal-pool word that happens to equal one would
 * also be rewritten; that is rare and shows up as a wrong constant, so
 * sites are logged at -vvv. */
static size_t patch_ranges(const struct range *r, int nr)
{
    struct sites found = {0};
    for (int i = 0; i < nr; i++)
        find_sites(&r[i], &found);
    if (found.n == 0)
        return 0;
    size_t n = found.n, words = found.words;
    uintptr_t lo = UINTPTR_MAX, hi = 0; /* (the ranges need not be in order) */
    for (size_t i = 0; i < n; i++) {
        uintptr_t p = (uintptr_t)found.at[i];
        lo = p < lo ? p : lo;
        hi = p + 4 > hi ? p + 4 : hi;
    }

    /* The TLS stubs address lx_tls.guest_tp with a scaled 12-bit offset. */
    long off = lx_tls_offset() + (long)offsetof(struct lx_tls, guest_tp);
    if (off < 0 || off % 8 || off / 8 > 4095)
        lx_die("runtime TLS at offset %ld is out of reach of the stubs", off);

    /* The stubs are written and made executable before any site points
     * at them; the chunk is never writable again (W^X). */
    size_t page = (size_t)lx_pagesize();
    size_t size = (VENEER_BYTES + words * 4 + page - 1) & ~(page - 1);
    char *chunk = words ? chunk_map(lo, hi, size) : NULL;
    if (chunk) {
        uint32_t *v = (uint32_t *)chunk;
        v[0] = A64_LDR_X16_LIT8;
        v[1] = A64_BR_X16;
        uintptr_t entry = (uintptr_t)lx_fast_entry;
        memcpy(v + 2, &entry, sizeof(entry));
        walk(&found, chunk, (uint32_t)(off / 8), 0);
        __builtin___clear_cache(chunk, chunk + size);
        if (mprotect(chunk, size, PROT_READ | PROT_EXEC) < 0) {
            munmap(chunk, size);
            chunk = NULL;
        }
    }
    size_t trapped = walk(&found, chunk, (uint32_t)(off / 8), 1);
    free(found.at);
    if (trapped)
        LXLOG(1, "%zu of %zu patched sites trap (no stub in range)", trapped, n);
    return n;
}

#else

static size_t patch_ranges(const struct range *r, int nr)
{
    /* x86_64: syscall sites must be found by disassembly (a byte scan for
     * 0f 05 hits the middle of other instructions). Not implemented. */
    (void)r;
    (void)nr;
    static int warned;
    if (!warned) {
        warned = 1;
        lx_log("x86_64 syscall patching is not implemented yet");
    }
    return 0;
}

#endif

static struct range word_range(void *addr, size_t len)
{
    struct range r = {
        (uint32_t *)(((uintptr_t)addr + 3) & ~(uintptr_t)3),
        (uint32_t *)(((uintptr_t)addr + len) & ~(uintptr_t)3),
    };
    return r;
}

size_t lx_patch_region(void *addr, size_t len)
{
    struct range r = word_range(addr, len);
    return patch_ranges(&r, 1);
}

size_t lx_patch_mapping(int fd, uint64_t off, void *addr, size_t len)
{
    lx_Elf64_Ehdr eh;
    if (fd < 0 || lx_read_full(fd, &eh, sizeof(eh), 0) < 0 ||
        memcmp(eh.e_ident, "\177ELF", 4) != 0 || eh.e_shnum == 0 ||
        eh.e_shentsize != sizeof(lx_Elf64_Shdr) || eh.e_shnum > 4096)
        return lx_patch_region(addr, len);

    size_t bytes = (size_t)eh.e_shnum * sizeof(lx_Elf64_Shdr);
    lx_Elf64_Shdr *sh = malloc(bytes);
    struct range *r = malloc(eh.e_shnum * sizeof(*r));
    if (!sh || !r || lx_read_full(fd, sh, bytes, (off_t)eh.e_shoff) < 0) {
        free(sh);
        free(r);
        return lx_patch_region(addr, len);
    }
    int nr = 0;
    for (int i = 0; i < eh.e_shnum; i++) {
        if (!(sh[i].sh_flags & LX_SHF_EXECINSTR) || sh[i].sh_type == LX_SHT_NOBITS)
            continue;
        uint64_t lo = sh[i].sh_offset > off ? sh[i].sh_offset : off;
        uint64_t hi = sh[i].sh_offset + sh[i].sh_size;
        if (hi > off + len)
            hi = off + len;
        if (lo < hi)
            r[nr++] = word_range((char *)addr + (lo - off), (size_t)(hi - lo));
    }
    size_t n = patch_ranges(r, nr);
    free(sh);
    free(r);
    return n;
}
