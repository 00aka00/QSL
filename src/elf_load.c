/* ELF loader: maps a Linux ELF executable (or its interpreter) into our own
 * address space, patches syscall instructions, and applies final page
 * protections. */
#include "qsl.h"
#include "lx_elf.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>


static size_t page_size(void)
{
    static size_t ps;
    if (!ps)
        ps = (size_t)lx_pagesize();
    return ps;
}

#define MAX_ADDR ((uint64_t)UINTPTR_MAX / 2) /* no user address is above this */

static uintptr_t pg_down(uintptr_t v) { return v & ~(uintptr_t)(page_size() - 1); }
static uintptr_t pg_up(uintptr_t v) { return pg_down(v + page_size() - 1); }

int lx_read_full(int fd, void *buf, size_t len, off_t off)
{
    char *p = buf;
    while (len) {
        ssize_t n = pread(fd, p, len, off);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return -1;
        p += n;
        off += n;
        len -= (size_t)n;
    }
    return 0;
}

int lx_elf_load(int fd, const char *path, struct lx_image *img)
{
    memset(img, 0, sizeof(*img));
    lx_Elf64_Ehdr eh;
    if (lx_read_full(fd, &eh, sizeof(eh), 0) < 0 || memcmp(eh.e_ident, "\177ELF", 4) != 0) {
        lx_log("%s: not an ELF file", path);
        goto fail;
    }
    if (eh.e_ident[4] != LX_ELFCLASS64 || eh.e_ident[5] != LX_ELFDATA2LSB) {
        lx_log("%s: only 64-bit little-endian ELF is supported", path);
        goto fail;
    }
    if (eh.e_machine != LX_EM_HOST) {
        lx_log("%s: ELF machine %u does not match this CPU (%s)", path, eh.e_machine, LX_ARCH_NAME);
        goto fail;
    }
    if (eh.e_type != LX_ET_EXEC && eh.e_type != LX_ET_DYN) {
        lx_log("%s: not an executable (e_type %u)", path, eh.e_type);
        goto fail;
    }
    if (eh.e_phentsize != sizeof(lx_Elf64_Phdr) || eh.e_phnum == 0 || eh.e_phnum > 64) {
        lx_log("%s: bad program header table", path);
        goto fail;
    }

    lx_Elf64_Phdr ph[64];
    if (lx_read_full(fd, ph, sizeof(ph[0]) * eh.e_phnum, (off_t)eh.e_phoff) < 0) {
        lx_log("%s: cannot read program headers", path);
        goto fail;
    }

    uintptr_t lo = UINTPTR_MAX, hi = 0;
    for (int i = 0; i < eh.e_phnum; i++) {
        if (ph[i].p_type == LX_PT_LOAD) {
            if (ph[i].p_memsz < ph[i].p_filesz) {
                lx_log("%s: segment %d has memsz < filesz", path, i);
                goto fail;
            }
            /* The file is not trusted: a segment whose end wraps, or lies
             * beyond user addresses, would put the page counts below wrong. */
            if (ph[i].p_memsz > MAX_ADDR || ph[i].p_vaddr > MAX_ADDR - ph[i].p_memsz) {
                lx_log("%s: segment %d does not fit the address space", path, i);
                goto fail;
            }
            if (pg_down(ph[i].p_vaddr) < lo)
                lo = pg_down(ph[i].p_vaddr);
            if (pg_up(ph[i].p_vaddr + ph[i].p_memsz) > hi)
                hi = pg_up(ph[i].p_vaddr + ph[i].p_memsz);
        } else if (ph[i].p_type == LX_PT_INTERP) {
            size_t n = ph[i].p_filesz;
            if (n == 0 || n >= sizeof(img->interp) ||
                lx_read_full(fd, img->interp, n, (off_t)ph[i].p_offset) < 0) {
                lx_log("%s: bad PT_INTERP", path);
                goto fail;
            }
            img->interp[n - 1] = '\0';
        }
    }
    if (hi <= lo) {
        lx_log("%s: no loadable segments", path);
        goto fail;
    }
    size_t span = hi - lo;

    /* Reserve the whole span read-write. For ET_EXEC we must get exactly
     * the requested address; we ask with a hint and check, because QNX has
     * no MAP_FIXED_NOREPLACE and we must not clobber our own mappings. */
    void *want = eh.e_type == LX_ET_EXEC ? (void *)lo : NULL;
    void *base = mmap(want, span, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (base == MAP_FAILED) {
        lx_log("%s: cannot reserve %zu bytes: %s", path, span, strerror(errno));
        goto fail;
    }
    if (want && base != want) {
        lx_log("%s: address %p is already in use (got %p); is qsl built as PIE?",
               path, want, base);
        munmap(base, span);
        goto fail;
    }
    img->bias = (uintptr_t)base - lo;
    img->lo = (uintptr_t)base;
    img->hi = (uintptr_t)base + span;

    /* Copy file contents; bss is already zero (fresh anonymous memory). */
    for (int i = 0; i < eh.e_phnum; i++) {
        if (ph[i].p_type != LX_PT_LOAD || ph[i].p_filesz == 0)
            continue;
        void *dst = (void *)(ph[i].p_vaddr + img->bias);
        if (lx_read_full(fd, dst, ph[i].p_filesz, (off_t)ph[i].p_offset) < 0) {
            lx_log("%s: short read in segment %d", path, i);
            goto fail_unmap;
        }
        if ((ph[i].p_flags & LX_PF_X) && lx_proc.patch) {
            size_t n = lx_patch_mapping(fd, ph[i].p_offset, dst, ph[i].p_filesz);
            LXLOG(1, "%s: patched %zu syscall sites in segment %d", path, n, i);
        }
    }

    /* Final protections, page by page. Pages shared by two segments get the
     * union of both protections. Kept as PF_* bits: host PROT_* values need
     * not fit a byte (QNX's are 0x100-0x400). */
    size_t npages = span / page_size();
    unsigned char *pf = calloc(npages, 1);
    if (!pf)
        goto fail_unmap;
    for (int i = 0; i < eh.e_phnum; i++) {
        if (ph[i].p_type != LX_PT_LOAD)
            continue;
        size_t first = (pg_down(ph[i].p_vaddr) - lo) / page_size();
        size_t last = (pg_up(ph[i].p_vaddr + ph[i].p_memsz) - lo) / page_size();
        for (size_t pg = first; pg < last; pg++)
            pf[pg] |= (unsigned char)(ph[i].p_flags & (LX_PF_R | LX_PF_W | LX_PF_X));
    }
    for (size_t pg = 0; pg < npages;) {
        size_t run = 1;
        while (pg + run < npages && pf[pg + run] == pf[pg])
            run++;
        int prot = ((pf[pg] & LX_PF_R) ? PROT_READ : 0) | ((pf[pg] & LX_PF_W) ? PROT_WRITE : 0) |
                   ((pf[pg] & LX_PF_X) ? PROT_EXEC : 0);
        if (mprotect((char *)base + pg * page_size(), run * page_size(), prot) < 0) {
            lx_log("%s: mprotect(%s%s%s) failed: %s%s", path, (pf[pg] & LX_PF_R) ? "r" : "",
                   (pf[pg] & LX_PF_W) ? "w" : "", (pf[pg] & LX_PF_X) ? "x" : "", strerror(errno),
                   (pf[pg] & LX_PF_X) ? " (on QNX: does qsl have the prot_exec ability?)" : "");
            free(pf);
            goto fail_unmap;
        }
        pg += run;
    }
    free(pf);

    /* Where are the program headers in memory? */
    img->phnum = eh.e_phnum;
    img->phent = eh.e_phentsize;
    for (int i = 0; i < eh.e_phnum; i++) {
        if (ph[i].p_type == LX_PT_PHDR) {
            img->phdr = ph[i].p_vaddr + img->bias;
            break;
        }
    }
    if (!img->phdr) {
        for (int i = 0; i < eh.e_phnum; i++) {
            if (ph[i].p_type == LX_PT_LOAD && eh.e_phoff >= ph[i].p_offset &&
                eh.e_phoff + eh.e_phnum * sizeof(lx_Elf64_Phdr) <= ph[i].p_offset + ph[i].p_filesz) {
                img->phdr = ph[i].p_vaddr + (eh.e_phoff - ph[i].p_offset) + img->bias;
                break;
            }
        }
    }
    img->entry = eh.e_entry + img->bias;
    close(fd);
    LXLOG(1, "loaded %s at %#lx-%#lx entry %#lx%s%s", path, (unsigned long)img->lo,
          (unsigned long)img->hi, (unsigned long)img->entry, img->interp[0] ? " interp " : "",
          img->interp);
    return 0;

fail_unmap:
    munmap(base, span);
fail:
    close(fd);
    return -1;
}
