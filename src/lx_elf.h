/* Minimal ELF64 and Linux auxv definitions, so the loader does not depend
 * on host headers (QNX and Linux ship different <elf.h> variants). */
#ifndef LX_ELF_H
#define LX_ELF_H

#include <stdint.h>

#define LX_EI_NIDENT 16
#define LX_ELFCLASS64 2
#define LX_ELFDATA2LSB 1
#define LX_ET_EXEC 2
#define LX_ET_DYN 3
#define LX_EM_X86_64 62
#define LX_EM_AARCH64 183
#if defined(__aarch64__)
#define LX_EM_HOST LX_EM_AARCH64     /* the machine QSL runs Linux programs for */
#else
#define LX_EM_HOST LX_EM_X86_64
#endif

#define LX_PT_LOAD 1
#define LX_PT_INTERP 3
#define LX_PT_PHDR 6
#define LX_PT_GNU_STACK 0x6474e551

#define LX_PF_X 1
#define LX_PF_W 2
#define LX_PF_R 4

typedef struct {
    unsigned char e_ident[LX_EI_NIDENT];
    uint16_t e_type;
    uint16_t e_machine;
    uint32_t e_version;
    uint64_t e_entry;
    uint64_t e_phoff;
    uint64_t e_shoff;
    uint32_t e_flags;
    uint16_t e_ehsize;
    uint16_t e_phentsize;
    uint16_t e_phnum;
    uint16_t e_shentsize;
    uint16_t e_shnum;
    uint16_t e_shstrndx;
} lx_Elf64_Ehdr;

typedef struct {
    uint32_t p_type;
    uint32_t p_flags;
    uint64_t p_offset;
    uint64_t p_vaddr;
    uint64_t p_paddr;
    uint64_t p_filesz;
    uint64_t p_memsz;
    uint64_t p_align;
} lx_Elf64_Phdr;

#define LX_SHT_NOBITS 8
#define LX_SHF_EXECINSTR 0x4

typedef struct {
    uint32_t sh_name;
    uint32_t sh_type;
    uint64_t sh_flags;
    uint64_t sh_addr;
    uint64_t sh_offset;
    uint64_t sh_size;
    uint32_t sh_link;
    uint32_t sh_info;
    uint64_t sh_addralign;
    uint64_t sh_entsize;
} lx_Elf64_Shdr;

/* Linux auxiliary vector types (include/uapi/linux/auxvec.h). */
#define LX_AT_NULL 0
#define LX_AT_PHDR 3
#define LX_AT_PHENT 4
#define LX_AT_PHNUM 5
#define LX_AT_PAGESZ 6
#define LX_AT_BASE 7
#define LX_AT_FLAGS 8
#define LX_AT_ENTRY 9
#define LX_AT_UID 11
#define LX_AT_EUID 12
#define LX_AT_GID 13
#define LX_AT_EGID 14
#define LX_AT_PLATFORM 15
#define LX_AT_HWCAP 16
#define LX_AT_CLKTCK 17
#define LX_AT_SECURE 23
#define LX_AT_RANDOM 25
#define LX_AT_HWCAP2 26
#define LX_AT_EXECFN 31

#endif
