#pragma once
/* ELF64 header/program-header layouts used by the SELF decryptor paths.
 * These mirror the definitions in source/util/source/ftp.c; this shared copy
 * is used by the daemon's dumper_utils.cpp (whose own copy was absent). */

#include <stdint.h>

#ifndef EI_NIDENT
#define EI_NIDENT 16
#endif

#ifndef PT_LOAD
#define PT_LOAD 1
#endif

typedef struct elf64_hdr_new {
    unsigned char	 e_ident[EI_NIDENT]; /* ELF "magic number" */
    uint16_t         e_type;
    uint16_t         e_machine;
    uint32_t         e_version;
    uint64_t         e_entry;            /* Entry point virtual address */
    uint64_t         e_phoff;            /* Program header table file offset */
    uint64_t         e_shoff;            /* Section header table file offset */
    uint32_t         e_flags;
    uint16_t         e_ehsize;
    uint16_t         e_phentsize;
    uint16_t         e_phnum;
    uint16_t         e_shentsize;
    uint16_t         e_shnum;
    uint16_t         e_shstrndx;
} Elf64_Ehdr_new;

typedef struct elf64_phdr_new {
    uint32_t         p_type;
    uint32_t         p_flags;
    uint64_t         p_offset;      /* Segment file offset */
    uint64_t         p_vaddr;       /* Segment virtual address */
    uint64_t         p_paddr;       /* Segment physical address */
    uint64_t         p_filesz;      /* Segment size in file */
    uint64_t         p_memsz;       /* Segment size in memory */
    uint64_t         p_align;       /* Segment alignment, file & memory */
} Elf64_Phdr_new;

struct sce_self_header {
    uint32_t magic;             // 0x00
    uint8_t  version;           // 0x04
    uint8_t  mode;              // 0x05
    uint8_t  endian;            // 0x06
    uint8_t  attributes;        // 0x07
    uint32_t key_type;          // 0x08
    uint16_t header_size;       // 0x0C
    uint16_t metadata_size;     // 0x0E
    uint64_t file_size;         // 0x10
    uint16_t segment_count;     // 0x18
    uint16_t flags;             // 0x1A
    char     pad_2[0x4];        // 0x1C
}; // Size: 0x20

struct sce_self_segment_header {
    uint64_t flags;             // 0x00
    uint64_t offset;            // 0x08
    uint64_t compressed_size;   // 0x10
    uint64_t uncompressed_size; // 0x18
}; // Size: 0x20
