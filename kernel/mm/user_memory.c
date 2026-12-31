/* The memory of user programs: see include/memory.h.
 *
 * The table of a program has one entry for each page that a program can have, in
 * the format of the CPU. The addresses for programs are 4 MB, so the table fills
 * exactly one frame: x86 reads it as one page table, and ARM as four coarse page
 * tables that follow each other. The kernel reaches each frame at its physical
 * address. */
#include "lugh.h"
#include "memory.h"

#define TABLE_ENTRIES ((MM_USER_REGION_END - MM_USER_LOAD_BASE) / MM_FRAME_SIZE)
_Static_assert(TABLE_ENTRIES * sizeof(uint32_t) == MM_FRAME_SIZE,
               "the table of a program must fill one frame");

#if defined(__arm__)
/* A small page. Its access rights are there four times, once for each KB: 2 = user
 * code can only read, 3 = it can also write. */
#define PAGE_READ  0xAA2u
#define PAGE_WRITE 0x550u
#else
/* Present and open to user code, and writable. */
#define PAGE_READ  0x005u
#define PAGE_WRITE 0x002u
#endif

static uint32_t* entry_of(uint32_t memory, uintptr_t addr) {
    uint32_t* table = (uint32_t*)(uintptr_t)memory;
    return &table[(addr - MM_USER_LOAD_BASE) / MM_FRAME_SIZE];
}

static uint32_t clean_frame(void) {
    const uint32_t frame = alloc_frame();
    if (frame != 0u) memset((void*)(uintptr_t)frame, 0, MM_FRAME_SIZE);
    return frame;
}

uint32_t user_memory_new(void) {
#if defined(__riscv)
    return 0u;      /* the kernel does not use the MMU there yet */
#else
    return clean_frame();
#endif
}

uint32_t user_memory_add(uint32_t memory, uint32_t addr, bool writable) {
    if (memory == 0u || !mm_is_user_range(addr, MM_FRAME_SIZE, MM_FRAME_SIZE)) return 0u;
    uint32_t* entry = entry_of(memory, addr);
    if (*entry != 0u) return 0u;
    const uint32_t frame = clean_frame();
    if (frame != 0u) *entry = frame | PAGE_READ | (writable ? PAGE_WRITE : 0u);
    return frame;
}

bool user_memory_has(uint32_t memory, uintptr_t addr, size_t size, size_t align) {
    if (memory == 0u || !mm_is_user_range(addr, size, align)) return false;
    /* The first byte, and then the start of each further page. */
    for (uintptr_t at = addr; at < addr + size; at += MM_FRAME_SIZE - at % MM_FRAME_SIZE) {
        if ((*entry_of(memory, at) & PAGE_READ) != PAGE_READ) return false;
    }
    return true;
}

void user_memory_free(uint32_t memory) {
    if (memory == 0u) return;
    const uint32_t* table = (const uint32_t*)(uintptr_t)memory;
    for (uint32_t i = 0u; i < TABLE_ENTRIES; i++) {
        if (table[i] != 0u) free_frame(table[i] - table[i] % MM_FRAME_SIZE);
    }
    free_frame(memory);
}
