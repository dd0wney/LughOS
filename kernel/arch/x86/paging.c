#include "lugh.h"
#include "memory.h"

/* One page directory for all tasks. The kernel uses 4 MB pages, and each of them
 * maps to its own address, so nothing moves when paging starts. Every x86 CPU
 * since the Pentium has 4 MB pages, and the kernel is built for the Pentium Pro.
 *
 * User memory is one entry of the directory. It names the page table of the
 * program that runs, so a task switch changes only this entry. This works with
 * one CPU: a second one would need its own directory. */

#define LARGE_PAGE_SIZE  0x400000u
#define DIRECTORY_SIZE   1024u

#define PDE_PRESENT      0x001u
#define PDE_WRITABLE     0x002u
#define PDE_USER         0x004u
#define PDE_LARGE        0x080u

#define CR0_PG           0x80000000u
#define CR4_PSE          0x00000010u

_Static_assert(MM_USER_LOAD_BASE % LARGE_PAGE_SIZE == 0u &&
               MM_USER_REGION_END == MM_USER_LOAD_BASE + LARGE_PAGE_SIZE,
               "user memory must be exactly one entry of the directory");

static uint32_t page_directory[DIRECTORY_SIZE] __attribute__((aligned(4096)));

/* Map each page that holds a part of [start, end), for the kernel only. */
static void map_range(uint32_t start, uint32_t end) {
    uint32_t i;
    for (i = start / LARGE_PAGE_SIZE; i <= (end - 1u) / LARGE_PAGE_SIZE; i++) {
        page_directory[i] = (i * LARGE_PAGE_SIZE) | PDE_LARGE | PDE_WRITABLE | PDE_PRESENT;
    }
}

void x86_paging_init(void) {
    uint32_t cr0;
    uint32_t cr4;

    /* The directory starts as zeros: no page is present. */
    map_range(0u, MM_USER_LOAD_BASE);
    map_range(MM_HEAP_START, MM_HEAP_END);

    __asm__ volatile("movl %%cr4, %0" : "=r"(cr4));
    __asm__ volatile("movl %0, %%cr4" : : "r"(cr4 | CR4_PSE));
    __asm__ volatile("movl %0, %%cr3" : : "r"(page_directory) : "memory");
    __asm__ volatile("movl %%cr0, %0" : "=r"(cr0));
    /* The jump drops instructions that the CPU fetched without paging. */
    __asm__ volatile("movl %0, %%cr0\n\t"
                     "jmp 1f\n"
                     "1:" : : "r"(cr0 | CR0_PG) : "memory");

    log_message(LOG_INFO, "x86 paging enabled: user memory 0x%x-0x%x\n",
                MM_USER_LOAD_BASE, MM_USER_REGION_END - 1u);
}

/* The page table decides about each page, so this entry permits everything. */
void user_memory_use(uint32_t memory) {
    page_directory[MM_USER_LOAD_BASE / LARGE_PAGE_SIZE] =
        memory != 0u ? memory | PDE_USER | PDE_WRITABLE | PDE_PRESENT : 0u;
    /* This also makes the CPU forget the old pages. */
    __asm__ volatile("movl %0, %%cr3" : : "r"(page_directory) : "memory");
}

int x86_page_access(uint32_t va) {
    const uint32_t entry = page_directory[va / LARGE_PAGE_SIZE];
    if ((entry & PDE_PRESENT) == 0u) return X86_PAGE_UNMAPPED;
    return ((entry & PDE_USER) != 0u) ? X86_PAGE_USER : X86_PAGE_KERNEL;
}
