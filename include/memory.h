#ifndef MEMORY_H
#define MEMORY_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

/**
 * Initialize the memory management subsystem.
 * 
 * This function sets up the memory allocation system, page tables,
 * and related data structures. Should be called early in the boot process.
 * 
 * Complies with:
 * - NASA Power of Ten Rule 3: All memory allocation done at initialization
 */
void memory_init(void);

/* ── Physical memory map (Phase 4 F5) ──────────────────────────────
 *
 * Every fixed region is named here, in one place, so an overlap shows up
 * as a compile-time failure rather than as corrupted memory at run time.
 * memory.c carries a _Static_assert that enforces the disjointness.
 *
 * This exists because the kernel heap used to start at MM_USER_LOAD_BASE.
 * The heap and the user program occupied the same addresses. The first
 * user IPC that got far enough to allocate an nng_msg_t overwrote the
 * user program's entry code, and the task then prefetch-aborted at pc=0.
 * Both constants were correct in isolation and fatal together, which is
 * exactly the failure a single named map prevents.
 */
#define MM_USER_LOAD_BASE   0x400000u   /* user binary load address       */
#define MM_USER_STACK_TOP   0x700000u   /* user stack top, grows downward */
#define MM_USER_STACK_SIZE  0x4000u
#define MM_USER_REGION_END  0x800000u   /* end of the addresses for user programs */

/* True if [addr, addr + size) is inside the addresses for user programs, and addr
 * is a multiple of align (a power of two). That a program really has memory there
 * is a different question: see user_memory_has. */
static inline bool mm_is_user_range(uintptr_t addr, size_t size, size_t align) {
    return addr >= MM_USER_LOAD_BASE && addr <= MM_USER_REGION_END &&
           size <= MM_USER_REGION_END - addr &&   /* addr + size could wrap */
           (addr & (align - 1u)) == 0u;
}

#if defined(__riscv)
/* RISC-V RAM begins at 0x80000000 and the kernel image at 0x80100000, so
 * a low heap address is not merely overlapping there, it is not RAM. */
#define MM_HEAP_START       0x80800000u
#define MM_HEAP_END         0x80900000u
#else
#define MM_HEAP_START       0x800000u
#define MM_HEAP_END         0x900000u
#endif

/* Fixed-size block allocator over [MM_HEAP_START, MM_HEAP_END).
 * Declared here rather than as an ad-hoc extern in each consumer.
 * Returns NULL when no block of a suitable size class is free. */
void* alloc_memory(size_t size);
void  free_memory(void* ptr);

/* Memory permission flags */
#define USER_READ       0x04
#define USER_WRITE      0x02
#define USER_EXEC       0x01
#define KERNEL_READ     0x40
#define KERNEL_WRITE    0x20
#define KERNEL_EXEC     0x10

/* ── Page frame allocator (kernel/mm/frames.goo) ───────────────────
 *
 * 4 KB frames from one fixed pool of RAM, for page tables and for the
 * pages of user programs.
 *
 * frame_allocator_init gives the pool its limits: [start, end), in whole
 * frames, at most MM_FRAME_POOL_MAX. It works once. It refuses a bad range and every
 * later call, and writes that to the log. Until it succeeds, the pool has
 * no frames.
 *
 * alloc_frame returns the physical address of a free frame, or 0 if there
 * is none. It does not clear the frame, which can hold the data of its last
 * owner. Clear a frame before a user program can read it.
 *
 * free_frame refuses an address that is not a frame in use, and writes that
 * to the log.
 */
#define MM_FRAME_SIZE   4096u

/* The frames lie between the kernel, with its stacks, and the next region of
 * the map. The linker scripts check the end of the kernel against
 * mm_frame_pool_start, which kernel/main.c gives them. */
#if defined(__riscv)
#define MM_FRAME_POOL_START 0x80200000u
#define MM_FRAME_POOL_END   0x80400000u
#else
#define MM_FRAME_POOL_START 0x200000u
#define MM_FRAME_POOL_END   0x400000u
#endif
#define MM_FRAME_POOL_FRAMES ((MM_FRAME_POOL_END - MM_FRAME_POOL_START) / MM_FRAME_SIZE)
#define MM_FRAME_POOL_MAX    512u   /* maxFrames in kernel/mm/frames.goo */

_Static_assert(MM_FRAME_POOL_START < MM_FRAME_POOL_END &&
               MM_FRAME_POOL_START % MM_FRAME_SIZE == 0u &&
               MM_FRAME_POOL_END % MM_FRAME_SIZE == 0u,
               "the frame pool is empty, inverted or not in whole frames");
_Static_assert(MM_FRAME_POOL_END <= MM_USER_LOAD_BASE ||
               MM_FRAME_POOL_START >= MM_USER_REGION_END,
               "the frame pool overlaps the user program region");
_Static_assert(MM_FRAME_POOL_FRAMES <= MM_FRAME_POOL_MAX,
               "the frame pool has more frames than the allocator can hold");
_Static_assert(MM_FRAME_POOL_END <= MM_HEAP_START ||
               MM_FRAME_POOL_START >= MM_HEAP_END,
               "the frame pool overlaps the kernel heap");

void     frame_allocator_init(uint32_t start, uint32_t end);
uint32_t alloc_frame(void);
void     free_frame(uint32_t phys_addr);
uint32_t frame_count_free(void);

/* ── Memory of user programs (kernel/mm/user_memory.c) ─────────────
 *
 * Each program has its own pages, and all programs use the same addresses. One
 * frame holds the table of these pages. Its address names the memory, and 0
 * means no memory.
 *
 * user_memory_new returns memory without pages, or 0 if no frame is free.
 *
 * user_memory_add gives the memory the page at addr, filled with zeros. The
 * program can read it, and write to it only if writable is true. It returns the
 * frame, so that the kernel can fill it, or 0 if no frame is free, addr is not a
 * page for user programs, or the memory already has that page.
 *
 * user_memory_has is true if a program with this memory can read each byte of
 * [addr, addr + size), and addr is a multiple of align. The kernel stops when it
 * reads a page that is not there, or a misaligned word on ARM. So ask this before
 * the kernel uses an address from a program.
 *
 * user_memory_use makes the CPU use this memory, and no other. With 0, an access
 * to an address for user programs gives a fault, also in the kernel.
 *
 * user_memory_free returns all frames. The CPU must not use the memory. */
uint32_t user_memory_new(void);
uint32_t user_memory_add(uint32_t memory, uint32_t addr, bool writable);
bool     user_memory_has(uint32_t memory, uintptr_t addr, size_t size, size_t align);
void     user_memory_use(uint32_t memory);
void     user_memory_free(uint32_t memory);

/* The most frames that one program can have, with its stack and its table. */
#define MM_USER_FRAMES_MAX 64u

/* ── MMU enable (Phase 3 B3) ──────────────────────────────────────
 *
 * Identity-maps kernel + device window using 1 MB sections, sets DACR
 * and TTBR0, invalidates TLB and caches, then sets SCTLR.M. Must be
 * called AFTER any subsystem that touches a fixed physical address
 * (vectors, stacks, device drivers) has initialised — they're mapped
 * in the static table, but the MMU only starts enforcing translations
 * after this returns.
 *
 * Caches stay off in B3 (B4/Phase 4 enables them once page tables are
 * stable). Half-MMU is unbootable, so this is a single atomic op —
 * either everything is set up and the kernel survives the next
 * instruction fetch, or the kernel takes a fault that can't be
 * diagnosed without JTAG. On non-ARM builds it's a no-op stub. */
void arm_mmu_init(void);

/* ── x86 paging (Phase 3 B2) ──────────────────────────────────────
 *
 * Maps the first 4 MB and the kernel heap, each address to itself, for the kernel
 * only. Everything else faults until user_memory_use opens the memory of a
 * program. Call it when the IDT is ready, so that a mistake in the map gives a
 * report. x86 only. */
void x86_paging_init(void);

/* Who may use the page that holds va, as the page directory says it. For the
 * pages of a program, see user_memory_has. */
#define X86_PAGE_UNMAPPED (-1)
#define X86_PAGE_KERNEL   0
#define X86_PAGE_USER     1
int x86_page_access(uint32_t va);

/* ── User/kernel separation enforcement (Phase 3 B4) ──────────────
 *
 * After arm_mmu_init, the 1 MB sections of the kernel, its heap and its
 * devices are AP=01 (kernel-only). DACR=Client makes the CPU enforce this:
 * user code that reaches for one of them takes a data abort.
 *
 * arm_section_get_ap returns the AP bits of the section that holds va, or -1 if
 * va is not in a section. The memory of a program has no sections. */
int  arm_section_get_ap(uint32_t va);
#define MMU_AP_KERNEL_ONLY  1u

#endif /* MEMORY_H */