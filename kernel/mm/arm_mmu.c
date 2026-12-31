#include "lugh.h"
#include "memory.h"

/* Cross-arch MMU surface (Phase 3 B3 + B4 + B5).
 *
 * Despite the file name, this is the central per-arch MMU dispatcher:
 *   __arm__  — real implementation (B3 enable + B4 AP enforcement).
 *   __i386__ — kernel/arch/x86/paging.c.
 *   __riscv  — Sv32/Sv39 not implemented; the stubs below are the
 *              B5 deliverable so `make riscv` compiles. Runtime is
 *              no-op: kernel runs without MMU on RISC-V for now.
 *
 * All three architectures expose arm_mmu_init and arm_section_get_ap, so
 * kmain doesn't need per-arch `#if` ladders around the call sites, and
 * user_memory_use, which the task switch calls.
 *
 * The historical name `arm_mmu.c` predates B5; renaming to mm/mmu.c
 * would be cleaner but churns Makefile + git history without buying
 * anything functional. Deferred to Phase 4 cleanup.
 *
 * ─── original B3 design notes ───
 *
 */
/* ARMv5TE MMU enable (Phase 3 B3) — atomic single-commit per advisor:
 * the kernel cannot run "half-MMU." Every region the kernel will touch
 * after enable MUST be mapped before SCTLR.M is set, and DACR must be
 * non-zero, and TLB+caches must be invalidated — anything missing and
 * the kernel takes a fault that can't be diagnosed without JTAG.
 *
 * ## Choices (and why)
 *
 * **1 MB sections for the kernel.** A 4096-entry L1 table covers the full
 * 4 GB VA space in 1 MB chunks. The kernel and a device window are
 * sections. User memory is four entries, and each names a coarse page
 * table (4 KB pages) of the program that runs. So a task switch changes
 * only these four. This works with one CPU: a second one would need its
 * own L1 table.
 *
 * **Identity mapping.** VA == PA for every entry. The kernel keeps
 * running on the same physical memory after MMU enable; we just buy
 * the protection that any unmapped address now faults. Higher-half
 * virtual layout is a multi-week side quest the advisor warned against.
 *
 * **DACR = all-Client (0x55555555).** The CPU checks the AP bits of each
 * access.
 *
 * **Caches stay OFF.** SCTLR.C and SCTLR.I remain 0. The ARM926 finds cache
 * data by virtual address, and all programs use the same addresses. So
 * whoever turns the caches on must clean and invalidate them in
 * user_memory_use, or a program finds the data of another one.
 *
 * **Static, 16 KB-aligned L1 table.** TTBR0 requires a 16 KB-aligned
 * base. A static array with __attribute__((aligned(16384))) gets us
 * that without dragging the frame allocator into the bootstrap path.
 * Table itself is 16 KB; this commit therefore burns 16 KB of BSS.
 *
 * ## Mapping plan
 *
 *   L1[0..3]   →  PA 0x00000000..0x003FFFFF (4 MB)
 *                vectors at 0, kernel image, BSS, per-mode stacks,
 *                frame allocator pool.
 *   L1[4..7]   →  the pages of the program that runs, or invalid.
 *   L1[8]      →  PA 0x00800000..0x008FFFFF, the kernel heap.
 *   L1[0x101]  →  PA 0x10100000..0x101FFFFF (1 MB)
 *                contains VIC (0x10140000), SP804 (0x101E2000),
 *                PL011 UART0 (0x101F1000), PL011 UART1 (0x101F2000).
 *   all other  →  invalid (any access faults — that's the protection)
 *
 * ## Section descriptor format (ARMv5)
 *   [31:20] section base (1 MB aligned)
 *   [19:12] SBZ
 *   [11:10] AP
 *   [9]     IMP / SBZ
 *   [8:5]   Domain (we use 0)
 *   [4]     IMP (was XN on later archs — must be 0 on v5)
 *   [3]     C (cacheable) — 0 since caches off
 *   [2]     B (bufferable) — 0
 *   [1:0]   type = 0b10 (section)
 *
 * ## Coarse page table descriptor (ARMv5)
 *   [31:10] address of the table (1 KB, 256 entries)
 *   [8:5]   Domain (we use 0)
 *   [4]     must be 1 on the ARM926
 *   [1:0]   type = 0b01 */

/* AP encodings (ARMv5, with SCTLR.S = SCTLR.R = 0):
 *   0b00  no access (always faults)
 *   0b01  privileged RW, user no access  — kernel sections
 *   0b10  privileged RW, user RO         — code and constants of a program
 *   0b11  privileged RW, user RW         — data and stack of a program
 * Combined with DACR=Client per domain, these bits are enforced by
 * the MMU. The last two are in the pages of kernel/mm/user_memory.c. */
#define AP_KERNEL_ONLY  1u

#define SECTION_DESCRIPTOR(addr, ap) \
    (((addr) & 0xFFF00000u) | ((ap) << 10) | (0u << 5) | 0x2u)
#define COARSE_TABLE_DESCRIPTOR(addr) ((addr) | 0x11u)
#define COARSE_TABLE_SIZE 0x400u

/* 4096 entries × 4 bytes = 16 KB. Alignment must match TTBR0's
 * 16 KB requirement on ARMv5. Lives in BSS, zero-initialised.
 *
 * Guarded: every user of this table is inside an __arm__ block, so on
 * x86 and RISC-V it was an unused static and -Werror=unused-variable
 * failed the build for both targets. */
#ifdef __arm__
static uint32_t l1_page_table[4096] __attribute__((aligned(16384)));
#endif

#ifdef __arm__

static inline void mmu_set_ttbr0(const uint32_t *table) {
    __asm__ volatile(
        "mcr p15, 0, %0, c2, c0, 0"
        : : "r"(table) : "memory");
}

static inline void mmu_set_dacr(uint32_t dacr) {
    __asm__ volatile(
        "mcr p15, 0, %0, c3, c0, 0"
        : : "r"(dacr) : "memory");
}

static inline void mmu_invalidate_tlb_and_caches(void) {
    uint32_t zero = 0u;
    /* Invalidate I-cache (entire) */
    __asm__ volatile("mcr p15, 0, %0, c7, c5, 0" : : "r"(zero) : "memory");
    /* Invalidate D-cache (entire). ARM926 supports this via c7,c6,0 */
    __asm__ volatile("mcr p15, 0, %0, c7, c6, 0" : : "r"(zero) : "memory");
    /* Invalidate unified TLB */
    __asm__ volatile("mcr p15, 0, %0, c8, c7, 0" : : "r"(zero) : "memory");
}

static inline uint32_t sctlr_read(void) {
    uint32_t v;
    __asm__ volatile("mrc p15, 0, %0, c1, c0, 0" : "=r"(v));
    return v;
}

static inline void sctlr_write(uint32_t v) {
    __asm__ volatile(
        "mcr p15, 0, %0, c1, c0, 0\n\t"
        /* Pipeline-drain NOPs so the next fetched instruction sees
         * the new MMU state. ARMv5 has no DSB/ISB; three NOPs is the
         * canonical "wait for CP15 write to take effect" pattern. */
        "nop\n\t"
        "nop\n\t"
        "nop"
        : : "r"(v) : "memory");
}

/* Read a section's current AP bits. Returns -1 if the L1 entry is
 * invalid or not a section descriptor (i.e. nothing to inspect). */
int arm_section_get_ap(uint32_t va) {
    uint32_t idx = va >> 20;
    if (idx >= 4096u) return -1;
    if (l1_page_table[idx] == 0u) return -1;
    if ((l1_page_table[idx] & 0x3u) != 0x2u) return -1;
    return (int)((l1_page_table[idx] >> 10) & 0x3u);
}

/* The four coarse tables of a program follow each other in one frame. */
void user_memory_use(uint32_t memory) {
    for (uint32_t i = 0u; i < (MM_USER_REGION_END - MM_USER_LOAD_BASE) >> 20; i++) {
        l1_page_table[(MM_USER_LOAD_BASE >> 20) + i] =
            memory != 0u ? COARSE_TABLE_DESCRIPTOR(memory + i * COARSE_TABLE_SIZE) : 0u;
    }
    /* Make the CPU forget the old pages: invalidate the complete TLB. */
    const uint32_t zero = 0u;
    __asm__ volatile("mcr p15, 0, %0, c8, c7, 0" : : "r"(zero) : "memory");
}
#endif /* __arm__ */

void arm_mmu_init(void) {
#ifdef __arm__
    /* 1. Build the L1 page table. */
    uint32_t i;
    for (i = 0u; i < 4096u; i++) {
        l1_page_table[i] = 0u;
    }
    /* Sections 0–3 ([0x000000–0x400000)): kernel image, BSS, per-mode
     * stacks, frame allocator pool. Kernel-only — user mode faults. */
    for (i = 0u; i < 4u; i++) {
        l1_page_table[i] = SECTION_DESCRIPTOR(i * 0x100000u, AP_KERNEL_ONLY);
    }
    /* Sections 4–7 ([0x400000–0x800000)) stay invalid until user_memory_use
     * opens the memory of a program. */
    /* Section 8 ([0x800000–0x8FFFFF)): the kernel heap that alloc_memory
     * carves blocks from. Bounds come from MM_HEAP_START/MM_HEAP_END
     * in include/memory.h; the loop below covers whatever range those
     * name, so moving the heap does not silently unmap it. */
    for (i = (MM_HEAP_START >> 20); i < ((MM_HEAP_END + 0xFFFFFu) >> 20); i++) {
        l1_page_table[i] = SECTION_DESCRIPTOR(i * 0x100000u, AP_KERNEL_ONLY);
    }

    /* Map device window 0x10100000–0x101FFFFF (one section covers
     * VIC, SP804, PL011 UART0, PL011 UART1). Kernel-only. */
    l1_page_table[0x101] = SECTION_DESCRIPTOR(0x10100000u, AP_KERNEL_ONLY);

    /* 2. Set TTBR0 first — before MMU is enabled, the CPU mustn't see
     * a stale base register. */
    mmu_set_ttbr0(l1_page_table);

    /* 3. DACR: all 16 domains in Client mode. AP bits ENFORCED.
     * Kernel sections (AP=01) trap on user access. B3 used
     * Manager mode (0xFFFFFFFF, AP bypassed) — B4's switch to Client
     * mode is what makes user/kernel separation actually load-bearing. */
    mmu_set_dacr(0x55555555u);

    /* 4. Flush stale TLB entries and any cache lines left from boot
     * (caches were never enabled, but be defensive). */
    mmu_invalidate_tlb_and_caches();

    /* 5. Enable MMU bit (SCTLR.M). Caches stay off (C, I bits clear).
     * V bit (high vectors) stays clear — we cleared it in boot_arm.S
     * and the vector table is identity-mapped at 0x00000000. */
    uint32_t sctlr = sctlr_read();
    sctlr |=  (1u << 0);   /* M = 1: MMU enable */
    sctlr &= ~(1u << 2);   /* C = 0: D-cache disabled */
    sctlr &= ~(1u << 12);  /* I = 0: I-cache disabled */
    sctlr &= ~(1u << 13);  /* V = 0: low vectors */
    sctlr_write(sctlr);

    /* From this point onward, every memory access is translated.
     * Identity mapping means the kernel sees the same addresses as
     * before, but unmapped accesses now fault into arm_dabort_panic
     * or arm_pabort_panic (boot_arm.S vector → exceptions.S). */
    log_message(LOG_INFO,
        "ARM MMU enabled: TTBR0=0x%X DACR=0x55555555 SCTLR.M=1 "
        "(kernel sections 0-3+8+0x101 AP=01)\n",
        (uint32_t)(uintptr_t)l1_page_table);
#else
    /* On non-ARM builds this is a no-op — the symbol exists so kmain
     * can call it unconditionally. Architecture-specific MMU enable
     * for x86 (B2) and RISC-V (B5) live in their own files. */
    log_message(LOG_DEBUG, "arm_mmu_init: not ARM, skipping\n");
#endif
}

#ifndef __arm__
/* Non-ARM stub so memory.h's declaration can be called unconditionally
 * from arch-neutral code. */
int arm_section_get_ap(uint32_t va) { (void)va; return -1; }
#endif

#ifdef __riscv
/* The MMU is off, and no program has memory of its own. */
void user_memory_use(uint32_t memory) { (void)memory; }
#endif
