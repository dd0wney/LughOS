#include "lugh.h"
#include "interrupt.h"

struct gdt_entry {
    uint16_t limit_lo;
    uint16_t base_lo;
    uint8_t  base_mid;
    uint8_t  access;
    uint8_t  granularity;   /* high nibble: flags; low nibble: limit[19:16] */
    uint8_t  base_hi;
} __attribute__((packed));

struct gdt_ptr {
    uint16_t limit;
    uint32_t base;
} __attribute__((packed));

/* 32-bit task state segment. LughOS switches tasks in software, so the CPU
 * reads only ss0 and esp0 from it: the stack to use when an interrupt or a
 * system call arrives while user code runs. */
struct tss {
    uint32_t link;
    uint32_t esp0, ss0;
    uint32_t unused[22];
    uint16_t trap;
    uint16_t iomap_base;
} __attribute__((packed));

_Static_assert(sizeof(struct tss) == 104, "the CPU defines the TSS layout");

#define KERNEL_DATA_SELECTOR 0x10u
#define TSS_SELECTOR         0x28u

static struct gdt_entry gdt_entries[6] __attribute__((aligned(8)));
static struct gdt_ptr   gdt_ptr;
static struct tss       tss __attribute__((aligned(8)));

/* Defined in gdt_load.S */
extern void gdt_flush(struct gdt_ptr *ptr);

static void gdt_set_entry(uint32_t idx, uint32_t base, uint32_t limit,
                           uint8_t access, uint8_t gran) {
    gdt_entries[idx].base_lo    = (uint16_t)(base  & 0xFFFF);
    gdt_entries[idx].base_mid   = (uint8_t)((base  >> 16) & 0xFF);
    gdt_entries[idx].base_hi    = (uint8_t)((base  >> 24) & 0xFF);
    gdt_entries[idx].limit_lo   = (uint16_t)(limit & 0xFFFF);
    gdt_entries[idx].granularity = (uint8_t)(((limit >> 16) & 0x0F) | (gran & 0xF0));
    gdt_entries[idx].access     = access;
}

static uint16_t read_cs(void) {
    uint16_t cs;
    __asm__ volatile("movw %%cs, %0" : "=r"(cs));
    return cs;
}

void gdt_init(void) {
    gdt_ptr.limit = (uint16_t)(sizeof(gdt_entries) - 1);
    gdt_ptr.base  = (uint32_t)&gdt_entries;

    /* access: P(1) DPL(xx) S(1) Type(xxxx)   gran: G(1) D/B(1) L(0) AVL(0) limit[19:16] */
    gdt_set_entry(0, 0, 0,        0x00, 0x00); /* 0x00: null descriptor   */
    gdt_set_entry(1, 0, 0xFFFFF,  0x9A, 0xCF); /* 0x08: kernel code       */
    gdt_set_entry(2, 0, 0xFFFFF,  0x92, 0xCF); /* 0x10: kernel data       */
    gdt_set_entry(3, 0, 0xFFFFF,  0xFA, 0xCF); /* 0x18: user code  DPL=3  */
    gdt_set_entry(4, 0, 0xFFFFF,  0xF2, 0xCF); /* 0x20: user data  DPL=3  */

    /* Not a code or data segment (S=0), so limit is in bytes (G=0). An I/O map
     * that starts at the limit means that user code may use no port. */
    tss.ss0        = KERNEL_DATA_SELECTOR;
    tss.iomap_base = (uint16_t)sizeof(tss);
    gdt_set_entry(5, (uint32_t)&tss, sizeof(tss) - 1u, 0x89, 0x00); /* 0x28 */

    gdt_flush(&gdt_ptr);
    __asm__ volatile("ltr %w0" : : "r"(TSS_SELECTOR));
    /* No local descriptor table. The default one is the memory at address 0,
     * and a user program could load a segment from there. */
    __asm__ volatile("lldt %w0" : : "r"(0));
    log_message(LOG_INFO, "GDT installed, CS=0x%x\n", (unsigned int)read_cs());
}

void tss_set_kernel_stack(uint32_t top) {
    tss.esp0 = top;
}
