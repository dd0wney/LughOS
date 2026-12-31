#include "lugh.h"
#include "interrupt.h"

/* Which floating-point registers a user program can use: those of x87 and MMX,
 * and no others. A task switch saves exactly these (context_switch.S), so any
 * other register would carry data from one program to the next. */

#define CR0_MP     0x00000002u  /* with TS clear, this changes nothing */
#define CR0_EM     0x00000004u  /* no unit: each use is an exception */
#define CR0_TS     0x00000008u  /* the same, until the kernel clears it */
#define CR0_NE     0x00000020u  /* report an x87 error as exception 16 */
#define CPUID_FXSR 0x01000000u  /* the CPU has fxsave and fxrstor */

uint32_t x86_has_fxsr;

/* The boot loader can leave any state, so set each bit. */
void x86_fpu_init(void) {
    uint32_t cr0;
    uint32_t eax = 1u;
    uint32_t edx;

    /* Without NE, an x87 error is an external interrupt that nothing handles,
     * and the CPU would wait for it forever. */
    __asm__ volatile("movl %%cr0, %0" : "=r"(cr0));
    cr0 = (cr0 & ~(CR0_EM | CR0_TS)) | CR0_MP | CR0_NE;
    __asm__ volatile("movl %0, %%cr0" : : "r"(cr0));

    /* Each bit turns on an extension, and many of them add registers: SSE, AVX,
     * protection keys. The kernel needs none here. Paging sets its own later. */
    __asm__ volatile("movl %0, %%cr4" : : "r"(0u));

    __asm__ volatile("cpuid" : "+a"(eax), "=d"(edx) : : "ebx", "ecx");
    x86_has_fxsr = edx & CPUID_FXSR;

    __asm__ volatile("fninit");
}
