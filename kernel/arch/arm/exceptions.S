/* ARM exception entry stubs.
 *
 * IRQ has a real save/restore/dispatch path. U, P and D end the user task
 * that caused them. Everything else, and U, P and D from the kernel, is a
 * panic that writes a single-letter code to PL011 UART0 (`EXC:X\n`) and
 * busy-loops. The panic path does direct MMIO with no function calls —
 * advisor caveat: a panic that re-enters the broken layer (log_message →
 * serial_log → fault) gives you nothing.
 *
 * Codes:
 *   U = Undefined instruction
 *   S = SVC / SWI (placeholder until init_syscall_arm wires a real path)
 *   P = Prefetch abort
 *   D = Data abort
 *   R = Reserved (vector 0x14)
 *   F = FIQ
 */

.section .text

#define PL011_DR 0x101F1000      @ UART0 data register on versatilepb

@ ── Panic stubs ───────────────────────────────────────────────────
@ Undefined instruction. LR_und is the address after it, and an instruction
@ has 2 bytes in Thumb state.
.global arm_undef_panic
arm_undef_panic:
    mrs   r1, spsr                  @ r1 = SPSR_und (pre-fault CPSR)
    sub   r0, lr, #4                @ r0 = faulting instruction VA
    tst   r1, #0x20                 @ T bit
    addne r0, r0, #2
    bl    arm_undef_diagnose        @ C: dumps "UNDEF: pc=... spsr=..."
    mov   r0, #'U'
    b     _arm_fault_end

.global arm_svc_panic
arm_svc_panic:
    mov r0, #'S'
    b   _arm_panic_print

@ Prefetch abort — capture fault PC + SPSR, dump via C helper, then loop.
@ Phase 4 F2 instrumentation: the EXC:P from the user_hello regression
@ now arrives with diagnostic info (faulting VA + pre-fault CPSR).
@ On ARMv5 the faulting instruction's address is LR_abt - 4.
.global arm_pabort_panic
arm_pabort_panic:
    sub  r0, lr, #4                 @ r0 = faulting instruction VA
    mrs  r1, spsr                   @ r1 = SPSR_abt (pre-fault CPSR)
    @ Make sure we have a usable abort-mode stack for the bl below.
    @ boot_arm.S set ABT SP at 0xE0000 with 64 KB headroom.
    bl   arm_pabort_diagnose        @ C: dumps "PABORT: pc=... cpsr=..."
    mov  r0, #'P'
    b    _arm_fault_end

@ Data abort — same idea but the fault VA is in DFAR (Data Fault
@ Address Register, CP15 c6,c0,0) and the status in DFSR (c5,c0,0).
@ LR_abt for data abort points past the faulting instruction +8 (ARMv5),
@ so the load-pair format is slightly different.
.global arm_dabort_panic
arm_dabort_panic:
    sub  r0, lr, #8                 @ r0 = faulting instruction VA
    mrc  p15, 0, r1, c6, c0, 0      @ r1 = DFAR (data fault address)
    mrc  p15, 0, r2, c5, c0, 0      @ r2 = DFSR (data fault status)
    mrs  r3, spsr                   @ r3 = SPSR_abt (pre-fault CPSR)
    bl   arm_dabort_diagnose        @ C: dumps full diagnosis
    mov  r0, #'D'
    b    _arm_fault_end

.global arm_reserved_panic
arm_reserved_panic:
    mov r0, #'R'
    b   _arm_panic_print

.global arm_fiq_panic
arm_fiq_panic:
    mov r0, #'F'
    b   _arm_panic_print

@ The end of each fault that a user program can cause. r0 = the code letter.
@ A fault of a user program ends only its task. SP_svc is the kernel stack of
@ that task, and the kernel had nothing in progress on it. The state of the
@ kernel after a fault of its own is unknown, so that stops the system.
_arm_fault_end:
    mrs  r1, spsr
    and  r1, r1, #0x1F
    cmp  r1, #0x10                  @ USR mode
    bne  _arm_panic_print
    msr  cpsr_c, #0xD3              @ SVC mode, I=1, F=1
    bl   arm_end_user_task          @ C: never returns

_arm_panic_print:
    @ Print "EXC:<code>\n" to PL011 UART0. 32-bit writes; the low byte
    @ goes to the FIFO. No FR.TXFF check — if bytes are dropped, fine.
    ldr r1, =PL011_DR
    mov r2, #'E'
    str r2, [r1]
    mov r2, #'X'
    str r2, [r1]
    mov r2, #'C'
    str r2, [r1]
    mov r2, #':'
    str r2, [r1]
    str r0, [r1]                 @ the single-letter code
    mov r2, #'\n'
    str r2, [r1]
1:  b   1b                       @ hang loudly

@ ── IRQ entry ─────────────────────────────────────────────────────
@ On IRQ entry the CPU saves CPSR→SPSR_irq, switches to IRQ mode with
@ I=1 (IRQs masked), and sets LR_irq = address-of-interrupted-instr + 4.
@ ARM convention requires the handler to subtract 4 before returning.
@
@ We save AAPCS volatile registers and the SPSR, then call into the
@ C dispatcher in vic.c. On return, restore SPSR + regs and pop into PC
@ with the `^` modifier — that atomically restores CPSR from SPSR.
@
@ After an interrupt of user code, a different task can run before this one
@ continues. All tasks share the IRQ stack, so the saved state first moves to
@ the kernel stack of the task. The kernel has nothing in progress there
@ while user code runs.
.global arm_irq_entry
arm_irq_entry:
    sub   lr, lr, #4                  @ adjust IRQ return address
    stmfd sp!, {r0-r3, r12, lr}       @ save AAPCS volatile regs + LR
    mrs   r0, spsr                    @ save SPSR (interrupted CPSR)
    stmfd sp!, {r0, r1}               @ r1 only keeps the stack aligned to 8
    bl    arm_irq_dispatch            @ C dispatcher in vic.c
    ldr   r0, [sp]
    and   r0, r0, #0x1F
    cmp   r0, #0x10                   @ USR mode
    bne   1f

    mov   r0, sp                      @ the 8 saved words
    add   sp, sp, #32
    msr   cpsr_c, #0xD3               @ SVC mode, I=1, F=1
    sub   sp, sp, #32
    ldmia r0!, {r1-r3, r12}
    stmia sp, {r1-r3, r12}
    ldmia r0, {r1-r3, r12}
    add   r0, sp, #16
    stmia r0, {r1-r3, r12}
    bl    task_user_interrupted       @ C: can switch, and returns later

1:  ldmfd sp!, {r0, r1}
    msr   spsr_cxsf, r0               @ restore SPSR
    ldmfd sp!, {r0-r3, r12, pc}^      @ ^ restores CPSR from SPSR

@ uint32_t arm_irq_stack_used(void): how many bytes the IRQ stack holds. Call it
@ in SVC mode.
.global arm_irq_stack_used
arm_irq_stack_used:
    mrs   r1, cpsr
    msr   cpsr_c, #0xD2               @ IRQ mode, I=1, F=1
    mov   r0, sp
    msr   cpsr_c, r1
    ldr   r1, =_irq_stack_top
    sub   r0, r1, r0
    bx    lr
