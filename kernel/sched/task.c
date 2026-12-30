#include "lugh.h"
#include "capabilities.h"
#include "interrupt.h"
#include "auditor.h"
#include "hardware.h"

extern scheduler_ops_t rr_scheduler;

/* Static task table per NASA Power of Ten rule 5 (no dynamic allocation
 * after init) and rule 2 (statically determinable upper bound). The
 * kernel task lives in slot 0 — Phase 3 A1 made this the single source
 * of truth so the scheduler doesn't maintain a parallel copy. */
static task_t tasks[MAX_TASKS];
static uint32_t task_count = 0;

/* Per-task kernel-mode stacks (Phase 3 A2). MAX_RUNNABLE caps how many
 * tasks can be concurrently schedulable; tasks created beyond that cap
 * get kernel_stack_top = 0 and are not eligible for context switching.
 * 8 × 16 KB = 128 KB static — comfortably bounded for an MVP, easy to
 * raise later if needed.
 *
 * 16-byte alignment matches AAPCS stack requirements on ARM (and is
 * over-aligned for x86, which is fine). */
#define MAX_RUNNABLE      8u
#define KERNEL_STACK_SIZE 16384u

static uint8_t kernel_stacks[MAX_RUNNABLE][KERNEL_STACK_SIZE]
    __attribute__((aligned(16)));

/* Assign the next available stack slot to a task. Returns the TOP
 * address (high end, since stacks grow down) or 0 if none free. */
static uint32_t assign_kernel_stack(uint32_t slot) {
    if (slot >= MAX_RUNNABLE) return 0u;
    return (uint32_t)(uintptr_t)&kernel_stacks[slot][KERNEL_STACK_SIZE];
}

/* current_task points into tasks[] above (NOT a free-standing static).
 * Same address as the scheduler walks, so context switches and cap
 * checks operate on identical state. */
task_t* current_task = NULL;

/* Monotonic task-id allocator. Task id 0 is reserved as "no task".
 * Wraps deterministically — the table is sized MAX_TASKS so id reuse
 * after a full cycle is acceptable for this MVP. */
static uint32_t next_task_id = 1u;
static uint32_t allocate_task_id(void) {
    uint32_t id = next_task_id;
    next_task_id = (next_task_id == 0xFFFFFFFFu) ? 1u : (next_task_id + 1u);
    return id;
}

void task_init(void) {
    /* Boot the root task into tasks[0] with CAP_ALL in domain 0.
     * Everything subsequent (auditor, scheduler channels, user_init_task)
     * is created under this identity. The scheduler iterates tasks[]
     * including this slot, but kernel_task's state stays RUNNING so
     * the round-robin walker doesn't accidentally schedule it. */
    task_t* kt = &tasks[0];
    kt->task_id          = allocate_task_id();
    kt->priority         = 0;
    kt->cap_mask         = CAP_ALL;
    kt->domain           = 0u;
    kt->state            = TASK_RUNNING;
    kt->deadline         = 0u;
    kt->kernel_stack_top = assign_kernel_stack(0u);
    /* kernel_task is already running on the boot SVC stack; it has no
     * saved context until something switches *away* from it. */
    kt->saved_sp         = 0u;
    /* Root of the lineage tree — every other task has a real parent. */
    kt->parent_task_id   = TASK_PARENT_NONE;
    task_count = 1u;
    current_task = kt;
    log_message(LOG_INFO,
        "Task subsystem: kernel_task ready (id=%u, caps=0x%X, domain=%u, stack_top=0x%X, parent=0x%X)\n",
        kt->task_id, kt->cap_mask, kt->domain, kt->kernel_stack_top, kt->parent_task_id);
}

/* ── Public accessors for the unified task table ──────────────────
 * The scheduler operates on this table directly (Phase 3 A1). */

task_t* task_table(void) {
    return tasks;
}

int task_table_count(void) {
    return (int)task_count;
}

task_t* task_find(uint32_t id) {
    if (id == 0u) return NULL;        /* 0 is reserved "no task" */
    for (uint32_t i = 0; i < task_count; i++) {
        if (tasks[i].task_id == id) return &tasks[i];
    }
    return NULL;
}

/* create_task: install a new task into the table.
 *
 * Capability inheritance is BOUNDED NARROWING — the new task receives
 * (spec->cap_mask & current_task->cap_mask). The caller can request
 * any subset of the parent's caps and will get exactly that, but
 * cannot widen beyond what the parent holds. This is the Capsicum
 * invariant: no descendant ever acquires a cap the root didn't grant.
 *
 * Cross-domain task creation additionally requires CAP_CROSS_DOMAIN
 * in the parent, mirroring the ipc_connect rule.
 *
 * spec is mutated on success: task_id, cap_mask, state are written back
 * so the caller can use spec as the live task descriptor. */
int create_task(task_t* spec) {
    if (spec == NULL) {
        log_message(LOG_ERROR, "create_task: NULL spec\n");
        return -1;
    }
    if (current_task == NULL) {
        log_message(LOG_ERROR, "create_task: task_init not called\n");
        return -2;
    }
    if (task_count >= MAX_TASKS) {
        log_message(LOG_ERROR, "create_task: table full (%u)\n",
            (unsigned int)MAX_TASKS);
        return -3;
    }
    if (spec->domain != current_task->domain &&
        !(current_task->cap_mask & CAP_CROSS_DOMAIN)) {
        log_message(LOG_ERROR,
            "create_task: cross-domain denied (parent_dom=%u, child_dom=%u)\n",
            current_task->domain, spec->domain);
        return -4;
    }

    uint32_t effective_caps = spec->cap_mask & current_task->cap_mask;
    if (effective_caps != spec->cap_mask) {
        log_message(LOG_WARNING,
            "create_task: caps narrowed 0x%X -> 0x%X (parent=0x%X)\n",
            spec->cap_mask, effective_caps, current_task->cap_mask);
    }

    uint32_t slot = task_count++;
    task_t* t = &tasks[slot];
    t->task_id          = allocate_task_id();
    t->priority         = spec->priority;
    t->cap_mask         = effective_caps;
    t->domain           = spec->domain;
    /* It has no code yet, and a user program can create such tasks. The
     * scheduler must not give them turns, and nothing may switch to one: that
     * would jump to address 0 in kernel mode. task_setup_initial_frame makes
     * the task ready. */
    t->state            = TASK_BLOCKED;
    t->deadline         = spec->deadline;
    t->kernel_stack_top = assign_kernel_stack(slot);
    t->saved_sp         = 0u;
    /* Lineage: every task created via this path has a parent (the
     * caller of create_task). The kernel root task in task_init()
     * is the only TASK_PARENT_NONE; everyone else points back into
     * the tasks[] table by id. */
    t->parent_task_id   = current_task->task_id;

    if (t->kernel_stack_top == 0u) {
        log_message(LOG_WARNING,
            "create_task: task %u exceeds MAX_RUNNABLE=%u; no kernel stack "
            "(task created but not schedulable until A4 lifecycle lands)\n",
            t->task_id, (unsigned int)MAX_RUNNABLE);
    }

    /* Mirror the assigned values back into spec so the caller can use
     * it as the task descriptor without re-fetching from the table. */
    spec->task_id          = t->task_id;
    spec->cap_mask         = t->cap_mask;
    spec->state            = t->state;
    spec->kernel_stack_top = t->kernel_stack_top;
    spec->parent_task_id   = t->parent_task_id;

    log_message(LOG_INFO,
        "Created task id=%u priority=%d caps=0x%X domain=%u stack_top=0x%X parent=%u\n",
        t->task_id, t->priority, t->cap_mask, t->domain, t->kernel_stack_top,
        t->parent_task_id);

    /* TASK_CREATE telemetry (Phase 3 J1). Synchronous emission — no ring
     * — because lineage events are rare and the energy model needs them
     * to land strictly before any subsequent event that references the
     * new task_id. */
    auditor_task_create(t->task_id, t->parent_task_id, t->cap_mask,
                        t->domain, t->priority, t->kernel_stack_top);
    return 0;
}

/* ── Phase 3 A5: scheduler helpers ─────────────────────────────────
 *
 * task_setup_initial_frame prepares a never-run task so the first
 * arm_context_switch INTO it lands at the entry function. The frame
 * matches what arm_context_switch's `pop {r4-r11, lr}` expects to
 * find: 9 words on the stack (low addr → high) holding r4..r11..lr.
 * We zero the GPRs and put `entry` at the lr slot, so the matching
 * `bx lr` at the end of the switch jumps to `entry()`.
 *
 * x86 frame would mirror this (push ebp/edi/esi/ebx + ret addr). Both
 * arches share the same `saved_sp` field; the per-arch shape lives in
 * context_switch.S. */
/* Build the synthetic stack frame a never-yet-run task is resumed from.
 *
 * The layout MUST mirror what the target architecture's context switch
 * pops, register for register. It used to build the ARM frame on every
 * architecture. On x86 the switch popped four zero words as ebp/edi/esi/ebx
 * and then `ret`-ed into a fifth zero word, so the first yield to a fresh
 * task jumped to address 0:
 *
 *   EXCEPTION 6 (Invalid Opcode) err=0x0 eip=0x00000003 cs=0x08
 *
 * The x86 build did not compile at all, so nothing ever ran this path. */
void task_setup_initial_frame(task_t* t, task_entry_fn entry) {
    if (t == NULL || t->kernel_stack_top == 0u || entry == NULL) return;
    uint32_t* sp = (uint32_t*)(uintptr_t)t->kernel_stack_top;

#if defined(__arm__)
    /* arm_context_switch ends in `pop {r4-r11, lr}`, which loads in
     * ascending register order from ascending addresses. lr therefore
     * sits at the HIGH end of the frame and r4 at the LOW end. */
    *--sp = (uint32_t)(uintptr_t)entry; /* lr  */
    *--sp = 0u;                          /* r11 */
    *--sp = 0u;                          /* r10 */
    *--sp = 0u;                          /* r9  */
    *--sp = 0u;                          /* r8  */
    *--sp = 0u;                          /* r7  */
    *--sp = 0u;                          /* r6  */
    *--sp = 0u;                          /* r5  */
    *--sp = 0u;                          /* r4  */
#elif defined(__i386__)
    /* x86_context_switch ends in `popl ebp; popl edi; popl esi; popl ebx;
     * ret`. Each pop reads upward from ESP, and `ret` then consumes one
     * more word as the return address. So the entry point sits at the
     * HIGH end and ebp at the LOW end — five words, not nine. */
    *--sp = (uint32_t)(uintptr_t)entry; /* return address consumed by ret */
    *--sp = 0u;                          /* ebx */
    *--sp = 0u;                          /* esi */
    *--sp = 0u;                          /* edi */
    *--sp = 0u;                          /* ebp */
#else
    /* No context switch exists for this architecture yet (RISC-V has no
     * context_switch.S). Leave saved_sp at 0 — task_yield already refuses
     * to switch to a task with no saved frame, and refusing is far better
     * than resuming onto a frame no switch code agrees with. */
    (void)entry;
    (void)sp;
    t->saved_sp = 0u;
    return;
#endif

    t->saved_sp = (uint32_t)(uintptr_t)sp;
    t->state    = TASK_READY;
}

/* Switch to next, and return when something switches back. The interrupt state
 * and the register set move together, so interrupts are masked across the
 * switch. */
static void switch_to(task_t* next) {
#if defined(__arm__)
    spl_t old = splhigh();
    arm_context_switch(current_task, next);
    splx(old);
#elif defined(__i386__)
    spl_t old = splhigh();
    uint32_t flags;
    __asm__ volatile("pushfl; popl %0" : "=r"(flags));
    tss_set_kernel_stack(next->kernel_stack_top);
    x86_context_switch(current_task, next);
    /* splx restores the PIC mask only. The switch back can come from an
     * exception, which clears the interrupt flag. */
    __asm__ volatile("pushl %0; popfl" : : "r"(flags) : "memory", "cc");
    splx(old);
#else
    (void)next;
#endif
}

bool task_checks = false;

static bool in_stack(uint32_t sp, uint32_t top) {
    return top != 0u && sp >= top - KERNEL_STACK_SIZE && sp < top;
}

/* The kernel task runs on the boot stack, and not on one from the table. */
static bool in_stack_of(const task_t* t, uint32_t sp) {
    if (t != &tasks[0]) return in_stack(sp, t->kernel_stack_top);
    const uint32_t first = (uint32_t)(uintptr_t)&kernel_stacks[0][0];
    return sp != 0u && (sp < first || sp >= first + sizeof(kernel_stacks));
}

const char* task_table_error(void) {
    if (current_task < &tasks[0] || current_task >= &tasks[task_count])
        return "the current task is not in the table";
    /* A task that ends still has the CPU until the next switch. */
    if (current_task->state != (uint64_t)TASK_RUNNING &&
        current_task->state != (uint64_t)TASK_TERMINATED)
        return "the current task does not run";
    if (!in_stack_of(current_task, (uint32_t)(uintptr_t)__builtin_frame_address(0)))
        return "the CPU is on the stack of a different task";
    for (uint32_t i = 0u; i < task_count; i++) {
        const task_t* t = &tasks[i];
        if (t == current_task) continue;
        if (t->state == (uint64_t)TASK_RUNNING) return "more than one task runs";
        if (t->state == (uint64_t)TASK_READY && !in_stack_of(t, t->saved_sp))
            return "a ready task has no saved stack pointer in its own stack";
    }
    return NULL;
}

static void check_tasks(void) {
    if (!task_checks) return;
    const char* error = task_table_error();
    if (error == NULL) return;
    log_message(LOG_FATAL, "PANIC: task table: %s\n", error);
    cpu_halt();
}

/* Cooperative yield: ask the scheduler for the next runnable task and
 * switch into it. No-op if the scheduler returns the same task or has
 * none runnable. */
void task_yield(void) {
    if (current_task == NULL || rr_scheduler.schedule == NULL) return;
    check_tasks();  /* the first run of a task does not come through the end */
    task_t* prev = current_task;
    uint32_t next_id = 0u;
    int rv = rr_scheduler.schedule(NULL, 0, &next_id);
    if (rv != 0) return;
    if (next_id == prev->task_id) return;
    task_t* next = task_find(next_id);
    if (next == NULL) return;
    if (next->saved_sp == 0u) {
        log_message(LOG_WARNING,
            "task_yield: target task %u has no saved frame (saved_sp=0)\n",
            next->task_id);
        return;
    }
    switch_to(next);
    check_tasks();
}

/* The task that waits in task_run, or NULL. */
static task_t* supervisor = NULL;

int task_run(task_t* t, task_entry_fn entry) {
    if (t == NULL || entry == NULL || current_task == NULL ||
        t == current_task || supervisor != NULL) {
        return -1;
    }
#if defined(__riscv)
    /* There is no context switch yet, so the task takes over this stack, and
     * the system halts when it ends. */
    current_task = t;
    entry();
    return -1;
#else
    task_setup_initial_frame(t, entry);
    if (t->saved_sp == 0u) return -1;     /* it has no kernel stack */

    supervisor = current_task;
    supervisor->state = TASK_BLOCKED;
    t->state = TASK_RUNNING;
    switch_to(t);
    current_task->state = TASK_RUNNING;
    supervisor = NULL;
    return 0;
#endif
}

void task_end_current(int exit_code) {
    if (supervisor == NULL || current_task == supervisor) {
        log_message(LOG_FATAL, "PANIC: a task ended, and no task waits for it\n");
        cpu_halt();
    }
    /* The record goes out before the state changes, so that a reader of the
     * audit stream can still look up the task. */
    auditor_task_exit(current_task->task_id, exit_code);
    current_task->state = TASK_TERMINATED;
    /* Go directly to the supervisor. The scheduler could pick a task that this
     * program created. */
    switch_to(supervisor);
    cpu_halt();     /* not reached: nothing switches to a task that ended */
}

/* Phase 4 F1: backfill the kernel_task creation event.
 *
 * task_init() runs before auditor_init(), so the auditor_task_create
 * call J1 placed at the end of create_task() never fires for the
 * root task — task_init() doesn't even go through create_task(). The
 * audit stream therefore had no record for task_id=1, even though
 * every other task references it as parent_task_id=1.
 *
 * J9's reconstruct_graph.py documented this as a known limitation.
 * The clean fix: main.c calls this right after auditor_init() (and
 * before anything else that might emit a record), so the synthetic
 * TASK_CREATE for kernel_task is the first record in the stream. */
void task_emit_kernel_create_event(void) {
    if (task_count == 0u || current_task == NULL) return;
    task_t *kt = &tasks[0];
    auditor_task_create(kt->task_id, kt->parent_task_id, kt->cap_mask,
                        kt->domain, kt->priority, kt->kernel_stack_top);
}
