/* Host test for the task table (kernel/sched/task.c) and the scheduler
 * (services/scheduler/round_robin.c). It links the kernel's own i386 objects,
 * with the real context switch, so each task here runs on its kernel stack.
 */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "lugh.h"
#include "auditor.h"
#include "capabilities.h"
#include "interrupt.h"

#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        printf("FAIL: %s:%d: %s: ", __FILE__, __LINE__, #cond); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        exit(1); \
    } \
} while (0)

/* ── The rest of the kernel ───────────────────────────────────── */

void log_message(log_level_t level, const char *format, ...) { (void)level; (void)format; }
void cpu_halt(void) { CHECK(false, "the kernel stopped"); for (;;) {} }
spl_t splhigh(void) { return 0u; }
void splx(spl_t old) { (void)old; }
void auditor_task_create(uint32_t id, uint32_t parent, uint32_t caps, uint32_t domain,
                         int priority, uint32_t stack) {
    (void)id; (void)parent; (void)caps; (void)domain; (void)priority; (void)stack;
}
void auditor_task_exit(uint32_t id, int code) { (void)id; (void)code; }

/* The CPU takes this stack at the next interrupt from user code, so a wrong one
 * destroys the data of a different task. */
static uint32_t interrupt_stack;
void tss_set_kernel_stack(uint32_t top) { interrupt_stack = top; }

/* ── Helpers ──────────────────────────────────────────────────── */

#define STACKS 8u       /* MAX_RUNNABLE in task.c. The kernel task has the first */

extern scheduler_ops_t rr_scheduler;
extern task_t *current_task;

static void start(void) {
    task_init();
    CHECK(rr_scheduler.init(NULL) == 0, "scheduler");
}

static task_t *new_task(void) {
    task_t spec = { .cap_mask = CAP_IPC_SEND };
    CHECK(create_task(&spec) == 0, "create_task");
    task_t *t = task_find(spec.task_id);
    CHECK(t != NULL && t != current_task, "task %u is not in the table", spec.task_id);
    return t;
}

/* ── Tests ────────────────────────────────────────────────────── */

static uint32_t runs;
static void count_runs(void) {
    for (;;) {
        runs++;
        CHECK(interrupt_stack == current_task->kernel_stack_top, "wrong interrupt stack");
        task_yield();
    }
}

/* A user program can create tasks, but it cannot give them code. They must not
 * use up the turns of the tasks that can run. */
static void test_task_without_code_gets_no_turn(void) {
    for (uint32_t without = 0u; without < 6u; without++) {
        start();
        for (uint32_t i = 0u; i < without; i++) (void)new_task();
        task_t *t = new_task();
        task_setup_initial_frame(t, count_runs);
        for (uint32_t i = without; i < 1000u; i++) (void)new_task();
        runs = 0u;
        for (uint32_t turn = 1u; turn <= 50u; turn++) {
            task_yield();
            CHECK(runs == turn, "%u tasks before it: %u runs in %u turns", without, runs, turn);
        }
    }
}

#define RUN(test) do { test_##test(); printf("PASS: %s\n", #test); } while (0)

int main(void) {
    RUN(task_without_code_gets_no_turn);
    return 0;
}
