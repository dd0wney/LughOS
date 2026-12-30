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
    task_checks = true;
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

/* The check must find each kind of damage, or its silence means nothing. */
static const char *error_with(uint32_t *field, uint32_t value) {
    uint32_t old = *field;
    *field = value;
    const char *error = task_table_error();
    *field = old;
    CHECK(task_table_error() == NULL, "the table is damaged: %s", task_table_error());
    return error;
}

static void check_finds_damage(void) {
    task_t *self = current_task, *kernel = task_table(), *other = NULL, *blocked = NULL;
    for (task_t *t = kernel + 1; t < kernel + task_table_count(); t++) {
        if (t != self && t->state == TASK_READY) other = t;
        if (t->state == TASK_BLOCKED) blocked = t;
    }
    CHECK(other != NULL && blocked != NULL, "the test needs both");
    uint32_t top = other->kernel_stack_top;
    CHECK(top - other->saved_sp <= 16384u, "the stack is not below %u", top);

    const uint32_t wrong_stacks[] = { 0u, top, top + 4u, top - 16384u - 4u,
                                      self->kernel_stack_top - 64u };
    for (size_t i = 0u; i < sizeof(wrong_stacks) / sizeof(wrong_stacks[0]); i++) {
        CHECK(error_with(&other->saved_sp, wrong_stacks[i]) != NULL, "stack %zu", i);
    }
    CHECK(error_with(&other->saved_sp, top - 16384u) == NULL, "the last word of a stack");
    CHECK(error_with(&blocked->saved_sp, 1u) == NULL, "a blocked task needs no stack");
    CHECK(error_with((uint32_t *)&other->state, TASK_RUNNING) != NULL, "two tasks run");
    CHECK(error_with((uint32_t *)&blocked->state, TASK_READY) != NULL, "ready without code");
    CHECK(error_with((uint32_t *)&self->state, TASK_READY) != NULL, "nobody runs");
    CHECK(error_with((uint32_t *)&self->state, TASK_BLOCKED) != NULL, "a blocked task runs");

    if (self != kernel) {
        CHECK(error_with(&kernel->saved_sp, top - 64u) != NULL, "kernel task on a task stack");
        CHECK(error_with(&kernel->saved_sp, 0u) != NULL, "kernel task without a stack");
    }
    current_task = other;       /* another task than the one that has the CPU */
    self->state = TASK_READY;
    other->state = TASK_RUNNING;
    const char *error = task_table_error();
    current_task = self;
    self->state = TASK_RUNNING;
    other->state = TASK_READY;
    CHECK(error != NULL, "the wrong task has the CPU");
    task_t outside = *self;
    current_task = &outside;
    error = task_table_error();
    current_task = self;
    CHECK(error != NULL, "the task is not in the table");
    runs++;
}

static void check_in_task(void) {
    check_finds_damage();
    for (;;) task_yield();
}

static void test_check_finds_damage(void) {
    start();
    task_setup_initial_frame(new_task(), check_in_task);
    task_setup_initial_frame(new_task(), check_in_task);
    (void)new_task();
    runs = 0u;
    check_finds_damage();
    for (int i = 0; i < 4; i++) task_yield();
    check_finds_damage();
    CHECK(runs == 4u, "%u checks", runs);
}

#define RUN(test) do { test_##test(); printf("PASS: %s\n", #test); } while (0)

int main(void) {
    RUN(task_without_code_gets_no_turn);
    RUN(check_finds_damage);
    return 0;
}
