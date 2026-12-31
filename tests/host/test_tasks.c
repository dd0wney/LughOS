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
static uint64_t now;
uint64_t hw_get_jiffies(void) { return now; }
spl_t splhigh(void) { return 0u; }
void splx(spl_t old) { (void)old; }
void auditor_task_create(uint32_t id, uint32_t parent, uint32_t caps, uint32_t domain,
                         int priority, uint32_t stack) {
    (void)id; (void)parent; (void)caps; (void)domain; (void)priority; (void)stack;
}
static uint32_t exits, last_exit;
static int last_code;
void auditor_task_exit(uint32_t id, int code) {
    exits++;
    last_exit = id;
    last_code = code;
}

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
        CHECK(task_start(t, count_runs) == 0, "start");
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

/* ── Tasks that start and end ─────────────────────────────────── */

static void end_at_once(void) { task_end_current(7); }

/* The kernel task must get the CPU back from a task that ends, and it must know
 * when there is nothing to do, so that it can sleep. */
static void test_kernel_task_continues(void) {
    start();
    CHECK(!task_yield(), "a switch, but there is only one task");
    task_t *t = new_task();
    CHECK(!task_yield(), "a switch to a task without code");
    exits = 0u;
    CHECK(task_start(t, end_at_once) == 0 && t->state == TASK_READY && exits == 0u,
          "a task that starts must wait for its turn");
    CHECK(task_yield(), "no switch");
    CHECK(exits == 1u && last_exit == t->task_id && last_code == 7, "%u records", exits);
    CHECK(t->state == TASK_TERMINATED && current_task == task_table(), "the end");
    CHECK(!task_yield(), "a switch to a task that ended");
}

static int start_error;
static void start_kernel_task(void) {
    start_error = task_start(task_table(), end_at_once);
    task_end_current(0);
}

static void test_only_a_waiting_task_can_start(void) {
    start();
    task_t *t = new_task(), *last = NULL;
    CHECK(task_start(NULL, end_at_once) == -1 && task_start(t, NULL) == -1, "NULL");
    CHECK(task_start(current_task, end_at_once) == -1, "the task that runs");
    CHECK(task_start(t, end_at_once) == 0 && task_start(t, end_at_once) == -1, "twice");
    for (uint32_t i = 2u; i <= STACKS; i++) last = new_task();
    CHECK(task_start(last, end_at_once) == -1, "a task without a stack");
    start_error = 0;
    CHECK(task_run(t, start_kernel_task) == -1, "a task that waits for its first turn");
    while (task_yield()) {}
    CHECK(task_run(t, start_kernel_task) == 0 && start_error == -1, "the kernel task");
}

/* Random tasks start, give the CPU back and end. The model knows the order of
 * the turns: the scheduler goes through the table. */
enum { ENDED, WITHOUT_CODE, WAITS };
static uint32_t turn_of, turns_of[STACKS];
static bool end_now;

static void take_turns(void) {
    const volatile uint32_t slot = (uint32_t)(current_task - task_table());
    const volatile uint32_t before = turns_of[slot];
    volatile uint32_t mine = 0u;
    for (;;) {
        turn_of = slot;
        turns_of[slot]++;
        mine++;
        CHECK(turns_of[slot] - before == mine, "the stack of task %u changed", slot);
        CHECK(interrupt_stack == current_task->kernel_stack_top, "wrong interrupt stack");
        if (end_now) task_end_current((int)slot);
        CHECK(task_yield(), "the kernel task is always ready");
    }
}

/* A task that never gives the CPU back, as the timer sees it: the clock runs, and
 * each interrupt can end the turn. */
static uint32_t turn_ticks;
static void use_cpu(void) {
    for (;;) {
        now++;
        turn_ticks++;
        task_user_interrupted();
    }
}

static void test_turn_has_a_limit(void) {
    now = UINT32_MAX - 40u;         /* the clock passes 32 bits during the test */
    start();
    CHECK(task_start(new_task(), use_cpu) == 0 && task_start(new_task(), use_cpu) == 0, "start");
    for (int turn = 0; turn < 50; turn++) {
        turn_ticks = 0u;
        CHECK(task_yield(), "no switch");
        CHECK(turn_ticks == 4u, "two tasks used %u ticks, not 2 each", turn_ticks);
        now += 1000u;               /* the time of others does not count */
    }
}

static uint32_t random_state = 1u;
static uint32_t random_below(uint32_t n) {
    random_state ^= random_state << 13;
    random_state ^= random_state >> 17;
    random_state ^= random_state << 5;
    return random_state % n;
}

static void test_random_tasks_take_their_turns(void) {
    uint32_t turns = 0u, ends = 0u;
    for (uint32_t run = 0u; run < 200u; run++) {
        start();
        int model[STACKS] = { WAITS };          /* the kernel task */
        for (uint32_t i = 1u; i < STACKS; i++) {
            (void)new_task();
            model[i] = WITHOUT_CODE;
        }
        uint32_t running = 0u;
        for (uint32_t step = 0u; step < 500u; step++) {
            uint32_t slot = 1u + random_below(STACKS - 1u);
            if (random_below(3u) == 0u) {
                int rc = task_start(&task_table()[slot], take_turns);
                CHECK((rc == 0) == (model[slot] != WAITS), "start of %u: %d", slot, rc);
                model[slot] = WAITS;
                continue;
            }
            /* Until the kernel task has the CPU again. Each task that waits must
             * get exactly one turn, in the order of the table. */
            uint32_t before[STACKS], expected = 0u;
            memcpy(before, turns_of, sizeof(before));
            end_now = random_below(4u) == 0u;
            for (uint32_t i = 1u; i < STACKS; i++) if (model[i] == WAITS) expected++;
            exits = 0u;
            CHECK(task_yield() == (expected != 0u), "switch with %u tasks", expected);
            for (uint32_t i = 1u; i < STACKS; i++) {
                CHECK(turns_of[i] - before[i] == (model[i] == WAITS ? 1u : 0u),
                      "task %u: %u turns", i, turns_of[i] - before[i]);
                if (model[i] == WAITS) running = i;
                if (model[i] == WAITS && end_now) model[i] = ENDED;
            }
            CHECK(expected == 0u || turn_of == running, "the last turn: %u, not %u", turn_of,
                  running);
            CHECK(exits == (end_now ? expected : 0u), "%u ends", exits);
            turns += expected;
            ends += exits;
        }
    }
    printf("  %u turns, %u tasks ended\n", turns, ends);
}

static void check_in_task(void) {
    check_finds_damage();
    for (;;) task_yield();
}

static void test_check_finds_damage(void) {
    start();
    CHECK(task_start(new_task(), check_in_task) == 0, "start");
    CHECK(task_start(new_task(), check_in_task) == 0, "start");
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
    RUN(kernel_task_continues);
    RUN(only_a_waiting_task_can_start);
    RUN(turn_has_a_limit);
    RUN(random_tasks_take_their_turns);
    return 0;
}
