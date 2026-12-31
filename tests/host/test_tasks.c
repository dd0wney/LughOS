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

/* The task whose user memory the CPU uses. */
static const task_t *memory_owner;
void user_switch(const task_t *next) { memory_owner = next; }
static uint32_t programs_ended;
void user_end(void) {
    CHECK(memory_owner == current_task, "a task ends with the memory of a different one");
    programs_ended++;
}

/* ── Helpers ──────────────────────────────────────────────────── */

#define STACKS MAX_RUNNABLE     /* The kernel task has the first */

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
        CHECK(memory_owner == current_task, "the memory of a different task");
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
    CHECK(memory_owner == task_table(), "the kernel task has the memory of a program");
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
        CHECK(memory_owner == current_task, "the memory of a different task");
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
            exits = programs_ended = 0u;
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
            CHECK(programs_ended == exits, "%u tasks returned their memory", programs_ended);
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

/* ── The x87 and MMX registers ────────────────────────────────── */

/* What fnsave writes. The CPU uses the low half of the first three words. MMX
 * registers are a part of the x87 registers. */
struct fpu {
    uint32_t control, status, tag, last_instruction[4];
    uint8_t registers[80];
};
_Static_assert(sizeof(struct fpu) == 108u, "the CPU defines this layout");

/* fnsave also clears the unit, so load the same state again. Neither of the two
 * reports an x87 error that waits. */
static struct fpu read_fpu(void) {
    struct fpu state;
    __asm__ volatile("fnsave %0; frstor %0" : "=m"(state));
    return state;
}

/* frstor reports an error that waits, so clear the unit first. */
static void write_fpu(const struct fpu *state) {
    __asm__ volatile("fninit; frstor %0" : : "m"(*state));
}

static struct fpu random_fpu(void) {
    struct fpu state;
    for (size_t i = 0u; i < sizeof(state); i++) ((uint8_t *)&state)[i] = (uint8_t)random_below(256u);
    write_fpu(&state);
    return read_fpu();      /* the CPU calculates some of the bits */
}

static bool same_fpu(const struct fpu *a, const struct fpu *b) {
    return (uint16_t)a->control == (uint16_t)b->control &&
           (uint16_t)a->status == (uint16_t)b->status && (uint16_t)a->tag == (uint16_t)b->tag &&
           memcmp(a->registers, b->registers, sizeof(a->registers)) == 0;
}

static uint32_t fpu_checks, waiting_errors;
static void keep_fpu(void) {
    for (;;) {
        const struct fpu mine = random_fpu();
        if ((mine.status & 0x80u) != 0u) waiting_errors++;
        CHECK(task_yield(), "no switch");
        const struct fpu now_here = read_fpu();
        CHECK(same_fpu(&mine, &now_here), "task %u lost its x87 state", current_task->task_id);
        fpu_checks++;
    }
}

/* Also with an x87 error that the task caused and the CPU did not report yet.
 * If the switch reported it, the kernel would take the fault. */
static void test_switch_keeps_the_x87_state(void) {
    start();
    for (uint32_t i = 1u; i < STACKS; i++) CHECK(task_start(new_task(), keep_fpu) == 0, "start");
    fpu_checks = waiting_errors = 0u;
    for (int i = 0; i < 1000; i++) CHECK(task_yield(), "no switch");
    __asm__ volatile("fninit");
    CHECK(fpu_checks == 999u * (STACKS - 1u), "%u checks", fpu_checks);
    CHECK(waiting_errors > 100u, "only %u states with an error", waiting_errors);
}

static struct fpu first_state;
static void look_at_fpu(void) {
    first_state = read_fpu();
    task_end_current(0);
}

/* The registers of the last program must not be there, not even in registers
 * that the CPU calls empty: a program can read those too. */
static void test_new_task_has_a_clean_x87_state(void) {
    static const struct fpu clean = { .control = 0x037Fu, .tag = 0xFFFFu };
    start();
    (void)random_fpu();
    CHECK(task_start(new_task(), look_at_fpu) == 0 && task_yield(), "the task did not run");
    __asm__ volatile("fninit");
    CHECK(same_fpu(&first_state, &clean), "control=%u status=%u tag=%u mm0=%u",
          first_state.control, first_state.status, first_state.tag,
          *(const uint32_t *)first_state.registers);
}

/* ── The SSE registers ────────────────────────────────────────── */

uint32_t x86_has_fxsr = 1u;     /* the kernel sets this at boot */

struct sse {
    uint32_t xmm[8][4];
    uint32_t control;           /* MXCSR */
};

static struct sse read_sse(void) {
    struct sse now_here;
    __asm__ volatile("movups %%xmm0, (%1); movups %%xmm1, 16(%1); movups %%xmm2, 32(%1);"
                     "movups %%xmm3, 48(%1); movups %%xmm4, 64(%1); movups %%xmm5, 80(%1);"
                     "movups %%xmm6, 96(%1); movups %%xmm7, 112(%1); stmxcsr 128(%1)"
                     : "=m"(now_here) : "r"(&now_here));
    return now_here;
}

static void fill_sse(void) {
    struct sse secret;
    memset(&secret, 0x5A, sizeof(secret));
    secret.control = 0x1FA0u;
    __asm__ volatile("movups (%0), %%xmm0; movups 16(%0), %%xmm1; movups 32(%0), %%xmm2;"
                     "movups 48(%0), %%xmm3; movups 64(%0), %%xmm4; movups 80(%0), %%xmm5;"
                     "movups 96(%0), %%xmm6; movups 112(%0), %%xmm7; ldmxcsr 128(%0)"
                     : : "r"(&secret), "m"(secret));
}

static struct sse first_sse;
static void look_at_sse(void) {
    first_sse = read_sse();
    fill_sse();
    CHECK(task_yield(), "no switch");
    task_end_current(0);
}

/* A program cannot use SSE, because the kernel turns it off. But fxrstor and
 * fxsave still reach some of the registers, and the CPU decides which. Linux has
 * SSE on, so all of them are in reach here. */
static void test_switch_clears_the_sse_registers(void) {
    static const struct sse clean = { .control = 0x1F80u };
    start();
    fill_sse();
    const struct sse filled = read_sse();
    CHECK(filled.xmm[7][3] == 0x5A5A5A5Au && filled.control == 0x1FA0u, "no data to find");
    CHECK(task_start(new_task(), look_at_sse) == 0 && task_yield(), "the task did not run");
    const struct sse after = read_sse();
    CHECK(memcmp(&first_sse, &clean, sizeof(clean)) == 0, "a new task found data");
    CHECK(memcmp(&after, &clean, sizeof(clean)) == 0, "the next task found data");
}

#define RUN(test) do { test_##test(); printf("PASS: %s\n", #test); } while (0)

int main(void) {
    RUN(task_without_code_gets_no_turn);
    RUN(check_finds_damage);
    RUN(kernel_task_continues);
    RUN(only_a_waiting_task_can_start);
    RUN(turn_has_a_limit);
    RUN(random_tasks_take_their_turns);
    RUN(switch_keeps_the_x87_state);
    RUN(new_task_has_a_clean_x87_state);
    RUN(switch_clears_the_sse_registers);
    return 0;
}
