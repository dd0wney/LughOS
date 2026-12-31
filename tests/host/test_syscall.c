/* Host test for the system calls that take an address (kernel/syscall/syscall.c).
 * It links the object of the x86 kernel.
 *
 * The kernel must ask about the complete buffer before it reads one byte, and it
 * must not change the memory of the program.
 *
 * Build and run: make host-test
 */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "lugh.h"
#include "auditor.h"
#include "capabilities.h"
#include "memory.h"

#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        printf("FAIL: %s:%d: %s: ", __FILE__, __LINE__, #cond); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        exit(1); \
    } \
} while (0)

/* ── The rest of the kernel ───────────────────────────────────── */

static task_t task = { .task_id = 6u };
task_t *current_task = &task;
void log_message(log_level_t level, const char *format, ...) { (void)level; (void)format; }
void auditor_tick(void) {}
bool task_yield(void) { return false; }
void task_end_current(int code) { exit(code + 1); }

static bool allowed;
static uint32_t questions, asked_size, asked_align;
static uintptr_t asked_addr;
bool user_can_read(uintptr_t addr, size_t size, size_t align) {
    questions++;
    asked_addr = addr;
    asked_size = size;
    asked_align = align;
    return allowed;
}

static int channel = 9;
int user_channel(void) { return channel; }

static uint32_t calls, written;
static const void *used;
void console_write(const char *text, size_t size) {
    CHECK(questions == 1u, "a read before the question");
    calls++;
    used = text;
    written = size;
}

static message_t sent;
int ipc_send(int channel_id, message_t *msg) {
    CHECK(questions == 1u, "a read before the question");
    CHECK(channel_id == channel, "channel %d", channel_id);
    calls++;
    used = msg;
    sent = *msg;
    memset(msg, 0xEE, sizeof(*msg));        /* the real one also changes it */
    return 0;
}

static task_t created;
int create_task(task_t *spec) {
    CHECK(questions == 1u, "a read before the question");
    calls++;
    used = spec;
    created = *spec;
    memset(spec, 0xEE, sizeof(*spec));
    return 0;
}

/* ── Tests ────────────────────────────────────────────────────── */

void syscall_handler(uint32_t num, uint32_t arg1, uint32_t arg2, uint32_t arg3);

static void call(uint32_t num, uint32_t arg1, uint32_t arg2) {
    questions = calls = 0u;
    used = NULL;
    syscall_handler(num, arg1, arg2, 0u);
}

/* No memory is here, so a read ends this test. */
#define NOWHERE 0x500000u

static void test_refused_address_is_not_read(void) {
    allowed = false;
    const struct { uint32_t num, arg1, arg2, size, align; } cases[] = {
        { SYS_WRITE, NOWHERE, 5u, 5u, 1u },
        { SYS_WRITE, NOWHERE, 1024u, 1024u, 1u },
        { SYS_WRITE, NOWHERE, 1025u, 1024u, 1u },
        { SYS_WRITE, NOWHERE, UINT32_MAX, 1024u, 1u },
        { SYS_IPC_SEND, OP_ADD_TASK, NOWHERE, sizeof(message_t), _Alignof(message_t) },
        { SYS_CREATE_TASK, NOWHERE, 0u, sizeof(task_t), _Alignof(task_t) },
    };
    for (uint32_t i = 0u; i < sizeof(cases) / sizeof(cases[0]); i++) {
        call(cases[i].num, cases[i].arg1, cases[i].arg2);
        CHECK(questions == 1u && calls == 0u, "case %u: %u questions, %u calls", i, questions,
              calls);
        CHECK(asked_addr == NOWHERE && asked_size == cases[i].size &&
              asked_align == cases[i].align, "case %u: asked about %u bytes at %u", i,
              asked_size, asked_addr);
    }
    allowed = true;
}

static void test_write(void) {
    static const char text[] = "text";
    call(SYS_WRITE, (uint32_t)(uintptr_t)text, 4u);
    CHECK(calls == 1u && used == text && written == 4u, "%u calls, %u bytes", calls, written);
    static const char large[2000];
    call(SYS_WRITE, (uint32_t)(uintptr_t)large, sizeof(large));
    CHECK(calls == 1u && written == 1024u, "%u bytes", written);
}

static void test_send_uses_a_copy(void) {
    message_t msg, before;
    memset(&msg, 0x41, sizeof(msg));
    msg.priority = PRIORITY_HIGH;
    before = msg;
    call(SYS_IPC_SEND, OP_GRID_ALERT, (uint32_t)(uintptr_t)&msg);
    CHECK(calls == 1u && used != &msg, "%u calls", calls);
    CHECK(memcmp(&msg, &before, sizeof(msg)) == 0, "the message of the program changed");
    before.operation = OP_GRID_ALERT;
    CHECK(sent.priority == PRIORITY_HIGH && sent.operation == OP_GRID_ALERT, "operation %u",
          sent.operation);
    CHECK(memcmp(sent.payload, before.payload, MAX_MSG_SIZE - 1u) == 0, "the text changed");

    channel = -1;
    call(SYS_IPC_SEND, OP_GRID_ALERT, (uint32_t)(uintptr_t)&msg);
    CHECK(calls == 0u, "a message without a channel");
    channel = 9;
}

static void test_create_uses_a_copy(void) {
    task_t spec, before;
    memset(&spec, 0x41, sizeof(spec));
    before = spec;
    call(SYS_CREATE_TASK, (uint32_t)(uintptr_t)&spec, 0u);
    CHECK(calls == 1u && used != &spec, "%u calls", calls);
    CHECK(memcmp(&created, &before, sizeof(spec)) == 0, "the kernel got other values");
    CHECK(memcmp(&spec, &before, sizeof(spec)) == 0, "the memory of the program changed");
}

int main(void) {
    static const struct { const char *name; void (*run)(void); } tests[] = {
        { "refused_address_is_not_read", test_refused_address_is_not_read },
        { "write", test_write },
        { "send_uses_a_copy", test_send_uses_a_copy },
        { "create_uses_a_copy", test_create_uses_a_copy },
    };
    for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        tests[i].run();
        printf("PASS: %s\n", tests[i].name);
    }
    return 0;
}
