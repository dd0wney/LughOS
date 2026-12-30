/* Host tests for the message queue in services/scheduler/utils.goo.
 *
 * The boot tests run the same functions inside the kernel. This covers what
 * a boot cannot: a checksum failure inside queue_push, a fault in every
 * single bit of a queued message, and long random runs against a model.
 *
 * It links the object that the x86 kernel links, with the small C runtime in
 * tests/host/i386.
 *
 * Build and run: make host-test
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "lugh.h"

#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        printf("FAIL: %s:%d: %s: ", __FILE__, __LINE__, #cond); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        exit(1); \
    } \
} while (0)

static priority_queue_t queue;

/* ── The two kernel functions that the queue calls ────────────── */

static int errors_logged;

void log_message(log_level_t level, const char *format, ...) {
    (void)format;
    if (level == LOG_ERROR) errors_logged++;
}

/* 0 = no fault. N = the Nth call from now returns a wrong value, as if
 * memory had changed between the write and the check. This cannot show that
 * queue_push checks the stored copy and not the caller's message, so look at
 * that line when you port or change it. */
static int checksum_fault;

uint32_t calculate_checksum(const void *data, size_t len) {
    const uint8_t *p = data;
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        crc ^= p[i];
        for (int bit = 0; bit < 8; bit++) {
            crc = (crc & 1u) ? (0xEDB88320u ^ (crc >> 1)) : (crc >> 1);
        }
    }
    if (checksum_fault > 0 && --checksum_fault == 0) return crc;
    return crc ^ 0xFFFFFFFFu;
}

/* ── Helpers ──────────────────────────────────────────────────── */

static message_t make(uint32_t priority, uint32_t operation) {
    message_t msg;
    memset(&msg, 0, sizeof(msg));
    msg.priority = priority;
    msg.operation = operation;
    snprintf(msg.payload, sizeof(msg.payload), "message %u", operation);
    return msg;
}

static void push_ok(uint32_t priority, uint32_t operation) {
    message_t msg = make(priority, operation);
    int rc = queue_push(&queue, &msg);
    CHECK(rc == 0, "operation %u: rc=%d", operation, rc);
}

/* ── Tests ────────────────────────────────────────────────────── */

static void test_every_bit_fault_is_discarded(void) {
    for (size_t bit = 0; bit < sizeof(message_t) * 8u; bit++) {
        message_t out;
        message_t untouched;
        queue_init(&queue);
        push_ok(PRIORITY_HIGH, 1u);
        push_ok(PRIORITY_LOW, 2u);
        ((uint8_t *)&queue.messages[0])[bit / 8u] ^= (uint8_t)(1u << (bit % 8u));

        memset(&untouched, 0x5A, sizeof(untouched));
        out = untouched;
        int rc = queue_pop(&queue, &out);
        CHECK(rc == -2, "byte %zu bit %zu: rc=%d", bit / 8u, bit % 8u, rc);
        CHECK(memcmp(&out, &untouched, sizeof(out)) == 0,
              "byte %zu: damaged data reached the caller", bit / 8u);
        rc = queue_pop(&queue, &out);
        CHECK(rc == 0 && out.operation == 2u && queue.count == 0,
              "byte %zu: next message rc=%d operation=%u count=%d",
              bit / 8u, rc, out.operation, queue.count);
    }
}

static void test_payload_without_terminator(void) {
    /* The text behind the message is what an unbounded read would add. */
    struct { message_t msg; char behind[8]; } in;
    message_t out;
    in.msg = make(PRIORITY_LOW, 1u);
    memset(in.msg.payload, 'A', sizeof(in.msg.payload));
    memcpy(in.behind, "BEHIND", 7);

    memset(&queue, 0, sizeof(queue));
    int rc = queue_push(&queue, &in.msg);
    CHECK(rc == 0, "rc=%d", rc);
    rc = queue_pop(&queue, &out);
    CHECK(rc == 0, "rc=%d", rc);
    CHECK(memcmp(out.payload, in.msg.payload, sizeof(out.payload)) == 0,
          "payload changed");
}

static void test_failed_push_leaves_no_message(void) {
    int faults = 0;
    for (int call = 1; ; call++) {
        message_t before[3];
        message_t msg = make(PRIORITY_MEDIUM, 9u);
        queue_init(&queue);
        push_ok(PRIORITY_HIGH, 1u);
        push_ok(PRIORITY_MEDIUM, 2u);
        push_ok(PRIORITY_LOW, 3u);
        memcpy(before, queue.messages, sizeof(before));

        checksum_fault = call;
        int rc = queue_push(&queue, &msg);
        if (checksum_fault != 0) {      /* push made fewer calls: all done */
            checksum_fault = 0;
            break;
        }
        faults++;
        CHECK(rc == -2, "fault in checksum call %d: rc=%d", call, rc);
        CHECK(queue.count == 3, "fault in checksum call %d: count=%d", call, queue.count);
        CHECK(memcmp(before, queue.messages, sizeof(before)) == 0,
              "fault in checksum call %d: other messages changed", call);
    }
    CHECK(faults > 0, "queue_push never calculated a checksum");
}

static void test_null_pointers_are_refused(void) {
    message_t msg = make(PRIORITY_HIGH, 1u);
    queue_init(&queue);
    push_ok(PRIORITY_HIGH, 2u);
    errors_logged = 0;
    queue_init(NULL);
    CHECK(errors_logged == 1, "init logged %d errors", errors_logged);
    int rc[] = { queue_push(NULL, &msg), queue_push(&queue, NULL),
                 queue_pop(NULL, &msg), queue_pop(&queue, NULL) };
    for (size_t i = 0; i < sizeof(rc) / sizeof(rc[0]); i++) {
        CHECK(rc[i] == -1, "call %zu: rc=%d", i, rc[i]);
    }
    CHECK(errors_logged == 5, "%d errors logged, expected 5", errors_logged);
    CHECK(queue.count == 1, "count=%d", queue.count);
}

/* A popped message holds its old checksum, which must not go into the new. */
static void test_popped_message_can_be_pushed_again(void) {
    message_t msg;
    queue_init(&queue);
    push_ok(PRIORITY_LOW, 1u);
    for (int turn = 0; turn < 3; turn++) {
        int rc = queue_pop(&queue, &msg);
        CHECK(rc == 0 && msg.checksum != 0u, "turn %d: pop rc=%d", turn, rc);
        rc = queue_push(&queue, &msg);
        CHECK(rc == 0, "turn %d: push rc=%d", turn, rc);
    }
}

/* The count is an index into the queue, so a damaged one must not be used. */
static void test_damaged_count_is_refused(void) {
    static const int counts[] = { -1, INT32_MIN, MAX_QUEUE_SIZE + 1, INT32_MAX };
    for (size_t i = 0; i < sizeof(counts) / sizeof(counts[0]); i++) {
        message_t msg = make(PRIORITY_HIGH, 2u);
        message_t out = make(PRIORITY_LOW, 77u);
        queue_init(&queue);
        push_ok(PRIORITY_HIGH, 1u);
        queue.count = counts[i];
        int rc = queue_pop(&queue, &out);
        CHECK(rc == -1 && queue.count == counts[i] && out.operation == 77u,
              "pop with count %d: rc=%d count=%d operation=%u",
              counts[i], rc, queue.count, out.operation);
        rc = queue_push(&queue, &msg);
        CHECK(rc == -1 && queue.count == counts[i],
              "push with count %d: rc=%d count=%d", counts[i], rc, queue.count);
    }
}

/* The model keeps no order. It searches for the message that must come next:
 * the lowest priority value, and the oldest one of these. */
typedef struct { uint32_t priority; uint32_t operation; bool damaged; } entry_t;

static uint32_t rng_state;
static uint32_t rng(uint32_t limit) {
    rng_state ^= rng_state << 13;
    rng_state ^= rng_state >> 17;
    rng_state ^= rng_state << 5;
    return rng_state % limit;
}

static void test_random_runs_match_model(void) {
    enum { SEEDS = 20, STEPS = 12000, PHASE = 3000 };
    static entry_t model[MAX_QUEUE_SIZE];
    int full = 0, empty = 0, damaged = 0, faults = 0;

    for (uint32_t seed = 1; seed <= SEEDS; seed++) {
        int count = 0;
        rng_state = seed * 2654435761u;
        queue_init(&queue);
        for (uint32_t step = 0; step < STEPS; step++) {
            /* Alternate long fill and drain phases, to reach both limits. */
            uint32_t push_percent = (step / PHASE) % 2u == 0u ? 75u : 20u;
            uint32_t choice = rng(100u);

            if (choice < push_percent) {
                message_t msg = make(rng(3u), step);
                int expected = count == MAX_QUEUE_SIZE ? -1 : 0;
                if (expected == 0 && rng(50u) == 0u) {
                    checksum_fault = 2;
                    expected = -2;
                    faults++;
                }
                int rc = queue_push(&queue, &msg);
                CHECK(rc == expected, "seed %u step %u: push rc=%d, expected %d",
                      seed, step, rc, expected);
                if (rc == 0) {
                    model[count++] = (entry_t){ msg.priority, step, false };
                }
                full += rc == -1;
            } else if (choice < 97u) {
                message_t out;
                int next = 0;
                int expected = -1;
                for (int i = 1; i < count; i++) {
                    if (model[i].priority < model[next].priority) next = i;
                }
                if (count > 0) expected = model[next].damaged ? -2 : 0;
                int rc = queue_pop(&queue, &out);
                CHECK(rc == expected, "seed %u step %u: pop rc=%d, expected %d",
                      seed, step, rc, expected);
                if (rc == 0) {
                    message_t want = make(model[next].priority, model[next].operation);
                    want.checksum = out.checksum;   /* queue_push sets it */
                    CHECK(memcmp(&out, &want, sizeof(want)) == 0,
                          "seed %u step %u: got operation %u, expected %u",
                          seed, step, out.operation, want.operation);
                }
                if (count > 0) {
                    memmove(&model[next], &model[next + 1],
                            (size_t)(count - next - 1) * sizeof(model[0]));
                    count--;
                }
                empty += rc == -1;
                damaged += rc == -2;
            } else if (count > 0) {
                message_t *victim = &queue.messages[rng((uint32_t)count)];
                for (int i = 0; i < count; i++) {
                    if (model[i].operation == victim->operation && !model[i].damaged) {
                        victim->payload[rng(MAX_MSG_SIZE)] ^= (char)(1u << rng(7u));
                        model[i].damaged = true;
                    }
                }
            }
            CHECK(queue.count == count, "seed %u step %u: count=%d, expected %d",
                  seed, step, queue.count, count);
        }
    }
    /* A run that never reaches a limit or a fault proves nothing about it. */
    CHECK(full > 0 && empty > 0 && damaged > 0 && faults > 0,
          "not reached: full=%d empty=%d damaged=%d faults=%d", full, empty, damaged, faults);
    printf("  %d random steps: %d full, %d empty, %d damaged, %d failed pushes\n",
           SEEDS * STEPS, full, empty, damaged, faults);
}

int main(int argc, char **argv) {
    static const struct { const char *name; void (*run)(void); } tests[] = {
        { "every_bit_fault_is_discarded", test_every_bit_fault_is_discarded },
        { "payload_without_terminator", test_payload_without_terminator },
        { "failed_push_leaves_no_message", test_failed_push_leaves_no_message },
        { "null_pointers_are_refused", test_null_pointers_are_refused },
        { "popped_message_can_be_pushed_again", test_popped_message_can_be_pushed_again },
        { "damaged_count_is_refused", test_damaged_count_is_refused },
        { "random_runs_match_model", test_random_runs_match_model },
    };
    for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        if (argc > 1 && strcmp(argv[1], tests[i].name) != 0) continue;
        tests[i].run();
        printf("PASS: %s\n", tests[i].name);
    }
    return 0;
}
