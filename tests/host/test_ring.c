/* Host tests for the ring buffer between ipc_send and the auditor.
 *
 * Links the object of the x86 kernel: see tests/host/i386/runtime.c.
 *
 * Build and run: make host-test
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ring_buffer.h"

#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        printf("FAIL: %s:%d: %s: ", __FILE__, __LINE__, #cond); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        exit(1); \
    } \
} while (0)

#define SLOTS IPC_RING_CAPACITY
#define FULL  (SLOTS - 1u)      /* one slot stays free, to tell full from empty */

/* The guards show a write outside the buffer. */
static struct {
    uint8_t    before[2 * sizeof(message_t)];
    ipc_ring_t ring;
    uint8_t    behind[2 * sizeof(message_t)];
} memory;
#define ring (memory.ring)

static void check_guards(void) {
    for (size_t i = 0; i < sizeof(memory.before); i++) {
        CHECK(memory.before[i] == 0xA5u, "write before the ring, byte %zu", i);
        CHECK(memory.behind[i] == 0xA5u, "write behind the ring, byte %zu", i);
    }
}

/* An empty ring whose next slot is start. */
static void reset(uint32_t start) {
    memset(&memory, 0xA5, sizeof(memory));
    ring_init(&ring);
    ring.head = start;
    ring.tail = start;
}

/* Each byte depends on the number, so a partly copied message shows. */
static message_t make(uint32_t number) {
    message_t msg;
    uint8_t *bytes = (uint8_t *)&msg;
    for (size_t i = 0; i < sizeof(msg); i++) {
        bytes[i] = (uint8_t)(number * 31u + i * 7u + (number >> 8));
    }
    msg.operation = number;
    return msg;
}

static void push_ok(uint32_t number) {
    message_t msg = make(number);
    int rc = ring_push(&ring, &msg);
    CHECK(rc == 1, "push %u: rc=%d", number, rc);
}

static void pop_ok(uint32_t number) {
    message_t want = make(number);
    message_t out;
    memset(&out, 0x5A, sizeof(out));
    int rc = ring_pop(&ring, &out);
    CHECK(rc == 1, "pop %u: rc=%d", number, rc);
    CHECK(memcmp(&out, &want, sizeof(out)) == 0,
          "got message %u, expected %u", out.operation, number);
}

static void check_empty(void) {
    message_t out = make(77u);
    message_t untouched = out;
    int rc = ring_pop(&ring, &out);
    CHECK(rc == 0 && ring_len(&ring) == 0u, "rc=%d length=%u", rc, ring_len(&ring));
    CHECK(memcmp(&out, &untouched, sizeof(out)) == 0, "an empty ring gave data");
}

/* ── Tests ────────────────────────────────────────────────────── */

static void test_init_empties_a_used_ring(void) {
    reset(9u);
    push_ok(1u);
    ring.overflow = 5u;
    ring.damage_drops = 6u;
    ring_init(&ring);
    CHECK(ring.head == 0u && ring.tail == 0u && ring.overflow == 0u &&
          ring.damage_drops == 0u, "head=%u tail=%u overflow=%u damage_drops=%u",
          ring.head, ring.tail, ring.overflow, ring.damage_drops);
    check_empty();
}

/* From every slot, so that each run crosses the end of the array once. */
static void test_order_and_limits_from_every_slot(void) {
    for (uint32_t start = 0; start < SLOTS; start++) {
        message_t extra = make(9999u);
        reset(start);
        check_empty();
        for (uint32_t i = 0; i < FULL; i++) {
            push_ok(i);
            CHECK(ring_len(&ring) == i + 1u, "start %u: length=%u", start, ring_len(&ring));
        }
        for (uint32_t dropped = 1; dropped <= 3u; dropped++) {
            int rc = ring_push(&ring, &extra);
            CHECK(rc == 0 && ring.overflow == dropped && ring_len(&ring) == FULL,
                  "start %u: rc=%d overflow=%u length=%u",
                  start, rc, ring.overflow, ring_len(&ring));
        }
        pop_ok(0u);
        push_ok(FULL);          /* one pop makes room for one push */
        for (uint32_t i = 1; i <= FULL; i++) pop_ok(i);
        check_empty();
        CHECK(ring.overflow == 3u && ring.damage_drops == 0u && !ring_damaged(&ring),
              "start %u: a full ring gave overflow=%u damage_drops=%u",
              start, ring.overflow, ring.damage_drops);
        CHECK(ring.head < SLOTS && ring.tail == ring.head,
              "start %u: head=%u tail=%u", start, ring.head, ring.tail);
    }
    check_guards();
}

/* A damaged index must not reach memory outside the array. The refused push has
 * its own count, so that the auditor can tell damage from a full ring. */
static void test_damaged_index_is_refused(void) {
    static const uint32_t indexes[] = { SLOTS, SLOTS + 1u, 0x80000000u, UINT32_MAX };
    for (size_t i = 0; i < 2u * sizeof(indexes) / sizeof(indexes[0]); i++) {
        static ipc_ring_t before;
        message_t msg = make(3u);
        message_t out = make(77u);
        message_t untouched = out;
        reset(5u);
        push_ok(1u);
        ring.overflow = 4u;     /* from a full ring, before the damage */
        CHECK(!ring_damaged(&ring), "a good ring reports damage");
        if (i % 2u == 0u) ring.head = indexes[i / 2u];
        else              ring.tail = indexes[i / 2u];
        memcpy(&before, &ring, sizeof(before));

        int rc = ring_pop(&ring, &out);
        CHECK(rc == 0 && memcmp(&out, &untouched, sizeof(out)) == 0,
              "head=%u tail=%u: pop rc=%d operation=%u",
              before.head, before.tail, rc, out.operation);
        CHECK(memcmp(&before, &ring, sizeof(before)) == 0, "pop changed the ring");

        CHECK(ring_damaged(&ring) == 1, "head=%u tail=%u: no damage reported",
              before.head, before.tail);
        rc = ring_push(&ring, &msg);
        CHECK(rc == 0 && ring.overflow == 4u && ring.damage_drops == 1u,
              "head=%u tail=%u: push rc=%d overflow=%u damage_drops=%u",
              before.head, before.tail, rc, ring.overflow, ring.damage_drops);
        before.damage_drops = 1u;
        CHECK(memcmp(&before, &ring, sizeof(before)) == 0, "push changed the ring");
        check_guards();
    }
}

static void test_null_pointers_are_refused(void) {
    message_t msg = make(1u);
    reset(0u);
    push_ok(2u);
    ring_init(NULL);
    int rc[] = { ring_push(NULL, &msg), ring_push(&ring, NULL),
                 ring_pop(NULL, &msg), ring_pop(&ring, NULL), (int)ring_len(NULL),
                 ring_damaged(NULL) };
    for (size_t i = 0; i < sizeof(rc) / sizeof(rc[0]); i++) {
        CHECK(rc[i] == 0, "call %u: rc=%d", i, rc[i]);
    }
    CHECK(ring_len(&ring) == 1u && ring.overflow == 0u,
          "length=%u overflow=%u", ring_len(&ring), ring.overflow);
}

static uint32_t rng_state;
static uint32_t rng(uint32_t limit) {
    rng_state ^= rng_state << 13;
    rng_state ^= rng_state >> 17;
    rng_state ^= rng_state << 5;
    return rng_state % limit;
}

/* The model is two counters: messages leave in the order of their numbers. */
static void test_random_runs_match_model(void) {
    enum { SEEDS = 20, STEPS = 12000, PHASE = 1500 };
    int full = 0, empty = 0, wraps = 0;
    for (uint32_t seed = 1; seed <= SEEDS; seed++) {
        uint32_t pushed = 0, popped = 0, dropped = 0;
        rng_state = seed * 2654435761u;
        reset(rng(SLOTS));
        for (uint32_t step = 0; step < STEPS; step++) {
            /* Alternate fill and drain phases, to reach both limits. */
            uint32_t push_percent = (step / PHASE) % 2u == 0u ? 70u : 30u;
            uint32_t head = ring.head;
            if (rng(100u) < push_percent) {
                if (pushed - popped < FULL) {
                    push_ok(pushed++);
                } else {
                    message_t msg = make(pushed);
                    int rc = ring_push(&ring, &msg);
                    CHECK(rc == 0, "seed %u step %u: rc=%d", seed, step, rc);
                    dropped++;
                    full++;
                }
            } else if (popped < pushed) {
                pop_ok(popped++);
            } else {
                check_empty();
                empty++;
            }
            wraps += ring.head < head;
            CHECK(ring_len(&ring) == pushed - popped && ring.overflow == dropped,
                  "seed %u step %u: length=%u overflow=%u, expected %u and %u", seed,
                  step, ring_len(&ring), ring.overflow, pushed - popped, dropped);
        }
        check_guards();
    }
    /* A run that never reaches a limit proves nothing about it. */
    CHECK(full > 0 && empty > 0 && wraps > 0,
          "not reached: full=%d empty=%d wraps=%d", full, empty, wraps);
    printf("  %d random steps: %d full, %d empty, %d wraps\n",
           SEEDS * STEPS, full, empty, wraps);
}

int main(int argc, char **argv) {
    static const struct { const char *name; void (*run)(void); } tests[] = {
        { "init_empties_a_used_ring", test_init_empties_a_used_ring },
        { "order_and_limits_from_every_slot", test_order_and_limits_from_every_slot },
        { "damaged_index_is_refused", test_damaged_index_is_refused },
        { "null_pointers_are_refused", test_null_pointers_are_refused },
        { "random_runs_match_model", test_random_runs_match_model },
    };
    for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        if (argc > 1 && strcmp(argv[1], tests[i].name) != 0) continue;
        tests[i].run();
        printf("PASS: %s\n", tests[i].name);
    }
    return 0;
}
