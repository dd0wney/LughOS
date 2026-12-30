/* Host tests for the page frame allocator.
 *
 * Links the object of the x86 kernel: see tests/host/i386/runtime.c. The
 * allocator only hands out addresses, so nothing here touches a page. The boot
 * test in kernel/main.c writes to them.
 *
 * The init works once, so these tests run in order in one process. The argument
 * "small_pool" runs them on another pool: 33 frames at the end of the address
 * space.
 *
 * Build and run: make host-test
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "lugh.h"
#include "memory.h"

#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        printf("FAIL: %s:%d: %s: ", __FILE__, __LINE__, #cond); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        exit(1); \
    } \
} while (0)

#define MAX_FRAMES MM_FRAME_POOL_MAX

/* Only for the test of damaged memory. In the kernel no other object can use it:
 * see scripts/check_private_data.py. */
extern struct { uint32_t used[MAX_FRAMES / 32u], start, count; } frame_pool;

/* Which frames are in use, by the rules of the header. */
static struct { uint32_t base, count, used; bool in_use[MAX_FRAMES]; } model;

static uint32_t pool_start = MM_FRAME_POOL_START, pool_end = MM_FRAME_POOL_END;
static uint32_t refusals_logged;

void log_message(log_level_t level, const char *format, ...) {
    (void)format;
    if (level >= LOG_WARNING) refusals_logged++;
}

/* The allocator gives the lowest free frame, or 0 and a message. */
static uint32_t check_alloc(const char *when) {
    uint32_t want = 0, refusals = refusals_logged;
    for (uint32_t i = 0; i < model.count && want == 0u; i++) {
        if (!model.in_use[i]) {
            want = model.base + i * MM_FRAME_SIZE;
            model.in_use[i] = true;
            model.used++;
        }
    }
    uint32_t got = alloc_frame();
    CHECK(got == want, "%s: got %u, want %u", when, got, want);
    CHECK(refusals_logged == refusals + (want == 0u), "%s: %u messages", when,
          refusals_logged - refusals);
    CHECK(frame_count_free() == model.count - model.used, "%s: count %u, want %u",
          when, frame_count_free(), model.count - model.used);
    return got;
}

static void check_free(const char *when, uint32_t frame) {
    uint32_t refusals = refusals_logged;
    free_frame(frame);
    model.in_use[(frame - model.base) / MM_FRAME_SIZE] = false;
    model.used--;
    CHECK(refusals_logged == refusals && frame_count_free() == model.count - model.used,
          "%s: free %u: count %u, %u messages", when, frame, frame_count_free(),
          refusals_logged - refusals);
}

/* A refused free leaves a message in the log, and the pool as it was. */
static void check_free_refused(const char *when, uint32_t addr) {
    uint32_t refusals = refusals_logged, count = frame_count_free();
    free_frame(addr);
    CHECK(refusals_logged == refusals + 1u && frame_count_free() == count,
          "%s: free %u: count %u, was %u, %u messages", when, addr,
          frame_count_free(), count, refusals_logged - refusals);
}

static void check_bad_frees_refused(const char *when) {
    uint32_t end = model.base + model.count * MM_FRAME_SIZE;
    const uint32_t bad[] = {
        0u, 1u, MM_FRAME_SIZE, model.base - MM_FRAME_SIZE, model.base - 1u,
        model.base + 1u, model.base + MM_FRAME_SIZE / 2u, model.base + MM_FRAME_SIZE - 1u,
        end - 1u, end, end + 1u, end + MM_FRAME_SIZE, end + 32u * MM_FRAME_SIZE,
        model.base + 0x80000000u, UINT32_MAX - MM_FRAME_SIZE + 1u, UINT32_MAX,
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) check_free_refused(when, bad[i]);
}

/* ── Tests ────────────────────────────────────────────────────── */

/* A refused init leaves a message in the log, and the pool as it was. */
static void check_init_refused(const char *when, uint32_t start, uint32_t end) {
    uint32_t refusals = refusals_logged, count = frame_count_free();
    frame_allocator_init(start, end);
    CHECK(refusals_logged == refusals + 1u && frame_count_free() == count,
          "%s: init %u to %u: count %u, was %u, %u messages", when, start, end,
          frame_count_free(), count, refusals_logged - refusals);
}

static void test_no_frames_before_init(void) {
    for (int again = 0; again < 3; again++) check_alloc("before init");
    const uint32_t addrs[] = { 0u, 1u, MM_FRAME_SIZE, MM_FRAME_POOL_START, UINT32_MAX };
    for (size_t i = 0; i < sizeof(addrs) / sizeof(addrs[0]); i++) {
        check_free_refused("before init", addrs[i]);
    }
}

static void test_bad_ranges_are_refused(void) {
    const uint32_t start = MM_FRAME_POOL_START, end = MM_FRAME_POOL_END;
    const struct { uint32_t start, end; } bad[] = {
        { 0u, 0u }, { 0u, MM_FRAME_SIZE },      /* 0 is the address that means "no frame" */
        { start, start }, { end, start }, { start, 0u }, { UINT32_MAX - MM_FRAME_SIZE + 1u, 0u },
        { start + 1u, end }, { start, end - 1u }, { start + 1u, end + 1u },
        { start + MM_FRAME_SIZE / 2u, end }, { start, end - MM_FRAME_SIZE / 2u },
        { start, start + (MAX_FRAMES + 1u) * MM_FRAME_SIZE },
        { MM_FRAME_SIZE, UINT32_MAX - MM_FRAME_SIZE + 1u },
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        check_init_refused("bad range", bad[i].start, bad[i].end);
        check_alloc("bad range");
    }
}

static void test_init_frees_every_frame(void) {
    uint32_t refusals = refusals_logged;
    frame_allocator_init(pool_start, pool_end);
    model.base = pool_start;
    model.count = (pool_end - pool_start) / MM_FRAME_SIZE;
    CHECK(frame_count_free() == model.count && refusals_logged == refusals,
          "count %u, %u messages", frame_count_free(), refusals_logged - refusals);
}

/* With another range, a second init could give out frames that are in use. */
static void check_second_init_refused(const char *when) {
    check_init_refused(when, pool_start, pool_end);
    check_init_refused(when, pool_start + MM_FRAME_SIZE, pool_end);
    check_init_refused(when, pool_start - MM_FRAME_SIZE, pool_end - MM_FRAME_SIZE);
    check_init_refused(when, 0u, 0u);
}

static void test_second_init_is_refused(void) {
    check_second_init_refused("no frame in use");
    check_alloc("after a refused init");
    check_second_init_refused("one frame in use");
    check_alloc("after a refused init");
}

static void test_every_frame_once(void) {
    while (model.used < model.count) check_alloc("fill the pool");
    for (int again = 0; again < 3; again++) check_alloc("full pool");
}

static void test_bad_frees_are_refused(void) {
    check_bad_frees_refused("full pool");
    for (uint32_t i = 0; i < model.count; i++) {
        uint32_t frame = model.base + i * MM_FRAME_SIZE;
        check_free("empty the pool", frame);
        check_free_refused("double free", frame);
    }
    check_bad_frees_refused("empty pool");
}

/* The number of frames in use goes up and down between the phases. */
static void test_mixed_calls_match_model(void) {
    uint32_t random = 1u;
    for (uint32_t step = 0; step < 20000u; step++) {
        random = random * 1103515245u + 12345u;
        uint32_t i = (random >> 8) % model.count;
        uint32_t allocs_in_four = step / 2500u % 2u == 0u ? 3u : 1u;
        if ((random >> 24 & 3u) < allocs_in_four) {
            check_alloc("mixed calls");
        } else if (model.in_use[i]) {
            check_free("mixed calls", model.base + i * MM_FRAME_SIZE);
        } else {
            check_free_refused("mixed calls", model.base + i * MM_FRAME_SIZE);
        }
        if (step % 101u == 0u) check_bad_frees_refused("mixed calls");
    }
}

/* A damaged count cannot make the pool larger than its bitmap. */
static void test_damaged_count_stays_in_bitmap(void) {
    frame_pool.count = UINT32_MAX;
    while (model.used < model.count) check_alloc("damaged count");
    check_alloc("damaged count");
    check_bad_frees_refused("damaged count");
    frame_pool.count = model.count;
}

int main(int argc, char **argv) {
    static const struct { const char *name; void (*run)(void); } tests[] = {
        { "no_frames_before_init", test_no_frames_before_init },
        { "bad_ranges_are_refused", test_bad_ranges_are_refused },
        { "init_frees_every_frame", test_init_frees_every_frame },
        { "second_init_is_refused", test_second_init_is_refused },
        { "every_frame_once", test_every_frame_once },
        { "bad_frees_are_refused", test_bad_frees_are_refused },
        { "mixed_calls_match_model", test_mixed_calls_match_model },
        { "damaged_count_stays_in_bitmap", test_damaged_count_stays_in_bitmap },
    };
    size_t count = sizeof(tests) / sizeof(tests[0]);
    if (argc > 1 && strcmp(argv[1], "small_pool") == 0) {
        count--;   /* the last test needs a pool as large as the bitmap */
        pool_end = UINT32_MAX - MM_FRAME_SIZE + 1u;
        pool_start = pool_end - 33u * MM_FRAME_SIZE;
    }
    for (size_t i = 0; i < count; i++) {
        tests[i].run();
        printf("PASS: %s\n", tests[i].name);
    }
    return 0;
}
