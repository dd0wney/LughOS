/* Host tests for the page frame allocator.
 *
 * Links the object of the x86 kernel: see tests/host/i386/runtime.c. The
 * allocator only hands out addresses, so nothing here touches a page. The boot
 * test in kernel/main.c writes to them.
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

#define MAX_FRAMES 1024u

/* Which frames are in use, by the rules of the header. */
static struct { uint32_t base, count, used; bool in_use[MAX_FRAMES]; } model;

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

/* A defect: the count of free frames wraps, and the caller gets a frame that
 * the init will give out again. */
static void test_defect_alloc_before_init(void) {
    CHECK(frame_count_free() == 0u, "count %u", frame_count_free());
    CHECK(alloc_frame() != 0u && frame_count_free() == UINT32_MAX, "count %u",
          frame_count_free());
}

static void test_init_frees_every_frame(void) {
    frame_allocator_init();
    model.count = frame_count_free();
    model.base = alloc_frame();
    CHECK(model.count > 0u && model.count <= MAX_FRAMES, "count %u", model.count);
    CHECK(model.base != 0u && model.base % MM_FRAME_SIZE == 0u, "first frame %u", model.base);
    model.in_use[0] = true;
    model.used = 1u;
}

/* A defect: the second init frees a frame that its owner still uses. */
static void test_defect_second_init(void) {
    frame_allocator_init();
    CHECK(alloc_frame() == model.base, "the frame in use did not come back");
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

int main(void) {
    static const struct { const char *name; void (*run)(void); } tests[] = {
        { "defect_alloc_before_init", test_defect_alloc_before_init },
        { "init_frees_every_frame", test_init_frees_every_frame },
        { "defect_second_init", test_defect_second_init },
        { "every_frame_once", test_every_frame_once },
        { "bad_frees_are_refused", test_bad_frees_are_refused },
        { "mixed_calls_match_model", test_mixed_calls_match_model },
    };
    for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        tests[i].run();
        printf("PASS: %s\n", tests[i].name);
    }
    return 0;
}
