/* Host tests for the update steps: services/update/sandbox.c.
 *
 * Links the objects of the x86 kernel: see tests/host/i386/runtime.c. The
 * storage and the install are stubs, so a test can make each step fail and can
 * read the bytes that the install step gets.
 *
 * The workflow engine reports each step to the auditor, before and after it
 * runs. The stub of the auditor uses that to act in the middle of an update.
 *
 * Build and run: make host-test
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "lugh.h"
#include "auditor.h"
#include "crypto.h"
#include "sandbox.h"
#include "security.h"
#include "transactions.h"
#include "update.h"
#include "workflow.h"

#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        printf("FAIL: %s:%d: %s: ", __FILE__, __LINE__, #cond); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        exit(1); \
    } \
} while (0)

#define IMAGE_SIZE 300u

typedef struct {
    struct update_state state;
    uint8_t image[SANDBOX_STAGE_SIZE + 1u];
} update_t;

static update_t first, second;

/* What the install step got. */
static struct { uint32_t count; size_t size; uint8_t bytes[SANDBOX_STAGE_SIZE]; } installed;

/* Which step of the next update fails. */
static struct { bool no_access, no_backend, checkpoint, remove, install; } fails;

static uint32_t discarded_checkpoints;

/* Runs once, at the given report of the workflow engine. */
static struct { void (*run)(void); uint32_t at, reports; } attack;

/* ── Stubs ────────────────────────────────────────────────────── */

task_t *current_task;

void log_message(log_level_t level, const char *format, ...) {
    (void)level;
    (void)format;
}

void assert_impl(bool cond, const char *message, const char *file, int line) {
    CHECK(cond, "kernel assert: %s, %s:%d", message, file, line);
}

bool security_validate_memory_access(void *ptr, size_t size, bool is_write) {
    if (fails.no_access) {
        CHECK(ptr == first.image && size == first.state.tx.size && !is_write,
              "wrong access check");
        return false;
    }
    return true;
}

static int create(const char *src, const char *dst) {
    (void)src;
    (void)dst;
    return fails.checkpoint ? -1 : 0;
}

static int restore(const char *src, const char *dst) {
    (void)src;
    (void)dst;
    return 0;
}

static int discard(const char *checkpoint) {
    (void)checkpoint;
    discarded_checkpoints++;
    return fails.remove ? -1 : 0;
}

static storage_ops_t backend = {
    .create_checkpoint = create, .restore_checkpoint = restore, .remove_checkpoint = discard,
};

storage_ops_t *storage_backend(void) { return fails.no_backend ? NULL : &backend; }
int restore_checkpoint(const char *src, const char *dst) { return restore(src, dst); }

int install_update(const char *path, const uint8_t *image, size_t size) {
    (void)path;
    if (fails.install) return -1;
    CHECK(size <= sizeof(installed.bytes), "install of %zu bytes", size);
    installed.count++;
    installed.size = size;
    memcpy(installed.bytes, image, size);
    return 0;
}

uint64_t generate_transaction_id(void) {
    static uint32_t id;
    return ++id;
}

int log_transaction(txn_log_entry_t *entry) {
    (void)entry;
    return 0;
}

void auditor_workflow(uint64_t workflow_id, uint32_t owner_task_id, uint32_t step_index,
                      uint32_t status, uint32_t done_count, int step_rv, uint8_t event) {
    (void)workflow_id; (void)owner_task_id; (void)step_index; (void)status;
    (void)done_count; (void)step_rv; (void)event;
    if (attack.reports++ == attack.at && attack.run != NULL) {
        void (*run)(void) = attack.run;
        attack.run = NULL;
        run();
    }
}

/* ── Helpers ──────────────────────────────────────────────────── */

static void hash(const uint8_t *data, size_t size, sha256_digest_t *digest) {
    CHECK(sha256(data, size, digest), "no digest of %zu bytes", size);
}

static void prepare(update_t *update, size_t size, uint32_t seed) {
    static char path[] = "service", checkpoint[] = "checkpoint";
    for (size_t i = 0; i < size; i++) update->image[i] = (uint8_t)(i * 7u + seed);
    memcpy(update->image, "\x7F" "ELF", size < 4u ? size : 4u);
    memset(&update->state, 0, sizeof(update->state));
    update->state.tx.path = path;
    update->state.tx.checkpoint = checkpoint;
    update->state.tx.image = update->image;
    update->state.tx.size = size;
    hash(update->image, size, &update->state.tx.hash);
}

static int run(update_t *update, void (*attack_with)(void), uint32_t at) {
    memset(&installed, 0, sizeof(installed));
    attack.run = attack_with;
    attack.at = at;
    attack.reports = 0;
    return apply_update(&update->state);
}

/* A good update gives the install step exactly the bytes that have the digest. */
static void check_good_update(size_t size, const char *when) {
    prepare(&first, size, 3u);
    discarded_checkpoints = 0;
    int rc = run(&first, NULL, 0);
    CHECK(discarded_checkpoints == 1u, "%s: %u checkpoints discarded", when,
          discarded_checkpoints);
    CHECK(rc == 0 && first.state.status == UPDATE_STATUS_COMPLETE, "%s: result %d, status %d",
          when, rc, (int)first.state.status);
    CHECK(installed.count == 1u && installed.size == size &&
          memcmp(installed.bytes, first.image, size) == 0, "%s: wrong bytes installed", when);
}

/* ── Tests ────────────────────────────────────────────────────── */

static void test_good_update(void) {
    check_good_update(64u, "smallest image");
    check_good_update(IMAGE_SIZE, "image");
    check_good_update(SANDBOX_STAGE_SIZE, "largest image");
}

static void change_byte(void) { first.image[200] ^= 1u; }
static void change_format(void) { first.image[1] = 'X'; }
static void change_size(void) { first.state.tx.size = 10u; }
static void change_pointer(void) { first.state.tx.image = second.image; }

/* The caller changes its own data at each point of the update. The install step
 * must still get the bytes that the digest check read. */
static void test_installs_checked_bytes(void) {
    static const struct { const char *name; void (*run)(void); } changes[] = {
        { "byte", change_byte }, { "format", change_format },
        { "size", change_size }, { "pointer", change_pointer },
    };
    prepare(&first, IMAGE_SIZE, 3u);
    CHECK(run(&first, NULL, 0) == 0, "no attack");
    uint32_t reports = attack.reports;
    CHECK(reports >= 10u, "only %u reports for five steps", reports);

    for (size_t c = 0; c < sizeof(changes) / sizeof(changes[0]); c++) {
        for (uint32_t at = 0; at < reports; at++) {
            prepare(&second, IMAGE_SIZE, 9u);
            prepare(&first, IMAGE_SIZE, 3u);
            sha256_digest_t checked = first.state.tx.hash, got;
            int rc = run(&first, changes[c].run, at);
            CHECK(attack.run == NULL, "%s, report %u: no attack", changes[c].name, at);
            CHECK(rc == 0 && installed.count == 1u, "%s, report %u: result %d, %u installs",
                  changes[c].name, at, rc, installed.count);
            hash(installed.bytes, installed.size, &got);
            CHECK(installed.size == IMAGE_SIZE && sha256_equal(&got, &checked),
                  "%s, report %u: the installed bytes were not checked", changes[c].name, at);
        }
    }
}

static int second_result;

/* Twice, because the first refusal must not free the copy. */
static void start_second(void) {
    second_result = apply_update(&second.state);
    if (second_result == -1) second_result = apply_update(&second.state);
}

/* There is one copy, so a second update must not touch it. */
static void test_second_update_is_refused(void) {
    prepare(&first, IMAGE_SIZE, 3u);
    CHECK(run(&first, NULL, 0) == 0, "no second update");
    uint32_t reports = attack.reports;

    for (uint32_t at = 0; at < reports; at++) {
        prepare(&second, IMAGE_SIZE, 9u);
        prepare(&first, IMAGE_SIZE, 3u);
        second_result = 99;
        int rc = run(&first, start_second, at);
        CHECK(second_result == -1 && second.state.status == UPDATE_STATUS_ERROR,
              "report %u: second update gives %d, status %d", at, second_result,
              (int)second.state.status);
        CHECK(rc == 0 && installed.count == 1u && installed.size == IMAGE_SIZE &&
              memcmp(installed.bytes, first.image, IMAGE_SIZE) == 0,
              "report %u: the second update changed the first", at);
    }
    CHECK(apply_update(&second.state) == 0, "the second update fails after the first ended");
}

static void test_image_check(void) {
    prepare(&first, IMAGE_SIZE, 3u);
    const sha256_digest_t *digest = &first.state.tx.hash;
    CHECK(update_image_matches(first.image, IMAGE_SIZE, digest), "correct image");
    CHECK(!update_image_matches(NULL, IMAGE_SIZE, digest), "no image");
    CHECK(!update_image_matches(first.image, 0u, digest), "size 0");
    CHECK(!update_image_matches(first.image, IMAGE_SIZE, NULL), "no digest");
    CHECK(!update_image_matches(first.image, IMAGE_SIZE - 1u, digest), "wrong size");
    fails.no_access = true;
    CHECK(!update_image_matches(first.image, IMAGE_SIZE, digest), "unreadable image");
    fails.no_access = false;
}

static void test_every_magic_byte_counts(void) {
    for (uint32_t i = 0; i < 4u; i++) {
        prepare(&first, IMAGE_SIZE, 3u);
        first.image[i] ^= 1u;
        hash(first.image, IMAGE_SIZE, &first.state.tx.hash);
        CHECK(run(&first, NULL, 0) == -1 && installed.count == 0u, "byte %u", i);
    }
}

/* Each way to fail must leave the copy free for the next update. */
static void test_every_failure_frees_the_copy(void) {
    static const struct {
        const char *name;
        size_t size;
        bool damaged_digest, damaged_format, no_access, no_backend, checkpoint, install, remove;
        update_status_t status;
    } cases[] = {
        { .name = "empty image", .size = 0u, .status = UPDATE_STATUS_ERROR },
        { .name = "image too large", .size = SANDBOX_STAGE_SIZE + 1u, .status = UPDATE_STATUS_ERROR },
        { .name = "image that the kernel must not read", .size = IMAGE_SIZE, .no_access = true,
          .status = UPDATE_STATUS_ERROR },
        { .name = "wrong digest", .size = IMAGE_SIZE, .damaged_digest = true,
          .status = UPDATE_STATUS_ROLLBACK },
        { .name = "wrong format", .size = IMAGE_SIZE, .damaged_format = true,
          .status = UPDATE_STATUS_ROLLBACK },
        { .name = "image too short", .size = 63u, .status = UPDATE_STATUS_ROLLBACK },
        { .name = "no backend", .size = IMAGE_SIZE, .no_backend = true,
          .status = UPDATE_STATUS_ROLLBACK },
        { .name = "no checkpoint", .size = IMAGE_SIZE, .checkpoint = true,
          .status = UPDATE_STATUS_ROLLBACK },
        { .name = "no install", .size = IMAGE_SIZE, .install = true,
          .status = UPDATE_STATUS_ROLLBACK },
        { .name = "no rollback", .size = IMAGE_SIZE, .install = true, .remove = true,
          .status = UPDATE_STATUS_ERROR },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        prepare(&first, cases[i].size, 3u);
        if (cases[i].damaged_format) {
            first.image[1] = 'X';
            hash(first.image, cases[i].size, &first.state.tx.hash);
        }
        if (cases[i].damaged_digest) first.state.tx.hash.bytes[31] ^= 1u;
        fails.no_access = cases[i].no_access;
        fails.no_backend = cases[i].no_backend;
        fails.checkpoint = cases[i].checkpoint;
        fails.install = cases[i].install;
        fails.remove = cases[i].remove;
        int rc = run(&first, NULL, 0);
        memset(&fails, 0, sizeof(fails));
        CHECK(rc == -1 && first.state.status == cases[i].status && installed.count == 0u,
              "%s: result %d, status %d, %u installs", cases[i].name, rc,
              (int)first.state.status, installed.count);
        check_good_update(IMAGE_SIZE, cases[i].name);
    }
}

static int no_step(void *ctx) {
    (void)ctx;
    return 0;
}

static void test_full_workflow_table_frees_the_copy(void) {
    static const workflow_step_t step = { "none", no_step, NULL };
    workflow_t *held[WORKFLOW_MAX_ACTIVE];
    uint32_t count = 0;
    while (count < WORKFLOW_MAX_ACTIVE && (held[count] = workflow_begin(&step, 1u, NULL)) != NULL) {
        count++;
    }
    CHECK(count > 0u, "the table was full before the test");
    prepare(&first, IMAGE_SIZE, 3u);
    CHECK(run(&first, NULL, 0) == -1 && first.state.status == UPDATE_STATUS_ERROR &&
          installed.count == 0u, "update with a full table: status %d", (int)first.state.status);
    while (count > 0u) workflow_release(held[--count]);
    check_good_update(IMAGE_SIZE, "after a full table");
}

int main(void) {
#define RUN(test) do { test_##test(); printf("PASS: %s\n", #test); } while (0)
    RUN(image_check);
    RUN(good_update);
    RUN(installs_checked_bytes);
    RUN(second_update_is_refused);
    RUN(every_magic_byte_counts);
    RUN(every_failure_frees_the_copy);
    RUN(full_workflow_table_frees_the_copy);
    return 0;
}
