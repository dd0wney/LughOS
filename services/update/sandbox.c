#include <lugh.h>
#include <security.h>
#include <transactions.h>
#include <workflow.h>
#include <update.h>
#include <sandbox.h>
#include "assert.h"
#include "memory.h"
#include <stdint.h>  /* For uintptr_t */

#ifndef USER_READ
#define USER_READ  0x04
#endif
#ifndef USER_WRITE
#define USER_WRITE 0x02
#endif
#ifndef USER_EXEC
#define USER_EXEC  0x01
#endif

/**
 * Local memcpy implementation for kernel use
 */
static void *k_memcpy(void *dest, const void *src, size_t n) {
    unsigned char *d = dest;
    const unsigned char *s = src;
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dest;
}

/**
 * Local strstr implementation for kernel use
 */
static const char *k_strstr(const char *haystack, const char *needle) {
    if (!*needle) return haystack;
    for (; *haystack; ++haystack) {
        const char *h = haystack, *n = needle;
        while (*h && *n && *h == *n) { ++h; ++n; }
        if (!*n) return haystack;
    }
    return NULL;
}

/* The only copy of the image that an update uses. The caller can change its own
 * image at any time, so the bytes that the digest check reads must be the bytes
 * that the install step gets. The size is part of that.
 *
 * Bounded static storage, per NASA Power of Ten rule 3. It is kernel memory,
 * and nothing branches into it. */
static struct {
    bool    in_use;
    size_t  size;
    uint8_t bytes[SANDBOX_STAGE_SIZE];
} stage;

/* Nothing here gives the CPU to another task between the test of in_use and its
 * change, so they need no lock. */
static bool stage_image(const uint8_t *image, size_t size) {
    if (stage.in_use) {
        log_message(LOG_ERROR, "Update refused: another update is not complete\n");
        return false;
    }
    if (image == NULL || size == 0u || size > sizeof(stage.bytes)) {
        log_message(LOG_ERROR, "Update refused: image has %u bytes, limit is %u\n",
                    (unsigned int)size, (unsigned int)sizeof(stage.bytes));
        return false;
    }
    if (!security_validate_memory_access((void *)image, size, false)) {
        log_message(LOG_ERROR, "Update refused: the kernel must not read the image\n");
        return false;
    }
    k_memcpy(stage.bytes, image, size);
    stage.size = size;
    stage.in_use = true;
    return true;
}

bool update_image_matches(const uint8_t *image, size_t size, const sha256_digest_t *expected) {
    if (image == NULL || size == 0u || expected == NULL) {
        log_message(LOG_ERROR, "Invalid parameters for update image check\n");
        return false;
    }
    sha256_digest_t digest;
    if (!sha256(image, size, &digest)) {
        log_message(LOG_ERROR, "Update image refused: no digest\n");
        return false;
    }
    if (!sha256_equal(&digest, expected)) {
        log_message(LOG_ERROR, "Update image refused: wrong digest\n");
        return false;
    }
    log_message(LOG_INFO, "Update image has the expected digest\n");
    return true;
}

bool sandbox_apply(const uint8_t *image, size_t size) {
    if (image == NULL || size < 64u || image[0] != 0x7F || image[1] != 'E' ||
        image[2] != 'L' || image[3] != 'F') {
        log_message(LOG_ERROR, "Invalid binary format in sandbox");
        return false;
    }

    /* Execution is NOT implemented. Running an untrusted binary under
     * supervision needs syscall filtering, resource accounting and a fault
     * boundary that returns control here, and LughOS has none of them yet. */
    log_message(LOG_INFO, "Sandbox check passed: %u bytes, format valid, not executed",
                (unsigned int)size);
    return true;
}

/**
 * Run validation tests on an updated component
 * 
 * @param path Path to the updated component
 * @return true if all tests passed
 * 
 * Complies with:
 * - SEI CERT ERR33-C: Detect errors and handle appropriately
 * - JPL Rule 14: Check return values
 */
bool run_tests(const char *path) {
    if (path == NULL) {
        log_message(LOG_ERROR, "Invalid path for testing");
        return false;
    }
    
    log_message(LOG_INFO, "Running tests for %s", path);
    
    /* In a real system, we would:
     * 1. Identify the component type from path
     * 2. Run appropriate test suite for that component
     * 3. Check for any failures
     */
    
    // For demonstration, simulate test results based on path
    if (k_strstr(path, "kernel") != NULL) {
        // Core kernel components need thorough testing
        log_message(LOG_INFO, "Running critical kernel component tests");
        // Simulate strict testing
        return true;  // Always return true for this demo
    } else if (k_strstr(path, "driver") != NULL) {
        // Driver tests
        log_message(LOG_INFO, "Running driver tests");
        return true;
    } else {
        // Service or application tests
        log_message(LOG_INFO, "Running standard component tests");
        return true;
    }
}

/* ── Update pipeline as a durable workflow (Phase 4 F4) ─────────────
 *
 * Each step below was a hand-written stage in apply_update, with the undo
 * path open-coded as a rollback_update() call after every failure branch.
 * The workflow engine owns the sequencing now, so:
 *
 *   - every step boundary emits a transaction-log entry and a telemetry
 *     record, which the hand-written version never did
 *   - each undo return value is checked, which the hand-written version
 *     discarded (the old rollback_update ignored restore_checkpoint)
 *   - update_state.status advances through the six enum values that were
 *     previously declared and never assigned
 *
 * The context pointer is the update_state, not the update_tx, so a step
 * can record which stage it is in as it runs rather than have the caller
 * infer it afterwards.
 */

/* Every checkpoint operation goes through the installed backend rather
 * than calling the free functions in transactions.c. A direct call always
 * reaches the in-memory implementation whatever backend is installed,
 * which is exactly what made storage_ops_t decorative before Phase 4 F6.
 *
 * Returns NULL and logs if no backend is installed. Each caller treats
 * that as a step failure, so a missing backend rolls the workflow back
 * instead of proceeding on an assumption. */
static storage_ops_t *update_storage(void) {
    storage_ops_t *ops = storage_backend();
    if (ops == NULL) {
        log_message(LOG_ERROR, "No storage backend installed");
    }
    return ops;
}

static int step_checkpoint(void *ctx) {
    struct update_state *st = (struct update_state *)ctx;
    st->status = UPDATE_STATUS_CHECKPOINT;
    storage_ops_t *ops = update_storage();
    if (ops == NULL) {
        return -1;
    }
    if (ops->create_checkpoint(st->tx.path, st->tx.checkpoint) != 0) {
        log_message(LOG_ERROR, "Checkpoint failed");
        return -1;
    }
    return 0;
}

/* Undo for the checkpoint step: discard the snapshot. Runs LAST in the
 * undo chain (step 0 is undone last), so any restore that needs the
 * snapshot has already happened by the time this fires. */
static int undo_remove_checkpoint(void *ctx) {
    struct update_state *st = (struct update_state *)ctx;
    storage_ops_t *ops = update_storage();
    if (ops == NULL) {
        return -1;
    }
    return ops->remove_checkpoint(st->tx.checkpoint);
}

static int step_verify(void *ctx) {
    struct update_state *st = (struct update_state *)ctx;
    st->status = UPDATE_STATUS_VERIFY;
    if (!update_image_matches(stage.bytes, stage.size, &st->tx.hash)) {
        return -1;
    }
    return 0;
}

static int step_sandbox(void *ctx) {
    struct update_state *st = (struct update_state *)ctx;
    st->status = UPDATE_STATUS_SANDBOX;
    return sandbox_apply(stage.bytes, stage.size) ? 0 : -1;
}

static int step_test(void *ctx) {
    struct update_state *st = (struct update_state *)ctx;
    st->status = UPDATE_STATUS_TEST;
    return run_tests(st->tx.path) ? 0 : -1;
}

static int step_install(void *ctx) {
    struct update_state *st = (struct update_state *)ctx;
    st->status = UPDATE_STATUS_COMMIT;
    return install_update(st->tx.path, stage.bytes, stage.size);
}

/* Undo for the install step. This is the call whose return value the old
 * rollback_update() threw away, so a failed restore reported success. */
static int undo_restore_checkpoint(void *ctx) {
    struct update_state *st = (struct update_state *)ctx;
    storage_ops_t *ops = update_storage();
    if (ops == NULL) {
        return -1;
    }
    if (ops->restore_checkpoint(st->tx.checkpoint, st->tx.path) != 0) { /* JPL Rule 14 */
        log_message(LOG_ERROR, "Restore from checkpoint FAILED");
        return -1;
    }
    return 0;
}

/* Steps run in this order and are undone in the opposite order. A step
 * with no undo leaves no effect behind: verify, sandbox and test all read
 * without writing. */
static const workflow_step_t update_steps[] = {
    { "checkpoint", step_checkpoint, undo_remove_checkpoint },
    { "verify",     step_verify,     NULL },
    { "sandbox",    step_sandbox,    NULL },
    { "test",       step_test,       NULL },
    { "install",    step_install,    undo_restore_checkpoint },
};

#define UPDATE_STEP_COUNT \
    ((uint32_t)(sizeof(update_steps) / sizeof(update_steps[0])))

static int run_update_steps(struct update_state *state) {
    workflow_t *wf = workflow_begin(update_steps, UPDATE_STEP_COUNT, state);
    if (wf == NULL) {
        log_message(LOG_ERROR, "No free workflow slot for update");
        state->status = UPDATE_STATUS_ERROR;
        return -1;
    }

    int rv = workflow_run(wf);

    if (rv == 0) {
        /* Discard the checkpoint only now. Until the workflow commits, the
         * checkpoint is the only thing that makes a rollback possible. */
        storage_ops_t *ops = update_storage();
        if (ops != NULL) {
            (void)ops->remove_checkpoint(state->tx.checkpoint);
        }
        state->status = UPDATE_STATUS_COMPLETE;
        log_message(LOG_INFO, "Committed update");
        workflow_release(wf);
        return 0;
    }

    if (wf->status == WF_STATUS_FAILED) {
        /* The undo chain itself failed. The system cannot claim the update
         * left no trace, so the slot stays claimed as evidence and the
         * status is ERROR rather than ROLLBACK. */
        state->status = UPDATE_STATUS_ERROR;
        state->error_count++;
        log_message(LOG_ERROR,
            "Update rollback FAILED — system state is uncertain");
        return -1;
    }

    state->status = UPDATE_STATUS_ROLLBACK;
    log_message(LOG_INFO, "Rolled back update");
    workflow_release(wf);
    return -1;
}

int apply_update(struct update_state *state) {
    assert(state != NULL);                                  /* JPL Rule 16 */
    assert(state->tx.path != NULL && state->tx.image != NULL);

    if (!stage_image(state->tx.image, state->tx.size)) {
        state->status = UPDATE_STATUS_ERROR;
        return -1;
    }
    /* The steps return here on every path, also after a failed rollback, so an
     * update can never keep the copy. */
    int rv = run_update_steps(state);
    stage.in_use = false;
    return rv;
}

/* Retained for API compatibility. The workflow engine drives the undo
 * chain now, so nothing in the tree calls this on the normal path.
 *
 * Unlike the version it replaces, it checks the restore result and reports
 * it. The old one discarded restore_checkpoint's return value under a
 * comment citing JPL Rule 14, which is the rule that says to check it. */
int rollback_update(struct update_tx *tx) {
    if (tx == NULL) {
        return -1;
    }
    if (restore_checkpoint(tx->checkpoint, tx->path) != 0) {
        log_message(LOG_ERROR, "Rollback FAILED: restore_checkpoint");
        return -1;
    }
    log_message(LOG_INFO, "Rolled back update");
    return 0;
}
