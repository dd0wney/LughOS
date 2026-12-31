#include "lugh.h"
#include "security.h"
#include "hardware.h"
#include "interrupt.h"
#include "nngcompat.h"
#include "console.h"
#include "crypto.h"
#include "auditor.h"
#include "capabilities.h"
#include "domain_graph.h"
#include "transactions.h"
#include "workflow.h"
#include "update.h"
#include "sandbox.h"
#include "memory.h"
#include "main_debug.h"

// Forward declarations
#ifndef LUGH_CAPTURE_BUILD
void test_nng(void);
void test_nng_patterns(void);
void test_energy_grid_alert(void);
void test_update_system(void);
void test_auditor(void);
void test_ipc_enforcement(void);
void test_task_caps(void);
void test_task_lifecycle(void);
void test_frame_allocator(void);
void test_mmu_protection(void);
void test_fault_telemetry(void);
#endif /* !LUGH_CAPTURE_BUILD */
int  init_ipc(void);
int  ipc_create_channel(uint32_t security_level, uint32_t domain,
                        uint32_t cap_mask, int protocol);
int  ipc_send(int channel_id, message_t *msg);
int  ipc_recv(int channel_id, message_t *msg, bool nonblock);
int  ipc_connect(int src_id, int dst_id);
int  ipc_close_channel(int channel_id);
void syscall_handler(uint32_t num, uint32_t arg1, uint32_t arg2, uint32_t arg3);

extern scheduler_ops_t rr_scheduler;

/* The user-mode IPC bootstrap. user_init_task is the identity user
 * programs run as in Phase 3 — narrowed caps (CAP_IPC_SEND only) so
 * the existing escalation gate in ipc_create_channel actually bites
 * when user code asks for privileged ops. user_bootstrap_channel is
 * the single channel SYS_IPC_SEND routes through (channel-id is not
 * in the syscall ABI in Phase 3; extending it is Phase 4). */
static task_t user_init_task;
int user_bootstrap_channel = -1;

#ifndef LUGH_CAPTURE_BUILD
// Test NNG messaging functionality
void test_nng(void) {
    log_message(LOG_INFO, "Testing NNG messaging functionality...\n");
    // JPL Rule 14: Check return values of all non-void functions
    // SEI CERT EXP12-C: Do not ignore values returned by functions
    // JPL Rule 16: Use assertions for critical invariants (not shown here, but should be used in real tests)
    
    // Create a socket
    nng_socket_t socket;
    int rv = nng_socket_create(&socket, NNG_PROTO_PUB0, 0u);
    if (rv != NNG_OK) {
        log_message(LOG_ERROR, "Failed to create socket: %d\n", rv);
        return;
    }
    
    // Test raw NNG messaging first
    nng_msg_t *raw_msg;
    rv = nng_msg_alloc(&raw_msg, 0);
    if (rv != NNG_OK) {
        log_message(LOG_ERROR, "Failed to allocate message: %d\n", rv);
        nng_socket_close(&socket);
        return;
    }
    
    // Add data to message
    const char *data = "Hello from LughOS!";
    // JPL Rule 15: Validate parameters before use
    // SEI CERT STR31-C: Guarantee storage for strings has space for null terminator
    rv = nng_msg_append(raw_msg, data, strlen(data));
    if (rv != NNG_OK) {
        log_message(LOG_ERROR, "Failed to append data to message: %d\n", rv);
        nng_msg_free(raw_msg);
        nng_socket_close(&socket);
        return;
    }
    
    // Send the raw message
    rv = nng_send(&socket, raw_msg, 0);
    if (rv != NNG_OK) {
        log_message(LOG_ERROR, "Failed to send message: %d\n", rv);
        nng_socket_close(&socket);
        return;
    }
    
    log_message(LOG_INFO, "Raw NNG test message sent successfully!\n");
    
    // Now test the LughOS message format conversion
    message_t lugh_msg;
    lugh_msg.priority = PRIORITY_HIGH;
    lugh_msg.operation = OP_GRID_ALERT;
    // SEI CERT STR31-C: Use safe string copy (ensure null-termination)
    strcpy(lugh_msg.payload, "GRID_ALERT: Testing NNG conversion");
    
    // Convert LughOS message to NNG message
    nng_msg_t *converted_msg;
    rv = lugh_message_to_nng(&lugh_msg, &converted_msg);
    if (rv != NNG_OK) {
        log_message(LOG_ERROR, "Failed to convert LughOS message to NNG: %d\n", rv);
        nng_socket_close(&socket);
        return;
    }
    
    // Send the converted message
    rv = nng_send(&socket, converted_msg, 0);
    if (rv != NNG_OK) {
        log_message(LOG_ERROR, "Failed to send converted message: %d\n", rv);
        nng_socket_close(&socket);
        return;
    }
    
    log_message(LOG_INFO, "Converted LughOS->NNG message sent successfully!\n");
    nng_socket_close(&socket);
}

// Test secure messaging for energy sector operations
void test_energy_grid_alert(void) {
    log_message(LOG_INFO, "Testing energy grid alert messaging...\n");
    
    // Create an energy grid alert message
    message_t alert;
    alert.priority = PRIORITY_HIGH;
    alert.operation = OP_GRID_ALERT;
    
    // Copy payload safely
    const char* payload = "GRID_FAULT: Voltage spike detected";
    size_t payload_len = strlen(payload);
    // JPL Rule 15: Validate parameters before use
    // SEI CERT ARR30-C: Validate all array indices
    if (payload_len >= MAX_MSG_SIZE) {
        log_message(LOG_ERROR, "Payload too large for message buffer\n");
        return;
    }
    // SEI CERT STR31-C: Guarantee storage for strings has space for null terminator
    memcpy(alert.payload, payload, payload_len + 1); // +1 for null terminator
    
    // Validate the message with our updated security validation
    log_message(LOG_INFO, "Grid Alert - Priority: %u, Operation: 0x%x, Payload: %s\n",
               alert.priority, alert.operation, alert.payload);
    
    if (validate_message(&alert)) {
        log_message(LOG_INFO, "Grid alert message passed validation\n");
        
        // Test secure message transfer via NNG
        nng_socket_t socket;
        int rv = nng_socket_create(&socket, NNG_PROTO_PUB0, 0u);
        if (rv != NNG_OK) {
            log_message(LOG_ERROR, "Failed to create socket for grid alert: %d\n", rv);
            return;
        }
        
        // Convert to NNG message
        nng_msg_t *msg;
        rv = lugh_message_to_nng(&alert, &msg);
        if (rv != NNG_OK) {
            log_message(LOG_ERROR, "Failed to convert grid alert to NNG: %d\n", rv);
            nng_socket_close(&socket);
            return;
        }
        
        // Send the message
        rv = nng_send(&socket, msg, 0);
        if (rv != NNG_OK) {
            log_message(LOG_ERROR, "Failed to send grid alert: %d\n", rv);
            nng_socket_close(&socket);
            return;
        }
        
        log_message(LOG_INFO, "Grid alert sent successfully\n");
        
        // Try to receive the message back
        nng_msg_t *recv_msg;
        rv = nng_recv(&socket, &recv_msg, 0);
        if (rv == NNG_OK) {
            // Convert back to LughOS message
            message_t recv_alert;
            rv = nng_message_to_lugh(recv_msg, &recv_alert);
            if (rv == NNG_OK) {
                log_message(LOG_INFO, "Received grid alert: %s\n", recv_alert.payload);
            }
            nng_msg_free(recv_msg);
        } else {
            log_message(LOG_INFO, "No grid alerts in queue (expected for PUB socket)\n");
        }
        
        nng_socket_close(&socket);
    } else {
        log_message(LOG_ERROR, "Grid alert message failed validation\n");
    }
}

static bool update_completes(const char *path, const uint8_t *image, size_t size,
                             const sha256_digest_t *digest) {
    struct update_state update;
    if (init_update_transaction(&update, UPDATE_TYPE_SERVICE, path, image, size, digest) != 0) {
        return false;
    }
    int result = execute_update(&update);
    bool completes = result == 0 && update.status == UPDATE_STATUS_COMPLETE;
    cleanup_update_transaction(&update);
    return completes;
}

/* A refused update must fail at the digest, and not only at some other step. */
static bool digest_refuses_update(const char *path, const uint8_t *image, size_t size,
                                  const sha256_digest_t *digest) {
    return !update_image_matches(image, size, digest) &&
           !update_completes(path, image, size, digest);
}

/* Changes one bit of the image or of the digest at a time. The image keeps its
 * first four bytes, because the sandbox step checks those. */
static void test_changed_updates(const char *path, uint8_t *image, size_t size,
                                 const sha256_digest_t *digest) {
    const size_t positions[] = { 4u, size / 2u, size - 1u };
    int pass = 0;
    for (size_t i = 0; i < sizeof(positions) / sizeof(positions[0]); i++) {
        image[positions[i]] ^= 1u;
        if (digest_refuses_update(path, image, size, digest)) {
            pass++;
        } else {
            log_message(LOG_ERROR, "Changed update FAIL: byte %u of the image changed\n",
                        (unsigned int)positions[i]);
        }
        image[positions[i]] ^= 1u;
    }

    const size_t digest_positions[] = { 0u, sizeof(digest->bytes) / 2u, sizeof(digest->bytes) - 1u };
    for (size_t i = 0; i < sizeof(digest_positions) / sizeof(digest_positions[0]); i++) {
        sha256_digest_t changed = *digest;
        changed.bytes[digest_positions[i]] ^= 1u;
        if (digest_refuses_update(path, image, size, &changed)) {
            pass++;
        } else {
            log_message(LOG_ERROR, "Changed update FAIL: byte %u of the digest changed\n",
                        (unsigned int)digest_positions[i]);
        }
    }

    /* The tests above prove nothing if the unchanged update fails too. */
    if (update_completes(path, image, size, digest)) {
        pass++;
    } else {
        log_message(LOG_ERROR, "Changed update FAIL: unchanged update refused\n");
    }
    log_message(LOG_INFO, "Changed update tests: %d/7 passed\n", pass);
}

/**
 * Test the update system with a simulated update transaction
 * 
 * Creates a test update transaction and executes it to verify
 * that the update system works properly.
 * 
 * Complies with:
 * - SEI CERT ERR33-C: Detect errors and handle appropriately
 * - JPL Rule 14: Check return values
 */
void test_update_system(void) {
    log_message(LOG_INFO, "Testing update system...\n");
    
    // Create a sample binary for testing
    uint8_t test_binary[256];
    size_t test_size = sizeof(test_binary);
    
    // Initialize with ELF-like header
    test_binary[0] = 0x7F;
    test_binary[1] = 'E';
    test_binary[2] = 'L';
    test_binary[3] = 'F';
    
    // Fill rest with test pattern
    for (size_t i = 4; i < test_size; i++) {
        test_binary[i] = (uint8_t)(i & 0xFF);
    }
    
    sha256_digest_t digest;
    if (!sha256(test_binary, test_size, &digest)) {
        log_message(LOG_ERROR, "Update test setup FAIL: sha256\n");
        return;
    }

    // Create update state
    struct update_state update;

    // Initialize the update transaction
    const char *test_path = "/services/test_update.bin";

    /* Register the target path as a checkpointable buffer. Without it the
     * first pipeline step fails on an unknown key and the test proves
     * nothing about the four steps behind it. There is no filesystem in
     * Phase 3/4, so a registered buffer is what a "path" resolves to. */
    static uint8_t target_buf[256];
    for (size_t i = 0; i < sizeof(target_buf); i++) {
        target_buf[i] = 0xA5u;   /* pre-update contents */
    }
    if (storage_register_buffer(test_path, target_buf, sizeof(target_buf)) != 0) {
        log_message(LOG_ERROR, "Update test setup FAIL: register_buffer\n");
        return;
    }

    if (init_update_transaction(&update, UPDATE_TYPE_SERVICE, test_path,
                              test_binary, test_size, &digest) == 0) {

        // Execute the update
        int result = execute_update(&update);

        /* All five steps must commit. UPDATE_STATUS_COMPLETE is the only
         * acceptable terminal stage — a rollback here would mean a step
         * regressed, and ERROR would mean the undo chain also failed. */
        if (result == 0 && update.status == UPDATE_STATUS_COMPLETE) {
            log_message(LOG_INFO,
                "Update test PASS: all 5 workflow steps committed\n");
        } else {
            log_message(LOG_ERROR,
                "Update test FAIL: rv=%d stage=%d\n",
                result, (int)update.status);
        }

        // Clean up
        cleanup_update_transaction(&update);
    } else {
        log_message(LOG_ERROR, "Failed to initialize update transaction\n");
    }

    test_changed_updates(test_path, test_binary, test_size, &digest);
}

void test_auditor(void) {
    log_message(LOG_INFO, "Testing auditor telemetry path...\n");
    int ch = ipc_create_channel(0, 0, CAP_ALL, NNG_PROTO_PUB0);
    if (ch < 0) {
        log_message(LOG_ERROR, "Auditor test: failed to create IPC channel\n");
        return;
    }
    message_t msg;
    msg.priority  = PRIORITY_HIGH;
    msg.operation = 0xDEADBEEFu;
    msg.checksum  = 0;
    msg._padding1 = 0;
    memset(msg.payload, 0, MAX_MSG_SIZE);
    memcpy(msg.payload, "auditor-test", 13);
    ipc_send(ch, &msg);          /* triggers ring_push */
    auditor_tick();              /* drains ring → emits telemetry record on COM2 */
    log_message(LOG_INFO, "Auditor test: record emitted (check /tmp/lugh_ipc.bin)\n");
    ipc_close_channel(ch);
}

/* Direct call to auditor_fault() — exercises the emit path without
 * triggering a real hardware abort. The records land on COM2 / UART1
 * and are verifiable via scripts/validate_telemetry.py. */
void test_fault_telemetry(void) {
    log_message(LOG_INFO, "Testing auditor_fault() emit path...\n");

    /* Synthetic prefetch abort at a known VA from domain 0 task 1. */
    auditor_fault(0xDEAD0000u, 0u, 0u, 0x00000010u, AUDITOR_FAULT_PABORT);

    /* Synthetic data-write abort: VA=0xBAD00000, DFSR=0xF (permission L2),
     * SPSR=0x90 (IRQ disabled, ARM mode, SVC). */
    auditor_fault(0xCAFE0000u, 0xBAD00000u, 0x0000080Fu,
                  0x00000090u, AUDITOR_FAULT_DABORT_WRITE);

    log_message(LOG_INFO,
        "Fault telemetry test: 2 records emitted (pabort + dabort_write)\n");
}

/* Test IPC enforcement: 3 subtests covering cap_send, cap_priv, domain checks.
 * Each subtest expects a hard failure and a DENY record on the telemetry ring. */
void test_ipc_enforcement(void) {
    log_message(LOG_INFO, "Testing IPC enforcement...\n");
    int pass = 0;
    message_t msg;

    /* ── Subtest 1: ipc_send blocked by missing CAP_IPC_SEND ─────── */
    {
        /* Channel has only CAP_IPC_RECV — no send right */
        int ch = ipc_create_channel(0, 0, CAP_IPC_RECV, NNG_PROTO_PUB0);
        if (ch < 0) {
            log_message(LOG_ERROR, "Enforcement test 1: create failed\n");
            goto done;
        }
        msg.priority  = PRIORITY_HIGH;
        msg.operation = OP_HEARTBEAT;
        msg.checksum  = 0;
        msg._padding1 = 0;
        msg.payload[0] = '\0';
        int rv = ipc_send(ch, &msg);
        if (rv == -7) {
            log_message(LOG_INFO, "Enforcement test 1 PASS: send denied (CAP_SEND missing)\n");
            pass++;
        } else {
            log_message(LOG_ERROR,
                "Enforcement test 1 FAIL: expected -7, got %d\n", rv);
        }
        auditor_tick();  /* drain DENY record to COM2 */
        ipc_close_channel(ch);
    }

    /* ── Subtest 2: ipc_send blocked for privileged op (OP_DELETE) ─ */
    {
        /* Channel has send right but NOT CAP_PRIVILEGED_OP */
        int ch = ipc_create_channel(0, 0, CAP_IPC_SEND | CAP_IPC_RECV,
                                    NNG_PROTO_PUB0);
        if (ch < 0) {
            log_message(LOG_ERROR, "Enforcement test 2: create failed\n");
            goto done;
        }
        msg.priority  = PRIORITY_HIGH;
        msg.operation = OP_DELETE;
        msg.checksum  = 0;
        msg._padding1 = 0;
        msg.payload[0] = '\0';
        int rv = ipc_send(ch, &msg);
        if (rv == -7) {
            log_message(LOG_INFO,
                "Enforcement test 2 PASS: send denied (CAP_PRIV missing for OP_DELETE)\n");
            pass++;
        } else {
            log_message(LOG_ERROR,
                "Enforcement test 2 FAIL: expected -7, got %d\n", rv);
        }
        auditor_tick();
        ipc_close_channel(ch);
    }

    /* ── Subtest 3: ipc_connect blocked by domain mismatch ──────── */
    {
        /* ch_a in domain 0, ch_b in domain 1; ch_a has no CAP_CROSS_DOMAIN */
        int ch_a = ipc_create_channel(0, 0, CAP_IPC_SEND | CAP_IPC_RECV,
                                      NNG_PROTO_PUB0);
        int ch_b = ipc_create_channel(0, 1, CAP_IPC_SEND | CAP_IPC_RECV,
                                      NNG_PROTO_SUB0);
        if (ch_a < 0 || ch_b < 0) {
            log_message(LOG_ERROR, "Enforcement test 3: create failed\n");
            goto done;
        }
        int rv = ipc_connect(ch_a, ch_b);
        if (rv == NNG_EACCESS) {
            log_message(LOG_INFO,
                "Enforcement test 3 PASS: connect denied (domain mismatch, no CAP_CROSS_DOMAIN)\n");
            pass++;
        } else {
            log_message(LOG_ERROR,
                "Enforcement test 3 FAIL: expected NNG_EACCESS (%d), got %d\n",
                NNG_EACCESS, rv);
        }
        auditor_tick();
        ipc_close_channel(ch_a);
        ipc_close_channel(ch_b);
    }

    /* ── Subtest 4: same-domain ipc_connect succeeds — emits CHAN_CONNECT.
     * Doesn't disturb the deny-path assertions above; runs only after them
     * so a failure here can't mask an earlier deny failure. */
    {
        int ch_a = ipc_create_channel(0, 0, CAP_IPC_SEND | CAP_IPC_RECV,
                                      NNG_PROTO_PUSH0);
        int ch_b = ipc_create_channel(0, 0, CAP_IPC_SEND | CAP_IPC_RECV,
                                      NNG_PROTO_PULL0);
        if (ch_a < 0 || ch_b < 0) {
            log_message(LOG_ERROR, "Enforcement test 4: create failed\n");
            goto done;
        }
        int rv = ipc_connect(ch_a, ch_b);
        if (rv == 0) {
            log_message(LOG_INFO,
                "Enforcement test 4 PASS: same-domain connect allowed "
                "(CHAN_CONNECT record emitted)\n");
            pass++;
        } else {
            log_message(LOG_ERROR,
                "Enforcement test 4 FAIL: expected 0, got %d\n", rv);
        }
        auditor_tick();
        ipc_close_channel(ch_a);
        ipc_close_channel(ch_b);
    }

    /* ── Subtest 5: domain_edge_set(0, 1) emits AUDITOR_REC_DOMAIN_EDGE
     * and returns 0. The record is the audit trail for the policy change. */
    {
        int rv = domain_edge_set(0u, 1u);
        if (rv == 0) {
            log_message(LOG_INFO,
                "Enforcement test 5 PASS: domain edge 0->1 added "
                "(DOMAIN_EDGE record emitted)\n");
            pass++;
        } else {
            log_message(LOG_ERROR,
                "Enforcement test 5 FAIL: expected 0, got %d\n", rv);
        }
        auditor_tick();
    }

    /* ── Subtest 6: with edge 0->1 present, cross-domain ipc_connect
     * 0->1 now succeeds via the matrix (no CAP_CROSS_DOMAIN needed). */
    {
        int ch_a = ipc_create_channel(0, 0, CAP_IPC_SEND | CAP_IPC_RECV,
                                      NNG_PROTO_PUSH0);
        int ch_b = ipc_create_channel(0, 1, CAP_IPC_SEND | CAP_IPC_RECV,
                                      NNG_PROTO_PULL0);
        if (ch_a < 0 || ch_b < 0) {
            log_message(LOG_ERROR, "Enforcement test 6: create failed (a=%d b=%d)\n",
                        ch_a, ch_b);
            goto done;
        }
        int rv = ipc_connect(ch_a, ch_b);
        if (rv == 0) {
            log_message(LOG_INFO,
                "Enforcement test 6 PASS: cross-domain connect allowed via matrix\n");
            pass++;
        } else {
            log_message(LOG_ERROR,
                "Enforcement test 6 FAIL: expected 0, got %d\n", rv);
        }
        auditor_tick();
        ipc_close_channel(ch_a);
        ipc_close_channel(ch_b);
    }

    /* ── Subtest 7: CAP_CROSS_DOMAIN bypass — a channel holding the
     * capability may connect to a non-allowed domain (no edge 0->2). */
    {
        int ch_a = ipc_create_channel(0, 0,
                                      CAP_IPC_SEND | CAP_IPC_RECV | CAP_CROSS_DOMAIN,
                                      NNG_PROTO_PUSH0);
        int ch_b = ipc_create_channel(0, 2, CAP_IPC_SEND | CAP_IPC_RECV,
                                      NNG_PROTO_PULL0);
        if (ch_a < 0 || ch_b < 0) {
            log_message(LOG_ERROR,
                "Enforcement test 7: create failed (a=%d b=%d)\n", ch_a, ch_b);
            goto done;
        }
        int rv = ipc_connect(ch_a, ch_b);
        if (rv == 0) {
            log_message(LOG_INFO,
                "Enforcement test 7 PASS: CAP_CROSS_DOMAIN bypass to dom=2\n");
            pass++;
        } else {
            log_message(LOG_ERROR,
                "Enforcement test 7 FAIL: expected 0, got %d\n", rv);
        }
        auditor_tick();
        ipc_close_channel(ch_a);
        ipc_close_channel(ch_b);
    }

done:
    log_message(LOG_INFO, "IPC enforcement tests: %d/7 passed\n", pass);
}

/* Test task-bound capabilities: a child task cannot escalate beyond its
 * parent's caps, and a restricted task cannot mint a privileged channel.
 * Exercises both the bounded-narrowing rule in create_task and the
 * escalation gate in ipc_create_channel. */
void test_task_caps(void) {
    log_message(LOG_INFO, "Testing task-bound capabilities...\n");
    int pass = 0;
    task_t* saved = current_task;

    /* ── Subtest 1: bounded narrowing — child asking for CAP_ALL from a
     *    parent holding only CAP_IPC_SEND must be narrowed to CAP_IPC_SEND ── */
    {
        task_t restricted_parent;
        restricted_parent.task_id        = 0u;
        restricted_parent.priority       = 5;
        restricted_parent.cap_mask       = CAP_IPC_SEND;
        restricted_parent.domain         = 0u;
        restricted_parent.state          = TASK_RUNNING;
        restricted_parent.deadline       = 0u;
        restricted_parent.parent_task_id = TASK_PARENT_NONE; /* synthesized; no lineage */
        current_task = &restricted_parent;

        task_t spec;
        spec.task_id        = 0u;
        spec.priority       = 6;
        spec.cap_mask       = CAP_ALL;       /* tries to grab everything */
        spec.domain         = 0u;
        spec.state          = TASK_READY;
        spec.deadline       = 0u;
        spec.parent_task_id = TASK_PARENT_NONE; /* create_task overwrites it; init for determinism */
        int rv = create_task(&spec);
        if (rv == 0 && spec.cap_mask == CAP_IPC_SEND) {
            log_message(LOG_INFO,
                "Task caps test 1 PASS: child narrowed to 0x%X\n",
                spec.cap_mask);
            pass++;
        } else {
            log_message(LOG_ERROR,
                "Task caps test 1 FAIL: rv=%d caps=0x%X (expected 0x%X)\n",
                rv, spec.cap_mask, CAP_IPC_SEND);
        }
        current_task = saved;
    }

    /* ── Subtest 2: a restricted task cannot mint a CAP_ALL channel ── */
    {
        task_t child;
        child.task_id        = 1000u;
        child.priority       = 5;
        child.cap_mask       = CAP_IPC_SEND | CAP_IPC_RECV;
        child.domain         = 0u;
        child.state          = TASK_RUNNING;
        child.deadline       = 0u;
        /* Pretend the synthesized child was spawned by kernel_task (id=1).
         * The upcoming CAP_ESCALATION DENY then carries non-zero depth
         * in the J6 lineage nibbles, exercising the depth-walk path
         * (one hop to TASK_PARENT_NONE = root). Without this, the synthesized
         * child would look like a root and depth would stay 0. */
        child.parent_task_id = 1u;
        current_task = &child;

        int ch = ipc_create_channel(0u, 0u, CAP_ALL, NNG_PROTO_PUB0);
        if (ch < 0) {
            log_message(LOG_INFO,
                "Task caps test 2 PASS: escalation denied (rv=%d)\n", ch);
            pass++;
        } else {
            log_message(LOG_ERROR,
                "Task caps test 2 FAIL: escalation allowed (ch=%d)\n", ch);
            ipc_close_channel(ch);
        }
        current_task = saved;
    }

    /* ── Subtest 3: the same restricted task CAN create a within-caps channel ── */
    {
        task_t child;
        child.task_id        = 1001u;
        child.priority       = 5;
        child.cap_mask       = CAP_IPC_SEND | CAP_IPC_RECV;
        child.domain         = 0u;
        child.state          = TASK_RUNNING;
        child.deadline       = 0u;
        child.parent_task_id = TASK_PARENT_NONE; /* synthesized; no DENY here but be consistent */
        current_task = &child;

        int ch = ipc_create_channel(0u, 0u, CAP_IPC_SEND, NNG_PROTO_PUB0);
        if (ch >= 0) {
            log_message(LOG_INFO,
                "Task caps test 3 PASS: subset channel allowed (ch=%d)\n", ch);
            pass++;
            ipc_close_channel(ch);
        } else {
            log_message(LOG_ERROR,
                "Task caps test 3 FAIL: subset channel denied (rv=%d)\n", ch);
        }
        current_task = saved;
    }

    current_task = saved;
    log_message(LOG_INFO, "Task caps tests: %d/3 passed\n", pass);
}

/* ── test_task_lifecycle (Phase 3 A5) ─────────────────────────────────
 * Spawns two kernel-mode child tasks (t_a, t_b), each printing a
 * tagged line + yielding three times then "exiting". The test
 * verifies that:
 *   (1) arm_context_switch saves/restores callee-saved regs correctly,
 *   (2) the scheduler picks tasks in round-robin order,
 *   (3) TASK_TERMINATED tasks are skipped by the scheduler,
 *   (4) control returns to kernel_task after all children terminate.
 *
 * The test ends every older task before it yields, so that only its own
 * two take turns.
 */
static volatile int task_a_runs = 0;
static volatile int task_b_runs = 0;

static void test_task_lifecycle_body_a(void) {
    while (task_a_runs < 3) {
        log_message(LOG_INFO, "[t=A] iteration %d", task_a_runs);
        task_a_runs++;
        task_yield();
    }
    current_task->state = TASK_TERMINATED;
    task_yield();
    /* Should never get here — TERMINATED tasks aren't picked. */
    for (;;) task_yield();
}

static void test_task_lifecycle_body_b(void) {
    while (task_b_runs < 3) {
        log_message(LOG_INFO, "[t=B] iteration %d", task_b_runs);
        task_b_runs++;
        task_yield();
    }
    current_task->state = TASK_TERMINATED;
    task_yield();
    for (;;) task_yield();
}

void test_task_lifecycle(void) {
#if defined(__riscv)
    log_message(LOG_INFO, "Task lifecycle test: skipped (no context switch)\n");
    return;
#endif
    log_message(LOG_INFO, "Testing task lifecycle (context switch)...\n");
    task_a_runs = 0;
    task_b_runs = 0;

    task_t* table = task_table();
    int n = task_table_count();
    for (int i = 0; i < n; i++) {
        if (table[i].task_id != current_task->task_id &&
            table[i].state != (uint64_t)TASK_TERMINATED) {
            table[i].state = TASK_TERMINATED;
        }
    }

    task_t spec_a = {0};
    spec_a.priority = 5;
    spec_a.cap_mask = CAP_IPC_SEND;
    spec_a.domain = 0;
    spec_a.state = TASK_READY;
    if (create_task(&spec_a) != 0) {
        log_message(LOG_ERROR, "test_task_lifecycle: create_task A failed\n");
        return;
    }
    task_t spec_b = {0};
    spec_b.priority = 5;
    spec_b.cap_mask = CAP_IPC_SEND;
    spec_b.domain = 0;
    spec_b.state = TASK_READY;
    if (create_task(&spec_b) != 0) {
        log_message(LOG_ERROR, "test_task_lifecycle: create_task B failed\n");
        return;
    }

    task_t* t_a = task_find(spec_a.task_id);
    task_t* t_b = task_find(spec_b.task_id);
    if (t_a == NULL || t_b == NULL) {
        log_message(LOG_ERROR, "test_task_lifecycle: task_find failed\n");
        return;
    }
    if (task_start(t_a, test_task_lifecycle_body_a) != 0 ||
        task_start(t_b, test_task_lifecycle_body_b) != 0) {
        log_message(LOG_ERROR, "test_task_lifecycle: task_start failed\n");
        return;
    }

    log_message(LOG_INFO, "test_task_lifecycle: yielding to children...\n");
    task_yield();
    /* Round-robin lands us back here between every child iteration too;
     * keep yielding until both children have hit TASK_TERMINATED.
     * Bounded loop: 64 iterations is far more than the 3*2 + bookkeeping
     * yields we expect; trips a defensive break if something stalls. */
    int safety = 0;
    while ((t_a->state != (uint64_t)TASK_TERMINATED ||
            t_b->state != (uint64_t)TASK_TERMINATED) &&
           safety < 64) {
        task_yield();
        safety++;
    }

    /* Children should both have terminated by the time we resume. */
    if (task_a_runs == 3 && task_b_runs == 3) {
        log_message(LOG_INFO,
            "Task lifecycle test PASS: A=%d B=%d (3 iterations each, "
            "context switches verified)\n", task_a_runs, task_b_runs);
    } else {
        log_message(LOG_ERROR,
            "Task lifecycle test FAIL: A=%d B=%d (expected 3/3)\n",
            task_a_runs, task_b_runs);
    }
}

/* ── test_task_run ─────────────────────────────────────────────────
 * The kernel must get the CPU back in the state in which it gave it away,
 * also from a task that ends with interrupts off, as after a fault. */
#if !defined(__riscv)
static int nested_run;

static void test_task_run_body(void) {
    nested_run = task_run(task_table(), test_task_run_body);
#if defined(__i386__)
    __asm__ volatile("cli");
#endif
    task_end_current(7);
}

/* Fill the registers that a function must keep, and switch from prev to next.
 * Return 0 if they are the same after the switch back. This calls the switch code
 * itself: the C code of task_yield also saves some of them, which hides a loss
 * until the compiler makes a different choice. */
uint32_t test_registers_over_switch(uint32_t pattern, task_t* prev, task_t* next);
#if defined(__i386__)
__asm__(".pushsection .text\n"
        "test_registers_over_switch:\n"
        "    pushl %ebp\n    pushl %ebx\n    pushl %esi\n    pushl %edi\n"
        "    movl  20(%esp), %ebx\n"
        "    leal  1(%ebx), %esi\n    leal  2(%ebx), %edi\n    leal  3(%ebx), %ebp\n"
        "    pushl 28(%esp)\n    pushl 28(%esp)\n"          /* next, then prev */
        "    call  x86_context_switch\n    addl  $8, %esp\n"
        "    movl  20(%esp), %eax\n"
        "    subl  %eax, %ebx\n    subl  %eax, %esi\n"
        "    subl  %eax, %edi\n    subl  %eax, %ebp\n"
        "    xorl  $1, %esi\n    xorl  $2, %edi\n    xorl  $3, %ebp\n"
        "    movl  %ebx, %eax\n    orl   %esi, %eax\n"
        "    orl   %edi, %eax\n    orl   %ebp, %eax\n"
        "    popl  %edi\n    popl  %esi\n    popl  %ebx\n    popl  %ebp\n"
        "    ret\n"
        ".popsection\n");
#else
__asm__(".pushsection .text\n"
        "test_registers_over_switch:\n"
        "    push  {r4-r11, lr}\n    push  {r0}\n"
        "    add   r4, r0, #4\n"
        "    add   r5, r0, #5\n"
        "    add   r6, r0, #6\n"
        "    add   r7, r0, #7\n"
        "    add   r8, r0, #8\n"
        "    add   r9, r0, #9\n"
        "    add   r10, r0, #10\n"
        "    add   r11, r0, #11\n"
        "    mov   r0, r1\n    mov   r1, r2\n    bl    arm_context_switch\n"
        "    pop   {r0}\n    mov   r1, #0\n"
        "    sub   r4, r4, r0\n    eor   r4, r4, #4\n    orr   r1, r1, r4\n"
        "    sub   r5, r5, r0\n    eor   r5, r5, #5\n    orr   r1, r1, r5\n"
        "    sub   r6, r6, r0\n    eor   r6, r6, #6\n    orr   r1, r1, r6\n"
        "    sub   r7, r7, r0\n    eor   r7, r7, #7\n    orr   r1, r1, r7\n"
        "    sub   r8, r8, r0\n    eor   r8, r8, #8\n    orr   r1, r1, r8\n"
        "    sub   r9, r9, r0\n    eor   r9, r9, #9\n    orr   r1, r1, r9\n"
        "    sub   r10, r10, r0\n    eor   r10, r10, #10\n    orr   r1, r1, r10\n"
        "    sub   r11, r11, r0\n    eor   r11, r11, #11\n    orr   r1, r1, r11\n"
        "    mov   r0, r1\n    pop   {r4-r11, pc}\n"
        ".popsection\n");
#endif

static task_t* registers_caller;
static task_t* registers_task;
static uint32_t lost_in_task;
static void test_registers_body(void) {
    for (;;) lost_in_task = test_registers_over_switch(0xA5000000u, registers_task,
                                                       registers_caller);
}

static volatile int other_task_runs;
static void test_other_task_body(void) {
    other_task_runs++;
    task_end_current(0);
}

static int interrupts_enabled(void) {
    uint32_t flags;
#if defined(__i386__)
    __asm__ volatile("pushfl; popl %0" : "=r"(flags));
    return (flags & 0x200u) != 0u;
#else
    __asm__ volatile("mrs %0, cpsr" : "=r"(flags));
    return (flags & 0x80u) == 0u;
#endif
}
#endif

#if !defined(__riscv)
/* A task that ended and has a stack, or NULL. Only 8 tasks have a stack, so a
 * test must use one again. */
static task_t *ended_task(void) {
    task_t *t = task_table();
    for (int left = task_table_count(); left > 0; left--, t++) {
        if (t->state == (uint64_t)TASK_TERMINATED && t->kernel_stack_top != 0u) return t;
    }
    return NULL;
}
#endif
static void test_task_run(void) {
#if defined(__riscv)
    log_message(LOG_INFO, "Task run tests: skipped (no context switch)\n");
#else
    int pass = 0;
    task_t* self = current_task;
    task_t* t = ended_task();

    int before = interrupts_enabled();
    int rv = (t != NULL) ? task_run(t, test_task_run_body) : -2;
    int after = interrupts_enabled();
    if (rv == 0 && t->state == (uint64_t)TASK_TERMINATED && current_task == self &&
        self->state == (uint64_t)TASK_RUNNING) {
        pass++;
    } else {
        log_message(LOG_ERROR, "Task run test 1 FAIL: rv=%d\n", rv);
    }

    if (before == 1 && after == 1) {
        pass++;
    } else {
        log_message(LOG_ERROR, "Task run test 2 FAIL: interrupts before=%d after=%d\n",
                    before, after);
    }

    task_t no_stack = {0};
    if (nested_run == -1 && task_run(NULL, test_task_run_body) == -1 &&
        task_run(self, test_task_run_body) == -1 &&
        task_run(&no_stack, test_task_run_body) == -1) {
        pass++;
    } else {
        log_message(LOG_ERROR, "Task run test 3 FAIL: nested=%d\n", nested_run);
    }

    /* The timer takes the CPU only from user code, because the kernel has no
     * locks against a switch. So a ready task must wait for longer than a turn. */
    other_task_runs = 0;
    int started = (t != NULL) ? task_start(t, test_other_task_body) : -2;
    const uint64_t began = hw_get_jiffies();
    while (hw_get_jiffies() - began < 5u) {}
    int runs_before = other_task_runs;
    bool switched = task_yield();
    if (started == 0 && runs_before == 0 && switched && other_task_runs == 1) {
        pass++;
    } else {
        log_message(LOG_ERROR, "Task run test 4 FAIL: start=%d runs before=%d after=%d\n",
                    started, runs_before, other_task_runs);
    }

    registers_caller = self;
    registers_task   = t;
    lost_in_task     = 1u;
    uint32_t lost    = 1u;
    started = (t != NULL) ? task_start(t, test_registers_body) : -2;
    if (started == 0) {
        spl_t old = splhigh();
        lost  = test_registers_over_switch(0x5A000000u, self, t);
        lost |= test_registers_over_switch(0x5A000000u, self, t);  /* now t looks */
        t->state = TASK_TERMINATED;
        splx(old);
    }
    if (started == 0 && lost == 0u && lost_in_task == 0u) {
        pass++;
    } else {
        log_message(LOG_ERROR, "Task run test 5 FAIL: start=%d lost=0x%x, in the task 0x%x\n",
                    started, (unsigned int)lost, (unsigned int)lost_in_task);
    }
    log_message(LOG_INFO, "Task run tests: %d/5 passed\n", pass);
#endif
}

/* Takes every frame, writes to it, and gives it back. Returns how many frames
 * kept their own data, or 0 if it did not get exactly the frames of the pool. */
static uint32_t write_every_frame(void) {
    uint32_t taken = 0u, kept = 0u, frame;
    while (taken <= MM_FRAME_POOL_FRAMES && (frame = alloc_frame()) != 0u) {
        if (frame < MM_FRAME_POOL_START || frame >= MM_FRAME_POOL_END) return 0u;
        volatile uint32_t *words = (volatile uint32_t *)(uintptr_t)frame;
        words[0] = frame;
        words[MM_FRAME_SIZE / sizeof(uint32_t) - 1u] = ~frame;
        taken++;
    }
    /* Only now, so that two addresses of the same RAM do not pass. */
    for (frame = MM_FRAME_POOL_START; frame < MM_FRAME_POOL_END; frame += MM_FRAME_SIZE) {
        const volatile uint32_t *words = (const volatile uint32_t *)(uintptr_t)frame;
        if (words[0] == frame && words[MM_FRAME_SIZE / sizeof(uint32_t) - 1u] == ~frame) kept++;
        free_frame(frame);
    }
    return taken == MM_FRAME_POOL_FRAMES ? kept : 0u;
}

/* ── test_frame_allocator ──────────────────────────────────────────
 * Pins the behaviour of kernel/mm/frames.goo. The host test has the rest:
 * tests/host/test_frames.c. */
void test_frame_allocator(void) {
    log_message(LOG_INFO, "Testing page frame allocator...\n");
    int pass = 0;
    uint32_t before = frame_count_free();

    /* Subtest 1: three sequential allocs are contiguous and decrement free count */
    uint32_t f1 = alloc_frame();
    uint32_t f2 = alloc_frame();
    uint32_t f3 = alloc_frame();
    if (f1 != 0u && f2 != 0u && f3 != 0u &&
        (f2 - f1) == MM_FRAME_SIZE && (f3 - f2) == MM_FRAME_SIZE &&
        frame_count_free() == before - 3u) {
        log_message(LOG_INFO,
            "Frame test 1 PASS: 3 sequential frames at 0x%X / 0x%X / 0x%X "
            "(free %u -> %u)\n", f1, f2, f3, before, frame_count_free());
        pass++;
    } else {
        log_message(LOG_ERROR, "Frame test 1 FAIL: f1=0x%X f2=0x%X f3=0x%X free=%u\n",
            f1, f2, f3, frame_count_free());
    }

    /* Subtest 2: free middle frame, re-alloc should reuse the same slot */
    free_frame(f2);
    uint32_t f4 = alloc_frame();
    if (f4 == f2 && frame_count_free() == before - 3u) {
        log_message(LOG_INFO,
            "Frame test 2 PASS: freed 0x%X reused on next alloc\n", f2);
        pass++;
    } else {
        log_message(LOG_ERROR,
            "Frame test 2 FAIL: expected reuse of 0x%X, got 0x%X\n", f2, f4);
    }

    /* Subtest 3: defensive — double-free + misaligned + out-of-range tolerated */
    uint32_t saved_free = frame_count_free();
    free_frame(f1);
    free_frame(f1);                /* double-free, should be ignored */
    free_frame(0xDEADBEE0u);       /* out of pool */
    free_frame(f3 + 1u);           /* misaligned, in a frame in use */
    if (frame_count_free() == saved_free + 1u) {
        log_message(LOG_INFO,
            "Frame test 3 PASS: defensive free correctly ignored bad inputs\n");
        pass++;
    } else {
        log_message(LOG_ERROR,
            "Frame test 3 FAIL: free count diverged (got %u expected %u)\n",
            frame_count_free(), saved_free + 1u);
    }

    /* Subtest 4: a second init cannot move the pool while frames are in use */
    saved_free = frame_count_free();
    frame_allocator_init(MM_FRAME_POOL_START + MM_FRAME_SIZE, MM_FRAME_POOL_END);
    if (frame_count_free() == saved_free) {
        log_message(LOG_INFO, "Frame test 4 PASS: second init refused\n");
        pass++;
    } else {
        log_message(LOG_ERROR, "Frame test 4 FAIL: free count %u -> %u\n",
            saved_free, frame_count_free());
    }

    /* Subtest 5: every frame is RAM. Needs all frames, so return ours first */
    free_frame(f3);
    free_frame(f4);
    uint32_t kept = write_every_frame();
    if (kept == MM_FRAME_POOL_FRAMES && frame_count_free() == MM_FRAME_POOL_FRAMES) {
        log_message(LOG_INFO, "Frame test 5 PASS: %u frames kept their data\n", kept);
        pass++;
    } else {
        log_message(LOG_ERROR, "Frame test 5 FAIL: %u of %u frames kept their data, %u free\n",
            kept, (unsigned int)MM_FRAME_POOL_FRAMES, frame_count_free());
    }
    log_message(LOG_INFO, "Frame allocator tests: %d/5 passed\n", pass);
}

/* ── test_message_queue ────────────────────────────────────────────
 * Pins the behaviour of queue_init, queue_push and queue_pop
 * (services/scheduler/utils.goo), so that a replacement of that file can be
 * judged by the boot log. */

/* Static because it is 9 KB: too large for the kernel allocator, and too much
 * of a kernel stack. */
static priority_queue_t test_queue;

static void make_queue_message(message_t *msg, uint32_t priority,
                               uint32_t operation) {
    static const char text[] = "QUEUE_TEST";
    uint32_t i;
    msg->priority  = priority;
    msg->operation = operation;
    msg->checksum  = 0u;
    msg->_padding1 = 0u;
    for (i = 0u; i < MAX_MSG_SIZE; i++) {
        msg->payload[i] = (i < sizeof(text)) ? text[i] : '\0';
    }
}

static void test_message_queue(void) {
    log_message(LOG_INFO, "Testing message queue...\n");
    int pass = 0;
    message_t in;
    message_t out;

    /* Subtest 1: pops follow priority, and equal priorities keep push order */
    {
        static const uint32_t priorities[4] = {
            PRIORITY_LOW, PRIORITY_HIGH, PRIORITY_MEDIUM, PRIORITY_HIGH
        };
        uint32_t popped[4] = { 0u, 0u, 0u, 0u };
        int rc = 0;
        uint32_t i;
        queue_init(&test_queue);
        for (i = 0u; i < 4u; i++) {
            make_queue_message(&in, priorities[i], i + 1u);
            rc |= queue_push(&test_queue, &in);
        }
        for (i = 0u; i < 4u; i++) {
            make_queue_message(&out, PRIORITY_LOW, 0u);
            rc |= queue_pop(&test_queue, &out);
            popped[i] = out.operation;
        }
        if (rc == 0 && popped[0] == 2u && popped[1] == 4u &&
            popped[2] == 3u && popped[3] == 1u) {
            log_message(LOG_INFO,
                "Queue test 1 PASS: pop order 2,4,3,1 follows priority\n");
            pass++;
        } else {
            log_message(LOG_ERROR,
                "Queue test 1 FAIL: rc=%d pop order %u,%u,%u,%u (expected 2,4,3,1)\n",
                rc, popped[0], popped[1], popped[2], popped[3]);
        }
    }

    /* Subtest 2: queue_init empties a used queue, and a pop from an empty
     * queue fails and leaves the caller's message alone. The count is set
     * first because subtest 1 leaves it at 0, so a queue_init that did
     * nothing would otherwise pass. */
    {
        int rc;
        test_queue.count = 5;
        queue_init(&test_queue);
        make_queue_message(&out, PRIORITY_LOW, 77u);
        rc = queue_pop(&test_queue, &out);
        if (rc == -1 && test_queue.count == 0 && out.operation == 77u) {
            log_message(LOG_INFO,
                "Queue test 2 PASS: pop from an empty queue refused\n");
            pass++;
        } else {
            log_message(LOG_ERROR,
                "Queue test 2 FAIL: rc=%d count=%d operation=%u (expected -1, 0, 77)\n",
                rc, test_queue.count, out.operation);
        }
    }

    /* Subtest 3: a full queue refuses a push, one pop makes room for one
     * push, and every other message survives both. The queue is drained to
     * prove that: the return codes and the count alone do not show a
     * refused push that wrote to a slot, or an accepted one that did not. */
    {
        int fill_rc = 0;
        int drain_rc = 0;
        int refused;
        int again = -1;
        uint32_t misplaced = 0u;
        uint32_t i;
        queue_init(&test_queue);
        for (i = 0u; i < MAX_QUEUE_SIZE; i++) {
            make_queue_message(&in, PRIORITY_LOW, i);
            fill_rc |= queue_push(&test_queue, &in);
        }
        make_queue_message(&in, PRIORITY_LOW, MAX_QUEUE_SIZE);
        refused = queue_push(&test_queue, &in);
        for (i = 0u; i <= MAX_QUEUE_SIZE; i++) {
            make_queue_message(&out, PRIORITY_LOW, 9999u);
            drain_rc |= queue_pop(&test_queue, &out);
            if (out.operation != i) misplaced++;
            if (i == 0u) again = queue_push(&test_queue, &in);
        }
        if (fill_rc == 0 && refused == -1 && again == 0 && drain_rc == 0 &&
            misplaced == 0u && test_queue.count == 0) {
            log_message(LOG_INFO,
                "Queue test 3 PASS: push %d refused, accepted after one pop, order kept\n",
                MAX_QUEUE_SIZE + 1);
            pass++;
        } else {
            log_message(LOG_ERROR,
                "Queue test 3 FAIL: fill=%d refused=%d again=%d drain=%d misplaced=%u count=%d\n",
                fill_rc, refused, again, drain_rc, misplaced, test_queue.count);
        }
    }

    /* Subtest 4: a message with one changed bit in any field is reported and
     * discarded. It must not reach the caller, and it must not block the
     * message behind it. tests/host/test_queue.c does this for every bit. */
    {
        static const uint32_t damaged_at[] = {
            offsetof(message_t, priority), offsetof(message_t, operation),
            offsetof(message_t, checksum), offsetof(message_t, payload),
            sizeof(message_t) - 1u,
        };
        const uint32_t fields = sizeof(damaged_at) / sizeof(damaged_at[0]);
        const uint8_t *out_bytes = (const uint8_t *)&out;
        uint32_t handled = 0u;
        uint32_t f;
        for (f = 0u; f < fields; f++) {
            int push_rc;
            int damaged_rc;
            int next_rc;
            uint32_t changed = 0u;
            uint32_t i;
            queue_init(&test_queue);
            make_queue_message(&in, PRIORITY_HIGH, 1u);
            push_rc = queue_push(&test_queue, &in);
            make_queue_message(&in, PRIORITY_LOW, 2u);
            push_rc |= queue_push(&test_queue, &in);
            ((uint8_t *)&test_queue.messages[0])[damaged_at[f]] ^= 1u;

            memset(&out, 0x5A, sizeof(out));
            damaged_rc = queue_pop(&test_queue, &out);
            for (i = 0u; i < sizeof(out); i++) {
                if (out_bytes[i] != 0x5Au) changed++;
            }
            next_rc = queue_pop(&test_queue, &out);
            if (push_rc == 0 && damaged_rc == -2 && changed == 0u &&
                next_rc == 0 && out.operation == 2u && test_queue.count == 0) {
                handled++;
            } else {
                log_message(LOG_ERROR,
                    "Queue test 4 FAIL: byte %u push=%d damaged=%d changed=%u next=%d "
                    "operation=%u count=%d (expected 0, -2, 0, 0, 2, 0)\n",
                    damaged_at[f], push_rc, damaged_rc, changed, next_rc,
                    out.operation, test_queue.count);
            }
        }
        if (handled == fields) {
            log_message(LOG_INFO,
                "Queue test 4 PASS: damage in %u fields discarded, next message delivered\n",
                fields);
            pass++;
        }
    }

    log_message(LOG_INFO, "Message queue tests: %d/4 passed\n", pass);
}

/* ── test_ring_buffer ──────────────────────────────────────────────
 * tests/host/test_ring.c has the thorough test, but only for the x86 object.
 * This runs the object of each architecture. It borrows the ring of the
 * auditor, because ARM has no room for a second one, and leaves it empty. */
static void test_ring_buffer(void) {
    log_message(LOG_INFO, "Testing ring buffer...\n");
    int pass = 0;
    message_t msg;
    uint32_t i;

    /* The first tick also reports a waiting overflow, which ring_init clears. */
    auditor_tick();
    for (i = 0u; i < IPC_RING_CAPACITY && ring_len(&ipc_ring) > 0u; i++) {
        auditor_tick();
    }
    if (ring_len(&ipc_ring) != 0u) {
        log_message(LOG_ERROR, "Ring test 1 FAIL: the auditor did not drain the ring\n");
        return;
    }

    /* Subtest 1: fill the ring across the end of the array, then drain it. */
    {
        const uint32_t full = IPC_RING_CAPACITY - 1u;
        uint32_t stored = 0u;
        uint32_t in_order = 0u;
        int refused;
        ring_init(&ipc_ring);
        ipc_ring.head = ipc_ring.tail = 200u;
        for (i = 0u; i < full; i++) {
            make_queue_message(&msg, PRIORITY_LOW, i);
            msg.payload[MAX_MSG_SIZE - 1] = (char)(i & 0x7Fu);
            stored += (uint32_t)ring_push(&ipc_ring, &msg);
        }
        refused = ring_push(&ipc_ring, &msg);
        for (i = 0u; i < full; i++) {
            make_queue_message(&msg, PRIORITY_LOW, 9999u);
            if (ring_pop(&ipc_ring, &msg) == 1 && msg.operation == i &&
                msg.payload[MAX_MSG_SIZE - 1] == (char)(i & 0x7Fu)) {
                in_order++;
            }
        }
        if (stored == full && refused == 0 && ipc_ring.overflow == 1u &&
            in_order == full && ring_pop(&ipc_ring, &msg) == 0) {
            log_message(LOG_INFO,
                "Ring test 1 PASS: %u messages in order across the end, next one refused\n",
                full);
            pass++;
        } else {
            log_message(LOG_ERROR,
                "Ring test 1 FAIL: stored=%u refused=%d overflow=%u in order=%u (expected %u, 0, 1, %u)\n",
                stored, refused, ipc_ring.overflow, in_order, full, full);
        }
    }

    /* Subtest 2: the auditor reports an index out of range as damage, not as an
     * overflow, and the ring works again after that. */
    {
        int refused = 1;
        int works = 1;
        ring_init(&ipc_ring);
        for (i = 0u; i < 2u; i++) {
            if (i == 0u) ipc_ring.head = IPC_RING_CAPACITY;
            else         ipc_ring.tail = UINT32_MAX;
            refused &= ring_push(&ipc_ring, &msg) == 0 &&
                       ring_pop(&ipc_ring, &msg) == 0 &&
                       ipc_ring.overflow == 0u && ipc_ring.damage_drops == 1u;
            auditor_tick();
            works &= ring_push(&ipc_ring, &msg) == 1 &&
                     ring_pop(&ipc_ring, &msg) == 1 &&
                     ipc_ring.damage_drops == 0u;
        }
        if (refused && works) {
            log_message(LOG_INFO, "Ring test 2 PASS: damaged index refused, then repaired\n");
            pass++;
        } else {
            log_message(LOG_ERROR, "Ring test 2 FAIL: refused=%d works=%d (expected 1, 1)\n",
                        refused, works);
        }
    }

    ring_init(&ipc_ring);
    log_message(LOG_INFO, "Ring buffer tests: %d/2 passed\n", pass);
}

/* ── Domain matrix tests ───────────────────────────────────────────
 * tests/host/test_domains.c has the thorough test, but only for the x86
 * object. These run the object of each architecture. RISC-V stops before the
 * seal, so the first test does not need it. Neither test adds an edge: a new
 * edge would be one more staged record in the audit stream. */
static void test_domain_matrix(void) {
    log_message(LOG_INFO, "Testing domain matrix...\n");
    int pass = 0;
    uint32_t i;

    /* Subtest 1: a domain that does not exist reaches nothing. */
    {
        static const uint32_t bad[] = { MAX_DOMAINS, 32u, UINT32_MAX };
        int refused = 1;
        for (i = 0u; i < sizeof(bad) / sizeof(bad[0]); i++) {
            refused &= domain_edge_allowed(bad[i], 0u) == 0 &&
                       domain_edge_allowed(0u, bad[i]) == 0 &&
                       domain_edge_set(bad[i], 0u) == -1 &&
                       domain_edge_set(0u, bad[i]) == -1;
        }
        if (refused) {
            log_message(LOG_INFO, "Domain test 1 PASS: bad domains refused\n");
            pass++;
        } else {
            log_message(LOG_ERROR, "Domain test 1 FAIL: a bad domain was accepted\n");
        }
    }

    /* Subtest 2: a second init changes nothing. Enforcement test 5 added the
     * edge 0->1, and its audit record is already out. */
    {
        int kept = domain_edge_allowed(0u, 1u);
        domain_edges_init();
        kept &= domain_edge_allowed(0u, 1u);
        for (i = 0u; i < MAX_DOMAINS; i++) {
            kept &= domain_edge_allowed(i, i);
        }
        if (kept && !domain_edge_allowed(1u, 0u)) {
            log_message(LOG_INFO, "Domain test 2 PASS: second init refused, edge kept\n");
            pass++;
        } else {
            log_message(LOG_ERROR, "Domain test 2 FAIL: the second init changed the matrix\n");
        }
    }

    log_message(LOG_INFO, "Domain matrix tests: %d/2 passed\n", pass);
}

/* ── test_sha256 ───────────────────────────────────────────────────
 * Pins kernel/sha256.goo on each architecture: two published values of FIPS
 * 180-4, and one of Python's hashlib with every byte value. The host test has
 * the rest: tests/host/test_sha256.c. */
static void test_sha256(void) {
    static const char one_block[] = "abc";
    static const char two_blocks[] = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    static const sha256_digest_t one_block_digest = { {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
    } };
    static const sha256_digest_t two_blocks_digest = { {
        0x24, 0x8d, 0x6a, 0x61, 0xd2, 0x06, 0x38, 0xb8, 0xe5, 0xc0, 0x26, 0x93, 0x0c, 0x3e, 0x60, 0x39,
        0xa3, 0x3c, 0xe4, 0x59, 0x64, 0xff, 0x21, 0x67, 0xf6, 0xec, 0xed, 0xd4, 0x19, 0xdb, 0x06, 0xc1,
    } };
    static const sha256_digest_t every_byte_digest = { {
        0x40, 0xaf, 0xf2, 0xe9, 0xd2, 0xd8, 0x92, 0x2e, 0x47, 0xaf, 0xd4, 0x64, 0x8e, 0x69, 0x67, 0x49,
        0x71, 0x58, 0x78, 0x5f, 0xbd, 0x1d, 0xa8, 0x70, 0xe7, 0x11, 0x02, 0x66, 0xbf, 0x94, 0x48, 0x80,
    } };
    uint8_t every_byte[256];
    int pass = 0;
    sha256_digest_t digest = { { 0u } };

    if (sha256(one_block, sizeof(one_block) - 1u, &digest) &&
        sha256_equal(&digest, &one_block_digest)) {
        log_message(LOG_INFO, "SHA-256 test 1 PASS: one block\n");
        pass++;
    } else {
        log_message(LOG_ERROR, "SHA-256 test 1 FAIL: digest starts with 0x%x\n", digest.bytes[0]);
    }

    if (sha256(two_blocks, sizeof(two_blocks) - 1u, &digest) &&
        sha256_equal(&digest, &two_blocks_digest)) {
        log_message(LOG_INFO, "SHA-256 test 2 PASS: two blocks\n");
        pass++;
    } else {
        log_message(LOG_ERROR, "SHA-256 test 2 FAIL: digest starts with 0x%x\n", digest.bytes[0]);
    }

    for (size_t i = 0; i < sizeof(every_byte); i++) every_byte[i] = (uint8_t)i;
    if (sha256(every_byte, sizeof(every_byte), &digest) &&
        sha256_equal(&digest, &every_byte_digest)) {
        log_message(LOG_INFO, "SHA-256 test 3 PASS: every byte value\n");
        pass++;
    } else {
        log_message(LOG_ERROR, "SHA-256 test 3 FAIL: digest starts with 0x%x\n", digest.bytes[0]);
    }

    digest = two_blocks_digest;
    digest.bytes[sizeof(digest.bytes) - 1u] ^= 1u;
    if (!sha256_equal(&digest, &two_blocks_digest)) {
        log_message(LOG_INFO, "SHA-256 test 4 PASS: one changed bit is not equal\n");
        pass++;
    } else {
        log_message(LOG_ERROR, "SHA-256 test 4 FAIL: one changed bit is equal\n");
    }
    log_message(LOG_INFO, "SHA-256 tests: %d/4 passed\n", pass);
}

/* Call this after domain_edges_seal. */
static void test_domain_seal(void) {
    int pass = 0;
    domain_edges_init();
    if (domain_edge_set(3u, 4u) == -2 && !domain_edge_allowed(3u, 4u) &&
        domain_edge_allowed(0u, 1u) && domain_edge_allowed(3u, 3u)) {
        log_message(LOG_INFO, "Domain seal test PASS: init and new edge refused\n");
        pass++;
    } else {
        log_message(LOG_ERROR, "Domain seal test FAIL: the sealed matrix changed\n");
    }
    log_message(LOG_INFO, "Domain seal tests: %d/1 passed\n", pass);
}

/* ── Message transport tests ──────────────────────────────────────
 *
 * What ipc_send puts into a channel must come out of ipc_recv unchanged,
 * and a long message must stay inside its own buffer. */
static bool same_message(const message_t *a, const message_t *b) {
    return a->priority == b->priority && a->operation == b->operation &&
           strcmp(a->payload, b->payload) == 0;
}

static void test_message_transport(void) {
    message_t in;
    message_t out;
    int pass = 0;

    log_message(LOG_INFO, "Testing message transport...\n");

    /* Subtest 1: a long message does not change the message beside it. User
     * programs choose the length, so an overflow here is an attack path. */
    {
        nng_msg_t *longest = NULL;
        nng_msg_t *beside = NULL;
        const void *body;
        int rc;
        int len;
        make_queue_message(&in, PRIORITY_LOW, OP_ADD_TASK);
        memset(in.payload, 'A', MAX_MSG_SIZE - 1u);
        rc = nng_msg_alloc(&longest, 0);
        rc |= nng_msg_alloc(&beside, 0);
        rc |= nng_msg_append(beside, "beside", 7u);
        body = nng_msg_body(beside);
        rc |= nng_msg_append(longest, in.payload, MAX_MSG_SIZE);
        len = nng_msg_len(beside);
        /* Compare the pointer first: after an overflow it is not usable. */
        if (rc == NNG_OK && len == 7 && nng_msg_body(beside) == body &&
            strcmp((const char *)body, "beside") == 0) {
            log_message(LOG_INFO,
                "Transport test 1 PASS: %u bytes stayed in their buffer\n",
                MAX_MSG_SIZE);
            pass++;
        } else {
            log_message(LOG_ERROR,
                "Transport test 1 FAIL: rc=%d, message beside has length %d (expected 7)\n",
                rc, len);
        }
        nng_msg_free(longest);
        nng_msg_free(beside);
    }

    /* Subtest 2: a short and a longest message arrive as they were sent. */
    {
        int tx = ipc_create_channel(0, 0, CAP_ALL, NNG_PROTO_PUSH0);
        int rx = ipc_create_channel(0, 0, CAP_ALL, NNG_PROTO_PULL0);
        int setup = ipc_connect(tx, rx);
        int ok = 0;
        int i;
        for (i = 0; i < 2; i++) {
            int sent;
            int received;
            make_queue_message(&in, PRIORITY_MEDIUM, OP_SCHEDULE);
            if (i == 1) memset(in.payload, 'B', MAX_MSG_SIZE - 1u);
            memset(&out, 0x5A, sizeof(out));
            sent = ipc_send(tx, &in);
            received = ipc_recv(rx, &out, true);
            if (setup == 0 && sent == 0 && received == 0 && same_message(&in, &out)) {
                ok++;
            } else {
                log_message(LOG_ERROR,
                    "Transport test 2 FAIL: message %d setup=%d send=%d recv=%d (expected 0)\n",
                    i, setup, sent, received);
            }
        }
        if (ok == 2) {
            log_message(LOG_INFO,
                "Transport test 2 PASS: short and longest message received intact\n");
            pass++;
        }
        ipc_close_channel(tx);
        ipc_close_channel(rx);
    }

    /* Subtest 3: a message that changes on the way is reported, and the next
     * one still arrives. A raw socket sends the damaged one, because ipc_send
     * has no way to do so. */
    {
        nng_socket_t raw;
        nng_socket_t rx_socket;
        nng_msg_t *damaged = NULL;
        nng_msg_t *good = NULL;
        int damaged_rc;
        int good_rc;
        int rc = nng_socket_create(&raw, NNG_PROTO_PUSH0, 0u);
        /* The channel takes the socket slot that this frees, which is the
         * only way to name the socket of a channel from outside ipc.c. */
        int rx;
        int slot;
        rc |= nng_socket_create(&rx_socket, NNG_PROTO_PULL0, 0u);
        slot = rx_socket.id;
        rc |= nng_socket_close(&rx_socket);
        rx = ipc_create_channel(0, 0, CAP_ALL, NNG_PROTO_PULL0);
        rx_socket.id = slot;
        rc |= nng_connect(&raw, &rx_socket);

        make_queue_message(&in, PRIORITY_LOW, OP_SCHEDULE);
        in.checksum = calculate_checksum(in.payload, strlen(in.payload));
        rc |= lugh_message_to_nng(&in, &damaged);
        rc |= lugh_message_to_nng(&in, &good);
        if (rc == NNG_OK) {     /* the last character of the text */
            ((uint8_t *)nng_msg_body(damaged))[nng_msg_len(damaged) - 2] ^= 1u;
        }
        rc |= nng_send(&raw, damaged, 0);
        rc |= nng_send(&raw, good, 0);
        damaged_rc = ipc_recv(rx, &out, true);
        good_rc = ipc_recv(rx, &out, true);
        if (rc == NNG_OK && damaged_rc == -6 && good_rc == 0 && same_message(&in, &out)) {
            log_message(LOG_INFO,
                "Transport test 3 PASS: damaged message reported, next one received\n");
            pass++;
        } else {
            log_message(LOG_ERROR,
                "Transport test 3 FAIL: setup=%d damaged=%d next=%d (expected 0, -6, 0)\n",
                rc, damaged_rc, good_rc);
        }
        ipc_close_channel(rx);
        nng_socket_close(&raw);
    }

    log_message(LOG_INFO, "Message transport tests: %d/3 passed\n", pass);
}

/* ── Message limit tests ──────────────────────────────────────────
 *
 * The two measurements of issue #26, with tasks in different domains: a flood
 * from one domain must not stop the messages of others. */
#if !defined(__riscv)
#define FLOOD_INBOXES 4
static int flood_out;        /* to FLOOD_INBOXES channels that nobody reads */
static int service_out;      /* to a service that other domains also use */
static int flood_accepted, service_accepted, limit_errors;
static int urgent_rc;

/* Send low messages until the kernel refuses one. */
static int flood(int channel) {
    message_t msg;
    for (int sent = 0; sent < 100; sent++) {
        make_queue_message(&msg, PRIORITY_LOW, OP_HEARTBEAT);
        int rc = ipc_send(channel, &msg);
        if (rc == 0) continue;
        if (rc == -8) limit_errors++;
        return sent;
    }
    return 100;
}

static void flood_body(void) {
    flood_accepted   = flood(flood_out);
    service_accepted = flood(service_out);
    task_end_current(0);
}

static void urgent_body(void) {
    message_t msg;
    make_queue_message(&msg, PRIORITY_HIGH, OP_SCHEDULE);
    urgent_rc = ipc_send(service_out, &msg);
    task_end_current(0);
}

/* Run a task in the given domain. */
static int run_in_domain(uint32_t domain, task_entry_fn body) {
    task_t *t = ended_task();
    if (t == NULL) return -2;
    uint32_t own = t->domain;
    t->domain = domain;
    int rc = task_run(t, body);
    t->domain = own;
    return rc;
}
#endif

static void test_message_limits(void) {
#if defined(__riscv)
    log_message(LOG_INFO, "Message limit tests: skipped (no context switch)\n");
#else
    int pass = 0;
    int inbox[FLOOD_INBOXES];
    log_message(LOG_INFO, "Testing message limits...\n");

    int setup = 0;
    flood_out = ipc_create_channel(0, 0, CAP_ALL, NNG_PROTO_PUSH0);
    for (int i = 0; i < FLOOD_INBOXES; i++) {
        inbox[i] = ipc_create_channel(0, 0, CAP_ALL, NNG_PROTO_PULL0);
        setup |= ipc_connect(flood_out, inbox[i]);
    }
    service_out = ipc_create_channel(0, 0, CAP_ALL, NNG_PROTO_PUSH0);
    int service = ipc_create_channel(0, 3, CAP_ALL, NNG_PROTO_PULL0);
    setup |= ipc_connect(service_out, service);

    /* Subtest 1: a flood from domain 1 stops at the limit of its places. */
    setup |= run_in_domain(1u, flood_body);
    if (setup == 0 && flood_accepted == 6 && service_accepted == 6 && limit_errors == 2) {
        log_message(LOG_INFO, "Message limit test 1 PASS: the flood stopped after 6 messages\n");
        pass++;
    } else {
        log_message(LOG_ERROR,
            "Message limit test 1 FAIL: setup=%d accepted=%d and %d (expected 6), errors=%d\n",
            setup, flood_accepted, service_accepted, limit_errors);
    }

    /* Subtest 2: an urgent message from domain 2 still gets to the service. */
    {
        message_t out;
        int run = run_in_domain(2u, urgent_body);
        int rc = ipc_recv(service, &out, true);
        if (run == 0 && urgent_rc == 0 && rc == 0 && out.priority == PRIORITY_HIGH &&
            out.operation == OP_SCHEDULE) {
            log_message(LOG_INFO, "Message limit test 2 PASS: the urgent message came first\n");
            pass++;
        } else {
            log_message(LOG_ERROR,
                "Message limit test 2 FAIL: run=%d send=%d recv=%d priority=%u operation=0x%x\n",
                run, urgent_rc, rc, out.priority, out.operation);
        }
        while (ipc_recv(service, &out, true) == 0) {}
    }

    /* Subtest 3: low, medium and high arrive as high, medium and low. */
    {
        message_t msg;
        int rc = 0;
        int in_order = 0;
        for (uint32_t p = PRIORITY_LOW + 1u; p-- > PRIORITY_HIGH;) {
            make_queue_message(&msg, p, OP_ADD_TASK);
            rc |= ipc_send(service_out, &msg);
        }
        for (uint32_t p = PRIORITY_HIGH; p <= PRIORITY_LOW; p++) {
            if (ipc_recv(service, &msg, true) == 0 && msg.priority == p) in_order++;
        }
        if (rc == 0 && in_order == 3) {
            log_message(LOG_INFO, "Message limit test 3 PASS: high came before medium and low\n");
            pass++;
        } else {
            log_message(LOG_ERROR, "Message limit test 3 FAIL: send=%d, %d of 3 in order\n",
                        rc, in_order);
        }
    }

    ipc_close_channel(service);
    ipc_close_channel(service_out);
    for (int i = 0; i < FLOOD_INBOXES; i++) ipc_close_channel(inbox[i]);
    ipc_close_channel(flood_out);
    log_message(LOG_INFO, "Message limit tests: %d/3 passed\n", pass);
#endif
}

/* ── User pointer tests ───────────────────────────────────────────
 *
 * A system call runs with the rights of the kernel. It must refuse every
 * buffer that is not completely inside user memory, or a user program can
 * read and change the kernel through it. The kernel heap starts at the first
 * byte after user memory on x86 and ARM.
 *
 * It must also refuse a misaligned structure, because the ARM kernel stops
 * with a data abort when it reads one. */
static void test_user_pointers(void) {
    const uintptr_t end = MM_USER_REGION_END;
    int pass = 0;

    log_message(LOG_INFO, "Testing user pointers...\n");

    /* Subtest 1: the limits of user memory. */
    {
        static const struct {
            uintptr_t addr;
            size_t size;
            size_t align;
            bool allowed;
        } cases[] = {
            { 0u,                      1u, 1u, false },
            { MM_USER_LOAD_BASE - 1u,  1u, 1u, false },
            { MM_USER_LOAD_BASE - 1u,  2u, 1u, false },
            { MM_USER_LOAD_BASE,       1u, 1u, true  },
            { MM_USER_LOAD_BASE, MM_USER_REGION_END - MM_USER_LOAD_BASE,      1u, true  },
            { MM_USER_LOAD_BASE, MM_USER_REGION_END - MM_USER_LOAD_BASE + 1u, 1u, false },
            { MM_USER_LOAD_BASE,       SIZE_MAX, 1u, false },   /* addr + size wraps */
            { MM_USER_REGION_END - 1u, 1u, 1u, true  },
            { MM_USER_REGION_END - 1u, 2u, 1u, false },
            { MM_USER_REGION_END,      1u, 1u, false },
            { MM_HEAP_START,           1u, 1u, false },
            { UINTPTR_MAX,             1u, 1u, false },
            { MM_USER_LOAD_BASE + 1u,  8u, 4u, false },
            { MM_USER_LOAD_BASE + 4u,  8u, 8u, false },
            { MM_USER_LOAD_BASE + 4u,  8u, 4u, true  },
        };
        const uint32_t count = sizeof(cases) / sizeof(cases[0]);
        uint32_t ok = 0u;
        uint32_t i;
        for (i = 0u; i < count; i++) {
            if (mm_is_user_range(cases[i].addr, cases[i].size, cases[i].align) ==
                cases[i].allowed) {
                ok++;
            } else {
                log_message(LOG_ERROR,
                    "User pointer test 1 FAIL: case %u, address 0x%x, expected %d\n",
                    i, (unsigned int)cases[i].addr, (int)cases[i].allowed);
            }
        }
        if (ok == count) {
            log_message(LOG_INFO, "User pointer test 1 PASS: %u limits\n", count);
            pass++;
        }
    }

    /* Subtest 2: SYS_IPC_SEND writes the operation into the message, so a
     * message that it must refuse keeps its old one. */
    {
        const uint32_t before = 7u;
        const int saved_channel = user_bootstrap_channel;
        message_t *in_heap = alloc_memory(sizeof(message_t));
        message_t *last = (message_t *)(end - sizeof(message_t));
        /* Only the first 8 bytes of this one are user memory. */
        const uintptr_t crossing = end - 8u;
        uint32_t *crossing_operation = (uint32_t *)(crossing + 4u);
        uint8_t *misaligned = (uint8_t *)(MM_USER_LOAD_BASE + 1u);
        const uint32_t operation_byte = 4u;

        user_bootstrap_channel = ipc_create_channel(0, 0, CAP_ALL, NNG_PROTO_PUB0);
        if (in_heap == NULL || user_bootstrap_channel < 0) {
            log_message(LOG_ERROR, "User pointer test 2 FAIL: setup\n");
        } else {
            uint32_t accepted;
            make_queue_message(in_heap, PRIORITY_LOW, before);
            make_queue_message(last, PRIORITY_LOW, before);
            syscall_handler(SYS_IPC_SEND, OP_ADD_TASK, (uint32_t)(uintptr_t)last, 0u);
            accepted = last->operation;
            *crossing_operation = before;
            syscall_handler(SYS_IPC_SEND, OP_ADD_TASK, (uint32_t)crossing, 0u);
            syscall_handler(SYS_IPC_SEND, OP_ADD_TASK, (uint32_t)(uintptr_t)in_heap, 0u);
            memcpy(misaligned, last, sizeof(message_t));
            misaligned[operation_byte] = (uint8_t)before;
            syscall_handler(SYS_IPC_SEND, OP_ADD_TASK, (uint32_t)(uintptr_t)misaligned, 0u);
            if (accepted == OP_ADD_TASK && *crossing_operation == before &&
                in_heap->operation == before && misaligned[operation_byte] == before) {
                log_message(LOG_INFO,
                    "User pointer test 2 PASS: SYS_IPC_SEND refused bad addresses\n");
                pass++;
            } else {
                log_message(LOG_ERROR,
                    "User pointer test 2 FAIL: last=0x%x crossing=0x%x heap=0x%x misaligned=0x%x (expected 0x%x, then 0x%x)\n",
                    accepted, *crossing_operation, in_heap->operation,
                    misaligned[operation_byte], OP_ADD_TASK, before);
            }
        }
        ipc_close_channel(user_bootstrap_channel);
        user_bootstrap_channel = saved_channel;
        free_memory(in_heap);
    }

    /* Subtest 3: SYS_CREATE_TASK, judged by the number of tasks. */
    {
        task_t *in_heap = alloc_memory(sizeof(task_t));
        task_t *last = (task_t *)(end - sizeof(task_t));
        uint8_t *misaligned = (uint8_t *)(MM_USER_LOAD_BASE + 1u);
        const int before = task_table_count();
        if (in_heap == NULL) {
            log_message(LOG_ERROR, "User pointer test 3 FAIL: setup\n");
        } else {
            int refused;
            int accepted;
            memset(in_heap, 0, sizeof(*in_heap));
            in_heap->priority = 5;
            in_heap->cap_mask = CAP_IPC_SEND;
            *last = *in_heap;
            memcpy(misaligned, in_heap, sizeof(*in_heap));
            syscall_handler(SYS_CREATE_TASK, (uint32_t)(uintptr_t)in_heap, 0u, 0u);
            syscall_handler(SYS_CREATE_TASK, (uint32_t)(end - 8u), 0u, 0u);
            syscall_handler(SYS_CREATE_TASK, (uint32_t)(uintptr_t)misaligned, 0u, 0u);
            refused = task_table_count();
            syscall_handler(SYS_CREATE_TASK, (uint32_t)(uintptr_t)last, 0u, 0u);
            accepted = task_table_count();
            if (refused == before && accepted == before + 1) {
                log_message(LOG_INFO,
                    "User pointer test 3 PASS: SYS_CREATE_TASK refused bad addresses\n");
                pass++;
            } else {
                log_message(LOG_ERROR,
                    "User pointer test 3 FAIL: %d tasks, then %d, then %d (expected %d, %d, %d)\n",
                    before, refused, accepted, before, before, before + 1);
            }
            /* No task from this test may ever run: none has a program. */
            for (; accepted > before; accepted--) {
                task_table()[accepted - 1].state = TASK_TERMINATED;
            }
        }
        free_memory(in_heap);
    }

    /* SYS_WRITE only prints, so the boot log is the result, and there is no
     * subtest to count: scripts/check_boot_log.sh rejects this text. */
    {
        static const char leak[] =
            "User pointer test FAIL: SYS_WRITE printed kernel memory\n";
        char *in_heap = alloc_memory(sizeof(leak));
        if (in_heap == NULL) {
            log_message(LOG_ERROR, "User pointer test FAIL: setup of SYS_WRITE\n");
        } else {
            const uintptr_t crossing = end - (sizeof(leak) - 1u);
            memcpy(in_heap, leak, sizeof(leak));
            memcpy((void *)crossing, leak, sizeof(leak) - 1u);
            syscall_handler(SYS_WRITE, (uint32_t)(uintptr_t)in_heap, sizeof(leak) - 1u, 0u);
            syscall_handler(SYS_WRITE, (uint32_t)crossing, sizeof(leak), 0u);
        }
        free_memory(in_heap);
    }

    log_message(LOG_INFO, "User pointer tests: %d/3 passed\n", pass);
}

/* ── test_mmu_protection (Phase 3 B6) ─────────────────────────────
 *
 * The "real" B6 — trigger a deliberate access violation from user
 * mode and verify that the kernel ends the offending task — is
 * scripts/test_user_isolation.py, because it needs a hostile program.
 *
 * What this test verifies instead: the AP-bit machinery B4 added
 * is observable and round-trips. If arm_section_set_ap doesn't
 * actually write the bits B4 thinks it writes, B6's runtime test
 * would silently never fire — so confirming the bit pattern at the
 * source is the right defensive layer to land first.
 *
 * Subtests:
 *   1. Boot mapping matches the B4 design (kernel/user/device).
 *   2. set_ap on a user section flips it kernel-only and back.
 *   3. set_ap on an unmapped VA returns -1 (doesn't corrupt L1).
 *   4. set_ap restores the original AP after the test mutations. */
void test_mmu_protection(void) {
    log_message(LOG_INFO, "Testing MMU protection (AP bits + DACR)...\n");
#ifdef __arm__
    int pass = 0;

    /* Subtest 1: boot mapping reads as designed.
     * Sections 0, 3 are kernel-only (AP=01). Section 4 is user
     * (AP=11). Section 0x101 (devices) is kernel-only. */
    int ap0    = arm_section_get_ap(0x00000000u);
    int ap3    = arm_section_get_ap(0x00300000u);
    int ap4    = arm_section_get_ap(0x00400000u);
    int ap_dev = arm_section_get_ap(0x10100000u);
    if (ap0 == (int)MMU_AP_KERNEL_ONLY && ap3 == (int)MMU_AP_KERNEL_ONLY &&
        ap4 == (int)MMU_AP_USER_RW && ap_dev == (int)MMU_AP_KERNEL_ONLY) {
        log_message(LOG_INFO,
            "MMU test 1 PASS: boot mapping correct "
            "(kernel sections AP=%d, user AP=%d, dev AP=%d)\n",
            ap0, ap4, ap_dev);
        pass++;
    } else {
        log_message(LOG_ERROR,
            "MMU test 1 FAIL: ap0=%d ap3=%d ap4=%d ap_dev=%d\n",
            ap0, ap3, ap4, ap_dev);
    }

    /* Subtest 2: round-trip set_ap on a USER section.
     * Flip section 4 (user code) to KERNEL_ONLY, verify, restore. */
    int orig4 = arm_section_get_ap(0x00400000u);
    int rv_set = arm_section_set_ap(0x00400000u, MMU_AP_KERNEL_ONLY);
    int read_back = arm_section_get_ap(0x00400000u);
    int rv_restore = arm_section_set_ap(0x00400000u, MMU_AP_USER_RW);
    int read_restored = arm_section_get_ap(0x00400000u);
    if (rv_set == 0 && read_back == (int)MMU_AP_KERNEL_ONLY &&
        rv_restore == 0 && read_restored == (int)MMU_AP_USER_RW &&
        orig4 == (int)MMU_AP_USER_RW) {
        log_message(LOG_INFO,
            "MMU test 2 PASS: set_ap round-trip on section 4 "
            "(%d -> %d -> %d)\n", orig4, read_back, read_restored);
        pass++;
    } else {
        log_message(LOG_ERROR,
            "MMU test 2 FAIL: orig=%d set_rv=%d read=%d restore_rv=%d final=%d\n",
            orig4, rv_set, read_back, rv_restore, read_restored);
    }

    /* Subtest 3: set_ap / get_ap reject unmapped VAs (defensive).
     * Section 0x42 (VA 0x04200000) is not in the boot mapping plan;
     * the L1 entry is 0 (invalid). Both helpers should return -1. */
    int rv_unmapped_get = arm_section_get_ap(0x04200000u);
    int rv_unmapped_set = arm_section_set_ap(0x04200000u, MMU_AP_USER_RW);
    int rv_unmapped_after = arm_section_get_ap(0x04200000u);
    if (rv_unmapped_get == -1 && rv_unmapped_set == -1 &&
        rv_unmapped_after == -1) {
        log_message(LOG_INFO,
            "MMU test 3 PASS: helpers reject unmapped VA 0x04200000 "
            "(get=%d set=%d post=%d)\n",
            rv_unmapped_get, rv_unmapped_set, rv_unmapped_after);
        pass++;
    } else {
        log_message(LOG_ERROR,
            "MMU test 3 FAIL: get=%d set=%d post=%d (expected -1, -1, -1)\n",
            rv_unmapped_get, rv_unmapped_set, rv_unmapped_after);
    }

    log_message(LOG_INFO, "MMU protection tests: %d/3 passed\n", pass);
#elif defined(__i386__)
    /* The table only. scripts/test_user_isolation.py lets a real user program
     * write to the kernel and shows that the CPU obeys the table. */
    static const struct {
        uint32_t va;
        int access;
    } cases[] = {
        { 0x00000000u,               X86_PAGE_KERNEL },
        { MM_USER_LOAD_BASE - 1u,    X86_PAGE_KERNEL },
        { MM_USER_LOAD_BASE,         X86_PAGE_USER },
        { MM_USER_REGION_END - 1u,   X86_PAGE_USER },
        { MM_HEAP_START,             X86_PAGE_KERNEL },
        { MM_HEAP_END - 1u,          X86_PAGE_KERNEL },
        { 0x04200000u,               X86_PAGE_UNMAPPED },
        { 0xFFFFFFFFu,               X86_PAGE_UNMAPPED },
    };
    const uint32_t count = sizeof(cases) / sizeof(cases[0]);
    uint32_t ok = 0u;
    uint32_t i;
    for (i = 0u; i < count; i++) {
        int access = x86_page_access(cases[i].va);
        if (access == cases[i].access) {
            ok++;
        } else {
            log_message(LOG_ERROR, "MMU test 1 FAIL: va=0x%x access=%d (expected %d)\n",
                cases[i].va, access, cases[i].access);
        }
    }
    if (ok == count) {
        log_message(LOG_INFO, "MMU test 1 PASS: only user memory is open to user code\n");
    }
    log_message(LOG_INFO, "MMU protection tests: %d/1 passed\n", (ok == count) ? 1 : 0);
#else
    log_message(LOG_INFO, "MMU protection tests: skipped (no MMU support)\n");
#endif
}

/* Plain byte comparison — avoids pulling in a memcmp declaration. */
static int nng_test_body_eq(const nng_msg_t *m, const char *want, int len) {
    if (nng_msg_len(m) != len) return 0;
    const uint8_t *b = (const uint8_t *)nng_msg_body(m);
    const uint8_t *w = (const uint8_t *)want;
    for (int i = 0; i < len; i++)
        if (b[i] != w[i]) return 0;
    return 1;
}

/* Smoke-tests for all three core NNG patterns: PUB/SUB, PUSH/PULL, REQ/REP.
 * Each sub-test creates sockets, wires them with nng_connect, exercises the
 * routing behaviour, and asserts the outcome. Uses a simple EXPECT macro that
 * increments pass/fail counters and logs the label on failure. */
void test_nng_patterns(void) {
    log_message(LOG_INFO, "Testing NNG messaging patterns...\n");
    int pass = 0, fail = 0;

#define EXPECT(cond, label) \
    do { if (cond) { pass++; } \
         else { log_message(LOG_ERROR, "NNG FAIL: %s\n", (label)); fail++; } \
    } while (0)

    nng_msg_t *msg;
    nng_msg_t *rx;
    int rv;

    /* ── 1. PUB/SUB: topic prefix filtering ─────────────────────────── */
    {
        nng_socket_t pub, sub;
        EXPECT(nng_socket_create(&pub, NNG_PROTO_PUB0, 0u) == NNG_OK, "pub create");
        EXPECT(nng_socket_create(&sub, NNG_PROTO_SUB0, 0u) == NNG_OK, "sub create");
        EXPECT(nng_connect(&pub, &sub)               == NNG_OK, "pub->sub connect");
        EXPECT(nng_sub_subscribe(&sub, "GRID:", 5)   == NNG_OK, "sub subscribe GRID:");

        /* matching message — body starts with "GRID:" */
        rv = nng_msg_alloc(&msg, 0);
        if (rv == NNG_OK) {
            nng_msg_append(msg, "GRID:alert1", 11);
            EXPECT(nng_send(&pub, msg, 0) == NNG_OK, "pub send matching");
        }

        /* non-matching — should be filtered at the SUB socket */
        rv = nng_msg_alloc(&msg, 0);
        if (rv == NNG_OK) {
            nng_msg_append(msg, "OTHER:msg", 9);
            nng_send(&pub, msg, 0);
        }

        /* only the matching message arrives */
        rv = nng_recv(&sub, &rx, 1);
        EXPECT(rv == NNG_OK, "sub recv matching msg");
        if (rv == NNG_OK) {
            EXPECT(nng_test_body_eq(rx, "GRID:alert1", 11),
                   "sub body == GRID:alert1");
            nng_msg_free(rx);
        }

        /* second recv must time out — non-matching was filtered */
        EXPECT(nng_recv(&sub, &rx, 1) == NNG_ETIMEDOUT, "sub queue empty after filter");

        nng_socket_close(&pub);
        nng_socket_close(&sub);
    }

    /* ── 2. PUSH/PULL: round-robin across two pullers ────────────────── */
    {
        nng_socket_t push, pull0, pull1;
        EXPECT(nng_socket_create(&push,  NNG_PROTO_PUSH0, 0u) == NNG_OK, "push create");
        EXPECT(nng_socket_create(&pull0, NNG_PROTO_PULL0, 0u) == NNG_OK, "pull0 create");
        EXPECT(nng_socket_create(&pull1, NNG_PROTO_PULL0, 0u) == NNG_OK, "pull1 create");
        EXPECT(nng_connect(&push, &pull0) == NNG_OK, "push->pull0");
        EXPECT(nng_connect(&push, &pull1) == NNG_OK, "push->pull1");

        rv = nng_msg_alloc(&msg, 0);
        if (rv == NNG_OK) { nng_msg_append(msg, "work0", 5); nng_send(&push, msg, 0); }
        rv = nng_msg_alloc(&msg, 0);
        if (rv == NNG_OK) { nng_msg_append(msg, "work1", 5); nng_send(&push, msg, 0); }

        rv = nng_recv(&pull0, &rx, 1);
        EXPECT(rv == NNG_OK, "pull0 recv");
        if (rv == NNG_OK) {
            EXPECT(nng_test_body_eq(rx, "work0", 5),
                   "pull0 body == work0");
            nng_msg_free(rx);
        }

        rv = nng_recv(&pull1, &rx, 1);
        EXPECT(rv == NNG_OK, "pull1 recv");
        if (rv == NNG_OK) {
            EXPECT(nng_test_body_eq(rx, "work1", 5),
                   "pull1 body == work1");
            nng_msg_free(rx);
        }

        EXPECT(nng_recv(&pull0, &rx, 1) == NNG_ETIMEDOUT, "pull0 empty after rr");
        EXPECT(nng_recv(&pull1, &rx, 1) == NNG_ETIMEDOUT, "pull1 empty after rr");

        nng_socket_close(&push);
        nng_socket_close(&pull0);
        nng_socket_close(&pull1);
    }

    /* ── 3. REQ/REP: request-reply round-trip ────────────────────────── */
    {
        nng_socket_t req, rep;
        EXPECT(nng_socket_create(&req, NNG_PROTO_REQ0, 0u) == NNG_OK, "req create");
        EXPECT(nng_socket_create(&rep, NNG_PROTO_REP0, 0u) == NNG_OK, "rep create");
        EXPECT(nng_connect(&req, &rep) == NNG_OK, "req->rep connect");

        rv = nng_msg_alloc(&msg, 0);
        if (rv == NNG_OK) {
            nng_msg_append(msg, "ping", 4);
            EXPECT(nng_send(&req, msg, 0) == NNG_OK, "req send ping");
        }

        rv = nng_recv(&rep, &rx, 1);
        EXPECT(rv == NNG_OK, "rep recv ping");
        if (rv == NNG_OK) {
            EXPECT(nng_test_body_eq(rx, "ping", 4),
                   "rep body == ping");
            nng_msg_free(rx);
        }

        rv = nng_msg_alloc(&msg, 0);
        if (rv == NNG_OK) {
            nng_msg_append(msg, "pong", 4);
            EXPECT(nng_send(&rep, msg, 0) == NNG_OK, "rep send pong");
        }

        rv = nng_recv(&req, &rx, 1);
        EXPECT(rv == NNG_OK, "req recv pong");
        if (rv == NNG_OK) {
            EXPECT(nng_test_body_eq(rx, "pong", 4),
                   "req body == pong");
            nng_msg_free(rx);
        }

        nng_socket_close(&req);
        nng_socket_close(&rep);
    }

#undef EXPECT

    if (fail == 0)
        log_message(LOG_INFO,
                    "NNG pattern tests: PASS (%d/%d)\n", pass, pass);
    else
        log_message(LOG_ERROR,
                    "NNG pattern tests: %d FAILED (%d/%d passed)\n",
                    fail, pass, pass + fail);
}

/* Transactional-storage end-to-end test (storage track, C5).
 *
 * Subtest 1: 1000 generate_transaction_id() calls — verifies strict
 *            monotonicity and distinctness (IPL bracketing in C3).
 * Subtest 2: register a 4 KiB buffer with a known byte pattern,
 *            create_checkpoint, mutate the source, restore_checkpoint,
 *            assert byte-for-byte match (round-trip of C4).
 * Subtest 3: overflow the bounded txn log (1000 writes vs 256 slots)
 *            and assert ipc_ring.overflow is bumped — the cross-
 *            subsystem seam from C2 that the auditor exporter
 *            converts to an OVERFLOW telemetry record on its next
 *            tick. We drive auditor_tick() explicitly at the end so
 *            the record lands on COM2 / PL011 UART1 before the next
 *            test path runs. */
static void test_transactional_storage(void) {
    log_message(LOG_INFO, "Testing transactional storage...\n");
    int pass = 0;

    /* ── Subtest 1: 1000 distinct monotonic IDs ─────────────────── */
    {
        uint64_t prev = 0u;
        int ok = 1;
        int i;
        for (i = 0; i < 1000; i++) {
            uint64_t id = generate_transaction_id();
            if (id <= prev) { ok = 0; break; }
            prev = id;
        }
        if (ok) {
            log_message(LOG_INFO,
                "Storage test 1 PASS: 1000/1000 distinct monotonic ids\n");
            pass++;
        } else {
            log_message(LOG_ERROR,
                "Storage test 1 FAIL: monotonicity broke at i=%d\n", i);
        }
    }

    /* ── Subtest 2: 4 KiB round-trip via checkpoint/restore ─────── */
    {
        static uint8_t test_buf[CHECKPOINT_SIZE];
        size_t i;
        for (i = 0u; i < CHECKPOINT_SIZE; i++) {
            test_buf[i] = (uint8_t)(i & 0xFFu);   /* 0x00,0x01,...,0xFF,0x00,... */
        }

        int rv = storage_register_buffer("src_buf", test_buf, CHECKPOINT_SIZE);
        if (rv != 0) {
            log_message(LOG_ERROR,
                "Storage test 2 FAIL: register failed (rv=%d)\n", rv);
            goto subtest3;
        }

        if (create_checkpoint("src_buf", "ckpt_a") != 0) {
            log_message(LOG_ERROR, "Storage test 2 FAIL: create_checkpoint\n");
            goto subtest3;
        }

        /* Corrupt the source — restore must overwrite this. */
        for (i = 0u; i < CHECKPOINT_SIZE; i++) {
            test_buf[i] = 0xCCu;
        }

        if (restore_checkpoint("ckpt_a", "src_buf") != 0) {
            log_message(LOG_ERROR, "Storage test 2 FAIL: restore_checkpoint\n");
            goto subtest3;
        }

        size_t mismatches = 0u;
        for (i = 0u; i < CHECKPOINT_SIZE; i++) {
            if (test_buf[i] != (uint8_t)(i & 0xFFu)) mismatches++;
        }
        if (mismatches == 0u) {
            log_message(LOG_INFO,
                "Storage test 2 PASS: 4096/4096 bytes restored\n");
            pass++;
        } else {
            log_message(LOG_ERROR,
                "Storage test 2 FAIL: %u byte mismatches\n",
                (unsigned int)mismatches);
        }
    }

subtest3:
    /* ── Subtest 3: deliberate txn-log overflow ─────────────────── */
    {
        /* Drain any pending overflow + entries from earlier subtests
         * (create_checkpoint and restore_checkpoint each emit one
         * txn_log entry) so we're measuring this subtest's delta
         * against a known baseline. The auditor exporter consumes
         * ring entries but not the txn_log itself, so we record the
         * current txn_log depth and recompute the expected drop count
         * from it. */
        auditor_tick();
        uint32_t baseline_overflow = ipc_ring.overflow;
        uint32_t baseline_local    = txn_log_get_overflow();
        uint32_t baseline_depth    = txn_log_get_depth();

        /* TXN_LOG_ENTRIES is 256; write 1000 — guarantees overflow.
         * Expected drops = max(0, 1000 - (256 - baseline_depth)). */
        const uint32_t writes = 1000u;
        const uint32_t capacity = 256u;
        const uint32_t free_slots = (baseline_depth < capacity)
            ? (capacity - baseline_depth) : 0u;
        const uint32_t expected_drops = (writes > free_slots)
            ? (writes - free_slots) : 0u;

        uint32_t i;
        for (i = 0u; i < writes; i++) {
            txn_log_entry_t e;
            e.txn_id    = generate_transaction_id();
            e.task_id   = 0u;
            e.operation = OP_WRITE;
            e.checksum  = 0u;
            e.key[0]    = 'k';
            e.key[1]    = '\0';
            e.value[0]  = 'v';
            e.value[1]  = '\0';
            (void)log_transaction(&e);
        }

        uint32_t local_delta    = txn_log_get_overflow() - baseline_local;
        uint32_t exporter_delta = ipc_ring.overflow      - baseline_overflow;

        /* Both counters must witness the same drop count, equal to
         * the expected_drops derived from baseline_depth. */
        if (local_delta == expected_drops &&
            exporter_delta == expected_drops &&
            expected_drops > 0u) {
            log_message(LOG_INFO,
                "Storage test 3 PASS: ring overflow=%u (local) / %u (exporter), expected=%u\n",
                (unsigned int)local_delta,
                (unsigned int)exporter_delta,
                (unsigned int)expected_drops);
            pass++;
        } else {
            log_message(LOG_ERROR,
                "Storage test 3 FAIL: expected=%u, got local=%u exporter=%u (baseline_depth=%u)\n",
                (unsigned int)expected_drops,
                (unsigned int)local_delta,
                (unsigned int)exporter_delta,
                (unsigned int)baseline_depth);
        }

        /* Flush — the auditor will emit an OVERFLOW record on COM2 /
         * PL011 UART1, captured by the QEMU -serial file binding. */
        auditor_tick();
    }

    log_message(LOG_INFO, "Storage tests: %d/3 passed\n", pass);
}

/* ── Memory map regression test (Phase 4 F5) ────────────────────────
 *
 * Guards the kernel-heap / user-program overlap that corrupted the user
 * task's entry code on the first successful user IPC. memory.c holds a
 * _Static_assert that makes a reintroduction a build failure. This test
 * covers what the static assertion cannot: that the allocator actually
 * hands out addresses from the region the map claims. */
static void test_memory_map(void) {
    log_message(LOG_INFO, "Testing memory map...\n");
    int pass = 0;

    /* ── Subtest 1: the heap must not intersect the user region ──── */
    {
        const int disjoint = (MM_HEAP_END <= MM_USER_LOAD_BASE) ||
                             (MM_HEAP_START >= MM_USER_REGION_END);
        if (disjoint) {
            log_message(LOG_INFO,
                "Memory map test 1 PASS: heap [0x%x,0x%x) disjoint from user [0x%x,0x%x)\n",
                (unsigned int)MM_HEAP_START, (unsigned int)MM_HEAP_END,
                (unsigned int)MM_USER_LOAD_BASE, (unsigned int)MM_USER_REGION_END);
            pass++;
        } else {
            log_message(LOG_ERROR,
                "Memory map test 1 FAIL: heap [0x%x,0x%x) OVERLAPS user [0x%x,0x%x)\n",
                (unsigned int)MM_HEAP_START, (unsigned int)MM_HEAP_END,
                (unsigned int)MM_USER_LOAD_BASE, (unsigned int)MM_USER_REGION_END);
        }
    }

    /* ── Subtest 2: no allocation may land in the user region ─────
     *
     * One block from each size class. The size class table is what the
     * IPC path draws from, so this exercises the same blocks that
     * overwrote the user program. */
    {
        static const size_t sizes[4] = { 64u, 256u, 1024u, 4096u };
        void *p[4];
        int ok = 1;
        int i;

        for (i = 0; i < 4; i++) {
            p[i] = alloc_memory(sizes[i]);
            if (p[i] == NULL) {
                log_message(LOG_ERROR,
                    "Memory map test 2 FAIL: alloc_memory(%u) returned NULL\n",
                    (unsigned int)sizes[i]);
                ok = 0;
                continue;
            }
            const uintptr_t a = (uintptr_t)p[i];
            if (a >= MM_USER_LOAD_BASE && a < MM_USER_REGION_END) {
                log_message(LOG_ERROR,
                    "Memory map test 2 FAIL: alloc_memory(%u) = 0x%x is inside user space\n",
                    (unsigned int)sizes[i], (unsigned int)a);
                ok = 0;
            }
            if (a < MM_HEAP_START || a >= MM_HEAP_END) {
                log_message(LOG_ERROR,
                    "Memory map test 2 FAIL: alloc_memory(%u) = 0x%x is outside the heap\n",
                    (unsigned int)sizes[i], (unsigned int)a);
                ok = 0;
            }
        }
        for (i = 0; i < 4; i++) {
            free_memory(p[i]);   /* NULL is ignored by free_memory */
        }

        if (ok) {
            log_message(LOG_INFO,
                "Memory map test 2 PASS: 4/4 allocations inside the heap, none in user space\n");
            pass++;
        }
    }

    /* ── Subtest 3: the region table actually discriminates ───────
     *
     * The point of deriving regions from linker symbols is that the
     * validator stops being decorative. Before that, the hardcoded table
     * described a layout no target had: on ARM the kernel sat outside
     * every region, so the check returned true for everything; on x86
     * the kernel's .bss sat inside a write-denied "Kernel code" region,
     * so writes to kernel globals were refused and strcpy silently
     * produced empty strings.
     *
     * A denial logs a LOG_WARNING. The two warnings this subtest
     * provokes are expected, and their absence is the failure. */
    {
        extern char _text_start[];
        static uint8_t bss_probe;   /* .bss — must be writable */

        const int text_write_denied =
            !security_validate_memory_access((void*)_text_start, 4u, true);
        const int text_read_allowed =
            security_validate_memory_access((void*)_text_start, 4u, false);
        const int bss_write_allowed =
            security_validate_memory_access((void*)&bss_probe, 1u, true);
        const int null_read_denied =
            !security_validate_memory_access((void*)0x4u, 4u, false);

        if (text_write_denied && text_read_allowed &&
            bss_write_allowed && null_read_denied) {
            log_message(LOG_INFO,
                "Memory map test 3 PASS: text RO, bss RW, null guard denies\n");
            pass++;
        } else {
            log_message(LOG_ERROR,
                "Memory map test 3 FAIL: text_w_denied=%d text_r_ok=%d "
                "bss_w_ok=%d null_denied=%d\n",
                text_write_denied, text_read_allowed,
                bss_write_allowed, null_read_denied);
        }
    }

    log_message(LOG_INFO, "Memory map tests: %d/3 passed\n", pass);
}

/* ── Sandbox staging test (Phase 4 F5) ──────────────────────────────
 *
 * The sandbox used to map two magic addresses (0x900000, 0xA00000)
 * through map_user_space and then memcpy into them. map_user_space
 * created no mapping and returned 0 anyway, so the copy took a section
 * translation fault:
 *     DABORT pc=0x000192BC va=0x00900000 dfsr=0x05
 * Reaching this code at all required the update pipeline to get past the
 * checkpoint step, which it never did, so the fault stayed hidden. */
static void test_sandbox_staging(void) {
    log_message(LOG_INFO, "Testing sandbox staging...\n");
    int pass = 0;

    /* ── Subtest 1: a well-formed image is accepted ──────────────── */
    {
        static uint8_t img[512];
        size_t i;
        img[0] = 0x7Fu; img[1] = 'E'; img[2] = 'L'; img[3] = 'F';
        for (i = 4u; i < sizeof(img); i++) {
            img[i] = (uint8_t)(i & 0xFFu);
        }
        if (sandbox_apply(img, sizeof(img))) {
            log_message(LOG_INFO,
                "Sandbox test 1 PASS: 512-byte image has a valid format\n");
            pass++;
        } else {
            log_message(LOG_ERROR, "Sandbox test 1 FAIL: rejected a valid image\n");
        }
    }

    /* ── Subtest 2: a non-ELF image is rejected ───────────────────── */
    {
        static uint8_t bad[128];
        size_t i;
        for (i = 0u; i < sizeof(bad); i++) {
            bad[i] = 0xFFu;   /* no ELF magic */
        }
        if (!sandbox_apply(bad, sizeof(bad))) {
            log_message(LOG_INFO, "Sandbox test 2 PASS: non-ELF image rejected\n");
            pass++;
        } else {
            log_message(LOG_ERROR, "Sandbox test 2 FAIL: accepted a non-ELF image\n");
        }
    }

    /* ── Subtest 3: an image too large for the staging area is
     *              rejected rather than overrunning it ───────────── */
    {
        const sha256_digest_t digest = { { 0u } };
        struct update_state st;
        if (init_update_transaction(&st, UPDATE_TYPE_SERVICE, "/services/large.bin",
                                    (const uint8_t *)"\x7F" "ELF",
                                    SANDBOX_STAGE_SIZE + 1u, &digest) == 0 &&
            execute_update(&st) != 0 && st.status == UPDATE_STATUS_ERROR) {
            log_message(LOG_INFO,
                "Sandbox test 3 PASS: oversized image rejected (limit %u bytes)\n",
                (unsigned int)SANDBOX_STAGE_SIZE);
            pass++;
        } else {
            log_message(LOG_ERROR, "Sandbox test 3 FAIL: accepted an oversized image\n");
        }
    }

    log_message(LOG_INFO, "Sandbox tests: %d/3 passed\n", pass);
}

/* ── Storage backend seam test (Phase 4 F6) ─────────────────────────
 *
 * storage_ops_t existed as a vtable of eight methods that each returned 0
 * without doing anything, and nothing in the tree referred to it. Every
 * caller used the free functions in services/storage/transactions.c
 * directly, so installing a different backend changed nothing at all.
 *
 * Subtest 2 is the one that matters. It installs a backend whose
 * create_checkpoint always fails and asserts the update pipeline notices.
 * That can only pass if the pipeline really dispatches through the vtable.
 * While the callers used the free functions it could not pass, whatever
 * the backend said. */

static int fake_ck_calls;      /* how many times the fake backend was asked */
static int fake_ck_result;     /* what its create_checkpoint returns */
static void (*fake_ck_action)(void);   /* runs in the middle of an update */

static int fake_create_checkpoint(const char *src, const char *dst) {
    (void)src; (void)dst;
    fake_ck_calls++;
    if (fake_ck_action != NULL) fake_ck_action();
    return fake_ck_result;
}

/* Everything else defers to the real backend, so a failure in this test
 * points at create_checkpoint and not at some unrelated method. */
static int fake_restore_checkpoint(const char *src, const char *dst) {
    return memory_storage_ops.restore_checkpoint(src, dst);
}

static int fake_remove_checkpoint(const char *checkpoint) {
    return memory_storage_ops.remove_checkpoint(checkpoint);
}

static int fake_init(void *context)                    { (void)context; return 0; }
static int fake_get_state(void *buf, size_t *size)     { (void)buf; (void)size; return -1; }
static int fake_set_state(void *buf, size_t size)      { (void)buf; (void)size; return -1; }
static int fake_prepare_swap(void)                     { return 0; }
static int fake_finalize_swap(void)                    { return 0; }

static storage_ops_t fake_storage_ops = {
    .name               = "fake-failing",
    .init               = fake_init,
    .create_checkpoint  = fake_create_checkpoint,
    .restore_checkpoint = fake_restore_checkpoint,
    .remove_checkpoint  = fake_remove_checkpoint,
    .get_state          = fake_get_state,
    .set_state          = fake_set_state,
    .prepare_swap       = fake_prepare_swap,
    .finalize_swap      = fake_finalize_swap,
};

static uint8_t mid_update_image[256];
static struct update_state mid_update_second;
static int mid_update_second_result;

static void mid_update_action(void) {
    mid_update_image[200] ^= 1u;
    mid_update_second_result = execute_update(&mid_update_second);
}

static void test_storage_backend(void) {
    log_message(LOG_INFO, "Testing storage backend seam...\n");
    int pass = 0;

    /* ── Subtest 1: the default backend is installed and functional ── */
    {
        storage_ops_t *ops = storage_backend();
        static uint8_t probe[64];
        size_t i;
        for (i = 0u; i < sizeof(probe); i++) {
            probe[i] = (uint8_t)(i & 0xFFu);
        }

        int ok = (ops != NULL) && (ops == &memory_storage_ops);
        if (ok) {
            ok = (storage_register_buffer("seam_probe", probe, sizeof(probe)) == 0)
              && (ops->create_checkpoint("seam_probe", "seam_ckpt") == 0)
              && (ops->restore_checkpoint("seam_ckpt", "seam_probe") == 0)
              && (ops->remove_checkpoint("seam_ckpt") == 0);
        }

        if (ok) {
            log_message(LOG_INFO,
                "Storage seam test 1 PASS: default backend '%s' round-trips\n",
                ops->name);
            pass++;
        } else {
            log_message(LOG_ERROR,
                "Storage seam test 1 FAIL: backend=%s\n",
                (ops != NULL && ops->name != NULL) ? ops->name : "(null)");
        }
    }

    /* ── Subtest 2: swapping the backend changes what the system does ─ */
    {
        static uint8_t img[256];
        size_t i;
        img[0] = 0x7Fu; img[1] = 'E'; img[2] = 'L'; img[3] = 'F';
        for (i = 4u; i < sizeof(img); i++) {
            img[i] = (uint8_t)(i & 0xFFu);
        }

        fake_ck_calls  = 0;
        fake_ck_result = -1;         /* the backend refuses to checkpoint */
        storage_set_backend(&fake_storage_ops);

        struct update_state st;
        sha256_digest_t digest;
        int rv = -1;
        if (sha256(img, sizeof(img), &digest) &&
            init_update_transaction(&st, UPDATE_TYPE_SERVICE,
                                    "/services/seam_test.bin",
                                    img, sizeof(img), &digest) == 0) {
            rv = execute_update(&st);
            cleanup_update_transaction(&st);
        }

        storage_set_backend(&memory_storage_ops);   /* restore before asserting */

        /* The pipeline must have asked the installed backend, and must
         * have rolled back because it said no. fake_ck_calls == 0 means
         * the call never reached the vtable at all. */
        if (fake_ck_calls > 0 && rv != 0 &&
            st.status == UPDATE_STATUS_ROLLBACK) {
            log_message(LOG_INFO,
                "Storage seam test 2 PASS: failing backend forced rollback (%d call(s))\n",
                fake_ck_calls);
            pass++;
        } else {
            log_message(LOG_ERROR,
                "Storage seam test 2 FAIL: backend_calls=%d rv=%d stage=%d\n",
                fake_ck_calls, rv, (int)st.status);
        }
    }

    /* ── Subtest 3: after an update starts, neither a change of the image nor
     *    a second update has an effect on it. The checkpoint comes before the
     *    digest check, so the update fails if that check reads the changed
     *    image. tests/host/test_update.c tries this before and after each step. */
    {
        for (size_t i = 0u; i < sizeof(mid_update_image); i++) {
            mid_update_image[i] = (uint8_t)i;
        }
        memcpy(mid_update_image, "\x7F" "ELF", 4u);

        struct update_state st;
        sha256_digest_t digest;
        int rv = -1;
        fake_ck_calls            = 0;
        fake_ck_result           = 0;
        fake_ck_action           = mid_update_action;
        mid_update_second_result = 0;
        storage_set_backend(&fake_storage_ops);
        if (sha256(mid_update_image, sizeof(mid_update_image), &digest) &&
            init_update_transaction(&mid_update_second, UPDATE_TYPE_SERVICE,
                                    "/services/second.bin", mid_update_image,
                                    sizeof(mid_update_image), &digest) == 0 &&
            init_update_transaction(&st, UPDATE_TYPE_SERVICE,
                                    "/services/seam_test.bin", mid_update_image,
                                    sizeof(mid_update_image), &digest) == 0) {
            rv = execute_update(&st);
            cleanup_update_transaction(&st);
            cleanup_update_transaction(&mid_update_second);
        }
        fake_ck_action = NULL;
        storage_set_backend(&memory_storage_ops);

        if (rv == 0 && fake_ck_calls == 1 && mid_update_second_result != 0 &&
            mid_update_second.status == UPDATE_STATUS_ERROR) {
            log_message(LOG_INFO,
                "Storage seam test 3 PASS: changed image had no effect, second update refused\n");
            pass++;
        } else {
            log_message(LOG_ERROR,
                "Storage seam test 3 FAIL: rv=%d backend_calls=%d second rv=%d\n",
                rv, fake_ck_calls, mid_update_second_result);
        }
    }

    log_message(LOG_INFO, "Storage seam tests: %d/3 passed\n", pass);
}

/* ── Workflow engine test (Phase 4 F4) ──────────────────────────────
 *
 * Five subtests over the durable-workflow engine. The step callbacks
 * append to a shared trace, so a subtest can assert the exact order the
 * run and undo callbacks fired in — not just the terminal status. A
 * status assertion alone would pass even if the undo chain ran forwards.
 *
 * Trace encoding: +N = step N ran, -N = step N was undone. Indices are
 * 1-based so the sign stays meaningful for the first step.
 *
 * wf_fail_step / wf_fail_undo steer the fault injection. A callback whose
 * 1-based index matches returns -1 instead of 0. wf_reset() clears both
 * between subtests so injection never leaks forward. */

#define WF_TRACE_MAX 16u

static int      wf_trace[WF_TRACE_MAX];
static uint32_t wf_trace_len;
static int      wf_fail_step;  /* 1-based step whose run returns -1; 0 = none */
static int      wf_fail_undo;  /* 1-based step whose undo returns -1; 0 = none */

static void wf_reset(void) {
    uint32_t i;
    for (i = 0u; i < WF_TRACE_MAX; i++) {
        wf_trace[i] = 0;
    }
    wf_trace_len = 0u;
    wf_fail_step = 0;
    wf_fail_undo = 0;
}

/* Bounded append — NASA Power of Ten rule 2. A trace overrun is itself a
 * test failure, because the length check in wf_trace_is() will not match. */
static void wf_mark(int value) {
    if (wf_trace_len < WF_TRACE_MAX) {
        wf_trace[wf_trace_len] = value;
        wf_trace_len++;
    }
}

static int wf_do(int idx)     { wf_mark(idx);  return (idx == wf_fail_step) ? -1 : 0; }
static int wf_undo_do(int idx){ wf_mark(-idx); return (idx == wf_fail_undo) ? -1 : 0; }

static int wf_run_1(void *ctx)  { (void)ctx; return wf_do(1); }
static int wf_run_2(void *ctx)  { (void)ctx; return wf_do(2); }
static int wf_run_3(void *ctx)  { (void)ctx; return wf_do(3); }
static int wf_undo_1(void *ctx) { (void)ctx; return wf_undo_do(1); }
static int wf_undo_2(void *ctx) { (void)ctx; return wf_undo_do(2); }
static int wf_undo_3(void *ctx) { (void)ctx; return wf_undo_do(3); }

#define WF_TEST_STEPS 3u

static const workflow_step_t wf_test_steps[WF_TEST_STEPS] = {
    { "one",   wf_run_1, wf_undo_1 },
    { "two",   wf_run_2, wf_undo_2 },
    { "three", wf_run_3, wf_undo_3 },
};

/* Exact-match compare of the trace against an expected sequence. */
static int wf_trace_is(const int *expect, uint32_t len) {
    uint32_t i;
    if (wf_trace_len != len) {
        return 0;
    }
    for (i = 0u; i < len; i++) {
        if (wf_trace[i] != expect[i]) {
            return 0;
        }
    }
    return 1;
}

static void wf_log_fail(int n, int rv, const workflow_t *wf) {
    log_message(LOG_ERROR,
        "Workflow test %d FAIL: rv=%d status=%d done=%u trace_len=%u\n",
        n, rv, (int)wf->status, (unsigned int)wf->done_count,
        (unsigned int)wf_trace_len);
}

static void test_workflow(void) {
    log_message(LOG_INFO, "Testing workflow engine...\n");
    int pass = 0;

    /* ── Subtest 1: every step succeeds → COMMITTED, no undo ───────
     *
     * Also checks slot accounting as a delta against the live baseline,
     * not against 0 — an earlier workflow may still hold a slot. A leak
     * here would silently exhaust the table for every later caller. */
    {
        wf_reset();
        const uint32_t base_active = workflow_active_count();
        workflow_t *wf = workflow_begin(wf_test_steps, WF_TEST_STEPS, NULL);
        if (wf == NULL) {
            log_message(LOG_ERROR, "Workflow test 1 FAIL: begin returned NULL\n");
        } else {
            const uint32_t claimed = workflow_active_count();
            const int expect[] = { 1, 2, 3 };
            int rv = workflow_run(wf);
            const int core_ok = (rv == 0 && wf->status == WF_STATUS_COMMITTED &&
                                 wf->done_count == WF_TEST_STEPS &&
                                 wf_trace_is(expect, 3u));
            workflow_release(wf);
            const uint32_t freed = workflow_active_count();

            if (core_ok && claimed == base_active + 1u && freed == base_active) {
                log_message(LOG_INFO,
                    "Workflow test 1 PASS: 3/3 ran, COMMITTED, slot freed\n");
                pass++;
            } else {
                log_message(LOG_ERROR,
                    "Workflow test 1 FAIL: core_ok=%d base=%u claimed=%u freed=%u\n",
                    core_ok, (unsigned int)base_active,
                    (unsigned int)claimed, (unsigned int)freed);
            }
        }
    }

    /* ── Subtest 2: step 2 fails → step 1 undone, ROLLED_BACK ────── */
    {
        wf_reset();
        wf_fail_step = 2;
        workflow_t *wf = workflow_begin(wf_test_steps, WF_TEST_STEPS, NULL);
        if (wf == NULL) {
            log_message(LOG_ERROR, "Workflow test 2 FAIL: begin returned NULL\n");
        } else {
            /* Step 3 never runs. Step 2 is NOT undone — its run did not
             * complete, so it owns no effect to reverse. */
            const int expect[] = { 1, 2, -1 };
            int rv = workflow_run(wf);
            if (rv != 0 && wf->status == WF_STATUS_ROLLED_BACK &&
                wf_trace_is(expect, 3u)) {
                log_message(LOG_INFO,
                    "Workflow test 2 PASS: step 2 failed, step 1 undone\n");
                pass++;
            } else {
                wf_log_fail(2, rv, wf);
            }
            workflow_release(wf);
        }
    }

    /* ── Subtest 3: undo order is the reverse of the run order ───── */
    {
        wf_reset();
        wf_fail_step = 3;
        workflow_t *wf = workflow_begin(wf_test_steps, WF_TEST_STEPS, NULL);
        if (wf == NULL) {
            log_message(LOG_ERROR, "Workflow test 3 FAIL: begin returned NULL\n");
        } else {
            /* Two completed steps to reverse. {-2,-1} and not {-1,-2} is
             * the whole point of this subtest. */
            const int expect[] = { 1, 2, 3, -2, -1 };
            int rv = workflow_run(wf);
            if (rv != 0 && wf->status == WF_STATUS_ROLLED_BACK &&
                wf_trace_is(expect, 5u)) {
                log_message(LOG_INFO,
                    "Workflow test 3 PASS: undo ran 2 then 1 (reverse order)\n");
                pass++;
            } else {
                wf_log_fail(3, rv, wf);
            }
            workflow_release(wf);
        }
    }

    /* ── Subtest 4: a failing undo escalates to FAILED, not silence ─ */
    {
        wf_reset();
        wf_fail_step = 3;
        wf_fail_undo = 1;
        workflow_t *wf = workflow_begin(wf_test_steps, WF_TEST_STEPS, NULL);
        if (wf == NULL) {
            log_message(LOG_ERROR, "Workflow test 4 FAIL: begin returned NULL\n");
        } else {
            /* The chain must still attempt every undo. Undo 1 reports a
             * failure, so the terminal status is FAILED, not ROLLED_BACK. */
            const int expect[] = { 1, 2, 3, -2, -1 };
            int rv = workflow_run(wf);
            if (rv != 0 && wf->status == WF_STATUS_FAILED &&
                wf_trace_is(expect, 5u)) {
                log_message(LOG_INFO,
                    "Workflow test 4 PASS: failed undo → WF_STATUS_FAILED\n");
                pass++;
            } else {
                wf_log_fail(4, rv, wf);
            }
            workflow_release(wf);
        }
    }

    /* ── Subtest 5: recovery reverses cleanly and frees the slot ──── */
    {
        wf_reset();
        const uint32_t base_active = workflow_active_count();
        workflow_t *wf = workflow_begin(wf_test_steps, WF_TEST_STEPS, NULL);
        if (wf == NULL) {
            log_message(LOG_ERROR, "Workflow test 5 FAIL: begin returned NULL\n");
        } else {
            /* Simulate an abort after two steps completed: the slot stays
             * RUNNING with done_count=2, exactly as it would if a fault
             * killed the owner between step 2 and step 3. */
            wf->done_count = 2u;
            wf->status     = WF_STATUS_RUNNING;

            const int expect[] = { -2, -1 };
            int rv = workflow_recover();
            /* Policy: a clean reversal returns the slot to the pool, so
             * the status is IDLE and the active count is back to base. */
            if (rv == 0 && wf_trace_is(expect, 2u) &&
                wf->status == WF_STATUS_IDLE &&
                workflow_active_count() == base_active) {
                log_message(LOG_INFO,
                    "Workflow test 5 PASS: recovery reversed 2 steps, slot freed\n");
                pass++;
            } else {
                log_message(LOG_ERROR,
                    "Workflow test 5 FAIL: rv=%d status=%d active=%u base=%u trace_len=%u\n",
                    rv, (int)wf->status,
                    (unsigned int)workflow_active_count(),
                    (unsigned int)base_active, (unsigned int)wf_trace_len);
            }
        }
    }

    /* ── Subtest 6: recovery KEEPS a slot it could not reverse ────── */
    {
        wf_reset();
        wf_fail_undo = 1;   /* step 1's undo reports a failure */
        const uint32_t base_active = workflow_active_count();
        workflow_t *wf = workflow_begin(wf_test_steps, WF_TEST_STEPS, NULL);
        if (wf == NULL) {
            log_message(LOG_ERROR, "Workflow test 6 FAIL: begin returned NULL\n");
        } else {
            wf->done_count = 2u;
            wf->status     = WF_STATUS_RUNNING;

            /* Both undos are still attempted — stopping at the first
             * failure would leave step 2's effect in place unrecorded. */
            const int expect[] = { -2, -1 };
            int rv = workflow_recover();
            /* Policy: an unreversible workflow keeps its slot as evidence,
             * so the count stays one above base and the status is FAILED. */
            if (rv != 0 && wf_trace_is(expect, 2u) &&
                wf->status == WF_STATUS_FAILED &&
                workflow_active_count() == base_active + 1u) {
                log_message(LOG_INFO,
                    "Workflow test 6 PASS: failed recovery kept slot as evidence\n");
                pass++;
            } else {
                log_message(LOG_ERROR,
                    "Workflow test 6 FAIL: rv=%d status=%d active=%u base=%u trace_len=%u\n",
                    rv, (int)wf->status,
                    (unsigned int)workflow_active_count(),
                    (unsigned int)base_active, (unsigned int)wf_trace_len);
            }
            /* Release explicitly so the table is clean for the boot path. */
            workflow_release(wf);
        }
    }

    log_message(LOG_INFO, "Workflow tests: %d/6 passed\n", pass);
}
#endif /* !LUGH_CAPTURE_BUILD */

/* The linker scripts cannot read include/memory.h, and they check that the
 * kernel ends below this address. */
#define AS_TEXT(value) #value
#define VALUE_AS_TEXT(macro) AS_TEXT(macro)
__asm__(".global mm_frame_pool_start\n"
        ".set mm_frame_pool_start, " VALUE_AS_TEXT(MM_FRAME_POOL_START) "\n");

/**
 * @brief Initialize the kernel and its subsystems
 * 
 * This function is called on system boot to initialize all
 * essential kernel components, including hardware detection,
 * security, memory, and messaging systems.
 * 
 * Complies with:
 * - SEI CERT STR30-C: Ensure pointers are not null before dereferencing
 * - JPL Rule 15: Validate parameters before use
 */
void kmain(void) {
    // For RISC-V, provide more early debug output
#ifdef __riscv
    early_debug_print("[RISC-V] kmain() starting\r\n");
    early_debug_print("[RISC-V] About to call log_message...\r\n");
#endif

    // Initialize essential kernel subsystems
    log_message(LOG_INFO, "%s v%s booting...\n", OS_NAME, OS_VERSION);
    
    // Initialize hardware detection and security features
    if (!hw_detect()) {
        log_message(LOG_ERROR, "Hardware detection failed, halting system\n");
        return;
    }
    
    // Initialize console for output
    console_init();
    
    // Initialize security subsystem first (needed for validations)
    security_init();
    
    // Initialize memory subsystem (Per NASA Power of Ten rule 3: all allocation at init time)
    memory_init();

    /* Install the storage backend before anything checkpoints. Every
     * checkpoint call in the update pipeline dispatches through
     * storage_backend(), and that returns NULL until this runs. */
    storage_init();

    frame_allocator_init(MM_FRAME_POOL_START, MM_FRAME_POOL_END);

    // Initialize x86 interrupt subsystem: GDT → IDT → FPU → paging → PIC → PIT → enable IRQs
#if defined(__i386__)
    gdt_init();        /* load our GDT; fixes the latent user-selector bug       */
    idt_init();        /* install 32 exception + 16 IRQ + syscall gates           */
    x86_fpu_init();    /* x87 and MMX on, SSE off                                 */
    x86_paging_init(); /* user code can reach only user memory from here on      */
    pic_remap();       /* remap PICs to 0x20-0x2F (out of exception vector space) */
    pit_init(100);     /* 100 Hz timer on IRQ0; registers pit_tick handler        */
    pic_unmask(0);     /* enable IRQ0 (PIT) in the PIC mask                       */
    __asm__ volatile("sti");  /* IF=1: CPU accepts interrupts                     */
    (void)spl0();      /* lower IPL to IPL_NONE: PIC delivers enabled IRQs        */
#endif

#if defined(__arm__)
    // ARM interrupt subsystem: VIC → SP804 timer → MMU enable → CPU IRQ unmask.
    // Mirrors the x86 pic_remap → pit_init → paging → sti sequence above.
    extern void vic_init(void);
    extern void arm_timer_init(void);
    vic_init();
    arm_timer_init();
    /* Phase 3 B3: enable MMU (identity-mapped, DACR=Manager, caches off).
     * Order matters — vic_init / arm_timer_init have already poked the
     * device registers, but those addresses are in the identity-mapped
     * device window so subsequent accesses keep working. Done BEFORE the
     * CPSR.I clear so the first IRQ to fire runs with MMU on, matching
     * the post-B3 steady state. */
    arm_mmu_init();
    /* ARMv5 has no `cpsie` (ARMv6+ only). Clear CPSR.I longhand. */
    __asm__ volatile(
        "mrs r0, cpsr\n\t"
        "bic r0, r0, #0x80\n\t"
        "msr cpsr_c, r0"
        : : : "r0", "memory");
    // Initialize ARM system call interface
    init_syscall_arm();
#elif defined(__riscv)
    // Initialize RISC-V system call interface
    init_syscall_riscv_c();
#else
    // Initialize x86 system call interface
    init_syscall();
#endif
    
    // Establish root-of-trust task before IPC: ipc_create_channel checks
    // current_task->cap_mask, so it must point to a real task by this point.
    task_init();

    // Initialise the domain transition matrix BEFORE init_ipc() so any
    // cross-domain check inside IPC has a populated matrix to consult.
    // Default state is identity (each domain reaches only itself) — explicit
    // edges must be added via domain_edge_set() before domain_edges_seal().
    domain_edges_init();

    // Initialize IPC subsystem (includes NNG init) and arm auditor ring
    init_ipc();
    auditor_init();

    /* Phase 4 F1: backfill the kernel_task TASK_CREATE event the
     * auditor missed because task_init runs before auditor_init.
     * Without this, the audit stream has no record for task_id=1
     * even though every other task references it as parent. */
    task_emit_kernel_create_event();

    /* Phase 4 F4: reverse any workflow left in a non-terminal status.
     * Must run after auditor_init so the reversal records reach the
     * telemetry stream, and before any subsystem starts a new workflow.
     *
     * On a cold boot this finds nothing: the workflow table is static
     * memory and starts zeroed. It catches a workflow abandoned later in
     * the same session, which is what an abort mid-pipeline produces.
     *
     * It does NOT become crash recovery by adding a persistent storage
     * backend. Nothing here saves the table, and workflow_t holds raw
     * `steps` and `ctx` pointers that mean nothing after a restart. See
     * the scope note in include/workflow.h for the three pieces that are
     * actually missing. */
    if (workflow_recover() != 0) {
        log_message(LOG_ERROR,
            "Workflow recovery could not reverse every workflow\n");
    }

    // Initialize scheduler
    rr_scheduler.init(NULL);

    /* Provenance rule: the energy model trains on telemetry, and the
     * self-tests emit records that look like real events. A capture build
     * (-DLUGH_CAPTURE_BUILD) therefore runs none of them.
     * See docs/superpowers/specs/2026-12-15-capture-build-design.md */
#ifndef LUGH_CAPTURE_BUILD
#if !defined(__riscv)       /* it has no task switch yet */
    task_checks = true;
#endif

    // Run NNG tests
    test_nng();
    test_energy_grid_alert();
    test_auditor();
    test_ipc_enforcement();
    test_task_caps();
    test_task_lifecycle();
    test_task_run();
    test_frame_allocator();
    test_message_queue();
    test_ring_buffer();
    test_domain_matrix();
    test_sha256();
    test_message_transport();
    test_message_limits();
    test_user_pointers();
    test_mmu_protection();
    test_fault_telemetry();
    test_transactional_storage();
    test_storage_backend();
    test_workflow();
    test_memory_map();
    test_sandbox_staging();
    test_nng_patterns();

    // Test the update system
    test_update_system();
#else
    log_message(LOG_INFO, "boot self-tests: disabled (capture build)\n");
#endif

    // All policy mutations are done — seal the domain matrix so a
    // compromised user task cannot widen cross-domain reachability.
    domain_edges_seal();
#ifndef LUGH_CAPTURE_BUILD
    test_domain_seal();
#endif

    // Initialize user mode subsystem
    log_message(LOG_INFO, "Initializing user mode subsystem\n");

    // Establish the user identity before any user-mode code runs.
    // Bounded-narrowing inheritance in create_task means user_init_task
    // cannot widen caps beyond CAP_IPC_SEND.
    user_init_task.task_id        = 0;
    user_init_task.priority       = 5;
    user_init_task.cap_mask       = CAP_IPC_SEND;
    user_init_task.domain         = 0;
    user_init_task.state          = TASK_READY;
    user_init_task.deadline       = 0;
    user_init_task.parent_task_id = TASK_PARENT_NONE; /* create_task overwrites it from current_task */
    if (create_task(&user_init_task) != 0) {
        log_message(LOG_ERROR, "Failed to create user_init_task\n");
    }
    
    // The following would normally be loaded by a dynamic loader or initrd
    // For now, we'll just hardcode a test address
    uint32_t user_eip = 0x400000; // Entry point from linker script
    uint32_t user_esp = 0x700000; // Stack position
    task_t* program = NULL;       // the user program until it ended
    
    // Check if we have a user program to load (would come from initrd or filesystem)
    // Using the symbols created by objcopy
    // Binary symbols created by ld (using -b binary)
#if defined(__i386__) || defined(__x86_64__)
    extern char _binary_build_x86_user_hello_bin_start[];
    extern char _binary_build_x86_user_hello_bin_end[];
    void* binary_start = (void*)_binary_build_x86_user_hello_bin_start;
    void* binary_end = (void*)_binary_build_x86_user_hello_bin_end;
#elif defined(__arm__)
    extern char _binary_build_arm_user_hello_bin_start[];
    extern char _binary_build_arm_user_hello_bin_end[];
    void* binary_start = (void*)_binary_build_arm_user_hello_bin_start;
    void* binary_end = (void*)_binary_build_arm_user_hello_bin_end;
#elif defined(__riscv)
    extern char _binary_build_riscv_user_hello_bin_start[];
    extern char _binary_build_riscv_user_hello_bin_end[];
    void* binary_start = (void*)_binary_build_riscv_user_hello_bin_start;
    void* binary_end = (void*)_binary_build_riscv_user_hello_bin_end;
#else
    #error "Unsupported architecture"
    void* binary_start = NULL;
    void* binary_end = NULL;
#endif
    
    if (binary_start != NULL && binary_end != NULL) {
        size_t size = (size_t)((uintptr_t)binary_end - (uintptr_t)binary_start);
        log_message(LOG_INFO, "Found user program: size=%u bytes\n", (unsigned int)size);
        
        // Load the user program
        if (load_user_program(binary_start, size, &user_eip, &user_esp) == 0) {
            log_message(LOG_INFO, "User program loaded: eip=0x%x, esp=0x%x\n", (unsigned int)user_eip, (unsigned int)user_esp);
            log_message(LOG_INFO, "User program loaded, switching to user mode\n");
            // The table-resident copy, which the scheduler and the IPC paths
            // see too. It gets its first turn from the main loop.
            program = task_find(user_init_task.task_id);
            if (user_start(program, user_eip, user_esp) != 0) {
                log_message(LOG_ERROR, "Failed to start the user program\n");
                program = NULL;
            }
        } else {
            log_message(LOG_ERROR, "Failed to load user program\n");
        }
    }
    
    log_message(LOG_INFO, "Entering kernel main loop\n");
    
    // The kernel task is one of the tasks: it does its own work, and then the
    // others get their turns. The CPU sleeps only if none of them is ready.
    while (1) {
        process_events();
        if (program != NULL && program->state == (uint64_t)TASK_TERMINATED) {
            log_message(LOG_INFO, "User task %u ended, the kernel continues\n",
                        program->task_id);
            program = NULL;
        }
        if (!task_yield()) cpu_idle();
    }
}