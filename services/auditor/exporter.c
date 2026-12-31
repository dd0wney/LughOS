#include "lugh.h"
#include "auditor.h"
#include "hardware.h"
#include "serial.h"
#include "interrupt.h"

#define DRAIN_BATCH 32u
#define HEARTBEAT_TICKS 100u     /* one second */

ipc_ring_t       ipc_ring;
volatile uint8_t auditor_enabled = 0;

static uint64_t tick_count       = 0;
static uint64_t last_heartbeat   = 0;

/* ── Payload fingerprint: 4× FNV-1a-32 with distinct seeds ──────── */

static void payload_fingerprint(const char *payload, uint8_t out[16]) {
    static const uint32_t seeds[4] = {
        2166136261UL, 0xD3F81F4AUL, 0xA9035421UL, 0x5FA31B02UL
    };
    uint32_t i, j;
    for (i = 0; i < 4u; i++) {
        uint32_t h = seeds[i];
        for (j = 0; j < MAX_MSG_SIZE && payload[j] != '\0'; j++) {
            h ^= (uint8_t)payload[j];
            h *= 16777619UL;
        }
        out[i * 4u + 0u] = (uint8_t)(h);
        out[i * 4u + 1u] = (uint8_t)(h >> 8);
        out[i * 4u + 2u] = (uint8_t)(h >> 16);
        out[i * 4u + 3u] = (uint8_t)(h >> 24);
    }
}

/* ── Shared record header init ───────────────────────────────────── */

static void init_record(auditor_record_t *rec, uint16_t type) {
    rec->magic       = AUDITOR_MAGIC;
    rec->version     = AUDITOR_TELEMETRY_VERSION;
    rec->record_type = type;
    rec->jiffies     = hw_get_jiffies();
}

static void init_overflow_record(auditor_record_t *rec, uint8_t source, uint32_t lost) {
    init_record(rec, AUDITOR_REC_OVERFLOW);
    rec->priority   = 0;
    rec->src_domain = 0;
    rec->protocol   = source;
    rec->channel_id = 0;
    rec->operation  = lost;
    rec->checksum   = 0;
    uint32_t i;
    for (i = 0; i < 16u; i++) rec->payload_hash[i] = 0;
}

/* ── Telemetry sink ────────────────────────────────────────────────
 * Records go to a serial port of their own, separate from the log. Capture them
 * from QEMU with a second -serial argument:
 *   x86:  -serial mon:stdio -serial file:/tmp/lugh_ipc.bin
 *   ARM:  -serial file:/tmp/lugh-arm.log -serial file:/tmp/lugh_ipc.bin
 *
 * If the port is not ready, whole records are lost, and an OVERFLOW record says
 * how many. A reader takes records of a fixed size, so a cut record would damage
 * all that follow. The kernel thus keeps what the port did not take yet, and
 * sends it before anything else.
 *
 * It keeps two records, an OVERFLOW and the record after it. With room for only
 * one, a port that sticks again and again would send OVERFLOW records and nothing
 * else, because each of them would cause the loss of the next record. */

static auditor_record_t pending[2];
static uint32_t         pending_size;   /* its last bytes, which are still to send */
static uint32_t         lost_records;   /* since the last OVERFLOW record */

/* Returns true if nothing is left, so that the next record is safe. */
static bool send_pending(void) {
    const uint8_t *end = (const uint8_t *)pending + sizeof(pending);
    while (pending_size > 0u) {
        if (!serial_put(SERIAL_AUDIT, *(end - pending_size))) return false;
        pending_size--;
    }
    return true;
}

static void tlm_write(const auditor_record_t *rec) {
    if (!send_pending()) {
        lost_records++;
        return;
    }
    pending[1] = *rec;
    pending_size = sizeof(pending[1]);
    if (lost_records > 0u) {
        init_overflow_record(&pending[0], AUDITOR_LOST_AT_PORT, lost_records);
        lost_records = 0u;
        pending_size = sizeof(pending);
    }
    (void)send_pending();       /* what the port does not take now goes out later */
}

/* ── Record emission ─────────────────────────────────────────────── */

/* msg._padding1 was stamped in ipc_send with [channel_id:8][domain:8][protocol:8][0:8].
 * Unpack it here so MSG records carry source identity without resizing message_t. */
static void emit_msg_record(const message_t *msg) {
    auditor_record_t rec;
    init_record(&rec, AUDITOR_REC_MSG);
    rec.priority    = (uint8_t)msg->priority;
    rec.channel_id  = (uint8_t)( msg->_padding1        & 0xFFu);
    rec.src_domain  = (uint8_t)((msg->_padding1 >>  8) & 0xFFu);
    rec.protocol    = (uint8_t)((msg->_padding1 >> 16) & 0xFFu);
    rec.operation   = msg->operation;
    rec.checksum    = msg->checksum;
    payload_fingerprint(msg->payload, rec.payload_hash);
    tlm_write(&rec);
}

static void emit_overflow_record(uint32_t dropped) {
    auditor_record_t rec;
    init_overflow_record(&rec, AUDITOR_LOST_IN_RING, dropped);
    tlm_write(&rec);
}

/* Not an OVERFLOW, which reports a full ring or txn log: an index out of range
 * means that something wrote over the kernel's memory. The unread messages are
 * lost. */
static void emit_ring_damaged_record(const ipc_ring_t *ring) {
    auditor_record_t rec;
    const uint32_t tail = ring->tail;
    init_record(&rec, AUDITOR_REC_RING_DAMAGED);
    rec.priority   = 0;
    rec.src_domain = 0;
    rec.protocol   = 0;
    rec.channel_id = 0;
    rec.operation  = ring->damage_drops;
    rec.checksum   = ring->head;
    uint32_t i;
    for (i = 0; i < 16u; i++)
        rec.payload_hash[i] = (i < 4u) ? (uint8_t)(tail >> (8u * i)) : 0u;
    tlm_write(&rec);
}

static void emit_heartbeat_record(void) {
    auditor_record_t rec;
    init_record(&rec, AUDITOR_REC_HEARTBEAT);
    rec.priority   = 0;
    rec.src_domain = 0;
    rec.protocol   = 0;
    rec.channel_id = 0;
    rec.operation  = 0;
    rec.checksum   = 0;
    uint32_t i;
    for (i = 0; i < 16u; i++) rec.payload_hash[i] = 0;
    tlm_write(&rec);
}

/* ── Structural event emission (sync — no ring) ──────────────────── */

/* CHAN_CREATE packs identity + policy into the existing 44-byte layout.
 * Field reuse mapping (mirrors auditor.h comment):
 *   priority      = 0
 *   src_domain    = low 8 bits of domain  (for fast filtering)
 *   protocol      = NNG protocol id
 *   channel_id    = channel table index
 *   operation     = cap_mask  (which CAP_* bits the channel holds)
 *   checksum      = owner_task_id  (root-of-trust binding)
 *   payload_hash  = [domain:32][security_level:32][zeros:64]
 *                   (full 32-bit domain lets us handle >255 domains later
 *                    without another version bump.)
 */
static void emit_chan_create_record(uint32_t channel_id,
                                    uint32_t owner_task_id,
                                    uint32_t cap_mask,
                                    uint32_t domain,
                                    uint32_t security_level,
                                    uint32_t protocol) {
    auditor_record_t rec;
    init_record(&rec, AUDITOR_REC_CHAN_CREATE);
    rec.priority   = 0;
    rec.src_domain = (uint8_t)(domain & 0xFFu);
    rec.protocol   = (uint8_t)(protocol & 0xFFu);
    rec.channel_id = (uint8_t)(channel_id & 0xFFu);
    rec.operation  = cap_mask;
    rec.checksum   = owner_task_id;

    uint32_t vals[4];
    vals[0] = domain;
    vals[1] = security_level;
    vals[2] = 0u;
    vals[3] = 0u;
    uint32_t i;
    for (i = 0; i < 4u; i++) {
        rec.payload_hash[i * 4u + 0u] = (uint8_t)(vals[i]);
        rec.payload_hash[i * 4u + 1u] = (uint8_t)(vals[i] >> 8);
        rec.payload_hash[i * 4u + 2u] = (uint8_t)(vals[i] >> 16);
        rec.payload_hash[i * 4u + 3u] = (uint8_t)(vals[i] >> 24);
    }
    tlm_write(&rec);
}

void auditor_chan_create(uint32_t channel_id,
                         uint32_t owner_task_id,
                         uint32_t cap_mask,
                         uint32_t domain,
                         uint32_t security_level,
                         uint32_t protocol) {
    if (!auditor_enabled)
        return;
    emit_chan_create_record(channel_id, owner_task_id, cap_mask,
                            domain, security_level, protocol);
}

/* CHAN_CONNECT: success-branch edge event. Packing (mirrors auditor.h):
 *   operation     = dst_channel_id  (full uint32 so future MAX_IPC_CHANNELS
 *                                    growth past 256 doesn't lose the dst)
 *   checksum      = dst_domain      (full uint32)
 *   payload_hash  = [src_cap_mask:32][dst_cap_mask:32][zeros:64]
 */
static void emit_chan_connect_record(uint32_t src_channel_id,
                                     uint32_t src_domain,
                                     uint32_t src_cap_mask,
                                     uint32_t src_protocol,
                                     uint32_t dst_channel_id,
                                     uint32_t dst_domain,
                                     uint32_t dst_cap_mask) {
    auditor_record_t rec;
    init_record(&rec, AUDITOR_REC_CHAN_CONNECT);
    rec.priority   = 0;
    rec.src_domain = (uint8_t)(src_domain & 0xFFu);
    rec.protocol   = (uint8_t)(src_protocol & 0xFFu);
    rec.channel_id = (uint8_t)(src_channel_id & 0xFFu);
    rec.operation  = dst_channel_id;
    rec.checksum   = dst_domain;

    uint32_t vals[4];
    vals[0] = src_cap_mask;
    vals[1] = dst_cap_mask;
    vals[2] = 0u;
    vals[3] = 0u;
    uint32_t i;
    for (i = 0; i < 4u; i++) {
        rec.payload_hash[i * 4u + 0u] = (uint8_t)(vals[i]);
        rec.payload_hash[i * 4u + 1u] = (uint8_t)(vals[i] >> 8);
        rec.payload_hash[i * 4u + 2u] = (uint8_t)(vals[i] >> 16);
        rec.payload_hash[i * 4u + 3u] = (uint8_t)(vals[i] >> 24);
    }
    tlm_write(&rec);
}

void auditor_chan_connect(uint32_t src_channel_id,
                          uint32_t src_domain,
                          uint32_t src_cap_mask,
                          uint32_t src_protocol,
                          uint32_t dst_channel_id,
                          uint32_t dst_domain,
                          uint32_t dst_cap_mask) {
    if (!auditor_enabled)
        return;
    emit_chan_connect_record(src_channel_id, src_domain, src_cap_mask,
                             src_protocol, dst_channel_id, dst_domain,
                             dst_cap_mask);
}

/* DOMAIN_EDGE: policy mutation event. The full uint32 src/dst are stored
 * in operation/checksum (current MAX_DOMAINS=8 fits in 8 bits, but this
 * leaves room to grow without another version bump). */
static void emit_domain_edge_record(uint32_t src_domain,
                                    uint32_t dst_domain,
                                    uint32_t added) {
    auditor_record_t rec;
    init_record(&rec, AUDITOR_REC_DOMAIN_EDGE);
    rec.priority   = 0;
    rec.src_domain = (uint8_t)(src_domain & 0xFFu);
    rec.protocol   = 0;
    rec.channel_id = (uint8_t)(dst_domain & 0xFFu);
    rec.operation  = src_domain;
    rec.checksum   = dst_domain;

    uint32_t vals[4];
    vals[0] = added;
    vals[1] = 0u;
    vals[2] = 0u;
    vals[3] = 0u;
    uint32_t i;
    for (i = 0; i < 4u; i++) {
        rec.payload_hash[i * 4u + 0u] = (uint8_t)(vals[i]);
        rec.payload_hash[i * 4u + 1u] = (uint8_t)(vals[i] >> 8);
        rec.payload_hash[i * 4u + 2u] = (uint8_t)(vals[i] >> 16);
        rec.payload_hash[i * 4u + 3u] = (uint8_t)(vals[i] >> 24);
    }
    tlm_write(&rec);
}

void auditor_domain_edge(uint32_t src_domain,
                         uint32_t dst_domain,
                         uint32_t added) {
    if (!auditor_enabled)
        return;
    emit_domain_edge_record(src_domain, dst_domain, added);
}

/* TASK_CREATE: lineage event. Field reuse mirrors auditor.h:
 *   priority      = task.priority (clamped to uint8)
 *   src_domain    = low 8 bits of task.domain
 *   protocol      = 0   (tasks have no protocol)
 *   channel_id    = 0
 *   operation     = task.task_id      (full uint32)
 *   checksum      = task.parent_task_id (TASK_PARENT_NONE for kernel root)
 *   payload_hash  = [cap_mask:32][domain:32][stack_top:32][zeros:32]
 *
 * Together with TASK_EXIT (type=7) this gives the energy model enough
 * to reconstruct task lifetimes and the lineage tree without polling
 * the kernel task table. */
static void emit_task_create_record(uint32_t task_id,
                                    uint32_t parent_task_id,
                                    uint32_t cap_mask,
                                    uint32_t domain,
                                    int      priority,
                                    uint32_t kernel_stack_top) {
    auditor_record_t rec;
    init_record(&rec, AUDITOR_REC_TASK_CREATE);
    /* Priority is signed in task_t but always small and non-negative
     * by convention (0=highest, 10=lowest). Clamp defensively so a
     * future regression that lets a negative slip through doesn't
     * silently become 0xFF on the wire. */
    int p = priority;
    if (p < 0) p = 0;
    if (p > 255) p = 255;
    rec.priority   = (uint8_t)p;
    rec.src_domain = (uint8_t)(domain & 0xFFu);
    rec.protocol   = 0;
    rec.channel_id = 0;
    rec.operation  = task_id;
    rec.checksum   = parent_task_id;

    uint32_t vals[4];
    vals[0] = cap_mask;
    vals[1] = domain;
    vals[2] = kernel_stack_top;
    vals[3] = 0u;
    uint32_t i;
    for (i = 0; i < 4u; i++) {
        rec.payload_hash[i * 4u + 0u] = (uint8_t)(vals[i]);
        rec.payload_hash[i * 4u + 1u] = (uint8_t)(vals[i] >> 8);
        rec.payload_hash[i * 4u + 2u] = (uint8_t)(vals[i] >> 16);
        rec.payload_hash[i * 4u + 3u] = (uint8_t)(vals[i] >> 24);
    }
    tlm_write(&rec);
}

void auditor_task_create(uint32_t task_id,
                         uint32_t parent_task_id,
                         uint32_t cap_mask,
                         uint32_t domain,
                         int      priority,
                         uint32_t kernel_stack_top) {
    if (!auditor_enabled)
        return;
    emit_task_create_record(task_id, parent_task_id, cap_mask, domain,
                            priority, kernel_stack_top);
}

/* TASK_EXIT: lifecycle terminus event. Field reuse:
 *   priority/src_domain/protocol/channel_id = 0
 *   operation     = task_id  (full uint32)
 *   checksum      = (uint32_t)exit_code  (signed int reinterpreted)
 *   payload_hash  = zeros
 *
 * Emitted synchronously from SYS_EXIT BEFORE the TASK_TERMINATED
 * state transition, so the caller's task_id is unambiguously the
 * exiting task — not a recycled slot. */
static void emit_task_exit_record(uint32_t task_id, int exit_code) {
    auditor_record_t rec;
    init_record(&rec, AUDITOR_REC_TASK_EXIT);
    rec.priority   = 0;
    rec.src_domain = 0;
    rec.protocol   = 0;
    rec.channel_id = 0;
    rec.operation  = task_id;
    rec.checksum   = (uint32_t)exit_code;
    uint32_t i;
    for (i = 0; i < 16u; i++) rec.payload_hash[i] = 0;
    tlm_write(&rec);
}

/* FAULT: synchronous panic-path event. Reads current_task directly
 * (extern task_t* current_task declared in lugh.h) — the abort handler
 * does not pass task context explicitly.
 *
 * Wire packing (mirrors auditor.h FAULT comment):
 *   protocol      = fault_type  (AUDITOR_FAULT_PABORT/DABORT_READ/DABORT_WRITE)
 *   operation     = fault_pc
 *   checksum      = dfar        (0 for prefetch aborts)
 *   payload_hash  = [dfsr:32][spsr:32][task_id:32][zeros:32]
 */
static void emit_fault_record(uint32_t fault_pc,
                               uint32_t dfar,
                               uint32_t dfsr,
                               uint32_t spsr,
                               uint8_t  fault_type) {
    auditor_record_t rec;
    init_record(&rec, AUDITOR_REC_FAULT);
    rec.priority   = 0;
    rec.src_domain = (current_task != NULL)
                     ? (uint8_t)(current_task->domain & 0xFFu)
                     : 0u;
    rec.protocol   = fault_type;
    rec.channel_id = 0;
    rec.operation  = fault_pc;
    rec.checksum   = dfar;

    uint32_t vals[4];
    vals[0] = dfsr;
    vals[1] = spsr;
    vals[2] = (current_task != NULL) ? current_task->task_id : 0u;
    vals[3] = 0u;
    uint32_t i;
    for (i = 0; i < 4u; i++) {
        rec.payload_hash[i * 4u + 0u] = (uint8_t)(vals[i]);
        rec.payload_hash[i * 4u + 1u] = (uint8_t)(vals[i] >> 8);
        rec.payload_hash[i * 4u + 2u] = (uint8_t)(vals[i] >> 16);
        rec.payload_hash[i * 4u + 3u] = (uint8_t)(vals[i] >> 24);
    }
    tlm_write(&rec);
}

void auditor_fault(uint32_t fault_pc,
                   uint32_t dfar,
                   uint32_t dfsr,
                   uint32_t spsr,
                   uint8_t  fault_type) {
    if (!auditor_enabled)
        return;
    emit_fault_record(fault_pc, dfar, dfsr, spsr, fault_type);
}

void auditor_task_exit(uint32_t task_id, int exit_code) {
    if (!auditor_enabled)
        return;
    emit_task_exit_record(task_id, exit_code);
}

/* ── DENY record emission ────────────────────────────────────────── */

void auditor_deny(const auditor_deny_info_t *info) {
    if (!auditor_enabled || !info)
        return;

    auditor_record_t rec;
    init_record(&rec, AUDITOR_REC_DENY);

    rec.priority   = info->priority;
    rec.src_domain = info->src_domain;
    rec.protocol   = info->protocol;
    rec.channel_id = info->src_channel;
    rec.operation  = info->operation;

    /* Pack deny context into checksum field:
     * [reason:8][dst_domain:8][dst_channel:8][reserved:8] */
    rec.checksum = ((uint32_t)info->reason)
                 | ((uint32_t)info->dst_domain   << 8)
                 | ((uint32_t)info->dst_channel  << 16);

    /* payload_hash carries capability diagnostics + lineage (J5/J6):
     * [0..3]   granted_caps
     * [4..7]   required_caps
     * [8..11]  dst_channel as full uint32 (0xFFFFFFFF = none)
     * [12..14] parent_task_id (24-bit; 0xFFFFFF = TASK_PARENT_NONE)
     * [15]     [depth:4][sibling_count:4]   (J6; populated by emit sites)
     *
     * MAX_TASKS=1024 << 2^24 so 24 bits is comfortably future-proof
     * for parent_task_id. The all-ones sentinel 0xFFFFFF compresses
     * TASK_PARENT_NONE (which is 0xFFFFFFFF) — the decoder lifts it
     * back to the full sentinel for display. */
    uint32_t i;
    uint32_t vals[3];
    vals[0] = info->granted_caps;
    vals[1] = info->required_caps;
    vals[2] = (info->dst_channel == 0xFFu) ? 0xFFFFFFFFu
                                            : (uint32_t)info->dst_channel;
    for (i = 0; i < 3u; i++) {
        rec.payload_hash[i * 4u + 0u] = (uint8_t)(vals[i]);
        rec.payload_hash[i * 4u + 1u] = (uint8_t)(vals[i] >> 8);
        rec.payload_hash[i * 4u + 2u] = (uint8_t)(vals[i] >> 16);
        rec.payload_hash[i * 4u + 3u] = (uint8_t)(vals[i] >> 24);
    }
    /* Compress parent_task_id into 24 bits. TASK_PARENT_NONE (0xFFFFFFFF)
     * lands as 0xFFFFFF — still all-ones in the truncated domain. */
    uint32_t parent24 = info->parent_task_id & 0x00FFFFFFu;
    rec.payload_hash[12] = (uint8_t)(parent24);
    rec.payload_hash[13] = (uint8_t)(parent24 >> 8);
    rec.payload_hash[14] = (uint8_t)(parent24 >> 16);
    /* J6 nibbles: [depth:4][sibling_count:4]. Saturating-capped at 15
     * by emit-site invariant; we don't re-clamp here. */
    uint8_t depth  = info->lineage_depth & 0x0Fu;
    uint8_t sibs   = info->sibling_count & 0x0Fu;
    rec.payload_hash[15] = (uint8_t)((depth << 4) | sibs);
    tlm_write(&rec);
}

/* ── Service entry points ────────────────────────────────────────── */

void auditor_init(void) {
    ring_init(&ipc_ring);
    serial_init(SERIAL_AUDIT);
    auditor_enabled = 1;
    log_message(LOG_INFO,
        "Auditor: armed (ring capacity=%u, record_size=%u)\n",
        IPC_RING_CAPACITY,
        (unsigned int)sizeof(auditor_record_t));
}

/* Phase 4 F4: workflow step boundary. Same field-reuse shape as
 * emit_fault_record — four 32-bit values packed little-endian into
 * payload_hash with a bounded loop. */
static void emit_workflow_record(uint64_t workflow_id,
                                 uint32_t owner_task_id,
                                 uint32_t step_index,
                                 uint32_t status,
                                 uint32_t done_count,
                                 int      step_rv,
                                 uint8_t  event) {
    auditor_record_t rec;
    init_record(&rec, AUDITOR_REC_WORKFLOW);
    rec.priority   = 0;
    rec.src_domain = (current_task != NULL)
                     ? (uint8_t)(current_task->domain & 0xFFu)
                     : 0u;
    rec.protocol   = event;
    /* step_index is bounded by WORKFLOW_MAX_STEPS (8), so the truncation
     * to the 8-bit channel_id field cannot lose information. */
    rec.channel_id = (uint8_t)(step_index & 0xFFu);
    rec.operation  = (uint32_t)(workflow_id & 0xFFFFFFFFull);
    rec.checksum   = (uint32_t)((workflow_id >> 32) & 0xFFFFFFFFull);

    uint32_t vals[4];
    vals[0] = owner_task_id;
    vals[1] = status;
    vals[2] = done_count;
    vals[3] = (uint32_t)step_rv;
    uint32_t i;
    for (i = 0; i < 4u; i++) {
        rec.payload_hash[i * 4u + 0u] = (uint8_t)(vals[i]);
        rec.payload_hash[i * 4u + 1u] = (uint8_t)(vals[i] >> 8);
        rec.payload_hash[i * 4u + 2u] = (uint8_t)(vals[i] >> 16);
        rec.payload_hash[i * 4u + 3u] = (uint8_t)(vals[i] >> 24);
    }
    tlm_write(&rec);
}

void auditor_workflow(uint64_t workflow_id,
                      uint32_t owner_task_id,
                      uint32_t step_index,
                      uint32_t status,
                      uint32_t done_count,
                      int      step_rv,
                      uint8_t  event) {
    if (!auditor_enabled)
        return;
    emit_workflow_record(workflow_id, owner_task_id, step_index,
                         status, done_count, step_rv, event);
}

void auditor_tick(void) {
    if (!auditor_enabled)
        return;

    /* Keep this number while the port has older data to send: in a lost record,
     * all these messages would count as one. Also keep it if records were lost
     * and messages wait. The report of the lost records then goes out with a
     * message, and not with one more report. */
    if (ipc_ring.overflow > 0 && send_pending() &&
        (lost_records == 0u || ring_len(&ipc_ring) == 0u)) {
        emit_overflow_record(ipc_ring.overflow);
        ipc_ring.overflow = 0;
    }
    if (ring_damaged(&ipc_ring)) {
        /* Report first: the reset destroys the evidence. Without the reset the
         * ring refuses every message from now on. */
        const uint32_t overflow = ipc_ring.overflow;    /* can still wait, see above */
        emit_ring_damaged_record(&ipc_ring);
        ring_init(&ipc_ring);
        ipc_ring.overflow = overflow;
    }

    message_t msg;
    uint32_t drained = 0;
    while (drained < DRAIN_BATCH && ring_pop(&ipc_ring, &msg)) {
        emit_msg_record(&msg);
        drained++;
    }

    tick_count++;
    /* By the clock, because the main loop runs more or less often than once for
     * each tick when other tasks are ready. */
    const uint64_t now = hw_get_jiffies();
    if (now - last_heartbeat >= HEARTBEAT_TICKS) {
        emit_heartbeat_record();
        last_heartbeat = now;
    }
}
