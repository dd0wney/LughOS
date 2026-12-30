#include "lugh.h"
#include "nngcompat.h"
#include "security.h"
#include "crypto.h"
#include "auditor.h"
#include "capabilities.h"
#include "domain_graph.h"

#define MAX_IPC_CHANNELS 16

typedef struct {
    int id;
    bool in_use;
    nng_socket_t socket;
    uint32_t security_level;
    uint32_t domain;
    uint32_t cap_mask;       /* CAP_* bitmask set at create time, immutable */
    uint32_t owner_task_id;  /* task that created this channel (root of trust) */
} ipc_channel_t;

static ipc_channel_t channels[MAX_IPC_CHANNELS];

/* ── J6: bounded lineage helpers ────────────────────────────────── */

/* Saturating 4-bit cap — both depth and sibling_count must fit in a
 * nibble (see auditor.h DENY field mapping). 15 = "≥15"; the energy model
 * treats the cap as an upper bound, not an exact count. */
#define LINEAGE_NIBBLE_MAX 15u

/* Walk parent_task_id chain up from t, returning the number of hops to
 * the root. Hard-bounded by MAX_TASKS (so we can't loop on a corrupted
 * chain) AND by LINEAGE_NIBBLE_MAX (so we stop the moment we can't
 * encode more — no point spending more cycles).
 *
 * t == NULL → 0 (no caller). t at root (parent = TASK_PARENT_NONE) → 0. */
static uint8_t lineage_depth_of(const task_t *t) {
    if (t == NULL) return 0u;
    uint32_t depth = 0u;
    uint32_t pid   = t->parent_task_id;
    uint32_t guard;
    for (guard = 0u; guard < (uint32_t)MAX_TASKS; guard++) {
        if (pid == TASK_PARENT_NONE) return (uint8_t)depth;
        depth++;
        if (depth >= LINEAGE_NIBBLE_MAX) return (uint8_t)LINEAGE_NIBBLE_MAX;
        task_t *parent = task_find(pid);
        if (parent == NULL) {
            /* Chain points at a recycled / vanished slot — treat as
             * "depth reached" rather than escalate. The energy model sees
             * a truncated chain via depth=hops-so-far. */
            return (uint8_t)depth;
        }
        pid = parent->parent_task_id;
    }
    /* MAX_TASKS-deep cycle without hitting root — shouldn't happen,
     * but be defensive: return the cap. */
    return (uint8_t)LINEAGE_NIBBLE_MAX;
}

/* Count tasks in the kernel table that share t's parent_task_id,
 * EXCLUDING t itself. Bounded by table size and the nibble cap. */
static uint8_t sibling_count_of(const task_t *t) {
    if (t == NULL) return 0u;
    uint32_t target_parent = t->parent_task_id;
    uint32_t count         = 0u;
    task_t  *table         = task_table();
    int      n             = task_table_count();
    for (int i = 0; i < n; i++) {
        if (&table[i] == t) continue;
        /* TERMINATED tasks are "siblings that used to exist" — keep
         * counting them because they are part of the lineage shape
         * the energy model sees. Skipping them would make depth/siblings
         * jitter as the table churned. */
        if (table[i].parent_task_id == target_parent) {
            count++;
            if (count >= LINEAGE_NIBBLE_MAX) return (uint8_t)LINEAGE_NIBBLE_MAX;
        }
    }
    return (uint8_t)count;
}

/* ── Internal: fill deny info and emit via auditor ──────────────── */

/* Create-time denial (no channel exists yet): src_channel/dst_channel
 * are 0xFF, operation is 0, src_domain comes from the calling task.
 * Kept separate from emit_deny() because that one indexes channels[]. */
static void emit_create_deny(uint32_t requested_caps, uint32_t target_domain,
                             uint8_t reason, int protocol) {
    if (!auditor_enabled || current_task == NULL)
        return;
    auditor_deny_info_t d;
    d.src_domain     = (uint8_t)(current_task->domain & 0xFFu);
    d.dst_domain     = (uint8_t)(target_domain & 0xFFu);
    d.src_channel    = 0xFFu;
    d.dst_channel    = 0xFFu;
    d.protocol       = (uint8_t)((uint32_t)protocol & 0xFFu);
    d.reason         = reason;
    d.priority       = 0;
    d._pad           = 0;
    d.operation      = 0u;
    d.granted_caps   = current_task->cap_mask;
    d.required_caps  = requested_caps;
    /* J5/J6: caller's lineage at deny time. */
    d.parent_task_id = current_task->parent_task_id;
    d.lineage_depth  = lineage_depth_of(current_task);
    d.sibling_count  = sibling_count_of(current_task);
    d._pad2[0]       = 0u;
    d._pad2[1]       = 0u;
    auditor_deny(&d);
}

static void emit_deny(int src_id, int dst_id,
                      uint32_t op, uint8_t reason, uint8_t priority) {
    if (!auditor_enabled)
        return;
    auditor_deny_info_t d;
    /* The task pays for the place of a message, so a limit names its domain. */
    d.src_domain    = (reason == DENY_LIMIT && current_task != NULL)
                         ? (uint8_t)(current_task->domain & 0xFFu)
                         : (uint8_t)(channels[src_id].domain & 0xFFu);
    d.dst_domain    = (dst_id >= 0 && dst_id < MAX_IPC_CHANNELS)
                         ? (uint8_t)(channels[dst_id].domain & 0xFFu)
                         : 0xFFu;
    d.src_channel   = (uint8_t)((uint32_t)src_id & 0xFFu);
    d.dst_channel   = (dst_id >= 0 && dst_id < MAX_IPC_CHANNELS)
                         ? (uint8_t)((uint32_t)dst_id & 0xFFu)
                         : 0xFFu;
    d.protocol      = (uint8_t)((uint32_t)channels[src_id].socket.protocol & 0xFFu);
    d.reason        = reason;
    d.priority      = priority;
    d._pad          = 0;
    d.operation     = op;
    d.granted_caps  = channels[src_id].cap_mask;
    d.required_caps = required_caps_for_op(op);
    /* J5/J6: caller's lineage at deny time. current_task may be NULL
     * during pre-task_init self-tests; surface TASK_PARENT_NONE +
     * depth/sibling 0 in that case so the energy model can distinguish
     * "no caller" from a real kernel-rooted task. */
    if (current_task != NULL) {
        d.parent_task_id = current_task->parent_task_id;
        d.lineage_depth  = lineage_depth_of(current_task);
        d.sibling_count  = sibling_count_of(current_task);
    } else {
        d.parent_task_id = TASK_PARENT_NONE;
        d.lineage_depth  = 0u;
        d.sibling_count  = 0u;
    }
    d._pad2[0]       = 0u;
    d._pad2[1]       = 0u;
    auditor_deny(&d);
}

/* ── Public API ──────────────────────────────────────────────────── */

int init_ipc(void) {
    log_message(LOG_INFO, "Initializing IPC subsystem\n");
    nng_init();
    for (int i = 0; i < MAX_IPC_CHANNELS; i++) {
        channels[i].id             = i;
        channels[i].in_use         = false;
        channels[i].security_level = 0;
        channels[i].domain         = 0;
        channels[i].cap_mask       = 0;
        channels[i].owner_task_id  = 0;
    }
    log_message(LOG_INFO,
        "IPC enforcement: cap_mask gates active, domain isolation active\n");
    return 0;
}

int ipc_create_channel(uint32_t security_level, uint32_t domain,
                       uint32_t cap_mask, int protocol) {
    /* Capability escalation gate: the caller cannot mint a channel with
     * caps it does not itself hold. This is the choke point that makes
     * task-bound caps load-bearing — without it, any task could ipc_send
     * privileged ops by simply creating a CAP_ALL channel. */
    if (current_task == NULL) {
        log_message(LOG_ERROR,
            "ipc_create_channel: task_init not called\n");
        return -3;
    }
    if ((current_task->cap_mask & cap_mask) != cap_mask) {
        log_message(LOG_ERROR,
            "ipc_create_channel: escalation denied "
            "(task=%u caps=0x%X requested=0x%X)\n",
            current_task->task_id, current_task->cap_mask, cap_mask);
        emit_create_deny(cap_mask, domain, DENY_CAP_ESCALATION, protocol);
        return -4;
    }
    /* Cross-domain channel creation: require either an explicit edge in
     * the domain transition matrix, or CAP_CROSS_DOMAIN as a bypass
     * override for kernel-trusted tasks. The matrix is the normal path;
     * CAP_CROSS_DOMAIN is the escape hatch for the root-of-trust task. */
    if (domain != current_task->domain &&
        !domain_edge_allowed(current_task->domain, domain) &&
        !(current_task->cap_mask & CAP_CROSS_DOMAIN)) {
        log_message(LOG_ERROR,
            "ipc_create_channel: cross-domain denied (task_dom=%u, ch_dom=%u, no edge, no CAP_CROSS_DOMAIN)\n",
            current_task->domain, domain);
        emit_create_deny(cap_mask, domain, DENY_DOMAIN_CREATE, protocol);
        return -5;
    }

    int channel_id = -1;
    for (int i = 0; i < MAX_IPC_CHANNELS; i++) {
        if (!channels[i].in_use) { channel_id = i; break; }
    }
    if (channel_id < 0) {
        log_message(LOG_ERROR, "Failed to create IPC channel: no free slots\n");
        return -1;
    }
    int rv = nng_socket_create(&channels[channel_id].socket, protocol, domain);
    if (rv != NNG_OK) {
        log_message(LOG_ERROR, "Failed to create NNG socket: %d\n", rv);
        return -2;
    }
    channels[channel_id].in_use         = true;
    channels[channel_id].security_level = security_level;
    channels[channel_id].domain         = domain;
    channels[channel_id].cap_mask       = cap_mask;
    channels[channel_id].owner_task_id  = current_task->task_id;

    /* Structural event: channel exists from here on. Emit before the
     * log line so a replay sees CHAN_CREATE strictly before any
     * subsequent MSG/DENY records that reference this channel_id. */
    auditor_chan_create((uint32_t)channel_id,
                        current_task->task_id,
                        cap_mask,
                        domain,
                        security_level,
                        (uint32_t)channels[channel_id].socket.protocol);

    log_message(LOG_INFO,
        "Created IPC channel %d (domain: %u, caps: 0x%X, owner_task=%u)\n",
        channel_id, domain, cap_mask, current_task->task_id);
    return channel_id;
}

int ipc_close_channel(int channel_id) {
    if (channel_id < 0 || channel_id >= MAX_IPC_CHANNELS) {
        log_message(LOG_ERROR, "Invalid channel ID: %d\n", channel_id);
        return -1;
    }
    if (!channels[channel_id].in_use) {
        log_message(LOG_WARNING, "Channel %d already closed\n", channel_id);
        return -2;
    }
    int rv = nng_socket_close(&channels[channel_id].socket);
    if (rv != NNG_OK) {
        log_message(LOG_ERROR, "Failed to close NNG socket: %d\n", rv);
        return -3;
    }
    channels[channel_id].in_use = false;
    log_message(LOG_INFO, "Closed IPC channel %d\n", channel_id);
    return 0;
}

/* Connect src channel to dst channel.
 * Enforces: same domain, OR src has CAP_CROSS_DOMAIN. */
int ipc_connect(int src_id, int dst_id) {
    if (src_id < 0 || src_id >= MAX_IPC_CHANNELS || !channels[src_id].in_use) {
        log_message(LOG_ERROR, "ipc_connect: invalid src channel %d\n", src_id);
        return -1;
    }
    if (dst_id < 0 || dst_id >= MAX_IPC_CHANNELS || !channels[dst_id].in_use) {
        log_message(LOG_ERROR, "ipc_connect: invalid dst channel %d\n", dst_id);
        return -1;
    }
    if (channels[src_id].domain != channels[dst_id].domain) {
        /* Two layers of authorisation must both fail to deny:
         *   (1) the domain matrix has no explicit edge src_dom -> dst_dom
         *   (2) AND the src channel doesn't hold CAP_CROSS_DOMAIN bypass.
         * Channel domains (not task domain) drive the matrix lookup
         * because the src channel is the established gate at this site. */
        if (!domain_edge_allowed(channels[src_id].domain,
                                 channels[dst_id].domain) &&
            !(channels[src_id].cap_mask & CAP_CROSS_DOMAIN)) {
            log_message(LOG_ERROR,
                "ipc_connect: domain violation ch%d(dom=%u) -> ch%d(dom=%u) (no edge, no CAP_CROSS_DOMAIN)\n",
                src_id, channels[src_id].domain,
                dst_id, channels[dst_id].domain);
            emit_deny(src_id, dst_id, 0, DENY_DOMAIN, 0);
            return NNG_EACCESS;
        }
    }
    int rv = nng_connect(&channels[src_id].socket, &channels[dst_id].socket);
    if (rv != NNG_OK) {
        log_message(LOG_ERROR, "ipc_connect: nng_connect failed: %d\n", rv);
        return rv;
    }

    /* Structural event: an edge now exists from src -> dst. Emit on
     * the success branch only; denials use the existing DENY record. */
    auditor_chan_connect((uint32_t)src_id,
                         channels[src_id].domain,
                         channels[src_id].cap_mask,
                         (uint32_t)channels[src_id].socket.protocol,
                         (uint32_t)dst_id,
                         channels[dst_id].domain,
                         channels[dst_id].cap_mask);

    log_message(LOG_DEBUG, "Connected ch%d(dom=%u) -> ch%d(dom=%u)\n",
        src_id, channels[src_id].domain, dst_id, channels[dst_id].domain);
    return 0;
}

/* Report each receiver that had no free place for a message. */
static void report_full(int src_id, const message_t *msg, uint32_t full) {
    for (int i = 0; full != 0u && i < MAX_IPC_CHANNELS; i++) {
        if (!channels[i].in_use || !(full & (1u << channels[i].socket.id)))
            continue;
        log_message(LOG_WARNING,
            "ipc_send: no free place ch%d (task_dom=%u) -> ch%d (dom=%u) prio=%u\n",
            src_id, current_task->domain, i, channels[i].domain, msg->priority);
        emit_deny(src_id, i, msg->operation, DENY_LIMIT, (uint8_t)msg->priority);
    }
}

/* Returns 0 if at least one receiver has the message. PUB and BUS also return 0
 * if nobody listens. Returns -8 if there are receivers and none has a free place:
 * send the message again when one of them has read. A repetition does not help
 * against the other errors. A priority that does not exist becomes
 * PRIORITY_LOW. */
int ipc_send(int channel_id, message_t *msg) {
    if (msg == NULL) {
        log_message(LOG_ERROR, "NULL message pointer in ipc_send\n");
        return -1;
    }
    if (channel_id < 0 || channel_id >= MAX_IPC_CHANNELS ||
        !channels[channel_id].in_use) {
        log_message(LOG_ERROR, "Invalid channel ID: %d\n", channel_id);
        return -2;
    }

    /* Capability check — before any side effects */
    uint32_t req = required_caps_for_op(msg->operation);
    uint32_t granted = channels[channel_id].cap_mask;
    if ((granted & req) != req) {
        uint8_t reason = (req & CAP_PRIVILEGED_OP) ? DENY_CAP_PRIV : DENY_CAP_SEND;
        log_message(LOG_ERROR,
            "ipc_send: cap denied ch%d op=0x%X granted=0x%X required=0x%X\n",
            channel_id, msg->operation, granted, req);
        emit_deny(channel_id, -1, msg->operation, reason,
                  (uint8_t)msg->priority);
        return -7;
    }

    if (msg->priority > PRIORITY_LOW) msg->priority = PRIORITY_LOW;
    msg->payload[MAX_MSG_SIZE - 1] = '\0';
    msg->checksum = calculate_checksum(msg->payload, strlen(msg->payload));

    nng_msg_t *nng_msg;
    int rv = lugh_message_to_nng(msg, &nng_msg);
    if (rv != NNG_OK) {
        log_message(LOG_ERROR, "Failed to convert message: %d\n", rv);
        return -3;
    }

    uint32_t full = 0u;
    rv = nng_send(&channels[channel_id].socket, nng_msg, &full);
    report_full(channel_id, msg, full);
    if (rv != NNG_OK) {
        log_message(LOG_ERROR, "Failed to send message: %d\n", rv);
        return rv == NNG_ENOMEM ? -8 : -4;
    }

    /* Only now, because a refused message is not a sent one.
     * Stamp channel context into _padding1 so the auditor record carries
     * source identity (who/where/how) without resizing message_t. */
    if (auditor_enabled) {
        msg->_padding1 = ((uint32_t)(channel_id & 0xFF))
                       | ((uint32_t)(channels[channel_id].domain & 0xFF) << 8)
                       | ((uint32_t)(channels[channel_id].socket.protocol & 0xFF) << 16);
        ring_push(&ipc_ring, msg);
    }

    log_message(LOG_DEBUG, "Sent message on channel %d\n", channel_id);
    return 0;
}

int ipc_recv(int channel_id, message_t *msg, bool nonblock) {
    if (msg == NULL) {
        log_message(LOG_ERROR, "NULL message pointer in ipc_recv\n");
        return -1;
    }
    if (channel_id < 0 || channel_id >= MAX_IPC_CHANNELS ||
        !channels[channel_id].in_use) {
        log_message(LOG_ERROR, "Invalid channel ID: %d\n", channel_id);
        return -2;
    }

    /* Capability check */
    if (!(channels[channel_id].cap_mask & CAP_IPC_RECV)) {
        log_message(LOG_ERROR,
            "ipc_recv: cap denied ch%d (no CAP_IPC_RECV)\n", channel_id);
        emit_deny(channel_id, -1, 0, DENY_CAP_RECV, 0);
        return -7;
    }

    nng_msg_t *nng_msg;
    int rv = nng_recv(&channels[channel_id].socket, &nng_msg, nonblock ? 1 : 0);
    if (rv != NNG_OK) {
        if (rv == NNG_ETIMEDOUT && nonblock)
            return -3;
        log_message(LOG_ERROR, "Failed to receive message: %d\n", rv);
        return -4;
    }

    rv = nng_message_to_lugh(nng_msg, msg);
    if (rv != NNG_OK) {
        log_message(LOG_ERROR, "Failed to convert message: %d\n", rv);
        nng_msg_free(nng_msg);
        return -5;
    }
    nng_msg_free(nng_msg);

    uint32_t verify_sum = calculate_checksum(msg->payload, strlen(msg->payload));
    if (verify_sum != msg->checksum) {
        log_message(LOG_ERROR, "Message checksum failed in ipc_recv\n");
        return -6;
    }
    log_message(LOG_DEBUG, "Received message on channel %d\n", channel_id);
    return 0;
}
