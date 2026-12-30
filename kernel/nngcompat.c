#include "nngcompat.h"
#include "domain_graph.h"
#include "hardware.h"
#include "interrupt.h"

/* ── Sizing ───────────────────────────────────────────────────── */
#define MAX_SOCKETS           16   /* socket pool                         */
#define MAX_PIPES             64   /* logical connections                  */
#define PLACES_PER_PAIR        8   /* messages from one domain to another  */
#define PLACES_NOT_HIGH        6   /* those that are not PRIORITY_HIGH     */
#define MAX_DRAFTS             4   /* messages that senders build          */
#define MSG_BUFFER_SIZE      144   /* max nng_msg body bytes              */
#define MAX_SUBS               8   /* topic subscriptions per SUB socket  */
#define MAX_TOPIC_LEN         32   /* max topic prefix bytes              */
#define SURVEYOR_TIMEOUT_TICKS 100u /* survey window: 1 s at 100 Hz      */

/* ── CRC32 ────────────────────────────────────────────────────── */

static uint32_t crc32_table[256];

static void init_crc32_table(void) {
    uint32_t poly = 0xEDB88320u;
    for (int i = 0; i < 256; i++) {
        uint32_t c = (uint32_t)i;
        for (int j = 0; j < 8; j++)
            c = (c & 1u) ? (poly ^ (c >> 1)) : (c >> 1);
        crc32_table[i] = c;
    }
}

uint32_t calculate_checksum(const void *data, size_t len) {
    if (!security_validate_memory_access((void *)data, len, false)) {
        log_message(LOG_ERROR, "Security violation in calculate_checksum\n");
        return 0;
    }
    const uint8_t *p = (const uint8_t *)data;
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++)
        crc = crc32_table[(crc ^ p[i]) & 0xFFu] ^ (crc >> 8);
    return crc ^ 0xFFFFFFFFu;
}

/* ── Plain memory helpers (bypass security-gated memcpy/memcmp) ─ */

static void plain_copy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0; i < n; i++) d[i] = s[i];
}

static bool plain_eq(const void *a, const void *b, size_t n) {
    const uint8_t *p = (const uint8_t *)a;
    const uint8_t *q = (const uint8_t *)b;
    for (size_t i = 0; i < n; i++)
        if (p[i] != q[i]) return false;
    return true;
}

/* ── Socket references ────────────────────────────────────────── */

/* Names one socket for as long as someone can answer it. The id is not enough:
 * a closed socket gives its id to the next new one, which can belong to a
 * different domain. */
typedef struct {
    int      id;
    uint32_t opened;           /* times_opened[id] when this was stored  */
} socket_ref_t;

static const socket_ref_t NO_SOCKET = { -1, 0u };

/* ── Places for messages ──────────────────────────────────────────
 *
 * Each pair (domain of the sending task, domain of the receiving socket) has
 * its own places. No other pair can use them, so neither a flood of messages
 * nor a receiver that never reads can stop the messages of other domains.
 *
 * The places are also the queue of each socket: a message waits for the socket
 * in its field `to`. The domain of the sender is that of the task, because a
 * task can open a channel in a different domain. */

typedef struct {
    nng_msg_t    msg;
    uint8_t      body[MSG_BUFFER_SIZE];
    bool         in_use;
    int          to;           /* socket id, or -1 if no socket waits for it */
    socket_ref_t from;
    uint32_t     order;        /* smaller = sent earlier */
} place_t;

/* All pairs, and then the drafts: messages that a sender still builds. Nothing
 * else runs while a task builds and sends a message, so all share the drafts. */
#define FIRST_DRAFT ((int)MAX_DOMAINS * (int)MAX_DOMAINS * PLACES_PER_PAIR)
#define MAX_PLACES  (FIRST_DRAFT + MAX_DRAFTS)

static place_t  places[MAX_PLACES];
static uint32_t next_order;

/* The first place of a pair. Both domains must exist. */
static place_t *pair_of(uint32_t from_domain, uint32_t to_domain) {
    return &places[(from_domain * MAX_DOMAINS + to_domain) * PLACES_PER_PAIR];
}

/* Take a place, with an empty message in it. */
static void take(place_t *place) {
    place->in_use       = true;
    place->to           = -1;
    place->msg.body     = place->body;
    place->msg.body_len = 0;
    place->msg.priority = PRIORITY_LOW;
    place->msg.checksum = 0;
}

static void release(place_t *place) {
    /* SEI CERT MEM03-C: the next message must not hold data of this one. */
    for (int i = 0; i < MSG_BUFFER_SIZE; i++) place->body[i] = 0;
    place->in_use = false;
}

/* ── Per-socket protocol state ────────────────────────────────── */

typedef struct {
    int      rr_idx;           /* round-robin cursor for REQ/PUSH         */
    socket_ref_t answer_to;    /* REP, RESPONDENT: the sender of the message
                                * that this socket received last          */
    uint64_t survey_deadline;  /* SURVEYOR: jiffies when survey expires   */
    bool     survey_active;    /* SURVEYOR: a survey is in flight         */
    /* SUB topic prefix list */
    uint8_t  topics[MAX_SUBS][MAX_TOPIC_LEN];
    uint8_t  topic_len[MAX_SUBS];
    int      num_topics;
} socket_state_t;

static socket_state_t sock_state[MAX_SOCKETS];
static nng_socket_t   socket_pool[MAX_SOCKETS];
static uint32_t       times_opened[MAX_SOCKETS];

/* ── Logical pipe (connection) table ──────────────────────────── */

typedef struct {
    int  src;
    int  dst;
    bool in_use;
} pipe_t;

static pipe_t pipes[MAX_PIPES];

/* ── Internal helpers ─────────────────────────────────────────── */

static bool socket_valid(int id) {
    return id >= 0 && id < MAX_SOCKETS && socket_pool[id].id == id;
}

static socket_ref_t socket_ref(int id) {
    return (socket_ref_t){ id, times_opened[id] };
}

static bool socket_ref_valid(socket_ref_t ref) {
    return socket_valid(ref.id) && times_opened[ref.id] == ref.opened;
}

/* A free place for a message of the current task to a socket, or NULL. */
static place_t *find_place(int to_id, uint32_t priority) {
    if (current_task == NULL || current_task->domain >= MAX_DOMAINS) return NULL;
    place_t *pair = pair_of(current_task->domain, socket_pool[to_id].domain);
    place_t *free = NULL;
    int not_high = 0;
    for (int i = 0; i < PLACES_PER_PAIR; i++) {
        if (!pair[i].in_use) free = &pair[i];
        else if (pair[i].msg.priority != PRIORITY_HIGH) not_high++;
    }
    if (priority != PRIORITY_HIGH && not_high >= PLACES_NOT_HIGH) return NULL;
    return free;
}

/* Put a copy of msg into a place for the socket to_id. If none is free, set the
 * bit of that socket in *full. */
static int deliver_copy(int from_id, int to_id, const nng_msg_t *msg, uint32_t *full) {
    place_t *place = find_place(to_id, msg->priority);
    if (place == NULL) {
        *full |= 1u << to_id;
        return NNG_ENOMEM;
    }
    take(place);
    plain_copy(place->body, msg->body, msg->body_len);
    place->msg.body_len = msg->body_len;
    place->msg.priority = msg->priority;
    place->msg.checksum = msg->checksum;
    place->from  = socket_ref(from_id);
    place->to    = to_id;
    place->order = next_order++;
    return NNG_OK;
}

/* Deliver to each peer that has a free place. It is an error only if there are
 * peers and none of them has one. */
static int deliver_to_all(int from_id, const int *peers, int n,
                          const nng_msg_t *msg, uint32_t *full) {
    int delivered = 0;
    for (int i = 0; i < n; i++)
        if (deliver_copy(from_id, peers[i], msg, full) == NNG_OK) delivered++;
    return (n > 0 && delivered == 0) ? NNG_ENOMEM : NNG_OK;
}

/* Deliver to one of the peers, in turn. A peer without a free place loses its
 * turn, so it cannot stop the messages to the others. */
static int deliver_to_next(int from_id, const int *peers, int n,
                           const nng_msg_t *msg, uint32_t *full) {
    if (n == 0) return NNG_ENOTSUP;
    uint32_t refused = 0u;
    int idx = sock_state[from_id].rr_idx;
    for (int tried = 0; tried < n; tried++, idx++) {
        if (idx >= n) idx = 0;      /* also if peers have closed */
        if (deliver_copy(from_id, peers[idx], msg, &refused) == NNG_OK) {
            sock_state[from_id].rr_idx = idx + 1;
            return NNG_OK;
        }
    }
    *full |= refused;
    return NNG_ENOMEM;
}

/* The highest priority comes first, and equal ones keep their order. */
static bool comes_before(const place_t *a, const place_t *b) {
    if (a->msg.priority != b->msg.priority)
        return a->msg.priority < b->msg.priority;     /* PRIORITY_HIGH is 0 */
    /* The difference is also correct after next_order starts again at 0. */
    return (int32_t)(a->order - b->order) < 0;
}

/* The next message that waits for a socket, or NULL. */
static place_t *next_message(int id) {
    place_t *next = NULL;
    for (uint32_t from = 0u; from < MAX_DOMAINS; from++) {
        place_t *pair = pair_of(from, socket_pool[id].domain);
        for (int i = 0; i < PLACES_PER_PAIR; i++) {
            if (!pair[i].in_use || pair[i].to != id) continue;
            if (next == NULL || comes_before(&pair[i], next)) next = &pair[i];
        }
    }
    return next;
}

/* Return true if a SUB socket's subscription list accepts msg.
 * Empty topic (len==0) is a wildcard that matches everything. */
static bool sub_accepts(int sock_id, const nng_msg_t *msg) {
    socket_state_t *st = &sock_state[sock_id];
    for (int i = 0; i < st->num_topics; i++) {
        uint8_t tlen = st->topic_len[i];
        if (tlen == 0)
            return true;
        if (msg->body_len >= (size_t)tlen &&
            plain_eq(msg->body, st->topics[i], tlen))
            return true;
    }
    return false;  /* no match, or no subscriptions */
}

/* Fill peers_out[] with socket IDs connected to sock_id whose
 * protocol matches proto_filter.  For BUS, both pipe directions
 * are matched.  A peer with several pipes counts once.  Returns peer count. */
static int collect_peers(int sock_id, int proto_filter,
                         int *peers_out, int max_peers) {
    int n = 0;
    for (int i = 0; i < MAX_PIPES && n < max_peers; i++) {
        if (!pipes[i].in_use) continue;
        int peer = -1;
        if (proto_filter == NNG_PROTO_BUS0) {
            if (pipes[i].src == sock_id)      peer = pipes[i].dst;
            else if (pipes[i].dst == sock_id) peer = pipes[i].src;
        } else {
            if (pipes[i].src == sock_id)      peer = pipes[i].dst;
        }
        if (peer < 0 || !socket_valid(peer) ||
            socket_pool[peer].protocol != proto_filter)
            continue;
        int known = 0;
        while (known < n && peers_out[known] != peer) known++;
        if (known == n) peers_out[n++] = peer;
    }
    return n;
}

/* ── Lifecycle ────────────────────────────────────────────────── */

void nng_init(void) {
    log_message(LOG_INFO, "Initializing NNG compatibility layer\n");
    init_crc32_table();
    nng_shutdown();
    log_message(LOG_INFO, "NNG compatibility layer initialized\n");
}

void nng_shutdown(void) {
    /* The second message starts again at 0, so that the tests cover that case. */
    next_order = UINT32_MAX;
    for (int i = 0; i < MAX_PLACES; i++)
        release(&places[i]);
    for (int i = 0; i < MAX_SOCKETS; i++)
        socket_pool[i].id = -1;
    for (int i = 0; i < MAX_PIPES; i++)
        pipes[i].in_use = false;
}

/* ── Message API ──────────────────────────────────────────────── */

int nng_msg_alloc(nng_msg_t **msgp, size_t size) {
    if (!msgp || size > MSG_BUFFER_SIZE) return NNG_EINVAL;
    for (int i = FIRST_DRAFT; i < MAX_PLACES; i++) {
        if (places[i].in_use) continue;
        take(&places[i]);
        *msgp = &places[i].msg;
        return NNG_OK;
    }
    return NNG_ENOMEM;
}

int nng_msg_free(nng_msg_t *msg) {
    if (!msg) return NNG_EINVAL;
    for (int i = 0; i < MAX_PLACES; i++) {
        if (places[i].in_use && &places[i].msg == msg) {
            release(&places[i]);
            return NNG_OK;
        }
    }
    return NNG_EINVAL;
}

int nng_msg_append(nng_msg_t *msg, const void *data, size_t size) {
    if (!msg || !data) return NNG_EINVAL;
    if (!security_validate_memory_access(msg,  sizeof(nng_msg_t), true) ||
        !security_validate_memory_access((void *)data, size, false))
        return NNG_EINVAL;
    if (msg->body_len + size > MSG_BUFFER_SIZE)
        return NNG_ENOMEM;
    plain_copy((uint8_t *)msg->body + msg->body_len, data, size);
    msg->body_len += size;
    msg->checksum = calculate_checksum(msg->body, msg->body_len);
    return NNG_OK;
}

int nng_msg_len(const nng_msg_t *msg) {
    return msg ? (int)msg->body_len : 0;
}

void *nng_msg_body(const nng_msg_t *msg) {
    return msg ? msg->body : NULL;
}

/* ── Socket API ───────────────────────────────────────────────── */

int nng_socket_create(nng_socket_t *sock, int protocol, uint32_t domain) {
    if (!sock || domain >= MAX_DOMAINS) return NNG_EINVAL;
    int id = -1;
    for (int i = 0; i < MAX_SOCKETS; i++) {
        if (socket_pool[i].id < 0) { id = i; break; }
    }
    if (id < 0) return NNG_ENOMEM;

    sock->id = id; sock->protocol = protocol; sock->domain = domain;
    socket_pool[id] = *sock;
    times_opened[id]++;
    sock_state[id].rr_idx        = 0;
    sock_state[id].answer_to     = NO_SOCKET;
    sock_state[id].survey_active = false;
    sock_state[id].num_topics    = 0;
    log_message(LOG_DEBUG, "Created socket %d with protocol %d\n", id, protocol);
    return NNG_OK;
}

int nng_socket_close(nng_socket_t *sock) {
    if (!sock || !socket_valid(sock->id)) return NNG_EINVAL;
    int id = sock->id;

    for (int i = 0; i < FIRST_DRAFT; i++) {
        if (places[i].in_use && places[i].to == id) release(&places[i]);
    }

    for (int i = 0; i < MAX_PIPES; i++) {
        if (pipes[i].in_use && (pipes[i].src == id || pipes[i].dst == id))
            pipes[i].in_use = false;
    }
    socket_pool[id].id = -1;
    sock->id = -1;
    return NNG_OK;
}

int nng_connect(nng_socket_t *src, nng_socket_t *dst) {
    if (!src || !dst || !socket_valid(src->id) || !socket_valid(dst->id))
        return NNG_EINVAL;
    for (int i = 0; i < MAX_PIPES; i++) {
        if (!pipes[i].in_use) {
            pipes[i].src    = src->id;
            pipes[i].dst    = dst->id;
            pipes[i].in_use = true;
            log_message(LOG_DEBUG, "Pipe: socket %d -> socket %d\n",
                        src->id, dst->id);
            return NNG_OK;
        }
    }
    return NNG_ENOMEM;
}

/* ── SUB subscription management ─────────────────────────────── */

int nng_sub_subscribe(nng_socket_t *sock, const void *topic, size_t topic_len) {
    if (!sock || !socket_valid(sock->id) ||
        socket_pool[sock->id].protocol != NNG_PROTO_SUB0)
        return NNG_EINVAL;
    if (topic_len > MAX_TOPIC_LEN) return NNG_EINVAL;
    socket_state_t *st = &sock_state[sock->id];
    if (st->num_topics >= MAX_SUBS) return NNG_ENOMEM;
    int idx = st->num_topics++;
    if (topic_len > 0 && topic)
        plain_copy(st->topics[idx], topic, topic_len);
    st->topic_len[idx] = (uint8_t)topic_len;
    return NNG_OK;
}

int nng_sub_unsubscribe(nng_socket_t *sock, const void *topic, size_t topic_len) {
    if (!sock || !socket_valid(sock->id) ||
        socket_pool[sock->id].protocol != NNG_PROTO_SUB0)
        return NNG_EINVAL;
    socket_state_t *st = &sock_state[sock->id];
    for (int i = 0; i < st->num_topics; i++) {
        if (st->topic_len[i] == (uint8_t)topic_len &&
            (topic_len == 0 ||
             plain_eq(st->topics[i], topic, topic_len))) {
            /* compact: overwrite slot with last entry */
            int last = --st->num_topics;
            plain_copy(st->topics[i], st->topics[last], MAX_TOPIC_LEN);
            st->topic_len[i] = st->topic_len[last];
            return NNG_OK;
        }
    }
    return NNG_ENOENT;
}

/* ── nng_send: per-protocol routing ──────────────────────────── */

int nng_send(nng_socket_t *sock, nng_msg_t *msg, uint32_t *full) {
    if (!sock || !msg || !socket_valid(sock->id)) return NNG_EINVAL;
    uint32_t ignored = 0u;
    if (!full) full = &ignored;

    int id    = sock->id;
    int proto = socket_pool[id].protocol;
    int peers[MAX_SOCKETS];
    int n, rv = NNG_OK;

    switch (proto) {

    /* PUB: fan-out to all connected SUBs that pass topic filter */
    case NNG_PROTO_PUB0: {
        n = collect_peers(id, NNG_PROTO_SUB0, peers, MAX_SOCKETS);
        int accepting = 0;
        for (int i = 0; i < n; i++) {
            if (sub_accepts(peers[i], msg)) peers[accepting++] = peers[i];
        }
        rv = deliver_to_all(id, peers, accepting, msg, full);
        break;
    }

    /* PUSH: round-robin to one connected PULL socket */
    case NNG_PROTO_PUSH0:
        n = collect_peers(id, NNG_PROTO_PULL0, peers, MAX_SOCKETS);
        rv = deliver_to_next(id, peers, n, msg, full);
        break;

    /* REQ: round-robin to one REP */
    case NNG_PROTO_REQ0:
        n = collect_peers(id, NNG_PROTO_REP0, peers, MAX_SOCKETS);
        rv = deliver_to_next(id, peers, n, msg, full);
        break;

    /* REP: answer the request that this socket received last. If the answer has
     * no place, the service can send it again. */
    case NNG_PROTO_REP0: {
        socket_ref_t req = sock_state[id].answer_to;
        rv = socket_ref_valid(req) ? deliver_copy(id, req.id, msg, full) : NNG_ENOTSUP;
        if (rv != NNG_ENOMEM) sock_state[id].answer_to = NO_SOCKET;
        break;
    }

    /* BUS: forward to all connected peers (bidirectional, no loopback) */
    case NNG_PROTO_BUS0:
        n = collect_peers(id, NNG_PROTO_BUS0, peers, MAX_SOCKETS);
        rv = deliver_to_all(id, peers, n, msg, full);
        break;

    /* SURVEYOR: broadcast to all RESPONDENTs; arm the survey timer */
    case NNG_PROTO_SURVEYOR0: {
        n = collect_peers(id, NNG_PROTO_RESPONDENT0, peers, MAX_SOCKETS);
        if (n == 0) { rv = NNG_ENOTSUP; break; }
        rv = deliver_to_all(id, peers, n, msg, full);
        if (rv != NNG_OK) break;
        sock_state[id].survey_active  = true;
        sock_state[id].survey_deadline =
            hw_get_jiffies() + SURVEYOR_TIMEOUT_TICKS;
        break;
    }

    /* RESPONDENT: answer the survey that this socket received last, if it is
     * still open */
    case NNG_PROTO_RESPONDENT0: {
        socket_ref_t surveyor = sock_state[id].answer_to;
        if (!socket_ref_valid(surveyor))
            rv = NNG_ENOTSUP;
        else if (!sock_state[surveyor.id].survey_active ||
                 hw_get_jiffies() > sock_state[surveyor.id].survey_deadline)
            rv = NNG_ETIMEDOUT;
        else
            rv = deliver_copy(id, surveyor.id, msg, full);
        if (rv != NNG_ENOMEM) sock_state[id].answer_to = NO_SOCKET;
        break;
    }

    /* PAIR: deliver to the one connected peer */
    case NNG_PROTO_PAIR1: {
        n = collect_peers(id, NNG_PROTO_PAIR1, peers, MAX_SOCKETS);
        if (n == 0) { rv = NNG_ENOTSUP; break; }
        rv = deliver_copy(id, peers[0], msg, full);
        break;
    }

    default:
        rv = NNG_ENOTSUP;
        break;
    }

    nng_msg_free(msg);  /* sender transfers ownership per NNG semantics */
    return rv;
}

/* ── nng_recv ─────────────────────────────────────────────────── */

int nng_recv(nng_socket_t *sock, nng_msg_t **msgp, int flags) {
    if (!sock || !msgp || !socket_valid(sock->id)) return NNG_EINVAL;
    bool nonblock = (flags & 1) != 0;
    (void)nonblock;  /* cooperative kernel: recv is always non-blocking */
    int id = sock->id;

    /* SURVEYOR: expire survey if deadline has passed */
    if (socket_pool[id].protocol == NNG_PROTO_SURVEYOR0 &&
        sock_state[id].survey_active &&
        hw_get_jiffies() > sock_state[id].survey_deadline)
        sock_state[id].survey_active = false;

    place_t *next = next_message(id);
    if (next == NULL) return NNG_ETIMEDOUT;

    /* The message keeps its place until nng_msg_free. */
    next->to = -1;
    sock_state[id].answer_to = next->from;
    *msgp = &next->msg;
    return NNG_OK;
}

/* ── Message validation ───────────────────────────────────────── */

int validate_message(const message_t *msg) {
    if (!security_validate_memory_access((void *)msg, sizeof(message_t), false) ||
        !security_validate_memory_access((void *)msg->payload, MAX_MSG_SIZE, false)) {
        log_message(LOG_ERROR, "Security violation: invalid message pointer\n");
        return 0;
    }
    size_t payload_len = strlen(msg->payload);
    if (msg->priority == PRIORITY_HIGH) {
        log_message(LOG_INFO, "Validating high-priority message: op=0x%x\n",
                    msg->operation);
        if (payload_len == 0) {
            log_message(LOG_WARNING, "High-priority message: empty payload\n");
            return 0;
        }
        if (msg->operation == OP_GRID_ALERT) {
            if (strstr(msg->payload, "GRID_FAULT") == NULL) {
                log_message(LOG_WARNING, "Grid alert: missing GRID_FAULT indicator\n");
                return 0;
            }
            log_message(LOG_INFO, "Grid alert: text checked, sender not verified\n");
        }
    }
    return 1;
}

/* ── LughOS ↔ NNG message conversion ───────────────────────────
 *
 * Body: priority (1 byte), operation (4), checksum (4), then the payload text
 * with its '\0'. The checksum of the sender travels with the message, so that
 * ipc_recv can tell if the payload changed on the way. */
#define WIRE_OPERATION 1u
#define WIRE_CHECKSUM  5u
#define WIRE_PAYLOAD   9u
_Static_assert(WIRE_PAYLOAD + MAX_MSG_SIZE <= MSG_BUFFER_SIZE,
               "the longest message must fit into its place");

int lugh_message_to_nng(const message_t *lugh_msg, nng_msg_t **nng_msg) {
    if (!lugh_msg || !nng_msg) return NNG_EINVAL;
    int rv = nng_msg_alloc(nng_msg, 0);
    if (rv != NNG_OK) return rv;
    (*nng_msg)->priority = lugh_msg->priority;

    uint8_t  priority  = (uint8_t)lugh_msg->priority;
    uint32_t operation = lugh_msg->operation;
    size_t   plen      = strlen(lugh_msg->payload);

    rv = nng_msg_append(*nng_msg, &priority,  sizeof(priority));
    if (rv == NNG_OK)
        rv = nng_msg_append(*nng_msg, &operation, sizeof(operation));
    if (rv == NNG_OK)
        rv = nng_msg_append(*nng_msg, &lugh_msg->checksum, sizeof(lugh_msg->checksum));
    if (rv == NNG_OK)
        rv = nng_msg_append(*nng_msg, lugh_msg->payload, plen + 1u);
    if (rv != NNG_OK) { nng_msg_free(*nng_msg); return rv; }
    return NNG_OK;
}

int nng_message_to_lugh(const nng_msg_t *nng_msg, message_t *lugh_msg) {
    if (!nng_msg || !lugh_msg || !nng_msg->body || nng_msg->body_len < WIRE_PAYLOAD)
        return NNG_EINVAL;

    const uint8_t *body = (const uint8_t *)nng_msg->body;
    lugh_msg->priority = (msg_priority_t)body[0];
    plain_copy(&lugh_msg->operation, &body[WIRE_OPERATION], sizeof(uint32_t));
    plain_copy(&lugh_msg->checksum, &body[WIRE_CHECKSUM], sizeof(uint32_t));

    size_t plen = nng_msg->body_len - WIRE_PAYLOAD;
    if (plen >= MAX_MSG_SIZE) plen = MAX_MSG_SIZE - 1u;
    if (plen > 0) plain_copy(lugh_msg->payload, &body[WIRE_PAYLOAD], plen);
    lugh_msg->payload[plen] = '\0';
    return NNG_OK;
}
