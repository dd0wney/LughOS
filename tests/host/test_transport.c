/* Host test for the message transport: channels (kernel/ipc/ipc.c) over sockets
 * (kernel/nngcompat.c). It links the kernel's own i386 objects.
 *
 * Each task here is trusted, so that the test can open a channel in every
 * domain. The boot tests check the rights.
 */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "lugh.h"
#include "auditor.h"
#include "capabilities.h"
#include "domain_graph.h"
#include "nngcompat.h"
#include "ring_buffer.h"

int init_ipc(void);
int ipc_create_channel(uint32_t security_level, uint32_t domain, uint32_t cap_mask, int protocol);
int ipc_close_channel(int channel);
int ipc_connect(int src, int dst);
int ipc_send(int channel, message_t *msg);
int ipc_recv(int channel, message_t *msg, bool nonblock);

#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        printf("FAIL: %s:%d: %s: ", __FILE__, __LINE__, #cond); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        exit(1); \
    } \
} while (0)

/* ── The rest of the kernel ───────────────────────────────────── */

static task_t task = { .cap_mask = CAP_ALL };
task_t *current_task = &task;
task_t *task_find(uint32_t id) { (void)id; return NULL; }
task_t *task_table(void) { return NULL; }
int task_table_count(void) { return 0; }

volatile uint8_t auditor_enabled = 1;
ipc_ring_t ipc_ring;
static uint32_t accepted, refused;      /* records since init_ipc */
static message_t last_accepted;
static auditor_deny_info_t last_refused;
int ring_push(ipc_ring_t *ring, const message_t *msg) {
    (void)ring;
    accepted++;
    last_accepted = *msg;
    return 1;
}
void auditor_deny(const auditor_deny_info_t *info) {
    refused++;
    last_refused = *info;
}
void auditor_chan_create(uint32_t channel, uint32_t owner, uint32_t caps, uint32_t domain,
                         uint32_t level, uint32_t protocol) {
    (void)channel; (void)owner; (void)caps; (void)domain; (void)level; (void)protocol;
}
void auditor_chan_connect(uint32_t src, uint32_t src_domain, uint32_t src_caps, uint32_t protocol,
                          uint32_t dst, uint32_t dst_domain, uint32_t dst_caps) {
    (void)src; (void)src_domain; (void)src_caps; (void)protocol;
    (void)dst; (void)dst_domain; (void)dst_caps;
}

int domain_edge_allowed(uint32_t src, uint32_t dst) { (void)src; (void)dst; return 1; }
bool security_validate_memory_access(void *ptr, size_t size, bool write) {
    (void)ptr; (void)size; (void)write;
    return true;
}
static uint64_t now;
uint64_t hw_get_jiffies(void) { return now; }
void log_message(log_level_t level, const char *format, ...) { (void)level; (void)format; }
char *strstr(const char *text, const char *part) { (void)text; (void)part; return NULL; }

/* ── Helpers ──────────────────────────────────────────────────── */

static uint32_t next_random(void) {
    static uint32_t state = 2463534242u;
    state ^= state << 13;
    state ^= state >> 17;
    state ^= state << 5;
    return state;
}

static void start(void) {
    init_ipc();
    task.domain = 0u;
    accepted = refused = 0u;
}

static int open_channel(uint32_t domain, int protocol) {
    int channel = ipc_create_channel(0u, domain, CAP_ALL, protocol);
    CHECK(channel >= 0, "error %d", channel);
    return channel;
}

/* The operation is the number of the message. */
static int send_as(uint32_t domain, uint32_t priority, int channel, uint32_t number) {
    message_t msg;
    memset(&msg, 0, sizeof(msg));
    msg.priority = priority;
    msg.operation = 0x1000u + number;
    uint32_t own = task.domain;
    task.domain = domain;
    int rc = ipc_send(channel, &msg);
    task.domain = own;
    return rc;
}

static int send_number(int channel, uint32_t number) {
    return send_as(0u, PRIORITY_MEDIUM, channel, number);
}

#define NOTHING UINT32_MAX

static uint32_t receive_number(int channel) {
    message_t msg;
    int rc = ipc_recv(channel, &msg, true);
    if (rc == -3) return NOTHING;
    CHECK(rc == 0, "error %d", rc);
    return msg.operation - 0x1000u;
}

/* The limits of kernel/nngcompat.c for each pair of domains. */
#define PLACES 8u
#define PLACES_NOT_HIGH 6u
#define FULL (-8)                       /* ipc_send: no free place */

/* The two patterns with an answer. */
static const struct { const char *name; int asks, answers; } patterns[] = {
    { "request", NNG_PROTO_REQ0, NNG_PROTO_REP0 },
    { "survey", NNG_PROTO_SURVEYOR0, NNG_PROTO_RESPONDENT0 },
};
#define PATTERNS (sizeof(patterns) / sizeof(patterns[0]))

/* ── Tests ────────────────────────────────────────────────────── */

static void test_answer_goes_to_the_sender_of_the_read_message(void) {
    for (size_t p = 0u; p < PATTERNS; p++) {
        start();
        int service = open_channel(0u, patterns[p].answers);
        int client[2];
        for (uint32_t i = 0u; i < 2u; i++) {
            client[i] = open_channel(i + 1u, patterns[p].asks);
            CHECK(ipc_connect(client[i], service) == 0, "client %u", i);
        }
        for (uint32_t i = 0u; i < 2u; i++) {
            CHECK(send_number(client[i], i) == 0, "%s of client %u", patterns[p].name, i);
        }
        CHECK(send_number(service, 9u) != 0, "%s: answer before a message was read",
              patterns[p].name);
        for (uint32_t i = 0u; i < 2u; i++) {
            uint32_t number = receive_number(service);
            CHECK(number == i, "%s %u arrived, not %u", patterns[p].name, number, i);
            CHECK(send_number(service, 100u + i) == 0, "%s: answer %u", patterns[p].name, i);
            uint32_t wrong = receive_number(client[1u - i]);
            CHECK(wrong == NOTHING, "%s: client %u got the answer %u of client %u",
                  patterns[p].name, 1u - i, wrong, i);
            uint32_t right = receive_number(client[i]);
            CHECK(right == 100u + i, "%s: client %u got %u", patterns[p].name, i, right);
        }
        CHECK(send_number(service, 9u) != 0, "%s: second answer to one message", patterns[p].name);
    }
}

/* A closed channel gives its number to the next new one, which must not get the
 * answer. The new channel can have each protocol, also the old one. */
static void test_new_channel_does_not_get_an_old_answer(void) {
    for (size_t p = 0u; p < PATTERNS; p++) {
        for (int protocol = NNG_PROTO_PAIR1; protocol <= NNG_PROTO_RESPONDENT0; protocol++) {
            for (int read_first = 0; read_first < 2; read_first++) {
                start();
                int service = open_channel(0u, patterns[p].answers);
                int old = open_channel(1u, patterns[p].asks);
                CHECK(ipc_connect(old, service) == 0, "protocol %d", protocol);
                CHECK(send_number(old, 1u) == 0, "protocol %d", protocol);
                if (read_first) CHECK(receive_number(service) == 1u, "protocol %d", protocol);
                CHECK(ipc_close_channel(old) == 0, "protocol %d", protocol);
                int new = open_channel(2u, protocol);
                CHECK(new == old, "the test needs the same number, not %d and %d", old, new);
                /* A survey must be open, or the answer is refused for its age. */
                if (protocol == patterns[p].asks) {
                    CHECK(ipc_connect(new, service) == 0, "protocol %d", protocol);
                    CHECK(send_number(new, 2u) == 0, "protocol %d", protocol);
                }
                if (!read_first) CHECK(receive_number(service) == 1u, "protocol %d", protocol);
                int rc = send_number(service, 100u);
                uint32_t number = receive_number(new);
                CHECK(number == NOTHING, "%s: the new channel (protocol %d) got the answer %u",
                      patterns[p].name, protocol, number);
                CHECK(rc != 0, "%s: the service does not know that the answer was refused",
                      patterns[p].name);
            }
        }
    }
}

/* Clients ask, close and open again, and the service reads and answers, all in
 * random order. Each client has the serial number of its channel as its name. */
static void test_random_answers_go_to_the_right_client(void) {
    enum { CLIENTS = 5, WAITING = PLACES_NOT_HIGH };
    uint32_t answers = 0u, dropped = 0u;
    for (size_t p = 0u; p < PATTERNS; p++) {
        start();
        int service = open_channel(0u, patterns[p].answers);
        int client[CLIENTS];
        uint32_t name[CLIENTS], names = 0u;
        uint32_t waiting[WAITING], first = 0u, last = 0u;   /* names, in order */
        for (uint32_t i = 0u; i < CLIENTS; i++) {
            client[i] = open_channel(i + 1u, patterns[p].asks);
            name[i] = names++;
            CHECK(ipc_connect(client[i], service) == 0, "client %u", i);
        }
        for (int step = 0; step < 20000; step++) {
            uint32_t i = next_random() % CLIENTS;
            uint32_t action = next_random() % 8u;
            if (action < 4u && last - first < WAITING) {
                CHECK(send_number(client[i], name[i]) == 0, "step %d", step);
                waiting[last++ % WAITING] = name[i];
            } else if (action == 4u) {
                CHECK(ipc_close_channel(client[i]) == 0, "step %d", step);
                client[i] = open_channel(i + 1u, patterns[p].asks);
                name[i] = names++;
                CHECK(ipc_connect(client[i], service) == 0, "step %d", step);
            } else if (action > 4u && first != last) {
                uint32_t reader = waiting[first++ % WAITING];
                uint32_t number = receive_number(service);
                CHECK(number == reader, "step %d: %u, not %u", step, number, reader);
                int rc = send_number(service, reader);
                bool open = false;
                for (uint32_t c = 0u; c < CLIENTS; c++) {
                    uint32_t got = receive_number(client[c]);
                    uint32_t want = name[c] == reader ? reader : NOTHING;
                    CHECK(got == want, "step %d: client %u got %u, not %u", step, name[c], got,
                          want);
                    open = open || name[c] == reader;
                }
                CHECK((rc == 0) == open, "step %d: rc %d", step, rc);
                if (open) answers++; else dropped++;
            }
        }
    }
    CHECK(answers > 1000u && dropped > 1000u, "%u answers, %u dropped", answers, dropped);
    printf("  %u answers, %u to a closed channel\n", answers, dropped);
}

/* One PUSH channel to one PULL channel in each domain. The task that sends, and
 * not its channel, decides which places a message takes. */
static int to[MAX_DOMAINS], in[MAX_DOMAINS];

static void open_all_domains(void) {
    start();
    for (uint32_t d = 0u; d < MAX_DOMAINS; d++) {
        to[d] = open_channel(d, NNG_PROTO_PUSH0);
        in[d] = open_channel(d, NNG_PROTO_PULL0);
        CHECK(ipc_connect(to[d], in[d]) == 0, "domain %u", d);
    }
}

/* Fill the places of one pair, and check each limit and each record. */
static void fill_pair(uint32_t from, uint32_t dst) {
    uint32_t before = accepted, before_refused = refused;
    for (uint32_t i = 0u; i < PLACES_NOT_HIGH; i++) {
        int rc = send_as(from, i % 2u ? PRIORITY_LOW : PRIORITY_MEDIUM, to[dst], from * 16u + i);
        CHECK(rc == 0, "%u -> %u: message %u: %d", from, dst, i, rc);
    }
    int low = send_as(from, PRIORITY_LOW, to[dst], 900u);
    int medium = send_as(from, PRIORITY_MEDIUM, to[dst], 901u);
    CHECK(low == FULL && medium == FULL, "%u -> %u: low %d, medium %d", from, dst, low, medium);
    for (uint32_t i = PLACES_NOT_HIGH; i < PLACES; i++) {
        int rc = send_as(from, PRIORITY_HIGH, to[dst], from * 16u + i);
        CHECK(rc == 0, "%u -> %u: urgent message %u: %d", from, dst, i, rc);
    }
    int high = send_as(from, PRIORITY_HIGH, to[dst], 902u);
    CHECK(high == FULL, "%u -> %u: high %d", from, dst, high);
    CHECK(accepted - before == PLACES, "%u records for %u messages", accepted - before, PLACES);
    CHECK(refused - before_refused == 3u, "%u records for 3 refusals", refused - before_refused);
    CHECK(last_refused.reason == DENY_LIMIT && last_refused.src_domain == from &&
          last_refused.dst_domain == dst && last_refused.src_channel == to[dst] &&
          last_refused.dst_channel == in[dst] && last_refused.priority == PRIORITY_HIGH &&
          last_refused.operation == 0x1000u + 902u,
          "wrong record: reason %u, %u -> %u", last_refused.reason, last_refused.src_domain,
          last_refused.dst_domain);
}

/* Each pair of domains has its places, whatever the other pairs do. */
static void test_full_pair_stops_no_other_pair(void) {
    open_all_domains();
    for (uint32_t from = 0u; from < MAX_DOMAINS; from++) {
        for (uint32_t dst = 0u; dst < MAX_DOMAINS; dst++) fill_pair(from, dst);
    }
    /* Every message is still there, and each read makes one place free. */
    for (uint32_t dst = 0u; dst < MAX_DOMAINS; dst++) {
        uint32_t seen[MAX_DOMAINS] = { 0u };
        for (uint32_t i = 0u; i < MAX_DOMAINS * PLACES; i++) {
            uint32_t number = receive_number(in[dst]);
            CHECK(number < MAX_DOMAINS * 16u, "domain %u got %u", dst, number);
            seen[number / 16u] |= 1u << (number % 16u);
        }
        for (uint32_t from = 0u; from < MAX_DOMAINS; from++) {
            CHECK(seen[from] == (1u << PLACES) - 1u, "%u -> %u: messages %u", from, dst,
                  seen[from]);
        }
        CHECK(receive_number(in[dst]) == NOTHING, "domain %u has more messages", dst);
        fill_pair(1u, dst);
    }
}

/* The highest priority comes first, and equal ones keep their order, whatever
 * domain they come from. */
static void test_urgent_messages_come_first(void) {
    open_all_domains();
    static const struct { uint32_t from, priority; } sent[] = {
        { 5u, PRIORITY_LOW },    { 1u, PRIORITY_MEDIUM }, { 7u, PRIORITY_HIGH },
        { 0u, PRIORITY_LOW },    { 2u, PRIORITY_HIGH },   { 6u, PRIORITY_MEDIUM },
        { 5u, PRIORITY_HIGH },   { 1u, PRIORITY_LOW },    { 0u, PRIORITY_MEDIUM },
    };
    static const uint32_t order[] = { 2u, 4u, 6u, 1u, 5u, 8u, 0u, 3u, 7u };
    for (uint32_t i = 0u; i < 9u; i++) {
        CHECK(send_as(sent[i].from, sent[i].priority, to[3], i) == 0, "message %u", i);
    }
    for (uint32_t i = 0u; i < 9u; i++) {
        uint32_t number = receive_number(in[3]);
        CHECK(number == order[i], "read %u gave message %u, not %u", i, number, order[i]);
    }
}

/* A task in a domain that does not exist has no places. */
static void test_unknown_domain_has_no_places(void) {
    open_all_domains();
    static const uint32_t unknown[] = { MAX_DOMAINS, 255u, 256u, UINT32_MAX };
    for (size_t i = 0u; i < sizeof(unknown) / sizeof(unknown[0]); i++) {
        int rc = send_as(unknown[i], PRIORITY_HIGH, to[0], 1u);
        CHECK(rc == FULL && accepted == 0u, "domain %u: %d", unknown[i], rc);
    }
    CHECK(receive_number(in[0]) == NOTHING, "a message arrived");
    start();        /* now there are free channels */
    for (size_t i = 0u; i < sizeof(unknown) / sizeof(unknown[0]); i++) {
        int rc = ipc_create_channel(0u, unknown[i], CAP_ALL, NNG_PROTO_PULL0);
        CHECK(rc < 0, "channel %d in domain %u", rc, unknown[i]);
    }
}

/* Two inboxes in one domain share the places, but not the messages. */
static void test_each_inbox_gets_its_own_messages(void) {
    start();
    int out[2], inbox[2];
    for (int i = 0; i < 2; i++) {
        out[i] = open_channel(0u, NNG_PROTO_PUSH0);
        inbox[i] = open_channel(1u, NNG_PROTO_PULL0);
        CHECK(ipc_connect(out[i], inbox[i]) == 0, "inbox %d", i);
    }
    for (uint32_t i = 0u; i < PLACES_NOT_HIGH; i++) {
        CHECK(send_number(out[i % 2u], i) == 0, "message %u", i);
    }
    CHECK(send_number(out[0], 9u) == FULL && send_number(out[1], 9u) == FULL, "too many places");
    for (uint32_t i = PLACES_NOT_HIGH; i-- > 0u;) {     /* the second inbox first */
        uint32_t number = receive_number(inbox[i % 2u]);
        uint32_t want = PLACES_NOT_HIGH - 2u - (i & ~1u) + i % 2u;
        CHECK(number == want, "inbox %u got %u, not %u", i % 2u, number, want);
    }
}

/* A closed channel gives its places back, and the next channel with the same
 * number does not get its messages. */
static void test_closed_channel_leaves_no_messages(void) {
    open_all_domains();
    for (uint32_t round = 0u; round < 3u; round++) {
        fill_pair(4u, 2u);
        int old = in[2];
        CHECK(ipc_close_channel(in[2]) == 0, "round %u", round);
        in[2] = open_channel(2u, NNG_PROTO_PULL0);
        CHECK(in[2] == old, "the test needs the same number, not %d and %d", old, in[2]);
        CHECK(ipc_connect(to[2], in[2]) == 0, "round %u", round);
        uint32_t number = receive_number(in[2]);
        CHECK(number == NOTHING, "round %u: the new channel got message %u", round, number);
    }
}

/* A message that the receiver still holds keeps its place, and the next read
 * gives the next message. The next owner of a place sees no old data. */
static void test_held_message_keeps_its_place(void) {
    open_all_domains();
    nng_socket_t inbox = { .id = in[1] };       /* the same numbers as the channels */
    nng_msg_t *held[PLACES_NOT_HIGH], *msg;
    for (uint32_t i = 0u; i < PLACES_NOT_HIGH; i++) {
        CHECK(send_number(to[1], i) == 0, "message %u", i);
    }
    for (uint32_t i = 0u; i < PLACES_NOT_HIGH; i++) {
        message_t got;
        CHECK(nng_recv(&inbox, &held[i], 0) == NNG_OK, "message %u", i);
        CHECK(nng_message_to_lugh(held[i], &got) == NNG_OK && got.operation == 0x1000u + i,
              "read %u gave message %u", i, got.operation - 0x1000u);
    }
    CHECK(nng_recv(&inbox, &msg, 0) == NNG_ETIMEDOUT, "a message came two times");
    CHECK(send_number(to[1], 9u) == FULL, "a held message lost its place");
    for (uint32_t i = 0u; i < PLACES_NOT_HIGH; i++) {
        CHECK(nng_msg_free(held[i]) == NNG_OK, "message %u", i);
        const uint8_t *body = nng_msg_body(held[i]);
        for (int b = 0; b < 144; b++) CHECK(body[b] == 0u, "message %u left byte %d", i, b);
    }
    CHECK(send_number(to[1], 9u) == 0, "the places are not free again");
}

/* A priority that does not exist is low for the limit and for the receiver. */
static void test_unknown_priority_is_low(void) {
    static const uint32_t unknown[] = { 3u, 255u, 256u, UINT32_MAX };
    for (size_t u = 0u; u < sizeof(unknown) / sizeof(unknown[0]); u++) {
        open_all_domains();
        for (uint32_t i = 0u; i < PLACES_NOT_HIGH; i++) {
            CHECK(send_as(1u, unknown[u], to[0], i) == 0, "priority %u", unknown[u]);
            CHECK(last_accepted.priority == PRIORITY_LOW, "priority %u in the record",
                  last_accepted.priority);
        }
        CHECK(send_as(1u, unknown[u], to[0], 9u) == FULL, "priority %u", unknown[u]);
        message_t msg;
        CHECK(ipc_recv(in[0], &msg, true) == 0 && msg.priority == PRIORITY_LOW, "priority %u",
              msg.priority);
    }
}

/* A subscriber that never reads loses its copies. The others get all. */
static void test_dead_receiver_stops_no_other_receiver(void) {
    static const int fan_out[][2] = {
        { NNG_PROTO_PUB0, NNG_PROTO_SUB0 }, { NNG_PROTO_BUS0, NNG_PROTO_BUS0 },
        { NNG_PROTO_SURVEYOR0, NNG_PROTO_RESPONDENT0 },
    };
    for (size_t p = 0u; p < 3u; p++) {
        start();
        int sender = open_channel(0u, fan_out[p][0]);
        int dead = open_channel(1u, fan_out[p][1]);
        int alive = open_channel(2u, fan_out[p][1]);
        if (p == 0u) {
            /* The sockets have the same numbers as the channels here. */
            nng_socket_t sub = { .id = dead };
            CHECK(nng_sub_subscribe(&sub, "", 0u) == NNG_OK, "dead");
            sub.id = alive;
            CHECK(nng_sub_subscribe(&sub, "", 0u) == NNG_OK, "alive");
        }
        CHECK(ipc_connect(sender, dead) == 0 && ipc_connect(sender, alive) == 0, "connect");
        for (uint32_t i = 0u; i < 50u; i++) {
            int rc = send_number(sender, i);
            CHECK(rc == 0, "pattern %zu: message %u: %d", p, i, rc);
            uint32_t number = receive_number(alive);
            CHECK(number == i, "pattern %zu: got %u, not %u", p, number, i);
        }
        CHECK(accepted == 50u, "pattern %zu: %u records", p, accepted);
        CHECK(refused == 50u - PLACES_NOT_HIGH && last_refused.reason == DENY_LIMIT &&
              last_refused.dst_channel == dead, "pattern %zu: %u copies refused", p, refused);
        /* The sender gets an error only if nobody got the message. */
        for (uint32_t i = 0u; i < PLACES_NOT_HIGH; i++) {
            CHECK(send_number(sender, i) == 0, "pattern %zu", p);
        }
        uint32_t before = refused;
        int rc = send_number(sender, 99u);
        CHECK(rc == FULL && accepted == 50u + PLACES_NOT_HIGH, "pattern %zu: %d", p, rc);
        CHECK(refused - before == 2u, "pattern %zu: %u records for 2 receivers", p,
              refused - before);
    }
}

/* The patterns that give each message to one receiver, in turn. */
static const struct { const char *name; int sends, receives; } in_turn[] = {
    { "push", NNG_PROTO_PUSH0, NNG_PROTO_PULL0 }, { "request", NNG_PROTO_REQ0, NNG_PROTO_REP0 },
};

/* A receiver without a free place loses its turn. The others get the messages,
 * and nobody lost one, so there is no record. */
static void test_dead_receiver_loses_its_turn(void) {
    for (size_t p = 0u; p < 2u; p++) {
        for (int dead = 0; dead < 3; dead++) {
            start();
            int sender = open_channel(0u, in_turn[p].sends);
            int receiver[3];
            for (uint32_t r = 0u; r < 3u; r++) {
                receiver[r] = open_channel(r + 1u, in_turn[p].receives);
                CHECK(ipc_connect(sender, receiver[r]) == 0, "receiver %u", r);
            }
            uint32_t got[3] = { 0u };
            for (uint32_t i = 0u; i < 60u; i++) {
                int rc = send_number(sender, i);
                CHECK(rc == 0, "%s %u, receiver %d is dead: %d", in_turn[p].name, i, dead, rc);
                for (int r = 0; r < 3; r++) {
                    if (r == dead) continue;
                    uint32_t number = receive_number(receiver[r]);
                    CHECK(number == NOTHING || number == i, "%s %u: got %u", in_turn[p].name, i,
                          number);
                    got[r] += number != NOTHING;
                }
            }
            CHECK(got[0] + got[1] + got[2] == 60u - PLACES_NOT_HIGH, "%s: %u, %u and %u",
                  in_turn[p].name, got[0], got[1], got[2]);
            for (int r = 0; r < 3; r++) {
                CHECK(r == dead || got[r] >= 20u, "%s: receiver %d got only %u of 60",
                      in_turn[p].name, r, got[r]);
            }
            CHECK(refused == 0u, "%s: %u records, but no message was refused", in_turn[p].name,
                  refused);
            /* An error comes only when nobody has a place, with a record for each. */
            for (uint32_t i = 0u; i < 2u * PLACES_NOT_HIGH; i++) {
                CHECK(send_number(sender, i) == 0, "%s: message %u", in_turn[p].name, i);
            }
            int rc = send_number(sender, 99u);
            CHECK(rc == FULL && refused == 3u, "%s: %d with %u records", in_turn[p].name, rc,
                  refused);
        }
    }
}

/* A message that nobody could take does not change whose turn it is. */
static void test_refused_message_keeps_the_turn(void) {
    for (size_t p = 0u; p < 2u; p++) {
        start();
        int sender = open_channel(0u, in_turn[p].sends);
        int receiver[2];
        for (uint32_t r = 0u; r < 2u; r++) {
            receiver[r] = open_channel(r + 1u, in_turn[p].receives);
            CHECK(ipc_connect(sender, receiver[r]) == 0, "receiver %u", r);
        }
        CHECK(send_number(sender, 1u) == 0 && receive_number(receiver[0]) == 1u, "first turn");
        for (uint32_t i = 0u; i < 2u * PLACES_NOT_HIGH; i++) {
            CHECK(send_number(sender, 2u + i) == 0, "%s: message %u", in_turn[p].name, i);
        }
        CHECK(send_number(sender, 99u) == FULL, "%s: too many places", in_turn[p].name);
        for (int r = 0; r < 2; r++) while (receive_number(receiver[r]) != NOTHING) {}
        CHECK(send_number(sender, 100u) == 0, "%s", in_turn[p].name);
        uint32_t number = receive_number(receiver[1]);
        CHECK(number == 100u, "%s: the second receiver lost its turn", in_turn[p].name);
    }
}

/* Many connections to one receiver do not push out the others, and they do not
 * give it more copies. */
static void test_many_connections_count_as_one(void) {
    static const int patterns_with_peers[][2] = {
        { NNG_PROTO_BUS0, NNG_PROTO_BUS0 }, { NNG_PROTO_PUSH0, NNG_PROTO_PULL0 },
        { NNG_PROTO_SURVEYOR0, NNG_PROTO_RESPONDENT0 },
    };
    for (size_t p = 0u; p < 3u; p++) {
        start();
        int sender = open_channel(0u, patterns_with_peers[p][0]);
        int greedy = open_channel(1u, patterns_with_peers[p][1]);
        int other = open_channel(2u, patterns_with_peers[p][1]);
        for (int i = 0; i < 20; i++) CHECK(ipc_connect(sender, greedy) == 0, "connection %d", i);
        CHECK(ipc_connect(sender, other) == 0, "other");
        CHECK(ipc_connect(sender, greedy) == 0, "again after the other");
        CHECK(send_number(sender, 1u) == 0 && send_number(sender, 2u) == 0, "pattern %zu", p);
        uint32_t copies = 0u;
        while (receive_number(greedy) != NOTHING) copies++;
        CHECK(copies == (p == 1u ? 1u : 2u), "pattern %zu: %u copies", p, copies);
        CHECK(receive_number(other) != NOTHING, "pattern %zu: the other got nothing", p);
    }
}

/* An answer that comes after the end of its survey does not arrive. */
static void test_late_answer_is_refused(void) {
    for (uint64_t late = 0u; late < 2u; late++) {
        start();
        now = 1000u;
        int surveyor = open_channel(1u, NNG_PROTO_SURVEYOR0);
        int respondent = open_channel(0u, NNG_PROTO_RESPONDENT0);
        CHECK(ipc_connect(surveyor, respondent) == 0, "connect");
        CHECK(send_number(surveyor, 1u) == 0 && receive_number(respondent) == 1u, "survey");
        now += 100u + late;
        int rc = send_number(respondent, 2u);
        uint32_t number = receive_number(surveyor);
        now = 0u;
        if (late) CHECK(rc == -4 && number == NOTHING, "late: %d, got %u", rc, number);
        else CHECK(rc == 0 && number == 2u, "in time: %d, got %u", rc, number);
    }
}

/* A message that nobody can get is not a sent message. */
static void test_only_accepted_messages_are_recorded(void) {
    start();
    int alone = open_channel(0u, NNG_PROTO_PUSH0);
    CHECK(send_number(alone, 1u) == -4, "a message without a receiver");
    CHECK(accepted == 0u && refused == 0u, "%u accepted, %u refused", accepted, refused);
}

/* If the client has no free place, the service can try the same answer again. */
static void test_refused_answer_can_be_sent_again(void) {
    for (size_t p = 0u; p < PATTERNS; p++) {
        start();
        int service = open_channel(0u, patterns[p].answers);
        int client = open_channel(1u, patterns[p].asks);
        CHECK(ipc_connect(client, service) == 0, "%s", patterns[p].name);
        for (uint32_t i = 0u; i <= PLACES_NOT_HIGH; i++) {
            CHECK(send_number(client, i) == 0 && receive_number(service) == i, "%s %u",
                  patterns[p].name, i);
            if (i < PLACES_NOT_HIGH) CHECK(send_number(service, i) == 0, "answer %u", i);
        }
        CHECK(send_number(service, 77u) == FULL, "%s: the client has room", patterns[p].name);
        CHECK(receive_number(client) == 0u, "%s: first answer", patterns[p].name);
        CHECK(send_number(service, 77u) == 0, "%s: second try", patterns[p].name);
        CHECK(send_number(service, 78u) == -4, "%s: two answers to one message",
              patterns[p].name);
    }
}

/* The longest text fits, with its header and its end, and one byte more than the
 * buffer does not. Nothing may touch the message beside it. */
static void test_longest_message_fits(void) {
    open_all_domains();
    message_t msg, got;
    for (uint32_t i = 0u; i < PLACES_NOT_HIGH; i++) {
        memset(&msg, 0, sizeof(msg));
        msg.priority = PRIORITY_LOW;
        msg.operation = i;
        memset(msg.payload, (int)('a' + i), MAX_MSG_SIZE);  /* ipc_send ends the text */
        CHECK(ipc_send(to[1], &msg) == 0, "message %u", i);
    }
    for (uint32_t i = 0u; i < PLACES_NOT_HIGH; i++) {
        CHECK(ipc_recv(in[1], &got, true) == 0 && got.operation == i, "message %u", i);
        CHECK(strlen(got.payload) == MAX_MSG_SIZE - 1u, "%zu bytes", strlen(got.payload));
        for (uint32_t b = 0u; b < MAX_MSG_SIZE - 1u; b++) {
            CHECK(got.payload[b] == (char)('a' + i), "message %u, byte %u", i, b);
        }
    }

    nng_msg_t *beside[2], *longest;
    CHECK(nng_msg_alloc(&beside[0], 0u) == NNG_OK && nng_msg_alloc(&longest, 0u) == NNG_OK &&
          nng_msg_alloc(&beside[1], 0u) == NNG_OK, "no message to build");
    for (int i = 0; i < 2; i++) CHECK(nng_msg_append(beside[i], "beside", 7u) == NNG_OK, "%d", i);
    uint32_t size = 0u;
    while (nng_msg_append(longest, "x", 1u) == NNG_OK) size++;
    CHECK(size == 144u && nng_msg_len(longest) == 144, "%u bytes", size);
    for (int i = 0; i < 2; i++) {
        CHECK(nng_msg_len(beside[i]) == 7 && strcmp(nng_msg_body(beside[i]), "beside") == 0,
              "message %d changed", i);
    }
    nng_msg_t *none;
    CHECK(nng_msg_alloc(&none, 145u) == NNG_EINVAL, "145 bytes");
    CHECK(nng_msg_free(longest) == NNG_OK && nng_msg_free(longest) == NNG_EINVAL, "free twice");
    CHECK(nng_msg_free(beside[0]) == NNG_OK && nng_msg_free(beside[1]) == NNG_OK, "beside");
}

/* Random traffic between random tasks, against a list of messages. */
static void test_random_traffic_matches_model(void) {
    enum { LIVE = 600 };
    static struct { uint32_t from, dst, priority, number; } model[LIVE];
    uint32_t live = 0u, number = 0u, got_total = 0u, refused_total = 0u;
    open_all_domains();
    for (int step = 0; step < 200000; step++) {
        uint32_t dst = next_random() % MAX_DOMAINS;
        /* Phases with many messages and phases with many reads. */
        if (next_random() % 8u < ((step / 2000) % 2 ? 6u : 2u)) {
            uint32_t from = next_random() % MAX_DOMAINS, priority = next_random() % 3u;
            uint32_t used = 0u, not_high = 0u;
            for (uint32_t i = 0u; i < live; i++) {
                if (model[i].from != from || model[i].dst != dst) continue;
                used++;
                not_high += model[i].priority != PRIORITY_HIGH;
            }
            bool room = used < PLACES && (priority == PRIORITY_HIGH || not_high < PLACES_NOT_HIGH);
            int rc = send_as(from, priority, to[dst], number);
            CHECK(rc == (room ? 0 : FULL), "step %d: %d with %u of %u places", step, rc, used,
                  PLACES);
            if (room) {
                model[live].from = from;
                model[live].dst = dst;
                model[live].priority = priority;
                model[live++].number = number;
            } else {
                refused_total++;
            }
            number = (number + 1u) % 100000u;
        } else {
            uint32_t next = live;
            for (uint32_t i = 0u; i < live; i++) {
                if (model[i].dst == dst &&
                    (next == live || model[i].priority < model[next].priority)) next = i;
            }
            uint32_t want = next == live ? NOTHING : model[next].number;
            uint32_t got = receive_number(in[dst]);
            CHECK(got == want, "step %d: domain %u got %u, not %u", step, dst, got, want);
            if (next == live) continue;
            for (uint32_t i = next + 1u; i < live; i++) model[i - 1u] = model[i];
            live--;
            got_total++;
        }
    }
    CHECK(accepted == got_total + live && refused == refused_total, "%u and %u records",
          accepted, refused);
    CHECK(got_total > 10000u && refused_total > 10000u, "%u received, %u refused", got_total,
          refused_total);
    printf("  %u messages received, %u refused\n", got_total, refused_total);
}

#define RUN(test) do { test_##test(); printf("PASS: %s\n", #test); } while (0)

int main(void) {
    RUN(answer_goes_to_the_sender_of_the_read_message);
    RUN(new_channel_does_not_get_an_old_answer);
    RUN(random_answers_go_to_the_right_client);
    RUN(full_pair_stops_no_other_pair);
    RUN(urgent_messages_come_first);
    RUN(unknown_domain_has_no_places);
    RUN(each_inbox_gets_its_own_messages);
    RUN(closed_channel_leaves_no_messages);
    RUN(held_message_keeps_its_place);
    RUN(unknown_priority_is_low);
    RUN(dead_receiver_stops_no_other_receiver);
    RUN(dead_receiver_loses_its_turn);
    RUN(refused_message_keeps_the_turn);
    RUN(many_connections_count_as_one);
    RUN(late_answer_is_refused);
    RUN(only_accepted_messages_are_recorded);
    RUN(refused_answer_can_be_sent_again);
    RUN(longest_message_fits);
    RUN(random_traffic_matches_model);
    return 0;
}
