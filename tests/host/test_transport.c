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

/* The heap of kernel/mm/memory.c: 32 blocks of each size. */
static struct { bool used; uint32_t bytes[64]; } heap[2][32];

void *alloc_memory(size_t size) {
    CHECK(size <= 256u, "%zu bytes", size);
    for (int i = 0; i < 32; i++) {
        if (heap[size > 64u][i].used) continue;
        heap[size > 64u][i].used = true;
        return heap[size > 64u][i].bytes;
    }
    return NULL;
}

void free_memory(void *ptr) {
    for (int i = 0; i < 64; i++) {
        if (ptr == heap[i / 32][i % 32].bytes) heap[i / 32][i % 32].used = false;
    }
}

static task_t task = { .cap_mask = CAP_ALL };
task_t *current_task = &task;
task_t *task_find(uint32_t id) { (void)id; return NULL; }
task_t *task_table(void) { return NULL; }
int task_table_count(void) { return 0; }

volatile uint8_t auditor_enabled = 1;
ipc_ring_t ipc_ring;
int ring_push(ipc_ring_t *ring, const message_t *msg) { (void)ring; (void)msg; return 1; }
void auditor_deny(const auditor_deny_info_t *info) { (void)info; }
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
uint64_t hw_get_jiffies(void) { return 0u; }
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

static int open_channel(uint32_t domain, int protocol) {
    int channel = ipc_create_channel(0u, domain, CAP_ALL, protocol);
    CHECK(channel >= 0, "error %d", channel);
    return channel;
}

/* The operation is the number of the message. */
static int send_number(int channel, uint32_t number) {
    message_t msg;
    memset(&msg, 0, sizeof(msg));
    msg.priority = PRIORITY_MEDIUM;
    msg.operation = 0x1000u + number;
    return ipc_send(channel, &msg);
}

#define NOTHING UINT32_MAX

static uint32_t receive_number(int channel) {
    message_t msg;
    int rc = ipc_recv(channel, &msg, true);
    if (rc == -3) return NOTHING;
    CHECK(rc == 0, "error %d", rc);
    return msg.operation - 0x1000u;
}

/* The two patterns with an answer. */
static const struct { const char *name; int asks, answers; } patterns[] = {
    { "request", NNG_PROTO_REQ0, NNG_PROTO_REP0 },
    { "survey", NNG_PROTO_SURVEYOR0, NNG_PROTO_RESPONDENT0 },
};
#define PATTERNS (sizeof(patterns) / sizeof(patterns[0]))

/* ── Tests ────────────────────────────────────────────────────── */

static void test_answer_goes_to_the_sender_of_the_read_message(void) {
    for (size_t p = 0u; p < PATTERNS; p++) {
        init_ipc();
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
                init_ipc();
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
    enum { CLIENTS = 5, WAITING = 16 };
    uint32_t answers = 0u, refused = 0u;
    for (size_t p = 0u; p < PATTERNS; p++) {
        init_ipc();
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
            if (action < 4u && last - first < WAITING / 2u) {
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
                if (open) answers++; else refused++;
            }
        }
    }
    CHECK(answers > 1000u && refused > 1000u, "%u answers, %u refused", answers, refused);
    printf("  %u answers, %u to a closed channel\n", answers, refused);
}

#define RUN(test) do { test_##test(); printf("PASS: %s\n", #test); } while (0)

int main(void) {
    RUN(answer_goes_to_the_sender_of_the_read_message);
    RUN(new_channel_does_not_get_an_old_answer);
    RUN(random_answers_go_to_the_right_client);
    return 0;
}
