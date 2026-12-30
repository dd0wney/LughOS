/* Host tests for the domain matrix, which decides which security domain can
 * reach which.
 *
 * Links the object of the x86 kernel: see tests/host/i386/runtime.c.
 *
 * The matrix has one life: init, edges, seal. Nothing can bring it back to the
 * start, so these tests run in that order in one process.
 *
 * Build and run: make host-test
 */
#include <stdio.h>
#include <stdlib.h>
#include "auditor.h"
#include "domain_graph.h"

#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        printf("FAIL: %s:%d: %s: ", __FILE__, __LINE__, #cond); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        exit(1); \
    } \
} while (0)

#define PAIRS (MAX_DOMAINS * MAX_DOMAINS)

/* What each domain can reach, by the rules of the header. */
static uint32_t model[MAX_DOMAINS];

static uint32_t errors_logged;
static struct { uint32_t count, src, dst, added; int in_matrix; } records;

void log_message(log_level_t level, const char *format, ...) {
    (void)format;
    if (level == LOG_ERROR) errors_logged++;
}

void auditor_domain_edge(uint32_t src, uint32_t dst, uint32_t added) {
    records.count++;
    records.src = src;
    records.dst = dst;
    records.added = added;
    records.in_matrix = domain_edge_allowed(src, dst);
}

/* 32 and 40 are 0 and 8 to a shift that uses only five bits. */
static const uint32_t bad_ids[] = {
    MAX_DOMAINS, MAX_DOMAINS + 1u, 31u, 32u, 33u, 40u, 255u, 256u, 0x80000000u, UINT32_MAX,
};
#define BAD_IDS (sizeof(bad_ids) / sizeof(bad_ids[0]))

static void check_matrix(const char *when) {
    for (uint32_t src = 0; src < MAX_DOMAINS; src++) {
        for (uint32_t dst = 0; dst < MAX_DOMAINS; dst++) {
            int want = (int)(model[src] >> dst & 1u);
            CHECK(domain_edge_allowed(src, dst) == want, "%s: %u -> %u is not %d",
                  when, src, dst, want);
        }
    }
    for (size_t i = 0; i < BAD_IDS; i++) {
        for (uint32_t id = 0; id < MAX_DOMAINS; id++) {
            CHECK(domain_edge_allowed(bad_ids[i], id) == 0 &&
                  domain_edge_allowed(id, bad_ids[i]) == 0 &&
                  domain_edge_allowed(bad_ids[i], bad_ids[i]) == 0,
                  "%s: bad domain %u and domain %u", when, bad_ids[i], id);
        }
    }
}

/* A refusal gives its code and an error in the log. It writes no record and
 * leaves the matrix as it was. */
static void check_set_refused(const char *when, uint32_t src, uint32_t dst, int code) {
    uint32_t errors = errors_logged;
    records.count = 0;
    int rc = domain_edge_set(src, dst);
    CHECK(rc == code && records.count == 0u && errors_logged == errors + 1u,
          "%s: set %u -> %u: rc=%d records=%u errors=%u", when, src, dst, rc,
          records.count, errors_logged - errors);
}

static void check_bad_ids_refused(const char *when) {
    for (size_t i = 0; i < BAD_IDS; i++) {
        for (uint32_t id = 0; id < MAX_DOMAINS; id++) {
            check_set_refused(when, bad_ids[i], id, -1);
            check_set_refused(when, id, bad_ids[i], -1);
        }
        check_set_refused(when, bad_ids[i], bad_ids[i], -1);
    }
    check_matrix(when);
}

/* ── Tests ────────────────────────────────────────────────────── */

static void test_nothing_is_allowed_before_init(void) {
    check_matrix("before init");
}

static void test_init_gives_the_identity(void) {
    uint32_t errors = errors_logged;
    records.count = 0;
    domain_edges_init();
    for (uint32_t id = 0; id < MAX_DOMAINS; id++) model[id] = 1u << id;
    check_matrix("after init");
    CHECK(errors_logged == errors && records.count == 0u, "errors=%u records=%u",
          errors_logged - errors, records.count);
}

/* Half of the pairs, in a mixed order, so that the sealed matrix still has
 * edges that a faulty set could add. */
static void test_edges_match_model(void) {
    for (uint32_t i = 0; i < PAIRS / 2u; i++) {
        uint32_t pair = i * 37u % PAIRS;
        uint32_t src = pair / MAX_DOMAINS, dst = pair % MAX_DOMAINS;
        for (int again = 0; again < 2; again++) {
            records.count = 0;
            int rc = domain_edge_set(src, dst);
            CHECK(rc == 0 && records.count == 1u && records.src == src &&
                  records.dst == dst && records.added == 1u && records.in_matrix == 1,
                  "set %u -> %u: rc=%d, %u records, last %u -> %u added=%u in matrix=%d",
                  src, dst, rc, records.count, records.src, records.dst,
                  records.added, records.in_matrix);
            model[src] |= 1u << dst;
            check_matrix("after an edge");
        }
    }
}

static void test_bad_ids_are_refused(void) {
    check_bad_ids_refused("open matrix");
}

static void test_seal_refuses_every_edge(void) {
    for (int again = 0; again < 2; again++) {
        domain_edges_seal();
        check_matrix("after the seal");
        for (uint32_t pair = 0; pair < PAIRS; pair++) {
            check_set_refused("sealed matrix", pair / MAX_DOMAINS, pair % MAX_DOMAINS, -2);
        }
        check_bad_ids_refused("sealed matrix");
    }
}

int main(void) {
    static const struct { const char *name; void (*run)(void); } tests[] = {
        { "nothing_is_allowed_before_init", test_nothing_is_allowed_before_init },
        { "init_gives_the_identity", test_init_gives_the_identity },
        { "edges_match_model", test_edges_match_model },
        { "bad_ids_are_refused", test_bad_ids_are_refused },
        { "seal_refuses_every_edge", test_seal_refuses_every_edge },
    };
    for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        tests[i].run();
        printf("PASS: %s\n", tests[i].name);
    }
    return 0;
}
