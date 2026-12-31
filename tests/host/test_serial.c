/* Host test for the two serial ports of the kernel: the log and the audit
 * records. A port that is never ready must not stop the kernel, and what it
 * loses must be counted.
 *
 * It links the kernel's own i386 objects. They reach a serial chip only through
 * inb and outb, so the model below takes the place of both chips.
 */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "lugh.h"
#include "auditor.h"
#include "console.h"

#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        printf("FAIL: %s:%d: %s: ", __FILE__, __LINE__, #cond); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        exit(1); \
    } \
} while (0)

#define RECORD ((uint32_t)sizeof(auditor_record_t))
#define FOREVER UINT32_MAX
#define TOO_LONG 5000000u       /* tests of one port for one byte */

/* ── Model of the two chips ───────────────────────────────────── */

typedef struct {
    uint32_t accepts;           /* bytes until the port is stuck, or FOREVER */
    uint32_t delay;             /* tests of the port before each byte */
    uint32_t tests, all_tests;  /* since the last byte, and in total */
    uint32_t count;
    uint8_t  bytes[1u << 20];
} port_t;

static port_t log_port, audit_port;
static uint32_t interrupt_at;   /* an interrupt logs after so many bytes of the log */

static port_t *port_at(uint16_t address, uint16_t *reg) {
    *reg = address & 7u;
    uint16_t base = address & 0xFFF8u;
    CHECK(base == 0x3F8u || base == 0x2F8u, "port %u", address);
    return base == 0x3F8u ? &log_port : &audit_port;
}

static bool ready(const port_t *port) {
    return port->accepts > 0u && port->tests >= port->delay;
}

uint8_t inb(uint16_t address) {
    uint16_t reg;
    port_t *port = port_at(address, &reg);
    CHECK(reg == 5u, "read of register %u", reg);
    port->tests++;
    port->all_tests++;
    CHECK(port->tests < TOO_LONG, "the kernel still waits for port %u", address);
    return ready(port) ? 0x20u : 0u;
}

void outb(uint16_t address, uint8_t value) {
    static bool divisor[2];
    uint16_t reg;
    port_t *port = port_at(address, &reg);
    bool *latch = &divisor[port == &audit_port];
    if (reg == 3u) *latch = (value & 0x80u) != 0u;
    if (reg != 0u || *latch) return;
    CHECK(ready(port), "write to port %u, which is not ready", address);
    CHECK(port->count < sizeof(port->bytes), "the model is full");
    port->bytes[port->count++] = value;
    port->tests = 0u;
    if (port->accepts != FOREVER) port->accepts--;
    if (port == &log_port && interrupt_at != 0u && port->count == interrupt_at) {
        interrupt_at = 0u;
        log_message(LOG_INFO, "tick");
    }
}

/* ── What the objects need from the rest of the kernel ────────── */

task_t *current_task;

static uint64_t now;
uint64_t hw_get_jiffies(void) { return now; }

/* The log also writes to the screen of a PC, at this fixed address. */
static void map_screen(void) {
    const uint32_t args[6] = { 0xB8000u, 4096u, 3u /* read, write */,
                               0x32u /* private, fixed, anonymous */, UINT32_MAX, 0u };
    uint32_t result;
    __asm__ volatile("int $0x80" : "=a"(result) : "a"(90), "b"(args) : "memory");
    CHECK(result == 0xB8000u, "no memory for the screen");
}

/* ── Helpers ──────────────────────────────────────────────────── */

static uint32_t sent;           /* the number of the next record */

/* A record that carries its own number. */
static void send_record(void) {
    auditor_deny_info_t info;
    memset(&info, 0, sizeof(info));
    info.operation = sent++;
    auditor_deny(&info);
}

/* Read the audit stream from byte `at`, which holds record number `next`. A
 * record is there, or an OVERFLOW stands in its place and counts it. */
static uint32_t check_stream(uint32_t at, uint32_t next, const char *when) {
    CHECK((audit_port.count - at) % RECORD == 0u, "%s: the stream ends in a record", when);
    for (; at < audit_port.count; at += RECORD) {
        auditor_record_t rec;
        memcpy(&rec, &audit_port.bytes[at], RECORD);
        CHECK(rec.magic == AUDITOR_MAGIC, "%s: a cut record at byte %u", when, at);
        if (rec.record_type == AUDITOR_REC_OVERFLOW) {
            CHECK(rec.protocol == AUDITOR_LOST_AT_PORT && rec.operation > 0u,
                  "%s: source %u, %u lost", when, rec.protocol, rec.operation);
            next += rec.operation;
        } else {
            CHECK(rec.record_type == AUDITOR_REC_DENY && rec.operation == next,
                  "%s: type %u, record %u in place of %u", when, rec.record_type,
                  rec.operation, next);
            next++;
        }
    }
    return next;
}

static void start(void) {
    memset(&log_port, 0, sizeof(log_port));
    memset(&audit_port, 0, sizeof(audit_port));
    log_port.accepts = audit_port.accepts = FOREVER;
    send_record();              /* what an earlier test left behind goes out */
    audit_port.count = 0u;
    log_message(LOG_INFO, "start");
    log_port.count = 0u;
    log_port.all_tests = audit_port.all_tests = 0u;
}

static bool log_is(const char *text) {
    return log_port.count == strlen(text) && memcmp(log_port.bytes, text, log_port.count) == 0;
}

/* ── Tests ────────────────────────────────────────────────────── */

static void test_ready_ports_lose_nothing(void) {
    start();
    uint32_t first = sent;
    for (int i = 0; i < 100; i++) send_record();
    CHECK(check_stream(0u, first, "ready port") == sent, "records are missing");
    CHECK(audit_port.count == 100u * RECORD, "%u bytes", audit_port.count);
    log_message(LOG_INFO, "one %u", 1u);
    log_message(LOG_INFO, "two");
    CHECK(log_is("[00000000] one 1\n[00000000] two\n"), "log of %u bytes", log_port.count);
}

/* 50000 tests take longer than one byte at 38400 baud. */
static void test_slow_ports_lose_nothing(void) {
    start();
    uint32_t first = sent;
    log_port.delay = audit_port.delay = 50000u;
    for (int i = 0; i < 5; i++) send_record();
    CHECK(check_stream(0u, first, "slow port") == sent, "records are missing");
    CHECK(audit_port.count == 5u * RECORD, "%u bytes", audit_port.count);
    log_message(LOG_INFO, "slow");
    CHECK(log_is("[00000000] slow\n"), "log of %u bytes", log_port.count);
}

/* A stuck port takes no time from the other one. When it works again, it gets
 * the full time again. */
static void test_slow_port_beside_and_after_a_stuck_one(void) {
    start();
    uint32_t first = sent;
    log_port.accepts = 0u;
    log_message(LOG_INFO, "x");
    audit_port.delay = 50000u;
    for (int i = 0; i < 5; i++) send_record();
    CHECK(audit_port.count == 5u * RECORD, "beside: %u bytes", audit_port.count);

    audit_port.accepts = 0u;
    send_record();
    audit_port.accepts = FOREVER;
    audit_port.tests = 50000u;                          /* time passed */
    for (int i = 0; i < 5; i++) send_record();
    CHECK(check_stream(0u, first, "slow port") == sent, "records are missing");
    CHECK(audit_port.count == 11u * RECORD, "after: %u bytes", audit_port.count);
}

/* The kernel waits once. After that, a stuck port must cost almost nothing. */
static void test_stuck_ports_do_not_stop_the_kernel(void) {
    start();
    log_port.accepts = audit_port.accepts = 0u;
    send_record();
    log_message(LOG_INFO, "x");
    uint32_t audit_wait = audit_port.all_tests, log_wait = log_port.all_tests;
    for (int i = 0; i < 1000; i++) send_record();
    for (int i = 0; i < 1000; i++) log_message(LOG_INFO, "123456789");
    CHECK(audit_port.all_tests - audit_wait <= 1000u, "%u tests for 1000 records",
          audit_port.all_tests - audit_wait);
    CHECK(log_port.all_tests - log_wait <= 1000u * 22u, "%u tests for 1000 lines",
          log_port.all_tests - log_wait);
}

/* The port sticks after each possible number of bytes of three records. */
static void test_no_record_is_cut(void) {
    for (uint32_t bytes = 0u; bytes <= 3u * RECORD; bytes++) {
        start();
        uint32_t first = sent;
        audit_port.accepts = bytes;
        for (int i = 0; i < 10; i++) send_record();
        CHECK(audit_port.count == bytes, "%u bytes, not %u", audit_port.count, bytes);
        audit_port.accepts = FOREVER;
        send_record();
        CHECK(check_stream(0u, first, "stuck port") == sent,
              "stuck after %u bytes: records are missing and not counted", bytes);
        CHECK(audit_port.count >= 3u * RECORD, "stuck after %u bytes: no OVERFLOW", bytes);
    }
}

static uint32_t random_below(uint32_t limit) {
    static uint32_t state = 2463534242u;
    state ^= state << 13;
    state ^= state >> 17;
    state ^= state << 5;
    return state % limit;
}

static void test_random_runs_count_every_record(void) {
    uint32_t stuck = 0u, records = 0u;
    for (int run = 0; run < 300; run++) {
        start();
        uint32_t first = sent;
        for (int i = 0; i < 100; i++) {
            if (random_below(4u) == 0u) {
                audit_port.accepts = random_below(3u) == 0u ? 0u : random_below(200u);
                stuck++;
            }
            send_record();
        }
        audit_port.accepts = FOREVER;
        send_record();
        CHECK(check_stream(0u, first, "random run") == sent, "run %d", run);
        records += sent - first;
    }
    printf("  %u records, port stuck %u times\n", records, stuck);
}

/* The port takes only a few bytes for each record, and then it sticks again. The
 * reports of lost records must not push out all the real ones. This port is ready
 * at once or not at all, so one call must not cost more than one full wait. */
static void test_reports_leave_room_for_records(void) {
    for (uint32_t bytes = 1u; bytes <= 3u * RECORD; bytes++) {
        start();
        uint32_t first = sent, longest = 0u;
        for (int i = 0; i < 60; i++) {
            uint32_t before = audit_port.all_tests;
            audit_port.accepts = bytes;
            send_record();
            if (audit_port.all_tests - before > longest) longest = audit_port.all_tests - before;
        }
        CHECK(longest <= 100000u + 4u * RECORD, "%u bytes for each record: %u tests in one call",
              bytes, longest);
        audit_port.accepts = FOREVER;
        send_record();
        CHECK(check_stream(0u, first, "few bytes") == sent, "records are missing");
        uint32_t reports = 0u;
        for (uint32_t at = 0u; at < audit_port.count; at += RECORD) {
            auditor_record_t rec;
            memcpy(&rec, &audit_port.bytes[at], RECORD);
            reports = rec.record_type == AUDITOR_REC_OVERFLOW ? reports + 1u : 0u;
            CHECK(reports < 2u, "%u bytes for each record: only reports at byte %u of %u",
                  bytes, at, audit_port.count);
        }
    }
}

/* The same while a flood of messages keeps the ring full, so that each tick also
 * has lost messages to report. */
static void test_reports_leave_room_for_messages(void) {
    for (uint32_t bytes = 1u; bytes <= 3u * RECORD; bytes++) {
        start();
        ring_init(&ipc_ring);
        uint32_t pushed = 0u, refused = 0u;
        for (int tick = 0; tick < 40; tick++) {
            message_t msg;
            memset(&msg, 0, sizeof(msg));
            while (ring_push(&ipc_ring, &msg) == 1) pushed++;
            refused++;
            audit_port.accepts = bytes;
            auditor_tick();
        }
        const uint32_t flood = audit_port.count;
        audit_port.accepts = FOREVER;
        for (int tick = 0; tick < 20; tick++) auditor_tick();

        uint32_t messages = 0u, reports = 0u, others = 0u, at_port = 0u, in_ring = 0u;
        for (uint32_t at = 0u; at < audit_port.count; at += RECORD) {
            auditor_record_t rec;
            memcpy(&rec, &audit_port.bytes[at], RECORD);
            CHECK(at >= flood || messages + 2u >= reports / 2u,
                  "%u bytes for each tick: %u messages, %u reports", bytes, messages, reports);
            if (rec.record_type == AUDITOR_REC_MSG) messages++;
            else if (rec.record_type != AUDITOR_REC_OVERFLOW) others++;
            else {
                reports++;
                if (rec.protocol == AUDITOR_LOST_AT_PORT) at_port += rec.operation;
                else in_ring += rec.operation;
            }
        }
        CHECK(in_ring == refused, "%u bytes for each tick: the ring lost %u, not %u", bytes,
              refused, in_ring);
        /* The clock stands still, so there is no heartbeat. */
        uint32_t known = messages + at_port + others;
        CHECK(known == pushed, "%u bytes for each tick: %u of %u",
              bytes, known, pushed);
    }
}

/* A reader takes the heartbeats as the clock of the kernel, so they must not
 * depend on how often the main loop runs. */
static void test_heartbeats_follow_the_clock(void) {
    static const struct { uint32_t calls, ticks; } loops[] = {
        { 1u, 1u }, { 1u, 2u }, { 1u, 7u }, { 50u, 1u }, { 1000u, 1u },
    };
    for (size_t i = 0u; i < sizeof(loops) / sizeof(loops[0]); i++) {
        start();
        ring_init(&ipc_ring);
        const uint64_t began = now;
        uint64_t last = began;
        uint32_t beats = 0u, seen = audit_port.count;
        while (now - began < 1000u) {
            for (uint32_t call = 0u; call < loops[i].calls; call++) auditor_tick();
            for (; seen < audit_port.count; seen += RECORD, beats++) {
                CHECK(beats == 0u || now - last >= 100u, "loop %zu: a beat after %u ticks", i,
                      (uint32_t)(now - last));
                last = now;
            }
            now += loops[i].ticks;
        }
        CHECK(beats >= 9u && beats <= 11u, "loop %zu: %u beats in 1000 ticks", i, beats);
        /* The beats of a long pause do not come later all at once. */
        now += 1000u;
        for (int call = 0; call < 5; call++) auditor_tick();
        CHECK(audit_port.count - seen == RECORD, "loop %zu: %u bytes after a pause", i,
              audit_port.count - seen);
    }
}

/* The number of messages that a full ring lost must not count as one record. */
static void test_ring_overflow_waits_for_the_port(void) {
    start();
    audit_port.accepts = 0u;
    send_record();
    ipc_ring.overflow = 7u;
    auditor_tick();
    ipc_ring.overflow += 2u;
    auditor_tick();
    audit_port.accepts = FOREVER;
    auditor_tick();
    CHECK(audit_port.count >= 2u * RECORD, "%u bytes", audit_port.count);
    auditor_record_t rec;
    memcpy(&rec, &audit_port.bytes[audit_port.count - RECORD], RECORD);
    CHECK(rec.record_type == AUDITOR_REC_OVERFLOW && rec.protocol == AUDITOR_LOST_IN_RING &&
          rec.operation == 9u, "type %u, source %u, %u lost", rec.record_type, rec.protocol,
          rec.operation);
    CHECK(ipc_ring.overflow == 0u, "%u reported twice", ipc_ring.overflow);
}

/* The reset of a damaged ring must not delete a number that still waits. */
static void test_ring_damage_keeps_the_overflow(void) {
    start();
    audit_port.accepts = 0u;
    send_record();
    ipc_ring.overflow = 500u;
    ipc_ring.head = IPC_RING_CAPACITY;
    auditor_tick();
    CHECK(ring_damaged(&ipc_ring) == 0, "the ring is still damaged");
    audit_port.accepts = FOREVER;
    auditor_tick();
    auditor_record_t rec;
    memcpy(&rec, &audit_port.bytes[audit_port.count - RECORD], RECORD);
    CHECK(rec.record_type == AUDITOR_REC_OVERFLOW && rec.protocol == AUDITOR_LOST_IN_RING &&
          rec.operation == 500u, "type %u, source %u, %u lost", rec.record_type, rec.protocol,
          rec.operation);
}

/* The log says how many bytes it lost, before the next complete line. */
static void test_log_counts_lost_bytes(void) {
    start();
    log_port.accepts = 14u;
    log_message(LOG_INFO, "abcdef");                    /* 18 bytes: 4 lost */
    console_write("user\n", 5u);                        /* the same port: 5 lost */
    log_port.accepts = FOREVER;
    log_message(LOG_INFO, "back");
    log_message(LOG_INFO, "end");
    CHECK(log_is("[00000000] abc\n[log port not ready: 9 bytes lost]\n"
                 "[00000000] back\n[00000000] end\n"), "log of %u bytes", log_port.count);
}

/* The timer interrupt of x86 also logs. It can come in each byte of a report. */
static void test_interrupt_does_not_repeat_the_report(void) {
    static const char report[] = " bytes lost]";
    const uint32_t size = sizeof(report) - 1u;
    for (uint32_t at = 1u; at <= 37u; at++) {
        start();
        log_port.accepts = 0u;
        log_message(LOG_INFO, "abcdef");
        log_port.accepts = FOREVER;
        interrupt_at = at;
        log_message(LOG_INFO, "back");
        CHECK(interrupt_at == 0u, "no interrupt at byte %u", at);
        uint32_t reports = 0u;
        for (uint32_t i = 0u; i + size <= log_port.count; i++) {
            if (memcmp(&log_port.bytes[i], report, size) == 0) reports++;
        }
        /* The line of the interrupt can cut the report in two. */
        CHECK(reports <= 1u, "interrupt at byte %u: %u reports", at, reports);
    }
}

/* The port sticks again in each byte of that report. A cut report comes again,
 * and it then also counts its own lost bytes. */
static void test_cut_report_is_repeated(void) {
    static const char report[] = "\n[log port not ready: 18 bytes lost]\n";
    const uint32_t whole = sizeof(report) - 1u, line = 13u;
    for (uint32_t bytes = 0u; bytes < whole + line; bytes++) {
        start();
        log_port.accepts = 0u;
        log_message(LOG_INFO, "abcdef");                /* 18 bytes */
        log_port.accepts = bytes;
        log_message(LOG_INFO, "x");                     /* the report, and 13 bytes */
        CHECK(log_port.count == bytes, "%u bytes, not %u", log_port.count, bytes);
        log_port.accepts = FOREVER;
        log_message(LOG_INFO, "back");

        /* At first the kernel only tests if the port takes the empty line. */
        uint32_t lost = bytes == 0u ? 18u + line
                      : bytes < whole ? 18u + whole - bytes + line
                      : whole + line - bytes;
        char last[] = "\n[log port not ready: 00 bytes lost]\n[00000000] back\n";
        char *number = &last[22];           /* the digits 00 */
        uint32_t size = sizeof(last) - 1u;
        number[0] = (char)('0' + lost / 10u);
        number[1] = (char)('0' + lost % 10u);
        if (lost < 10u) {
            memmove(number, number + 1, strlen(number + 1) + 1u);
            size--;
        }
        CHECK(log_port.count == bytes + size &&
              memcmp(&log_port.bytes[bytes], last, size) == 0,
              "cut after %u bytes: the next report does not count %u", bytes, lost);
    }
}

#define RUN(test) do { test_##test(); printf("PASS: %s\n", #test); } while (0)

int main(void) {
    map_screen();
    log_port.accepts = audit_port.accepts = FOREVER;
    auditor_init();
    RUN(ready_ports_lose_nothing);
    RUN(slow_ports_lose_nothing);
    RUN(slow_port_beside_and_after_a_stuck_one);
    RUN(stuck_ports_do_not_stop_the_kernel);
    RUN(no_record_is_cut);
    RUN(random_runs_count_every_record);
    RUN(reports_leave_room_for_records);
    RUN(reports_leave_room_for_messages);
    RUN(heartbeats_follow_the_clock);
    RUN(ring_overflow_waits_for_the_port);
    RUN(ring_damage_keeps_the_overflow);
    RUN(log_counts_lost_bytes);
    RUN(interrupt_does_not_repeat_the_report);
    RUN(cut_report_is_repeated);
    return 0;
}
