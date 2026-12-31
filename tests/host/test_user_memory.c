/* Host test for the memory of user programs (kernel/mm/user_memory.c) and for the
 * loader (kernel/user.c). It links the objects of the x86 kernel.
 *
 * It reads the page tables as the CPU does, by the rules of the Intel manual, and
 * compares them with a simple model. The frames are real memory of this process.
 * A frame holds garbage until the kernel clears it.
 *
 * Build and run: make host-test
 */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "lugh.h"
#include "capabilities.h"
#include "interrupt.h"
#include "memory.h"

#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        printf("FAIL: %s:%d: %s: ", __FILE__, __LINE__, #cond); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        exit(1); \
    } \
} while (0)

#define PAGE       4096u
#define BASE       MM_USER_LOAD_BASE
#define PAGES      1024u            /* of the user part, 4 MB */
#define FRAMES     200u

static uint32_t random_state = 1u;
static uint32_t random_below(uint32_t n) {
    random_state ^= random_state << 13;
    random_state ^= random_state >> 17;
    random_state ^= random_state << 5;
    return random_state % n;
}

/* ── The rest of the kernel ───────────────────────────────────── */

static uint8_t frames[FRAMES][PAGE] __attribute__((aligned(4096)));
static bool in_use[FRAMES];
static uint32_t used, limit = FRAMES;       /* the pool is empty at this limit */

uint32_t alloc_frame(void) {
    if (used >= limit) return 0u;
    uint32_t i = random_below(FRAMES);
    while (in_use[i]) i = (i + 1u) % FRAMES;
    in_use[i] = true;
    used++;
    memset(frames[i], 0xA5, PAGE);
    return (uint32_t)(uintptr_t)frames[i];
}

static uint32_t frame_index(uint32_t frame) {
    uint32_t offset = frame - (uint32_t)(uintptr_t)frames;
    CHECK(offset < sizeof(frames) && offset % PAGE == 0u, "%u is not a frame", frame);
    CHECK(in_use[offset / PAGE], "the frame %u is free", offset / PAGE);
    return offset / PAGE;
}

static uint32_t mapped;                     /* the memory that the CPU uses */
void user_memory_use(uint32_t memory) { mapped = memory; }

void free_frame(uint32_t frame) {
    uint32_t i = frame_index(frame);
    CHECK(mapped == 0u, "a frame returns while user memory is mapped");
    in_use[i] = false;
    used--;
}

void log_message(log_level_t level, const char *format, ...) { (void)level; (void)format; }
spl_t spl0(void) { return 0u; }

static task_t tasks[10];
task_t *current_task = &tasks[0];
task_t *task_table(void) { return tasks; }

static task_entry_fn started;
int task_start(task_t *t, task_entry_fn entry) { (void)t; started = entry; return 0; }

static uint32_t entered_at, entered_stack;
static void *after_entry[5];                /* the kernel does not get the CPU back */
void enter_user_mode(uint32_t eip, uint32_t esp) {
    entered_at = eip;
    entered_stack = esp;
    __builtin_longjmp(after_entry, 1);
}

static int next_channel = 3, closed_channel = -1;
static uint32_t channel_domain, channel_rights;
int ipc_create_channel(uint32_t level, uint32_t domain, uint32_t rights, int protocol) {
    (void)level;
    (void)protocol;
    channel_domain = domain;
    channel_rights = rights;
    return next_channel;
}
int ipc_close_channel(int channel) { closed_channel = channel; return 0; }

/* ── What the CPU sees ────────────────────────────────────────── */

enum { NO_ACCESS, READ, READ_WRITE };

static int cpu_access(uint32_t memory, uint32_t page, uint32_t *frame) {
    uint32_t entry = ((const uint32_t *)(uintptr_t)memory)[page];
    if ((entry & 1u) == 0u) return NO_ACCESS;       /* present */
    CHECK((entry & 4u) != 0u, "page %u is only for the kernel", page);
    CHECK((entry & 0xF98u) == 0u, "page %u: reserved bits in %u", page, entry);
    *frame = entry & 0xFFFFF000u;
    return (entry & 2u) != 0u ? READ_WRITE : READ;
}

/* ── Maps ─────────────────────────────────────────────────────── */

struct model { uint32_t memory; int access[PAGES]; uint32_t frame[PAGES]; };

static void check_map(const struct model *m) {
    for (uint32_t page = 0u; page < PAGES; page++) {
        uint32_t frame = 0u;
        int access = cpu_access(m->memory, page, &frame);
        CHECK(access == m->access[page], "page %u: %d, not %d", page, access, m->access[page]);
        CHECK(access == NO_ACCESS || frame == m->frame[page], "page %u: wrong frame", page);
    }
}

static bool model_has(const struct model *m, uint32_t addr, uint32_t size, uint32_t align) {
    if (addr % align != 0u) return false;
    if (size == 0u) return addr >= BASE && addr <= BASE + PAGES * PAGE;
    uint64_t end = (uint64_t)addr + size;
    if (addr < BASE || end > BASE + PAGES * PAGE) return false;
    for (uint64_t at = addr / PAGE * PAGE; at < end; at += PAGE) {
        if (m->access[((uint32_t)at - BASE) / PAGE] == NO_ACCESS) return false;
    }
    return true;
}

static void check_has(const struct model *m) {
    static const uint32_t sizes[] = { 0u, 1u, 2u, 40u, 144u, 1024u, PAGE, PAGE + 1u, 3u * PAGE };
    uint32_t page = random_below(PAGES + 4u);
    uint32_t addr = BASE - 2u * PAGE + page * PAGE + random_below(3u) * (PAGE / 2u) -
                    random_below(200u);
    uint32_t size = sizes[random_below(sizeof(sizes) / sizeof(sizes[0]))];
    uint32_t align = 1u << random_below(4u);
    if (random_below(4u) != 0u) addr &= ~(align - 1u);
    CHECK(user_memory_has(m->memory, addr, size, align) == model_has(m, addr, size, align),
          "address %u, %u bytes, alignment %u", addr, size, align);
}

static void test_map_matches_model(void) {
    static struct model models[3];
    uint32_t yes = 0u, no = 0u;
    for (uint32_t run = 0u; run < 60u; run++) {
        limit = 20u + random_below(FRAMES - 20u);
        for (uint32_t i = 0u; i < 3u; i++) {
            memset(&models[i], 0, sizeof(models[i]));
            models[i].memory = user_memory_new();
            CHECK(models[i].memory != 0u, "no memory");
        }
        for (uint32_t step = 0u; step < 300u; step++) {
            struct model *m = &models[random_below(3u)];
            /* Pages close together, so that a buffer often touches two of them. */
            uint32_t page = random_below(2u) == 0u ? random_below(40u)
                                                   : PAGES - 1u - random_below(40u);
            bool writable = random_below(2u) == 0u;
            bool full = used == limit;
            uint32_t before = used;
            uint32_t frame = user_memory_add(m->memory, BASE + page * PAGE, writable);
            if (full || m->access[page] != NO_ACCESS) {
                CHECK(frame == 0u && used == before, "page %u twice, or no free frame", page);
            } else {
                CHECK(frame != 0u && used == before + 1u, "page %u", page);
                for (uint32_t i = 0u; i < PAGE; i++) {
                    CHECK(frames[frame_index(frame)][i] == 0u, "byte %u is not clean", i);
                }
                m->access[page] = writable ? READ_WRITE : READ;
                m->frame[page] = frame;
            }
            for (uint32_t i = 0u; i < 20u; i++) check_has(m);
            if (user_memory_has(m->memory, BASE + page * PAGE, PAGE, 1u)) yes++; else no++;
        }
        for (uint32_t i = 0u; i < 3u; i++) check_map(&models[i]);
        for (uint32_t i = 0u; i < 3u; i++) user_memory_free(models[i].memory);
        CHECK(used == 0u, "%u frames did not return", used);
    }
    CHECK(yes > 1000u && no > 100u, "the runs are one-sided: %u and %u", yes, no);
    limit = FRAMES;
}

static void test_bad_pages_are_refused(void) {
    uint32_t memory = user_memory_new();
    const uint32_t bad[] = { 0u, BASE - PAGE, BASE + PAGES * PAGE, BASE + 1u, BASE + PAGE / 2u,
                             UINT32_MAX - PAGE + 1u };
    for (uint32_t i = 0u; i < sizeof(bad) / sizeof(bad[0]); i++) {
        CHECK(user_memory_add(memory, bad[i], true) == 0u && used == 1u, "page %u", bad[i]);
    }
    CHECK(user_memory_add(0u, BASE, true) == 0u && used == 1u, "no memory");
    CHECK(!user_memory_has(0u, BASE, 1u, 1u), "no memory, but it can be read");
    user_memory_free(0u);
    user_memory_free(memory);
    CHECK(used == 0u, "%u frames", used);
    limit = 0u;
    CHECK(user_memory_new() == 0u, "no free frame");
    limit = FRAMES;
}

/* ── Programs ─────────────────────────────────────────────────── */

enum { MARK, READ_ONLY, IN_FILE, IN_MEMORY };
#define MARK_VALUE   0x4847554Cu
#define STACK_PAGES  4u
#define STACK_FIRST  ((MM_USER_STACK_TOP - BASE) / PAGE - STACK_PAGES)
#define IMAGE_PAGES  (64u - 1u - STACK_PAGES)

/* The linker gives an image any address, so this one is not aligned. */
static uint8_t image_store[IMAGE_PAGES * PAGE + 2u * PAGE + 1u];
static uint8_t *const image = &image_store[1];

static uint32_t make_image(uint32_t read_only, uint32_t in_file, uint32_t in_memory) {
    const uint32_t header[4] = { MARK_VALUE, read_only, in_file, in_memory };
    for (uint32_t i = 0u; i < sizeof(image_store) - 1u; i++) image[i] = (uint8_t)(i * 7u + 1u);
    memcpy(image, header, sizeof(header));
    return in_file;
}

static void end(task_t *t) {
    current_task = t;
    user_switch(t);
    closed_channel = -1;
    user_end();
    CHECK(mapped == 0u && used == 0u, "%u frames after the end", used);
    CHECK(!user_can_read(BASE, 1u, 1u) && user_channel() == -1, "after the end");
    current_task = &tasks[0];
}

/* The rule for a good image, written in a different way than in the loader. */
static bool image_is_good(uint32_t mark, uint32_t read_only, uint32_t in_file, uint32_t in_memory,
                          uint32_t size) {
    if (mark != MARK_VALUE) return false;
    if (read_only == 0u || read_only % PAGE != 0u) return false;
    if (in_file != size || read_only > in_file || in_file > in_memory) return false;
    return in_memory <= IMAGE_PAGES * PAGE;
}

static void check_loaded(task_t *t, uint32_t read_only, uint32_t in_file, uint32_t in_memory) {
    CHECK(mapped == 0u, "the kernel task has user memory");
    user_switch(t);
    CHECK(mapped != 0u, "no memory");
    uint32_t pages = (in_memory + PAGE - 1u) / PAGE;
    CHECK(used == pages + STACK_PAGES + 1u && used <= 64u, "%u frames", used);
    for (uint32_t page = 0u; page < PAGES; page++) {
        uint32_t frame = 0u;
        int want = page < read_only / PAGE ? READ
                 : page < pages || (page >= STACK_FIRST && page < STACK_FIRST + STACK_PAGES)
                 ? READ_WRITE : NO_ACCESS;
        int access = cpu_access(mapped, page, &frame);
        CHECK(access == want, "page %u: %d, not %d", page, access, want);
        if (access == NO_ACCESS) continue;
        const uint8_t *bytes = frames[frame_index(frame)];
        for (uint32_t i = 0u; i < PAGE; i++) {
            uint32_t at = page * PAGE + i;
            uint8_t byte = at < in_file ? image[at] : 0u;
            CHECK(bytes[i] == byte, "page %u, byte %u: %u, not %u", page, i, bytes[i], byte);
        }
    }
}

static void test_program_gets_its_pages(void) {
    for (uint32_t run = 0u; run < 200u; run++) {
        uint32_t read_only = (1u + random_below(10u)) * PAGE;
        uint32_t in_file = read_only + (run % 3u == 0u ? 0u : random_below(5u * PAGE));
        uint32_t in_memory = in_file + (run % 4u == 0u ? 0u : random_below(20u * PAGE));
        task_t *t = &tasks[1u + random_below(MAX_RUNNABLE - 1u)];
        CHECK(user_load(t, image, make_image(read_only, in_file, in_memory)) == 0, "load");
        check_loaded(t, read_only, in_file, in_memory);
        end(t);
    }
    const uint32_t most = IMAGE_PAGES * PAGE;
    CHECK(user_load(&tasks[1], image, make_image(PAGE, most, most)) == 0, "the largest file");
    check_loaded(&tasks[1], PAGE, most, most);
    end(&tasks[1]);
}

static void test_bad_images_are_refused(void) {
    const uint32_t most = IMAGE_PAGES * PAGE;
    const uint32_t values[] = { 0u, 1u, 15u, 16u, PAGE - 1u, PAGE, PAGE + 1u, PAGE + 100u,
                                2u * PAGE, most - 1u, most, most + 1u, most + PAGE,
                                0x80000000u, UINT32_MAX - PAGE + 1u, UINT32_MAX };
    const uint32_t count = sizeof(values) / sizeof(values[0]);
    uint32_t good = 0u, bad = 0u;
    for (uint32_t a = 0u; a < count; a++) for (uint32_t b = 0u; b < count; b++)
    for (uint32_t c = 0u; c < count; c++) for (uint32_t d = 0u; d < count; d++) {
        if (values[d] > sizeof(image_store) - 1u) continue;     /* the real size */
        const uint32_t header[4] = { MARK_VALUE, values[a], values[b], values[c] };
        memcpy(image, header, sizeof(header));
        bool want = image_is_good(MARK_VALUE, values[a], values[b], values[c], values[d]);
        int rc = user_load(&tasks[1], image, values[d]);
        CHECK(rc == (want ? 0 : -1), "%u, %u, %u and %u: %d", values[a], values[b], values[c],
              values[d], rc);
        if (want) { good++; end(&tasks[1]); } else { bad++; }
        CHECK(used == 0u, "%u frames after a refused image", used);
    }
    CHECK(good > 10u && bad > 1000u, "%u good and %u bad images", good, bad);

    uint32_t size = make_image(PAGE, PAGE, PAGE);
    for (uint32_t bit = 0u; bit < 32u; bit++) {
        image[bit / 8u] ^= (uint8_t)(1u << (bit % 8u));
        CHECK(user_load(&tasks[1], image, size) == -1 && used == 0u, "mark, bit %u", bit);
        image[bit / 8u] ^= (uint8_t)(1u << (bit % 8u));
    }
    CHECK(user_load(&tasks[1], NULL, size) == -1 && user_load(NULL, image, size) == -1, "NULL");
    CHECK(user_load(&tasks[MAX_RUNNABLE], image, size) == -1 && used == 0u, "no kernel stack");
    CHECK(user_load(&tasks[0], image, size) == -1 && used == 0u, "the kernel task");
    CHECK(user_load(&tasks[1], image, size) == 0, "a good image");
    uint32_t before = used;
    CHECK(user_load(&tasks[1], image, size) == -1 && used == before, "twice for one task");
    end(&tasks[1]);
}

/* The pool gets empty at each possible place of the load. */
static void test_failed_load_returns_its_frames(void) {
    uint32_t size = make_image(2u * PAGE, 3u * PAGE, 5u * PAGE);
    for (limit = 0u; limit < 1u + 5u + STACK_PAGES; limit++) {
        CHECK(user_load(&tasks[1], image, size) == -1, "%u frames are not sufficient", limit);
        CHECK(used == 0u, "limit %u: %u frames did not return", limit, used);
    }
    CHECK(user_load(&tasks[1], image, size) == 0, "%u frames are sufficient", limit);
    end(&tasks[1]);
    limit = FRAMES;
}

/* Each task has its own values. */
static void test_programs_are_separate(void) {
    uint32_t memory[MAX_RUNNABLE] = { 0u };
    uint32_t size = make_image(PAGE, PAGE, PAGE + 1u);
    for (uint32_t i = 1u; i < MAX_RUNNABLE; i++) {
        tasks[i].domain = i;
        tasks[i].cap_mask = i % 2u == 0u ? CAP_IPC_SEND : 0u;
        CHECK(user_load(&tasks[i], image, size) == 0 && user_start(&tasks[i]) == 0, "%u", i);
        current_task = &tasks[i];
        CHECK(user_channel() == -1, "task %u has the channel of a different one", i);
        next_channel = (int)(i + 4u);
        entered_at = entered_stack = 0u;
        if (__builtin_setjmp(after_entry) == 0) started();
        CHECK(entered_at == BASE + 16u && entered_stack == MM_USER_STACK_TOP, "start at %u, %u",
              entered_at, entered_stack);
        CHECK(channel_domain == i && channel_rights == tasks[i].cap_mask,
              "task %u: a channel with domain %u and rights %u", i, channel_domain, channel_rights);
        user_switch(&tasks[i]);
        memory[i] = mapped;
        for (uint32_t j = 1u; j < i; j++) CHECK(memory[j] != mapped, "%u and %u share", i, j);
    }
    for (uint32_t i = 1u; i < MAX_RUNNABLE; i++) {
        user_switch(&tasks[i]);
        CHECK(mapped == memory[i], "the memory of task %u", i);
        current_task = &tasks[i];
        CHECK(user_channel() == (int)(i + 4u), "task %u: channel %d", i, user_channel());
        CHECK(user_can_read(BASE, 1u, 1u) && !user_can_read(BASE + 2u * PAGE, 1u, 1u), "read");
        user_switch(&tasks[0]);
        CHECK(mapped == 0u, "the kernel task has user memory");
        user_switch(&tasks[MAX_RUNNABLE]);
        CHECK(mapped == 0u, "a task without a stack has user memory");
    }
    current_task = &tasks[0];
    CHECK(user_channel() == -1 && !user_can_read(BASE, 1u, 1u), "the kernel task");
    user_end();
    CHECK(used == (MAX_RUNNABLE - 1u) * 7u, "the end of a kernel task changed a program");
    for (uint32_t i = 1u; i < MAX_RUNNABLE; i++) {
        current_task = &tasks[i];
        user_switch(current_task);
        user_end();
        CHECK(closed_channel == (int)(i + 4u), "channel %d stays open", (int)(i + 4u));
        CHECK(used == (MAX_RUNNABLE - 1u - i) * 7u, "%u frames in use", used);
    }
    CHECK(user_start(&tasks[1]) == -1, "a start without a program");
    current_task = &tasks[0];
}

int main(void) {
    static const struct { const char *name; void (*run)(void); } tests[] = {
        { "map_matches_model", test_map_matches_model },
        { "bad_pages_are_refused", test_bad_pages_are_refused },
        { "program_gets_its_pages", test_program_gets_its_pages },
        { "bad_images_are_refused", test_bad_images_are_refused },
        { "failed_load_returns_its_frames", test_failed_load_returns_its_frames },
        { "programs_are_separate", test_programs_are_separate },
    };
    for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        tests[i].run();
        printf("PASS: %s\n", tests[i].name);
    }
    return 0;
}
