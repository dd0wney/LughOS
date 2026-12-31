/* User programs: see include/lugh.h. */
#include "lugh.h"
#include "interrupt.h"
#include "memory.h"
#include "nngcompat.h"

int ipc_create_channel(uint32_t security_level, uint32_t domain,
                       uint32_t cap_mask, int protocol);
int ipc_close_channel(int channel_id);

/* The first words of an image. user/linker_user.ld writes them, and the code of
 * the program follows. */
typedef struct {
    uint32_t mark;
    uint32_t read_only;     /* bytes of code and constants, in whole pages */
    uint32_t in_file;       /* bytes in the image */
    uint32_t in_memory;     /* the same, and the data that starts as zero */
} image_header_t;

#define IMAGE_MARK   0x4847554Cu    /* "LUGH" */
#define ENTRY_POINT  (MM_USER_LOAD_BASE + (uint32_t)sizeof(image_header_t))
#define STACK_BOTTOM (MM_USER_STACK_TOP - MM_USER_STACK_SIZE)

/* One frame of the limit is for the table. */
#define IMAGE_MAX    ((MM_USER_FRAMES_MAX - 1u) * MM_FRAME_SIZE - MM_USER_STACK_SIZE)

/* At least one page stays free below the stack, and one above it. */
_Static_assert(MM_USER_LOAD_BASE + IMAGE_MAX < STACK_BOTTOM &&
               MM_USER_STACK_TOP < MM_USER_REGION_END,
               "the stack must not touch other memory");
_Static_assert((MAX_RUNNABLE - 1u) * MM_USER_FRAMES_MAX <= MM_FRAME_POOL_FRAMES,
               "a program could use the frames of a different one");

/* What a program has, for each task with a kernel stack. This is not in task_t,
 * because a user program gives the kernel a task_t in SYS_CREATE_TASK. */
typedef struct {
    uint32_t memory;        /* 0 = this task has no program */
    int channel;            /* -1 = not open */
} program_t;

static program_t programs[MAX_RUNNABLE];

static size_t slot_of(const task_t* t) {
    return ((uintptr_t)t - (uintptr_t)task_table()) / sizeof(task_t);
}

/* Returns NULL if t cannot have a program, or does not have one now. */
static program_t* program_of(const task_t* t) {
    const size_t slot = slot_of(t);
    return slot < MAX_RUNNABLE && programs[slot].memory != 0u ? &programs[slot] : NULL;
}

/* ── Load ──────────────────────────────────────────────────────── */

static bool header_is_valid(const image_header_t* h, size_t size) {
    return h->mark == IMAGE_MARK &&
           h->read_only != 0u && h->read_only % MM_FRAME_SIZE == 0u &&
           h->read_only <= h->in_file && h->in_file == size &&
           h->in_file <= h->in_memory && h->in_memory <= IMAGE_MAX;
}

/* Give the memory all pages of a program. False = a frame was missing. */
static bool add_program(uint32_t memory, const uint8_t* image, const image_header_t* h) {
    for (uint32_t at = 0u; at < h->in_memory; at += MM_FRAME_SIZE) {
        const uint32_t frame =
            user_memory_add(memory, MM_USER_LOAD_BASE + at, at >= h->read_only);
        if (frame == 0u) return false;
        if (at >= h->in_file) continue;
        const uint32_t left = h->in_file - at;
        memcpy((void*)(uintptr_t)frame, image + at,
               left < MM_FRAME_SIZE ? left : MM_FRAME_SIZE);
    }
    for (uint32_t page = STACK_BOTTOM; page < MM_USER_STACK_TOP; page += MM_FRAME_SIZE) {
        if (user_memory_add(memory, page, true) == 0u) return false;
    }
    return true;
}

int user_load(task_t* t, const void* image, size_t size) {
    const size_t slot = slot_of(t);
    if (slot == 0u || slot >= MAX_RUNNABLE || programs[slot].memory != 0u) {
        log_message(LOG_ERROR, "user_load: this task cannot have a program\n");
        return -1;
    }
    image_header_t header;
    if (image == NULL || size < sizeof(header)) {
        log_message(LOG_ERROR, "user_load: the image has no header\n");
        return -1;
    }
    memcpy(&header, image, sizeof(header));     /* the image can be misaligned */
    if (!header_is_valid(&header, size)) {
        log_message(LOG_ERROR, "user_load: the header of the image is not valid\n");
        return -1;
    }
    const uint32_t memory = user_memory_new();
    if (memory == 0u || !add_program(memory, image, &header)) {
        log_message(LOG_ERROR, "user_load: no memory for the program\n");
        user_memory_free(memory);
        return -1;
    }
    programs[slot] = (program_t){ .memory = memory, .channel = -1 };
    return 0;
}

/* ── Run ───────────────────────────────────────────────────────── */

/* The kernel side of a user program, on the kernel stack of its task. */
static void run_program(void) {
    (void)spl0();   /* the switch to a new task leaves interrupts masked */
    program_t* program = program_of(current_task);
    /* The task itself opens the channel, so it cannot get more rights than its
     * own. The kernel checks the rights of the channel at each message. */
    program->channel = ipc_create_channel(0u, current_task->domain, current_task->cap_mask,
                                          NNG_PROTO_PUB0);
    if (program->channel < 0) {
        log_message(LOG_ERROR, "Failed to create the channel of a user program (rv=%d)\n",
                    program->channel);
    }
    log_message(LOG_INFO, "User program ready (id=%u caps=0x%X) on channel %d\n",
                current_task->task_id, current_task->cap_mask, program->channel);
    enter_user_mode(ENTRY_POINT, MM_USER_STACK_TOP);
}

int user_start(task_t* t) {
    return program_of(t) != NULL ? task_start(t, run_program) : -1;
}

int user_channel(void) {
    const program_t* program = program_of(current_task);
    return program != NULL ? program->channel : -1;
}

bool user_can_read(uintptr_t addr, size_t size, size_t align) {
    const program_t* program = program_of(current_task);
    return program != NULL && user_memory_has(program->memory, addr, size, align);
}

void user_switch(const task_t* next) {
    const program_t* program = program_of(next);
    user_memory_use(program != NULL ? program->memory : 0u);
}

void user_end(void) {
    program_t* program = program_of(current_task);
    if (program == NULL) return;
    if (program->channel >= 0) (void)ipc_close_channel(program->channel);
    user_memory_use(0u);        /* before a frame can get a new owner */
    user_memory_free(program->memory);
    *program = (program_t){ .memory = 0u, .channel = -1 };
}
