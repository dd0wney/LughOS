#include "lugh.h"
#include "memory.h"

/* Page frame allocator (Phase 3 B1).
 *
 * A static bitmap tracks the frames of the pool: 1 bit per frame, set = in
 * use, clear = free. See include/memory.h for the pool and its limits. */

#define FRAME_BITMAP_WORDS ((MM_FRAME_POOL_FRAMES + 31u) / 32u)

static uint32_t frame_bitmap[FRAME_BITMAP_WORDS];
static uint32_t frames_free;

void frame_allocator_init(void) {
    uint32_t i;
    for (i = 0u; i < FRAME_BITMAP_WORDS; i++) {
        frame_bitmap[i] = 0u;
    }
    frames_free = MM_FRAME_POOL_FRAMES;
    log_message(LOG_INFO,
        "Frame allocator: %u frames x %u bytes starting at 0x%X "
        "(%u KB pool, %u bytes bitmap)\n",
        (unsigned int)MM_FRAME_POOL_FRAMES,
        (unsigned int)MM_FRAME_SIZE,
        (unsigned int)MM_FRAME_POOL_START,
        (unsigned int)((MM_FRAME_POOL_FRAMES * MM_FRAME_SIZE) / 1024u),
        (unsigned int)(FRAME_BITMAP_WORDS * sizeof(uint32_t)));
}

uint32_t alloc_frame(void) {
    uint32_t i;
    /* Bounded linear scan per NASA Power of Ten rule 2. Frame count
     * is small (512), and we don't need allocation performance to be
     * a kernel hot path — B2/B3 allocate page tables once at boot. */
    for (i = 0u; i < MM_FRAME_POOL_FRAMES; i++) {
        uint32_t word = i / 32u;
        uint32_t bit  = i % 32u;
        if ((frame_bitmap[word] & (1u << bit)) == 0u) {
            frame_bitmap[word] |= (1u << bit);
            frames_free--;
            return MM_FRAME_POOL_START + i * MM_FRAME_SIZE;
        }
    }
    log_message(LOG_ERROR, "alloc_frame: out of frames (%u total)\n",
        (unsigned int)MM_FRAME_POOL_FRAMES);
    return 0u;
}

void free_frame(uint32_t phys_addr) {
    /* Validate the address: must be in pool, frame-aligned, and currently
     * marked as in-use. Double-frees and out-of-pool calls are logged but
     * tolerated — defensive per SEI CERT MEM30-C ("do not access freed
     * memory"; in our case "do not corrupt the bitmap on bad input"). */
    if (phys_addr < MM_FRAME_POOL_START) {
        log_message(LOG_WARNING,
            "free_frame: address 0x%X below pool base 0x%X\n",
            phys_addr, (unsigned int)MM_FRAME_POOL_START);
        return;
    }
    if ((phys_addr & (MM_FRAME_SIZE - 1u)) != 0u) {
        log_message(LOG_WARNING,
            "free_frame: address 0x%X not frame-aligned\n", phys_addr);
        return;
    }
    uint32_t idx = (phys_addr - MM_FRAME_POOL_START) / MM_FRAME_SIZE;
    if (idx >= MM_FRAME_POOL_FRAMES) {
        log_message(LOG_WARNING,
            "free_frame: index %u out of range\n", (unsigned int)idx);
        return;
    }
    uint32_t word = idx / 32u;
    uint32_t bit  = idx % 32u;
    if ((frame_bitmap[word] & (1u << bit)) == 0u) {
        log_message(LOG_WARNING,
            "free_frame: double-free at 0x%X (idx=%u)\n",
            phys_addr, (unsigned int)idx);
        return;
    }
    frame_bitmap[word] &= ~(1u << bit);
    frames_free++;
}

uint32_t frame_count_free(void) {
    return frames_free;
}
