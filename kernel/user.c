#include "lugh.h"
#include "console.h"
#include "interrupt.h"
#include "capabilities.h"
#include "nngcompat.h"

/**
 * Switch to user mode with proper validation
 * 
 * Validates that user_eip and user_esp are valid before
 * performing the user mode transition.
 * 
 * @param user_eip User program entry point
 * @param user_esp User stack pointer
 * 
 * Complies with:
 * - SEI CERT EXP34-C: Do not dereference null pointers
 * - JPL Rule 15: Validate parameters before use
 * - NASA Rule 10: Control flow is simple
 */
void switch_to_user_mode(uint32_t user_eip, uint32_t user_esp) {
    // Validate parameters (SEI CERT EXP34-C, JPL Rule 15)
    if (user_eip == 0) {
        log_message(LOG_ERROR, "Invalid user mode entry point");
        return;
    }
    
    if (user_esp == 0) {
        log_message(LOG_ERROR, "Invalid user mode stack pointer");
        return;
    }
    
    // Validate user address ranges (0x400000-0x7FFFFFFF)
    // Standard user space range based on linker script
    if (user_eip < 0x400000 || user_eip > 0x7FFFFFFF) {
        log_message(LOG_ERROR, "User entry point outside valid range");
        return;
    }
    
    if (user_esp < 0x400000 || user_esp > 0x7FFFFFFF) {
        log_message(LOG_ERROR, "User stack pointer outside valid range");
        return;
    }
    
    log_message(LOG_INFO, "Switching to user mode: eip=0x%x, esp=0x%x", (unsigned int)user_eip, (unsigned int)user_esp);
    
    // Transition to user mode (will not return)
    enter_user_mode(user_eip, user_esp);
}

extern int user_bootstrap_channel;
int ipc_create_channel(uint32_t security_level, uint32_t domain,
                       uint32_t cap_mask, int protocol);

/* A task entry function has no arguments, so user_start leaves them here. */
static uint32_t user_entry;
static uint32_t user_stack;

/* The kernel side of a user task, on its own kernel stack. */
static void user_task(void) {
    (void)spl0();   /* the switch to a new task leaves interrupts masked */
    /* The channel inherits the narrow cap_mask of this task, so OP_DELETE or
     * OP_WRITE through it produces a DENY_CAP_PRIV auditor record. */
    user_bootstrap_channel = ipc_create_channel(0u, 0u, CAP_IPC_SEND,
                                                NNG_PROTO_PUB0);
    if (user_bootstrap_channel < 0) {
        log_message(LOG_ERROR, "Failed to create user bootstrap channel (rv=%d)\n",
                    user_bootstrap_channel);
    } else {
        log_message(LOG_INFO, "user_init_task ready (id=%u caps=0x%X) on channel %d\n",
                    current_task->task_id, current_task->cap_mask,
                    user_bootstrap_channel);
    }
    switch_to_user_mode(user_entry, user_stack);
    task_end_current(TASK_EXIT_FAULT);  /* it refused the addresses */
}

int user_start(task_t* t, uint32_t user_eip, uint32_t user_esp) {
    user_entry = user_eip;
    user_stack = user_esp;
    return task_start(t, user_task);
}

/**
 * Load a user program from a binary image
 * 
 * @param binary_ptr Pointer to the user binary in memory
 * @param size Size of the binary image
 * @param eip Pointer to store the entry point
 * @param esp Pointer to store the stack pointer
 * 
 * @return 0 on success, -1 on failure
 */
int load_user_program(const void* binary_ptr, size_t size, uint32_t* eip, uint32_t* esp) {
    // Validate parameters (SEI CERT EXP34-C, JPL Rule 15)
    if (binary_ptr == NULL || eip == NULL || esp == NULL) {
        log_message(LOG_ERROR, "Invalid parameters to load_user_program");
        return -1;
    }
    
    if (size < 24) { // Minimum size for valid ELF header
        log_message(LOG_ERROR, "Binary too small to be a valid ELF");
        return -1;
    }
    
    // In a real implementation, we would parse the ELF header and load 
    // segments into user memory. For simplicity, we'll just use a fixed
    // address scheme based on our linker scripts.
    
    // NOTE: In a real implementation, we would:
    // 1. Check ELF magic number
    // 2. Verify architecture matches
    // 3. Load each program segment to its proper virtual address
    // 4. Set up appropriate permissions for each segment
    
    // For this simplified implementation:
    // - Copy entire binary to user space starting address (0x400000)
    memcpy((void*)0x400000, binary_ptr, size);
    
    // Set entry point to start of binary
    *eip = 0x400000;  // Entry point from linker script
    
    // Set up user stack at a safe location
    *esp = 0x700000;  // Just a reasonable stack position
    
    log_message(LOG_INFO, "User program loaded: eip=0x%x, esp=0x%x", (unsigned int)*eip, (unsigned int)*esp);
    return 0;
}
