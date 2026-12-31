#include "lugh.h"
#include "console.h"
#include "auditor.h"
#include "memory.h"

int ipc_send(int channel_id, message_t *msg);


/**
 * System call handler for LughOS
 * 
 * Handles system calls from user mode programs.
 * 
 * @param num System call number
 * @param arg1 First argument 
 * @param arg2 Second argument
 * @param arg3 Third argument
 * 
 * Complies with:
 * - SEI CERT STR31-C: Guarantee null-terminated strings
 * - JPL Rule 6: Restrict length of data blocks
 * - NASA Rule 1: Simple control flow
 */
void syscall_handler(uint32_t num, uint32_t arg1, uint32_t arg2, uint32_t arg3) {
    task_t* caller = current_task;
    switch (num) {
        case SYS_WRITE:
            // Console write system call
            // arg1 = buffer address, arg2 = length
            // Limit length to prevent buffer overflows (JPL Rule 6)
            if (arg2 > 1024) {
                log_message(LOG_WARNING, "SYS_WRITE: Truncating large write request");
                arg2 = 1024;
            }

            if (!user_can_read(arg1, arg2, 1u)) {
                log_message(LOG_ERROR,
                    "SYS_WRITE: buffer 0x%x (%u bytes) is not memory of the program", arg1, arg2);
                return;
            }

            // Write to console
#ifdef __riscv
            // Use uintptr_t for RISC-V (64-bit)
            console_write((const char*)(uintptr_t)arg1, arg2);
#else
            // Original 32-bit implementation
            console_write((const char*)arg1, arg2);
#endif
            break;
            
        case SYS_IPC_SEND: {
            // Route user IPC through the real subsystem so cap_mask
            // enforcement and auditor telemetry both fire.
            // arg1 = operation, arg2 = user-space message_t pointer.
            if (!user_can_read(arg2, sizeof(message_t), _Alignof(message_t))) {
                log_message(LOG_ERROR,
                    "SYS_IPC_SEND: message 0x%x is misaligned or not memory of the program", arg2);
                return;
            }
            /* The channel is not in the system call: each program has one. */
            const int channel = user_channel();
            if (channel < 0) {
                log_message(LOG_ERROR, "SYS_IPC_SEND: the program has no channel");
                return;
            }
            /* Read the message once. What the kernel checks is then what it
             * sends, and it writes only to its own copy. */
            message_t msg = *(const message_t*)(uintptr_t)arg2;
            msg.operation = arg1;
            /* ipc_send computes checksum, stamps the channel context into
             * _padding1 for the auditor record, and gates on cap_mask. */
            int rv = ipc_send(channel, &msg);
            if (rv == 0) {
                log_message(LOG_INFO,
                    "User IPC: op=0x%x sent on channel %d",
                    arg1, channel);
            } else {
                log_message(LOG_WARNING,
                    "User IPC: op=0x%x denied/failed (rv=%d)",
                    arg1, rv);
            }
            /* Drain the auditor ring so the MSG record we just pushed
             * reaches UART1 promptly. Without this, user IPC traffic
             * sits in the ring until the main loop gets its turn. */
            auditor_tick();
            break;
        }
            
        case SYS_EXIT:
            log_message(LOG_INFO,
                "SYS_EXIT: task=%u exit_code=%d",
                (caller != NULL) ? caller->task_id : 0u, (int)arg1);
            task_end_current((int)arg1);

        case SYS_CREATE_TASK: {
            /* arg1 = user VA of a task_t spec. Bounds-check, copy into
             * kernel space, call create_task (bounded-narrowing applies),
             * log the assigned id. No return-value path yet — Phase 4
             * extends the syscall ABI to surface the new task_id. */
            if (!user_can_read(arg1, sizeof(task_t), _Alignof(task_t))) {
                log_message(LOG_ERROR,
                    "SYS_CREATE_TASK: spec 0x%x is misaligned or not memory of the program", arg1);
                return;
            }
            task_t spec;
            const task_t* user_spec = (const task_t*)(uintptr_t)arg1;
            spec = *user_spec;
            int rv = create_task(&spec);
            if (rv == 0) {
                log_message(LOG_INFO,
                    "SYS_CREATE_TASK: caller=%u -> new task id=%u caps=0x%X",
                    (caller != NULL) ? caller->task_id : 0u,
                    spec.task_id, spec.cap_mask);
            } else {
                log_message(LOG_WARNING,
                    "SYS_CREATE_TASK: caller=%u failed (rv=%d)",
                    (caller != NULL) ? caller->task_id : 0u, rv);
            }
            break;
        }

        case SYS_YIELD:
            (void)task_yield();
            break;

        default:
            log_message(LOG_ERROR, "Unknown syscall: %d", num);
            break;
    }
}
