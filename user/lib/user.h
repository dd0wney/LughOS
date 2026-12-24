#ifndef USER_H
#define USER_H

#include <stdint.h>
#include <stddef.h>
#include <stdint.h>  /* For uintptr_t */

/* System call numbers */
#define SYS_WRITE    1
#define SYS_IPC_SEND 2
#define SYS_EXIT     3

/* Message operations - same as kernel definitions */
#define OP_ADD_TASK 0x01
#define OP_SCHEDULE 0x02
#define OP_GRID_ALERT 0x100 /* Critical infrastructure: energy grid fault */
#define OP_HEARTBEAT 0x101  /* Future: distributed operation */
#define OP_WRITE 0x200
#define OP_DELETE 0x201

/* Message priorities */
typedef enum {
    PRIORITY_HIGH = 0,
    PRIORITY_MEDIUM,
    PRIORITY_LOW
} msg_priority_t;

#define MAX_MSG_SIZE 128

/* Message structure for IPC */
typedef struct {
    uint32_t priority;              /* msg_priority_t; an enum is 1 byte on ARM */
    uint32_t operation;
    uint32_t checksum;
    uint32_t _padding1;
    char payload[MAX_MSG_SIZE];
} message_t;

/* The kernel and the user library each declare message_t, and other
 * languages may too, so its layout must not depend on the compiler. */
_Static_assert(sizeof(((message_t *)0)->priority) == sizeof(uint32_t),
               "message_t.priority must be 32 bits on every architecture");
_Static_assert(sizeof(message_t) == 16u + MAX_MSG_SIZE,
               "message_t must have no hidden padding");

/* System call function */
void syscall(uint32_t num, uint32_t arg1, uint32_t arg2, uint32_t arg3);

/* User library functions */
void write(const char* buf, size_t len);
void print(const char* str);
size_t strlen(const char* str);
void* memcpy(void* dest, const void* src, size_t n);
void exit(int code);
int send_ipc(uint32_t operation, const char* message);
int send_grid_alert(const char* message);

#endif /* USER_H */
