#ifndef RING_BUFFER_H
#define RING_BUFFER_H

#include "lugh.h"

/* Power-of-2 capacity for cheap modulo via bitwise AND */
#define IPC_RING_CAPACITY 256u

/* The code is kernel/ring_buffer.goo.
 *
 * NOT FOR INTERRUPTS. Goo has no volatile and no atomics, so nothing keeps the
 * order of the writes that an interrupt handler would see. Call these
 * functions only from code that no user of the same ring can interrupt. That
 * holds today: the boot code, the idle loop and the system call SYS_IPC_SEND
 * use the ring, a system call comes only from user mode, and the only
 * interrupt handlers are the timer ticks, which do not use the ring. */
typedef struct {
    volatile uint32_t head;     /* next write slot — ipc_send path   */
    volatile uint32_t tail;     /* next read slot  — auditor_tick   */
    uint32_t          overflow; /* refused by a full ring, and drops of the txn log */
    uint32_t          damage_drops; /* messages refused by a damaged index */
    message_t         buf[IPC_RING_CAPACITY];
} ipc_ring_t;

void     ring_init(ipc_ring_t *r);
/* 1 = stored. 0 = refused: the ring is full (counted in overflow), head or tail
 * is out of range (counted in damage_drops), or a pointer is NULL. */
int      ring_push(ipc_ring_t *r, const message_t *m);
/* 1 = *out is the oldest message. 0 = *out is unchanged: the ring is empty,
 * head or tail is out of range, or a pointer is NULL. */
int      ring_pop (ipc_ring_t *r,       message_t *out);
uint32_t ring_len (const ipc_ring_t *r);
/* 1 = head or tail is out of range. The ring then refuses every message until
 * ring_init. An index that is wrong but in range does not show here. */
int      ring_damaged(const ipc_ring_t *r);

#endif /* RING_BUFFER_H */
