#ifndef RING_BUFFER_H
#define RING_BUFFER_H

#include "lugh.h"

/* Power-of-2 capacity for cheap modulo via bitwise AND */
#define IPC_RING_CAPACITY 256u

/* The code is kernel/ring_buffer.goo.
 *
 * NOT FOR INTERRUPTS. Goo has no volatile and no atomics, so nothing keeps the
 * order of the writes that an interrupt handler would see. Call these
 * functions only from code that no user of the same ring can interrupt. Today
 * ipc_send fills the ring and the idle loop drains it. */
typedef struct {
    volatile uint32_t head;     /* next write slot — ipc_send path   */
    volatile uint32_t tail;     /* next read slot  — auditor_tick   */
    uint32_t          overflow; /* dropped messages since last drain  */
    message_t         buf[IPC_RING_CAPACITY];
} ipc_ring_t;

void     ring_init(ipc_ring_t *r);
/* 1 = stored. 0 = dropped and counted in overflow: the ring is full, or head
 * or tail is out of range. Also 0, and not counted, if a pointer is NULL. */
int      ring_push(ipc_ring_t *r, const message_t *m);
/* 1 = *out is the oldest message. 0 = *out is unchanged: the ring is empty,
 * head or tail is out of range, or a pointer is NULL. */
int      ring_pop (ipc_ring_t *r,       message_t *out);
uint32_t ring_len (const ipc_ring_t *r);

#endif /* RING_BUFFER_H */
