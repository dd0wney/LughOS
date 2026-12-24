#include "lugh.h"

// NASA Power of Ten Rule 6: Data integrity via checksum
//
// Covers the whole message, not the text of the payload. Damage to the
// priority or the operation shows too, and the length does not depend on a
// '\0' that damage can remove.
static uint32_t message_checksum(const message_t* msg) {
    message_t copy = *msg;
    copy.checksum = 0;
    return calculate_checksum(&copy, sizeof(copy));
}

static void remove_message(priority_queue_t* queue, int index) {
    // NASA Power of Ten Rule 2: Bounded loop for shifting messages
    for (int i = index + 1; i < queue->count && i < MAX_QUEUE_SIZE; i++) {
        queue->messages[i - 1] = queue->messages[i];
    }
    queue->count--;
}

void queue_init(priority_queue_t* queue) {
    // SEI CERT ARR30-C: Validate pointer before use
    if (queue == NULL) {
        log_message(LOG_ERROR, "Security violation: NULL pointer in queue_init\n");
        return;
    }
    queue->count = 0;
}

int queue_push(priority_queue_t* queue, message_t* msg) {
    // SEI CERT ARR30-C: Validate pointers before use
    if (queue == NULL || msg == NULL) {
        log_message(LOG_ERROR, "Security violation: NULL pointer in queue_push\n");
        return -1;
    }
    // NASA Power of Ten Rule 2: Bounded queue size
    if (queue->count >= MAX_QUEUE_SIZE) {
        log_message(LOG_WARNING, "Queue overflow prevented: %d items\n", queue->count);
        return -1;
    }
    // SEI CERT INT32-C: Prevent integer overflow
    if (queue->count == INT32_MAX) {
        log_message(LOG_ERROR, "Integer overflow prevented in queue_push\n");
        return -1;
    }
    msg->checksum = message_checksum(msg);
    // NASA Power of Ten Rule 2: Bounded insertion loop
    int i = queue->count++;
    while (i > 0 && queue->messages[i-1].priority > msg->priority) {
        queue->messages[i] = queue->messages[i - 1];
        i--;
        // NASA Power of Ten Rule 4: Small function, bounded loop
    }
    queue->messages[i] = *msg;
    // NASA Power of Ten Rule 6: Verify checksum after insertion
    if (message_checksum(&queue->messages[i]) != queue->messages[i].checksum) {
        log_message(LOG_ERROR, "Message checksum failed after insertion, message removed\n");
        remove_message(queue, i);
        return -2;
    }
    return 0;
}

int queue_pop(priority_queue_t* queue, message_t* msg) {
    // SEI CERT ARR30-C: Validate pointers before use
    if (queue == NULL || msg == NULL) {
        log_message(LOG_ERROR, "Security violation: NULL pointer in queue_pop\n");
        return -1;
    }
    if (queue->count == 0) {
        return -1;
    }
    // NASA Power of Ten Rule 6: Verify checksum during retrieval
    const message_t* head = &queue->messages[0];
    int result = 0;
    if (message_checksum(head) == head->checksum) {
        *msg = *head;
    } else {
        // Still removed below: a damaged head left in place would fail every
        // later pop and block all the messages behind it.
        log_message(LOG_ERROR, "Message checksum failed during retrieval, message discarded\n");
        result = -2;
    }
    remove_message(queue, 0);
    return result;
}

