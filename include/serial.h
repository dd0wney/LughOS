#ifndef SERIAL_H
#define SERIAL_H

#include "lugh.h"

/* The two serial ports of the kernel. All output goes through here, because
 * only this code limits the wait for a port. One exception: the panic code in
 * kernel/arch/arm/exceptions.S writes a few bytes and waits for nothing. */
typedef enum {
    SERIAL_LOG,         /* the log, and what user programs print */
    SERIAL_AUDIT,       /* the audit records; RISC-V has no such port */
    SERIAL_PORT_COUNT
} serial_port_t;

void serial_init(serial_port_t port);

/**
 * Give one byte to a port.
 *
 * A port that is not ready gets a limited time. After it used that time once,
 * each call tests the port only once, until the port takes a byte again.
 *
 * @return false if the port did not take the byte
 */
bool serial_put(serial_port_t port, uint8_t byte);

/* Give one byte to the log port. If the port does not take it, the byte is lost
 * and counted. */
void serial_log(uint8_t byte);

/* The number of bytes that serial_log lost since the boot. */
uint32_t serial_log_lost(void);

#endif /* SERIAL_H */
