#include "serial.h"
#include "hardware.h"

/* ── The chips ─────────────────────────────────────────────────────
 * Each architecture gives: port_init, port_ready (the chip can take a byte) and
 * port_write. */

#if defined(__i386__)
/* 16550 at COM1 and COM2. */
static const uint16_t port_base[SERIAL_PORT_COUNT] = { 0x3F8u, 0x2F8u };

static void port_init(serial_port_t port) {
    const uint16_t base = port_base[port];
    outb((uint16_t)(base + 1u), 0x00);    /* disable interrupts                */
    outb((uint16_t)(base + 3u), 0x80);    /* DLAB on                           */
    outb((uint16_t)(base + 0u), 0x03);    /* divisor low: 38400 baud           */
    outb((uint16_t)(base + 1u), 0x00);    /* divisor high                      */
    outb((uint16_t)(base + 3u), 0x03);    /* 8N1, DLAB off                     */
    outb((uint16_t)(base + 2u), 0xC7);    /* FIFO on, clear, 14-byte threshold */
    outb((uint16_t)(base + 4u), 0x0B);    /* DTR + RTS                         */
}

static bool port_ready(serial_port_t port) {
    return (inb((uint16_t)(port_base[port] + 5u)) & 0x20) != 0;    /* LSR THRE */
}

static void port_write(serial_port_t port, uint8_t byte) {
    outb(port_base[port], byte);
}

#elif defined(__arm__)
/* PL011 UART0 and UART1 of the QEMU board `versatilepb`. The model of QEMU works
 * from reset. A real board must also set the speed and enable the port. */
static const uint32_t port_base[SERIAL_PORT_COUNT] = { 0x101F1000u, 0x101F2000u };
#define PL011_FR_TXFF (1u << 5)     /* the transmit FIFO is full */

static void port_init(serial_port_t port) { (void)port; }

static bool port_ready(serial_port_t port) {
    return (*(volatile uint32_t *)(port_base[port] + 0x18u) & PL011_FR_TXFF) == 0u;
}

static void port_write(serial_port_t port, uint8_t byte) {
    *(volatile uint32_t *)port_base[port] = byte;
}

#elif defined(__riscv)
/* NS16550 of the QEMU board `virt`, which OpenSBI has set up. There is no second
 * port, so the audit records end here. */
#define NS16550_THR (*(volatile uint8_t *)0x10000000u)
#define NS16550_LSR (*(volatile uint8_t *)0x10000005u)
#define NS16550_LSR_THRE 0x20u

static void port_init(serial_port_t port) { (void)port; }

static bool port_ready(serial_port_t port) {
    return port != SERIAL_LOG || (NS16550_LSR & NS16550_LSR_THRE) != 0u;
}

static void port_write(serial_port_t port, uint8_t byte) {
    if (port == SERIAL_LOG) NS16550_THR = byte;
}

#else
#error "no serial port for this architecture"
#endif

/* ── The limit ─────────────────────────────────────────────────── */

/* How often the kernel tests a port before it gives up. This is a count and not
 * a time, because the clock stops while interrupts are masked, and fault reports
 * run then. One byte takes 0.26 ms at 38400 baud, so this is enough if one test
 * takes 3 ns or more. A read of a device register takes longer. */
#define READY_TESTS 100000u

static bool     gave_up[SERIAL_PORT_COUNT];
static uint32_t log_lost;

void serial_init(serial_port_t port) {
    port_init(port);
}

bool serial_put(serial_port_t port, uint8_t byte) {
    uint32_t tests = gave_up[port] ? 1u : READY_TESTS;
    while (!port_ready(port)) {
        tests--;
        if (tests == 0u) {
            gave_up[port] = true;
            return false;
        }
    }
    gave_up[port] = false;
    port_write(port, byte);
    return true;
}

void serial_log(uint8_t byte) {
    if (!serial_put(SERIAL_LOG, byte)) log_lost++;
}

uint32_t serial_log_lost(void) {
    return log_lost;
}
