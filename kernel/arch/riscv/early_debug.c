#include "lugh.h"
#include "console.h"
#include "serial.h"

// RISC-V Early Boot Debug
// This file provides functions to debug early boot process

// UART address (NS16550 compatible) for early debug
#define EARLY_UART_BASE 0x10000000

// Early debug messages
void early_debug_print(const char* str) {
    while (*str) {
        serial_log((uint8_t)*str++);
    }
}

// Print a hexadecimal value
void early_debug_print_hex(uint64_t val) {
    const char hex_chars[] = "0123456789ABCDEF";
    char buffer[19] = "0x";
    
    // Build the hex string
    for (int i = 15; i >= 0; i--) {
        buffer[i + 2] = hex_chars[val & 0xF];
        val >>= 4;
    }
    buffer[18] = '\0';
    
    early_debug_print(buffer);
}

// Call this to print kernel status at boot time
void riscv_early_boot_debug(void) {
    early_debug_print("\r\n[RISCV] LughOS Boot Debug\r\n");
    early_debug_print("[RISCV] Entering kernel main function\r\n");
    
    // Check if we can access the UART for regular console
    early_debug_print("[RISCV] Testing UART access at 0x10000000: ");
    volatile uint8_t* uart_test = (volatile uint8_t*)EARLY_UART_BASE;
    early_debug_print_hex((uint64_t)(uintptr_t)uart_test);
    early_debug_print("\r\n");
}
