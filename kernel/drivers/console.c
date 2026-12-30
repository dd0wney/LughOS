#include "lugh.h"
#include "console.h"
#include "serial.h"

#ifdef __riscv
extern void riscv_console_init(void);
#endif

/**
 * Initialize the console
 */
void console_init(void) {
#ifdef __i386__
    serial_init(SERIAL_LOG);
#elif defined(__riscv)
    // Initialize RISC-V UART
    riscv_console_init();
#endif
}

/**
 * Write a character to the console
 * 
 * @param c Character to write
 */
void console_putchar(char c) {
    serial_log((uint8_t)c);
}

/**
 * Write a string to the console
 * 
 * @param str String to write
 */
void console_puts(const char *str) {
    // Validate parameters (SEI CERT EXP34-C, JPL Rule 15)
    if (str == NULL) {
        return;
    }
    
    for (int i = 0; str[i] != '\0'; i++) {
        console_putchar(str[i]);
    }
}

/**
 * Write a buffer to the console
 * 
 * @param buf Buffer to write
 * @param len Length of the buffer
 */
void console_write(const char *buf, size_t len) {
    // Validate parameters (SEI CERT EXP34-C, JPL Rule 15)
    if (buf == NULL) {
        return;
    }
    
    // Security: Write at most len bytes (JPL Rule 6)
    for (size_t i = 0; i < len; i++) {
        console_putchar(buf[i]);
    }
}
