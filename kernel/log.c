#include "lugh.h"
#include "serial.h"
#include <stdint.h>

// Function prototypes
static void kputchar(char c);
static void kprintf(const char* format, va_list args);

// Simple global tick counter for timestamps
static volatile uint32_t log_ticks = 0;

// Call this from your timer interrupt handler to increment
void log_tick(void) {
    log_ticks++;
}

// Basic implementation of kernel console output 
// Outputs to both VGA and serial port
static void kputchar(char c) {
    // JPL Rule 15: Validate parameters at start of public functions (should check c is valid ASCII)
    // SEI CERT ARR30-C: Validate all array indices (bounds check for VGA buffer)
    // Initialize serial port if not done yet
    static int initialized = 0;
    if (!initialized) {
        serial_init(SERIAL_LOG);
        initialized = 1;
    }
    serial_log((uint8_t)c); // Explicit cast for sign-conversion
#ifdef __i386__
    /* VGA text mode at 0xB8000 — x86 PC-compatible only. On ARM/RISC-V
     * this address is DRAM, so writes would corrupt the kernel. */
    static volatile unsigned short* vga_buffer = (unsigned short*)0xB8000;
    static int position = 0;
    if (c == '\n') {
        position = ((position / 80) + 1) * 80;
        if (position >= 80 * 25) position = 0; // Bounds check
    } else {
        if (position < 80 * 25) {
            vga_buffer[position++] = (unsigned short)(((uint8_t)c) | 0x0700);
        } else {
            position = 0;
        }
    }
#endif
}

// Very basic printf-like functionality
static void kprintf(const char* format, va_list args) {
    // JPL Rule 15: Validate parameters at start of public functions (should check format != NULL)
    // SEI CERT STR31-C: Guarantee storage for strings has space for null terminator
    char c;
    while ((c = *format++)) {
        if (c != '%') {
            kputchar(c);
            continue;
        }
        c = *format++;
        if (!c) break;
        switch (c) {
            case 's': {
                const char* s = va_arg(args, const char*);
                if (s) {
                    for (size_t i = 0; s[i] != '\0'; i++) {
                        kputchar(s[i]);
                    }
                }
                break;
            }
            case 'd': {
                int value = va_arg(args, int);
                if (value < 0) {
                    kputchar('-');
                    value = -value;
                }
                char buffer[12];
                int i = 0;
                do {
                    int digit = value % 10;
                    buffer[i++] = (char)('0' + digit);
                    value /= 10;
                } while (value && i < 11);
                while (i > 0) {
                    kputchar(buffer[--i]);
                }
                break;
            }
            case 'u': {
                unsigned int value = va_arg(args, unsigned int);
                char buffer[12];
                int i = 0;
                do {
                    buffer[i++] = (char)('0' + (value % 10));
                    value /= 10;
                } while (value && i < 11);
                while (i > 0) {
                    kputchar(buffer[--i]);
                }
                break;
            }
            case 'x':
            case 'X': {
                /* Single handler, case selects the digit alphabet. The 'X'
                 * path matters because callers that use uppercase format
                 * specifiers would otherwise fall into the default branch,
                 * print "%X" literally, and shift every subsequent argument
                 * by one — a silent argument-misalignment bug. */
                char a = (c == 'X') ? 'A' : 'a';
                unsigned int value = va_arg(args, unsigned int);
                char buffer[8];
                int i = 0;
                do {
                    int digit = value & 0xF;
                    buffer[i++] = (char)((digit < 10) ? ('0' + digit) : (a + digit - 10));
                    value >>= 4;
                } while (i < 8); // Always print 8 hex digits
                while (i > 0) {
                    kputchar(buffer[--i]);
                }
                break;
            }
            case 'p': {
                unsigned int value = va_arg(args, unsigned int);
                kputchar('0'); kputchar('x');
                char buffer[8];
                int i = 0;
                do {
                    int digit = value & 0xF;
                    buffer[i++] = (char)((digit < 10) ? ('0' + digit) : ('a' + digit - 10));
                    value >>= 4;
                } while (i < 8); // Always print 8 hex digits for pointers
                while (i > 0) {
                    kputchar(buffer[--i]);
                }
                break;
            }
            case '%':
                kputchar('%');
                break;
            default:
                kputchar('%');
                kputchar(c);
        }
    }
}

static void print(const char* format, ...) {
    va_list args;
    va_start(args, format);
    kprintf(format, args);
    va_end(args);
}

/* Say how many bytes the log port lost, when it is ready again. If the report
 * loses bytes too, the next one gives the new total. */
static void report_lost_bytes(void) {
    static uint32_t reported;
    const uint32_t before = reported;
    const uint32_t lost = serial_log_lost();
    if (lost == before) return;
    reported = lost;    /* first, because the timer interrupt of x86 also logs */
    if (!serial_put(SERIAL_LOG, '\n')) {
        reported = before;
        return;
    }
    print("[log port not ready: %u bytes lost]\n", lost - before);
    if (serial_log_lost() != lost) reported = before;
}

void log_message(log_level_t level, const char* format, ...) {
    if ((unsigned)level >= (unsigned)LOG_LEVEL_COUNT) return;
    report_lost_bytes();
    
    // Print timestamp prefix as 8 hex digits, zero-padded
    kputchar('[');
    unsigned int t = log_ticks;
    char buffer[8];
    int i = 0;
    do {
        int digit = t & 0xF;
        buffer[i++] = (char)((digit < 10) ? ('0' + digit) : ('a' + digit - 10));
        t >>= 4;
    } while (i < 8);
    while (i > 0) {
        kputchar(buffer[--i]);
    }
    kputchar(']');
    kputchar(' ');
    va_list args;
    va_start(args, format);
    kprintf(format, args);
    va_end(args);
    kputchar('\n'); // Always end log messages with a newline for clarity
}