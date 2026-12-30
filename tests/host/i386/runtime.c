/* A small C runtime for host tests that link an object of the x86 kernel.
 *
 * A service in Goo has no x86-64 build, and a host with no 32-bit libc has
 * nothing to link its i386 object with. This gives a test the few libc
 * functions that it calls. The program is static and makes its own Linux
 * system calls, so an x86-64 kernel runs it directly.
 */
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv);

enum { SYS_EXIT = 1, SYS_WRITE = 4 };

static int syscall3(int number, int a, const void *b, size_t c) {
    int result;
    __asm__ volatile("int $0x80"
                     : "=a"(result)
                     : "a"(number), "b"(a), "c"(b), "d"(c)
                     : "memory");
    return result;
}

void exit(int status) {
    for (;;) (void)syscall3(SYS_EXIT, status, NULL, 0);
}

__attribute__((noreturn, used)) static void start(int argc, char **argv) {
    exit(main(argc, argv));
}

/* The kernel puts argc at the top of the stack, and argv after it. */
__asm__(".globl _start\n"
        "_start:\n"
        "    xorl %ebp, %ebp\n"
        "    movl (%esp), %eax\n"
        "    leal 4(%esp), %ecx\n"
        "    andl $-16, %esp\n"
        "    subl $8, %esp\n"
        "    pushl %ecx\n"
        "    pushl %eax\n"
        "    call start\n");

/* ── string.h ─────────────────────────────────────────────────── */

void *memcpy(void *restrict dest, const void *restrict src, size_t n) {
    return memmove(dest, src, n);
}

void *memmove(void *dest, const void *src, size_t n) {
    uint8_t *d = dest;
    const uint8_t *s = src;
    if (d < s) {
        for (size_t i = 0; i < n; i++) d[i] = s[i];
    } else {
        for (size_t i = n; i > 0; i--) d[i - 1] = s[i - 1];
    }
    return dest;
}

void *memset(void *dest, int value, size_t n) {
    uint8_t *d = dest;
    for (size_t i = 0; i < n; i++) d[i] = (uint8_t)value;
    return dest;
}

int memcmp(const void *a, const void *b, size_t n) {
    const uint8_t *x = a;
    const uint8_t *y = b;
    for (size_t i = 0; i < n; i++) {
        if (x[i] != y[i]) return x[i] < y[i] ? -1 : 1;
    }
    return 0;
}

int strcmp(const char *a, const char *b) {
    while (*a != '\0' && *a == *b) { a++; b++; }
    return (uint8_t)*a - (uint8_t)*b;
}

size_t strlen(const char *s) {
    size_t n = 0;
    while (s[n] != '\0') n++;
    return n;
}

/* ── stdio.h ──────────────────────────────────────────────────── */

typedef struct { char *data; size_t size; size_t length; } text_t;

static void put(text_t *out, char c) {
    if (out->length + 1u < out->size) out->data[out->length] = c;
    out->length++;
}

static void put_unsigned(text_t *out, unsigned value) {
    char digits[10];
    size_t n = 0;
    do {
        digits[n++] = (char)('0' + value % 10u);
        value /= 10u;
    } while (value != 0u);
    while (n > 0) put(out, digits[--n]);
}

static int format_text(char *data, size_t size, const char *format, va_list args) {
    text_t out = { data, size, 0 };
    for (const char *p = format; *p != '\0'; p++) {
        if (*p != '%') { put(&out, *p); continue; }
        p++;
        if (*p == 'z') p++;             /* size_t and unsigned have 32 bits */
        if (*p == 's') {
            for (const char *s = va_arg(args, const char *); *s != '\0'; s++) put(&out, *s);
        } else if (*p == 'u') {
            put_unsigned(&out, va_arg(args, unsigned));
        } else if (*p == 'd') {
            int value = va_arg(args, int);
            if (value < 0) put(&out, '-');
            put_unsigned(&out, value < 0 ? 0u - (unsigned)value : (unsigned)value);
        } else {
            static const char message[] = "runtime.c: format not supported\n";
            (void)syscall3(SYS_WRITE, 2, message, sizeof(message) - 1u);
            exit(2);
        }
    }
    if (size > 0) data[out.length < size ? out.length : size - 1u] = '\0';
    return (int)out.length;
}

int snprintf(char *restrict data, size_t size, const char *restrict format, ...) {
    va_list args;
    va_start(args, format);
    int length = format_text(data, size, format, args);
    va_end(args);
    return length;
}

int printf(const char *restrict format, ...) {
    char line[512];
    va_list args;
    va_start(args, format);
    int length = format_text(line, sizeof(line), format, args);
    va_end(args);
    (void)syscall3(SYS_WRITE, 1, line, strlen(line));
    return length;
}
