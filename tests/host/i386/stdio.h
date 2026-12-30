/* See runtime.c. Each printf is one write, so there is no buffer to flush. */
#ifndef HOST_I386_STDIO_H
#define HOST_I386_STDIO_H
#include <stddef.h>

/* Supports %s, %d, %u and %zu. Any other conversion ends the program. There
 * is no format attribute, because uint32_t is an unsigned long here and the
 * compiler would refuse %u for it. Both have 32 bits. */
int printf(const char *restrict format, ...);
int snprintf(char *restrict data, size_t size, const char *restrict format, ...);
#endif
