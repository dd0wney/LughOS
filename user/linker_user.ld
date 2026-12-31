/* Layout of a user program for x86 and ARM.
 *
 * The program starts with a header of four words, which kernel/user.c checks
 * before it loads the program: image_header_t there. The code follows.
 *
 * The code and the constants fill whole pages. The kernel makes these pages
 * read-only, and all pages after them writable.
 */
ENTRY(_start)

SECTIONS {
    . = 0x400000;           /* MM_USER_LOAD_BASE */

    .text : {
        LONG(0x4847554C)                        /* "LUGH" */
        LONG(SIZEOF(.text))                     /* code and constants */
        LONG(SIZEOF(.text) + SIZEOF(.data))     /* the complete file */
        LONG(_program_end - 0x400000)           /* the memory, with .bss */
        *(.text.start)                          /* the kernel enters here */
        *(.text)
        *(.text.*)
        *(.glue_7 .glue_7t .vfp11_veneer .v4_bx .iplt)      /* ld makes these on ARM */
        *(.rodata)
        *(.rodata.*)
        /* Constants that hold an address. Nothing relocates a program, so they
         * need no write at its start. */
        *(.data.rel.ro .data.rel.ro.*)
        . = ALIGN(4096);
    }

    .data : {
        *(.data)
        *(.data.*)
        *(.got)
        *(.got.plt)
        *(.igot.plt)
    }

    .bss : {
        *(COMMON)
        *(.bss)
        *(.bss.*)
    }
    _program_end = .;

    /* The link stops at a section that is not in this script
     * (--orphan-handling=error), because the header would then be wrong. */
    .rel.dyn : { *(.rel.*) }
    ASSERT(SIZEOF(.rel.dyn) == 0, "nothing relocates a user program")
    .comment 0 : { *(.comment) }
    .ARM.attributes 0 : { *(.ARM.attributes) }
    /DISCARD/ : {
        *(.eh_frame)
        *(.note.GNU-stack)
    }
}
