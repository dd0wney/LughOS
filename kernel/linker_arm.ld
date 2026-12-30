OUTPUT_FORMAT("elf32-littlearm")
ENTRY(_start)

PHDRS
{
    text PT_LOAD FLAGS(5);    /* R-X */
    rodata PT_LOAD FLAGS(4);  /* R-- */
    data PT_LOAD FLAGS(6);    /* RW- */
    bss PT_LOAD FLAGS(6);     /* RW- */
}

SECTIONS {
    /* Start at 0x10000 for ARM kernel */
    . = 0x10000;
    PROVIDE(_kernel_start = .);

    .text : {
        PROVIDE(_text_start = .);
        *(.text)
        *(.text.*)
        PROVIDE(_text_end = .);
    } :text

    .rodata : {
        PROVIDE(_rodata_start = .);
        *(.rodata)
        *(.rodata.*)
        PROVIDE(_rodata_end = .);
    } :rodata

    .data : {
        PROVIDE(_data_start = .);
        *(.data)
        *(.data.*)
        PROVIDE(_data_end = .);
    } :data

    .bss : {
        PROVIDE(_bss_start = .);
        *(COMMON)
        *(.bss)
        *(.bss.*)
        PROVIDE(_bss_end = .);
    } :bss

    /* The linker puts a section that this script does not name after the last
     * section of the same kind. This empty one comes after all of them, so the
     * end of the kernel includes them. */
    .last : { . = .; } :bss

    PROVIDE(_kernel_end = .);
    ASSERT(. <= _stacks_start, "the kernel reaches into the stacks of boot_arm.S")
    ASSERT(_stacks_end <= mm_frame_pool_start, "the stacks reach into the frame pool")
}