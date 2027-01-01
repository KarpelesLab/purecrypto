/* Both boards map flash at 0. Use the micro:bit's smaller RAM size. */
ENTRY(reset)
MEMORY {
    FLASH (rx) : ORIGIN = 0, LENGTH = 256K
    RAM (rw) : ORIGIN = 0x20000000, LENGTH = 16K
}
SECTIONS {
    .vectors : {
        LONG(ORIGIN(RAM) + LENGTH(RAM))
        LONG(reset | 1)
        LONG(fault | 1) /* NMI */
        LONG(fault | 1) /* HardFault */
    } > FLASH
    .text : { *(.text .text.*) } > FLASH
    .rodata : { *(.rodata .rodata.*) } > FLASH
    .data : { *(.data .data.*) } > RAM AT> FLASH
    .bss (NOLOAD) : { *(.bss .bss.*) } > RAM
    /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) *(.eh_frame*) }
}
/* There is no C runtime to initialize statics. */
ASSERT(SIZEOF(.data) == 0, "unexpected initialized data")
ASSERT(SIZEOF(.bss) == 0, "unexpected zero-initialized data")
