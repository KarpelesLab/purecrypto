/* QEMU virt RAM begins at 0x40000000. Leave space for the device tree. */
ENTRY(_start)
MEMORY {
    RAM (rwx) : ORIGIN = 0x40080000, LENGTH = 1M
}
SECTIONS {
    .text : { KEEP(*(.boot)) *(.text .text.*) } > RAM
    .rodata : { *(.rodata .rodata.*) } > RAM
    .data : { *(.data .data.*) } > RAM
    .bss (NOLOAD) : { *(.bss .bss.*) } > RAM
    /DISCARD/ : { *(.eh_frame*) }
}
