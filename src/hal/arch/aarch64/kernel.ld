/* The kernel's memory layout on aarch64. QEMU's `virt` machine has RAM from
 * physical address 0x4000_0000, and puts the device tree, up to 1 MiB in size,
 * at its start; the kernel goes 2 MiB after, where QEMU loads it. QEMU loads
 * no device tree at all when it does not fit in front of the kernel.
 *
 * The kernel runs in the upper half: every physical address `pa` is mapped at
 * KERNEL_OFFSET + pa. So each section's address (VMA) is in the upper half,
 * and its load address (LMA), which QEMU loads it at, is the physical one.
 * The sections the page tables give different permissions start on a page. */

KERNEL_OFFSET = 0xFFFF000000000000;

/* QEMU jumps to the entry point with the MMU off, so it is physical. */
ENTRY(_start_phys)

SECTIONS
{
    . = KERNEL_OFFSET + 0x40200000;
    __kernel_start = .;

    .text : AT(ADDR(.text) - KERNEL_OFFSET) {
        KEEP(*(.text.boot))
        *(.text .text.*)
    }

    .rodata : AT(ADDR(.rodata) - KERNEL_OFFSET) ALIGN(4096) {
        __rodata_start = .;
        *(.rodata .rodata.*)
    }

    .data : AT(ADDR(.data) - KERNEL_OFFSET) ALIGN(4096) {
        __data_start = .;
        *(.data .data.*)
    }

    .bss (NOLOAD) : ALIGN(4096) {
        __bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(16);
        __bss_end = .;
    }

    /* The boot stack: 64 KiB, growing down from __stack_top. */
    . = ALIGN(4096);
    . += 0x10000;
    __stack_top = .;

    . = ALIGN(4096);
    __kernel_end = .;

    /DISCARD/ : {
        *(.comment)
        *(.eh_frame .eh_frame_hdr)
    }
}

_start_phys = _start - KERNEL_OFFSET;
