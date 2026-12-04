// The kernel's entry point. QEMU jumps here at EL1 (exception level 1) with
// the MMU off, on the only CPU.

.section .text.boot, "ax"
.global _start
_start:
    // The stack, defined in kernel.ld.
    adrp x0, __stack_top
    add x0, x0, :lo12:__stack_top
    mov sp, x0

    // Zero the BSS section, 8 bytes at a time; kernel.ld aligns its bounds.
    adrp x0, __bss_start
    add x0, x0, :lo12:__bss_start
    adrp x1, __bss_end
    add x1, x1, :lo12:__bss_end
1:  cmp x0, x1
    b.hs 2f
    str xzr, [x0], #8
    b 1b

2:  bl kmain

    // kmain does not return; should it, wait forever.
3:  wfe
    b 3b
