// The kernel's entry point. QEMU jumps here at EL1 (exception level 1) with
// the MMU off, on the only CPU, at the physical address of `_start`.
//
// Until the MMU is on, only PC-relative addressing (adrp) works: the kernel is
// linked in the upper half, so every absolute address in it is a virtual one.

.section .text.boot, "ax"
.global _start
_start:
    // Zero the BSS section, 8 bytes at a time; kernel.ld aligns its bounds.
    adrp x0, __bss_start
    add x0, x0, :lo12:__bss_start
    adrp x1, __bss_end
    add x1, x1, :lo12:__bss_end
1:  cmp x0, x1
    b.hs 2f
    str xzr, [x0], #8
    b 1b
2:
    // The boot page tables: one level-0 table, whose first entry points to
    // one level-1 table, whose first two entries map 1 GiB blocks:
    // - [0, 1 GiB) as device memory, for the UART and the interrupt
    //   controller, never executable;
    // - [1 GiB, 2 GiB) as normal memory, for the RAM, executable by the kernel.
    // TTBR0 and TTBR1 both point to them. A virtual address's bits 47:12
    // select the entries, whichever half it is in, so the same tables map
    // each physical address `pa` both at `pa`, the identity map that keeps the
    // code running once the MMU is on, and at KERNEL_OFFSET + pa.
    adrp x0, boot_l0
    adrp x1, boot_l1
    orr x2, x1, #0b11               // table descriptor
    str x2, [x0]
    ldr x2, =0x0060000000000401     // block: UXN, PXN, AF, AttrIndx 0 (device)
    str x2, [x1]
    ldr x2, =0x0040000040000705     // block at 1 GiB: UXN, AF, inner shareable, AttrIndx 1 (normal)
    str x2, [x1, #8]
    dsb ishst

    // MAIR: attribute 0 is Device-nGnRE; attribute 1 is Normal, write-back.
    ldr x2, =0xff04
    msr mair_el1, x2

    // TCR: 48-bit virtual addresses in both halves (T0SZ = T1SZ = 16), 4 KiB
    // granules, write-back cacheable and inner shareable table walks; the
    // physical address size (IPS) is what the CPU supports.
    ldr x2, =0xb5103510
    mrs x3, id_aa64mmfr0_el1
    and x3, x3, #0xf
    bfi x2, x3, #32, #3
    msr tcr_el1, x2

    msr ttbr0_el1, x0
    msr ttbr1_el1, x0
    isb
    tlbi vmalle1
    dsb nsh
    isb

    // Let user code use the floating-point and SIMD registers (CPACR_EL1's
    // FPEN = 0b11): the C library does. The kernel itself never touches them.
    mov x2, #(0b11 << 20)
    msr cpacr_el1, x2

    // Turn on the MMU (M), the data cache (C), and the instruction cache (I);
    // and let user code, as Linux does, zero cache lines with DC ZVA (DZE),
    // read the cache geometry from CTR_EL0 (UCT), and clean caches by address
    // (UCI).
    mrs x2, sctlr_el1
    orr x2, x2, #(1 << 0)
    orr x2, x2, #(1 << 2)
    orr x2, x2, #(1 << 12)
    orr x2, x2, #(1 << 14)
    orr x2, x2, #(1 << 15)
    orr x2, x2, #(1 << 26)
    msr sctlr_el1, x2
    isb

    // Continue in the upper half: an absolute address, from the literal pool.
    ldr x2, =upper_half
    br x2

upper_half:
    ldr x0, =__stack_top
    mov sp, x0
    ldr x0, =exception_vectors
    msr vbar_el1, x0
    isb
    bl kmain

    // kmain does not return; should it, wait forever.
3:  wfe
    b 3b

// Switches TTBR1 to the page tables whose level-0 table is at physical
// address x0, then turns off TTBR0, whose boot tables map the RAM writable and
// executable at its physical addresses: left on, they would bypass the new
// tables' permissions.
//
// The switch runs from the identity map, through TTBR0: while TTBR1 changes
// and its stale TLB entries go, nothing is fetched or accessed through it, so
// the old and new translations never meet in the TLB. The stack is not
// touched.
.global switch_kernel_tables
switch_kernel_tables:
    dsb ishst                       // the new tables are written
    ldr x1, =0xffff000000000000     // KERNEL_OFFSET
    adr x2, 4f
    sub x2, x2, x1                  // the identity-mapped address of 4f
    br x2
4:  msr ttbr1_el1, x0
    isb
    tlbi vmalle1
    dsb nsh
    isb
    ldr x2, =5f                     // back to the upper half
    br x2
5:  mrs x2, tcr_el1
    orr x2, x2, #(1 << 7)           // EPD0: no walks through TTBR0
    msr tcr_el1, x2
    isb
    tlbi vmalle1                    // and none of its cached translations
    dsb nsh
    isb
    ret

.section .bss.boot_tables, "aw", @nobits
.balign 4096
boot_l0:
    .space 4096
boot_l1:
    .space 4096
