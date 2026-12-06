// The exception vectors, and the code around the moves between the kernel
// and user space.

// Saving the user registers in a TrapFrame on the kernel stack, and
// restoring them.
.macro save_user
    sub sp, sp, #272
    stp x0, x1, [sp, #16 * 0]
    stp x2, x3, [sp, #16 * 1]
    stp x4, x5, [sp, #16 * 2]
    stp x6, x7, [sp, #16 * 3]
    stp x8, x9, [sp, #16 * 4]
    stp x10, x11, [sp, #16 * 5]
    stp x12, x13, [sp, #16 * 6]
    stp x14, x15, [sp, #16 * 7]
    stp x16, x17, [sp, #16 * 8]
    stp x18, x19, [sp, #16 * 9]
    stp x20, x21, [sp, #16 * 10]
    stp x22, x23, [sp, #16 * 11]
    stp x24, x25, [sp, #16 * 12]
    stp x26, x27, [sp, #16 * 13]
    stp x28, x29, [sp, #16 * 14]
    mrs x0, sp_el0
    stp x30, x0, [sp, #16 * 15]
    mrs x0, elr_el1
    mrs x1, spsr_el1
    stp x0, x1, [sp, #16 * 16]

.endm

.macro restore_user
    ldp x0, x1, [sp, #16 * 16]
    msr elr_el1, x0
    msr spsr_el1, x1
    ldp x30, x0, [sp, #16 * 15]
    msr sp_el0, x0
    ldp x0, x1, [sp, #16 * 0]
    ldp x2, x3, [sp, #16 * 1]
    ldp x4, x5, [sp, #16 * 2]
    ldp x6, x7, [sp, #16 * 3]
    ldp x8, x9, [sp, #16 * 4]
    ldp x10, x11, [sp, #16 * 5]
    ldp x12, x13, [sp, #16 * 6]
    ldp x14, x15, [sp, #16 * 7]
    ldp x16, x17, [sp, #16 * 8]
    ldp x18, x19, [sp, #16 * 9]
    ldp x20, x21, [sp, #16 * 10]
    ldp x22, x23, [sp, #16 * 11]
    ldp x24, x25, [sp, #16 * 12]
    ldp x26, x27, [sp, #16 * 13]
    ldp x28, x29, [sp, #16 * 14]
    add sp, sp, #272
.endm

.section .text.vectors, "ax"

// The vector table: 16 entries of 128 bytes, aligned to 2 KiB. Each group of
// four handles a synchronous exception, an IRQ, an FIQ, and an SError.
.balign 2048
.global exception_vectors
exception_vectors:
    // From the kernel, on SP_EL0: never used.
    .balign 128
    mov x0, #0
    b unexpected
    .balign 128
    mov x0, #1
    b unexpected
    .balign 128
    mov x0, #2
    b unexpected
    .balign 128
    mov x0, #3
    b unexpected
    // From the kernel, on SP_EL1.
    .balign 128
    b kernel_sync
    .balign 128
    mov x0, #5
    b unexpected
    .balign 128
    mov x0, #6
    b unexpected
    .balign 128
    mov x0, #7
    b unexpected
    // From user space, in AArch64.
    .balign 128
    b user_sync
    .balign 128
    b user_irq
    .balign 128
    mov x0, #10
    b unexpected
    .balign 128
    mov x0, #11
    b unexpected
    // From user space, in AArch32: never used.
    .balign 128
    mov x0, #12
    b unexpected
    .balign 128
    mov x0, #13
    b unexpected
    .balign 128
    mov x0, #14
    b unexpected
    .balign 128
    mov x0, #15
    b unexpected

// An exception the kernel does not handle: x0 holds its vector's number.
unexpected:
    mrs x1, esr_el1
    mrs x2, elr_el1
    mrs x3, far_el1
    b unexpected_exception

// A synchronous exception from the kernel. A fault on copy_from_user's load,
// or on copy_to_user's store, resumes that function at its end, which
// returns the bytes copied so far; any other one is a kernel fault.
kernel_sync:
    stp x0, x1, [sp, #-16]!
    mrs x0, elr_el1
    adr x1, copy_from_user_load
    cmp x0, x1
    b.ne 1f
    adr x0, copy_from_user_end
    b 2f
1:  adr x1, copy_to_user_store
    cmp x0, x1
    b.ne 3f
    adr x0, copy_to_user_end
2:  msr elr_el1, x0
    ldp x0, x1, [sp], #16
    eret
3:  ldp x0, x1, [sp], #16
    mrs x0, esr_el1
    mrs x1, elr_el1
    mrs x2, far_el1
    b kernel_fault

// A synchronous exception from user space: a syscall or a fault. Saves the
// user registers in a TrapFrame on the kernel stack, hands it to
// handle_user_trap, then restores them, as it may have changed them, and
// returns to user space.
//
// The TrapFrame's layout: x0 to x30 at offsets 0 to 240, then SP_EL0 at
// 248, ELR_EL1 at 256, and SPSR_EL1 at 264; 272 bytes in all.
user_sync:
    save_user
    mov x0, sp
    bl handle_user_trap
    restore_user
    eret

// An IRQ from user space: saves the user registers as `user_sync` does,
// hands them to handle_user_irq, then returns to user space.
user_irq:
    save_user
    mov x0, sp
    bl handle_user_irq
    restore_user
    eret

// copy_from_user(dst: x0, src: x1, len: x2) -> x0: copies `len` bytes from
// user memory at `src` to kernel memory at `dst`, and returns how many it
// copied. It loads with ldtrb, which checks EL0's permissions, not EL1's: a
// byte user code may not read, such as one in the kernel, faults, and
// kernel_sync then resumes at copy_from_user_end with the count so far in x3.
.global copy_from_user
copy_from_user:
    mov x3, #0
1:  cmp x3, x2
    b.hs copy_from_user_end
    add x4, x1, x3
copy_from_user_load:
    ldtrb w5, [x4]
    strb w5, [x0, x3]
    add x3, x3, #1
    b 1b
copy_from_user_end:
    mov x0, x3
    ret

// copy_to_user(dst: x0, src: x1, len: x2) -> x0: copies `len` bytes from
// kernel memory at `src` to user memory at `dst`, and returns how many it
// copied. It stores with sttrb, which checks EL0's permissions: a byte user
// code may not write, such as one in read-only code or in the kernel, faults,
// and kernel_sync then resumes at copy_to_user_end with the count in x3.
.global copy_to_user
copy_to_user:
    mov x3, #0
1:  cmp x3, x2
    b.hs copy_to_user_end
    ldrb w5, [x1, x3]
    add x4, x0, x3
copy_to_user_store:
    sttrb w5, [x4]
    add x3, x3, #1
    b 1b
copy_to_user_end:
    mov x0, x3
    ret

// flush_tlb(): drops every cached translation, after the page tables
// changed.
.global flush_tlb
flush_tlb:
    dsb ishst
    tlbi vmalle1
    dsb nsh
    isb
    ret

// switch_tables(ttbr0: x0): switches TTBR0 to the user page tables whose
// level-0 table is at physical address `ttbr0`, and drops every cached
// translation, which may belong to the tables before.
.global switch_tables
switch_tables:
    dsb ishst
    msr ttbr0_el1, x0
    isb
    tlbi vmalle1
    dsb nsh
    isb
    ret

// save_fp(to: x0) and load_fp(from: x0): copy the floating-point and SIMD
// registers, q0 to q31 then FPCR and FPSR, 528 bytes, to or from memory. The
// kernel never uses them, so they hold user code's values.
.arch_extension fp
.arch_extension simd
.global save_fp
save_fp:
    stp q0, q1, [x0, #32 * 0]
    stp q2, q3, [x0, #32 * 1]
    stp q4, q5, [x0, #32 * 2]
    stp q6, q7, [x0, #32 * 3]
    stp q8, q9, [x0, #32 * 4]
    stp q10, q11, [x0, #32 * 5]
    stp q12, q13, [x0, #32 * 6]
    stp q14, q15, [x0, #32 * 7]
    stp q16, q17, [x0, #32 * 8]
    stp q18, q19, [x0, #32 * 9]
    stp q20, q21, [x0, #32 * 10]
    stp q22, q23, [x0, #32 * 11]
    stp q24, q25, [x0, #32 * 12]
    stp q26, q27, [x0, #32 * 13]
    stp q28, q29, [x0, #32 * 14]
    stp q30, q31, [x0, #32 * 15]
    mrs x1, fpcr
    mrs x2, fpsr
    add x3, x0, #512
    stp x1, x2, [x3]
    ret

.global load_fp
load_fp:
    ldp q0, q1, [x0, #32 * 0]
    ldp q2, q3, [x0, #32 * 1]
    ldp q4, q5, [x0, #32 * 2]
    ldp q6, q7, [x0, #32 * 3]
    ldp q8, q9, [x0, #32 * 4]
    ldp q10, q11, [x0, #32 * 5]
    ldp q12, q13, [x0, #32 * 6]
    ldp q14, q15, [x0, #32 * 7]
    ldp q16, q17, [x0, #32 * 8]
    ldp q18, q19, [x0, #32 * 9]
    ldp q20, q21, [x0, #32 * 10]
    ldp q22, q23, [x0, #32 * 11]
    ldp q24, q25, [x0, #32 * 12]
    ldp q26, q27, [x0, #32 * 13]
    ldp q28, q29, [x0, #32 * 14]
    ldp q30, q31, [x0, #32 * 15]
    add x3, x0, #512
    ldp x1, x2, [x3]
    msr fpcr, x1
    msr fpsr, x2
    ret

// enter_user(entry: x0, sp: x1, ttbr0: x2): switches TTBR0 to the user page
// tables whose level-0 table is at physical address `ttbr0`, turns walks
// through it back on, and drops to EL0 at `entry`, with the stack pointer at
// `sp`. It does not return. The kernel stack restarts from its top, so traps
// from user space find it empty; and the general registers are cleared, so
// no kernel value reaches user space.
.global enter_user
enter_user:
    dsb ishst
    msr ttbr0_el1, x2
    mrs x3, tcr_el1
    bic x3, x3, #(1 << 7)           // EPD0 off: walks through TTBR0
    msr tcr_el1, x3
    isb
    tlbi vmalle1
    dsb nsh
    isb
    msr elr_el1, x0
    msr sp_el0, x1
    mov x3, #0x340                  // SPSR: EL0, with D, A, and F masked, IRQs on
    msr spsr_el1, x3
    ldr x3, =__stack_top
    mov sp, x3
    mov x0, #0
    mov x1, #0
    mov x2, #0
    mov x3, #0
    mov x4, #0
    mov x5, #0
    mov x6, #0
    mov x7, #0
    mov x8, #0
    mov x9, #0
    mov x10, #0
    mov x11, #0
    mov x12, #0
    mov x13, #0
    mov x14, #0
    mov x15, #0
    mov x16, #0
    mov x17, #0
    mov x18, #0
    mov x19, #0
    mov x20, #0
    mov x21, #0
    mov x22, #0
    mov x23, #0
    mov x24, #0
    mov x25, #0
    mov x26, #0
    mov x27, #0
    mov x28, #0
    mov x29, #0
    mov x30, #0
    eret
