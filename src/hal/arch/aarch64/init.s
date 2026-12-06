// The first user program, until the kernel can load ELF files. The kernel
// copies these bytes to the start of the process's code page, at virtual
// address 0x40_0000, so they use PC-relative addresses only. The stack's top
// is at 0x8000_0000, with nothing mapped above it.
//
// It checks the outcomes of `write`, and that a forked child's registers
// leave the parent's, then exits with status 0 if every one was as expected,
// or with the number of the first that was not.

.section .rodata.init_program, "a"
.arch_extension fp
.arch_extension simd
.balign 4
.global init_program_start
.global init_program_end
init_program_start:
    // 1: write(1, "hello from EL0\n", 15) writes all 15 bytes.
    mov x0, #1
    adr x1, hello
    mov x2, #15
    mov x8, #64
    svc #0
    mov x9, #1
    cmp x0, #15
    b.ne exit

    // 2: a kernel address: write(1, 0xffff_0000_4020_0000, 4) returns
    // -EFAULT, without copying.
    mov x0, #1
    ldr x1, =0xffff000040200000
    mov x2, #4
    mov x8, #64
    svc #0
    mov x9, #2
    cmn x0, #14
    b.ne exit

    // 3: an unmapped user address: write(1, 0x1000, 4) returns -EFAULT, from
    // a fault on the copy's first byte.
    mov x0, #1
    mov x1, #0x1000
    mov x2, #4
    mov x8, #64
    svc #0
    mov x9, #3
    cmn x0, #14
    b.ne exit

    // 4: a copy cut short: "ok\n" in the stack's last 3 bytes, and 8 bytes
    // asked for, 5 of them above the stack's top: write returns 3.
    sub x1, sp, #3
    mov w3, #0x6f                   // 'o'
    strb w3, [x1]
    mov w3, #0x6b                   // 'k'
    strb w3, [x1, #1]
    mov w3, #0x0a                   // '\n'
    strb w3, [x1, #2]
    mov x0, #1
    mov x2, #8
    mov x8, #64
    svc #0
    mov x9, #4
    cmp x0, #3
    b.ne exit

    // 5: a file descriptor that is not open: write(5, hello, 1) returns
    // -EBADF.
    mov x0, #5
    adr x1, hello
    mov x2, #1
    mov x8, #64
    svc #0
    mov x9, #5
    cmn x0, #9
    b.ne exit

    // 6: a syscall the kernel lacks returns -ENOSYS.
    mov x8, #999
    svc #0
    mov x9, #6
    cmn x0, #38
    b.ne exit

    // 7: a forked child's registers leave the parent's. The parent sets
    // TPIDR_EL0, q0 to q31, FPCR, and FPSR; forks; and waits, so the child
    // runs, which changes every one of them, then exits. The parent's
    // wait4 returns the child's ID, 2, and its registers are as it set
    // them: q<n> holds 0x7000 + n in both halves.
    mov x10, #0x1111
    msr tpidr_el0, x10
    mov x10, #0x7000
    dup v0.2d, x10
    add x10, x10, #1
    dup v1.2d, x10
    add x10, x10, #1
    dup v2.2d, x10
    add x10, x10, #1
    dup v3.2d, x10
    add x10, x10, #1
    dup v4.2d, x10
    add x10, x10, #1
    dup v5.2d, x10
    add x10, x10, #1
    dup v6.2d, x10
    add x10, x10, #1
    dup v7.2d, x10
    add x10, x10, #1
    dup v8.2d, x10
    add x10, x10, #1
    dup v9.2d, x10
    add x10, x10, #1
    dup v10.2d, x10
    add x10, x10, #1
    dup v11.2d, x10
    add x10, x10, #1
    dup v12.2d, x10
    add x10, x10, #1
    dup v13.2d, x10
    add x10, x10, #1
    dup v14.2d, x10
    add x10, x10, #1
    dup v15.2d, x10
    add x10, x10, #1
    dup v16.2d, x10
    add x10, x10, #1
    dup v17.2d, x10
    add x10, x10, #1
    dup v18.2d, x10
    add x10, x10, #1
    dup v19.2d, x10
    add x10, x10, #1
    dup v20.2d, x10
    add x10, x10, #1
    dup v21.2d, x10
    add x10, x10, #1
    dup v22.2d, x10
    add x10, x10, #1
    dup v23.2d, x10
    add x10, x10, #1
    dup v24.2d, x10
    add x10, x10, #1
    dup v25.2d, x10
    add x10, x10, #1
    dup v26.2d, x10
    add x10, x10, #1
    dup v27.2d, x10
    add x10, x10, #1
    dup v28.2d, x10
    add x10, x10, #1
    dup v29.2d, x10
    add x10, x10, #1
    dup v30.2d, x10
    add x10, x10, #1
    dup v31.2d, x10
    add x10, x10, #1
    mov x10, #0x03c00000             // FPCR: FZ, DN, and RMode toward zero
    msr fpcr, x10
    mov x10, #0x1f                   // FPSR: every cumulative exception flag
    msr fpsr, x10
    mov x0, #17                      // clone(SIGCHLD, 0)
    mov x1, #0
    mov x8, #220
    svc #0
    cbnz x0, 2f
    // The child.
    mov x10, #0x2222
    msr tpidr_el0, x10
    dup v0.2d, xzr
    dup v1.2d, xzr
    dup v2.2d, xzr
    dup v3.2d, xzr
    dup v4.2d, xzr
    dup v5.2d, xzr
    dup v6.2d, xzr
    dup v7.2d, xzr
    dup v8.2d, xzr
    dup v9.2d, xzr
    dup v10.2d, xzr
    dup v11.2d, xzr
    dup v12.2d, xzr
    dup v13.2d, xzr
    dup v14.2d, xzr
    dup v15.2d, xzr
    dup v16.2d, xzr
    dup v17.2d, xzr
    dup v18.2d, xzr
    dup v19.2d, xzr
    dup v20.2d, xzr
    dup v21.2d, xzr
    dup v22.2d, xzr
    dup v23.2d, xzr
    dup v24.2d, xzr
    dup v25.2d, xzr
    dup v26.2d, xzr
    dup v27.2d, xzr
    dup v28.2d, xzr
    dup v29.2d, xzr
    dup v30.2d, xzr
    dup v31.2d, xzr
    msr fpcr, xzr
    msr fpsr, xzr
    mov x0, #0                       // exit(0)
    mov x8, #93
    svc #0
2:  mov x9, #7
    mov x0, #-1                      // wait4(-1, NULL, 0, NULL)
    mov x1, #0
    mov x2, #0
    mov x3, #0
    mov x8, #260
    svc #0
    cmp x0, #2
    b.ne exit
    mrs x10, tpidr_el0
    mov x11, #0x1111
    cmp x10, x11
    b.ne exit
    mrs x10, fpcr
    mov x11, #0x03c00000
    cmp x10, x11
    b.ne exit
    mrs x10, fpsr
    cmp x10, #0x1f
    b.ne exit
    mov x10, #0x7000
    fmov x11, d0
    cmp x11, x10
    b.ne exit
    mov x11, v0.d[1]
    cmp x11, x10
    b.ne exit
    add x10, x10, #1
    fmov x11, d1
    cmp x11, x10
    b.ne exit
    mov x11, v1.d[1]
    cmp x11, x10
    b.ne exit
    add x10, x10, #1
    fmov x11, d2
    cmp x11, x10
    b.ne exit
    mov x11, v2.d[1]
    cmp x11, x10
    b.ne exit
    add x10, x10, #1
    fmov x11, d3
    cmp x11, x10
    b.ne exit
    mov x11, v3.d[1]
    cmp x11, x10
    b.ne exit
    add x10, x10, #1
    fmov x11, d4
    cmp x11, x10
    b.ne exit
    mov x11, v4.d[1]
    cmp x11, x10
    b.ne exit
    add x10, x10, #1
    fmov x11, d5
    cmp x11, x10
    b.ne exit
    mov x11, v5.d[1]
    cmp x11, x10
    b.ne exit
    add x10, x10, #1
    fmov x11, d6
    cmp x11, x10
    b.ne exit
    mov x11, v6.d[1]
    cmp x11, x10
    b.ne exit
    add x10, x10, #1
    fmov x11, d7
    cmp x11, x10
    b.ne exit
    mov x11, v7.d[1]
    cmp x11, x10
    b.ne exit
    add x10, x10, #1
    fmov x11, d8
    cmp x11, x10
    b.ne exit
    mov x11, v8.d[1]
    cmp x11, x10
    b.ne exit
    add x10, x10, #1
    fmov x11, d9
    cmp x11, x10
    b.ne exit
    mov x11, v9.d[1]
    cmp x11, x10
    b.ne exit
    add x10, x10, #1
    fmov x11, d10
    cmp x11, x10
    b.ne exit
    mov x11, v10.d[1]
    cmp x11, x10
    b.ne exit
    add x10, x10, #1
    fmov x11, d11
    cmp x11, x10
    b.ne exit
    mov x11, v11.d[1]
    cmp x11, x10
    b.ne exit
    add x10, x10, #1
    fmov x11, d12
    cmp x11, x10
    b.ne exit
    mov x11, v12.d[1]
    cmp x11, x10
    b.ne exit
    add x10, x10, #1
    fmov x11, d13
    cmp x11, x10
    b.ne exit
    mov x11, v13.d[1]
    cmp x11, x10
    b.ne exit
    add x10, x10, #1
    fmov x11, d14
    cmp x11, x10
    b.ne exit
    mov x11, v14.d[1]
    cmp x11, x10
    b.ne exit
    add x10, x10, #1
    fmov x11, d15
    cmp x11, x10
    b.ne exit
    mov x11, v15.d[1]
    cmp x11, x10
    b.ne exit
    add x10, x10, #1
    fmov x11, d16
    cmp x11, x10
    b.ne exit
    mov x11, v16.d[1]
    cmp x11, x10
    b.ne exit
    add x10, x10, #1
    fmov x11, d17
    cmp x11, x10
    b.ne exit
    mov x11, v17.d[1]
    cmp x11, x10
    b.ne exit
    add x10, x10, #1
    fmov x11, d18
    cmp x11, x10
    b.ne exit
    mov x11, v18.d[1]
    cmp x11, x10
    b.ne exit
    add x10, x10, #1
    fmov x11, d19
    cmp x11, x10
    b.ne exit
    mov x11, v19.d[1]
    cmp x11, x10
    b.ne exit
    add x10, x10, #1
    fmov x11, d20
    cmp x11, x10
    b.ne exit
    mov x11, v20.d[1]
    cmp x11, x10
    b.ne exit
    add x10, x10, #1
    fmov x11, d21
    cmp x11, x10
    b.ne exit
    mov x11, v21.d[1]
    cmp x11, x10
    b.ne exit
    add x10, x10, #1
    fmov x11, d22
    cmp x11, x10
    b.ne exit
    mov x11, v22.d[1]
    cmp x11, x10
    b.ne exit
    add x10, x10, #1
    fmov x11, d23
    cmp x11, x10
    b.ne exit
    mov x11, v23.d[1]
    cmp x11, x10
    b.ne exit
    add x10, x10, #1
    fmov x11, d24
    cmp x11, x10
    b.ne exit
    mov x11, v24.d[1]
    cmp x11, x10
    b.ne exit
    add x10, x10, #1
    fmov x11, d25
    cmp x11, x10
    b.ne exit
    mov x11, v25.d[1]
    cmp x11, x10
    b.ne exit
    add x10, x10, #1
    fmov x11, d26
    cmp x11, x10
    b.ne exit
    mov x11, v26.d[1]
    cmp x11, x10
    b.ne exit
    add x10, x10, #1
    fmov x11, d27
    cmp x11, x10
    b.ne exit
    mov x11, v27.d[1]
    cmp x11, x10
    b.ne exit
    add x10, x10, #1
    fmov x11, d28
    cmp x11, x10
    b.ne exit
    mov x11, v28.d[1]
    cmp x11, x10
    b.ne exit
    add x10, x10, #1
    fmov x11, d29
    cmp x11, x10
    b.ne exit
    mov x11, v29.d[1]
    cmp x11, x10
    b.ne exit
    add x10, x10, #1
    fmov x11, d30
    cmp x11, x10
    b.ne exit
    mov x11, v30.d[1]
    cmp x11, x10
    b.ne exit
    add x10, x10, #1
    fmov x11, d31
    cmp x11, x10
    b.ne exit
    mov x11, v31.d[1]
    cmp x11, x10
    b.ne exit
    add x10, x10, #1

    // Every outcome was as expected.
    mov x9, #0
exit:
    // exit_group(x9)
    mov x0, x9
    mov x8, #94
    svc #0
1:  b 1b

hello:
    .ascii "hello from EL0\n"
    .balign 8
    .ltorg
init_program_end:
