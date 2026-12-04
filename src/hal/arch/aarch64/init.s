// The first user program, until the kernel can load ELF files. The kernel
// copies these bytes to the start of the process's code page, at virtual
// address 0x40_0000, so they use PC-relative addresses only. The stack's top
// is at 0x8000_0000, with nothing mapped above it.
//
// It checks the outcomes of `write`, then exits with status 0 if every one
// was as expected, or with the number of the first that was not.

.section .rodata.init_program, "a"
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
