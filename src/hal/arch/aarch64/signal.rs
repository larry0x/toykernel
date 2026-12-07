//! The signal frame the HAL writes on the user stack for a handler to run,
//! as Linux's arm64 `struct rt_sigframe` lays it out, followed by a frame
//! record: the siginfo, then the ucontext, with the mask to restore and the
//! registers user code returns to, the floating-point ones in an
//! `fpsimd_context` record.

use super::{FpRegisters, TrapFrame, save_fp, write_user};
use alloc::vec;

/// The size of `struct rt_sigframe`, and of the frame record after it.
const RT_SIGFRAME: usize = 4688;
const FRAME_RECORD: usize = 16;

/// Offsets in the frame: the ucontext, after the 128-byte siginfo; its
/// stack's flags and its mask; its `struct sigcontext`, aligned to 16
/// bytes, with the fault address, x0 to x30, sp, pc, and pstate; then the
/// reserved area of its records.
const UC: usize = 128;
const UC_STACK_FLAGS: usize = UC + 24;
const UC_SIGMASK: usize = UC + 40;
const MCONTEXT: usize = 304;
const REGS: usize = MCONTEXT + 8;
const SP: usize = REGS + 31 * 8;
const PC: usize = SP + 8;
const PSTATE: usize = PC + 8;
const RESERVED: usize = 592;

/// The `fpsimd_context` record: its magic and size, FPSR and FPCR, then q0
/// to q31; a zero header after it ends the records.
const FPSIMD_MAGIC: u32 = 0x4650_8001;
const FPSIMD_SIZE: usize = 528;

/// The stack's flags with no alternate signal stack.
const SS_DISABLE: u32 = 2;

fn put32(bytes: &mut [u8], at: usize, v: u32) {
    bytes[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

fn put64(bytes: &mut [u8], at: usize, v: u64) {
    bytes[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

/// Writes a signal frame for signal `sig` below the stack pointer of
/// `frame`, with mask `mask` to restore, and, if all of it was written,
/// points `frame` at the handler at `handler`, which returns to `restorer`;
/// x1 and x2 address the siginfo and the ucontext if `info`. Returns the
/// bytes written, the whole frame unless user memory faulted.
pub fn push_signal_frame(
    frame: &mut TrapFrame,
    sig: u64,
    handler: u64,
    restorer: u64,
    mask: u64,
    info: bool,
) -> usize {
    let record = frame.sp.wrapping_sub(FRAME_RECORD as u64) & !15;
    let base = record.wrapping_sub(RT_SIGFRAME as u64);
    let mut bytes = vec![0u8; RT_SIGFRAME + FRAME_RECORD];
    // The siginfo: the signal; errno 0, and code SI_USER, 0.
    put32(&mut bytes, 0, sig as u32);
    put32(&mut bytes, UC_STACK_FLAGS, SS_DISABLE);
    put64(&mut bytes, UC_SIGMASK, mask);
    for (i, x) in frame.x.iter().enumerate() {
        put64(&mut bytes, REGS + 8 * i, *x);
    }
    put64(&mut bytes, SP, frame.sp);
    put64(&mut bytes, PC, frame.elr);
    put64(&mut bytes, PSTATE, frame.spsr);
    let mut fp = FpRegisters {
        q: [0; 32],
        fpcr: 0,
        fpsr: 0,
    };
    // SAFETY: `fp` has the layout save_fp writes; the floating-point
    // registers still hold user code's, as the kernel uses none.
    unsafe { save_fp(&mut fp) };
    put32(&mut bytes, RESERVED, FPSIMD_MAGIC);
    put32(&mut bytes, RESERVED + 4, FPSIMD_SIZE as u32);
    put32(&mut bytes, RESERVED + 8, fp.fpsr as u32);
    put32(&mut bytes, RESERVED + 12, fp.fpcr as u32);
    for (i, q) in fp.q.iter().enumerate() {
        let at = RESERVED + 16 + 16 * i;
        bytes[at..at + 16].copy_from_slice(&q.to_le_bytes());
    }
    put64(&mut bytes, RT_SIGFRAME, frame.x[29]);
    put64(&mut bytes, RT_SIGFRAME + 8, frame.x[30]);
    let written = write_user(base, &bytes);
    if written == bytes.len() {
        frame.x[0] = sig;
        if info {
            frame.x[1] = base;
            frame.x[2] = base + UC as u64;
        }
        frame.x[29] = record;
        frame.x[30] = restorer;
        frame.sp = base;
        frame.elr = handler;
    }
    written
}
