//! The HAL's side of the signal frame: the registers go into, and come back
//! from, the bytes of [`crate::core::sigframe`], which it copies to and from
//! user memory.

use super::{FpRegisters, TrapFrame, load_fp, read_user, save_fp, write_user};
use crate::core::sigframe::{self, Registers};
use alloc::vec;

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
    let mut fp = FpRegisters {
        q: [0; 32],
        fpcr: 0,
        fpsr: 0,
    };
    // SAFETY: `fp` has the layout save_fp writes; the floating-point
    // registers still hold user code's, as the kernel uses none.
    unsafe { save_fp(&mut fp) };
    let regs = Registers {
        x: frame.x,
        sp: frame.sp,
        pc: frame.elr,
        pstate: frame.spsr,
        q: fp.q,
        fpcr: fp.fpcr,
        fpsr: fp.fpsr,
    };
    let (base, record) = sigframe::place(frame.sp);
    let bytes = sigframe::encode(&regs, sig, mask);
    let written = write_user(base, &bytes);
    if written == bytes.len() {
        frame.x[0] = sig;
        if info {
            frame.x[1] = base;
            frame.x[2] = sigframe::context(base);
        }
        frame.x[29] = record;
        frame.x[30] = restorer;
        frame.sp = base;
        frame.elr = handler;
    }
    written
}

/// Restores into `frame`, and the floating-point registers, the registers
/// the signal frame at its stack pointer saved, for `rt_sigreturn`, and
/// returns the mask it saved; `None`, changing nothing, if the frame is
/// unreadable, or [`sigframe::decode`] refuses it.
pub fn pop_signal_frame(frame: &mut TrapFrame) -> Option<u64> {
    let mut bytes = vec![0u8; sigframe::READ_SIZE];
    if read_user(&mut bytes, frame.sp) < bytes.len() {
        return None;
    }
    let (regs, mask) = sigframe::decode(frame.sp, &bytes)?;
    frame.x = regs.x;
    frame.sp = regs.sp;
    frame.elr = regs.pc;
    frame.spsr = regs.pstate;
    let fp = FpRegisters {
        q: regs.q,
        fpcr: regs.fpcr,
        fpsr: regs.fpsr,
    };
    // SAFETY: `fp` has the layout load_fp reads, and the kernel never uses
    // the registers it loads.
    unsafe { load_fp(&fp) };
    Some(mask)
}
