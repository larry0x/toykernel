//! The signal frame the HAL writes on the user stack for a handler to run,
//! and reads back for `rt_sigreturn`, as Linux's arm64 `struct rt_sigframe`
//! lays it out, followed by a frame record: the siginfo; then the
//! ucontext, with the mask to restore and the registers user code returns
//! to, the floating-point ones in an `fpsimd_context` record.
//!
//! Plain Rust, as bytes, which unit tests check: the HAL moves the
//! registers in and out, and copies the bytes to and from user memory.

use alloc::{vec, vec::Vec};

/// The bytes of the frame, `struct rt_sigframe` and the frame record after
/// it: [`super::kernel::SIGFRAME_SIZE`].
const RT_SIGFRAME: usize = 4688;
const FRAME_RECORD: usize = 16;
pub const FRAME_SIZE: usize = RT_SIGFRAME + FRAME_RECORD;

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

/// The bytes of the frame `rt_sigreturn` reads: up to the end of the
/// `fpsimd_context` record.
pub const READ_SIZE: usize = RESERVED + FPSIMD_SIZE;

/// The stack's flags with no alternate signal stack.
const SS_DISABLE: u32 = 2;

/// The bits of a saved pstate user code may set, NZCV, and the mode bits,
/// which must say AArch64 EL0; and the bits EL0 runs with, IRQs unmasked.
const NZCV: u64 = 0xf000_0000;
const MODE: u64 = 0x1f;
const EL0_PSTATE: u64 = 0x340;

/// The registers of user code: x0 to x30, sp, pc, and pstate; and the
/// floating-point ones: q0 to q31, FPCR, and FPSR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registers {
    pub x: [u64; 31],
    pub sp: u64,
    pub pc: u64,
    pub pstate: u64,
    pub q: [u128; 32],
    pub fpcr: u64,
    pub fpsr: u64,
}

fn put32(bytes: &mut [u8], at: usize, v: u32) {
    bytes[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

fn put64(bytes: &mut [u8], at: usize, v: u64) {
    bytes[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

fn get32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().expect("4 bytes"))
}

fn get64(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().expect("8 bytes"))
}

/// Where the frame for user code with stack pointer `sp` goes: its address,
/// and its frame record's, 16-byte aligned below `sp`.
pub fn place(sp: u64) -> (u64, u64) {
    let record = sp.wrapping_sub(FRAME_RECORD as u64) & !15;
    (record.wrapping_sub(RT_SIGFRAME as u64), record)
}

/// The address of the ucontext of the frame at `base`, which x2 holds for a
/// handler with `SA_SIGINFO`.
pub fn context(base: u64) -> u64 {
    base + UC as u64
}

/// The bytes of the frame for signal `sig`, for user code with registers
/// `regs`, and `mask` to restore.
pub fn encode(regs: &Registers, sig: u64, mask: u64) -> Vec<u8> {
    let mut bytes = vec![0u8; FRAME_SIZE];
    // The siginfo: the signal; errno 0, and code SI_USER, 0.
    put32(&mut bytes, 0, sig as u32);
    put32(&mut bytes, UC_STACK_FLAGS, SS_DISABLE);
    put64(&mut bytes, UC_SIGMASK, mask);
    for (i, x) in regs.x.iter().enumerate() {
        put64(&mut bytes, REGS + 8 * i, *x);
    }
    put64(&mut bytes, SP, regs.sp);
    put64(&mut bytes, PC, regs.pc);
    put64(&mut bytes, PSTATE, regs.pstate);
    put32(&mut bytes, RESERVED, FPSIMD_MAGIC);
    put32(&mut bytes, RESERVED + 4, FPSIMD_SIZE as u32);
    put32(&mut bytes, RESERVED + 8, regs.fpsr as u32);
    put32(&mut bytes, RESERVED + 12, regs.fpcr as u32);
    for (i, q) in regs.q.iter().enumerate() {
        let at = RESERVED + 16 + 16 * i;
        bytes[at..at + 16].copy_from_slice(&q.to_le_bytes());
    }
    put64(&mut bytes, RT_SIGFRAME, regs.x[29]);
    put64(&mut bytes, RT_SIGFRAME + 8, regs.x[30]);
    bytes
}

/// The registers user code returns to, and the mask to restore, from the
/// first [`READ_SIZE`] bytes of the frame at `sp`; `None` if `sp` is not
/// 16-byte aligned, the bytes are too few, the saved pstate is not AArch64
/// EL0's, or the `fpsimd_context` record is missing, as Linux's
/// `rt_sigreturn` refuses such a frame. Of the saved pstate, only NZCV
/// comes back.
pub fn decode(sp: u64, bytes: &[u8]) -> Option<(Registers, u64)> {
    if sp & 15 != 0 || bytes.len() < READ_SIZE {
        return None;
    }
    let pstate = get64(bytes, PSTATE);
    if pstate & MODE != 0
        || get32(bytes, RESERVED) != FPSIMD_MAGIC
        || get32(bytes, RESERVED + 4) as usize != FPSIMD_SIZE
    {
        return None;
    }
    let mut regs = Registers {
        x: [0; 31],
        sp: get64(bytes, SP),
        pc: get64(bytes, PC),
        pstate: (pstate & NZCV) | EL0_PSTATE,
        q: [0; 32],
        fpcr: get32(bytes, RESERVED + 12) as u64,
        fpsr: get32(bytes, RESERVED + 8) as u64,
    };
    for (i, x) in regs.x.iter_mut().enumerate() {
        *x = get64(bytes, REGS + 8 * i);
    }
    for (i, q) in regs.q.iter_mut().enumerate() {
        let at = RESERVED + 16 + 16 * i;
        *q = u128::from_le_bytes(bytes[at..at + 16].try_into().expect("16 bytes"));
    }
    Some((regs, get64(bytes, UC_SIGMASK)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Registers each with its own value: x`i` 0x1000 + `i`; q`i`'s two
    /// halves differ.
    fn registers() -> Registers {
        let mut regs = Registers {
            x: [0; 31],
            sp: 0x7fff_f000,
            pc: 0x40_0123,
            pstate: 0x6000_0340,
            q: [0; 32],
            fpcr: 0x0300_0000,
            fpsr: 0x0800_009f,
        };
        for (i, x) in regs.x.iter_mut().enumerate() {
            *x = 0x1000 + i as u64;
        }
        for (i, q) in regs.q.iter_mut().enumerate() {
            *q = (0xaa00 + i as u128) << 64 | (0x5500 + i as u128);
        }
        regs
    }

    #[test]
    fn the_frame_has_linuxs_layout() {
        let bytes = encode(&registers(), 10, 0x8000_0001);
        assert_eq!(bytes.len(), FRAME_SIZE);
        assert_eq!(FRAME_SIZE as u64, super::super::kernel::SIGFRAME_SIZE);
        // The siginfo, the stack's flags, and the mask.
        assert_eq!(get32(&bytes, 0), 10);
        assert_eq!(get32(&bytes, 152), SS_DISABLE);
        assert_eq!(get64(&bytes, 168), 0x8000_0001);
        // x0, x30, sp, pc, pstate.
        assert_eq!(get64(&bytes, 312), 0x1000);
        assert_eq!(get64(&bytes, 312 + 30 * 8), 0x1000 + 30);
        assert_eq!(get64(&bytes, 560), 0x7fff_f000);
        assert_eq!(get64(&bytes, 568), 0x40_0123);
        assert_eq!(get64(&bytes, 576), 0x6000_0340);
        // The fpsimd_context record: header, FPSR, FPCR, q0, q31; then the
        // terminator.
        assert_eq!(get32(&bytes, 592), FPSIMD_MAGIC);
        assert_eq!(get32(&bytes, 596), 528);
        assert_eq!(get32(&bytes, 600), 0x0800_009f);
        assert_eq!(get32(&bytes, 604), 0x0300_0000);
        assert_eq!(get64(&bytes, 608), 0x5500);
        assert_eq!(get64(&bytes, 616), 0xaa00);
        assert_eq!(get64(&bytes, 608 + 31 * 16), 0x5500 + 31);
        assert_eq!(get64(&bytes, 592 + 528), 0);
        // The frame record: x29 and x30.
        assert_eq!(get64(&bytes, 4688), 0x1000 + 29);
        assert_eq!(get64(&bytes, 4696), 0x1000 + 30);
        // Below sp, 16-byte aligned, the record right above the frame.
        assert_eq!(
            place(0x7fff_f00c),
            (0x7fff_f000 - 16 - 4688, 0x7fff_f000 - 16)
        );
    }

    #[test]
    fn a_frame_gives_back_what_it_saved() {
        let regs = registers();
        let bytes = encode(&regs, 10, 0x1234);
        assert_eq!(decode(0x1000, &bytes[..READ_SIZE]), Some((regs, 0x1234)));
    }

    #[test]
    fn a_malformed_frame_gives_back_nothing() {
        let bytes = encode(&registers(), 10, 0);
        // Misaligned, or too short.
        assert_eq!(decode(0x1008, &bytes), None);
        assert_eq!(decode(0x1000, &bytes[..READ_SIZE - 1]), None);
        // Not EL0: EL1h's mode, or AArch32's.
        for mode in [0x5, 0x10] {
            let mut bad = bytes.clone();
            put64(&mut bad, PSTATE, 0x340 | mode);
            assert_eq!(decode(0x1000, &bad), None);
        }
        // No fpsimd_context record, or one of the wrong size.
        let mut bad = bytes.clone();
        put32(&mut bad, RESERVED, 0);
        assert_eq!(decode(0x1000, &bad), None);
        let mut bad = bytes.clone();
        put32(&mut bad, RESERVED + 4, 512);
        assert_eq!(decode(0x1000, &bad), None);
        // Of the pstate, only NZCV comes back; IRQs stay unmasked.
        let mut odd = bytes;
        put64(&mut odd, PSTATE, 0xf000_03c0);
        assert_eq!(decode(0x1000, &odd).unwrap().0.pstate, 0xf000_0340);
    }
}
