//! The Rust side of the exception vectors in vectors.s.

use crate::hal::{self, uart::Uart};
use core::{arch::asm, fmt::Write};

/// The user registers, as `user_sync` in vectors.s saves them.
#[repr(C)]
pub struct TrapFrame {
    pub x: [u64; 31],
    pub sp: u64,
    pub elr: u64,
    pub spsr: u64,
}

/// ESR_EL1's exception classes: a syscall, and instruction and data aborts
/// from a lower exception level and from the same one.
const EC_SVC64: u64 = 0x15;
const EC_INSTRUCTION_ABORT_LOWER: u64 = 0x20;
const EC_INSTRUCTION_ABORT_SAME: u64 = 0x21;
const EC_DATA_ABORT_LOWER: u64 = 0x24;
const EC_DATA_ABORT_SAME: u64 = 0x25;

fn esr() -> u64 {
    let esr;
    // SAFETY: reading ESR_EL1 has no side effects.
    unsafe { asm!("mrs {}, esr_el1", out(reg) esr, options(nomem, nostack)) };
    esr
}

fn far() -> u64 {
    let far;
    // SAFETY: reading FAR_EL1 has no side effects.
    unsafe { asm!("mrs {}, far_el1", out(reg) far, options(nomem, nostack)) };
    far
}

/// What an abort's ESR says went wrong: its fault status code's kind, and
/// the translation level it happened at.
fn fault_kind(esr: u64) -> (&'static str, u64) {
    let status = esr & 0x3f;
    let kind = match status >> 2 {
        0b0001 => "translation fault",
        0b0010 => "access flag fault",
        0b0011 => "permission fault",
        _ => "fault",
    };
    (kind, status & 0b11)
}

#[unsafe(no_mangle)]
extern "C" fn handle_user_trap(frame: &mut TrapFrame) {
    let esr = esr();
    match esr >> 26 {
        EC_SVC64 => {
            let args = [
                frame.x[0], frame.x[1], frame.x[2], frame.x[3], frame.x[4], frame.x[5],
            ];
            frame.x[0] = hal::syscall(frame.x[8], args);
        },
        EC_INSTRUCTION_ABORT_LOWER | EC_DATA_ABORT_LOWER => {
            let (kind, level) = fault_kind(esr);
            let address = far();
            writeln!(
                Uart,
                "toykernel: init faulted: {kind} at level {level} on {address:#x}, from {:#x}",
                frame.elr
            )
            .ok();
            super::system_off()
        },
        class => {
            writeln!(
                Uart,
                "toykernel: init trapped: exception class {class:#x}, from {:#x}",
                frame.elr
            )
            .ok();
            super::system_off()
        },
    }
}

/// An IRQ from user space: the HAL handles it, and user code resumes where
/// it was.
#[unsafe(no_mangle)]
extern "C" fn handle_user_irq(_frame: &mut TrapFrame) {
    hal::interrupt();
}

#[unsafe(no_mangle)]
extern "C" fn kernel_fault(esr: u64, elr: u64, far: u64) -> ! {
    match esr >> 26 {
        EC_INSTRUCTION_ABORT_SAME | EC_DATA_ABORT_SAME => {
            let (kind, level) = fault_kind(esr);
            writeln!(
                Uart,
                "toykernel: kernel fault: {kind} at level {level} on {far:#x}, from {elr:#x}"
            )
            .ok();
        },
        class => {
            writeln!(
                Uart,
                "toykernel: kernel fault: exception class {class:#x}, from {elr:#x}"
            )
            .ok();
        },
    }
    super::system_off()
}

#[unsafe(no_mangle)]
extern "C" fn unexpected_exception(vector: u64, esr: u64, elr: u64, far: u64) -> ! {
    writeln!(
        Uart,
        "toykernel: unexpected exception: vector {vector}, ESR {esr:#x}, from {elr:#x}, on {far:#x}"
    )
    .ok();
    super::system_off()
}
