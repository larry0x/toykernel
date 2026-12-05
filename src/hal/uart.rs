//! The PL011 UART (Universal Asynchronous Receiver-Transmitter) of QEMU's
//! `virt` machine: the serial terminal.

use core::{fmt, ptr};

use super::arch::KERNEL_OFFSET;

// shortcut: the fixed address on QEMU's `virt` machine; read it from the
// device tree when the kernel supports a second machine.
/// The PL011's physical address, and the virtual address the kernel reaches
/// it at.
pub const PHYS_BASE: u64 = 0x0900_0000;
const BASE: usize = (KERNEL_OFFSET + PHYS_BASE) as usize;

/// The data register, and the flag register with its "transmit FIFO full" bit.
const DR: usize = 0x00;
const FR: usize = 0x18;
const FR_TXFF: u32 = 1 << 5;

/// The serial terminal, as a [`fmt::Write`] target.
pub struct Uart;

impl fmt::Write for Uart {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        write_bytes(s.as_bytes());
        Ok(())
    }
}

/// Writes the kernel's own `bytes` to the serial terminal. A terminal moves
/// to the start of the line only on a carriage return, so each newline goes
/// out as both. Programs' output goes through the core's terminal instead,
/// which processes it itself, and leaves by [`send`].
pub fn write_bytes(bytes: &[u8]) {
    for &byte in bytes {
        if byte == b'\n' {
            write_byte(b'\r');
        }
        write_byte(byte);
    }
}

/// Sends `bytes` to the serial terminal as they are.
pub fn send(bytes: &[u8]) {
    for &byte in bytes {
        write_byte(byte);
    }
}

fn write_byte(byte: u8) {
    // SAFETY: BASE is where the page tables map the PL011's register block on
    // QEMU's `virt` machine, as device memory, and its registers are 32 bits
    // wide.
    unsafe {
        while ptr::read_volatile((BASE + FR) as *const u32) & FR_TXFF != 0 {}
        ptr::write_volatile((BASE + DR) as *mut u32, u32::from(byte));
    }
}
