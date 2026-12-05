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

/// The data register, and the flag register with its "transmit FIFO full"
/// and "receive FIFO empty" bits.
const DR: usize = 0x00;
const FR: usize = 0x18;
const FR_TXFF: u32 = 1 << 5;
const FR_RXFE: u32 = 1 << 4;
/// The interrupt mask and clear registers, and the receive and receive
/// timeout interrupts' bit.
const IMSC: usize = 0x38;
const ICR: usize = 0x44;
const RECEIVE: u32 = (1 << 4) | (1 << 6);

/// The UART's interrupt ID at the GIC: shared peripheral interrupt 1.
pub const INTID: u32 = 33;

/// Raises the UART's interrupt when bytes arrive.
pub fn enable_receive() {
    // SAFETY: as in `write_byte`.
    unsafe { ptr::write_volatile((BASE + IMSC) as *mut u32, RECEIVE) };
}

/// The bytes received so far, which empties the receive FIFO. The receive
/// interrupts are cleared first: a byte that arrives after the FIFO looks
/// empty raises them again, so waiting for it with `wfi` cannot miss it.
pub fn take_input() -> alloc::vec::Vec<u8> {
    let mut bytes = alloc::vec::Vec::new();
    // SAFETY: as in `write_byte`.
    unsafe {
        ptr::write_volatile((BASE + ICR) as *mut u32, RECEIVE);
        while ptr::read_volatile((BASE + FR) as *const u32) & FR_RXFE == 0 {
            bytes.push(ptr::read_volatile((BASE + DR) as *const u32) as u8);
        }
    }
    bytes
}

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
