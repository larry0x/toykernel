//! The PL011 UART (Universal Asynchronous Receiver-Transmitter) of QEMU's
//! `virt` machine: the serial terminal.

use core::{fmt, ptr};

// shortcut: the fixed address on QEMU's `virt` machine; read it from the
// device tree when the kernel supports a second machine.
const BASE: usize = 0x0900_0000;

/// The data register, and the flag register with its "transmit FIFO full" bit.
const DR: usize = 0x00;
const FR: usize = 0x18;
const FR_TXFF: u32 = 1 << 5;

/// The serial terminal, as a [`fmt::Write`] target.
pub struct Uart;

impl fmt::Write for Uart {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for byte in s.bytes() {
            // A terminal moves to the start of the line only on a carriage
            // return, so each newline goes out as both, as Linux's terminals
            // do by default.
            if byte == b'\n' {
                write_byte(b'\r');
            }
            write_byte(byte);
        }
        Ok(())
    }
}

fn write_byte(byte: u8) {
    // SAFETY: BASE is the PL011's register block on QEMU's `virt` machine, the
    // MMU is off so the address is physical, and the registers are 32 bits wide.
    unsafe {
        while ptr::read_volatile((BASE + FR) as *const u32) & FR_TXFF != 0 {}
        ptr::write_volatile((BASE + DR) as *mut u32, u32::from(byte));
    }
}
