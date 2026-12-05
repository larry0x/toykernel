//! The PL031 real-time clock of QEMU's `virt` machine, which counts seconds
//! since 1970.

use super::arch::KERNEL_OFFSET;
use core::ptr;

// shortcut: the fixed address on QEMU's `virt` machine; read it from the
// device tree when the kernel supports a second machine.
/// The PL031's physical address.
pub const PHYS_BASE: u64 = 0x0901_0000;

/// The data register: the seconds since 1970.
const DR: usize = 0x00;

/// The seconds since 1970.
pub fn seconds() -> u64 {
    // SAFETY: the kernel's page tables map the PL031's registers as device
    // memory at this address, and reading its data register has no side
    // effects.
    u64::from(unsafe {
        ptr::read_volatile(((KERNEL_OFFSET + PHYS_BASE) as usize + DR) as *const u32)
    })
}
