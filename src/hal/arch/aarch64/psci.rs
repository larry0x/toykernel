//! PSCI (Power State Coordination Interface), the firmware interface that
//! powers the machine off. On QEMU's `virt` machine it is called with `hvc`.

use crate::hal::uart::Uart;
use core::{arch::asm, fmt::Write};

/// The function ID of SYSTEM_OFF.
const SYSTEM_OFF: u64 = 0x8400_0008;

/// Powers the machine off, which makes QEMU exit.
pub fn system_off() -> ! {
    Uart.write_str("toykernel: powering off\n").ok();
    // SAFETY: SYSTEM_OFF takes no arguments and touches no memory the kernel
    // uses. When it succeeds it does not return; the calling convention lets
    // it change the registers x0 to x17 if it does.
    unsafe {
        asm!("hvc #0", inout("x0") SYSTEM_OFF => _, clobber_abi("C"), options(nostack));
    }
    // Reached only if the firmware refused: wait forever.
    loop {
        // SAFETY: `wfi` only waits for an interrupt.
        unsafe { asm!("wfi", options(nomem, nostack)) };
    }
}
