//! The HAL (hardware abstraction layer): boot code, devices, and every other
//! piece of code that touches the hardware. All `unsafe` code and all assembly
//! live here.

mod arch;
mod uart;

use core::{fmt::Write, panic::PanicInfo};

/// The first Rust code to run. The architecture's boot code calls it with a
/// stack set up and the BSS section zeroed.
#[unsafe(no_mangle)]
extern "C" fn kmain() -> ! {
    uart::Uart.write_str("toykernel: booted\n").ok();
    arch::system_off()
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    writeln!(uart::Uart, "toykernel: panic: {info}").ok();
    arch::system_off()
}
