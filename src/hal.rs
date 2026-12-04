//! The HAL (hardware abstraction layer): boot code, devices, and every other
//! piece of code that touches the hardware. All `unsafe` code and all assembly
//! live here.

mod arch;
mod uart;

use crate::core::dtb;
use arch::KERNEL_OFFSET;
use core::{fmt::Write, panic::PanicInfo, ptr, slice, str};

/// Prints to the serial terminal, like `println!`.
macro_rules! println {
    ($($arg:tt)*) => {
        writeln!(uart::Uart, $($arg)*).ok()
    };
}

/// Where QEMU's `virt` machine puts the device tree for an ELF kernel: the
/// start of RAM. The kernel is loaded 2 MiB after, which bounds its size.
const DTB_PHYS: u64 = 0x4000_0000;
const DTB_MAX_SIZE: usize = 0x20_0000;

/// The first Rust code to run. The boot code calls it in the upper half, with
/// the boot page tables, a stack, and the BSS section zeroed.
#[unsafe(no_mangle)]
extern "C" fn kmain() -> ! {
    println!("toykernel: booted");

    let dtb = device_tree();
    let tree = dtb::parse(dtb).unwrap_or_else(|error| panic!("device tree: {error:?}"));
    println!("toykernel: memory: {} MiB", tree.memory_size >> 20);
    if let Some((start, len)) = tree.bootargs {
        let bootargs = str::from_utf8(&dtb[start..start + len]).unwrap_or("<not UTF-8>");
        println!("toykernel: command line: {bootargs}");
    }

    arch::system_off()
}

/// The device tree blob, of the length its header gives, at most
/// [`DTB_MAX_SIZE`].
fn device_tree() -> &'static [u8] {
    let base = (KERNEL_OFFSET + DTB_PHYS) as *const u8;
    // SAFETY: the boot page tables map the RAM, the device tree is at its
    // start, and nothing writes to it: the frame allocator never hands out
    // its frames. The header's bytes 4 to 7 hold the blob's total size, big
    // endian.
    unsafe {
        let mut size = [0u8; 4];
        ptr::copy_nonoverlapping(base.add(4), size.as_mut_ptr(), 4);
        let size = (u32::from_be_bytes(size) as usize).min(DTB_MAX_SIZE);
        slice::from_raw_parts(base, size)
    }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    println!("toykernel: panic: {info}");
    arch::system_off()
}
