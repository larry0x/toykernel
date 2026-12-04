//! aarch64: the boot code, the switch to new kernel page tables, and power-off
//! through PSCI.

mod psci;

pub use psci::system_off;

core::arch::global_asm!(include_str!("aarch64/boot.s"));

/// Every physical address `pa` is mapped at `KERNEL_OFFSET + pa`, in the
/// upper half of the virtual address space, which TTBR1 translates.
pub const KERNEL_OFFSET: u64 = 0xffff_0000_0000_0000;
