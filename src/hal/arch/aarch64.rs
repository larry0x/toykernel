//! aarch64: the boot code, and power-off through PSCI.

mod psci;

pub use psci::system_off;

core::arch::global_asm!(include_str!("aarch64/boot.s"));
