//! The GICv3 (Generic Interrupt Controller, version 3) of QEMU's `virt`
//! machine: its distributor, the redistributor of the one CPU, and the
//! CPU's interface to it through system registers. QEMU runs the GIC
//! without its security extensions, so one group of interrupts, group 1,
//! signals IRQs to EL1.

use super::KERNEL_OFFSET;
use core::{arch::asm, ptr};

// shortcut: the fixed addresses of QEMU's `virt` machine; read them from the
// device tree when the kernel supports a second machine.
/// The distributor's registers, 64 KiB, and the redistributor's, 128 KiB.
pub const GICD_PHYS: u64 = 0x0800_0000;
pub const GICR_PHYS: u64 = 0x080a_0000;
/// The physical range the kernel maps: from the distributor to the
/// redistributor's end.
pub const PHYS_START: u64 = GICD_PHYS;
pub const PHYS_END: u64 = GICR_PHYS + 0x2_0000;

/// The distributor's control register, and its bits: affinity routing, the
/// group 1 enable, and "register write pending".
const GICD_CTLR: usize = 0x0;
const CTLR_ENABLE_GRP1: u32 = 1 << 1;
const CTLR_ARE: u32 = 1 << 4;
const CTLR_RWP: u32 = 1 << 31;
/// The distributor's per-interrupt registers: group, set-enable, priority,
/// and route.
const GICD_IGROUPR: usize = 0x80;
const GICD_ISENABLER: usize = 0x100;
const GICD_IPRIORITYR: usize = 0x400;
const GICD_IROUTER: usize = 0x6000;
/// The redistributor's wake register, and its bits.
const GICR_WAKER: usize = 0x14;
const WAKER_PROCESSOR_SLEEP: u32 = 1 << 1;
const WAKER_CHILDREN_ASLEEP: u32 = 1 << 2;

/// The interrupt ID an acknowledgement returns when none is pending.
pub const SPURIOUS: u32 = 1023;

fn register(base: u64, offset: usize) -> *mut u32 {
    ((KERNEL_OFFSET + base) as usize + offset) as *mut u32
}

/// Turns the GIC on for this CPU: the distributor with affinity routing,
/// the redistributor awake, and the CPU interface taking group 1
/// interrupts of any priority.
pub fn init() {
    // SAFETY: the kernel's page tables map the GIC's registers as device
    // memory at these addresses, and nothing else uses them.
    unsafe {
        ptr::write_volatile(register(GICD_PHYS, GICD_CTLR), CTLR_ARE | CTLR_ENABLE_GRP1);
        while ptr::read_volatile(register(GICD_PHYS, GICD_CTLR)) & CTLR_RWP != 0 {}
        let waker = register(GICR_PHYS, GICR_WAKER);
        ptr::write_volatile(waker, ptr::read_volatile(waker) & !WAKER_PROCESSOR_SLEEP);
        while ptr::read_volatile(waker) & WAKER_CHILDREN_ASLEEP != 0 {}
        // System register access to the CPU interface, every priority let
        // through, and group 1 on.
        asm!("msr icc_sre_el1, {}", "isb", in(reg) 1u64, options(nostack));
        asm!("msr icc_pmr_el1, {}", in(reg) 0xffu64, options(nostack));
        asm!("msr icc_bpr1_el1, {}", in(reg) 0u64, options(nostack));
        asm!("msr icc_igrpen1_el1, {}", "isb", in(reg) 1u64, options(nostack));
    }
}

/// Enables shared peripheral interrupt `intid`, in group 1, routed to this
/// CPU.
pub fn enable(intid: u32) {
    let (word, bit) = ((intid / 32) as usize * 4, 1u32 << (intid % 32));
    // SAFETY: as in `init`; these registers configure interrupt `intid`
    // alone.
    unsafe {
        let group = register(GICD_PHYS, GICD_IGROUPR + word);
        ptr::write_volatile(group, ptr::read_volatile(group) | bit);
        let priority =
            ((KERNEL_OFFSET + GICD_PHYS) as usize + GICD_IPRIORITYR + intid as usize) as *mut u8;
        ptr::write_volatile(priority, 0xa0);
        let route =
            ((KERNEL_OFFSET + GICD_PHYS) as usize + GICD_IROUTER + 8 * intid as usize) as *mut u64;
        ptr::write_volatile(route, 0);
        ptr::write_volatile(register(GICD_PHYS, GICD_ISENABLER + word), bit);
    }
}

/// The redistributor's registers for this CPU's private interrupts, 64 KiB
/// after its own.
const GICR_SGI: u64 = GICR_PHYS + 0x1_0000;

/// Enables private peripheral interrupt `intid`, in group 1.
pub fn enable_private(intid: u32) {
    let bit = 1u32 << intid;
    // SAFETY: as in `init`; these registers configure interrupt `intid`
    // alone.
    unsafe {
        let group = register(GICR_SGI, GICD_IGROUPR);
        ptr::write_volatile(group, ptr::read_volatile(group) | bit);
        let priority =
            ((KERNEL_OFFSET + GICR_SGI) as usize + GICD_IPRIORITYR + intid as usize) as *mut u8;
        ptr::write_volatile(priority, 0xa0);
        ptr::write_volatile(register(GICR_SGI, GICD_ISENABLER), bit);
    }
}

/// Acknowledges the highest-priority pending interrupt, and returns its ID,
/// or [`SPURIOUS`].
pub fn acknowledge() -> u32 {
    let intid: u64;
    // SAFETY: reading ICC_IAR1_EL1 acknowledges an interrupt, which only
    // this module does.
    unsafe { asm!("mrs {}, icc_iar1_el1", out(reg) intid, options(nostack)) };
    intid as u32
}

/// Ends the handling of interrupt `intid`.
pub fn end(intid: u32) {
    // SAFETY: writing ICC_EOIR1_EL1 ends an acknowledged interrupt.
    unsafe { asm!("msr icc_eoir1_el1, {}", in(reg) intid as u64, options(nostack)) };
}

/// Waits for an interrupt to be pending. It wakes even with IRQs masked,
/// as the kernel runs.
pub fn wait() {
    // SAFETY: `wfi` only waits.
    unsafe { asm!("wfi", options(nomem, nostack)) };
}
