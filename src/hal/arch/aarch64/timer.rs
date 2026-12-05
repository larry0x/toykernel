//! The Arm generic timer: the virtual counter, which counts time since
//! boot, and the virtual timer, which raises private peripheral interrupt
//! 27 at a deadline.

use core::arch::asm;

/// The virtual timer's interrupt ID at the GIC.
pub const INTID: u32 = 27;

const NSEC_PER_SEC: u128 = 1_000_000_000;

fn frequency() -> u128 {
    let frq: u64;
    // SAFETY: reading CNTFRQ_EL0 has no side effects.
    unsafe { asm!("mrs {}, cntfrq_el0", out(reg) frq, options(nomem, nostack)) };
    u128::from(frq)
}

/// The time since boot, in nanoseconds.
pub fn now() -> u64 {
    let count: u64;
    // SAFETY: reading CNTVCT_EL0 has no side effects; `isb` keeps the read
    // from being done early.
    unsafe { asm!("isb", "mrs {}, cntvct_el0", out(reg) count, options(nomem, nostack)) };
    (u128::from(count) * NSEC_PER_SEC / frequency()) as u64
}

/// Raises the timer's interrupt once the time since boot reaches `deadline`
/// nanoseconds.
pub fn arm(deadline: u64) {
    let ticks = (u128::from(deadline) * frequency()).div_ceil(NSEC_PER_SEC);
    let ticks = u64::try_from(ticks).unwrap_or(u64::MAX);
    // SAFETY: the compare value and the control register only configure the
    // virtual timer, which only this module uses.
    unsafe {
        asm!("msr cntv_cval_el0, {}", in(reg) ticks, options(nomem, nostack));
        asm!("msr cntv_ctl_el0, {}", "isb", in(reg) 1u64, options(nomem, nostack));
    }
}

/// Stops the timer, which lowers its interrupt.
pub fn disarm() {
    // SAFETY: as in `arm`.
    unsafe { asm!("msr cntv_ctl_el0, {}", "isb", in(reg) 0u64, options(nomem, nostack)) };
}
