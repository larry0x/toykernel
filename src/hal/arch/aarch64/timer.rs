//! The Arm generic timer: the virtual counter, which counts time since
//! boot; the virtual timer, which raises private peripheral interrupt 27 at
//! a deadline; and the EL1 physical timer, which raises interrupt 30 every
//! tick, for preemption.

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

/// The EL1 physical timer's interrupt ID at the GIC: the tick.
pub const TICK_INTID: u32 = 30;

/// A tick's length: 10 ms.
const TICK_NS: u128 = 10_000_000;

/// Raises the tick's interrupt a tick from now.
pub fn next_tick() {
    let ticks = (TICK_NS * frequency() / NSEC_PER_SEC) as u64;
    // SAFETY: the timer value and the control register only configure the
    // physical timer, which only this module uses.
    unsafe {
        asm!("msr cntp_tval_el0, {}", in(reg) ticks, options(nomem, nostack));
        asm!("msr cntp_ctl_el0, {}", "isb", in(reg) 1u64, options(nomem, nostack));
    }
}

/// If the tick fired, which raises its interrupt until the timer is set
/// again, starts the next one: so that it does not keep waking `wfi`
/// while the kernel waits with interrupts masked. Returns whether it fired.
pub fn clear_tick() -> bool {
    let ctl: u64;
    // SAFETY: reading CNTP_CTL_EL0 has no side effects.
    unsafe { asm!("mrs {}, cntp_ctl_el0", out(reg) ctl, options(nomem, nostack)) };
    // ISTATUS: the timer's condition is met.
    let fired = ctl & 0b100 != 0;
    if fired {
        next_tick();
    }
    fired
}
