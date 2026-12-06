//! Addresses and pages.

use vstd::prelude::*;

verus! {

/// The size of a page, and of a physical frame, in bytes.
pub const PAGE_SIZE: u64 = 4096;

/// Rounds `addr` down to a multiple of [`PAGE_SIZE`].
pub(in crate::core) fn align_down(addr: u64) -> (aligned: u64)
    ensures
        aligned % PAGE_SIZE == 0,
        aligned <= addr,
        addr - aligned < PAGE_SIZE,
{
    let aligned = addr & !(PAGE_SIZE - 1);
    assert(aligned % 4096 == 0 && aligned <= addr && addr - aligned < 4096) by (bit_vector)
        requires
            aligned == addr & !4095u64,
    ;
    aligned
}

} // verus!

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn align_down_rounds_down_to_a_page() {
        assert_eq!(align_down(0), 0);
        assert_eq!(align_down(1), 0);
        assert_eq!(align_down(4095), 0);
        assert_eq!(align_down(4096), 4096);
        assert_eq!(align_down(4097), 4096);
        assert_eq!(align_down(u64::MAX), u64::MAX - 4095);
    }
}
