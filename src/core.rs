//! The core: every decision the kernel makes, as functions with no I/O, no
//! global state, and no access to hardware, proven correct with Verus.

#![forbid(unsafe_code)]
// FIXME: nothing calls the core yet, on the host or on the target; step 1's
// frame allocator calls `align_down`. From then on, only the host needs this
// allowance, where tests are the only callers.
#![allow(dead_code)]

pub mod addr;
pub mod dtb;
