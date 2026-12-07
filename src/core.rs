//! The core: every decision the kernel makes, as functions with no I/O, no
//! global state, and no access to hardware, proven correct with Verus.

#![forbid(unsafe_code)]
// The compiler erases specifications and proofs, so an item only they use,
// such as a constant in a postcondition, looks unused to it; and the core
// grows API, proven and tested, before the HAL calls it.
#![allow(dead_code)]
// Verus checks only calls to functions it has a specification for, and
// parses a subset of Rust. Where clippy prefers a form it lacks, the core
// writes the long form.
#![allow(clippy::collapsible_if, reason = "Verus does not support let chains")]
#![allow(clippy::len_zero, reason = "Verus has no specification for is_empty")]
#![allow(
    clippy::manual_div_ceil,
    reason = "Verus has no specification for div_ceil"
)]
#![allow(
    clippy::manual_is_multiple_of,
    reason = "Verus has no specification for is_multiple_of"
)]
#![allow(
    clippy::manual_map,
    reason = "Verus has no specification for Option::map"
)]
#![allow(
    clippy::manual_range_contains,
    reason = "Verus has no specification for RangeInclusive::contains"
)]
#![allow(
    clippy::question_mark,
    reason = "Verus has no specification for ? on Option"
)]
#![allow(
    clippy::vec_init_then_push,
    reason = "Verus has no specification for vec!"
)]
#![allow(
    non_shorthand_field_patterns,
    reason = "Verus expands a shorthand field pattern into its long form"
)]

pub mod addr;
pub mod cmdline;
pub mod cpio;
pub mod dtb;
pub mod elf;
pub mod file;
pub mod files;
pub mod frames;
pub mod fs;
pub mod kernel;
pub mod memory;
pub mod meta;
pub mod paging;
pub mod perm;
pub mod pipe;
pub mod process;
pub mod procs;
pub mod sigframe;
pub mod stack;
pub mod tty;
