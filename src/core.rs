//! The core: every decision the kernel makes, as functions with no I/O, no
//! global state, and no access to hardware, proven correct with Verus.

#![forbid(unsafe_code)]
// The compiler erases specifications and proofs, so an item only they use,
// such as a constant in a postcondition, looks unused to it; and the core
// grows API, proven and tested, before the HAL calls it.
#![allow(dead_code)]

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
pub mod paging;
pub mod perm;
pub mod process;
pub mod stack;
