//! toykernel: a Linux-compatible kernel for aarch64, whose core is proven
//! correct with Verus. See README.md.
//!
//! The module `core` shadows Rust's `core` crate in this file only: here, the
//! crate is written `::core`.

#![cfg_attr(target_os = "none", no_std, no_main)]

extern crate alloc;

mod core;
#[cfg(target_os = "none")]
mod hal;

/// On the host, the crate builds only so that `cargo test` and clippy can
/// check the core.
#[cfg(not(target_os = "none"))]
fn main() {}
