//! The code specific to one CPU architecture. Each architecture provides the
//! same functions, re-exported here.

#[cfg(target_arch = "aarch64")]
mod aarch64;
#[cfg(target_arch = "aarch64")]
pub use aarch64::*;
