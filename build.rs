//! Links the bare-metal build with the kernel's linker script, which places
//! the kernel where QEMU's `virt` machine loads it. Cargo does not track files
//! passed to the linker, so this also tells it to rebuild when the script
//! changes.

use std::env;

const LINKER_SCRIPT: &str = "src/hal/arch/aarch64/kernel.ld";

fn main() {
    println!("cargo::rerun-if-changed={LINKER_SCRIPT}");
    // The bare-metal build embeds the BusyBox this variable names.
    println!("cargo::rerun-if-env-changed=TOYKERNEL_BUSYBOX");
    let bare_metal = env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("none");
    let aarch64 = env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("aarch64");
    if bare_metal && aarch64 {
        let root = env::var("CARGO_MANIFEST_DIR").expect("Cargo sets CARGO_MANIFEST_DIR");
        println!("cargo::rustc-link-arg-bins=-T{root}/{LINKER_SCRIPT}");
    }
}
