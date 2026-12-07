//! Links the bare-metal build with the kernel's linker script, which places
//! the kernel where QEMU's `virt` machine loads it, and writes the
//! initramfs the kernel embeds. Cargo does not track files passed to the
//! linker or read here, so this also tells it to rebuild when they change.

use std::{env, fs, path::Path};

#[path = "initramfs/archive.rs"]
mod archive;

const LINKER_SCRIPT: &str = "src/hal/arch/aarch64/kernel.ld";
const INITRAMFS_LIST: &str = "initramfs/initramfs.list";

fn main() {
    println!("cargo::rerun-if-changed={LINKER_SCRIPT}");
    let bare_metal = env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("none");
    let aarch64 = env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("aarch64");
    if bare_metal && aarch64 {
        let root = env::var("CARGO_MANIFEST_DIR").expect("Cargo sets CARGO_MANIFEST_DIR");
        println!("cargo::rustc-link-arg-bins=-T{root}/{LINKER_SCRIPT}");
        let out = env::var("OUT_DIR").expect("Cargo sets OUT_DIR");
        let archive = archive::initramfs(&Path::new(&root).join(INITRAMFS_LIST), &mut |line| {
            println!("{line}");
        });
        fs::write(Path::new(&out).join("initramfs.cpio"), archive).expect("OUT_DIR is writable");
    }
}
