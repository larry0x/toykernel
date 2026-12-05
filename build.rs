//! Links the bare-metal build with the kernel's linker script, which places
//! the kernel where QEMU's `virt` machine loads it, and writes the
//! initramfs the kernel embeds. Cargo does not track files passed to the
//! linker or read here, so this also tells it to rebuild when they change.

use std::{env, fs, path::Path};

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
        let archive = initramfs(&Path::new(&root).join(INITRAMFS_LIST));
        fs::write(Path::new(&out).join("initramfs.cpio"), archive).expect("OUT_DIR is writable");
    }
}

/// The newc cpio archive the list at `list` describes.
fn initramfs(list: &Path) -> Vec<u8> {
    println!("cargo::rerun-if-changed={}", list.display());
    let text = fs::read_to_string(list).unwrap_or_else(|e| panic!("{}: {e}", list.display()));
    let base = list.parent().expect("the list is in a directory");
    let mut archive = Archive::default();
    for (number, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        let fail = || -> ! { panic!("{}:{}: cannot read `{line}`", list.display(), number + 1) };
        let octal = |s: &str| u32::from_str_radix(s, 8).unwrap_or_else(|_| fail());
        let decimal = |s: &str| s.parse::<u32>().unwrap_or_else(|_| fail());
        match fields.as_slice() {
            ["dir", name, mode, uid, gid] => {
                archive.push(
                    name,
                    0o040000 | octal(mode),
                    decimal(uid),
                    decimal(gid),
                    2,
                    (0, 0),
                    &[],
                );
            },
            ["file", name, location, mode, uid, gid] => {
                let path = match location.strip_prefix('$') {
                    Some(var) => {
                        println!("cargo::rerun-if-env-changed={var}");
                        env::var(var)
                            .unwrap_or_else(|_| panic!("{var} names a file for the initramfs"))
                    },
                    None => base.join(location).display().to_string(),
                };
                println!("cargo::rerun-if-changed={path}");
                let data = fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
                archive.push(
                    name,
                    0o100000 | octal(mode),
                    decimal(uid),
                    decimal(gid),
                    1,
                    (0, 0),
                    &data,
                );
            },
            ["slink", name, target, mode, uid, gid] => {
                let mode = 0o120000 | octal(mode);
                archive.push(
                    name,
                    mode,
                    decimal(uid),
                    decimal(gid),
                    1,
                    (0, 0),
                    target.as_bytes(),
                );
            },
            ["nod", name, mode, uid, gid, kind, major, minor] => {
                // The kernel's file tree holds character devices only.
                let kind = match *kind {
                    "c" => 0o020000,
                    _ => fail(),
                };
                let rdev = (decimal(major), decimal(minor));
                archive.push(
                    name,
                    kind | octal(mode),
                    decimal(uid),
                    decimal(gid),
                    1,
                    rdev,
                    &[],
                );
            },
            _ => fail(),
        }
    }
    archive.push("TRAILER!!!", 0, 0, 0, 1, (0, 0), &[]);
    archive.bytes
}

/// A newc archive being written.
#[derive(Default)]
struct Archive {
    bytes: Vec<u8>,
    inodes: u32,
}

impl Archive {
    /// Adds an entry: a header, the name without its leading `/`, and the
    /// data, each padded to a multiple of 4 bytes.
    #[allow(clippy::too_many_arguments, reason = "one per header field")]
    fn push(
        &mut self,
        name: &str,
        mode: u32,
        uid: u32,
        gid: u32,
        nlink: u32,
        rdev: (u32, u32),
        data: &[u8],
    ) {
        let name = name.strip_prefix('/').unwrap_or(name);
        self.inodes += 1;
        let fields = [
            self.inodes,
            mode,
            uid,
            gid,
            nlink,
            0,
            u32::try_from(data.len()).expect("a file in the initramfs is under 4 GiB"),
            0,
            0,
            rdev.0,
            rdev.1,
            name.len() as u32 + 1,
            0,
        ];
        self.bytes.extend_from_slice(b"070701");
        for field in fields {
            self.bytes
                .extend_from_slice(format!("{field:08x}").as_bytes());
        }
        self.bytes.extend_from_slice(name.as_bytes());
        self.bytes.push(0);
        self.pad();
        self.bytes.extend_from_slice(data);
        self.pad();
    }

    fn pad(&mut self) {
        while !self.bytes.len().is_multiple_of(4) {
            self.bytes.push(0);
        }
    }
}
