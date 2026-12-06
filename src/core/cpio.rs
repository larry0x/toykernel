//! Reading the initramfs: a cpio archive in the "newc" format, as Linux's
//! `gen_init_cpio` and GNU cpio's `-H newc` write it.
//!
//! Each entry is a 110-byte header of ASCII text: the magic `070701`, then
//! 13 fields of 8 hexadecimal digits. Then come the entry's name, with its
//! terminating zero byte, padded so the next part starts at a multiple of 4
//! from the archive's start, and its data, padded the same way. An entry
//! named `TRAILER!!!` ends the archive.

use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

/// An entry of the archive: where its name and its data are, and what its
/// header says about it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    /// The name, without its zero byte: `name_len` bytes from `name_at`.
    pub name_at: usize,
    pub name_len: usize,
    /// The data: `data_len` bytes from `data_at`.
    pub data_at: usize,
    pub data_len: usize,
    /// The file's type and permission bits, as `st_mode`.
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    /// The number of names the file has: more than 1 for a hard link.
    pub nlink: u32,
    /// For a device file, its major and minor numbers.
    pub rdev_major: u32,
    pub rdev_minor: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// A header does not start with `070701`, or a field is not 8
    /// hexadecimal digits.
    BadHeader,
    /// A header, name, or data runs past the archive's end, or the archive
    /// ends without a trailer.
    Truncated,
    /// More entries than [`MAX_ENTRIES`], or a name longer than
    /// [`MAX_NAME`], or with no zero byte at its end.
    TooLarge,
}

/// The size of a header.
const HEADER: usize = 110;

/// The most entries the kernel reads, and the longest name, in bytes.
pub const MAX_ENTRIES: usize = 4096;

pub const MAX_NAME: usize = 4096;

/// What makes an entry lie inside an archive of `len` bytes.
pub open spec fn entry_ok(e: Entry, len: int) -> bool {
    &&& e.name_at as int + e.name_len as int <= len
    &&& e.data_at as int + e.data_len as int <= len
    &&& e.name_len <= MAX_NAME
}

/// The value of the hexadecimal digit `b`, or `None`.
fn hex_digit(b: u8) -> (r: Option<u32>)
    ensures
        r matches Some(d) ==> d < 16,
{
    if b >= 0x30 && b <= 0x39 {
        Some((b - 0x30) as u32)
    } else if b >= 0x61 && b <= 0x66 {
        Some((b - 0x61 + 10) as u32)
    } else if b >= 0x41 && b <= 0x46 {
        Some((b - 0x41 + 10) as u32)
    } else {
        None
    }
}

/// Field `index` of the header at `at`: 8 hexadecimal digits after the
/// 6-byte magic.
fn field(archive: &[u8], at: usize, index: usize) -> (r: Option<u32>)
    requires
        at + HEADER <= archive@.len(),
        index < 13,
{
    // The slice's length is a usize, which bounds the positions.
    let _ = archive.len();
    let start = at + 6 + 8 * index;
    let mut value: u32 = 0;
    let mut i: usize = 0;
    while i < 8
        invariant
            i <= 8,
            start + 8 <= archive@.len(),
            value as int <= pow16(i as nat) - 1,
        decreases 8 - i,
    {
        let digit = match hex_digit(archive[start + i]) {
            Some(digit) => digit,
            None => return None,
        };
        proof {
            lemma_pow16_step(i as nat);
        }
        value = value * 16 + digit;
        i += 1;
    }
    Some(value)
}

/// 16 to the power `n`.
pub open spec fn pow16(n: nat) -> int
    decreases n,
{
    if n == 0 {
        1
    } else {
        16 * pow16((n - 1) as nat)
    }
}

/// Eight hexadecimal digits fit in 32 bits, one more digit at a time.
proof fn lemma_pow16_step(n: nat)
    requires
        n < 8,
    ensures
        16 * (pow16(n) - 1) + 15 == pow16(n + 1) - 1,
        pow16(n + 1) <= 0x1_0000_0000,
    decreases n,
{
    reveal_with_fuel(pow16, 9);
    if n > 0 {
        lemma_pow16_step((n - 1) as nat);
    }
}

/// `pos` rounded up to a multiple of 4, or `None` if that overflows.
fn align4(pos: usize) -> (r: Option<usize>)
    ensures
        r matches Some(aligned) ==> pos <= aligned <= pos + 3,
{
    let rest = pos % 4;
    if rest == 0 {
        Some(pos)
    } else if pos > usize::MAX - 3 {
        None
    } else {
        Some(pos + (4 - rest))
    }
}

/// Whether the `len` bytes at `at` are `TRAILER!!!`.
fn is_trailer(archive: &[u8], at: usize, len: usize) -> bool
    requires
        at + len <= archive@.len(),
{
    let _ = archive.len();
    let trailer = b"TRAILER!!!";
    if len != trailer.len() {
        return false;
    }
    let mut i: usize = 0;
    while i < len
        invariant
            i <= len,
            len == trailer@.len(),
            at + len <= archive@.len(),
        decreases len - i,
    {
        if archive[at + i] != trailer[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Reads the entries of the archive, up to its trailer. Every read stays
/// inside the archive, and every entry's name and data lie in it.
pub(in crate::core) fn parse(archive: &[u8]) -> (r: Result<Vec<Entry>, Error>)
    ensures
        r matches Ok(entries) ==> {
            &&& entries@.len() <= MAX_ENTRIES
            &&& forall|i: int|
                0 <= i < entries@.len() ==> entry_ok(#[trigger] entries@[i], archive@.len() as int)
        },
{
    let len = archive.len();
    let mut entries: Vec<Entry> = Vec::new();
    let mut at: usize = 0;
    loop
        invariant
            len == archive@.len(),
            at <= len + 3,
            entries@.len() <= MAX_ENTRIES,
            forall|i: int| 0 <= i < entries@.len() ==> entry_ok(#[trigger] entries@[i], len as int),
        decreases len + 3 - at,
    {
        if at > len || HEADER > len - at {
            return Err(Error::Truncated);
        }
        let magic = b"070701";
        let mut k: usize = 0;
        while k < 6
            invariant
                k <= 6,
                at + HEADER <= len,
                len == archive@.len(),
            decreases 6 - k,
        {
            if archive[at + k] != magic[k] {
                return Err(Error::BadHeader);
            }
            k += 1;
        }
        // Every field, read or not, must be 8 hexadecimal digits.
        let mut f: usize = 0;
        while f < 13
            invariant
                f <= 13,
                at + HEADER <= len,
                len == archive@.len(),
            decreases 13 - f,
        {
            if field(archive, at, f).is_none() {
                return Err(Error::BadHeader);
            }
            f += 1;
        }
        let mode = match field(archive, at, 1) {
            Some(v) => v,
            None => return Err(Error::BadHeader),
        };
        let uid = match field(archive, at, 2) {
            Some(v) => v,
            None => return Err(Error::BadHeader),
        };
        let gid = match field(archive, at, 3) {
            Some(v) => v,
            None => return Err(Error::BadHeader),
        };
        let nlink = match field(archive, at, 4) {
            Some(v) => v,
            None => return Err(Error::BadHeader),
        };
        let size = match field(archive, at, 6) {
            Some(v) => v as usize,
            None => return Err(Error::BadHeader),
        };
        let rdev_major = match field(archive, at, 9) {
            Some(v) => v,
            None => return Err(Error::BadHeader),
        };
        let rdev_minor = match field(archive, at, 10) {
            Some(v) => v,
            None => return Err(Error::BadHeader),
        };
        let name_size = match field(archive, at, 11) {
            Some(v) => v as usize,
            None => return Err(Error::BadHeader),
        };
        // The name, with its zero byte.
        let name_at = at + HEADER;
        if name_size == 0 || name_size > MAX_NAME + 1 {
            return Err(Error::TooLarge);
        }
        if name_size > len - name_at {
            return Err(Error::Truncated);
        }
        if archive[name_at + name_size - 1] != 0 {
            return Err(Error::TooLarge);
        }
        let name_len = name_size - 1;
        if is_trailer(archive, name_at, name_len) {
            return Ok(entries);
        }
        let data_at = match align4(name_at + name_size) {
            Some(next) => next,
            None => return Err(Error::Truncated),
        };
        if data_at > len || size > len - data_at {
            return Err(Error::Truncated);
        }
        if entries.len() >= MAX_ENTRIES {
            return Err(Error::TooLarge);
        }
        entries.push(
            Entry {
                name_at,
                name_len,
                data_at,
                data_len: size,
                mode,
                uid,
                gid,
                nlink,
                rdev_major,
                rdev_minor,
            },
        );
        at =
        match align4(data_at + size) {
            Some(next) => next,
            None => return Err(Error::Truncated),
        };
    }
}

} // verus!

#[cfg(test)]
pub mod tests {
    use super::*;
    use alloc::format;

    /// An archive in the newc format, with these entries: name, mode, and
    /// data; owned by root. Every character device is the console, 5, 1.
    pub(in crate::core) fn archive(entries: &[(&str, u32, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut push = |name: &str, mode: u32, data: &[u8]| {
            // Character devices are the console, but /dev/null.
            let rdev = if mode & 0o170000 != 0o020000 {
                (0, 0)
            } else if name == "dev/null" {
                (1, 3)
            } else {
                (5, 1)
            };
            let header = format!(
                "070701{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
                1,
                mode,
                0,
                0,
                1,
                0,
                data.len(),
                0,
                0,
                rdev.0,
                rdev.1,
                name.len() + 1,
                0
            );
            out.extend_from_slice(header.as_bytes());
            out.extend_from_slice(name.as_bytes());
            out.push(0);
            while !out.len().is_multiple_of(4) {
                out.push(0);
            }
            out.extend_from_slice(data);
            while !out.len().is_multiple_of(4) {
                out.push(0);
            }
        };
        for (name, mode, data) in entries {
            push(name, *mode, data);
        }
        push("TRAILER!!!", 0, &[]);
        out
    }

    fn name<'a>(archive: &'a [u8], e: &Entry) -> &'a [u8] {
        &archive[e.name_at..e.name_at + e.name_len]
    }

    #[test]
    fn reads_names_modes_and_data() {
        let a = archive(&[
            ("bin", 0o040755, b""),
            ("etc/passwd", 0o100644, b"root:x:0:0::/root:/bin/sh\n"),
        ]);
        let entries = parse(&a).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(name(&a, &entries[0]), b"bin");
        assert_eq!(entries[0].mode, 0o040755);
        assert_eq!(name(&a, &entries[1]), b"etc/passwd");
        let e = &entries[1];
        assert_eq!(
            &a[e.data_at..e.data_at + e.data_len],
            b"root:x:0:0::/root:/bin/sh\n"
        );
    }

    #[test]
    fn needs_a_trailer_and_a_magic_number() {
        let a = archive(&[("bin", 0o040755, b"")]);
        let without_trailer = &a[..a.len() - 124];
        assert_eq!(parse(without_trailer), Err(Error::Truncated));
        let mut bad = a.clone();
        bad[5] = b'2';
        assert_eq!(parse(&bad), Err(Error::BadHeader));
        // A digit of the mode field, bytes 14 to 21, and of the inode and
        // check fields, which the kernel does not use, bytes 6 to 13 and 102
        // to 109.
        for at in [15, 7, 109] {
            let mut not_hex = a.clone();
            not_hex[at] = b'g';
            assert_eq!(parse(&not_hex), Err(Error::BadHeader), "byte {at}");
        }
    }

    #[test]
    fn rejects_every_truncation_without_panicking() {
        let a = archive(&[("bin", 0o040755, b""), ("bin/hello", 0o100755, b"hello")]);
        // The trailer's name ends 3 bytes before the archive does: only its
        // padding follows, which nothing needs.
        for len in 0..a.len() - 3 {
            assert!(
                parse(&a[..len]).is_err(),
                "an archive cut to {len} bytes parsed"
            );
        }
        assert!(parse(&[b'0'; 200]).is_err());
    }
}
