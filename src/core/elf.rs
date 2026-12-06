//! Reading executables: the ELF (Executable and Linkable Format) header and
//! program headers of a statically linked aarch64 executable.

use super::kernel::USER_LIMIT;
use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

/// A loadable segment: `filesz` bytes of the file from `offset`, then zeros
/// up to `memsz` bytes, at virtual address `vaddr`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Segment {
    pub vaddr: u64,
    pub memsz: u64,
    pub offset: u64,
    pub filesz: u64,
    pub writable: bool,
    pub executable: bool,
}

/// What the kernel needs from an executable to start it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Executable {
    /// The address of the first instruction.
    pub entry: u64,
    /// Where the program headers are in memory, their size, and their number,
    /// for the auxiliary vector: the C library finds its thread-local storage
    /// through them.
    pub phdr: u64,
    pub phent: u64,
    pub phnum: u64,
    /// The loadable segments, in increasing order of address.
    pub segments: Vec<Segment>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The file does not start with the ELF magic number.
    BadMagic,
    /// Not a 64-bit, little-endian, aarch64, executable file.
    Unsupported,
    /// Dynamically linked: it names an interpreter.
    Dynamic,
    /// A header runs past the end of the file.
    Truncated,
    /// A loadable segment's bytes run past the end of the file, it runs past
    /// user space, its file size exceeds its memory size, its offset and
    /// address differ within a page, or it shares a page with, or comes
    /// before, the previous one.
    BadSegment,
    /// No loadable segment holds the program headers.
    NoProgramHeaders,
}

pub const PAGE: u64 = 4096;

const PT_LOAD: u32 = 1;

const PT_INTERP: u32 = 3;

const PF_X: u32 = 1;

const PF_W: u32 = 2;

const ET_EXEC: u16 = 2;

const EM_AARCH64: u16 = 183;

/// The size of a program header in a 64-bit ELF file.
pub const PHENT: u64 = 56;

/// The most program headers the kernel reads.
pub const MAX_PHNUM: u64 = 64;

/// The number of the page holding address `a`.
pub open spec fn page_of(a: u64) -> int {
    a as int / PAGE as int
}

/// One more than the number of the last page segment `s` touches.
pub open spec fn end_page(s: Segment) -> int {
    (s.vaddr as int + s.memsz as int + PAGE as int - 1) / PAGE as int
}

/// What makes a segment loadable from a file of `len` bytes.
pub open spec fn segment_ok(s: Segment, len: int) -> bool {
    &&& s.offset as int + s.filesz as int <= len
    &&& s.filesz <= s.memsz
    &&& s.vaddr as int + s.memsz as int <= USER_LIMIT as int
    &&& s.offset % PAGE == s.vaddr % PAGE
}

/// The little-endian number of `n` bytes at `pos`, or `None` if it runs past
/// the end.
fn read_le(file: &[u8], pos: u64, n: u64) -> (r: Option<u64>)
    requires
        n <= 8,
{
    let len = file.len() as u64;
    if pos > len || n > len - pos {
        return None;
    }
    let mut value: u64 = 0;
    let mut i: u64 = n;
    while i > 0
        invariant
            i <= n <= 8,
            len == file@.len(),
            pos + n <= len,
        decreases i,
    {
        i -= 1;
        let byte = file[(pos + i) as usize] as u64;
        value = (value << 8u64) | byte;
    }
    Some(value)
}

/// The size of the ELF header of a 64-bit file.
pub const HEADER_SIZE: u64 = 64;

/// What the ELF header says: the entry point, and where the program headers
/// are, `phnum` of them from offset `phoff`, which the file holds if it is
/// at least `phoff + phnum * PHENT` bytes long.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub entry: u64,
    pub phoff: u64,
    pub phnum: u64,
}

/// The size of the program headers `h` names.
pub open spec fn table_size(h: Header) -> int {
    h.phnum * PHENT
}

/// Reads the ELF header from `head`, the file's first bytes.
pub(in crate::core) fn parse_header(head: &[u8]) -> (r: Result<Header, Error>)
    ensures
        r matches Ok(h) ==> h.phnum <= MAX_PHNUM && h.phoff <= u64::MAX - MAX_PHNUM * PHENT,
{
    // e_ident: the magic number, then class 2 (64-bit) and data 1 (little
    // endian).
    if read_le(head, 0, 4) != Some(0x464c_457f) {
        return Err(Error::BadMagic);
    }
    if read_le(head, 4, 1) != Some(2) || read_le(head, 5, 1) != Some(1) {
        return Err(Error::Unsupported);
    }
    if read_le(head, 16, 2) != Some(ET_EXEC as u64) || read_le(head, 18, 2) != Some(
        EM_AARCH64 as u64,
    ) {
        return Err(Error::Unsupported);
    }
    let entry = match read_le(head, 24, 8) {
        Some(entry) => entry,
        None => return Err(Error::Truncated),
    };
    let phoff = match read_le(head, 32, 8) {
        Some(phoff) => phoff,
        None => return Err(Error::Truncated),
    };
    let phentsize = match read_le(head, 54, 2) {
        Some(size) => size,
        None => return Err(Error::Truncated),
    };
    let phnum = match read_le(head, 56, 2) {
        Some(n) => n,
        None => return Err(Error::Truncated),
    };
    if phentsize != PHENT || phnum > MAX_PHNUM {
        return Err(Error::Unsupported);
    }
    // phnum * PHENT is at most 3,584, so this does not overflow unless phoff
    // is near the top.

    if phoff > u64::MAX - MAX_PHNUM * PHENT {
        return Err(Error::Truncated);
    }
    Ok(Header { entry, phoff, phnum })
}

/// Reads the loadable segments from `table`, the program headers `h` names,
/// of a file of `file_len` bytes.
pub(in crate::core) fn parse_segments(h: Header, table: &[u8], file_len: u64) -> (r: Result<
    Executable,
    Error,
>)
    requires
        h.phnum <= MAX_PHNUM,
        h.phoff <= u64::MAX - MAX_PHNUM * PHENT,
    ensures
        r matches Ok(exe) ==> {
            &&& exe.entry == h.entry
            &&& forall|i: int|
                0 <= i < exe.segments@.len() ==> segment_ok(
                    #[trigger] exe.segments@[i],
                    file_len as int,
                )
            &&& forall|i: int, j: int|
                0 <= i < j < exe.segments@.len() ==> end_page(#[trigger] exe.segments@[i])
                    <= page_of(#[trigger] exe.segments@[j].vaddr)
        },
{
    let (entry, phoff, phnum) = (h.entry, h.phoff, h.phnum);
    let mut segments: Vec<Segment> = Vec::new();
    let mut phdr: Option<u64> = None;
    // The first page the next segment may use.
    let mut next_page: u64 = 0;
    let mut i: u64 = 0;
    while i < phnum
        invariant
            phnum <= MAX_PHNUM,
            phoff <= u64::MAX - MAX_PHNUM * PHENT,
            forall|k: int|
                0 <= k < segments@.len() ==> segment_ok(#[trigger] segments@[k], file_len as int),
            forall|k: int|
                0 <= k < segments@.len() ==> end_page(#[trigger] segments@[k]) <= next_page,
            forall|k: int, l: int|
                0 <= k < l < segments@.len() ==> end_page(#[trigger] segments@[k]) <= page_of(
                    #[trigger] segments@[l].vaddr,
                ),
        decreases phnum - i,
    {
        let header = i * PHENT;
        let p_type = match read_le(table, header, 4) {
            Some(t) => t as u32,
            None => return Err(Error::Truncated),
        };
        if p_type == PT_INTERP {
            return Err(Error::Dynamic);
        }
        if p_type == PT_LOAD {
            let flags = match read_le(table, header + 4, 4) {
                Some(f) => f as u32,
                None => return Err(Error::Truncated),
            };
            let offset = match read_le(table, header + 8, 8) {
                Some(v) => v,
                None => return Err(Error::Truncated),
            };
            let vaddr = match read_le(table, header + 16, 8) {
                Some(v) => v,
                None => return Err(Error::Truncated),
            };
            let filesz = match read_le(table, header + 32, 8) {
                Some(v) => v,
                None => return Err(Error::Truncated),
            };
            let memsz = match read_le(table, header + 40, 8) {
                Some(v) => v,
                None => return Err(Error::Truncated),
            };
            if offset > file_len || filesz > file_len - offset || filesz > memsz || vaddr
                > USER_LIMIT || memsz > USER_LIMIT - vaddr || offset % PAGE != vaddr % PAGE || vaddr
                / PAGE < next_page {
                return Err(Error::BadSegment);
            }
            let segment = Segment {
                vaddr,
                memsz,
                offset,
                filesz,
                writable: flags & PF_W != 0,
                executable: flags & PF_X != 0,
            };
            // The program headers are in memory if this segment's file bytes
            // hold them.
            if phdr.is_none() && offset <= phoff && phoff - offset <= filesz && phnum * PHENT
                <= filesz - (phoff - offset) {
                phdr = Some(vaddr + (phoff - offset));
            }
            proof {
                assert(page_of(segment.vaddr) >= next_page);
            }
            segments.push(segment);
            next_page = (vaddr + memsz + (PAGE - 1)) / PAGE;
        }
        i += 1;
    }
    match phdr {
        Some(phdr) => Ok(Executable { entry, phdr, phent: PHENT, phnum, segments }),
        None => Err(Error::NoProgramHeaders),
    }
}

/// Reads the loadable segments, and where the program headers are, from the
/// executable `file`.
pub(in crate::core) fn parse(file: &[u8]) -> (r: Result<Executable, Error>)
    ensures
        r matches Ok(exe) ==> {
            &&& forall|i: int|
                0 <= i < exe.segments@.len() ==> segment_ok(
                    #[trigger] exe.segments@[i],
                    file@.len() as int,
                )
            &&& forall|i: int, j: int|
                0 <= i < j < exe.segments@.len() ==> end_page(#[trigger] exe.segments@[i])
                    <= page_of(#[trigger] exe.segments@[j].vaddr)
        },
{
    let h = match parse_header(file) {
        Ok(h) => h,
        Err(e) => return Err(e),
    };
    let len = file.len() as u64;
    let size = h.phnum * PHENT;
    if h.phoff > len || size > len - h.phoff {
        return Err(Error::Truncated);
    }
    let table = slice_of(file, h.phoff as usize, size as usize);
    parse_segments(h, table.as_slice(), len)
}

/// The `len` bytes of `bytes` from `at`.
fn slice_of(bytes: &[u8], at: usize, len: usize) -> (r: Vec<u8>)
    requires
        at + len <= bytes@.len(),
    ensures
        r@ == bytes@.subrange(at as int, at + len),
{
    let mut r = Vec::new();
    let n = bytes.len();
    let mut k = 0;
    while k < len && at + k < n
        invariant
            at + len <= bytes@.len(),
            n == bytes@.len(),
            k <= len,
            r@ == bytes@.subrange(at as int, at + k),
        decreases len - k,
    {
        r.push(bytes[at + k]);
        k += 1;
        proof {
            assert(r@ =~= bytes@.subrange(at as int, at + k));
        }
    }
    r
}

} // verus!

#[cfg(test)]
mod tests {
    use super::*;

    /// A program header for a loadable segment.
    fn load(flags: u32, offset: u64, vaddr: u64, filesz: u64, memsz: u64) -> [u8; 56] {
        let mut h = [0u8; 56];
        h[0..4].copy_from_slice(&PT_LOAD.to_le_bytes());
        h[4..8].copy_from_slice(&flags.to_le_bytes());
        h[8..16].copy_from_slice(&offset.to_le_bytes());
        h[16..24].copy_from_slice(&vaddr.to_le_bytes());
        h[24..32].copy_from_slice(&vaddr.to_le_bytes());
        h[32..40].copy_from_slice(&filesz.to_le_bytes());
        h[40..48].copy_from_slice(&memsz.to_le_bytes());
        h[48..56].copy_from_slice(&0x10000u64.to_le_bytes());
        h
    }

    /// An executable file of `len` bytes with these program headers, right
    /// after the 64-byte ELF header.
    fn file(headers: &[[u8; 56]], len: usize) -> Vec<u8> {
        let mut f = vec![0u8; len];
        f[0..4].copy_from_slice(b"\x7fELF");
        f[4] = 2;
        f[5] = 1;
        f[6] = 1;
        f[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
        f[18..20].copy_from_slice(&EM_AARCH64.to_le_bytes());
        f[24..32].copy_from_slice(&0x40_0100u64.to_le_bytes());
        f[32..40].copy_from_slice(&64u64.to_le_bytes());
        f[52..54].copy_from_slice(&64u16.to_le_bytes());
        f[54..56].copy_from_slice(&56u16.to_le_bytes());
        f[56..58].copy_from_slice(&(headers.len() as u16).to_le_bytes());
        for (i, h) in headers.iter().enumerate() {
            f[64 + 56 * i..64 + 56 * (i + 1)].copy_from_slice(h);
        }
        f
    }

    #[test]
    fn reads_busyboxs_layout() {
        // The layout of nixpkgs' static BusyBox, scaled down: code from
        // offset 0, and data a page later with a larger memory size.
        let f = file(
            &[
                load(5, 0, 0x40_0000, 0x1540, 0x1540),
                load(6, 0x1b00, 0x41_1b00, 0x21, 0xa8),
            ],
            0x2000,
        );
        let exe = parse(&f).unwrap();
        assert_eq!(
            (exe.entry, exe.phdr, exe.phent, exe.phnum),
            (0x40_0100, 0x40_0040, 56, 2)
        );
        assert_eq!(
            exe.segments,
            [
                Segment {
                    vaddr: 0x40_0000,
                    memsz: 0x1540,
                    offset: 0,
                    filesz: 0x1540,
                    writable: false,
                    executable: true
                },
                Segment {
                    vaddr: 0x41_1b00,
                    memsz: 0xa8,
                    offset: 0x1b00,
                    filesz: 0x21,
                    writable: true,
                    executable: false
                },
            ]
        );
    }

    #[test]
    fn rejects_segments_that_share_a_page_or_go_backwards() {
        let shared = file(
            &[
                load(5, 0, 0x40_0000, 0x1540, 0x1540),
                load(6, 0x1600, 0x40_1600, 0x10, 0x10),
            ],
            0x2000,
        );
        assert_eq!(parse(&shared), Err(Error::BadSegment));
        let backwards = file(
            &[
                load(6, 0x1000, 0x41_0000, 0x10, 0x10),
                load(5, 0, 0x40_0000, 0x100, 0x100),
            ],
            0x2000,
        );
        assert_eq!(parse(&backwards), Err(Error::BadSegment));
    }

    #[test]
    fn rejects_segments_outside_the_file_or_user_space() {
        let past_file = file(&[load(5, 0, 0x40_0000, 0x3000, 0x3000)], 0x2000);
        assert_eq!(parse(&past_file), Err(Error::BadSegment));
        let kernel = file(&[load(5, 0, 0xffff_0000_0000_0000, 0x100, 0x100)], 0x2000);
        assert_eq!(parse(&kernel), Err(Error::BadSegment));
        let bigger_file = file(&[load(5, 0, 0x40_0000, 0x200, 0x100)], 0x2000);
        assert_eq!(parse(&bigger_file), Err(Error::BadSegment));
    }

    #[test]
    fn rejects_dynamic_executables() {
        let mut interp = [0u8; 56];
        interp[0..4].copy_from_slice(&PT_INTERP.to_le_bytes());
        assert_eq!(parse(&file(&[interp], 0x1000)), Err(Error::Dynamic));
    }

    #[test]
    fn rejects_every_truncation_without_panicking() {
        let f = file(&[load(5, 0, 0x40_0000, 0x100, 0x100)], 0x1000);
        for len in 0..200 {
            assert!(
                parse(&f[..len]).is_err(),
                "a file cut to {len} bytes parsed"
            );
        }
    }
}
