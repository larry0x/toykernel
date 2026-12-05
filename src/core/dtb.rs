//! Reading the device tree: the flattened blob, in the format of the
//! Devicetree Specification, in which the firmware (here, QEMU) describes the
//! machine. The kernel reads two things from it: where the RAM is, and the
//! command line.

use vstd::prelude::*;

verus! {

/// What the kernel reads from the device tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceTree {
    /// The physical address where the RAM starts, and its size in bytes,
    /// from the `reg` property of the `memory` node.
    pub memory_base: u64,
    pub memory_size: u64,
    /// The command line, from the `bootargs` property of the `chosen` node,
    /// as the position and the length of its bytes in the blob, without the
    /// terminating zero byte.
    pub bootargs: Option<(usize, usize)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The blob does not start with the device tree's magic number.
    BadMagic,
    /// The blob is shorter than its header says, or a header field, token,
    /// or property runs past its end, or it has no end token.
    Truncated,
    /// A token the format does not define, or an end of node with no node.
    Malformed,
    /// The `reg` property of the `memory` node is missing, is shorter than
    /// an address and a size, or the cell count of either is not 1 or 2.
    NoMemory,
}

const MAGIC: u32 = 0xd00d_feed;
const BEGIN_NODE: u32 = 1;
const END_NODE: u32 = 2;
const PROP: u32 = 3;
const NOP: u32 = 4;
const END: u32 = 9;

/// The big-endian 32-bit number at `pos`, or `None` if it runs past the end.
fn read_u32(blob: &[u8], pos: usize) -> (r: Option<u32>)
    ensures
        r.is_some() <==> blob@.len() >= 4 && pos <= blob@.len() - 4,
{
    if blob.len() < 4 || pos > blob.len() - 4 {
        return None;
    }
    let b0 = blob[pos] as u32;
    let b1 = blob[pos + 1] as u32;
    let b2 = blob[pos + 2] as u32;
    let b3 = blob[pos + 3] as u32;
    Some((b0 << 24) | (b1 << 16) | (b2 << 8) | b3)
}

/// The number that `cells` big-endian 32-bit cells hold, 1 or 2 of them, at
/// byte `at` of the property value of `len` bytes at `value`; or `None` if
/// they run past the value's declared length. Every read of a property's
/// value goes through here, so none reads past it, into what follows.
#[allow(clippy::question_mark, clippy::manual_map, reason = "Verus has no specification for ? or map on Option")]
fn read_value(blob: &[u8], value: usize, len: usize, at: usize, cells: u32) -> (r: Option<u64>)
    requires
        value + len <= blob@.len(),
    ensures
        r is Some ==> (cells == 1 || cells == 2) && at + 4 * cells <= len,
{
    // The slice's length is a usize, which bounds the positions.
    let _ = blob.len();
    if cells != 1 && cells != 2 {
        return None;
    }
    let size = 4 * cells as usize;
    if at > len || size > len - at {
        return None;
    }
    let high = match read_u32(blob, value + at) {
        Some(high) => high,
        None => return None,
    };
    if cells == 1 {
        return Some(high as u64);
    }
    match read_u32(blob, value + at + 4) {
        Some(low) => Some(((high as u64) << 32) | low as u64),
        None => None,
    }
}

/// Whether the bytes at `pos` are `name`, followed by a zero byte, or, when
/// `unit` is true, by an `@` and a unit address, as in `memory@40000000`.
fn name_is(blob: &[u8], pos: usize, name: &[u8], unit: bool) -> bool {
    let mut i: usize = 0;
    while i < name.len()
        invariant
            i <= name@.len(),
        decreases name@.len() - i,
    {
        if pos > blob.len() || i >= blob.len() - pos || blob[pos + i] != name[i] {
            return false;
        }
        i += 1;
    }
    if pos > blob.len() || i >= blob.len() - pos {
        return false;
    }
    let next = blob[pos + i];
    next == 0 || (unit && next == 0x40)  // '@'
}

/// The position just after the zero byte that ends the string at `pos`.
fn skip_string(blob: &[u8], pos: usize) -> (r: Option<usize>)
    ensures
        r matches Some(end) ==> pos < end <= blob@.len(),
{
    let mut i = pos;
    while i < blob.len()
        invariant
            pos <= i,
        decreases blob@.len() - i,
    {
        if blob[i] == 0 {
            return Some(i + 1);
        }
        i += 1;
    }
    None
}

/// `pos` rounded up to a multiple of 4, which tokens are aligned to.
#[allow(clippy::manual_is_multiple_of, reason = "Verus has no specification for is_multiple_of")]
fn align4(pos: usize) -> (r: Option<usize>)
    ensures
        r matches Some(aligned) ==> pos <= aligned <= pos + 3,
{
    if pos % 4 == 0 {
        Some(pos)
    } else if pos > usize::MAX - 3 {
        None
    } else {
        Some(pos + (4 - pos % 4))
    }
}

/// Reads the RAM's location and the command line from the device tree
/// `blob`. Every read stays inside `blob`, and the bootargs range lies in it.
pub fn parse(blob: &[u8]) -> (r: Result<DeviceTree, Error>)
    ensures
        r matches Ok(tree) ==> (tree.bootargs matches Some((start, len)) ==> start
            + len <= blob@.len()),
{
    if read_u32(blob, 0) != Some(MAGIC) {
        return Err(Error::BadMagic);
    }
    match read_u32(blob, 4) {
        Some(total_size) if total_size as usize <= blob.len() => {},
        _ => return Err(Error::Truncated),
    }
    let off_struct = match read_u32(blob, 8) {
        Some(off) => off as usize,
        None => return Err(Error::Truncated),
    };
    if off_struct > blob.len() {
        return Err(Error::Truncated);
    }
    let off_strings = match read_u32(blob, 12) {
        Some(off) => off as usize,
        None => return Err(Error::Truncated),
    };

    // The root's cell counts: QEMU's `virt` machine uses 2 and 2, and the
    // specification's defaults are 2 and 1.
    let mut address_cells: u32 = 2;
    let mut size_cells: u32 = 1;
    let mut memory: Option<(u64, u64)> = None;
    let mut bootargs: Option<(usize, usize)> = None;

    // The depth of the node being read: 1 in the root, 2 in its children.
    let mut depth: usize = 0;
    let mut in_memory = false;
    let mut in_chosen = false;

    let mut ended = false;
    let mut pos = off_struct;
    while pos < blob.len()
        invariant
            pos <= blob@.len() + 3,
            bootargs matches Some((start, len)) ==> start + len <= blob@.len(),
        decreases blob@.len() + 3 - pos,
    {
        let token = match read_u32(blob, pos) {
            Some(token) => token,
            None => return Err(Error::Truncated),
        };
        let after_token = pos + 4;
        if token == BEGIN_NODE {
            if depth == usize::MAX {
                return Err(Error::Malformed);
            }
            depth += 1;
            if depth == 2 {
                in_memory = name_is(blob, after_token, b"memory", true);
                in_chosen = name_is(blob, after_token, b"chosen", false);
            }
            let end = match skip_string(blob, after_token) {
                Some(end) => end,
                None => return Err(Error::Truncated),
            };
            pos = match align4(end) {
                Some(next) => next,
                None => return Err(Error::Truncated),
            };
        } else if token == END_NODE {
            if depth == 0 {
                return Err(Error::Malformed);
            }
            if depth == 2 {
                in_memory = false;
                in_chosen = false;
            }
            depth -= 1;
            pos = after_token;
        } else if token == PROP {
            let len = match read_u32(blob, after_token) {
                Some(len) => len as usize,
                None => return Err(Error::Truncated),
            };
            if after_token > usize::MAX - 4 {
                return Err(Error::Truncated);
            }
            let name_off = match read_u32(blob, after_token + 4) {
                Some(off) => off as usize,
                None => return Err(Error::Truncated),
            };
            // read_u32 succeeded at after_token + 4, so these do not overflow.
            let value = after_token + 8;
            if value > blob.len() || len > blob.len() - value {
                return Err(Error::Truncated);
            }
            if off_strings > usize::MAX - name_off {
                return Err(Error::Truncated);
            }
            let name = off_strings + name_off;
            // A property's value is read only within its declared length:
            // through read_value, and, for the command line, within `len`.
            if depth == 1 && name_is(blob, name, b"#address-cells", false) {
                address_cells = match read_value(blob, value, len, 0, 1) {
                    Some(cells) => cells as u32,
                    None => return Err(Error::Malformed),
                };
            } else if depth == 1 && name_is(blob, name, b"#size-cells", false) {
                size_cells = match read_value(blob, value, len, 0, 1) {
                    Some(cells) => cells as u32,
                    None => return Err(Error::Malformed),
                };
            } else if depth == 2 && in_memory && name_is(blob, name, b"reg", false) {
                // The size follows the address. A cell count other than 1 or
                // 2, or a value too short for both, leaves the memory unknown.
                let base = read_value(blob, value, len, 0, address_cells);
                let size_at = if address_cells == 1 { 4 } else { 8 };
                let size = read_value(blob, value, len, size_at, size_cells);
                if let (Some(base), Some(size)) = (base, size) {
                    memory = Some((base, size));
                }
            } else if depth == 2 && in_chosen && name_is(blob, name, b"bootargs", false) {
                // The value is a string; leave out its terminating zero byte.
                let text_len = if len > 0 && blob[value + len - 1] == 0 {
                    len - 1
                } else {
                    len
                };
                bootargs = Some((value, text_len));
            }
            pos = match align4(value + len) {
                Some(next) => next,
                None => return Err(Error::Truncated),
            };
        } else if token == NOP {
            pos = after_token;
        } else if token == END {
            ended = true;
            break;
        } else {
            return Err(Error::Malformed);
        }
    }

    if !ended {
        return Err(Error::Truncated);
    }
    match memory {
        Some((memory_base, memory_size)) => Ok(DeviceTree { memory_base, memory_size, bootargs }),
        None => Err(Error::NoMemory),
    }
}

} // verus!

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a device tree blob: a root with the given cell counts, a
    /// `memory@40000000` node with `reg`, and, if given, a `chosen` node with
    /// `bootargs`.
    fn blob(address_cells: u32, size_cells: u32, reg: &[u32], bootargs: Option<&str>) -> Vec<u8> {
        let mut strings = Vec::new();
        let mut name = |s: &str| {
            let off = strings.len() as u32;
            strings.extend_from_slice(s.as_bytes());
            strings.push(0);
            off
        };
        let (address_off, size_off, reg_off, bootargs_off) = (
            name("#address-cells"),
            name("#size-cells"),
            name("reg"),
            name("bootargs"),
        );

        let mut st = Vec::new();
        let push = |st: &mut Vec<u8>, word: u32| st.extend_from_slice(&word.to_be_bytes());
        let pad = |st: &mut Vec<u8>| {
            while !st.len().is_multiple_of(4) {
                st.push(0);
            }
        };
        let node = |st: &mut Vec<u8>, name: &str| {
            push(st, BEGIN_NODE);
            st.extend_from_slice(name.as_bytes());
            st.push(0);
            pad(st);
        };
        let prop = |st: &mut Vec<u8>, name_off: u32, value: &[u8]| {
            push(st, PROP);
            push(st, value.len() as u32);
            push(st, name_off);
            st.extend_from_slice(value);
            pad(st);
        };
        node(&mut st, "");
        prop(&mut st, address_off, &address_cells.to_be_bytes());
        prop(&mut st, size_off, &size_cells.to_be_bytes());
        node(&mut st, "memory@40000000");
        let reg: Vec<u8> = reg.iter().flat_map(|cell| cell.to_be_bytes()).collect();
        prop(&mut st, reg_off, &reg);
        push(&mut st, END_NODE);
        if let Some(bootargs) = bootargs {
            node(&mut st, "chosen");
            let mut value = bootargs.as_bytes().to_vec();
            value.push(0);
            prop(&mut st, bootargs_off, &value);
            push(&mut st, END_NODE);
        }
        push(&mut st, END_NODE);
        push(&mut st, END);

        // The header is 40 bytes, followed by an empty memory reservation
        // block of 16 bytes, the structure block, and the strings block.
        let off_struct = 40 + 16;
        let off_strings = off_struct + st.len();
        let total = off_strings + strings.len();
        let mut out = Vec::new();
        for word in [
            MAGIC,
            total as u32,
            off_struct as u32,
            off_strings as u32,
            40,
            17,
            16,
            0,
        ] {
            out.extend_from_slice(&word.to_be_bytes());
        }
        out.extend_from_slice(&(strings.len() as u32).to_be_bytes());
        out.extend_from_slice(&(st.len() as u32).to_be_bytes());
        out.extend_from_slice(&[0; 16]);
        out.extend_from_slice(&st);
        out.extend_from_slice(&strings);
        out
    }

    #[test]
    fn reads_the_memory_and_the_command_line() {
        let blob = blob(
            2,
            2,
            &[0, 0x4000_0000, 0, 0x1000_0000],
            Some("init=/bin/sh"),
        );
        let tree = parse(&blob).unwrap();
        assert_eq!(
            (tree.memory_base, tree.memory_size),
            (0x4000_0000, 0x1000_0000)
        );
        let (start, len) = tree.bootargs.unwrap();
        assert_eq!(&blob[start..start + len], b"init=/bin/sh");
    }

    #[test]
    fn reads_single_cells() {
        let tree = parse(&blob(1, 1, &[0x4000_0000, 0x800_0000], None)).unwrap();
        assert_eq!(
            (tree.memory_base, tree.memory_size, tree.bootargs),
            (0x4000_0000, 0x800_0000, None)
        );
    }

    #[test]
    fn rejects_a_wrong_magic_number() {
        let mut blob = blob(2, 2, &[0, 0x4000_0000, 0, 0x1000_0000], None);
        blob[0] = 0;
        assert_eq!(parse(&blob), Err(Error::BadMagic));
    }

    #[test]
    fn rejects_unsupported_cell_counts() {
        assert_eq!(
            parse(&blob(3, 2, &[0, 0, 0x4000_0000, 0, 0x1000_0000], None)),
            Err(Error::NoMemory)
        );
    }

    #[test]
    fn rejects_a_reg_shorter_than_an_address_and_a_size() {
        // Two address cells and two size cells, but only the address: the
        // size must not be read from the tokens that follow.
        assert_eq!(
            parse(&blob(2, 2, &[0, 0x4000_0000], None)),
            Err(Error::NoMemory)
        );
    }

    #[test]
    fn rejects_every_truncation_without_panicking() {
        let blob = blob(
            2,
            2,
            &[0, 0x4000_0000, 0, 0x1000_0000],
            Some("init=/bin/sh"),
        );
        for len in 0..blob.len() {
            assert!(
                parse(&blob[..len]).is_err(),
                "a blob cut to {len} bytes parsed"
            );
        }
    }
}
