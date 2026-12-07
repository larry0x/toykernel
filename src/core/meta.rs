//! What the file syscalls report about inodes, laid out as aarch64 Linux
//! lays it out: `stat` records, and the records `getdents64` fills a buffer
//! with. Each layout is a specification of its exact bytes, which the code
//! is proven to produce.

use super::{
    fs::{DOT, Fs, Kind},
    perm::S_IFIFO,
};
use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

/// The size of aarch64's `struct stat`.
pub const STAT_SIZE: usize = 128;

/// The size tmpfs counts per directory entry, for a directory's size.
pub const BOGO_DIRENT_SIZE: u64 = 20;

/// The block size `stat` reports, and the size of a block it counts.
pub const BLKSIZE: u64 = 4096;

/// `getdents64`'s file types.
pub const DT_CHR: u8 = 2;

pub const DT_DIR: u8 = 4;

pub const DT_REG: u8 = 8;

pub const DT_LNK: u8 = 10;

/// The size of a `getdents64` record's fixed part: inode, offset, length,
/// and type.
pub const DIRENT_HEADER: usize = 19;

/// The `n` low bytes of `v`, least significant first.
pub open spec fn le(v: u64, n: nat) -> Seq<u8> {
    Seq::new(n, |i: int| ((v >> (8 * i) as u64) & 0xff) as u8)
}

/// `n` zero bytes.
pub open spec fn zeros(n: nat) -> Seq<u8> {
    Seq::new(n, |i: int| 0u8)
}

/// Appends the `n` low bytes of `v` to `out`, least significant first.
pub(in crate::core) fn push_le(out: &mut Vec<u8>, v: u64, n: usize)
    requires
        n <= 8,
    ensures
        final(out)@ == old(out)@ + le(v, n as nat),
{
    let ghost start = out@;
    let mut i: usize = 0;
    while i < n
        invariant
            i <= n <= 8,
            out@ == start + le(v, i as nat),
        decreases n - i,
    {
        out.push(((v >> (8 * i) as u64) & 0xff) as u8);
        i += 1;
        assert(out@ =~= start + le(v, i as nat));
    }
}

/// Appends `n` zero bytes to `out`.
pub(in crate::core) fn push_zeros(out: &mut Vec<u8>, n: usize)
    ensures
        final(out)@ == old(out)@ + zeros(n as nat),
{
    let ghost start = out@;
    let mut i: usize = 0;
    while i < n
        invariant
            i <= n,
            out@ == start + zeros(i as nat),
        decreases n - i,
    {
        out.push(0);
        i += 1;
        assert(out@ =~= start + zeros(i as nat));
    }
}

/// How many of `entries` are directories.
pub open spec fn count_dirs(fs: Fs, entries: Seq<(int, Seq<u8>)>) -> nat
    decreases entries.len(),
{
    if entries.len() == 0 {
        0
    } else {
        count_dirs(fs, entries.drop_last()) + if fs.inode(entries.last().0).kind
            == Kind::Directory {
            1nat
        } else {
            0nat
        }
    }
}

/// Inode `ino`'s link count: a directory's entry in its parent, its own
/// `.`, and each subdirectory's `..`; one for anything else.
pub open spec fn nlink(fs: Fs, ino: int) -> nat {
    if fs.inode(ino).kind == Kind::Directory {
        2 + count_dirs(fs, fs.children(ino))
    } else {
        1
    }
}

/// Inode `ino`'s size: a regular file's data, a symlink's target, and, as
/// tmpfs counts it, 20 bytes per entry for a directory, with `.` and `..`.
pub open spec fn size(fs: Fs, ino: int) -> nat {
    let n = fs.inode(ino);
    match n.kind {
        Kind::Regular => n.data_len as nat,
        Kind::Symlink => n.target@.len(),
        Kind::Directory => (BOGO_DIRENT_SIZE * (2 + fs.children(ino).len())) as nat,
        Kind::CharDevice => 0,
    }
}

/// The longest symlink target, with its zero byte, that tmpfs keeps in the
/// inode, taking no page.
pub const SHORT_SYMLINK_LEN: usize = 128;

/// The blocks of 512 bytes inode `ino` takes, as tmpfs counts them: whole
/// pages for a regular file's data, one page for a symlink target too long
/// to keep in the inode, and none for anything else.
pub open spec fn blocks(fs: Fs, ino: int) -> nat {
    let n = fs.inode(ino);
    match n.kind {
        Kind::Regular => ((n.data_len as int / BLKSIZE as int + if n.data_len as int
            % BLKSIZE as int != 0 {
            1int
        } else {
            0int
        }) * 8) as nat,
        Kind::Symlink => if n.target@.len() >= SHORT_SYMLINK_LEN {
            8
        } else {
            0
        },
        _ => 0,
    }
}

/// A device number, as Linux's `new_encode_dev` packs it.
pub open spec fn encode_dev(major: u32, minor: u32) -> u64 {
    (minor as u64 & 0xff) | ((major as u64) << 8u64) | ((minor as u64 & !0xffu64) << 12u64)
}

/// The number `stat` reports for inode `ino`: one more than its index, so
/// the root is 1, as Linux's rootfs numbers it.
pub open spec fn ino_number(ino: int) -> u64 {
    (ino + 1) as u64
}

/// The `stat` record of inode `ino`: device 0, the inode number, mode, link
/// count, owner, device numbers, size, block size, blocks, and times 0,
/// the archive's.
/// shortcut: one file system, so device 0; give each its own when there
/// are more.
pub open spec fn stat_bytes(fs: Fs, ino: int) -> Seq<u8> {
    let n = fs.inode(ino);
    le(0, 8) + le(ino_number(ino), 8) + le(n.mode as u64, 4) + le(nlink(fs, ino) as u64, 4) + le(
        n.uid as u64,
        4,
    ) + le(n.gid as u64, 4) + le(encode_dev(n.rdev_major, n.rdev_minor), 8) + zeros(8) + le(
        size(fs, ino) as u64,
        8,
    ) + le(BLKSIZE, 4) + zeros(4) + le(blocks(fs, ino) as u64, 8) + zeros(56)
}

/// The device `stat` reports for a pipe: an anonymous one, major 0, as
/// Linux's pipefs has.
pub const PIPE_DEV: u64 = 12;

/// The `stat` record of the pipe in slot `p`, owned by `uid` and `gid`:
/// [`PIPE_DEV`], the slot's number, from 1, a FIFO's mode `0600`, one link,
/// size 0, the block size, no blocks, and times 0.
/// shortcut: no times, as no clock reaches the pipes, and the slot's
/// number for the inode's; set them as Linux's when a program needs them.
pub open spec fn pipe_stat_bytes(p: int, uid: u32, gid: u32) -> Seq<u8> {
    le(PIPE_DEV, 8) + le((p + 1) as u64, 8) + le(S_IFIFO as u64 | 0o600, 4) + le(1, 4) + le(
        uid as u64,
        4,
    ) + le(gid as u64, 4) + zeros(8) + zeros(8) + le(0, 8) + le(BLKSIZE, 4) + zeros(4) + le(0, 8)
        + zeros(56)
}

/// [`pipe_stat_bytes`], computed.
pub(in crate::core) fn pipe_stat(p: usize, uid: u32, gid: u32) -> (r: Vec<u8>)
    requires
        p < 0xffff_ffff,
    ensures
        r@ == pipe_stat_bytes(p as int, uid, gid),
{
    let mut r = Vec::new();
    push_le(&mut r, PIPE_DEV, 8);
    push_le(&mut r, p as u64 + 1, 8);
    push_le(&mut r, S_IFIFO as u64 | 0o600, 4);
    push_le(&mut r, 1, 4);
    push_le(&mut r, uid as u64, 4);
    push_le(&mut r, gid as u64, 4);
    push_zeros(&mut r, 8);
    push_zeros(&mut r, 8);
    push_le(&mut r, 0, 8);
    push_le(&mut r, BLKSIZE, 4);
    push_zeros(&mut r, 4);
    push_le(&mut r, 0, 8);
    push_zeros(&mut r, 56);
    r
}

/// [`nlink`] and [`size`]'s directory part, computed.
fn count(fs: &Fs, ino: usize) -> (r: (u64, u64))
    requires
        fs.wf(),
        ino < fs.len(),
    ensures
        r.0 == count_dirs(*fs, fs.children(ino as int)),
        r.1 == fs.children(ino as int).len(),
        r.0 <= r.1 < super::fs::MAX_INODES,
{
    let entries = fs.list(ino);
    proof {
        fs.lemma_children(ino as int);
    }
    let ghost children = fs.children(ino as int);
    let mut dirs: u64 = 0;
    let mut k: usize = 0;
    while k < entries.len()
        invariant
            fs.wf(),
            k <= entries@.len() == children.len() < super::fs::MAX_INODES,
            children == fs.children(ino as int),
            forall|j: int| 0 <= j < children.len() ==> 0 < #[trigger] children[j].0 < fs.len(),
            forall|j: int| 0 <= j < entries@.len() ==> (#[trigger] entries@[j]).0 == children[j].0,
            dirs == count_dirs(*fs, children.take(k as int)),
            dirs <= k,
        decreases entries@.len() - k,
    {
        assert(children.take(k as int + 1).drop_last() =~= children.take(k as int));
        assert(entries@[k as int].0 == children[k as int].0);
        if matches!(fs.get(entries[k].0).kind, Kind::Directory) {
            dirs += 1;
        }
        k += 1;
    }
    assert(children.take(k as int) =~= children);
    (dirs, entries.len() as u64)
}

/// [`stat_bytes`], computed.
pub(in crate::core) fn stat(fs: &Fs, ino: usize) -> (r: Vec<u8>)
    requires
        fs.wf(),
        ino < fs.len(),
    ensures
        r@ == stat_bytes(*fs, ino as int),
        r@.len() == STAT_SIZE,
{
    proof {
        fs.lemma_len();
    }
    let n = fs.get(ino);
    // Only a directory's link count and size need its entries.
    let (nlink, size, blocks): (u64, u64, u64) = match n.kind {
        Kind::Directory => {
            let (dirs, entries) = count(fs, ino);
            (2 + dirs, BOGO_DIRENT_SIZE * (2 + entries), 0)
        },
        Kind::Regular => {
            let len = n.data_len as u64;
            (
                1,
                len,
                (len / BLKSIZE + if len % BLKSIZE != 0 {
                    1
                } else {
                    0
                }) * 8,
            )
        },
        Kind::Symlink => (
            1,
            n.target.len() as u64,
            if n.target.len() >= SHORT_SYMLINK_LEN {
                8
            } else {
                0
            },
        ),
        Kind::CharDevice => (1, 0, 0),
    };
    let rdev = (n.rdev_minor as u64 & 0xff) | ((n.rdev_major as u64) << 8u64) | ((
    n.rdev_minor as u64 & !0xffu64) << 12u64);
    let mut r = Vec::new();
    push_le(&mut r, 0, 8);
    push_le(&mut r, ino as u64 + 1, 8);
    push_le(&mut r, n.mode as u64, 4);
    push_le(&mut r, nlink, 4);
    push_le(&mut r, n.uid as u64, 4);
    push_le(&mut r, n.gid as u64, 4);
    push_le(&mut r, rdev, 8);
    push_zeros(&mut r, 8);
    push_le(&mut r, size, 8);
    push_le(&mut r, BLKSIZE, 4);
    push_zeros(&mut r, 4);
    push_le(&mut r, blocks, 8);
    push_zeros(&mut r, 56);
    r
}

/// A directory's entries as `getdents64` lists them: `.`, `..`, then each
/// entry in the order it was added; each an inode and a name.
pub open spec fn entries(fs: Fs, dir: int) -> Seq<(int, Seq<u8>)> {
    seq![(dir, seq![DOT]), (fs.inode(dir).parent as int, seq![DOT, DOT])] + fs.children(dir)
}

/// The length of a record for a name of `len` bytes: the fixed part, the
/// name, its zero byte, and padding to a multiple of 8.
pub open spec fn reclen(len: nat) -> nat {
    ((DIRENT_HEADER + len + 1 + 7) / 8 * 8) as nat
}

/// The type `getdents64` reports for inode `ino`.
pub open spec fn d_type(fs: Fs, ino: int) -> u8 {
    match fs.inode(ino).kind {
        Kind::Directory => DT_DIR,
        Kind::Regular => DT_REG,
        Kind::Symlink => DT_LNK,
        Kind::CharDevice => DT_CHR,
    }
}

/// The record of entry `e`, followed by the entry at position `next`.
pub open spec fn record(fs: Fs, e: (int, Seq<u8>), next: int) -> Seq<u8> {
    let len = reclen(e.1.len());
    le(ino_number(e.0), 8) + le(next as u64, 8) + le(len as u64, 2) + seq![d_type(fs, e.0)] + e.1
        + zeros((len - DIRENT_HEADER - e.1.len()) as nat)
}

/// What `getdents64` fills `room` bytes with, from position `pos` of
/// directory `dir`: the records of the entries from there, each whole,
/// until the next would not fit; and the position after the last.
pub open spec fn dents(fs: Fs, dir: int, pos: int, room: int) -> (Seq<u8>, int)
    decreases entries(fs, dir).len() - pos,
{
    let all = entries(fs, dir);
    if pos < 0 || pos >= all.len() || reclen(all[pos].1.len()) > room {
        (Seq::empty(), pos)
    } else {
        let r = record(fs, all[pos], pos + 1);
        let rest = dents(fs, dir, pos + 1, room - r.len());
        (r + rest.0, rest.1)
    }
}

/// Appends the record of entry `e` to `out`.
fn push_record(out: &mut Vec<u8>, fs: &Fs, ino: usize, name: &[u8], next: u64)
    requires
        fs.wf(),
        ino < fs.len(),
        name@.len() <= 4096,
    ensures
        final(out)@ == old(out)@ + record(*fs, (ino as int, name@), next as int),
{
    proof {
        fs.lemma_len();
    }
    let len = (DIRENT_HEADER + name.len() + 1 + 7) / 8 * 8;
    let kind = match fs.get(ino).kind {
        Kind::Directory => DT_DIR,
        Kind::Regular => DT_REG,
        Kind::Symlink => DT_LNK,
        Kind::CharDevice => DT_CHR,
    };
    let ghost start = out@;
    push_le(out, ino as u64 + 1, 8);
    push_le(out, next, 8);
    push_le(out, len as u64, 2);
    out.push(kind);
    let mut i: usize = 0;
    while i < name.len()
        invariant
            i <= name@.len(),
            out@ == start + le((ino + 1) as u64, 8) + le(next, 8) + le(len as u64, 2) + seq![kind]
                + name@.take(i as int),
        decreases name@.len() - i,
    {
        out.push(name[i]);
        i += 1;
        assert(out@ =~= start + le((ino + 1) as u64, 8) + le(next, 8) + le(len as u64, 2) + seq![
            kind,
        ] + name@.take(i as int));
    }
    assert(name@.take(i as int) =~= name@);
    push_zeros(out, len - DIRENT_HEADER - name.len());
}

/// [`dents`], computed, for directory `dir` from position `pos`: the bytes,
/// and the position after the last record.
pub(in crate::core) fn getdents(fs: &Fs, dir: usize, pos: u64, room: u64) -> (r: (Vec<u8>, u64))
    requires
        fs.wf(),
        fs.is_dir(dir as int),
    ensures
        r.0@ == dents(*fs, dir as int, pos as int, room as int).0,
        r.1 == dents(*fs, dir as int, pos as int, room as int).1,
{
    let children = fs.list(dir);
    proof {
        fs.lemma_children(dir as int);
        fs.lemma_parent(dir as int);
    }
    let ghost all = entries(*fs, dir as int);
    let mut out: Vec<u8> = Vec::new();
    let mut at = pos;
    let mut left = room;
    while at < children.len() as u64 + 2
        invariant
            fs.wf(),
            fs.is_dir(dir as int),
            all == entries(*fs, dir as int),
            all.len() == children@.len() + 2 < super::fs::MAX_INODES + 2,
            forall|k: int|
                0 <= k < all.len() ==> 0 <= #[trigger] all[k].0 < fs.len() && all[k].1.len() <= 255,
            forall|k: int|
                0 <= k < children@.len() ==> (#[trigger] children@[k]).0 == all[k + 2].0
                    && children@[k].1@ == all[k + 2].1,
            pos <= at,
            out@ + dents(*fs, dir as int, at as int, left as int).0 == dents(
                *fs,
                dir as int,
                pos as int,
                room as int,
            ).0,
            dents(*fs, dir as int, at as int, left as int).1 == dents(
                *fs,
                dir as int,
                pos as int,
                room as int,
            ).1,
        decreases all.len() - at,
    {
        let k = at as usize;
        let mut dots: Vec<u8> = Vec::new();
        dots.push(DOT);
        if k == 1 {
            dots.push(DOT);
        }
        let ino = if k == 0 {
            dir
        } else if k == 1 {
            fs.get(dir).parent
        } else {
            children[k - 2].0
        };
        let name: &[u8] = if k < 2 {
            dots.as_slice()
        } else {
            children[k - 2].1.as_slice()
        };
        proof {
            if k == 0 {
                assert(dots@ =~= seq![DOT]);
            } else if k == 1 {
                assert(dots@ =~= seq![DOT, DOT]);
            }
        }
        let len = ((DIRENT_HEADER + name.len() + 1 + 7) / 8 * 8) as u64;
        proof {
            assert(ino as int == all[k as int].0 && name@ == all[k as int].1);
            assert(len == reclen(all[k as int].1.len()));
        }
        if len > left {
            proof {
                assert(dents(*fs, dir as int, at as int, left as int) == (
                    Seq::<u8>::empty(),
                    at as int,
                ));
                assert(out@ + Seq::<u8>::empty() =~= out@);
            }
            return (out, at);
        }
        let ghost before = out@;
        push_record(&mut out, fs, ino, name, at + 1);
        proof {
            let r = record(*fs, all[k as int], at + 1);
            assert(r.len() == len) by {
                assert(r.len() == 8 + 8 + 2 + 1 + all[k as int].1.len() + (len - DIRENT_HEADER
                    - all[k as int].1.len()));
            }
            assert(dents(*fs, dir as int, at as int, left as int).0 == r + dents(
                *fs,
                dir as int,
                at + 1,
                left - len,
            ).0);
            assert(out@ + dents(*fs, dir as int, at + 1, left - len).0 =~= before + dents(
                *fs,
                dir as int,
                at as int,
                left as int,
            ).0);
        }
        left -= len;
        at += 1;
    }
    proof {
        assert(dents(*fs, dir as int, at as int, left as int) == (Seq::<u8>::empty(), at as int));
        assert(out@ + Seq::<u8>::empty() =~= out@);
    }
    (out, at)
}

} // verus!

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{cpio::tests::archive, fs::ROOT};
    use alloc::{string::String, vec};

    fn tree() -> Fs {
        Fs::from_archive(&archive(&[
            ("bin", 0o040755, b""),
            ("bin/sh", 0o120777, b"busybox"),
            ("dev", 0o040755, b""),
            ("dev/console", 0o020600, b""),
            ("etc", 0o040755, b""),
            ("etc/passwd", 0o100644, &[b'x'; 5000]),
            ("etc/near", 0o120777, &[b'a'; 127]),
            ("etc/far", 0o120777, &[b'a'; 128]),
        ]))
        .unwrap()
    }

    fn u32_at(b: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
    }

    fn u64_at(b: &[u8], at: usize) -> u64 {
        u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
    }

    fn at(fs: &Fs, path: &str) -> usize {
        let root = crate::core::perm::Creds { uid: 0, gid: 0 };
        fs.resolve(ROOT, path.as_bytes(), false, root).unwrap()
    }

    #[test]
    fn stat_lays_out_aarch64s_struct_stat() {
        let fs = tree();
        // st_ino at 8, st_mode at 16, st_nlink at 20, st_rdev at 32,
        // st_size at 48, st_blksize at 56, st_blocks at 64.
        let passwd = stat(&fs, at(&fs, "/etc/passwd"));
        assert_eq!(passwd.len(), 128);
        assert_eq!(u32_at(&passwd, 16), 0o100644);
        assert_eq!(u32_at(&passwd, 20), 1);
        assert_eq!(u64_at(&passwd, 48), 5000);
        assert_eq!(u32_at(&passwd, 56), 4096);
        assert_eq!(u64_at(&passwd, 64), 16);
        let root = stat(&fs, ROOT);
        assert_eq!(u64_at(&root, 8), 1);
        // The root's link count: its entry, its `.`, and three `..`.
        assert_eq!(u32_at(&root, 20), 5);
        assert_eq!(u64_at(&root, 48), 20 * 5);
        let console = stat(&fs, at(&fs, "/dev/console"));
        assert_eq!(u64_at(&console, 32), 0x501);
        let sh = stat(&fs, at(&fs, "/bin/sh"));
        assert_eq!(u32_at(&sh, 16), 0o120777);
        assert_eq!(u64_at(&sh, 48), 7);
        // No blocks for a directory, a device, or a symlink tmpfs keeps in
        // the inode, whose target and zero byte take at most 128 bytes; one
        // page for a longer one.
        assert_eq!(u64_at(&root, 64), 0);
        assert_eq!(u64_at(&console, 64), 0);
        assert_eq!(u64_at(&sh, 64), 0);
        assert_eq!(u64_at(&stat(&fs, at(&fs, "/etc/near")), 64), 0);
        assert_eq!(u64_at(&stat(&fs, at(&fs, "/etc/far")), 64), 8);
    }

    /// The entries the records in `buf` hold: inode number, next position,
    /// type, and name.
    fn decode(buf: &[u8]) -> Vec<(u64, u64, u8, String)> {
        let mut out = vec![];
        let mut at = 0;
        while at < buf.len() {
            let len = u16::from_le_bytes([buf[at + 16], buf[at + 17]]) as usize;
            assert_eq!(len % 8, 0);
            let name = &buf[at + 19..at + len];
            let end = name.iter().position(|&b| b == 0).unwrap();
            assert!(name[end..].iter().all(|&b| b == 0));
            out.push((
                u64_at(buf, at),
                u64_at(buf, at + 8),
                buf[at + 18],
                String::from_utf8(name[..end].to_vec()).unwrap(),
            ));
            at += len;
        }
        out
    }

    #[test]
    fn getdents_records_decode_to_each_entry_once() {
        let fs = tree();
        let (all, end) = getdents(&fs, ROOT, 0, 4096);
        assert_eq!(end, 5);
        assert_eq!(
            decode(&all),
            [
                (1, 1, DT_DIR, ".".into()),
                (1, 2, DT_DIR, "..".into()),
                (at(&fs, "/bin") as u64 + 1, 3, DT_DIR, "bin".into()),
                (at(&fs, "/dev") as u64 + 1, 4, DT_DIR, "dev".into()),
                (at(&fs, "/etc") as u64 + 1, 5, DT_DIR, "etc".into()),
            ]
        );
        // In a buffer with room for two records at a time, the same
        // entries, each once.
        let mut pos = 0;
        let mut pieces = vec![];
        loop {
            let (buf, next) = getdents(&fs, ROOT, pos, 48);
            if buf.is_empty() {
                break;
            }
            pieces.extend(decode(&buf));
            pos = next;
        }
        assert_eq!(pieces, decode(&all));
        let (none, at_end) = getdents(&fs, ROOT, 5, 4096);
        assert!(none.is_empty());
        assert_eq!(at_end, 5);
        let bin = getdents(&fs, at(&fs, "/bin"), 2, 4096).0;
        assert_eq!(decode(&bin)[0].2, DT_LNK);
    }
}
