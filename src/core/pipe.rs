//! Pipes: the kernel's buffers between a pipe's write end and its read
//! end, each an open file, as Linux's pipefs gives `pipe2`. A pipe is in
//! use while an open file is one of its ends; its slot is free once none
//! is, and the next `pipe2` may take it.
//!
//! shortcut: no `FIONREAD`, `F_GETPIPE_SZ`, nor `F_SETPIPE_SZ`, which give
//! `ENOTTY` and `EINVAL`; add them for a program that needs them.

#[allow(
    unused_imports,
    reason = "the specifications use them, and the normal build erases those"
)]
use super::{
    file,
    files::{Files, MAX_FDS, OpenFile},
};
use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

/// How many bytes a pipe holds: Linux's default, 16 pages.
pub const PIPE_SIZE: u64 = 65536;

/// The most bytes a write puts in a pipe all at once or not at all: POSIX's
/// `PIPE_BUF`, a page on Linux.
pub const PIPE_BUF: u64 = 4096;

/// The most pipes: as many as open files, as each in use has one.
pub const MAX_PIPES: usize = MAX_FDS;

/// A pipe: the bytes written to it and not yet read, oldest first, and the
/// owner `fstat` reports, who made it.
pub struct Pipe {
    pub buf: Vec<u8>,
    pub uid: u32,
    pub gid: u32,
}

/// Whether open file `f` is the write end of pipe `p` if `write`, else its
/// read end.
pub open spec fn is_end(f: OpenFile, p: int, write: bool) -> bool {
    &&& f.pipe == Some(p as usize)
    &&& if write {
        file::writable(f.flags)
    } else {
        file::readable(f.flags)
    }
}

/// Whether an open file of `files` is the write end of pipe `p` if
/// `write`, else its read end.
pub open spec fn has_end(files: Files, p: int, write: bool) -> bool {
    exists|i: int|
        0 <= i < MAX_FDS && #[trigger] files.file(i) is Some && is_end(
            files.file(i).unwrap(),
            p,
            write,
        )
}

/// Whether an open file of `files` is an end of pipe `p`.
pub open spec fn in_use(files: Files, p: int) -> bool {
    exists|i: int|
        0 <= i < MAX_FDS && #[trigger] files.file(i) is Some && files.file(i).unwrap().pipe == Some(
            p as usize,
        )
}

/// [`has_end`], computed.
pub(in crate::core) fn end_of(files: &Files, p: usize, write: bool) -> (r: bool)
    requires
        files.wf(),
    ensures
        r == has_end(*files, p as int, write),
{
    let mut i = 0;
    while i < MAX_FDS
        invariant
            files.wf(),
            i <= MAX_FDS,
            forall|j: int|
                0 <= j < i && #[trigger] files.file(j) is Some ==> !is_end(
                    files.file(j).unwrap(),
                    p as int,
                    write,
                ),
        decreases MAX_FDS - i,
    {
        if let Some(f) = files.slot(i) {
            let access = f.flags & 3;
            let end = if write {
                access == 1 || access == 2
            } else {
                access == 0 || access == 2
            };
            if f.pipe == Some(p) && end {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// The first of `count` pipe slots no open file of `files` uses, if one is
/// free.
pub(in crate::core) fn free_pipe(files: &Files, count: usize) -> (r: Option<usize>)
    requires
        files.wf(),
    ensures
        match r {
            Some(p) => p < count && !in_use(*files, p as int) && forall|q: int|
                0 <= q < p ==> #[trigger] in_use(*files, q),
            None => forall|p: int| 0 <= p < count ==> #[trigger] in_use(*files, p),
        },
{
    // The slots some open file uses.
    let mut used: Vec<bool> = Vec::new();
    while used.len() < count
        invariant
            used@.len() <= count,
            forall|p: int| 0 <= p < used@.len() ==> !#[trigger] used@[p],
        decreases count - used@.len(),
    {
        used.push(false);
    }
    let mut i = 0;
    while i < MAX_FDS
        invariant
            files.wf(),
            i <= MAX_FDS,
            used@.len() == count,
            forall|p: int|
                0 <= p < count ==> (#[trigger] used@[p] <==> exists|j: int|
                    0 <= j < i && #[trigger] files.file(j) is Some && files.file(j).unwrap().pipe
                        == Some(p as usize)),
        decreases MAX_FDS - i,
    {
        let ghost before = used@;
        if let Some(f) = files.slot(i) {
            if let Some(p) = f.pipe {
                if p < count {
                    used.set(p, true);
                }
            }
        }
        proof {
            assert forall|p: int| 0 <= p < count implies (#[trigger] used@[p] <==> exists|j: int|
                0 <= j < i + 1 && #[trigger] files.file(j) is Some && files.file(j).unwrap().pipe
                    == Some(p as usize)) by {
                if used@[p] && !before[p] {
                    assert(files.file(i as int) is Some && files.file(i as int).unwrap().pipe
                        == Some(p as usize));
                }
                if exists|j: int|
                    0 <= j < i + 1 && #[trigger] files.file(j) is Some && files.file(
                        j,
                    ).unwrap().pipe == Some(p as usize) {
                    let j = choose|j: int|
                        0 <= j < i + 1 && #[trigger] files.file(j) is Some && files.file(
                            j,
                        ).unwrap().pipe == Some(p as usize);
                    if j < i {
                        assert(before[p]);
                    }
                }
            }
        }
        i += 1;
    }
    let mut p = 0;
    while p < count
        invariant
            files.wf(),
            p <= count,
            used@.len() == count,
            forall|q: int| 0 <= q < count ==> (#[trigger] used@[q] <==> in_use(*files, q)),
            forall|q: int| 0 <= q < p ==> #[trigger] in_use(*files, q),
        decreases count - p,
    {
        if !used[p] {
            return Some(p);
        }
        p += 1;
    }
    None
}

/// How many of `n` bytes, more than none, a write puts in a pipe holding
/// `held`, with a reader, as Linux's `pipe_write` does: all, if they fit;
/// none, if they do not and are at most [`PIPE_BUF`], which go all at once
/// or wait, or if the pipe is full; otherwise as many as fit.
///
/// shortcut: a pipe holds [`PIPE_SIZE`] bytes, where Linux's holds 16
/// pages, a page for each write it cannot add to the last; and a write of
/// more than [`PIPE_BUF`] returns once as many as fit are in, where Linux's
/// waits for room for the rest; follow Linux when a program depends on it.
pub open spec fn fits(held: u64, n: u64) -> u64 {
    let room = (PIPE_SIZE - held) as u64;
    if n <= room {
        n
    } else if n <= PIPE_BUF {
        0
    } else {
        room
    }
}

/// [`fits`], computed.
pub(in crate::core) fn fits_of(held: u64, n: u64) -> (r: u64)
    requires
        held <= PIPE_SIZE,
    ensures
        r == fits(held, n),
        r <= n,
        held + r <= PIPE_SIZE,
{
    let room = PIPE_SIZE - held;
    if n <= room {
        n
    } else if n <= PIPE_BUF {
        0
    } else {
        room
    }
}

} // verus!
