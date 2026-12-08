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

/// The most pipes at once, which bounds the memory their bytes take to
/// 1 MiB of the kernel's heap; `pipe2` gives `ENFILE` beyond, as Linux's
/// does beyond its pipe limits.
/// shortcut: at most 16 pipes, where Linux bounds pipes by each user's
/// pages; raise it with the kernel's heap.
pub const MAX_PIPES: usize = 16;

/// Where byte `i` of a ring buffer of [`PIPE_SIZE`] bytes starting at
/// `start` is.
pub open spec fn ring(start: int, i: int) -> int {
    if start + i < PIPE_SIZE {
        start + i
    } else {
        start + i - PIPE_SIZE
    }
}

/// A pipe: the bytes written to it and not yet read, oldest first, in a
/// ring buffer of [`PIPE_SIZE`] bytes, allocated once something is
/// written, from `start`, `len` of them; and the owner `fstat` reports,
/// who made it.
pub struct Pipe {
    pub data: Vec<u8>,
    pub start: usize,
    pub len: usize,
    pub uid: u32,
    pub gid: u32,
}

impl Pipe {
    /// The bytes the pipe holds, oldest first.
    pub closed spec fn bytes(&self) -> Seq<u8> {
        Seq::new(self.len as nat, |i: int| self.data@[ring(self.start as int, i)])
    }

    /// The buffer holds what [`Pipe::bytes`] says: its start is in it, and
    /// it holds at most [`PIPE_SIZE`] bytes, any of them in a buffer of as
    /// many.
    pub closed spec fn ok(&self) -> bool {
        &&& self.start < PIPE_SIZE
        &&& self.len <= PIPE_SIZE
        &&& self.len > 0 ==> self.data@.len() == PIPE_SIZE
    }

    /// A pipe holds at most [`PIPE_SIZE`] bytes.
    pub proof fn lemma_len(&self)
        requires
            self.ok(),
        ensures
            self.bytes().len() <= PIPE_SIZE,
    {
    }

    /// An empty pipe, owned by `uid` and `gid`.
    pub(in crate::core) fn new(uid: u32, gid: u32) -> (r: Pipe)
        ensures
            r.ok(),
            r.bytes() == Seq::<u8>::empty(),
            r.uid == uid && r.gid == gid,
    {
        let r = Pipe { data: Vec::new(), start: 0, len: 0, uid, gid };
        assert(r.bytes() =~= Seq::<u8>::empty());
        r
    }

    /// How many bytes the pipe holds.
    pub(in crate::core) fn held(&self) -> (r: u64)
        requires
            self.ok(),
        ensures
            r == self.bytes().len(),
            r <= PIPE_SIZE,
    {
        self.len as u64
    }

    /// The first `n` bytes the pipe holds.
    pub(in crate::core) fn take(&self, n: usize) -> (r: Vec<u8>)
        requires
            self.ok(),
            n <= self.bytes().len(),
        ensures
            r@ == self.bytes().take(n as int),
    {
        let mut r = Vec::new();
        let mut i = 0;
        while i < n
            invariant
                self.ok(),
                i <= n <= self.len,
                r@ == self.bytes().take(i as int),
            decreases n - i,
        {
            let at = if self.start + i < PIPE_SIZE as usize {
                self.start + i
            } else {
                self.start + i - PIPE_SIZE as usize
            };
            r.push(self.data[at]);
            i += 1;
            assert(r@ =~= self.bytes().take(i as int));
        }
        r
    }

    /// Takes away the first `n` bytes the pipe holds.
    pub(in crate::core) fn consume(&mut self, n: usize)
        requires
            old(self).ok(),
            n <= old(self).bytes().len(),
        ensures
            final(self).ok(),
            final(self).bytes() == old(self).bytes().skip(n as int),
            final(self).uid == old(self).uid && final(self).gid == old(self).gid,
    {
        let ghost before = self.bytes();
        self.start = if self.start + n < PIPE_SIZE as usize {
            self.start + n
        } else {
            self.start + n - PIPE_SIZE as usize
        };
        self.len -= n;
        assert(self.bytes() =~= before.skip(n as int));
    }

    /// Puts the first `got` bytes of `bytes` after the pipe's.
    pub(in crate::core) fn push(&mut self, bytes: &[u8], got: usize)
        requires
            old(self).ok(),
            got <= bytes@.len(),
            old(self).bytes().len() + got <= PIPE_SIZE,
        ensures
            final(self).ok(),
            final(self).bytes() == old(self).bytes() + bytes@.take(got as int),
            final(self).uid == old(self).uid && final(self).gid == old(self).gid,
    {
        if got == 0 {
            assert(bytes@.take(0) =~= Seq::<u8>::empty());
            assert(self.bytes() + bytes@.take(0) =~= self.bytes());
            return;
        }
        if self.data.len() != PIPE_SIZE as usize {
            // Nothing held: a buffer of its own, at last.
            let mut data = Vec::new();
            while data.len() < PIPE_SIZE as usize
                invariant
                    data@.len() <= PIPE_SIZE,
                decreases PIPE_SIZE - data@.len(),
            {
                data.push(0);
            }
            assert(self.bytes() =~= Seq::<u8>::empty());
            self.data = data;
            assert(self.bytes() =~= Seq::<u8>::empty());
        }
        let ghost before = self.bytes();
        let mut k = 0;
        while k < got
            invariant
                self.ok(),
                self.data@.len() == PIPE_SIZE,
                k <= got <= bytes@.len(),
                self.len + got <= PIPE_SIZE,
                before.len() == self.len,
                forall|i: int|
                    0 <= i < self.len ==> #[trigger] self.data@[ring(self.start as int, i)]
                        == before[i],
                forall|j: int|
                    0 <= j < k ==> #[trigger] self.data@[ring(self.start as int, self.len + j)]
                        == bytes@[j],
            decreases got - k,
        {
            let at = if self.start + self.len + k < PIPE_SIZE as usize {
                self.start + self.len + k
            } else {
                self.start + self.len + k - PIPE_SIZE as usize
            };
            let ghost data = self.data@;
            self.data.set(at, bytes[k]);
            proof {
                assert forall|i: int| 0 <= i < self.len implies #[trigger] self.data@[ring(
                    self.start as int,
                    i,
                )] == before[i] by {
                    assert(ring(self.start as int, i) != at);
                    assert(data[ring(self.start as int, i)] == before[i]);
                }
                assert forall|j: int| 0 <= j < k + 1 implies #[trigger] self.data@[ring(
                    self.start as int,
                    self.len + j,
                )] == bytes@[j] by {
                    if j < k {
                        assert(ring(self.start as int, self.len + j) != at);
                        assert(data[ring(self.start as int, self.len + j)] == bytes@[j]);
                    }
                }
            }
            k += 1;
        }
        let ghost n0 = self.len as int;
        let ghost data = self.data@;
        let ghost s0 = self.start as int;
        assert(forall|i: int| 0 <= i < n0 ==> #[trigger] data[ring(s0, i)] == before[i]);
        assert(forall|j: int| 0 <= j < got ==> #[trigger] data[ring(s0, n0 + j)] == bytes@[j]);
        self.len += got;
        let ghost t = bytes@.take(got as int);
        assert forall|i: int| 0 <= i < n0 + got implies #[trigger] self.bytes()[i] == (before
            + t)[i] by {
            assert(self.bytes()[i] == data[ring(s0, i)]);
            if i < n0 {
                assert((before + t)[i] == before[i]);
                assert(data[ring(s0, i)] == before[i]);
            } else {
                let j = i - n0;
                assert((before + t)[i] == t[j]);
                assert(t[j] == bytes@[j]);
                assert(data[ring(s0, n0 + j)] == bytes@[j]);
                assert(n0 + j == i);
            }
        }
        assert(self.bytes().len() == (before + t).len());
        assert(self.bytes() =~= before + bytes@.take(got as int));
    }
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

/// For each pipe, whether a read end and a write end of it are open, as
/// [`has_end`] says, in one look at the open files.
pub(in crate::core) fn ends_of(files: &Files) -> (r: (Vec<bool>, Vec<bool>))
    requires
        files.wf(),
    ensures
        r.0@.len() == MAX_PIPES && r.1@.len() == MAX_PIPES,
        forall|p: int| 0 <= p < MAX_PIPES ==> #[trigger] r.0@[p] == has_end(*files, p, false),
        forall|p: int| 0 <= p < MAX_PIPES ==> #[trigger] r.1@[p] == has_end(*files, p, true),
{
    let mut readers: Vec<bool> = Vec::new();
    let mut writers: Vec<bool> = Vec::new();
    while readers.len() < MAX_PIPES
        invariant
            readers@.len() == writers@.len() <= MAX_PIPES,
            forall|p: int| 0 <= p < readers@.len() ==> !#[trigger] readers@[p],
            forall|p: int| 0 <= p < writers@.len() ==> !#[trigger] writers@[p],
        decreases MAX_PIPES - readers@.len(),
    {
        readers.push(false);
        writers.push(false);
    }
    let mut i = 0;
    while i < MAX_FDS
        invariant
            files.wf(),
            i <= MAX_FDS,
            readers@.len() == MAX_PIPES && writers@.len() == MAX_PIPES,
            forall|p: int|
                0 <= p < MAX_PIPES ==> (#[trigger] readers@[p] <==> exists|j: int|
                    0 <= j < i && #[trigger] files.file(j) is Some && is_end(
                        files.file(j).unwrap(),
                        p,
                        false,
                    )),
            forall|p: int|
                0 <= p < MAX_PIPES ==> (#[trigger] writers@[p] <==> exists|j: int|
                    0 <= j < i && #[trigger] files.file(j) is Some && is_end(
                        files.file(j).unwrap(),
                        p,
                        true,
                    )),
        decreases MAX_FDS - i,
    {
        let ghost (r0, w0) = (readers@, writers@);
        if let Some(f) = files.slot(i) {
            if let Some(p) = f.pipe {
                if p < MAX_PIPES {
                    let access = f.flags & 3;
                    if access == 0 || access == 2 {
                        readers.set(p, true);
                    }
                    if access == 1 || access == 2 {
                        writers.set(p, true);
                    }
                }
            }
        }
        proof {
            assert forall|p: int| 0 <= p < MAX_PIPES implies (#[trigger] readers@[p] <==> exists|
                j: int,
            |
                0 <= j < i + 1 && #[trigger] files.file(j) is Some && is_end(
                    files.file(j).unwrap(),
                    p,
                    false,
                )) by {
                if exists|j: int|
                    0 <= j < i + 1 && #[trigger] files.file(j) is Some && is_end(
                        files.file(j).unwrap(),
                        p,
                        false,
                    ) {
                    let j = choose|j: int|
                        0 <= j < i + 1 && #[trigger] files.file(j) is Some && is_end(
                            files.file(j).unwrap(),
                            p,
                            false,
                        );
                    if j < i {
                        assert(r0[p]);
                    }
                }
                if readers@[p] && !r0[p] {
                    assert(files.file(i as int) is Some && is_end(
                        files.file(i as int).unwrap(),
                        p,
                        false,
                    ));
                }
            }
            assert forall|p: int| 0 <= p < MAX_PIPES implies (#[trigger] writers@[p] <==> exists|
                j: int,
            |
                0 <= j < i + 1 && #[trigger] files.file(j) is Some && is_end(
                    files.file(j).unwrap(),
                    p,
                    true,
                )) by {
                if exists|j: int|
                    0 <= j < i + 1 && #[trigger] files.file(j) is Some && is_end(
                        files.file(j).unwrap(),
                        p,
                        true,
                    ) {
                    let j = choose|j: int|
                        0 <= j < i + 1 && #[trigger] files.file(j) is Some && is_end(
                            files.file(j).unwrap(),
                            p,
                            true,
                        );
                    if j < i {
                        assert(w0[p]);
                    }
                }
                if writers@[p] && !w0[p] {
                    assert(files.file(i as int) is Some && is_end(
                        files.file(i as int).unwrap(),
                        p,
                        true,
                    ));
                }
            }
        }
        i += 1;
    }
    (readers, writers)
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
