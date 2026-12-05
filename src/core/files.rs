//! File descriptors: a process's table of descriptors, each referring to an
//! open file, its inode, offset, and flags. After `dup`, several descriptors
//! share one open file, and with it one offset.
//!
//! Both tables have [`MAX_FDS`] slots. An open file lives while a
//! descriptor refers to it: closing the last one frees it.

use super::kernel::EBADF;
use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

/// The most descriptors a process has: Linux's default `RLIMIT_NOFILE`.
pub const MAX_FDS: usize = 1024;

/// Error numbers, from Linux.
pub const ENFILE: i64 = 23;
pub const EMFILE: i64 = 24;

/// A descriptor: the open file it refers to, and whether `execve` closes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fd {
    pub file: usize,
    pub cloexec: bool,
}

/// An open file: its inode, its offset, and the flags it was opened with,
/// as `F_GETFL` reports them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenFile {
    pub ino: usize,
    pub offset: u64,
    pub flags: u64,
}

/// A process's descriptors and the open files they refer to.
pub struct Files {
    fds: Vec<Option<Fd>>,
    files: Vec<Option<OpenFile>>,
}

/// Whether `b` is `a` with `file` opened on descriptor `d`, the lowest closed
/// one, in a slot no open file used, and which `execve` closes if
/// `cloexec`; with no other descriptor or open file changed.
pub open spec fn opened(a: Files, b: Files, d: int, file: OpenFile, cloexec: bool) -> bool {
    &&& a.lowest_closed(0, d)
    &&& b.fd(d) matches Some(f) && f.cloexec == cloexec && a.file(f.file as int) is None
    &&& b.open(d) == Some(file)
    &&& forall|e: int| 0 <= e < MAX_FDS && e != d ==> #[trigger] b.fd(e) == a.fd(e)
    &&& forall|i: int| 0 <= i < MAX_FDS && i != b.fd(d).unwrap().file ==> #[trigger] b.file(i) == a.file(i)
}

/// Whether `b` is `a` with open descriptor `d` closed, and its open file
/// freed if no other descriptor referred to it.
pub open spec fn closed(a: Files, b: Files, d: int) -> bool {
    let f = a.fd(d).unwrap().file as int;
    &&& !b.is_open(d)
    &&& forall|e: int| 0 <= e < MAX_FDS && e != d ==> #[trigger] b.fd(e) == a.fd(e)
    &&& forall|i: int| 0 <= i < MAX_FDS && i != f ==> #[trigger] b.file(i) == a.file(i)
    &&& b.file(f) == if a.only(d, f) {
        None
    } else {
        a.file(f)
    }
}

/// Whether `b` is `a` with descriptor `n`, the lowest closed from `min`,
/// referring to the open file open descriptor `d` refers to, and closed by
/// `execve` if `cloexec`.
pub open spec fn duped(a: Files, b: Files, d: int, min: int, n: int, cloexec: bool) -> bool {
    &&& a.lowest_closed(min, n)
    &&& b.fd(n) == Some(Fd { file: a.fd(d).unwrap().file, cloexec })
    &&& forall|e: int| 0 <= e < MAX_FDS && e != n ==> #[trigger] b.fd(e) == a.fd(e)
    &&& forall|i: int| 0 <= i < MAX_FDS ==> #[trigger] b.file(i) == a.file(i)
}

/// Whether `b` is `a` with descriptor `n` referring to the open file open
/// descriptor `d` refers to, closed by `execve` if `cloexec`; and the open
/// file `n` referred to freed if nothing else refers to it.
pub open spec fn duped_to(a: Files, b: Files, d: int, n: int, cloexec: bool) -> bool {
    let f = a.fd(d).unwrap().file as int;
    &&& b.fd(n) == Some(Fd { file: f as usize, cloexec })
    &&& forall|e: int| 0 <= e < MAX_FDS && e != n ==> #[trigger] b.fd(e) == a.fd(e)
    &&& forall|i: int|
        0 <= i < MAX_FDS ==> #[trigger] b.file(i) == if i != f && a.refers(n, i) && a.only(n, i) {
            None
        } else {
            a.file(i)
        }
}

/// Whether `b` is `a` with open descriptor `d` closed by `execve` if
/// `cloexec`.
pub open spec fn cloexec_set(a: Files, b: Files, d: int, cloexec: bool) -> bool {
    &&& b.fd(d) == Some(Fd { file: a.fd(d).unwrap().file, cloexec })
    &&& forall|e: int| 0 <= e < MAX_FDS && e != d ==> #[trigger] b.fd(e) == a.fd(e)
    &&& forall|i: int| 0 <= i < MAX_FDS ==> #[trigger] b.file(i) == a.file(i)
}

/// Whether `b` is `a` with the open file open descriptor `d` refers to, and
/// every descriptor sharing it, replaced by `file`.
pub open spec fn file_set(a: Files, b: Files, d: int, file: OpenFile) -> bool {
    let f = a.fd(d).unwrap().file as int;
    &&& forall|e: int| 0 <= e < MAX_FDS ==> #[trigger] b.fd(e) == a.fd(e)
    &&& b.file(f) == Some(file)
    &&& forall|i: int| 0 <= i < MAX_FDS && i != f ==> #[trigger] b.file(i) == a.file(i)
}

impl Files {
    /// Descriptor `d`.
    pub closed spec fn fd(&self, d: int) -> Option<Fd> {
        self.fds@[d]
    }

    /// Open file `i`.
    pub closed spec fn file(&self, i: int) -> Option<OpenFile> {
        self.files@[i]
    }

    /// Whether descriptor `d` is open.
    pub open spec fn is_open(&self, d: int) -> bool {
        0 <= d < MAX_FDS && self.fd(d) is Some
    }

    /// The open file descriptor `d` refers to.
    pub open spec fn open(&self, d: int) -> Option<OpenFile> {
        match self.fd(d) {
            Some(f) => self.file(f.file as int),
            None => None,
        }
    }

    /// Whether `d` is the lowest closed descriptor from `min`.
    pub open spec fn lowest_closed(&self, min: int, d: int) -> bool {
        &&& min <= d < MAX_FDS
        &&& !self.is_open(d)
        &&& forall|e: int| min <= e < d ==> #[trigger] self.is_open(e)
    }

    /// Whether descriptor `d` refers to open file `i`.
    pub open spec fn refers(&self, d: int, i: int) -> bool {
        self.fd(d) matches Some(f) && f.file == i
    }

    /// Whether descriptor `d` is the only one referring to open file `i`.
    pub open spec fn only(&self, d: int, i: int) -> bool {
        forall|e: int| 0 <= e < MAX_FDS && e != d ==> !#[trigger] self.refers(e, i)
    }

    /// Both tables have `MAX_FDS` slots; every open descriptor refers to an
    /// open file; and every open file has a descriptor referring to it, so
    /// none is lost.
    pub closed spec fn wf(&self) -> bool {
        &&& self.fds@.len() == MAX_FDS
        &&& self.files@.len() == MAX_FDS
        &&& forall|d: int|
            0 <= d < MAX_FDS && #[trigger] self.fds@[d] is Some ==> self.fds@[d].unwrap().file < MAX_FDS
                && self.files@[self.fds@[d].unwrap().file as int] is Some
        &&& forall|i: int|
            0 <= i < MAX_FDS && #[trigger] self.files@[i] is Some ==> exists|d: int| 0 <= d < MAX_FDS && #[trigger] self.refers(d, i)
    }

    /// No descriptor open.
    pub fn new() -> (r: Files)
        ensures
            r.wf(),
            forall|d: int| 0 <= d < MAX_FDS ==> !#[trigger] r.is_open(d),
            forall|i: int| 0 <= i < MAX_FDS ==> #[trigger] r.file(i) is None,
    {
        let mut fds = Vec::new();
        let mut files = Vec::new();
        while fds.len() < MAX_FDS
            invariant
                fds@.len() == files@.len() <= MAX_FDS,
                forall|d: int| 0 <= d < fds@.len() ==> #[trigger] fds@[d] is None,
                forall|i: int| 0 <= i < files@.len() ==> #[trigger] files@[i] is None,
            decreases MAX_FDS - fds@.len(),
        {
            fds.push(None);
            files.push(None);
        }
        Files { fds, files }
    }

    /// Descriptor `d`, if it is open.
    pub fn fd_of(&self, d: u64) -> (r: Option<Fd>)
        requires
            self.wf(),
        ensures
            r == if d < MAX_FDS { self.fd(d as int) } else { None },
            r matches Some(f) ==> f.file < MAX_FDS && self.file(f.file as int) is Some,
    {
        if d >= MAX_FDS as u64 {
            return None;
        }
        self.fds[d as usize]
    }

    /// The open file descriptor `d` refers to, if it is open.
    pub fn get(&self, d: u64) -> (r: Option<OpenFile>)
        requires
            self.wf(),
        ensures
            r == if d < MAX_FDS { self.open(d as int) } else { None },
            r is Some == (d < MAX_FDS && self.is_open(d as int)),
            r matches Some(f) ==> self.fd(d as int).unwrap().file < MAX_FDS && self.file(self.fd(d as int).unwrap().file as int)
                == Some(f),
    {
        match self.fd_of(d) {
            Some(f) => self.files[f.file],
            None => None,
        }
    }

    /// Whether every descriptor is open.
    pub fn full(&self) -> (r: bool)
        requires
            self.wf(),
        ensures
            r == forall|d: int| 0 <= d < MAX_FDS ==> #[trigger] self.is_open(d),
    {
        self.lowest(0).is_none()
    }

    /// The lowest closed descriptor from `min`, if there is one.
    fn lowest(&self, min: usize) -> (r: Option<usize>)
        requires
            self.wf(),
        ensures
            match r {
                Some(d) => self.lowest_closed(min as int, d as int),
                None => forall|e: int| min <= e < MAX_FDS ==> #[trigger] self.is_open(e),
            },
    {
        let mut d = min;
        while d < MAX_FDS
            invariant
                self.wf(),
                min <= d,
                forall|e: int| min <= e < d ==> #[trigger] self.is_open(e),
            decreases MAX_FDS - d,
        {
            if self.fds[d].is_none() {
                return Some(d);
            }
            d += 1;
        }
        None
    }

    /// A free slot for an open file, if there is one.
    fn free_slot(&self) -> (r: Option<usize>)
        requires
            self.wf(),
        ensures
            r matches Some(i) ==> i < MAX_FDS && self.file(i as int) is None,
    {
        let mut i = 0;
        while i < MAX_FDS
            invariant
                self.wf(),
            decreases MAX_FDS - i,
        {
            if self.files[i].is_none() {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    /// Opens `file` on the lowest closed descriptor, which `execve` closes
    /// if `cloexec`. With no descriptor closed, `EMFILE`; with no slot free
    /// for an open file, `ENFILE`; both change nothing.
    pub fn open_file(&mut self, file: OpenFile, cloexec: bool) -> (r: Result<usize, i64>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            match r {
                Ok(d) => opened(*old(self), *final(self), d as int, file, cloexec),
                Err(e) => {
                    &&& e == EMFILE || e == ENFILE
                    &&& e == EMFILE <==> forall|d: int| 0 <= d < MAX_FDS ==> #[trigger] old(self).is_open(d)
                    &&& *final(self) == *old(self)
                },
            },
    {
        let d = match self.lowest(0) {
            Some(d) => d,
            None => return Err(EMFILE),
        };
        let i = match self.free_slot() {
            Some(i) => i,
            None => return Err(ENFILE),
        };
        let ghost before = *self;
        self.files.set(i, Some(file));
        self.fds.set(d, Some(Fd { file: i, cloexec }));
        proof {
            assert(self.refers(d as int, i as int));
            self.lemma_kept(before, d as int);
        }
        Ok(d)
    }

    /// After a change to descriptor `d` and to open files no other
    /// descriptor refers to, every open file still has a descriptor, if `d`
    /// refers to one where it should.
    proof fn lemma_kept(&self, before: Files, d: int)
        requires
            before.wf(),
            0 <= d < MAX_FDS,
            self.fds@.len() == MAX_FDS,
            self.files@.len() == MAX_FDS,
            forall|e: int| 0 <= e < MAX_FDS && e != d ==> #[trigger] self.fds@[e] == before.fds@[e],
            self.fds@[d] matches Some(f) ==> f.file < MAX_FDS && self.files@[f.file as int] is Some,
            // An open file is one from before, or the one `d` refers to.
            forall|i: int|
                0 <= i < MAX_FDS && #[trigger] self.files@[i] is Some ==> self.refers(d, i) || (before.files@[i] is Some
                    && !(before.refers(d, i) && before.only(d, i))),
            // A descriptor other than `d` refers to an open file.
            forall|e: int|
                0 <= e < MAX_FDS && e != d && #[trigger] before.fds@[e] is Some ==> self.files@[before.fds@[e].unwrap().file as int] is Some,
        ensures
            self.wf(),
    {
        assert forall|e: int| 0 <= e < MAX_FDS && #[trigger] self.fds@[e] is Some implies self.fds@[e].unwrap().file < MAX_FDS
            && self.files@[self.fds@[e].unwrap().file as int] is Some by {
            if e != d {
                assert(before.fds@[e] is Some);
            }
        }
        assert forall|i: int| 0 <= i < MAX_FDS && #[trigger] self.files@[i] is Some implies exists|e: int|
            0 <= e < MAX_FDS && #[trigger] self.refers(e, i) by {
            if !self.refers(d, i) {
                let e = choose|e: int| 0 <= e < MAX_FDS && #[trigger] before.refers(e, i);
                if e == d {
                    let e2 = choose|e2: int| 0 <= e2 < MAX_FDS && e2 != d && #[trigger] before.refers(e2, i);
                    assert(self.refers(e2, i));
                } else {
                    assert(self.refers(e, i));
                }
            }
        }
    }

    /// Two tables whose descriptors other than `d` are the same agree on
    /// whether `d` is the only one referring to open file `i`.
    proof fn lemma_only_same(a: Files, b: Files, d: int, i: int)
        requires
            forall|e: int| 0 <= e < MAX_FDS && e != d ==> #[trigger] a.refers(e, i) == b.refers(e, i),
        ensures
            a.only(d, i) == b.only(d, i),
    {
        if a.only(d, i) {
            assert forall|e: int| 0 <= e < MAX_FDS && e != d implies !#[trigger] b.refers(e, i) by {
                assert(a.refers(e, i) == b.refers(e, i));
            }
        }
        if b.only(d, i) {
            assert forall|e: int| 0 <= e < MAX_FDS && e != d implies !#[trigger] a.refers(e, i) by {
                assert(a.refers(e, i) == b.refers(e, i));
            }
        }
    }

    /// Frees open file `i` if no descriptor but `d`, which no longer refers
    /// to it, refers to it.
    fn release(&mut self, d: usize, i: usize)
        requires
            old(self).fds@.len() == MAX_FDS,
            old(self).files@.len() == MAX_FDS,
            d < MAX_FDS,
            i < MAX_FDS,
        ensures
            final(self).fds@ == old(self).fds@,
            forall|j: int| 0 <= j < MAX_FDS && j != i ==> #[trigger] final(self).files@[j] == old(self).files@[j],
            final(self).files@[i as int] == if old(self).only(d as int, i as int) {
                None
            } else {
                old(self).files@[i as int]
            },
            final(self).files@.len() == MAX_FDS,
    {
        let mut e = 0;
        while e < MAX_FDS
            invariant
                self.fds@.len() == MAX_FDS,
                self.files@.len() == MAX_FDS,
                d < MAX_FDS,
                *self == *old(self),
                forall|k: int| 0 <= k < e && k != d ==> !#[trigger] self.refers(k, i as int),
            decreases MAX_FDS - e,
        {
            if e != d && self.fds[e].is_some() && self.fds[e].unwrap().file == i {
                assert(self.refers(e as int, i as int));
                return;
            }
            e += 1;
        }
        assert(old(self).only(d as int, i as int));
        self.files.set(i, None);
    }

    /// Closes descriptor `d`, and frees its open file if no other
    /// descriptor refers to it. Returns whether `d` was open; if it was
    /// not, nothing changes.
    pub fn close(&mut self, d: u64) -> (r: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            r == (d < MAX_FDS && old(self).is_open(d as int)),
            !r ==> *final(self) == *old(self),
            r ==> closed(*old(self), *final(self), d as int),
    {
        let f = match self.fd_of(d) {
            Some(f) => f,
            None => return false,
        };
        let d = d as usize;
        let ghost before = *self;
        self.fds.set(d, None);
        let ghost mid = *self;
        self.release(d, f.file);
        proof {
            let g = f.file as int;
            // Only descriptor `d` changed, so the others refer as before.
            assert forall|e: int, i: int| 0 <= e < MAX_FDS && e != d implies #[trigger] mid.refers(e, i) == before.refers(e, i)
                && self.refers(e, i) == before.refers(e, i) by {
                assert(mid.fds@[e] == before.fds@[e]);
            }
            Files::lemma_only_same(mid, before, d as int, g);
            assert forall|e: int| 0 <= e < MAX_FDS && e != d && #[trigger] before.fds@[e] is Some implies self.files@[before.fds@[e].unwrap().file as int] is Some by {
                let h = before.fds@[e].unwrap().file as int;
                assert(before.refers(e, h) && mid.refers(e, h));
            }
            assert forall|i: int| 0 <= i < MAX_FDS && #[trigger] self.files@[i] is Some implies self.refers(d as int, i) || (
            before.files@[i] is Some && !(before.refers(d as int, i) && before.only(d as int, i))) by {}
            self.lemma_kept(before, d as int);
        }
        true
    }

    /// Opens the lowest closed descriptor from `min` on the open file
    /// descriptor `d` refers to, as `F_DUPFD` does. `EBADF` if `d` is not
    /// open, `EMFILE` if every descriptor from `min` is; both change
    /// nothing.
    pub fn dup(&mut self, d: u64, min: usize, cloexec: bool) -> (r: Result<usize, i64>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            match r {
                Ok(n) => d < MAX_FDS && old(self).is_open(d as int) && duped(*old(self), *final(self), d as int, min as int, n as int, cloexec),
                Err(e) => {
                    &&& e == EBADF && !(d < MAX_FDS && old(self).is_open(d as int)) || e == EMFILE && d < MAX_FDS
                        && old(self).is_open(d as int) && forall|k: int| min <= k < MAX_FDS ==> #[trigger] old(self).is_open(k)
                    &&& *final(self) == *old(self)
                },
            },
    {
        let f = match self.fd_of(d) {
            Some(f) => f,
            None => return Err(EBADF),
        };
        let n = match self.lowest(min) {
            Some(n) => n,
            None => return Err(EMFILE),
        };
        let ghost before = *self;
        self.fds.set(n, Some(Fd { file: f.file, cloexec }));
        proof {
            assert forall|i: int| 0 <= i < MAX_FDS && #[trigger] self.files@[i] is Some implies !(before.refers(n as int, i)
                && before.only(n as int, i)) by {}
            self.lemma_kept(before, n as int);
        }
        Ok(n)
    }

    /// Makes descriptor `n` refer to the open file descriptor `d` refers
    /// to, as `dup3` does, first closing `n` if it is open. `EBADF` if `d`
    /// is not open, changing nothing.
    #[allow(clippy::collapsible_if, reason = "Verus does not support let chains")]
    pub fn dup_to(&mut self, d: u64, n: usize, cloexec: bool) -> (r: Result<(), i64>)
        requires
            old(self).wf(),
            n < MAX_FDS,
            d != n,
        ensures
            final(self).wf(),
            match r {
                Ok(()) => d < MAX_FDS && old(self).is_open(d as int) && duped_to(*old(self), *final(self), d as int, n as int, cloexec),
                Err(e) => e == EBADF && !(d < MAX_FDS && old(self).is_open(d as int)) && *final(self) == *old(self),
            },
    {
        let f = match self.fd_of(d) {
            Some(f) => f,
            None => return Err(EBADF),
        };
        let ghost before = *self;
        let previous = self.fds[n];
        self.fds.set(n, Some(Fd { file: f.file, cloexec }));
        let ghost mid = *self;
        if let Some(p) = previous {
            if p.file != f.file {
                self.release(n, p.file);
            }
        }
        proof {
            assert(self.fds@ == mid.fds@);
            assert forall|e: int, i: int| 0 <= e < MAX_FDS && e != n implies #[trigger] mid.refers(e, i) == before.refers(e, i)
                && self.refers(e, i) == before.refers(e, i) by {
                assert(mid.fds@[e] == before.fds@[e]);
            }
            assert forall|i: int| 0 <= i < MAX_FDS implies mid.only(n as int, i) == before.only(n as int, i) by {
                Files::lemma_only_same(mid, before, n as int, i);
            }
            assert(self.refers(n as int, f.file as int));
            assert(before.refers(d as int, f.file as int));
            assert forall|i: int|
                0 <= i < MAX_FDS implies #[trigger] self.files@[i] == if i != f.file && before.refers(n as int, i)
                && before.only(n as int, i) {
                None
            } else {
                before.files@[i]
            } by {
                if i != f.file && before.refers(n as int, i) {
                    assert(previous == before.fds@[n as int]);
                }
            }
            assert forall|e: int| 0 <= e < MAX_FDS && e != n && #[trigger] before.fds@[e] is Some implies self.files@[before.fds@[e].unwrap().file as int] is Some by {
                let g = before.fds@[e].unwrap().file as int;
                assert(before.refers(e, g) && mid.refers(e, g));
            }
            self.lemma_kept(before, n as int);
        }
        Ok(())
    }

    /// Sets whether `execve` closes open descriptor `d`.
    pub fn set_cloexec(&mut self, d: usize, cloexec: bool)
        requires
            old(self).wf(),
            old(self).is_open(d as int),
        ensures
            final(self).wf(),
            cloexec_set(*old(self), *final(self), d as int, cloexec),
    {
        let ghost before = *self;
        let f = self.fds[d].unwrap();
        self.fds.set(d, Some(Fd { file: f.file, cloexec }));
        proof {
            assert(self.refers(d as int, f.file as int));
            assert forall|i: int| 0 <= i < MAX_FDS && #[trigger] self.files@[i] is Some implies self.refers(d as int, i) || (
            before.files@[i] is Some && !(before.refers(d as int, i) && before.only(d as int, i))) by {
                if before.refers(d as int, i) {
                    assert(self.refers(d as int, i));
                }
            }
            self.lemma_kept(before, d as int);
        }
    }

    /// Replaces the open file descriptor `d` refers to, shared with every
    /// descriptor that refers to it, with `file`.
    pub fn set_file(&mut self, d: usize, file: OpenFile)
        requires
            old(self).wf(),
            old(self).is_open(d as int),
        ensures
            final(self).wf(),
            file_set(*old(self), *final(self), d as int, file),
    {
        let ghost before = *self;
        let f = self.fds[d].unwrap();
        self.files.set(f.file, Some(file));
        proof {
            assert forall|i: int| 0 <= i < MAX_FDS && #[trigger] self.files@[i] is Some implies exists|e: int|
                0 <= e < MAX_FDS && #[trigger] self.refers(e, i) by {
                if i == f.file {
                    assert(self.refers(d as int, i));
                } else {
                    let e = choose|e: int| 0 <= e < MAX_FDS && #[trigger] before.refers(e, i);
                    assert(self.refers(e, i));
                }
            }
        }
    }
}

} // verus!

#[cfg(test)]
mod tests {
    use super::*;

    fn file(ino: usize) -> OpenFile {
        OpenFile {
            ino,
            offset: 0,
            flags: 0,
        }
    }

    #[test]
    fn open_takes_the_lowest_closed_descriptor() {
        let mut files = Files::new();
        assert_eq!(files.open_file(file(1), false), Ok(0));
        assert_eq!(files.open_file(file(2), false), Ok(1));
        assert_eq!(files.open_file(file(3), true), Ok(2));
        assert!(files.close(1));
        assert!(!files.close(1));
        assert_eq!(files.open_file(file(4), false), Ok(1));
        assert_eq!(files.get(1), Some(file(4)));
        assert_eq!(files.fd_of(2).map(|f| f.cloexec), Some(true));
    }

    #[test]
    fn runs_out_of_descriptors_at_the_limit() {
        let mut files = Files::new();
        for d in 0..MAX_FDS {
            assert_eq!(files.open_file(file(d), false), Ok(d));
        }
        assert_eq!(files.open_file(file(0), false), Err(EMFILE));
        assert_eq!(files.dup(0, 0, false), Err(EMFILE));
        assert!(files.close(MAX_FDS as u64 - 1));
        assert_eq!(files.dup(0, 0, false), Ok(MAX_FDS - 1));
    }

    #[test]
    fn duplicates_share_the_open_file_until_the_last_closes() {
        let mut files = Files::new();
        files.open_file(file(7), false).unwrap();
        assert_eq!(files.dup(0, 5, true), Ok(5));
        assert_eq!(files.dup(9, 0, false), Err(EBADF));
        let moved = OpenFile {
            offset: 42,
            ..file(7)
        };
        files.set_file(5, moved);
        assert_eq!(files.get(0), Some(moved));
        assert!(files.close(0));
        assert_eq!(files.get(5), Some(moved));
        // dup_to closes its target, freeing what only it referred to.
        files.open_file(file(8), false).unwrap();
        assert_eq!(files.dup_to(0, 5, false), Ok(()));
        assert_eq!(files.get(5), Some(file(8)));
        assert_eq!(files.dup_to(3, 5, false), Err(EBADF));
        // The open file at offset 42 was freed: its slot is reused.
        assert_eq!(files.open_file(file(9), false), Ok(1));
    }
}
