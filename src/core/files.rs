//! File descriptors: a process's table of descriptors, each referring to an
//! open file, its inode, offset, and flags. After `dup`, several descriptors
//! share one open file, and with it one offset; after `fork`, several
//! processes' descriptors do.
//!
//! Both tables have [`MAX_FDS`] slots. Each open file counts the descriptors
//! referring to it, in every process: closing the last one frees it. The
//! descriptors of the running process are in [`Files`], beside the open
//! files; the other processes' wait in an [`Fds`] each.

use super::kernel::EBADF;
use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

/// The most descriptors a process has: Linux's default `RLIMIT_NOFILE`.
pub const MAX_FDS: usize = 1024;

/// The most references to one open file from descriptors other than the
/// running process's.
pub const MAX_SHARED: u64 = 0xffff_ffff;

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
/// as `F_GETFL` reports them; or, if `pipe`, an end of that pipe, of the
/// kernel's, which has no inode in the tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenFile {
    pub ino: usize,
    pub offset: u64,
    pub flags: u64,
    pub pipe: Option<usize>,
}

/// The running process's descriptors, and the open files, shared by every
/// process, with how many descriptors refer to each.
/// shortcut: as many open files as one process's descriptors, system-wide;
/// raise it when processes run out of them.
pub struct Files {
    fds: Vec<Option<Fd>>,
    files: Vec<Option<OpenFile>>,
    counts: Vec<u64>,
}

/// A descriptor table of a process that is not running.
pub struct Fds {
    fds: Vec<Option<Fd>>,
}

/// Whether descriptor slot `fd` refers to open file `i`.
pub open spec fn refers_to(fd: Option<Fd>, i: int) -> bool {
    fd matches Some(f) && f.file == i
}

/// How many of the descriptors `fds` refer to open file `i`.
pub open spec fn refs(fds: Seq<Option<Fd>>, i: int) -> nat
    decreases fds.len(),
{
    if fds.len() == 0 {
        0
    } else {
        refs(fds.drop_last(), i) + if refers_to(fds.last(), i) {
            1nat
        } else {
            0nat
        }
    }
}

/// 1 if `fd` refers to open file `i`, else 0.
pub open spec fn one(fd: Option<Fd>, i: int) -> int {
    if refers_to(fd, i) {
        1
    } else {
        0
    }
}

/// Changing descriptor `k` changes the references to open file `i` by what
/// the old and the new descriptor contribute.
proof fn lemma_refs_update(s: Seq<Option<Fd>>, k: int, v: Option<Fd>, i: int)
    requires
        0 <= k < s.len(),
    ensures
        refs(s.update(k, v), i) + one(s[k], i) == refs(s, i) + one(v, i),
    decreases s.len(),
{
    let t = s.update(k, v);
    if k == s.len() - 1 {
        assert(t.drop_last() =~= s.drop_last());
    } else {
        assert(t.drop_last() =~= s.drop_last().update(k, v));
        lemma_refs_update(s.drop_last(), k, v, i);
    }
}

/// No descriptor refers to open file `i` exactly when it has no references.
proof fn lemma_refs_none(s: Seq<Option<Fd>>, i: int)
    ensures
        (refs(s, i) == 0) == (forall|k: int| 0 <= k < s.len() ==> !#[trigger] refers_to(s[k], i)),
    decreases s.len(),
{
    if s.len() > 0 {
        let t = s.drop_last();
        lemma_refs_none(t, i);
        if refs(s, i) == 0 {
            assert forall|k: int| 0 <= k < s.len() implies !#[trigger] refers_to(s[k], i) by {
                if k < s.len() - 1 {
                    assert(s[k] == t[k]);
                }
            }
        } else if !refers_to(s.last(), i) {
            let k = choose|k: int| 0 <= k < t.len() && #[trigger] refers_to(t[k], i);
            assert(s[k] == t[k]);
        }
    }
}

/// There are no more references than descriptors.
proof fn lemma_refs_len(s: Seq<Option<Fd>>, i: int)
    ensures
        refs(s, i) <= s.len(),
    decreases s.len(),
{
    if s.len() > 0 {
        lemma_refs_len(s.drop_last(), i);
    }
}

/// The references among the first `k + 1` descriptors.
proof fn lemma_refs_take(s: Seq<Option<Fd>>, k: int, i: int)
    requires
        0 <= k < s.len(),
    ensures
        refs(s.take(k + 1), i) == refs(s.take(k), i) + one(s[k], i),
{
    assert(s.take(k + 1).drop_last() =~= s.take(k));
}

/// Whether `b` is `a` with `file` opened on descriptor `d`, the lowest closed
/// one, in a slot no open file used, and which `execve` closes if
/// `cloexec`; with no other descriptor or open file changed.
pub open spec fn opened(a: Files, b: Files, d: int, file: OpenFile, cloexec: bool) -> bool {
    &&& a.lowest_closed(0, d)
    &&& b.fd(d) matches Some(f) && f.cloexec == cloexec && a.file(f.file as int) is None
    &&& b.open(d) == Some(file)
    &&& forall|e: int| 0 <= e < MAX_FDS && e != d ==> #[trigger] b.fd(e) == a.fd(e)
    &&& forall|i: int|
        0 <= i < MAX_FDS && i != b.fd(d).unwrap().file ==> #[trigger] b.file(i) == a.file(i)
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

/// Whether two open-file slots of `a` are free.
pub open spec fn two_free(a: Files) -> bool {
    exists|i: int, j: int|
        #![trigger a.file(i), a.file(j)]
        0 <= i < MAX_FDS && 0 <= j < MAX_FDS && i != j && a.file(i) is None && a.file(j) is None
}

/// Whether two descriptors of `a` are closed.
pub open spec fn two_closed(a: Files) -> bool {
    exists|d: int, e: int|
        #![trigger a.is_open(d), a.is_open(e)]
        0 <= d < e < MAX_FDS && !a.is_open(d) && !a.is_open(e)
}

/// Whether `b` is `a` with `f0` opened on descriptor `d0`, the lowest
/// closed one, and `f1` on `d1`, the next, each in a slot no open file
/// used, and closed by `execve` if `cloexec`; with no other descriptor or
/// open file changed.
pub open spec fn opened_pair(
    a: Files,
    b: Files,
    d0: int,
    d1: int,
    f0: OpenFile,
    f1: OpenFile,
    cloexec: bool,
) -> bool {
    &&& a.lowest_closed(0, d0) && a.lowest_closed(d0 + 1, d1)
    &&& b.fd(d0) matches Some(x) && x.cloexec == cloexec && a.file(x.file as int) is None
    &&& b.fd(d1) matches Some(y) && y.cloexec == cloexec && a.file(y.file as int) is None
    &&& b.fd(d0).unwrap().file != b.fd(d1).unwrap().file
    &&& b.open(d0) == Some(f0) && b.open(d1) == Some(f1)
    &&& forall|e: int| 0 <= e < MAX_FDS && e != d0 && e != d1 ==> #[trigger] b.fd(e) == a.fd(e)
    &&& forall|i: int|
        0 <= i < MAX_FDS && i != b.fd(d0).unwrap().file && i != b.fd(d1).unwrap().file
            ==> #[trigger] b.file(i) == a.file(i)
}

/// Whether descriptors `d0` and `d1` of `a` are open, on two open files no
/// other descriptor refers to, as [`opened_pair`] leaves them.
pub open spec fn fresh_pair(a: Files, d0: int, d1: int) -> bool {
    &&& a.is_open(d0) && a.is_open(d1) && d0 != d1
    &&& a.fd(d0).unwrap().file != a.fd(d1).unwrap().file
    &&& a.only(d0, a.fd(d0).unwrap().file as int) && a.only(d1, a.fd(d1).unwrap().file as int)
}

/// Whether `b` is `a` with descriptors `d0` and `d1`, a [`fresh_pair`],
/// closed, and their open files freed.
pub open spec fn unopened_pair(a: Files, b: Files, d0: int, d1: int) -> bool {
    let (i0, i1) = (a.fd(d0).unwrap().file as int, a.fd(d1).unwrap().file as int);
    &&& !b.is_open(d0) && !b.is_open(d1)
    &&& forall|e: int| 0 <= e < MAX_FDS && e != d0 && e != d1 ==> #[trigger] b.fd(e) == a.fd(e)
    &&& b.file(i0) is None && b.file(i1) is None
    &&& forall|i: int| 0 <= i < MAX_FDS && i != i0 && i != i1 ==> #[trigger] b.file(i) == a.file(i)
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

/// Whether `b` has as many references to each open file from other
/// processes' descriptors as `a`.
pub open spec fn same_others(a: Files, b: Files) -> bool {
    forall|i: int| 0 <= i < MAX_FDS ==> #[trigger] b.others(i) == a.others(i)
}

impl Fds {
    /// Descriptor `d`.
    pub closed spec fn fd(&self, d: int) -> Option<Fd> {
        self.fds@[d]
    }

    /// How many descriptors refer to open file `i`.
    pub closed spec fn held(&self, i: int) -> nat {
        refs(self.fds@, i)
    }

    /// The table has `MAX_FDS` slots.
    pub closed spec fn wf(&self) -> bool {
        self.fds@.len() == MAX_FDS
    }

    /// No open file has more references than there are descriptors.
    pub proof fn lemma_bound(&self, i: int)
        requires
            self.wf(),
        ensures
            self.held(i) <= MAX_FDS,
    {
        lemma_refs_len(self.fds@, i);
    }

    /// The open file an open descriptor refers to has a reference.
    pub proof fn lemma_held(&self, d: int)
        requires
            self.wf(),
            0 <= d < MAX_FDS,
            self.fd(d) is Some,
        ensures
            self.held(self.fd(d).unwrap().file as int) >= 1,
    {
        let i = self.fd(d).unwrap().file as int;
        lemma_refs_none(self.fds@, i);
        assert(refers_to(self.fds@[d], i));
    }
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

    /// How many of the running process's descriptors refer to open file
    /// `i`.
    pub closed spec fn held(&self, i: int) -> nat {
        refs(self.fds@, i)
    }

    /// How many other processes' descriptors refer to open file `i`.
    pub closed spec fn others(&self, i: int) -> int {
        self.counts@[i] - refs(self.fds@, i)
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

    /// Whether descriptor `d` is the only one referring to open file `i`,
    /// in every process.
    pub open spec fn only(&self, d: int, i: int) -> bool {
        &&& forall|e: int| 0 <= e < MAX_FDS && e != d ==> !#[trigger] self.refers(e, i)
        &&& self.others(i) == 0
    }

    /// The tables have `MAX_FDS` slots; every open descriptor refers to an
    /// open file; an open file is one some descriptor refers to, as its
    /// count says, so none is lost; and at most [`MAX_SHARED`] of those are
    /// other processes'.
    pub closed spec fn wf(&self) -> bool {
        &&& self.fds@.len() == MAX_FDS
        &&& self.files@.len() == MAX_FDS
        &&& self.counts@.len() == MAX_FDS
        &&& forall|d: int|
            0 <= d < MAX_FDS && #[trigger] self.fds@[d] is Some ==> self.fds@[d].unwrap().file
                < MAX_FDS && self.files@[self.fds@[d].unwrap().file as int] is Some
        &&& forall|i: int|
            0 <= i < MAX_FDS ==> (#[trigger] self.files@[i] is Some <==> self.counts@[i] > 0)
        &&& forall|i: int|
            0 <= i < MAX_FDS ==> refs(self.fds@, i) <= #[trigger] self.counts@[i] <= refs(
                self.fds@,
                i,
            ) + MAX_SHARED
    }

    /// No descriptor open.
    pub(in crate::core) fn new() -> (r: Files)
        ensures
            r.wf(),
            forall|d: int| 0 <= d < MAX_FDS ==> !#[trigger] r.is_open(d),
            forall|i: int| 0 <= i < MAX_FDS ==> #[trigger] r.file(i) is None,
            forall|i: int| 0 <= i < MAX_FDS ==> #[trigger] r.others(i) == 0,
    {
        let mut fds = Vec::new();
        let mut files = Vec::new();
        let mut counts = Vec::new();
        while fds.len() < MAX_FDS
            invariant
                fds@.len() == files@.len() == counts@.len() <= MAX_FDS,
                forall|d: int| 0 <= d < fds@.len() ==> #[trigger] fds@[d] is None,
                forall|i: int| 0 <= i < files@.len() ==> #[trigger] files@[i] is None,
                forall|i: int| 0 <= i < counts@.len() ==> #[trigger] counts@[i] == 0,
            decreases MAX_FDS - fds@.len(),
        {
            fds.push(None);
            files.push(None);
            counts.push(0);
        }
        proof {
            lemma_refs_none(fds@, 0);
            assert forall|i: int| 0 <= i < MAX_FDS implies refs(fds@, i) == 0 by {
                lemma_refs_none(fds@, i);
            }
        }
        Files { fds, files, counts }
    }

    /// Descriptor `d`, if it is open.
    pub(in crate::core) fn fd_of(&self, d: u64) -> (r: Option<Fd>)
        requires
            self.wf(),
        ensures
            r == if d < MAX_FDS {
                self.fd(d as int)
            } else {
                None
            },
            r matches Some(f) ==> f.file < MAX_FDS && self.file(f.file as int) is Some,
    {
        if d >= MAX_FDS as u64 {
            return None;
        }
        self.fds[d as usize]
    }

    /// The open file descriptor `d` refers to, if it is open.
    pub(in crate::core) fn get(&self, d: u64) -> (r: Option<OpenFile>)
        requires
            self.wf(),
        ensures
            r == if d < MAX_FDS {
                self.open(d as int)
            } else {
                None
            },
            r is Some == (d < MAX_FDS && self.is_open(d as int)),
            r matches Some(f) ==> self.fd(d as int).unwrap().file < MAX_FDS && self.file(
                self.fd(d as int).unwrap().file as int,
            ) == Some(f),
    {
        match self.fd_of(d) {
            Some(f) => self.files[f.file],
            None => None,
        }
    }

    /// Whether every descriptor is open.
    pub(in crate::core) fn full(&self) -> (r: bool)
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

    /// With descriptor `d` referring to open file `i`, the file has a
    /// reference, and it is the last when no other descriptor of any
    /// process refers to it.
    proof fn lemma_last(&self, d: int, i: int)
        requires
            self.wf(),
            0 <= d < MAX_FDS,
            0 <= i < MAX_FDS,
            self.refers(d, i),
        ensures
            self.counts@[i] >= refs(self.fds@, i) >= 1,
            (self.counts@[i] == 1) == self.only(d, i),
    {
        let t = self.fds@.update(d, None);
        lemma_refs_update(self.fds@, d, None, i);
        lemma_refs_none(t, i);
        if forall|e: int| 0 <= e < MAX_FDS && e != d ==> !#[trigger] self.refers(e, i) {
            assert forall|k: int| 0 <= k < t.len() implies !#[trigger] refers_to(t[k], i) by {
                if k != d {
                    assert(!self.refers(k, i));
                }
            }
        }
        if refs(t, i) == 0 {
            assert forall|e: int| 0 <= e < MAX_FDS && e != d implies !#[trigger] self.refers(
                e,
                i,
            ) by {
                assert(!refers_to(t[e], i));
            }
        }
    }

    /// Opens `file` on the lowest closed descriptor, which `execve` closes
    /// if `cloexec`. With no descriptor closed, `EMFILE`; with no slot free
    /// for an open file, `ENFILE`; both change nothing.
    pub(in crate::core) fn open_file(&mut self, file: OpenFile, cloexec: bool) -> (r: Result<
        usize,
        i64,
    >)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            same_others(*old(self), *final(self)),
            match r {
                Ok(d) => opened(*old(self), *final(self), d as int, file, cloexec),
                Err(e) => {
                    &&& e == EMFILE || e == ENFILE
                    &&& e == EMFILE <==> forall|d: int|
                        0 <= d < MAX_FDS ==> #[trigger] old(self).is_open(d)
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
        let fd = Fd { file: i, cloexec };
        self.files.set(i, Some(file));
        self.counts.set(i, 1);
        self.fds.set(d, Some(fd));
        proof {
            assert forall|j: int| 0 <= j < MAX_FDS implies #[trigger] refs(self.fds@, j) == refs(
                before.fds@,
                j,
            ) + one(Some(fd), j) by {
                lemma_refs_update(before.fds@, d as int, Some(fd), j);
            }
            assert(before.counts@[i as int] == 0);
            assert(refs(self.fds@, i as int) == 1);
        }
        Ok(d)
    }

    /// Open file `i`.
    pub(in crate::core) fn slot(&self, i: usize) -> (r: Option<OpenFile>)
        requires
            self.wf(),
            i < MAX_FDS,
        ensures
            r == self.file(i as int),
    {
        self.files[i]
    }

    /// Two free slots for open files, if there are.
    fn two_slots(&self) -> (r: Option<(usize, usize)>)
        requires
            self.wf(),
        ensures
            match r {
                Some((i, j)) => i < MAX_FDS && j < MAX_FDS && i != j && self.file(i as int) is None
                    && self.file(j as int) is None,
                None => !two_free(*self),
            },
    {
        let mut first: Option<usize> = None;
        let mut k = 0;
        while k < MAX_FDS
            invariant
                self.wf(),
                k <= MAX_FDS,
                match first {
                    Some(f) => f < k && self.file(f as int) is None && forall|i: int|
                        0 <= i < k && i != f ==> #[trigger] self.file(i) is Some,
                    None => forall|i: int| 0 <= i < k ==> #[trigger] self.file(i) is Some,
                },
            decreases MAX_FDS - k,
        {
            if self.files[k].is_none() {
                match first {
                    Some(f) => return Some((f, k)),
                    None => first = Some(k),
                }
            }
            k += 1;
        }
        proof {
            assert forall|i: int, j: int|
                #![trigger self.file(i), self.file(j)]
                0 <= i < MAX_FDS && 0 <= j < MAX_FDS && i != j && self.file(
                    i,
                ) is None implies self.file(j) is Some by {
                if let Some(f) = first {
                    if i != f {
                        assert(self.file(i) is Some);
                    }
                }
            }
        }
        None
    }

    /// Opens `f0` on the lowest closed descriptor and `f1` on the next,
    /// which `execve` closes if `cloexec`, as `pipe2` does. With fewer than
    /// two slots free for open files, `ENFILE`; otherwise, with fewer than
    /// two descriptors closed, `EMFILE`; both change nothing.
    pub(in crate::core) fn open_pair(&mut self, f0: OpenFile, f1: OpenFile, cloexec: bool) -> (r:
        Result<(usize, usize), i64>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            same_others(*old(self), *final(self)),
            match r {
                Ok((d0, d1)) => opened_pair(
                    *old(self),
                    *final(self),
                    d0 as int,
                    d1 as int,
                    f0,
                    f1,
                    cloexec,
                ),
                Err(e) => {
                    &&& e == ENFILE && !two_free(*old(self)) || e == EMFILE && two_free(*old(self))
                        && !two_closed(*old(self))
                    &&& *final(self) == *old(self)
                },
            },
    {
        let (i0, i1) = match self.two_slots() {
            Some(p) => p,
            None => return Err(ENFILE),
        };
        let d0 = match self.lowest(0) {
            Some(d) => d,
            None => {
                proof {
                    assert forall|d: int, e: int|
                        #![trigger self.is_open(d), self.is_open(e)]
                        0 <= d < e < MAX_FDS && !self.is_open(d) implies self.is_open(e) by {}
                }
                return Err(EMFILE);
            },
        };
        let d1 = match self.lowest(d0 + 1) {
            Some(d) => d,
            None => {
                proof {
                    assert forall|d: int, e: int|
                        #![trigger self.is_open(d), self.is_open(e)]
                        0 <= d < e < MAX_FDS && !self.is_open(d) implies self.is_open(e) by {
                        if d != d0 {
                            assert(self.is_open(d));
                        }
                    }
                }
                return Err(EMFILE);
            },
        };
        let ghost before = *self;
        let x = Fd { file: i0, cloexec };
        let y = Fd { file: i1, cloexec };
        self.files.set(i0, Some(f0));
        self.counts.set(i0, 1);
        self.fds.set(d0, Some(x));
        let ghost mid = self.fds@;
        self.files.set(i1, Some(f1));
        self.counts.set(i1, 1);
        self.fds.set(d1, Some(y));
        proof {
            assert forall|j: int| 0 <= j < MAX_FDS implies #[trigger] refs(self.fds@, j) == refs(
                before.fds@,
                j,
            ) + one(Some(x), j) + one(Some(y), j) by {
                lemma_refs_update(before.fds@, d0 as int, Some(x), j);
                lemma_refs_update(mid, d1 as int, Some(y), j);
            }
            assert(before.counts@[i0 as int] == 0 && before.counts@[i1 as int] == 0);
            assert forall|d: int|
                0 <= d < MAX_FDS
                    && #[trigger] self.fds@[d] is Some implies self.fds@[d].unwrap().file < MAX_FDS
                && self.files@[self.fds@[d].unwrap().file as int] is Some by {
                if d != d0 && d != d1 {
                    assert(before.fds@[d] == self.fds@[d]);
                }
            }
        }
        Ok((d0, d1))
    }

    /// Closes descriptors `d0` and `d1` if they are a [`fresh_pair`],
    /// freeing their open files, as a `pipe2` whose result could not be
    /// written leaves nothing; returns whether they were. If they were not,
    /// nothing changes.
    pub(in crate::core) fn close_pair(&mut self, d0: usize, d1: usize) -> (r: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            same_others(*old(self), *final(self)),
            r == (d0 < MAX_FDS && d1 < MAX_FDS && fresh_pair(*old(self), d0 as int, d1 as int)),
            r ==> unopened_pair(*old(self), *final(self), d0 as int, d1 as int),
            !r ==> *final(self) == *old(self),
    {
        if d0 >= MAX_FDS || d1 >= MAX_FDS || d0 == d1 {
            return false;
        }
        let (x, y) = match (self.fds[d0], self.fds[d1]) {
            (Some(x), Some(y)) => (x, y),
            _ => return false,
        };
        if x.file == y.file {
            return false;
        }
        proof {
            self.lemma_last(d0 as int, x.file as int);
            self.lemma_last(d1 as int, y.file as int);
        }
        if self.counts[x.file] != 1 || self.counts[y.file] != 1 {
            return false;
        }
        let ghost a = *self;
        self.close(d0 as u64);
        let ghost m = *self;
        proof {
            assert(a.only(d1 as int, y.file as int));
            assert(!m.is_open(d0 as int));
            assert(m.refers(d1 as int, y.file as int));
            assert(m.only(d1 as int, y.file as int)) by {
                assert forall|e: int| 0 <= e < MAX_FDS && e != d1 implies !#[trigger] m.refers(
                    e,
                    y.file as int,
                ) by {
                    if e != d0 {
                        assert(a.fd(e) == m.fd(e));
                        assert(!a.refers(e, y.file as int));
                    }
                }
            }
        }
        self.close(d1 as u64);
        true
    }

    /// Takes a reference away from open file `i`, freeing it if that was
    /// the last.
    fn release(&mut self, i: usize)
        requires
            old(self).counts@.len() == MAX_FDS,
            old(self).files@.len() == MAX_FDS,
            i < MAX_FDS,
            old(self).counts@[i as int] >= 1,
        ensures
            final(self).fds@ == old(self).fds@,
            final(self).counts@ == old(self).counts@.update(
                i as int,
                (old(self).counts@[i as int] - 1) as u64,
            ),
            final(self).files@ == if old(self).counts@[i as int] == 1 {
                old(self).files@.update(i as int, None)
            } else {
                old(self).files@
            },
    {
        let c = self.counts[i];
        self.counts.set(i, c - 1);
        if c == 1 {
            self.files.set(i, None);
        }
    }

    /// Closes descriptor `d`, and frees its open file if no other
    /// descriptor refers to it. Returns whether `d` was open; if it was
    /// not, nothing changes.
    pub(in crate::core) fn close(&mut self, d: u64) -> (r: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            same_others(*old(self), *final(self)),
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
        proof {
            before.lemma_last(d as int, f.file as int);
        }
        self.fds.set(d, None);
        self.release(f.file);
        proof {
            assert forall|j: int| 0 <= j < MAX_FDS implies #[trigger] refs(self.fds@, j) + one(
                before.fds@[d as int],
                j,
            ) == refs(before.fds@, j) by {
                lemma_refs_update(before.fds@, d as int, None, j);
            }
            assert forall|e: int|
                0 <= e < MAX_FDS
                    && #[trigger] self.fds@[e] is Some implies self.fds@[e].unwrap().file < MAX_FDS
                && self.files@[self.fds@[e].unwrap().file as int] is Some by {
                let g = self.fds@[e].unwrap().file as int;
                assert(before.fds@[e] == self.fds@[e]);
                if g == f.file {
                    // Another descriptor still refers to it.
                    assert(before.refers(e, g));
                }
            }
        }
        true
    }

    /// Opens the lowest closed descriptor from `min` on the open file
    /// descriptor `d` refers to, as `F_DUPFD` does. `EBADF` if `d` is not
    /// open, `EMFILE` if every descriptor from `min` is; both change
    /// nothing.
    pub(in crate::core) fn dup(&mut self, d: u64, min: usize, cloexec: bool) -> (r: Result<
        usize,
        i64,
    >)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            same_others(*old(self), *final(self)),
            match r {
                Ok(n) => d < MAX_FDS && old(self).is_open(d as int) && duped(
                    *old(self),
                    *final(self),
                    d as int,
                    min as int,
                    n as int,
                    cloexec,
                ),
                Err(e) => {
                    &&& e == EBADF && !(d < MAX_FDS && old(self).is_open(d as int)) || e == EMFILE
                        && d < MAX_FDS && old(self).is_open(d as int) && forall|k: int|
                        min <= k < MAX_FDS ==> #[trigger] old(self).is_open(k)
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
        let fd = Fd { file: f.file, cloexec };
        proof {
            lemma_refs_len(before.fds@, f.file as int);
        }
        let c = self.counts[f.file];
        self.counts.set(f.file, c + 1);
        self.fds.set(n, Some(fd));
        proof {
            assert forall|j: int| 0 <= j < MAX_FDS implies #[trigger] refs(self.fds@, j) == refs(
                before.fds@,
                j,
            ) + one(Some(fd), j) by {
                lemma_refs_update(before.fds@, n as int, Some(fd), j);
            }
        }
        Ok(n)
    }

    /// Makes descriptor `n` refer to the open file descriptor `d` refers
    /// to, as `dup3` does, first closing `n` if it is open. `EBADF` if `d`
    /// is not open, changing nothing.
    pub(in crate::core) fn dup_to(&mut self, d: u64, n: usize, cloexec: bool) -> (r: Result<
        (),
        i64,
    >)
        requires
            old(self).wf(),
            n < MAX_FDS,
            d != n,
        ensures
            final(self).wf(),
            same_others(*old(self), *final(self)),
            match r {
                Ok(()) => d < MAX_FDS && old(self).is_open(d as int) && duped_to(
                    *old(self),
                    *final(self),
                    d as int,
                    n as int,
                    cloexec,
                ),
                Err(e) => e == EBADF && !(d < MAX_FDS && old(self).is_open(d as int))
                    && *final(self) == *old(self),
            },
    {
        let f = match self.fd_of(d) {
            Some(f) => f,
            None => return Err(EBADF),
        };
        let ghost before = *self;
        let fd = Fd { file: f.file, cloexec };
        let previous = self.fds[n];
        proof {
            lemma_refs_len(before.fds@, f.file as int);
            if let Some(p) = previous {
                before.lemma_last(n as int, p.file as int);
            }
        }
        let c = self.counts[f.file];
        self.counts.set(f.file, c + 1);
        self.fds.set(n, Some(fd));
        let ghost mid = *self;
        if let Some(p) = previous {
            self.release(p.file);
        }
        proof {
            assert forall|j: int| 0 <= j < MAX_FDS implies #[trigger] refs(self.fds@, j) + one(
                previous,
                j,
            ) == refs(before.fds@, j) + one(Some(fd), j) by {
                lemma_refs_update(before.fds@, n as int, Some(fd), j);
            }
            assert(before.refers(d as int, f.file as int));
            assert forall|e: int|
                0 <= e < MAX_FDS
                    && #[trigger] self.fds@[e] is Some implies self.fds@[e].unwrap().file < MAX_FDS
                && self.files@[self.fds@[e].unwrap().file as int] is Some by {
                let g = self.fds@[e].unwrap().file as int;
                if e != n {
                    assert(before.fds@[e] == self.fds@[e]);
                    if previous matches Some(p) && g == p.file && g != f.file {
                        assert(before.refers(e, g));
                    }
                }
            }
            assert forall|i: int| 0 <= i < MAX_FDS implies #[trigger] self.file(i) == if i != f.file
                && before.refers(n as int, i) && before.only(n as int, i) {
                None
            } else {
                before.file(i)
            } by {
                if previous matches Some(p) && i == p.file && i != f.file {
                    assert(mid.counts@[i] == before.counts@[i]);
                }
            }
        }
        Ok(())
    }

    /// Sets whether `execve` closes open descriptor `d`.
    pub(in crate::core) fn set_cloexec(&mut self, d: usize, cloexec: bool)
        requires
            old(self).wf(),
            old(self).is_open(d as int),
        ensures
            final(self).wf(),
            same_others(*old(self), *final(self)),
            cloexec_set(*old(self), *final(self), d as int, cloexec),
    {
        let ghost before = *self;
        let f = self.fds[d].unwrap();
        let fd = Fd { file: f.file, cloexec };
        self.fds.set(d, Some(fd));
        proof {
            assert forall|j: int| 0 <= j < MAX_FDS implies #[trigger] refs(self.fds@, j) == refs(
                before.fds@,
                j,
            ) by {
                lemma_refs_update(before.fds@, d as int, Some(fd), j);
            }
        }
    }

    /// Replaces the open file descriptor `d` refers to, shared with every
    /// descriptor that refers to it, with `file`.
    pub(in crate::core) fn set_file(&mut self, d: usize, file: OpenFile)
        requires
            old(self).wf(),
            old(self).is_open(d as int),
        ensures
            final(self).wf(),
            same_others(*old(self), *final(self)),
            file_set(*old(self), *final(self), d as int, file),
    {
        let f = self.fds[d].unwrap();
        self.files.set(f.file, Some(file));
    }

    /// No open file has more references from the running process than
    /// there are descriptors.
    pub proof fn lemma_bound(&self, i: int)
        requires
            self.wf(),
        ensures
            self.held(i) <= MAX_FDS,
    {
        lemma_refs_len(self.fds@, i);
    }

    /// An open descriptor refers to an open file.
    pub proof fn lemma_fd_open(&self, d: int)
        requires
            self.wf(),
            0 <= d < MAX_FDS,
            self.fd(d) is Some,
        ensures
            self.fd(d).unwrap().file < MAX_FDS,
            self.file(self.fd(d).unwrap().file as int) is Some,
    {
    }

    /// An open file other processes refer to is open.
    pub proof fn lemma_shared_open(&self, i: int)
        requires
            self.wf(),
            0 <= i < MAX_FDS,
            self.others(i) > 0,
        ensures
            self.file(i) is Some,
    {
    }

    /// Whether no descriptor of the running process is open.
    pub open spec fn none_open(&self) -> bool {
        forall|d: int| 0 <= d < MAX_FDS ==> !#[trigger] self.is_open(d)
    }

    /// With no descriptor open, the running process refers to no open file.
    pub proof fn lemma_none_held(&self, i: int)
        requires
            self.wf(),
            self.none_open(),
        ensures
            self.held(i) == 0,
    {
        assert forall|k: int| 0 <= k < self.fds@.len() implies !#[trigger] refers_to(
            self.fds@[k],
            i,
        ) by {
            assert(!self.is_open(k));
        }
        lemma_refs_none(self.fds@, i);
    }

    /// A copy of the running process's descriptors, for a child it forks:
    /// they refer to the same open files, which count the copy's references
    /// as other processes'.
    pub(in crate::core) fn fork(&mut self) -> (r: Fds)
        requires
            old(self).wf(),
            forall|i: int|
                0 <= i < MAX_FDS ==> old(self).others(i) + old(self).held(i) <= MAX_SHARED,
        ensures
            final(self).wf(),
            r.wf(),
            forall|d: int| 0 <= d < MAX_FDS ==> #[trigger] final(self).fd(d) == old(self).fd(d),
            forall|d: int| 0 <= d < MAX_FDS ==> #[trigger] r.fd(d) == old(self).fd(d),
            forall|i: int| 0 <= i < MAX_FDS ==> #[trigger] final(self).file(i) == old(self).file(i),
            forall|i: int|
                0 <= i < MAX_FDS ==> #[trigger] final(self).others(i) == old(self).others(i) + old(
                    self,
                ).held(i),
            forall|i: int| 0 <= i < MAX_FDS ==> #[trigger] r.held(i) == old(self).held(i),
    {
        let ghost a = *self;
        let mut copy: Vec<Option<Fd>> = Vec::new();
        let mut k = 0;
        while k < MAX_FDS
            invariant
                a.wf(),
                k <= MAX_FDS,
                self.fds@ == a.fds@,
                self.files@ == a.files@,
                self.counts@.len() == MAX_FDS,
                copy@ == a.fds@.take(k as int),
                forall|i: int|
                    0 <= i < MAX_FDS ==> #[trigger] self.counts@[i] == a.counts@[i] + refs(
                        a.fds@.take(k as int),
                        i,
                    ),
            decreases MAX_FDS - k,
        {
            let fd = self.fds[k];
            proof {
                assert forall|i: int| 0 <= i < MAX_FDS implies #[trigger] refs(
                    a.fds@.take(k + 1),
                    i,
                ) == refs(a.fds@.take(k as int), i) + one(fd, i) by {
                    lemma_refs_take(a.fds@, k as int, i);
                }
            }
            if let Some(f) = fd {
                proof {
                    lemma_refs_len(a.fds@.take(k as int), f.file as int);
                    lemma_refs_len(a.fds@, f.file as int);
                }
                let c = self.counts[f.file];
                self.counts.set(f.file, c + 1);
            }
            copy.push(fd);
            k += 1;
            proof {
                assert(copy@ =~= a.fds@.take(k as int));
            }
        }
        proof {
            assert(a.fds@.take(MAX_FDS as int) =~= a.fds@);
            assert(copy@ =~= a.fds@);
            assert forall|i: int| 0 <= i < MAX_FDS implies (self.files@[i] is Some
                <==> #[trigger] self.counts@[i] > 0) && refs(self.fds@, i) <= self.counts@[i]
                <= refs(self.fds@, i) + MAX_SHARED by {
                assert(a.others(i) + a.held(i) <= MAX_SHARED);
                assert(a.files@[i] is Some <==> a.counts@[i] > 0);
                assert(refs(a.fds@, i) <= a.counts@[i]);
            }
        }
        Fds { fds: copy }
    }

    /// Makes `fds` the running process's descriptors, as when another
    /// process runs, and returns the descriptors that were. Their open files
    /// count the references of the descriptors returned as other
    /// processes', and no longer those of `fds`.
    pub(in crate::core) fn switch(&mut self, fds: Fds) -> (r: Fds)
        requires
            old(self).wf(),
            fds.wf(),
            forall|d: int|
                0 <= d < MAX_FDS && #[trigger] fds.fd(d) is Some ==> fds.fd(d).unwrap().file
                    < MAX_FDS && old(self).file(fds.fd(d).unwrap().file as int) is Some,
            forall|i: int| 0 <= i < MAX_FDS ==> fds.held(i) <= #[trigger] old(self).others(i),
            forall|i: int|
                0 <= i < MAX_FDS ==> #[trigger] old(self).others(i) + old(self).held(i) - fds.held(
                    i,
                ) <= MAX_SHARED,
        ensures
            final(self).wf(),
            r.wf(),
            forall|d: int| 0 <= d < MAX_FDS ==> #[trigger] final(self).fd(d) == fds.fd(d),
            forall|d: int| 0 <= d < MAX_FDS ==> #[trigger] r.fd(d) == old(self).fd(d),
            forall|i: int| 0 <= i < MAX_FDS ==> #[trigger] final(self).file(i) == old(self).file(i),
            forall|i: int|
                0 <= i < MAX_FDS ==> #[trigger] final(self).others(i) == old(self).others(i) + old(
                    self,
                ).held(i) - fds.held(i),
            forall|i: int| 0 <= i < MAX_FDS ==> #[trigger] r.held(i) == old(self).held(i),
    {
        let ghost a = *self;
        let mut v = fds.fds;
        core::mem::swap(&mut self.fds, &mut v);
        proof {
            assert forall|i: int| 0 <= i < MAX_FDS implies refs(self.fds@, i)
                <= #[trigger] self.counts@[i] <= refs(self.fds@, i) + MAX_SHARED by {
                assert(fds.held(i) <= a.others(i));
                assert(a.others(i) + a.held(i) - fds.held(i) <= MAX_SHARED);
            }
            assert forall|d: int|
                0 <= d < MAX_FDS
                    && #[trigger] self.fds@[d] is Some implies self.fds@[d].unwrap().file < MAX_FDS
                && self.files@[self.fds@[d].unwrap().file as int] is Some by {
                assert(fds.fd(d) is Some);
            }
        }
        Fds { fds: v }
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
            pipe: None,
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

    #[test]
    fn a_forked_child_shares_open_files_and_their_offsets() {
        let mut files = Files::new();
        files.open_file(file(7), false).unwrap();
        let slot = files.fd_of(0).unwrap().file;
        let child = files.fork();
        // The child runs, and seeks.
        let parent = files.switch(child);
        let moved = OpenFile {
            offset: 42,
            ..file(7)
        };
        files.set_file(0, moved);
        // The child closes its descriptor: the parent still holds the file.
        assert!(files.close(0));
        assert!(files.get(0).is_none());
        let child = files.switch(parent);
        assert_eq!(files.get(0), Some(moved));
        // The parent closes its descriptor too: the file is freed, and its
        // slot is the first free again.
        assert!(files.close(0));
        assert_eq!(files.open_file(file(8), false), Ok(0));
        assert_eq!(files.fd_of(0).unwrap().file, slot);
        drop(child);
    }

    #[test]
    fn an_open_file_lives_while_another_process_refers_to_it() {
        let mut files = Files::new();
        files.open_file(file(7), false).unwrap();
        let slot = files.fd_of(0).unwrap().file;
        let child = files.fork();
        // The parent closes its only descriptor; the child, not running,
        // still refers to the file, so a new open takes another slot.
        assert!(files.close(0));
        assert_eq!(files.open_file(file(8), false), Ok(0));
        assert_ne!(files.fd_of(0).unwrap().file, slot);
        assert!(files.close(0));
        let parent = files.switch(child);
        assert_eq!(files.get(0), Some(file(7)));
        // dup3 onto the child's descriptor drops the last reference.
        files.open_file(file(9), false).unwrap();
        assert_eq!(files.dup_to(1, 0, false), Ok(()));
        assert_eq!(files.get(0), Some(file(9)));
        assert_eq!(files.open_file(file(10), false), Ok(2));
        assert_eq!(files.fd_of(2).unwrap().file, slot);
        drop(parent);
    }
}
