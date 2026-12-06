//! A process's memory: its page tables, the frames they and its pages take,
//! its program break (the end of the heap that `brk` moves), and the ranges
//! `mmap` reserved.
//!
//! The memory accounts for every frame: each allocated frame is the
//! kernel's, one of the page tables', or one user page's, and no frame is
//! two of these. So no user page maps a page table or a kernel frame, no two
//! pages share a frame, and no frame leaks.

#[allow(
    unused_imports,
    reason = "the specifications use them, and the normal build erases those"
)]
use super::{
    elf::PAGE,
    frames::FrameAllocator,
    paging::{FRAME_LIMIT, Flags, Mapping, PageTables, VPN_LIMIT},
    process::STACK_BOTTOM,
};
use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

/// Where `mmap` places mappings: upward from 64 GiB, which leaves the heap
/// below it room to grow, up to the page below the stack.
pub const MMAP_BASE: u64 = 0x10_0000_0000;

pub const MMAP_LIMIT: u64 = STACK_BOTTOM - PAGE;

/// The most reserved ranges a process may hold: an `mmap` past it fails
/// with ENOMEM, rather than fill the kernel's heap. It also bounds the cost
/// of `mmap`'s search, which checks each page it passes against the list.
pub const MAX_RESERVATIONS: usize = 256;

/// What every reserved range keeps true: it is not empty, and lies in the
/// area `mmap` uses.
pub open spec fn range_ok(r: (u64, u64)) -> bool {
    &&& r.1 > 0
    &&& MMAP_BASE / PAGE <= r.0
    &&& r.0 as int + r.1 as int <= MMAP_LIMIT / PAGE
}

/// The memory of the running process.
pub struct Memory {
    tables: PageTables,
    /// Where the heap starts, at the end of the executable's last segment,
    /// on a page boundary; and the program break, which `brk` sets.
    brk_start: u64,
    brk: u64,
    /// The ranges of pages an `mmap` without access reserved, each a first
    /// page and a count: they map nothing, and no other `mmap` may take them
    /// until `munmap` frees them.
    reserved: Vec<(u64, u64)>,
    /// Each frame a user page maps, and that page.
    page_of: Ghost<Map<u64, u64>>,
}

/// No access: a page `mprotect` keeps mapped, its contents with it, but
/// that user code may neither read, write, nor run.
pub const NOACCESS: Flags = Flags {
    writable: false,
    executable: false,
    user: false,
    device: false,
};

/// What `mprotect` with access `flags` makes of page `v`, mapped or
/// reserved in `a`, in `b`: a mapped page keeps its frame, with the access,
/// or none; a reserved one gets a new frame, one of `fresh`, with the
/// access, and is reserved no longer; or, without access, stays reserved.
pub open spec fn protected(
    a: Memory,
    b: Memory,
    v: u64,
    flags: Option<Flags>,
    fresh: Seq<u64>,
) -> bool {
    match a.translate(v) {
        Some(m) => {
            &&& b.translate(v) == Some(
                Mapping {
                    frame: m.frame,
                    flags: match flags {
                        Some(f) => f,
                        None => NOACCESS,
                    },
                },
            )
            &&& flags is Some ==> !b.is_reserved(v)
            &&& flags is None ==> b.is_reserved(v) == a.is_reserved(v)
        },
        None => match flags {
            Some(f) => b.translate(v) matches Some(m) && m.flags == f && fresh.contains(m.frame)
                && !b.is_reserved(v),
            None => b.translate(v) is None && b.is_reserved(v) == a.is_reserved(v),
        },
    }
}

/// The heap's pages: readable and writable by user code, never executable.
pub const HEAP: Flags = Flags { writable: true, executable: false, user: true, device: false };

/// One more than the last page a heap ending at `brk` covers.
pub open spec fn heap_end(brk: u64) -> int {
    (brk as int + PAGE as int - 1) / PAGE as int
}

/// Whether the range of `r.1` pages from page `r.0` holds page `v`.
pub open spec fn holds(r: (u64, u64), v: u64) -> bool {
    r.0 <= v && (v as int) < r.0 as int + r.1 as int
}

/// Whether one of the first `n` ranges holds page `v`.
pub open spec fn in_first(ranges: Seq<(u64, u64)>, n: int, v: u64) -> bool {
    exists|k: int| 0 <= k < n && holds(#[trigger] ranges[k], v)
}

/// Whether the `count` pages from `first` lie inside the address space.
pub open spec fn pages_ok(first: u64, count: u64) -> bool {
    first as int + count as int <= VPN_LIMIT as int
}

/// Whether `pair` is one page's frame in memory `a` and its frame in memory
/// `c`.
pub open spec fn paired(a: Memory, c: Memory, pair: (u64, u64)) -> bool {
    exists|v: u64|
        v < VPN_LIMIT && #[trigger] a.translate(v) is Some && c.translate(v) is Some && a.translate(
            v,
        ).unwrap().frame == pair.0 && c.translate(v).unwrap().frame == pair.1
}

/// Whether `copies` pairs pages' frames in memory `a` with their frames in
/// memory `c`: each pair is one page's two frames, and each page `c` maps has
/// its pair.
pub open spec fn pairs(a: Memory, c: Memory, copies: Seq<(u64, u64)>) -> bool {
    &&& forall|k: int| 0 <= k < copies.len() ==> #[trigger] paired(a, c, copies[k])
    &&& forall|v: u64|
        v < VPN_LIMIT && #[trigger] c.translate(v) is Some ==> copies.contains(
            (a.translate(v).unwrap().frame, c.translate(v).unwrap().frame),
        )
}

impl Memory {
    pub closed spec fn wf(&self) -> bool {
        &&& self.tables.wf()
        &&& self.brk_start % PAGE == 0
        &&& self.brk_start <= self.brk <= MMAP_BASE
        &&& self.reserved@.len() <= MAX_RESERVATIONS
        &&& forall|i: int| 0 <= i < self.reserved@.len() ==> range_ok(#[trigger] self.reserved@[i])
    }

    /// Whether this memory owns frame `f`: a page table's, or a user page's.
    pub closed spec fn owns(&self, f: u64) -> bool {
        self.tables.holds_frame(f) || self.page_of@.dom().contains(f)
    }

    /// The frames allocated in `frames` that this memory does not own: the
    /// kernel's, and other processes'. Every operation leaves them as they
    /// were, so memories sharing one allocator never touch each other's
    /// frames.
    pub closed spec fn others(&self, frames: FrameAllocator) -> ISet<u64> {
        ISet::new(|f: u64| frames.allocated().contains(f) && !self.owns(f))
    }

    /// Whether this memory fits allocator `frames`: every frame it owns is
    /// allocated there, and [`Memory::owned`] holds with the others' frames.
    pub closed spec fn fits(&self, frames: FrameAllocator) -> bool {
        &&& frames.wf()
        &&& forall|f: u64| frames.frames().contains(f) ==> f < FRAME_LIMIT
        &&& self.owned(frames, self.others(frames))
    }

    /// Who owns each frame of `frames`: every allocated frame is one of
    /// `kernel`, a page table's, or a user page's, and only one of these;
    /// and `page_of` and the page tables agree on which page maps which
    /// frame.
    spec fn owned(&self, frames: FrameAllocator, kernel: ISet<u64>) -> bool {
        let pages = self.page_of@;
        &&& forall|f: u64| #[trigger]
            frames.allocated().contains(f) <==> kernel.contains(f) || self.tables.holds_frame(f)
                || pages.dom().contains(f)
        &&& forall|f: u64| #[trigger]
            kernel.contains(f) ==> !self.tables.holds_frame(f) && !pages.dom().contains(f)
        &&& forall|f: u64| #[trigger] self.tables.holds_frame(f) ==> !pages.dom().contains(f)
        &&& forall|f: u64| #[trigger]
            pages.dom().contains(f) ==> pages[f] < VPN_LIMIT && (self.tables.translate(
                pages[f],
            ) matches Some(m) && m.frame == f)
        &&& forall|v: u64|
            v < VPN_LIMIT && #[trigger] self.tables.translate(v) is Some ==> pages.dom().contains(
                self.tables.translate(v).unwrap().frame,
            ) && pages[self.tables.translate(v).unwrap().frame] == v
    }

    /// With every allocated frame one of `kernel`, a table's, or a page's,
    /// and only one, `kernel` is exactly the others' frames, and the memory
    /// fits.
    proof fn lemma_owned(&self, frames: FrameAllocator, kernel: ISet<u64>)
        requires
            self.owned(frames, kernel),
            frames.wf(),
            forall|f: u64| frames.frames().contains(f) ==> f < FRAME_LIMIT,
        ensures
            self.others(frames) == kernel,
            self.fits(frames),
    {
        assert(self.others(frames) =~= kernel);
    }

    /// The others' frames are the allocated frames this memory does not own.
    pub proof fn lemma_others_def(&self, frames: FrameAllocator, f: u64)
        ensures
            self.others(frames).contains(f) == (frames.allocated().contains(f) && !self.owns(f)),
    {
    }

    /// An allocator a memory fits is well formed, its frames below
    /// [`FRAME_LIMIT`].
    pub proof fn lemma_fits_frames(&self, frames: FrameAllocator)
        requires
            self.fits(frames),
        ensures
            frames.wf(),
            forall|f: u64| frames.frames().contains(f) ==> f < FRAME_LIMIT,
    {
    }

    /// A memory that fits an allocator owns only frames allocated there.
    pub proof fn lemma_owns_allocated(&self, frames: FrameAllocator, f: u64)
        requires
            self.fits(frames),
            self.owns(f),
        ensures
            frames.allocated().contains(f),
    {
    }

    /// A memory that fitted an allocator fits another with the same frames,
    /// where every frame it owns is still allocated: as when another memory
    /// is released.
    pub proof fn lemma_refit(&self, a: FrameAllocator, b: FrameAllocator)
        requires
            self.fits(a),
            b.wf(),
            b.frames() == a.frames(),
            forall|f: u64| #[trigger] self.owns(f) ==> b.allocated().contains(f),
        ensures
            self.fits(b),
    {
        assert forall|f: u64| #[trigger]
            b.allocated().contains(f) <==> self.others(b).contains(f) || self.tables.holds_frame(f)
                || self.page_of@.dom().contains(f) by {
            if self.tables.holds_frame(f) || self.page_of@.dom().contains(f) {
                assert(self.owns(f));
            }
        }
        self.lemma_owned(b, self.others(b));
    }

    /// When the allocated frames only grow, a memory that fitted the
    /// allocator still does.
    pub proof fn lemma_grow(&self, a: FrameAllocator, b: FrameAllocator)
        requires
            self.fits(a),
            b.wf(),
            b.frames() == a.frames(),
            forall|f: u64| #[trigger] a.allocated().contains(f) ==> b.allocated().contains(f),
        ensures
            self.fits(b),
    {
        assert forall|f: u64| #[trigger]
            b.allocated().contains(f) <==> self.others(b).contains(f) || self.tables.holds_frame(f)
                || self.page_of@.dom().contains(f) by {
            if self.owns(f) {
                assert(a.allocated().contains(f));
            }
        }
        self.lemma_owned(b, self.others(b));
    }

    /// Memories sharing one allocator: when an operation turns memory
    /// `before` into `after`, and allocator `a` into `b`, leaving the
    /// others' frames as they were, memory `other`, which owns none of
    /// `before`'s frames, still fits, and owns none of `after`'s.
    pub proof fn lemma_shared(
        before: Memory,
        after: Memory,
        other: Memory,
        a: FrameAllocator,
        b: FrameAllocator,
    )
        requires
            before.fits(a),
            after.fits(b),
            after.others(b) == before.others(a),
            b.frames() == a.frames(),
            other.fits(a),
            forall|f: u64| #[trigger] before.owns(f) ==> !other.owns(f),
        ensures
            other.fits(b),
            forall|f: u64| #[trigger] after.owns(f) ==> !other.owns(f),
    {
        // What `other` owns is allocated in `a`, and not `before`'s, so it
        // is among `before`'s others, which stay allocated in `b`.
        assert forall|f: u64| #[trigger] other.owns(f) implies after.others(b).contains(f) by {
            assert(a.allocated().contains(f));
        }
        assert forall|f: u64| #[trigger]
            b.allocated().contains(f) <==> other.others(b).contains(f) || other.tables.holds_frame(
                f,
            ) || other.page_of@.dom().contains(f) by {
            if other.owns(f) {
                assert(after.others(b).contains(f));
            }
        }
        other.lemma_owned(b, other.others(b));
    }

    /// What virtual page `vpn` translates to.
    pub closed spec fn translate(&self, vpn: u64) -> Option<Mapping> {
        self.tables.translate(vpn)
    }

    /// The program break.
    pub closed spec fn brk_value(&self) -> u64 {
        self.brk
    }

    /// The heap's start, the program break, and the reserved ranges: what
    /// mapping and unmapping single pages leaves alone.
    pub closed spec fn layout(&self) -> (u64, u64, Seq<(u64, u64)>) {
        (self.brk_start, self.brk, self.reserved@)
    }

    /// Whether page `v` is reserved: an `mmap` without access holds it, and
    /// no other `mmap` may take it.
    pub closed spec fn is_reserved(&self, v: u64) -> bool {
        in_first(self.reserved@, self.reserved@.len() as int, v)
    }

    /// Whether frame `f` holds one of the process's page tables.
    pub closed spec fn table_frame(&self, f: u64) -> bool {
        self.tables.holds_frame(f)
    }

    /// Isolation: a user page maps an allocated frame that is neither another
    /// owner's nor a page table's, and no other page maps the same frame.
    pub proof fn lemma_isolation(&self, frames: FrameAllocator, v: u64, w: u64)
        requires
            self.wf(),
            self.fits(frames),
            v < VPN_LIMIT,
            w < VPN_LIMIT,
            self.translate(v) is Some,
        ensures
            ({
                let f = self.translate(v).unwrap().frame;
                &&& frames.allocated().contains(f)
                &&& !self.others(frames).contains(f)
                &&& !self.table_frame(f)
                &&& w != v && self.translate(w) is Some ==> self.translate(w).unwrap().frame != f
            }),
    {
        let f = self.tables.translate(v).unwrap().frame;
        assert(self.page_of@.dom().contains(f));
        if w != v && self.tables.translate(w) is Some {
            let g = self.tables.translate(w).unwrap().frame;
            assert(self.page_of@[g] == w);
        }
    }

    /// The page tables, for the HAL to write.
    pub(in crate::core) fn tables(&self) -> (r: &PageTables)
        ensures
            self.wf() ==> r.wf(),
            forall|v: u64| #[trigger] r.translate(v) == self.translate(v),
    {
        &self.tables
    }

    /// An empty memory, whose heap starts at `brk_start`, with its root
    /// table from `frames`. Every frame allocated in `frames` before is
    /// another's: this memory never touches it. On failure, `frames` is as
    /// it was.
    pub(in crate::core) fn new(frames: &mut FrameAllocator, brk_start: u64) -> (r: Option<Self>)
        requires
            old(frames).wf(),
            forall|f: u64| old(frames).frames().contains(f) ==> f < FRAME_LIMIT,
        ensures
            final(frames).wf(),
            final(frames).frames() == old(frames).frames(),
            r is None ==> final(frames).allocated() == old(frames).allocated(),
            r matches Some(m) ==> {
                &&& m.wf()
                &&& m.fits(*final(frames))
                &&& m.brk_value() == brk_start
                &&& forall|v: u64| #[trigger] m.translate(v) is None
                &&& m.others(*final(frames)) == old(frames).allocated()
            },
    {
        if brk_start % PAGE != 0 || brk_start > MMAP_BASE {
            return None;
        }
        let ghost kernel = frames.allocated();
        let root = match frames.alloc() {
            Some(root) => root,
            None => return None,
        };
        let tables = PageTables::new(root);
        let m = Memory {
            tables,
            brk_start,
            brk: brk_start,
            reserved: Vec::new(),
            page_of: Ghost(Map::empty()),
        };
        proof {
            assert forall|f: u64| #[trigger]
                frames.allocated().contains(f) <==> kernel.contains(f) || m.tables.holds_frame(f)
                    || m.page_of@.dom().contains(f) by {}
            m.lemma_owned(*frames, kernel);
        }
        Some(m)
    }

    /// Maps virtual page `vpn` to a new frame, with `flags`, and returns the
    /// frame; or, if `vpn` is mapped or no frame is left, maps nothing and
    /// returns `None`. The frame was unallocated: it is no other page's, no
    /// table's, and not the kernel's.
    pub(in crate::core) fn map_page(
        &mut self,
        frames: &mut FrameAllocator,
        vpn: u64,
        flags: Flags,
    ) -> (r: Option<u64>)
        requires
            old(self).wf(),
            old(self).fits(*old(frames)),
            vpn < VPN_LIMIT,
        ensures
            final(self).wf(),
            final(self).fits(*final(frames)),
            final(self).others(*final(frames)) == old(self).others(*old(frames)),
            final(frames).frames() == old(frames).frames(),
            final(self).layout() == old(self).layout(),
            final(self).brk_value() == old(self).brk_value(),
            match r {
                Some(frame) => {
                    &&& !old(frames).allocated().contains(frame)
                    &&& old(self).translate(vpn) is None
                    &&& final(self).translate(vpn) == Some(Mapping { frame, flags })
                    &&& forall|v: u64|
                        v < VPN_LIMIT && v != vpn ==> #[trigger] final(self).translate(v) == old(
                            self,
                        ).translate(v)
                },
                None => forall|v: u64|
                    v < VPN_LIMIT ==> #[trigger] final(self).translate(v) == old(self).translate(v),
            },
    {
        let ghost a = *self;
        let ghost fa = *frames;
        let ghost kernel = a.others(fa);
        let frame = match frames.alloc() {
            Some(frame) => frame,
            None => return None,
        };
        match self.tables.map(frames, vpn, Mapping { frame, flags }) {
            Ok(()) => {
                self.page_of = Ghost(self.page_of@.insert(frame, vpn));
                proof {
                    let pages = self.page_of@;
                    assert forall|f: u64| #[trigger]
                        frames.allocated().contains(f) <==> kernel.contains(f)
                            || self.tables.holds_frame(f) || pages.dom().contains(f) by {
                        if fa.allocated().contains(f) {
                            assert(kernel.contains(f) || a.tables.holds_frame(f)
                                || a.page_of@.dom().contains(f));
                        }
                        if kernel.contains(f) {
                            assert(fa.allocated().contains(f));
                        }
                        if a.page_of@.dom().contains(f) {
                            assert(fa.allocated().contains(f));
                        }
                    }
                    assert forall|f: u64| #[trigger]
                        kernel.contains(f) implies !self.tables.holds_frame(f)
                        && !pages.dom().contains(f) by {
                        assert(fa.allocated().contains(f));
                    }
                    assert forall|f: u64| #[trigger]
                        self.tables.holds_frame(f) implies !pages.dom().contains(f) by {
                        if a.tables.holds_frame(f) {
                            assert(fa.allocated().contains(f));
                        }
                        if a.page_of@.dom().contains(f) {
                            assert(fa.allocated().contains(f));
                        }
                    }
                    assert forall|f: u64| #[trigger] pages.dom().contains(f) implies pages[f]
                        < VPN_LIMIT && (self.tables.translate(pages[f]) matches Some(m) && m.frame
                        == f) by {
                        if f != frame {
                            let v = a.page_of@[f];
                            assert(a.tables.translate(v) is Some);
                        }
                    }
                    assert forall|v: u64|
                        v < VPN_LIMIT && #[trigger] self.tables.translate(
                            v,
                        ) is Some implies pages.dom().contains(
                        self.tables.translate(v).unwrap().frame,
                    ) && pages[self.tables.translate(v).unwrap().frame] == v by {
                        if v != vpn {
                            let g = a.tables.translate(v).unwrap().frame;
                            assert(a.page_of@.dom().contains(g));
                            assert(fa.allocated().contains(g));
                        }
                    }
                    self.lemma_owned(*frames, kernel);
                }
                Some(frame)
            },
            Err(_) => {
                // The frame is no table's: the tables' new frames were
                // unallocated when it already was.
                proof {
                    assert(!self.tables.holds_frame(frame)) by {
                        if a.tables.holds_frame(frame) {
                            assert(fa.allocated().contains(frame));
                        }
                    }
                }
                let _ = frames.free(frame);
                proof {
                    let pages = self.page_of@;
                    assert forall|f: u64| #[trigger]
                        frames.allocated().contains(f) <==> kernel.contains(f)
                            || self.tables.holds_frame(f) || pages.dom().contains(f) by {
                        if fa.allocated().contains(f) {
                            assert(kernel.contains(f) || a.tables.holds_frame(f)
                                || a.page_of@.dom().contains(f));
                        }
                        if kernel.contains(f) || pages.dom().contains(f) {
                            assert(fa.allocated().contains(f));
                        }
                    }
                    assert forall|f: u64| #[trigger]
                        kernel.contains(f) implies !self.tables.holds_frame(f)
                        && !pages.dom().contains(f) by {
                        assert(fa.allocated().contains(f));
                    }
                    assert forall|f: u64| #[trigger]
                        self.tables.holds_frame(f) implies !pages.dom().contains(f) by {
                        if pages.dom().contains(f) {
                            assert(fa.allocated().contains(f));
                        }
                    }
                    self.lemma_owned(*frames, kernel);
                }
                None
            },
        }
    }

    /// Unmaps virtual page `vpn` and frees its frame, if it maps one.
    fn unmap_page(&mut self, frames: &mut FrameAllocator, vpn: u64)
        requires
            old(self).wf(),
            old(self).fits(*old(frames)),
            vpn < VPN_LIMIT,
        ensures
            final(self).wf(),
            final(self).fits(*final(frames)),
            final(self).others(*final(frames)) == old(self).others(*old(frames)),
            final(frames).frames() == old(frames).frames(),
            final(self).layout() == old(self).layout(),
            final(self).translate(vpn) is None,
            forall|v: u64|
                v < VPN_LIMIT && v != vpn ==> #[trigger] final(self).translate(v) == old(
                    self,
                ).translate(v),
    {
        let ghost a = *self;
        let ghost fa = *frames;
        let ghost kernel = a.others(fa);
        proof {
            assert(a.owned(fa, kernel));
        }
        if let Some(m) = self.tables.unmap(vpn) {
            let f = m.frame;
            proof {
                assert(a.page_of@.dom().contains(f));
                assert(fa.allocated().contains(f));
            }
            let _ = frames.free(f);
            self.page_of = Ghost(self.page_of@.remove(f));
            proof {
                let pages = self.page_of@;
                assert forall|g: u64| #[trigger]
                    frames.allocated().contains(g) <==> kernel.contains(g)
                        || self.tables.holds_frame(g) || pages.dom().contains(g) by {
                    if fa.allocated().contains(g) {
                        assert(kernel.contains(g) || a.tables.holds_frame(g)
                            || a.page_of@.dom().contains(g));
                    }
                }
                assert forall|g: u64| #[trigger] pages.dom().contains(g) implies pages[g]
                    < VPN_LIMIT && (self.tables.translate(pages[g]) matches Some(n) && n.frame
                    == g) by {
                    let v = a.page_of@[g];
                    assert(a.tables.translate(v) is Some);
                }
                assert forall|v: u64|
                    v < VPN_LIMIT && #[trigger] self.tables.translate(
                        v,
                    ) is Some implies pages.dom().contains(self.tables.translate(v).unwrap().frame)
                    && pages[self.tables.translate(v).unwrap().frame] == v by {
                    let g = a.tables.translate(v).unwrap().frame;
                    assert(a.page_of@[g] == v);
                }
            }
        }
        proof {
            self.lemma_owned(*frames, kernel);
        }
    }

    /// Maps the `count` pages from `first`, which must be unmapped, to new
    /// frames, with `flags`, and returns the frames, in order. On failure,
    /// maps nothing.
    fn map_range(
        &mut self,
        frames: &mut FrameAllocator,
        first: u64,
        count: u64,
        flags: Flags,
    ) -> (r: Option<Vec<u64>>)
        requires
            old(self).wf(),
            old(self).fits(*old(frames)),
            pages_ok(first, count),
        ensures
            final(self).wf(),
            final(self).fits(*final(frames)),
            final(self).others(*final(frames)) == old(self).others(*old(frames)),
            final(frames).frames() == old(frames).frames(),
            final(self).layout() == old(self).layout(),
            match r {
                Some(frames) => {
                    &&& frames@.len() == count
                    &&& forall|v: u64|
                        first <= v < first + count ==> old(self).translate(v) is None
                            && #[trigger] final(self).translate(v) == Some(
                            Mapping { frame: frames@[v - first], flags },
                        )
                    &&& forall|v: u64|
                        v < VPN_LIMIT && !(first <= v < first + count)
                            ==> #[trigger] final(self).translate(v) == old(self).translate(v)
                },
                None => forall|v: u64|
                    v < VPN_LIMIT ==> #[trigger] final(self).translate(v) == old(self).translate(v),
            },
    {
        let ghost a = *self;
        let ghost fa = *frames;
        let mut taken: Vec<u64> = Vec::new();
        let mut i: u64 = 0;
        while i < count
            invariant
                self.wf(),
                self.fits(*frames),
                self.others(*frames) == a.others(fa),
                frames.frames() == fa.frames(),
                a == *old(self),
                fa == *old(frames),
                self.layout() == a.layout(),
                pages_ok(first, count),
                i <= count,
                taken@.len() == i,
                forall|v: u64|
                    first <= v < first + i ==> a.translate(v) is None && #[trigger] self.translate(
                        v,
                    ) == Some(Mapping { frame: taken@[v - first], flags }),
                forall|v: u64|
                    v < VPN_LIMIT && !(first <= v < first + i) ==> #[trigger] self.translate(v)
                        == a.translate(v),
            decreases count - i,
        {
            let vpn = first + i;
            let ghost before = *self;
            match self.map_page(frames, vpn, flags) {
                Some(frame) => {
                    proof {
                        assert forall|v: u64| first <= v < first + i + 1 implies a.translate(
                            v,
                        ) is None && #[trigger] self.translate(v) == Some(
                            Mapping { frame: taken@.push(frame)[v - first], flags },
                        ) by {
                            if v < vpn {
                                assert(before.translate(v) is Some);
                            }
                        }
                    }
                    taken.push(frame);
                },
                None => {
                    // Undo the pages this call mapped: they were unmapped.
                    self.unmap_range(frames, first, i);
                    return None;
                },
            }
            i += 1;
        }
        Some(taken)
    }

    /// Unmaps the `count` pages from `first`, freeing the frames of those
    /// that were mapped. Afterwards none of them translates to anything, and
    /// no other page's translation changes.
    fn unmap_range(&mut self, frames: &mut FrameAllocator, first: u64, count: u64)
        requires
            old(self).wf(),
            old(self).fits(*old(frames)),
            pages_ok(first, count),
        ensures
            final(self).wf(),
            final(self).fits(*final(frames)),
            final(self).others(*final(frames)) == old(self).others(*old(frames)),
            final(frames).frames() == old(frames).frames(),
            final(self).layout() == old(self).layout(),
            forall|v: u64|
                first <= v < first + count ==> #[trigger] final(self).translate(v) is None,
            forall|v: u64|
                v < VPN_LIMIT && !(first <= v < first + count) ==> #[trigger] final(self).translate(
                    v,
                ) == old(self).translate(v),
    {
        let ghost a = *self;
        let ghost fa = *frames;
        let mut i: u64 = 0;
        while i < count
            invariant
                self.wf(),
                self.fits(*frames),
                self.others(*frames) == a.others(fa),
                frames.frames() == fa.frames(),
                a == *old(self),
                fa == *old(frames),
                self.layout() == a.layout(),
                pages_ok(first, count),
                i <= count,
                forall|v: u64| first <= v < first + i ==> #[trigger] self.translate(v) is None,
                forall|v: u64|
                    v < VPN_LIMIT && !(first <= v < first + i) ==> #[trigger] self.translate(v)
                        == a.translate(v),
            decreases count - i,
        {
            self.unmap_page(frames, first + i);
            i += 1;
        }
    }

    /// `munmap`: unmaps the `count` pages from `first`, freeing the frames of
    /// those that were mapped, and releases any reservation of them.
    /// Afterwards none of them translates to anything, and no other page's
    /// translation changes. Splitting a reservation in two adds a range: if
    /// that would pass [`MAX_RESERVATIONS`], it changes nothing and returns
    /// false, as Linux's `munmap` fails with ENOMEM past its map count.
    pub(in crate::core) fn munmap(
        &mut self,
        frames: &mut FrameAllocator,
        first: u64,
        count: u64,
    ) -> (r: bool)
        requires
            old(self).wf(),
            old(self).fits(*old(frames)),
            pages_ok(first, count),
        ensures
            final(self).wf(),
            final(self).fits(*final(frames)),
            final(self).others(*final(frames)) == old(self).others(*old(frames)),
            final(frames).frames() == old(frames).frames(),
            final(self).brk_value() == old(self).brk_value(),
            r ==> forall|v: u64|
                first <= v < first + count ==> #[trigger] final(self).translate(v) is None,
            r ==> forall|v: u64|
                v < VPN_LIMIT && !(first <= v < first + count) ==> #[trigger] final(self).translate(
                    v,
                ) == old(self).translate(v),
            !r ==> forall|v: u64| #[trigger] final(self).translate(v) == old(self).translate(v),
            // Exactly the range's pages stop being reserved; on failure,
            // nothing does.
            r ==> forall|v: u64|
                first <= v < first + count ==> !#[trigger] final(self).is_reserved(v),
            r ==> forall|v: u64|
                !(first <= v < first + count) ==> #[trigger] final(self).is_reserved(v) == old(
                    self,
                ).is_reserved(v),
            !r ==> forall|v: u64| #[trigger] final(self).is_reserved(v) == old(self).is_reserved(v),
    {
        let kept = match self.released(first, count) {
            Some(kept) => kept,
            None => return false,
        };
        let ghost end = first + count;
        self.unmap_range(frames, first, count);
        let ghost mid = *self;
        self.reserved = kept;
        assert forall|v: u64| #[trigger] self.translate(v) == mid.translate(v) by {}
        assert forall|v: u64| #[trigger]
            self.is_reserved(v) == (old(self).is_reserved(v) && !(first <= v < end)) by {
            assert(in_first(kept@, kept@.len() as int, v) == (in_first(
                old(self).reserved@,
                old(self).reserved@.len() as int,
                v,
            ) && !(first <= v < end)));
        }
        true
    }

    /// The reserved ranges, without the `count` pages from `first`; `None`
    /// if they would number more than [`MAX_RESERVATIONS`].
    fn released(&self, first: u64, count: u64) -> (r: Option<Vec<(u64, u64)>>)
        requires
            self.wf(),
            pages_ok(first, count),
        ensures
            r matches Some(kept) ==> {
                &&& kept@.len() <= MAX_RESERVATIONS
                &&& forall|k: int| 0 <= k < kept@.len() ==> range_ok(#[trigger] kept@[k])
                &&& forall|v: u64| #[trigger]
                    in_first(kept@, kept@.len() as int, v) == (self.is_reserved(v) && !(first <= v
                        < first + count))
            },
    {
        // Each reserved range loses the pages in the unmapped one: what is
        // left is a part before it, a part after it, or both.
        let mut kept: Vec<(u64, u64)> = Vec::new();
        let end = first + count;
        let mut i: usize = 0;
        while i < self.reserved.len()
            invariant
                self.wf(),
                i <= self.reserved@.len(),
                end == first + count,
                forall|k: int| 0 <= k < kept@.len() ==> range_ok(#[trigger] kept@[k]),
                forall|v: u64| #[trigger]
                    in_first(kept@, kept@.len() as int, v) <==> in_first(
                        self.reserved@,
                        i as int,
                        v,
                    ) && !(first <= v < end),
            decreases self.reserved@.len() - i,
        {
            let (start, len) = self.reserved[i];
            assert(range_ok(self.reserved@[i as int]));
            let ghost before = kept@;
            let stop = start + len;
            if start < first {
                let low = if stop < first {
                    stop
                } else {
                    first
                };
                kept.push((start, low - start));
            }
            let ghost middle = kept@;
            if stop > end {
                let high = if start > end {
                    start
                } else {
                    end
                };
                kept.push((high, stop - high));
            }
            proof {
                assert forall|k: int| 0 <= k < kept@.len() implies range_ok(
                    #[trigger] kept@[k],
                ) by {
                    if k < before.len() {
                        assert(kept@[k] == before[k]);
                    } else if k < middle.len() {
                        assert(kept@[k] == middle[k]);
                    }
                }
                assert forall|v: u64| #[trigger]
                    in_first(kept@, kept@.len() as int, v) <==> in_first(self.reserved@, i + 1, v)
                        && !(first <= v < end) by {
                    // The new pieces hold exactly the pages of range i outside
                    // the unmapped one; the earlier ones are unchanged.
                    if in_first(kept@, kept@.len() as int, v) {
                        let k = choose|k: int|
                            0 <= k < kept@.len() && holds(#[trigger] kept@[k], v);
                        if k < before.len() {
                            assert(kept@[k] == before[k]);
                            assert(in_first(before, before.len() as int, v));
                            let j = choose|j: int|
                                0 <= j < i && holds(#[trigger] self.reserved@[j], v);
                            assert(holds(self.reserved@[j], v));
                        } else {
                            assert(holds(self.reserved@[i as int], v));
                        }
                    }
                    if in_first(self.reserved@, i + 1, v) && !(first <= v < end) {
                        let j = choose|j: int|
                            0 <= j < i + 1 && holds(#[trigger] self.reserved@[j], v);
                        if j < i {
                            assert(in_first(self.reserved@, i as int, v));
                            assert(in_first(before, before.len() as int, v));
                            let k = choose|k: int|
                                0 <= k < before.len() && holds(#[trigger] before[k], v);
                            assert(kept@[k] == before[k]);
                        } else if v < first {
                            assert(holds(kept@[before.len() as int], v));
                        } else {
                            assert(holds(kept@[middle.len() as int], v));
                        }
                    }
                }
            }
            i += 1;
        }
        if kept.len() > MAX_RESERVATIONS {
            return None;
        }
        Some(kept)
    }

    /// Whether page `v` is reserved, computed.
    fn reserved(&self, v: u64) -> (r: bool)
        requires
            self.wf(),
        ensures
            r == self.is_reserved(v),
    {
        if v >= MMAP_LIMIT / PAGE {
            proof {
                if self.is_reserved(v) {
                    let k = choose|k: int|
                        0 <= k < self.reserved@.len() && holds(#[trigger] self.reserved@[k], v);
                    assert(range_ok(self.reserved@[k]));
                }
            }
            return false;
        }
        self.reserved_until(v).is_some()
    }

    /// Gives mapped page `vpn` the flags `flags`, keeping its frame.
    #[allow(unused_variables, reason = "the specifications use it, and the normal build erases those")]
    fn protect_page(&mut self, frames: &FrameAllocator, vpn: u64, flags: Flags)
        requires
            old(self).wf(),
            old(self).fits(*frames),
            vpn < VPN_LIMIT,
            old(self).translate(vpn) is Some,
        ensures
            final(self).wf(),
            final(self).fits(*frames),
            final(self).others(*frames) == old(self).others(*frames),
            final(self).layout() == old(self).layout(),
            final(self).brk_value() == old(self).brk_value(),
            final(self).translate(vpn) == Some(
                Mapping { frame: old(self).translate(vpn).unwrap().frame, flags },
            ),
            forall|v: u64|
                v < VPN_LIMIT && v != vpn ==> #[trigger] final(self).translate(v) == old(
                    self,
                ).translate(v),
    {
        let ghost a = *self;
        let ghost kernel = a.others(*frames);
        self.tables.protect(vpn, flags);
        proof {
            let pages = self.page_of@;
            assert forall|f: u64| #[trigger] pages.dom().contains(f) implies pages[f] < VPN_LIMIT
                && (self.tables.translate(pages[f]) matches Some(m) && m.frame == f) by {
                assert(a.tables.translate(pages[f]) is Some);
            }
            assert forall|v: u64|
                v < VPN_LIMIT && #[trigger] self.tables.translate(
                    v,
                ) is Some implies pages.dom().contains(self.tables.translate(v).unwrap().frame)
                && pages[self.tables.translate(v).unwrap().frame] == v by {
                assert(a.tables.translate(v) is Some);
            }
            assert forall|f: u64| #[trigger]
                frames.allocated().contains(f) <==> kernel.contains(f) || self.tables.holds_frame(f)
                    || pages.dom().contains(f) by {}
            self.lemma_owned(*frames, kernel);
        }
    }

    /// Unmaps the pages `vpns`, as when an `mprotect` that mapped them
    /// fails.
    fn unmap_pages(&mut self, frames: &mut FrameAllocator, vpns: &[u64])
        requires
            old(self).wf(),
            old(self).fits(*old(frames)),
            forall|k: int| 0 <= k < vpns@.len() ==> #[trigger] vpns@[k] < VPN_LIMIT,
        ensures
            final(self).wf(),
            final(self).fits(*final(frames)),
            final(self).others(*final(frames)) == old(self).others(*old(frames)),
            final(frames).frames() == old(frames).frames(),
            final(self).layout() == old(self).layout(),
            final(self).brk_value() == old(self).brk_value(),
            forall|v: u64| vpns@.contains(v) ==> #[trigger] final(self).translate(v) is None,
            forall|v: u64|
                v < VPN_LIMIT && !vpns@.contains(v) ==> #[trigger] final(self).translate(v) == old(
                    self,
                ).translate(v),
    {
        let mut k = 0;
        while k < vpns.len()
            invariant
                self.wf(),
                self.fits(*frames),
                self.others(*frames) == old(self).others(*old(frames)),
                frames.frames() == old(frames).frames(),
                self.layout() == old(self).layout(),
                self.brk_value() == old(self).brk_value(),
                k <= vpns@.len(),
                forall|k: int| 0 <= k < vpns@.len() ==> #[trigger] vpns@[k] < VPN_LIMIT,
                forall|v: u64|
                    vpns@.take(k as int).contains(v) ==> #[trigger] self.translate(v) is None,
                forall|v: u64|
                    v < VPN_LIMIT && !vpns@.take(k as int).contains(v)
                        ==> #[trigger] self.translate(v) == old(self).translate(v),
            decreases vpns@.len() - k,
        {
            let v = vpns[k];
            let ghost before = *self;
            self.unmap_page(frames, v);
            proof {
                assert forall|w: u64| #[trigger]
                    vpns@.take(k + 1).contains(w) <==> vpns@.take(k as int).contains(w) || w
                        == v by {
                    if vpns@.take(k + 1).contains(w) {
                        let i = choose|i: int|
                            0 <= i < k + 1 && #[trigger] vpns@.take(k + 1)[i] == w;
                        if i < k {
                            assert(vpns@.take(k as int)[i] == w);
                        }
                    }
                    if vpns@.take(k as int).contains(w) {
                        let i = choose|i: int|
                            0 <= i < k && #[trigger] vpns@.take(k as int)[i] == w;
                        assert(vpns@.take(k + 1)[i] == w);
                    }
                    if w == v {
                        assert(vpns@.take(k + 1)[k as int] == w);
                    }
                }
            }
            k += 1;
        }
        proof {
            assert(vpns@.take(vpns@.len() as int) =~= vpns@);
        }
    }

    /// `mprotect`: gives the `count` pages from `first` the access `flags`,
    /// or none. A mapped page keeps its frame, and its contents: without
    /// access, user code cannot reach it. A reserved page gets a new frame
    /// and is reserved no longer, unless without access. Returns the frames
    /// it mapped, which the HAL must zero. `None`, changing nothing, if a
    /// page is neither mapped nor reserved, or no frame, or no room for the
    /// reserved ranges, is left.
    pub(in crate::core) fn mprotect(
        &mut self,
        frames: &mut FrameAllocator,
        first: u64,
        count: u64,
        flags: Option<Flags>,
    ) -> (r: Option<Vec<u64>>)
        requires
            old(self).wf(),
            old(self).fits(*old(frames)),
            pages_ok(first, count),
        ensures
            final(self).wf(),
            final(self).fits(*final(frames)),
            final(self).others(*final(frames)) == old(self).others(*old(frames)),
            final(frames).frames() == old(frames).frames(),
            final(self).brk_value() == old(self).brk_value(),
            (exists|v: u64|
                first <= v < first + count && #[trigger] old(self).translate(v) is None && !old(
                    self,
                ).is_reserved(v)) ==> r is None,
            r is None ==> forall|v: u64|
                v < VPN_LIMIT ==> #[trigger] final(self).translate(v) == old(self).translate(v),
            r is None ==> forall|v: u64| #[trigger]
                final(self).is_reserved(v) == old(self).is_reserved(v),
            r matches Some(fresh) ==> {
                &&& forall|v: u64|
                    first <= v < first + count ==> #[trigger] protected(
                        *old(self),
                        *final(self),
                        v,
                        flags,
                        fresh@,
                    )
                &&& forall|v: u64|
                    v < VPN_LIMIT && !(first <= v < first + count)
                        ==> #[trigger] final(self).translate(v) == old(self).translate(v)
                &&& forall|v: u64|
                    !(first <= v < first + count) ==> #[trigger] final(self).is_reserved(v) == old(
                        self,
                    ).is_reserved(v)
            },
    {
        let end = first + count;
        // Every page must be mapped or reserved.
        let mut v = first;
        while v < end
            invariant
                self.wf(),
                self == old(self),
                *frames == *old(frames),
                self.fits(*frames),
                pages_ok(first, count),
                end == first + count,
                first <= v <= end,
                forall|w: u64|
                    first <= w < v ==> #[trigger] self.translate(w) is Some || self.is_reserved(w),
            decreases end - v,
        {
            if self.tables().lookup(v).is_none() && !self.reserved(v) {
                return None;
            }
            v += 1;
        }
        let ghost a = *self;
        let ghost fa = *frames;
        let mut fresh: Vec<u64> = Vec::new();
        match flags {
            None => {
                // Each mapped page keeps its frame, without access.
                let mut v = first;
                while v < end
                    invariant
                        self.wf(),
                        self.fits(*frames),
                        self.others(*frames) == a.others(fa),
                        a == *old(self),
                        fa == *old(frames),
                        *frames == fa,
                        self.layout() == a.layout(),
                        self.brk_value() == a.brk_value(),
                        pages_ok(first, count),
                        end == first + count,
                        first <= v <= end,
                        forall|w: u64|
                            first <= w < v ==> #[trigger] self.translate(w) == match a.translate(
                                w,
                            ) {
                                Some(m) => Some(Mapping { frame: m.frame, flags: NOACCESS }),
                                None => None,
                            },
                        forall|w: u64|
                            w < VPN_LIMIT && !(first <= w < v) ==> #[trigger] self.translate(w)
                                == a.translate(w),
                    decreases end - v,
                {
                    if self.tables().lookup(v).is_some() {
                        self.protect_page(frames, v, NOACCESS);
                    }
                    v += 1;
                }
                proof {
                    assert forall|w: u64| #[trigger] self.is_reserved(w) == a.is_reserved(w) by {}
                    assert forall|w: u64| first <= w < end implies #[trigger] protected(
                        a,
                        *self,
                        w,
                        flags,
                        fresh@,
                    ) by {}
                }
                Some(fresh)
            },
            Some(f) => {
                // Each reserved page gets a frame; the reservations go; then
                // every page gets the access.
                let mut newly: Vec<u64> = Vec::new();
                let mut v = first;
                while v < end
                    invariant
                        self.wf(),
                        self.fits(*frames),
                        self.others(*frames) == a.others(fa),
                        a == *old(self),
                        fa == *old(frames),
                        frames.frames() == fa.frames(),
                        self.layout() == a.layout(),
                        self.brk_value() == a.brk_value(),
                        pages_ok(first, count),
                        end == first + count,
                        first <= v <= end,
                        forall|w: u64|
                            first <= w < end ==> #[trigger] a.translate(w) is Some || a.is_reserved(
                                w,
                            ),
                        forall|w: u64|
                            first <= w < v ==> #[trigger] self.translate(w) is Some && (a.translate(
                                w,
                            ) is Some ==> self.translate(w) == a.translate(w)) && (a.translate(
                                w,
                            ) is None ==> newly@.contains(w) && fresh@.contains(
                                self.translate(w).unwrap().frame,
                            )),
                        forall|w: u64|
                            w < VPN_LIMIT && !(first <= w < v) ==> #[trigger] self.translate(w)
                                == a.translate(w),
                        forall|k: int|
                            0 <= k < newly@.len() ==> first <= #[trigger] newly@[k] < v
                                && a.translate(newly@[k]) is None,
                    decreases end - v,
                {
                    if self.tables().lookup(v).is_none() {
                        let ghost before = *self;
                        let ghost prior_newly = newly@;
                        let ghost prior_fresh = fresh@;
                        match self.map_page(frames, v, f) {
                            Some(frame) => {
                                newly.push(v);
                                fresh.push(frame);
                                proof {
                                    assert forall|w: u64|
                                        first <= w < v + 1 implies #[trigger] self.translate(
                                        w,
                                    ) is Some && (a.translate(w) is Some ==> self.translate(w)
                                        == a.translate(w)) && (a.translate(w) is None
                                        ==> newly@.contains(w) && fresh@.contains(
                                        self.translate(w).unwrap().frame,
                                    )) by {
                                        if w < v {
                                            if a.translate(w) is None {
                                                let i = choose|i: int|
                                                    0 <= i < prior_newly.len()
                                                        && #[trigger] prior_newly[i] == w;
                                                assert(newly@[i] == w);
                                                let j = choose|j: int|
                                                    0 <= j < prior_fresh.len()
                                                        && #[trigger] prior_fresh[j]
                                                        == before.translate(w).unwrap().frame;
                                                assert(fresh@[j] == prior_fresh[j]);
                                            }
                                        } else {
                                            assert(newly@[newly@.len() - 1] == w);
                                            assert(fresh@[fresh@.len() - 1] == frame);
                                        }
                                    }
                                    assert forall|k: int| 0 <= k < newly@.len() implies first
                                        <= #[trigger] newly@[k] < v + 1 && a.translate(
                                        newly@[k],
                                    ) is None by {
                                        if k < prior_newly.len() {
                                            assert(newly@[k] == prior_newly[k]);
                                        }
                                    }
                                }
                            },
                            None => {
                                self.unmap_pages(frames, newly.as_slice());
                                proof {
                                    assert forall|w: u64|
                                        w < VPN_LIMIT implies #[trigger] self.translate(w)
                                        == a.translate(w) && self.is_reserved(w) == a.is_reserved(
                                        w,
                                    ) by {
                                        if newly@.contains(w) {
                                            let k = choose|k: int|
                                                0 <= k < newly@.len() && #[trigger] newly@[k] == w;
                                            assert(a.translate(newly@[k]) is None);
                                        }
                                    }
                                }
                                return None;
                            },
                        }
                    }
                    v += 1;
                }
                let kept = match self.released(first, count) {
                    Some(kept) => kept,
                    None => {
                        self.unmap_pages(frames, newly.as_slice());
                        proof {
                            assert forall|w: u64| w < VPN_LIMIT implies #[trigger] self.translate(w)
                                == a.translate(w) && self.is_reserved(w) == a.is_reserved(w) by {
                                if newly@.contains(w) {
                                    let k = choose|k: int|
                                        0 <= k < newly@.len() && #[trigger] newly@[k] == w;
                                    assert(a.translate(newly@[k]) is None);
                                }
                            }
                        }
                        return None;
                    },
                };
                let ghost mapped = *self;
                self.reserved = kept;
                proof {
                    assert forall|w: u64| #[trigger] self.translate(w) == mapped.translate(w) by {}
                    assert(self.fits(*frames));
                }
                let ghost before = *self;
                let mut v = first;
                while v < end
                    invariant
                        self.wf(),
                        self.fits(*frames),
                        self.others(*frames) == a.others(fa),
                        a == *old(self),
                        fa == *old(frames),
                        frames.frames() == fa.frames(),
                        self.layout() == before.layout(),
                        self.brk_value() == a.brk_value(),
                        pages_ok(first, count),
                        end == first + count,
                        first <= v <= end,
                        forall|w: u64| first <= w < end ==> #[trigger] before.translate(w) is Some,
                        forall|w: u64|
                            first <= w < v ==> #[trigger] self.translate(w) == Some(
                                Mapping { frame: before.translate(w).unwrap().frame, flags: f },
                            ),
                        forall|w: u64|
                            w < VPN_LIMIT && !(first <= w < v) ==> #[trigger] self.translate(w)
                                == before.translate(w),
                    decreases end - v,
                {
                    self.protect_page(frames, v, f);
                    v += 1;
                }
                proof {
                    assert forall|w: u64| #[trigger]
                        self.is_reserved(w) == (a.is_reserved(w) && !(first <= w < end)) by {
                        assert(self.layout() == before.layout());
                    }
                    assert forall|w: u64| first <= w < end implies #[trigger] protected(
                        a,
                        *self,
                        w,
                        flags,
                        fresh@,
                    ) by {
                        assert(mapped.translate(w) == before.translate(w));
                    }
                }
                Some(fresh)
            },
        }
    }

    /// `brk`: moves the program break to `addr`, mapping or unmapping the
    /// pages between, and returns the new break; or, if `addr` is below the
    /// heap's start, past the room for it, or no frame is left, changes
    /// nothing and returns the old break, as Linux does. Returns the frames
    /// it mapped, which the HAL must zero before user code runs.
    pub(in crate::core) fn brk(&mut self, frames: &mut FrameAllocator, addr: u64) -> (r: (
        u64,
        Vec<u64>,
    ))
        requires
            old(self).wf(),
            old(self).fits(*old(frames)),
        ensures
            final(self).wf(),
            final(self).fits(*final(frames)),
            final(self).others(*final(frames)) == old(self).others(*old(frames)),
            final(frames).frames() == old(frames).frames(),
            r.0 == final(self).brk_value(),
            forall|v: u64| #[trigger] final(self).is_reserved(v) == old(self).is_reserved(v),
            // Refused: nothing changes. Moved: the pages between the old and
            // the new end of the heap are mapped, each to its frame in r.1,
            // or unmapped; no other page changes.
            ({
                let (old_end, new_end) = (heap_end(old(self).brk_value()), heap_end(addr));
                ||| final(self).brk_value() == old(self).brk_value() && r.1@.len() == 0 && forall|
                    v: u64,
                |
                    v < VPN_LIMIT ==> #[trigger] final(self).translate(v) == old(self).translate(v)
                ||| final(self).brk_value() == addr && (new_end > old_end ==> r.1@.len() == new_end
                    - old_end) && forall|v: u64|
                    v < VPN_LIMIT ==> if old_end <= v < new_end {
                        old(self).translate(v) is None && #[trigger] final(self).translate(v)
                            == Some(Mapping { frame: r.1@[v - old_end], flags: HEAP })
                    } else if new_end <= v < old_end {
                        final(self).translate(v) is None
                    } else {
                        final(self).translate(v) == old(self).translate(v)
                    }
            }),
    {
        if addr < self.brk_start || addr > MMAP_BASE {
            return (self.brk, Vec::new());
        }
        let old_end = (self.brk + (PAGE - 1)) / PAGE;
        let new_end = (addr + (PAGE - 1)) / PAGE;
        if new_end > old_end {
            match self.map_range(frames, old_end, new_end - old_end, HEAP) {
                Some(frames) => {
                    let ghost mid = *self;
                    self.brk = addr;
                    proof {
                        assert forall|v: u64| #[trigger] self.translate(v) == mid.translate(v) by {}
                    }
                    (addr, frames)
                },
                None => (self.brk, Vec::new()),
            }
        } else {
            if new_end < old_end {
                self.unmap_range(frames, new_end, old_end - new_end);
            }
            let ghost mid = *self;
            self.brk = addr;
            assert forall|v: u64| #[trigger] self.translate(v) == mid.translate(v) by {}
            (addr, Vec::new())
        }
    }

    /// Anonymous `mmap` of `pages` pages: maps them, at the lowest address
    /// from [`MMAP_BASE`] where no page is mapped or reserved, to new frames
    /// with `flags`, or, for `None` (no access), only reserves them. Reusing
    /// freed addresses keeps a loop of `mmap` and `munmap` from growing the
    /// page tables. Returns the address and the frames to zero; or `None` if
    /// no room or frame is left, changing nothing.
    pub(in crate::core) fn mmap(
        &mut self,
        frames: &mut FrameAllocator,
        pages: u64,
        flags: Option<Flags>,
    ) -> (r: Option<(u64, Vec<u64>)>)
        requires
            old(self).wf(),
            old(self).fits(*old(frames)),
        ensures
            final(self).wf(),
            final(self).fits(*final(frames)),
            final(self).others(*final(frames)) == old(self).others(*old(frames)),
            final(frames).frames() == old(frames).frames(),
            final(self).brk_value() == old(self).brk_value(),
            match r {
                Some((address, zero)) => {
                    let first = address / PAGE;
                    &&& address % PAGE == 0
                    &&& first + pages <= VPN_LIMIT
                    &&& flags is Some ==> zero@.len()
                        == pages
                    // Exactly these pages change: each was unmapped, and maps
                    // its own frame in `zero` with `flags`, or, for no
                    // access, stays unmapped.
                    &&& forall|v: u64|
                        first <= v < first + pages ==> old(self).translate(v) is None
                            && #[trigger] final(self).translate(v) == match flags {
                            Some(flags) => Some(Mapping { frame: zero@[v - first], flags }),
                            None => None,
                        }
                    &&& forall|v: u64|
                        v < VPN_LIMIT && !(first <= v < first + pages)
                            ==> #[trigger] final(self).translate(v) == old(self).translate(
                            v,
                        )
                        // No page it returns was reserved; for no access, it
                        // reserves exactly them.
                    &&& forall|v: u64|
                        first <= v < first + pages ==> !#[trigger] old(self).is_reserved(v)
                    &&& forall|v: u64| #[trigger]
                        final(self).is_reserved(v) == (old(self).is_reserved(v) || (flags is None
                            && first <= v < first + pages))
                },
                None => {
                    &&& forall|v: u64|
                        v < VPN_LIMIT ==> #[trigger] final(self).translate(v) == old(
                            self,
                        ).translate(v)
                    &&& forall|v: u64| #[trigger]
                        final(self).is_reserved(v) == old(self).is_reserved(v)
                },
            },
    {
        let first = match self.find_free(pages) {
            Some(first) => first,
            None => return None,
        };
        let address = first * PAGE;
        let zero = match flags {
            Some(flags) => match self.map_range(frames, first, pages, flags) {
                Some(frames) => frames,
                None => return None,
            },
            None => {
                if self.reserved.len() >= MAX_RESERVATIONS {
                    return None;
                }
                let ghost before = *self;
                self.reserved.push((first, pages));
                proof {
                    assert forall|v: u64| #[trigger] self.translate(v) == before.translate(v) by {}
                    assert forall|i: int| 0 <= i < self.reserved@.len() implies range_ok(
                        #[trigger] self.reserved@[i],
                    ) by {
                        if i < before.reserved@.len() {
                            assert(self.reserved@[i] == before.reserved@[i]);
                        }
                    }
                    assert forall|v: u64| #[trigger]
                        self.is_reserved(v) == (before.is_reserved(v) || (first <= v < first
                            + pages)) by {
                        if before.is_reserved(v) {
                            let j = choose|j: int|
                                0 <= j < before.reserved@.len() && holds(
                                    #[trigger] before.reserved@[j],
                                    v,
                                );
                            assert(self.reserved@[j] == before.reserved@[j]);
                        }
                        if first <= v < first + pages {
                            assert(holds(self.reserved@[before.reserved@.len() as int], v));
                        }
                        if self.is_reserved(v) {
                            let j = choose|j: int|
                                0 <= j < self.reserved@.len() && holds(
                                    #[trigger] self.reserved@[j],
                                    v,
                                );
                            if j < before.reserved@.len() {
                                assert(self.reserved@[j] == before.reserved@[j]);
                            }
                        }
                    }
                }
                Vec::new()
            },
        };
        Some((address, zero))
    }

    /// The lowest page from [`MMAP_BASE`] that starts `count` pages, below
    /// [`MMAP_LIMIT`], none of them mapped or reserved.
    ///
    /// shortcut: a linear scan, page by page; keep a list of free ranges
    /// when processes map many regions.
    fn find_free(&self, count: u64) -> (r: Option<u64>)
        requires
            self.wf(),
        ensures
            r matches Some(first) ==> {
                &&& first >= MMAP_BASE / PAGE
                &&& first + count <= MMAP_LIMIT / PAGE
                &&& count > 0
                &&& forall|v: u64|
                    first <= v < first + count ==> #[trigger] self.translate(v) is None
                &&& forall|v: u64| first <= v < first + count ==> !#[trigger] self.is_reserved(v)
            },
    {
        if count == 0 || count > (MMAP_LIMIT - MMAP_BASE) / PAGE {
            return None;
        }
        let limit = MMAP_LIMIT / PAGE;
        let mut start = MMAP_BASE / PAGE;
        let mut v = start;
        while v < limit && v - start < count
            invariant
                self.wf(),
                MMAP_BASE / PAGE <= start <= v <= limit,
                limit == MMAP_LIMIT / PAGE,
                v - start <= count,
                forall|u: u64| start <= u < v ==> #[trigger] self.translate(u) is None,
                forall|u: u64| start <= u < v ==> !#[trigger] self.is_reserved(u),
            decreases limit - v,
        {
            match self.reserved_until(v) {
                // A reserved range: jump past it.
                Some(end) => {
                    let next = if end < limit {
                        end
                    } else {
                        limit
                    };
                    start = next;
                    v = next;
                },
                None => {
                    if self.tables.lookup(v).is_some() {
                        start = v + 1;
                    }
                    v += 1;
                },
            }
        }
        if v - start == count {
            Some(start)
        } else {
            None
        }
    }

    /// The page after the end of the reserved range that holds page `vpn`,
    /// if one does.
    fn reserved_until(&self, vpn: u64) -> (r: Option<u64>)
        requires
            vpn < MMAP_LIMIT / PAGE,
        ensures
            r matches Some(end) ==> end > vpn,
            r is Some ==> self.is_reserved(vpn),
            r is None ==> !self.is_reserved(vpn),
    {
        let mut i: usize = 0;
        while i < self.reserved.len()
            invariant
                i <= self.reserved@.len(),
                vpn < MMAP_LIMIT / PAGE,
                forall|j: int| 0 <= j < i ==> !holds(#[trigger] self.reserved@[j], vpn),
            decreases self.reserved@.len() - i,
        {
            let (start, len) = self.reserved[i];
            if start <= vpn && vpn - start < len {
                assert(holds(self.reserved@[i as int], vpn));
                assert(MMAP_LIMIT / PAGE < u64::MAX) by (compute);
                return Some(
                    if len <= u64::MAX - start {
                        start + len
                    } else {
                        u64::MAX
                    },
                );
            }
            i += 1;
        }
        None
    }

    /// Frees every frame this memory owns: its pages' and its tables'.
    /// Afterwards the frames allocated are exactly the others'.
    pub(in crate::core) fn release(self, frames: &mut FrameAllocator)
        requires
            self.wf(),
            self.fits(*old(frames)),
        ensures
            final(frames).wf(),
            final(frames).frames() == old(frames).frames(),
            final(frames).allocated() == self.others(*old(frames)),
    {
        let ghost fa = *frames;
        self.tables.free_pages(frames);
        self.tables.release(frames);
        proof {
            let owner = self.page_of@;
            assert forall|f: u64| #[trigger]
                frames.allocated().contains(f) <==> self.others(fa).contains(f) by {
                // A page's frame is one the page tables map to, and back.
                if super::paging::maps_frame(self.tables, f) {
                    let v = choose|v: u64|
                        v < VPN_LIMIT && #[trigger] self.tables.translate(v) is Some
                            && self.tables.translate(v).unwrap().frame == f;
                    assert(owner.dom().contains(f));
                }
                if owner.dom().contains(f) {
                    assert(self.tables.translate(owner[f]) is Some);
                }
            }
            assert(frames.allocated() =~= self.others(fa));
        }
    }

    /// A copy of this memory, for a child it forks: each page it maps, mapped
    /// with the same flags to a new frame, and the same heap and
    /// reservations. Returns the copy, and each page's frame paired with the
    /// copy's, for the HAL to copy. Every frame allocated before is the
    /// copy's others'. Without frames enough, `None`, with the frames
    /// allocated as they were.
    pub(in crate::core) fn copy(&self, frames: &mut FrameAllocator) -> (r: Option<
        (Memory, Vec<(u64, u64)>),
    >)
        requires
            self.wf(),
            self.fits(*old(frames)),
        ensures
            final(frames).wf(),
            final(frames).frames() == old(frames).frames(),
            self.fits(*final(frames)),
            r is None ==> final(frames).allocated() == old(frames).allocated(),
            r matches Some((c, copies)) ==> {
                &&& c.wf()
                &&& c.fits(*final(frames))
                &&& c.others(*final(frames)) == old(frames).allocated()
                &&& c.layout() == self.layout()
                &&& forall|v: u64|
                    v < VPN_LIMIT ==> (#[trigger] c.translate(v) is Some <==> self.translate(
                        v,
                    ) is Some)
                &&& forall|v: u64|
                    v < VPN_LIMIT && #[trigger] c.translate(v) is Some ==> c.translate(
                        v,
                    ).unwrap().flags == self.translate(v).unwrap().flags
                &&& pairs(*self, c, copies@)
            },
    {
        let mut reserved: Vec<(u64, u64)> = Vec::new();
        let mut i: usize = 0;
        while i < self.reserved.len()
            invariant
                i <= self.reserved@.len(),
                reserved@ == self.reserved@.take(i as int),
            decreases self.reserved@.len() - i,
        {
            reserved.push(self.reserved[i]);
            i += 1;
            proof {
                assert(reserved@ =~= self.reserved@.take(i as int));
            }
        }
        proof {
            assert(self.reserved@.take(self.reserved@.len() as int) =~= self.reserved@);
        }
        let ghost fa = *frames;
        let pages = self.tables.pages();
        let mut c = match Memory::new(frames, self.brk_start) {
            Some(c) => c,
            None => {
                proof {
                    self.lemma_grow(fa, *frames);
                }
                return None;
            },
        };
        let ghost fresh = c;
        c.brk_start = self.brk_start;
        c.brk = self.brk;
        c.reserved = reserved;
        proof {
            assert forall|v: u64| #[trigger] c.translate(v) is None by {
                assert(fresh.translate(v) is None);
            }
            assert(c.others(*frames) =~= fresh.others(*frames));
        }
        let mut copies: Vec<(u64, u64)> = Vec::new();
        let mut j: usize = 0;
        while j < pages.len()
            invariant
                self.wf(),
                self.fits(fa),
                fa == *old(frames),
                c.wf(),
                c.fits(*frames),
                c.others(*frames) == fa.allocated(),
                frames.frames() == fa.frames(),
                c.layout() == self.layout(),
                j <= pages@.len(),
                forall|i: int|
                    0 <= i < pages@.len() ==> #[trigger] pages@[i].0 < VPN_LIMIT && self.translate(
                        pages@[i].0,
                    ) == Some(pages@[i].1),
                forall|v: u64|
                    v < VPN_LIMIT && #[trigger] self.translate(v) is Some ==> super::paging::listed(
                        pages@,
                        v,
                    ),
                forall|v: u64|
                    v < VPN_LIMIT && #[trigger] c.translate(v) is Some ==> self.translate(v) is Some
                        && c.translate(v).unwrap().flags == self.translate(v).unwrap().flags,
                forall|i: int| 0 <= i < j ==> c.translate(#[trigger] pages@[i].0) is Some,
                pairs(*self, c, copies@),
            decreases pages@.len() - j,
        {
            let (vpn, m) = pages[j];
            let ghost before = c;
            let ghost before_copies = copies@;
            if c.tables.lookup(vpn).is_none() {
                match c.map_page(frames, vpn, m.flags) {
                    Some(f) => {
                        copies.push((m.frame, f));
                        proof {
                            assert forall|k: int| 0 <= k < copies@.len() implies #[trigger] paired(
                                *self,
                                c,
                                copies@[k],
                            ) by {
                                if k < before_copies.len() {
                                    let v = choose|v: u64|
                                        v < VPN_LIMIT && #[trigger] self.translate(v) is Some
                                            && before.translate(v) is Some && self.translate(
                                            v,
                                        ).unwrap().frame == before_copies[k].0 && before.translate(
                                            v,
                                        ).unwrap().frame == before_copies[k].1;
                                    assert(paired(*self, before, before_copies[k]));
                                    assert(v != vpn);
                                    assert(c.translate(v) == before.translate(v));
                                } else {
                                    assert(self.translate(vpn) is Some);
                                    assert(c.translate(vpn) is Some);
                                }
                            }
                            assert forall|v: u64|
                                v < VPN_LIMIT && #[trigger] c.translate(
                                    v,
                                ) is Some implies copies@.contains(
                                (self.translate(v).unwrap().frame, c.translate(v).unwrap().frame),
                            ) by {
                                if v == vpn {
                                    assert(copies@[copies@.len() - 1] == (m.frame, f));
                                } else {
                                    let pair = (
                                        self.translate(v).unwrap().frame,
                                        c.translate(v).unwrap().frame,
                                    );
                                    assert(before.translate(v) is Some);
                                    assert(before_copies.contains(pair));
                                    let k = choose|k: int|
                                        0 <= k < before_copies.len() && before_copies[k] == pair;
                                    assert(copies@[k] == pair);
                                }
                            }
                        }
                    },
                    None => {
                        c.release(frames);
                        proof {
                            self.lemma_grow(fa, *frames);
                        }
                        return None;
                    },
                }
            }
            j += 1;
        }
        proof {
            assert forall|v: u64|
                v < VPN_LIMIT && #[trigger] self.translate(v) is Some implies c.translate(
                v,
            ) is Some by {
                let i = choose|i: int| 0 <= i < pages@.len() && #[trigger] pages@[i].0 == v;
            }
            assert forall|f: u64| #[trigger]
                fa.allocated().contains(f) implies frames.allocated().contains(f) by {
                assert(c.others(*frames).contains(f));
            }
            self.lemma_grow(fa, *frames);
        }
        Some((c, copies))
    }
}

} // verus!

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::process::{USER_CODE, USER_DATA};

    /// How many frames `frames` can still allocate; it is left as it was.
    fn free_count(frames: &mut FrameAllocator) -> usize {
        let mut taken = Vec::new();
        while let Some(f) = frames.alloc() {
            taken.push(f);
        }
        let n = taken.len();
        for f in taken {
            frames.free(f).unwrap();
        }
        n
    }

    #[test]
    fn a_copy_maps_the_same_pages_to_new_frames() {
        let mut frames = FrameAllocator::new(100, 40);
        let mut memory = Memory::new(&mut frames, 0x40_1000).unwrap();
        let code = memory.map_page(&mut frames, 0x400, USER_CODE).unwrap();
        memory.map_page(&mut frames, 0x7_ffff, USER_DATA).unwrap();
        // Two pages of heap: 0x401 and 0x402.
        assert_eq!(memory.brk(&mut frames, 0x40_3000).0, 0x40_3000);
        let before = free_count(&mut frames);
        let (copy, pairs) = memory.copy(&mut frames).unwrap();
        for vpn in [0x400, 0x401, 0x402, 0x7_ffff] {
            let a = memory.tables().lookup(vpn).unwrap();
            let c = copy.tables().lookup(vpn).unwrap();
            assert_eq!(a.flags, c.flags, "page {vpn:#x}");
            assert_ne!(a.frame, c.frame, "page {vpn:#x}");
            assert!(pairs.contains(&(a.frame, c.frame)), "page {vpn:#x}");
        }
        assert_eq!(pairs.len(), 4);
        assert_eq!(copy.tables().lookup(0x403), None);
        // The copy took a frame for each page and each of its tables.
        assert_eq!(
            before - free_count(&mut frames),
            4 + copy.tables().table_count()
        );
        // Releasing the copy gives them back, and the original keeps its
        // pages.
        copy.release(&mut frames);
        assert_eq!(free_count(&mut frames), before);
        assert_eq!(memory.tables().lookup(0x400).map(|m| m.frame), Some(code));
    }

    #[test]
    fn a_copy_without_frames_enough_takes_none() {
        // The original takes 4 tables and 3 pages, which leaves 5 frames:
        // the copy needs 7.
        let mut frames = FrameAllocator::new(100, 12);
        let mut memory = Memory::new(&mut frames, 0x40_1000).unwrap();
        for vpn in [0x400, 0x401, 0x402] {
            memory.map_page(&mut frames, vpn, USER_DATA).unwrap();
        }
        assert_eq!(free_count(&mut frames), 5);
        assert!(memory.copy(&mut frames).is_none());
        assert_eq!(free_count(&mut frames), 5);
    }

    #[test]
    fn releasing_frees_every_page_and_table() {
        let mut frames = FrameAllocator::new(100, 40);
        let before = free_count(&mut frames);
        let mut memory = Memory::new(&mut frames, 0x40_1000).unwrap();
        for vpn in [0x400, 0x7_ffff, 0xf_ffff_ffff] {
            memory.map_page(&mut frames, vpn, USER_DATA).unwrap();
        }
        memory.release(&mut frames);
        assert_eq!(free_count(&mut frames), before);
    }

    #[test]
    fn mprotect_opens_exactly_the_reserved_pages_it_covers() {
        let mut frames = FrameAllocator::new(100, 40);
        let mut memory = Memory::new(&mut frames, 0x40_1000).unwrap();
        let (address, _) = memory.mmap(&mut frames, 3, None).unwrap();
        let first = address / PAGE;
        assert!((first..first + 3).all(|v| memory.reserved(v)));
        let fresh = memory
            .mprotect(&mut frames, first, 2, Some(USER_DATA))
            .unwrap();
        assert_eq!(fresh.len(), 2);
        assert!(!memory.reserved(first) && !memory.reserved(first + 1));
        // The neighbour it did not cover stays reserved; without access, it
        // stays so, and unmapped.
        assert!(memory.reserved(first + 2));
        let fresh = memory.mprotect(&mut frames, first + 2, 1, None).unwrap();
        assert!(fresh.is_empty());
        assert!(memory.reserved(first + 2));
        assert_eq!(memory.tables().lookup(first + 2), None);
    }
}
