//! A process's memory: its page tables, the frames they take, its program
//! break (the end of the heap that `brk` moves), and where `mmap` puts the
//! next mapping.

use super::{
    elf::PAGE,
    frames::FrameAllocator,
    paging::{Flags, Mapping, PageTables},
    process::STACK_BOTTOM,
};
use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

/// Where `mmap` places mappings: upward from 64 GiB, which leaves the heap
/// below it room to grow, up to the page below the stack.
pub const MMAP_BASE: u64 = 0x10_0000_0000;
pub const MMAP_LIMIT: u64 = STACK_BOTTOM - PAGE;

/// The memory of the running process.
pub struct Memory {
    pub tables: PageTables,
    pub frames: FrameAllocator,
    /// Where the heap starts, at the end of the executable's last segment,
    /// on a page boundary; and the program break, which `brk` sets.
    brk_start: u64,
    brk: u64,
    /// Where the next mapping goes.
    mmap_next: u64,
}

/// Whether the `count` pages from `first` lie inside the address space.
pub open spec fn pages_ok(first: u64, count: u64) -> bool {
    first as int + count as int <= super::paging::VPN_LIMIT as int
}

impl Memory {
    pub closed spec fn wf(&self) -> bool {
        &&& self.tables.wf()
        &&& self.frames.wf()
        &&& forall|f: u64| self.frames.frames().contains(f) ==> f < super::paging::FRAME_LIMIT
        &&& self.brk_start % PAGE == 0
        &&& self.brk_start <= self.brk <= MMAP_BASE
        &&& self.mmap_next % PAGE == 0
        &&& MMAP_BASE <= self.mmap_next <= MMAP_LIMIT
    }

    /// What virtual page `vpn` translates to.
    pub closed spec fn translate(&self, vpn: u64) -> Option<Mapping> {
        self.tables.translate(vpn)
    }

    /// The program break.
    pub closed spec fn brk_value(&self) -> u64 {
        self.brk
    }

    /// The page tables, for the HAL to write.
    pub fn tables(&self) -> &PageTables {
        &self.tables
    }

    /// The memory of a process whose tables are `tables`, whose heap starts
    /// at `brk_start`.
    #[allow(clippy::manual_is_multiple_of, reason = "Verus has no specification for is_multiple_of")]
    pub fn new(tables: PageTables, frames: FrameAllocator, brk_start: u64) -> (r: Option<Self>)
        requires
            tables.wf(),
            frames.wf(),
            forall|f: u64| frames.frames().contains(f) ==> f < super::paging::FRAME_LIMIT,
        ensures
            r matches Some(m) ==> m.wf() && m.brk_value() == brk_start,
    {
        if brk_start % PAGE != 0 || brk_start > MMAP_BASE {
            return None;
        }
        Some(Memory { tables, frames, brk_start, brk: brk_start, mmap_next: MMAP_BASE })
    }

    /// Maps the `count` pages from `first`, which must be unmapped, to new
    /// frames, with `flags`, and returns the frames, in order. On failure,
    /// maps nothing.
    fn map_range(&mut self, first: u64, count: u64, flags: Flags) -> (r: Option<Vec<u64>>)
        requires
            old(self).wf(),
            pages_ok(first, count),
        ensures
            final(self).wf(),
            final(self).brk == old(self).brk,
            final(self).brk_start == old(self).brk_start,
            final(self).mmap_next == old(self).mmap_next,
            match r {
                Some(frames) => {
                    &&& frames@.len() == count
                    &&& forall|v: u64|
                        first <= v < first + count ==> old(self).tables.translate(v) is None && #[trigger] final(self).tables.translate(v) == Some(Mapping { frame: frames@[v - first], flags })
                    &&& forall|v: u64|
                        v < super::paging::VPN_LIMIT && !(first <= v < first + count) ==> #[trigger] final(self).tables.translate(v) == old(self).tables.translate(v)
                },
                None => forall|v: u64| v < super::paging::VPN_LIMIT ==> #[trigger] final(self).tables.translate(v)
                    == old(self).tables.translate(v),
            },
    {
        let ghost a = *self;
        let mut taken: Vec<u64> = Vec::new();
        let mut i: u64 = 0;
        while i < count
            invariant
                self.wf(),
                pages_ok(first, count),
                i <= count,
                taken@.len() == i,
                a == *old(self),
                self.brk == a.brk,
                self.brk_start == a.brk_start,
                self.mmap_next == a.mmap_next,
                forall|v: u64|
                    first <= v < first + i ==> a.tables.translate(v) is None && #[trigger] self.tables.translate(v)
                        == Some(Mapping { frame: taken@[v - first], flags }),
                forall|v: u64|
                    v < super::paging::VPN_LIMIT && !(first <= v < first + i) ==> #[trigger] self.tables.translate(v)
                        == a.tables.translate(v),
            decreases count - i,
        {
            let vpn = first + i;
            let frame = match self.frames.alloc() {
                Some(frame) => frame,
                None => {
                    self.unmap_taken(first, &taken, flags);
                    return None;
                },
            };
            let ghost before = *self;
            if self.tables.map(&mut self.frames, vpn, Mapping { frame, flags }).is_err() {
                // The frame came from `frames` a moment ago; give it back.
                let _ = self.frames.free(frame);
                self.unmap_taken(first, &taken, flags);
                return None;
            }
            proof {
                assert forall|v: u64| first <= v < first + i + 1 implies a.tables.translate(v) is None
                    && #[trigger] self.tables.translate(v) == Some(Mapping { frame: taken@.push(frame)[v - first], flags }) by {
                    if v < vpn {
                        assert(before.tables.translate(v) is Some);
                    }
                }
            }
            taken.push(frame);
            i += 1;
        }
        Some(taken)
    }

    /// Unmaps the pages `map_range` mapped from `first`, one per frame in
    /// `taken`, and frees those frames: undoes a `map_range` cut short.
    #[allow(unused_variables, reason = "only the specification reads flags")]
    fn unmap_taken(&mut self, first: u64, taken: &[u64], flags: Flags)
        requires
            old(self).wf(),
            pages_ok(first, taken@.len() as u64),
            forall|v: u64|
                first <= v < first + taken@.len() ==> #[trigger] old(self).tables.translate(v) == Some(
                    Mapping { frame: taken@[v - first], flags },
                ),
        ensures
            final(self).wf(),
            final(self).brk == old(self).brk,
            final(self).brk_start == old(self).brk_start,
            final(self).mmap_next == old(self).mmap_next,
            forall|v: u64|
                first <= v < first + taken@.len() ==> #[trigger] final(self).tables.translate(v) is None,
            forall|v: u64|
                v < super::paging::VPN_LIMIT && !(first <= v < first + taken@.len()) ==> #[trigger] final(self).tables.translate(v) == old(self).tables.translate(v),
    {
        let ghost a = *self;
        let mut i: usize = 0;
        while i < taken.len()
            invariant
                self.wf(),
                pages_ok(first, taken@.len() as u64),
                i <= taken@.len(),
                a == *old(self),
                self.brk == a.brk,
                self.brk_start == a.brk_start,
                self.mmap_next == a.mmap_next,
                forall|v: u64| first <= v < first + i ==> #[trigger] self.tables.translate(v) is None,
                forall|v: u64|
                    v < super::paging::VPN_LIMIT && !(first <= v < first + i) ==> #[trigger] self.tables.translate(v)
                        == a.tables.translate(v),
            decreases taken@.len() - i,
        {
            let vpn = first + i as u64;
            if let Some(m) = self.tables.unmap(vpn) {
                let _ = self.frames.free(m.frame);
            }
            i += 1;
        }
    }

    /// Unmaps the `count` pages from `first`, freeing the frames of those
    /// that were mapped. Afterwards none of them translates to anything, and
    /// no other page's translation changes.
    fn unmap_range(&mut self, first: u64, count: u64)
        requires
            old(self).wf(),
            pages_ok(first, count),
        ensures
            final(self).wf(),
            final(self).brk == old(self).brk,
            final(self).brk_start == old(self).brk_start,
            final(self).mmap_next == old(self).mmap_next,
            forall|v: u64| first <= v < first + count ==> #[trigger] final(self).tables.translate(v) is None,
            forall|v: u64|
                v < super::paging::VPN_LIMIT && !(first <= v < first + count) ==> #[trigger] final(self).tables.translate(v) == old(self).tables.translate(v),
    {
        let ghost a = *self;
        let mut i: u64 = 0;
        while i < count
            invariant
                self.wf(),
                pages_ok(first, count),
                i <= count,
                a == *old(self),
                self.brk == a.brk,
                self.brk_start == a.brk_start,
                self.mmap_next == a.mmap_next,
                forall|v: u64| first <= v < first + i ==> #[trigger] self.tables.translate(v) is None,
                forall|v: u64|
                    v < super::paging::VPN_LIMIT && !(first <= v < first + i) ==> #[trigger] self.tables.translate(v)
                        == a.tables.translate(v),
            decreases count - i,
        {
            if let Some(m) = self.tables.unmap(first + i) {
                let _ = self.frames.free(m.frame);
            }
            i += 1;
        }
    }

    /// `munmap`: unmaps the `count` pages from `first`, freeing the frames of
    /// those that were mapped. Afterwards none of them translates to
    /// anything, and no other page's translation changes.
    pub fn munmap(&mut self, first: u64, count: u64)
        requires
            old(self).wf(),
            pages_ok(first, count),
        ensures
            final(self).wf(),
            final(self).brk_value() == old(self).brk_value(),
            forall|v: u64| first <= v < first + count ==> #[trigger] final(self).translate(v) is None,
            forall|v: u64|
                v < super::paging::VPN_LIMIT && !(first <= v < first + count) ==> #[trigger] final(self).translate(v)
                    == old(self).translate(v),
    {
        self.unmap_range(first, count);
    }

    /// `brk`: moves the program break to `addr`, mapping or unmapping the
    /// pages between, and returns the new break; or, if `addr` is below the
    /// heap's start, past the room for it, or no frame is left, changes
    /// nothing and returns the old break, as Linux does. Returns the frames
    /// it mapped, which the HAL must zero before user code runs.
    #[allow(clippy::manual_div_ceil, reason = "Verus has no specification for div_ceil")]
    pub fn brk(&mut self, addr: u64) -> (r: (u64, Vec<u64>))
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            r.0 == final(self).brk_value(),
            r.0 == addr || final(self).brk_value() == old(self).brk_value(),
            // A page it changes is unmapped now, or was unmapped and now maps
            // a frame that is to be zeroed.
            forall|v: u64|
                v < super::paging::VPN_LIMIT && old(self).translate(v) != #[trigger] final(self).translate(v)
                    ==> final(self).translate(v) is None || (old(self).translate(v) is None
                    && (final(self).translate(v) matches Some(m) && r.1@.contains(m.frame))),
    {
        if addr < self.brk_start || addr > MMAP_BASE {
            return (self.brk, Vec::new());
        }
        let old_end = (self.brk + (PAGE - 1)) / PAGE;
        let new_end = (addr + (PAGE - 1)) / PAGE;
        if new_end > old_end {
            let flags = Flags { writable: true, executable: false, user: true, device: false };
            match self.map_range(old_end, new_end - old_end, flags) {
                Some(frames) => {
                    self.brk = addr;
                    proof {
                        assert forall|v: u64|
                            v < super::paging::VPN_LIMIT && old(self).tables.translate(v) != #[trigger] self.tables.translate(v)
                                implies self.tables.translate(v) is None || (old(self).tables.translate(v) is None
                            && (self.tables.translate(v) matches Some(m) && frames@.contains(m.frame))) by {
                            if old_end <= v < new_end {
                                assert(frames@[v - old_end] == frames@[(v - old_end) as int]);
                            }
                        }
                    }
                    (addr, frames)
                },
                None => (self.brk, Vec::new()),
            }
        } else {
            if new_end < old_end {
                self.unmap_range(new_end, old_end - new_end);
            }
            self.brk = addr;
            (addr, Vec::new())
        }
    }

    /// Anonymous `mmap` of `pages` pages: maps them, at an address no
    /// mapping uses, to new frames with `flags`, or, for `None` (no access),
    /// only reserves their addresses. Returns the address and the frames to
    /// zero; or `None` if no room or frame is left, changing nothing.
    #[allow(clippy::question_mark, reason = "Verus has no specification for ? on Option")]
    pub fn mmap(&mut self, pages: u64, flags: Option<Flags>) -> (r: Option<(u64, Vec<u64>)>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).brk_value() == old(self).brk_value(),
            match r {
                Some((address, zero)) => {
                    &&& address % PAGE == 0
                    &&& address as int + pages * PAGE <= super::kernel::USER_LIMIT
                    // Disjoint from every existing mapping.
                    &&& forall|v: u64|
                        address / PAGE <= v < address / PAGE + pages ==> #[trigger] old(self).translate(v) is None
                    &&& forall|v: u64|
                        v < super::paging::VPN_LIMIT && old(self).translate(v) != #[trigger] final(self).translate(v)
                            ==> (final(self).translate(v) matches Some(m) && zero@.contains(m.frame))
                },
                None => forall|v: u64| v < super::paging::VPN_LIMIT ==> #[trigger] final(self).translate(v)
                    == old(self).translate(v),
            },
    {
        if pages == 0 || pages > (MMAP_LIMIT - self.mmap_next) / PAGE {
            return None;
        }
        let address = self.mmap_next;
        let first = address / PAGE;
        // Pages at or above mmap_next were never mapped: mappings go only
        // below it, and it only grows.
        let unused = self.unused_from(first, pages);
        if !unused {
            return None;
        }
        let zero = match flags {
            Some(flags) => match self.map_range(first, pages, flags) {
                Some(frames) => {
                    proof {
                        assert forall|v: u64|
                            v < super::paging::VPN_LIMIT && old(self).tables.translate(v) != #[trigger] self.tables.translate(v)
                                implies (self.tables.translate(v) matches Some(m) && frames@.contains(m.frame)) by {
                            assert(frames@[v - first] == frames@[(v - first) as int]);
                        }
                    }
                    frames
                },
                None => return None,
            },
            None => Vec::new(),
        };
        self.mmap_next = address + pages * PAGE;
        Some((address, zero))
    }

    /// Whether the `count` pages from `first` all translate to nothing.
    fn unused_from(&self, first: u64, count: u64) -> (r: bool)
        requires
            self.wf(),
            pages_ok(first, count),
        ensures
            r ==> forall|v: u64| first <= v < first + count ==> #[trigger] self.tables.translate(v) is None,
    {
        let mut i: u64 = 0;
        while i < count
            invariant
                self.wf(),
                pages_ok(first, count),
                i <= count,
                forall|v: u64| first <= v < first + i ==> #[trigger] self.tables.translate(v) is None,
            decreases count - i,
        {
            if self.tables.lookup(first + i).is_some() {
                return false;
            }
            i += 1;
        }
        true
    }
}

} // verus!
