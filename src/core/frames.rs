//! The frame allocator: which physical frames, the 4 KiB units of RAM, are in
//! use.

use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

/// Tracks which frames of a contiguous range are allocated. A frame is
/// named by its number: its physical address divided by 4,096.
pub struct FrameAllocator {
    /// The number of the range's first frame.
    first: u64,
    /// Whether each frame of the range, in order, is allocated.
    used: Vec<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FreeError {
    /// The frame is outside the range, or not allocated.
    NotAllocated,
}

impl FrameAllocator {
    /// Whether frame `f` is in the range.
    pub closed spec fn in_range(&self, f: u64) -> bool {
        self.first <= f && f - self.first < self.used@.len()
    }

    /// Whether frame `f` is in the range and allocated.
    spec fn is_used(&self, f: u64) -> bool {
        self.in_range(f) && self.used@[(f - self.first) as int]
    }

    /// The frames of the range.
    pub closed spec fn frames(&self) -> ISet<u64> {
        ISet::new(|f: u64| self.in_range(f))
    }

    /// The allocated frames.
    pub closed spec fn allocated(&self) -> ISet<u64> {
        ISet::new(|f: u64| self.is_used(f))
    }

    /// The unallocated frames.
    pub closed spec fn unallocated(&self) -> ISet<u64> {
        ISet::new(|f: u64| self.in_range(f) && !self.is_used(f))
    }

    /// The range's frame numbers do not overflow.
    pub closed spec fn wf(&self) -> bool {
        self.first + self.used@.len() <= u64::MAX + 1
    }

    /// The allocated and the unallocated frames partition the range.
    pub proof fn lemma_partition(&self)
        ensures
            self.allocated().disjoint(self.unallocated()),
            self.allocated() + self.unallocated() == self.frames(),
    {
        assert(self.allocated() + self.unallocated() =~= self.frames());
    }

    /// An allocator for the `count` frames from frame `first`, all
    /// unallocated.
    pub(in crate::core) fn new(first: u64, count: usize) -> (r: Self)
        requires
            first + count <= u64::MAX + 1,
        ensures
            r.wf(),
            r.allocated() == ISet::<u64>::empty(),
            forall|f: u64| r.frames().contains(f) <==> first <= f < first + count,
    {
        let mut used: Vec<bool> = Vec::new();
        while used.len() < count
            invariant
                used@.len() <= count,
                forall|i: int| 0 <= i < used@.len() ==> !used@[i],
            decreases count - used@.len(),
        {
            used.push(false);
        }
        let r = FrameAllocator { first, used };
        assert(r.allocated() =~= ISet::<u64>::empty());
        r
    }

    /// An allocator for the `count` frames from frame `first`, all
    /// unallocated; `None` if their numbers would wrap around.
    pub fn checked(first: u64, count: usize) -> (r: Option<Self>)
        ensures
            r matches Some(a) ==> {
                &&& a.wf()
                &&& a.allocated() == ISet::<u64>::empty()
                &&& forall|f: u64| a.frames().contains(f) <==> first <= f < first + count
            },
    {
        if count as u64 > u64::MAX - first {
            return None;
        }
        Some(FrameAllocator::new(first, count))
    }

    /// Whether every frame of the range is below `limit`.
    pub(in crate::core) fn below(&self, limit: u64) -> (r: bool)
        requires
            self.wf(),
        ensures
            r == forall|f: u64| self.frames().contains(f) ==> f < limit,
    {
        let r = self.used.len() == 0 || (self.first <= limit && self.used.len() as u64 <= limit
            - self.first);
        proof {
            if !r {
                if self.first > limit {
                    // The range's first frame is not below the limit.
                    assert(self.frames().contains(self.first));
                } else {
                    // Nor its last.
                    let last = (self.first + self.used@.len() - 1) as u64;
                    assert(self.frames().contains(last));
                }
            }
        }
        r
    }

    /// Marks frame `f` allocated, whether it was or not: for the frames the
    /// kernel already uses when it starts, such as its own image. A frame
    /// outside the range is ignored.
    pub fn reserve(&mut self, f: u64)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).frames() == old(self).frames(),
            final(self).allocated() == if old(self).frames().contains(f) {
                old(self).allocated().insert(f)
            } else {
                old(self).allocated()
            },
    {
        if self.first <= f && f - self.first < self.used.len() as u64 {
            let i = (f - self.first) as usize;
            self.used.set(i, true);
            assert(self.allocated() =~= old(self).allocated().insert(f));
        } else {
            assert(self.allocated() =~= old(self).allocated());
        }
        assert(self.frames() =~= old(self).frames());
    }

    /// Allocates an unallocated frame, and returns its number; or returns
    /// `None` if every frame is allocated. It never returns a frame that is
    /// already allocated.
    pub(in crate::core) fn alloc(&mut self) -> (r: Option<u64>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).frames() == old(self).frames(),
            match r {
                Some(f) => old(self).frames().contains(f) && old(self).unallocated().contains(f)
                    && !old(self).allocated().contains(f) && final(self).allocated() == old(
                    self,
                ).allocated().insert(f),
                None => final(self).allocated() == old(self).allocated() && old(self).unallocated()
                    == ISet::<u64>::empty(),
            },
    {
        let mut i: usize = 0;
        while i < self.used.len()
            invariant
                self.wf(),
                self.first == old(self).first,
                self.used@ == old(self).used@,
                i <= self.used@.len(),
                forall|j: int| 0 <= j < i ==> self.used@[j],
            decreases self.used@.len() - i,
        {
            if !self.used[i] {
                let f = self.first + i as u64;
                self.used.set(i, true);
                assert(self.allocated() =~= old(self).allocated().insert(f));
                assert(self.frames() =~= old(self).frames());
                return Some(f);
            }
            i += 1;
        }
        assert(old(self).unallocated() =~= ISet::<u64>::empty());
        None
    }

    /// Frees the allocated frame `f`; or, if `f` is not allocated, changes
    /// nothing and returns an error.
    pub(in crate::core) fn free(&mut self, f: u64) -> (r: Result<(), FreeError>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).frames() == old(self).frames(),
            match r {
                Ok(()) => old(self).allocated().contains(f) && final(self).allocated() == old(
                    self,
                ).allocated().remove(f),
                Err(_) => final(self).allocated() == old(self).allocated() && !old(
                    self,
                ).allocated().contains(f),
            },
    {
        if self.first <= f && f - self.first < self.used.len() as u64 {
            let i = (f - self.first) as usize;
            if self.used[i] {
                self.used.set(i, false);
                assert(self.allocated() =~= old(self).allocated().remove(f));
                assert(self.frames() =~= old(self).frames());
                return Ok(());
            }
        }
        Err(FreeError::NotAllocated)
    }
}

} // verus!

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocates_each_frame_once() {
        let mut frames = FrameAllocator::new(100, 3);
        frames.reserve(101);
        let mut got = [frames.alloc(), frames.alloc(), frames.alloc()];
        got.sort();
        assert_eq!(got, [None, Some(100), Some(102)]);
    }

    #[test]
    fn frees_only_allocated_frames() {
        let mut frames = FrameAllocator::new(100, 2);
        assert_eq!(frames.free(100), Err(FreeError::NotAllocated));
        assert_eq!(frames.alloc(), Some(100));
        assert_eq!(frames.free(100), Ok(()));
        assert_eq!(frames.free(100), Err(FreeError::NotAllocated));
        assert_eq!(frames.free(200), Err(FreeError::NotAllocated));
        assert_eq!(frames.alloc(), Some(100));
    }

    #[test]
    fn refuses_frame_numbers_that_wrap_and_checks_a_limit() {
        assert!(FrameAllocator::checked(u64::MAX - 1, 2).is_none());
        let frames = FrameAllocator::checked(100, 3).unwrap();
        assert!(frames.below(103) && !frames.below(102));
        // An empty range has no frame at or past any limit.
        assert!(FrameAllocator::checked(500, 0).unwrap().below(0));
    }
}
