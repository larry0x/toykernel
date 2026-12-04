//! Processes' address spaces: the built-in test program's, a page of code
//! and a page of stack; and an executable's, its segments and a stack.

use super::{
    elf::{Executable, PAGE, Segment},
    frames::FrameAllocator,
    paging::{Flags, MapError, Mapping, PageTables},
};
use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

/// Where the first process's code is: virtual address `0x40_0000`.
pub const INIT_CODE_VPN: u64 = 0x400;

/// Where its stack is: the page below virtual address `0x8000_0000`, which
/// is the stack's top.
pub const INIT_STACK_VPN: u64 = 0x7_ffff;

/// User code: readable and executable by user code.
pub const USER_CODE: Flags = Flags { writable: false, executable: true, user: true, device: false };

/// User data: readable and writable by user code, never executable.
pub const USER_DATA: Flags = Flags { writable: true, executable: false, user: true, device: false };

/// The first process's page tables, with frames from `frames`: the page at
/// [`INIT_CODE_VPN`] mapped to frame `code` as user code, the page at
/// [`INIT_STACK_VPN`] to frame `stack` as user data, and nothing else.
pub fn init_tables(frames: &mut FrameAllocator, code: u64, stack: u64) -> (r: Result<PageTables, MapError>)
    requires
        old(frames).wf(),
        forall|f: u64| old(frames).frames().contains(f) ==> f < super::paging::FRAME_LIMIT,
        code < super::paging::FRAME_LIMIT,
        stack < super::paging::FRAME_LIMIT,
    ensures
        final(frames).wf(),
        final(frames).frames() == old(frames).frames(),
        r matches Ok(tables) ==> {
            &&& tables.wf()
            &&& tables.translate(INIT_CODE_VPN) == Some(Mapping { frame: code, flags: USER_CODE })
            &&& tables.translate(INIT_STACK_VPN) == Some(Mapping { frame: stack, flags: USER_DATA })
            &&& forall|vpn: u64|
                vpn < super::paging::VPN_LIMIT && vpn != INIT_CODE_VPN && vpn != INIT_STACK_VPN ==> #[trigger] tables.translate(vpn)
                    == None::<Mapping>
        },
{
    let root = match frames.alloc() {
        Some(root) => root,
        None => return Err(MapError::OutOfFrames),
    };
    let mut tables = PageTables::new(root);
    if let Err(error) = tables.map(frames, INIT_CODE_VPN, Mapping { frame: code, flags: USER_CODE }) {
        tables.release(frames);
        return Err(error);
    }
    if let Err(error) = tables.map(frames, INIT_STACK_VPN, Mapping { frame: stack, flags: USER_DATA }) {
        tables.release(frames);
        return Err(error);
    }
    Ok(tables)
}


/// The top of an executable's stack, exclusive: the page above it stays
/// unmapped, so that running off the top faults.
pub const STACK_TOP: u64 = 0x0000_ffff_ffff_f000;

/// The stack's size, in pages: 256 KiB.
pub const STACK_PAGES: u64 = 64;

/// The lowest address of the stack.
pub const STACK_BOTTOM: u64 = STACK_TOP - STACK_PAGES * PAGE;

/// How to fill a page of a new address space: zero frame `frame`, which page
/// `vpn` maps to, then copy the `len` bytes of the executable file from
/// `offset` into it, from byte `at`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageFill {
    pub vpn: u64,
    pub frame: u64,
    pub at: u64,
    pub offset: u64,
    pub len: u64,
}

/// The flags of a segment's pages: user pages, writable and executable as
/// the segment says.
pub open spec fn segment_flags(s: Segment) -> Flags {
    Flags { writable: s.writable, executable: s.executable, user: true, device: false }
}

fn segment_flags_of(s: &Segment) -> (r: Flags)
    ensures
        r == segment_flags(*s),
{
    Flags { writable: s.writable, executable: s.executable, user: true, device: false }
}

/// Builds an executable's address space, with frames from `frames`: each
/// page of each segment, and [`STACK_PAGES`] pages of stack below
/// [`STACK_TOP`], each mapped to a new frame. Returns the tables and how to
/// fill each page: no copy runs past its frame or past the file, which is
/// `file_len` bytes long.
#[allow(clippy::manual_div_ceil, reason = "Verus has no specification for div_ceil")]
#[allow(unused_variables, reason = "only the specification reads file_len")]
pub fn load(frames: &mut FrameAllocator, exe: &Executable, file_len: u64) -> (r: Result<(PageTables, Vec<PageFill>), MapError>)
    requires
        old(frames).wf(),
        forall|f: u64| old(frames).frames().contains(f) ==> f < super::paging::FRAME_LIMIT,
        forall|i: int| 0 <= i < exe.segments@.len() ==> super::elf::segment_ok(#[trigger] exe.segments@[i], file_len as int),
    ensures
        final(frames).wf(),
        final(frames).frames() == old(frames).frames(),
        r matches Ok((tables, fills)) ==> {
            &&& tables.wf()
            &&& forall|k: int| 0 <= k < fills@.len() ==> {
                let fill = #[trigger] fills@[k];
                &&& fill.at + fill.len <= PAGE
                &&& fill.offset + fill.len <= file_len
                &&& tables.translate(fill.vpn) matches Some(m) && m.frame == fill.frame
                &&& fill.vpn < super::paging::VPN_LIMIT
            }
        },
{
    let root = match frames.alloc() {
        Some(root) => root,
        None => return Err(MapError::OutOfFrames),
    };
    let mut tables = PageTables::new(root);
    let mut fills: Vec<PageFill> = Vec::new();
    let mut i: usize = 0;
    while i < exe.segments.len()
        invariant
            tables.wf(),
            frames.wf(),
            frames.frames() == old(frames).frames(),
            forall|f: u64| frames.frames().contains(f) ==> f < super::paging::FRAME_LIMIT,
            forall|i: int| 0 <= i < exe.segments@.len() ==> super::elf::segment_ok(#[trigger] exe.segments@[i], file_len as int),
            forall|k: int| 0 <= k < fills@.len() ==> {
                let fill = #[trigger] fills@[k];
                &&& fill.at + fill.len <= PAGE
                &&& fill.offset + fill.len <= file_len
                &&& tables.translate(fill.vpn) matches Some(m) && m.frame == fill.frame
                &&& fill.vpn < super::paging::VPN_LIMIT
            },
        decreases exe.segments@.len() - i,
    {
        let segment = exe.segments[i];
        assert(super::elf::segment_ok(segment, file_len as int));
        let flags = segment_flags_of(&segment);
        let first = segment.vaddr / PAGE;
        let end = (segment.vaddr + segment.memsz + (PAGE - 1)) / PAGE;
        let file_end = segment.vaddr + segment.filesz;
        let mut vpn = first;
        while vpn < end
            invariant
                tables.wf(),
                frames.wf(),
                frames.frames() == old(frames).frames(),
                forall|f: u64| frames.frames().contains(f) ==> f < super::paging::FRAME_LIMIT,
                super::elf::segment_ok(segment, file_len as int),
                file_end == segment.vaddr + segment.filesz,
                end <= 0x10_0000_0000,
                forall|k: int| 0 <= k < fills@.len() ==> {
                    let fill = #[trigger] fills@[k];
                    &&& fill.at + fill.len <= PAGE
                    &&& fill.offset + fill.len <= file_len
                    &&& tables.translate(fill.vpn) matches Some(m) && m.frame == fill.frame
                    &&& fill.vpn < super::paging::VPN_LIMIT
                },
            decreases end - vpn,
        {
            let frame = match frames.alloc() {
                Some(frame) => frame,
                None => {
                    tables.release(frames);
                    return Err(MapError::OutOfFrames);
                },
            };
            let ghost before = tables;
            if let Err(error) = tables.map(frames, vpn, Mapping { frame, flags }) {
                tables.release(frames);
                return Err(error);
            }
            // The page's file bytes: from the later of the segment's start
            // and the page's, to the earlier of the file bytes' end and the
            // page's.
            let page_start = vpn * PAGE;
            let low = if segment.vaddr > page_start { segment.vaddr } else { page_start };
            let high = if file_end < page_start + PAGE { file_end } else { page_start + PAGE };
            let fill = if high > low {
                PageFill { vpn, frame, at: low - page_start, offset: segment.offset + (low - segment.vaddr), len: high - low }
            } else {
                PageFill { vpn, frame, at: 0, offset: 0, len: 0 }
            };
            proof {
                // Earlier fills keep their pages: each was mapped, and map
                // succeeds only on an unmapped page.
                assert forall|k: int| 0 <= k < fills@.len() implies (tables.translate(#[trigger] fills@[k].vpn)
                    matches Some(m) && m.frame == fills@[k].frame) by {
                    assert(before.translate(fills@[k].vpn) is Some);
                    assert(fills@[k].vpn != vpn);
                }
            }
            fills.push(fill);
            vpn += 1;
        }
        i += 1;
    }

    // The stack.
    let mut vpn = STACK_BOTTOM / PAGE;
    while vpn < STACK_TOP / PAGE
        invariant
            tables.wf(),
            frames.wf(),
            frames.frames() == old(frames).frames(),
            forall|f: u64| frames.frames().contains(f) ==> f < super::paging::FRAME_LIMIT,
            forall|k: int| 0 <= k < fills@.len() ==> {
                let fill = #[trigger] fills@[k];
                &&& fill.at + fill.len <= PAGE
                &&& fill.offset + fill.len <= file_len
                &&& tables.translate(fill.vpn) matches Some(m) && m.frame == fill.frame
                &&& fill.vpn < super::paging::VPN_LIMIT
            },
        decreases STACK_TOP / PAGE - vpn,
    {
        let frame = match frames.alloc() {
            Some(frame) => frame,
            None => {
                tables.release(frames);
                return Err(MapError::OutOfFrames);
            },
        };
        let ghost before = tables;
        if let Err(error) = tables.map(frames, vpn, Mapping { frame, flags: USER_DATA }) {
            tables.release(frames);
            return Err(error);
        }
        proof {
            assert forall|k: int| 0 <= k < fills@.len() implies (tables.translate(#[trigger] fills@[k].vpn)
                matches Some(m) && m.frame == fills@[k].frame) by {
                assert(before.translate(fills@[k].vpn) is Some);
                assert(fills@[k].vpn != vpn);
            }
        }
        fills.push(PageFill { vpn, frame, at: 0, offset: 0, len: 0 });
        vpn += 1;
    }
    Ok((tables, fills))
}

} // verus!

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_the_code_and_the_stack_and_nothing_else() {
        let mut frames = FrameAllocator::new(100, 10);
        let tables = init_tables(&mut frames, 7, 8).unwrap();
        assert_eq!(
            tables.lookup(INIT_CODE_VPN),
            Some(Mapping {
                frame: 7,
                flags: USER_CODE
            })
        );
        assert_eq!(
            tables.lookup(INIT_STACK_VPN),
            Some(Mapping {
                frame: 8,
                flags: USER_DATA
            })
        );
        for vpn in [0, INIT_CODE_VPN + 1, INIT_STACK_VPN + 1, INIT_STACK_VPN - 1] {
            assert_eq!(tables.lookup(vpn), None, "page {vpn:#x}");
        }
    }
}
