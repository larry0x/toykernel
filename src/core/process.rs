//! Processes' address spaces: the built-in test program's, a page of code
//! and a page of stack; and an executable's, its segments and a stack.

#[allow(
    unused_imports,
    reason = "the specifications use them, and the normal build erases those"
)]
use super::{
    elf::{Executable, PAGE, Segment},
    frames::FrameAllocator,
    memory::Memory,
    paging::{Flags, Mapping, VPN_LIMIT},
};
use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

/// Where the built-in test program's code is: virtual address `0x40_0000`.
pub const INIT_CODE_VPN: u64 = 0x400;

/// Where its stack is: the page below virtual address `0x8000_0000`, which
/// is the stack's top.
pub const INIT_STACK_VPN: u64 = 0x7_ffff;

/// User code: readable and executable by user code.
pub const USER_CODE: Flags = Flags { writable: false, executable: true, user: true, device: false };

/// User data: readable and writable by user code, never executable.
pub const USER_DATA: Flags = Flags { writable: true, executable: false, user: true, device: false };

/// The top of an executable's stack, exclusive: the page above it stays
/// unmapped, so that running off the top faults.
pub const STACK_TOP: u64 = 0x0000_ffff_ffff_f000;

/// The stack's size, in pages: 256 KiB.
pub const STACK_PAGES: u64 = 64;

/// The lowest address of the stack.
pub const STACK_BOTTOM: u64 = STACK_TOP - STACK_PAGES * PAGE;

/// Maps the built-in test program's code page, executable by user code, and
/// its stack page, writable by user code, into the empty `memory`. Returns
/// their frames; afterwards nothing else is mapped.
pub(in crate::core) fn load_test_program(memory: &mut Memory, frames: &mut FrameAllocator) -> (r:
    Option<(u64, u64)>)
    requires
        old(memory).wf(),
        old(memory).fits(*old(frames)),
        forall|v: u64| #[trigger] old(memory).translate(v) is None,
    ensures
        final(memory).wf(),
        final(memory).fits(*final(frames)),
        final(memory).others(*final(frames)) == old(memory).others(*old(frames)),
        final(frames).frames() == old(frames).frames(),
        final(memory).brk_value() == old(memory).brk_value(),
        r matches Some((code, stack)) ==> {
            &&& final(memory).translate(INIT_CODE_VPN) == Some(
                Mapping { frame: code, flags: USER_CODE },
            )
            &&& final(memory).translate(INIT_STACK_VPN) == Some(
                Mapping { frame: stack, flags: USER_DATA },
            )
            &&& forall|vpn: u64|
                vpn < VPN_LIMIT && vpn != INIT_CODE_VPN && vpn != INIT_STACK_VPN
                    ==> #[trigger] final(memory).translate(vpn) == None::<Mapping>
        },
{
    let code = match memory.map_page(frames, INIT_CODE_VPN, USER_CODE) {
        Some(frame) => frame,
        None => return None,
    };
    let stack = match memory.map_page(frames, INIT_STACK_VPN, USER_DATA) {
        Some(frame) => frame,
        None => return None,
    };
    Some((code, stack))
}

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

/// What every fill so far keeps: its copy fits its frame and the file, and
/// its page maps its frame.
pub open spec fn fills_ok(memory: Memory, fills: Seq<PageFill>, file_len: u64) -> bool {
    forall|k: int|
        0 <= k < fills.len() ==> {
            let fill = #[trigger] fills[k];
            &&& fill.at + fill.len <= PAGE
            &&& fill.offset + fill.len <= file_len
            &&& fill.vpn < VPN_LIMIT
            &&& memory.translate(fill.vpn) matches Some(m) && m.frame == fill.frame
        }
}

/// Maps an executable's segments, each page to a new frame, and
/// [`STACK_PAGES`] pages of stack below [`STACK_TOP`], into `memory`. Returns
/// how to fill each page: no copy runs past its frame or past the file,
/// which is `file_len` bytes long.
#[allow(unused_variables, reason = "only the specification reads file_len")]
pub(in crate::core) fn load(
    memory: &mut Memory,
    frames: &mut FrameAllocator,
    exe: &Executable,
    file_len: u64,
) -> (r: Option<Vec<PageFill>>)
    requires
        old(memory).wf(),
        old(memory).fits(*old(frames)),
        forall|i: int|
            0 <= i < exe.segments@.len() ==> super::elf::segment_ok(
                #[trigger] exe.segments@[i],
                file_len as int,
            ),
    ensures
        final(memory).wf(),
        final(memory).fits(*final(frames)),
        final(memory).others(*final(frames)) == old(memory).others(*old(frames)),
        final(frames).frames() == old(frames).frames(),
        final(memory).brk_value() == old(memory).brk_value(),
        r matches Some(fills) ==> fills_ok(*final(memory), fills@, file_len),
{
    let mut fills: Vec<PageFill> = Vec::new();
    let mut i: usize = 0;
    while i < exe.segments.len()
        invariant
            memory.wf(),
            memory.fits(*frames),
            memory.others(*frames) == old(memory).others(*old(frames)),
            frames.frames() == old(frames).frames(),
            memory.brk_value() == old(memory).brk_value(),
            forall|i: int|
                0 <= i < exe.segments@.len() ==> super::elf::segment_ok(
                    #[trigger] exe.segments@[i],
                    file_len as int,
                ),
            fills_ok(*memory, fills@, file_len),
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
                memory.wf(),
                memory.fits(*frames),
                memory.others(*frames) == old(memory).others(*old(frames)),
                frames.frames() == old(frames).frames(),
                memory.brk_value() == old(memory).brk_value(),
                super::elf::segment_ok(segment, file_len as int),
                file_end == segment.vaddr + segment.filesz,
                end <= VPN_LIMIT,
                fills_ok(*memory, fills@, file_len),
            decreases end - vpn,
        {
            let ghost before = *memory;
            let frame = match memory.map_page(frames, vpn, flags) {
                Some(frame) => frame,
                None => return None,
            };
            // The page's file bytes: from the later of the segment's start
            // and the page's, to the earlier of the file bytes' end and the
            // page's.
            let page_start = vpn * PAGE;
            let low = if segment.vaddr > page_start {
                segment.vaddr
            } else {
                page_start
            };
            let high = if file_end < page_start + PAGE {
                file_end
            } else {
                page_start + PAGE
            };
            let fill = if high > low {
                PageFill {
                    vpn,
                    frame,
                    at: low - page_start,
                    offset: segment.offset + (low - segment.vaddr),
                    len: high - low,
                }
            } else {
                PageFill { vpn, frame, at: 0, offset: 0, len: 0 }
            };
            proof {
                // Earlier fills keep their pages: each was mapped, and
                // map_page maps only an unmapped page.
                assert forall|k: int| 0 <= k < fills@.len() implies (memory.translate(
                    #[trigger] fills@[k].vpn,
                ) matches Some(m) && m.frame == fills@[k].frame) by {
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
            memory.wf(),
            memory.fits(*frames),
            memory.others(*frames) == old(memory).others(*old(frames)),
            frames.frames() == old(frames).frames(),
            memory.brk_value() == old(memory).brk_value(),
            fills_ok(*memory, fills@, file_len),
        decreases STACK_TOP / PAGE - vpn,
    {
        let ghost before = *memory;
        let frame = match memory.map_page(frames, vpn, USER_DATA) {
            Some(frame) => frame,
            None => return None,
        };
        proof {
            assert forall|k: int| 0 <= k < fills@.len() implies (memory.translate(
                #[trigger] fills@[k].vpn,
            ) matches Some(m) && m.frame == fills@[k].frame) by {
                assert(before.translate(fills@[k].vpn) is Some);
                assert(fills@[k].vpn != vpn);
            }
        }
        fills.push(PageFill { vpn, frame, at: 0, offset: 0, len: 0 });
        vpn += 1;
    }
    Some(fills)
}

} // verus!

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::frames::FrameAllocator;

    #[test]
    fn maps_the_code_and_the_stack_and_nothing_else() {
        let mut frames = FrameAllocator::new(100, 10);
        let mut memory = Memory::new(&mut frames, 0x40_1000).unwrap();
        let (code, stack) = load_test_program(&mut memory, &mut frames).unwrap();
        let tables = memory.tables();
        assert_eq!(
            tables.lookup(INIT_CODE_VPN),
            Some(Mapping {
                frame: code,
                flags: USER_CODE
            })
        );
        assert_eq!(
            tables.lookup(INIT_STACK_VPN),
            Some(Mapping {
                frame: stack,
                flags: USER_DATA
            })
        );
        assert_ne!(code, stack);
        for vpn in [0, INIT_CODE_VPN + 1, INIT_STACK_VPN + 1, INIT_STACK_VPN - 1] {
            assert_eq!(tables.lookup(vpn), None, "page {vpn:#x}");
        }
    }
}
