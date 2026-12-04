//! Processes. For now, only the first one's address space: a page of code
//! and a page of stack.

use super::{
    frames::FrameAllocator,
    paging::{Flags, MapError, Mapping, PageTables},
};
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
