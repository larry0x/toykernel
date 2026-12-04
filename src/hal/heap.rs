//! The kernel heap, through which `alloc`'s collections allocate.

use linked_list_allocator::LockedHeap;

/// The heap's size. It holds the core's frame bitmap and page tables, among
/// others: about 2 MiB for 256 MiB of RAM.
const HEAP_SIZE: usize = 8 << 20;

/// The heap's memory, in the BSS section, so inside the kernel image, whose
/// frames the frame allocator never hands out.
static mut HEAP: [u8; HEAP_SIZE] = [0; HEAP_SIZE];

#[global_allocator]
static ALLOCATOR: LockedHeap = LockedHeap::empty();

/// Hands the heap's memory to the allocator. Call it once, before anything
/// allocates.
pub fn init() {
    // SAFETY: HEAP is used through the allocator only, and this runs once,
    // before any allocation.
    unsafe {
        ALLOCATOR
            .lock()
            .init((&raw mut HEAP).cast::<u8>(), HEAP_SIZE)
    };
}
