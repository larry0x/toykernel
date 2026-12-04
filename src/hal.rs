//! The HAL (hardware abstraction layer): boot code, devices, and every other
//! piece of code that touches the hardware. All `unsafe` code and all assembly
//! live here.

mod arch;
mod heap;
mod uart;

use crate::core::{
    addr::PAGE_SIZE,
    dtb,
    frames::FrameAllocator,
    paging::{self, ENTRIES, KernelLayout, PageTables},
};
use alloc::{collections::BTreeMap, vec::Vec};
use arch::KERNEL_OFFSET;
use core::{fmt::Write, panic::PanicInfo, ptr, slice, str};

/// Prints to the serial terminal, like `println!`.
macro_rules! println {
    ($($arg:tt)*) => {
        writeln!(uart::Uart, $($arg)*).ok()
    };
}

/// Where QEMU's `virt` machine puts the device tree for an ELF kernel: the
/// start of RAM. The kernel is loaded 2 MiB after, which bounds its size.
const DTB_PHYS: u64 = 0x4000_0000;
const DTB_MAX_SIZE: usize = 0x20_0000;

// The kernel image's bounds and sections, from kernel.ld; only their
// addresses matter.
unsafe extern "C" {
    static __kernel_start: u8;
    static __rodata_start: u8;
    static __data_start: u8;
    static __kernel_end: u8;
}

/// The first Rust code to run. The boot code calls it in the upper half, with
/// the boot page tables, a stack, and the BSS section zeroed.
#[unsafe(no_mangle)]
extern "C" fn kmain() -> ! {
    println!("toykernel: booted");

    let dtb = device_tree();
    let tree = dtb::parse(dtb).unwrap_or_else(|error| panic!("device tree: {error:?}"));
    println!("toykernel: memory: {} MiB", tree.memory_size >> 20);
    if let Some((start, len)) = tree.bootargs {
        let bootargs = str::from_utf8(&dtb[start..start + len]).unwrap_or("<not UTF-8>");
        println!("toykernel: command line: {bootargs}");
    }

    heap::init();
    check_heap();
    println!("toykernel: heap ok");

    let mut frames = FrameAllocator::new(
        tree.memory_base / PAGE_SIZE,
        (tree.memory_size / PAGE_SIZE) as usize,
    );
    // The device tree, and the kernel image, which holds the heap, the stack,
    // and the boot page tables.
    reserve(&mut frames, DTB_PHYS, DTB_PHYS + dtb.len() as u64);
    reserve(
        &mut frames,
        physical(&raw const __kernel_start),
        physical(&raw const __kernel_end),
    );

    let layout = KernelLayout {
        ram_start: tree.memory_base / PAGE_SIZE,
        ram_end: (tree.memory_base + tree.memory_size) / PAGE_SIZE,
        text_start: physical(&raw const __kernel_start) / PAGE_SIZE,
        text_end: physical(&raw const __rodata_start) / PAGE_SIZE,
        rodata_end: physical(&raw const __data_start) / PAGE_SIZE,
        uart: uart::PHYS_BASE / PAGE_SIZE,
    };
    let tables = paging::kernel_tables(&mut frames, layout)
        .unwrap_or_else(|error| panic!("kernel page tables: {error:?}"));
    install(&tables);
    println!(
        "toykernel: kernel page tables on: {} tables",
        tables.table_count()
    );

    arch::system_off()
}

/// The device tree blob, of the length its header gives, at most
/// [`DTB_MAX_SIZE`].
fn device_tree() -> &'static [u8] {
    let base = (KERNEL_OFFSET + DTB_PHYS) as *const u8;
    // SAFETY: the page tables map the RAM, the device tree is at its start,
    // and nothing writes to it: the frame allocator never hands out its
    // frames. The header's bytes 4 to 7 hold the blob's total size, big
    // endian.
    unsafe {
        let mut size = [0u8; 4];
        ptr::copy_nonoverlapping(base.add(4), size.as_mut_ptr(), 4);
        let size = (u32::from_be_bytes(size) as usize).min(DTB_MAX_SIZE);
        slice::from_raw_parts(base, size)
    }
}

/// The physical address of a kernel address.
fn physical(address: *const u8) -> u64 {
    address as u64 - KERNEL_OFFSET
}

/// Marks the frames holding physical addresses `start` to `end - 1`
/// allocated.
fn reserve(frames: &mut FrameAllocator, start: u64, end: u64) {
    for frame in start / PAGE_SIZE..end.div_ceil(PAGE_SIZE) {
        frames.reserve(frame);
    }
}

/// Writes `tables` to their frames, switches TTBR1 to them, and turns off
/// TTBR0, until user space needs it.
fn install(tables: &PageTables) {
    for t in 0..tables.table_count() {
        let base = (KERNEL_OFFSET + tables.table_frame(t) * PAGE_SIZE) as *mut u64;
        for k in 0..ENTRIES {
            // SAFETY: the frame allocator handed out this frame for this
            // table alone, and the current page tables map all RAM as normal,
            // writable memory.
            unsafe { base.add(k).write(tables.descriptor(t, k)) };
        }
    }
    unsafe extern "C" {
        fn switch_kernel_tables(root: u64);
    }
    // SAFETY: the new tables map the kernel, its stack, its heap, and the
    // UART at the same addresses as the boot tables do.
    unsafe { switch_kernel_tables(tables.table_frame(0) * PAGE_SIZE) };
}

/// Allocates, fills, checks, and frees 1 MiB, and a map of 1,000 entries.
fn check_heap() {
    let mut bytes: Vec<u8> = Vec::with_capacity(1 << 20);
    bytes.extend((0..1 << 20).map(|i: u32| i as u8));
    assert!(
        bytes.iter().enumerate().all(|(i, &b)| b == i as u8),
        "heap bytes corrupted"
    );
    drop(bytes);
    let map: BTreeMap<u32, u32> = (0..1000).map(|i| (i, i * i)).collect();
    assert!(map.iter().all(|(&k, &v)| v == k * k), "heap map corrupted");
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    println!("toykernel: panic: {info}");
    arch::system_off()
}
