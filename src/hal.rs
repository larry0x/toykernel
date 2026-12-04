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
    kernel::{self, Action, Event, KernelState, Sink},
    paging::{self, ENTRIES, KernelLayout, PageTables},
    process::{self, INIT_CODE_VPN, INIT_STACK_VPN},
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

/// What the kernel keeps once it runs user code.
struct Kernel {
    state: KernelState,
    /// Kept for the steps to come, which allocate frames and switch tables.
    _frames: FrameAllocator,
    _kernel_tables: PageTables,
    _init_tables: PageTables,
}

/// The kernel's state, which the trap handlers reach through [`kernel`]. It
/// is set once, by `kmain`, before user code runs.
static mut KERNEL: Option<Kernel> = None;

/// The kernel's state.
///
/// # Safety
///
/// No other reference to it may be alive. That holds while there is one CPU
/// and a trap handler never runs inside another: handlers run with
/// interrupts masked, and the only fault they take, in `copy_from_user`, is
/// handled in assembly.
unsafe fn kernel() -> &'static mut Kernel {
    let kernel = &raw mut KERNEL;
    // SAFETY: as the caller promises.
    unsafe { (*kernel).as_mut() }.expect("kmain sets the kernel's state")
}

/// The kernel parameter that makes the kernel write to its own code, to
/// check that the page tables forbid it.
const SELFTEST_WRITE_TEXT: &str = "toykernel.selftest=write-text";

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
    let bootargs = match tree.bootargs {
        Some((start, len)) => str::from_utf8(&dtb[start..start + len]).unwrap_or("<not UTF-8>"),
        None => "",
    };
    if !bootargs.is_empty() {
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
    let kernel_tables = paging::kernel_tables(&mut frames, layout)
        .unwrap_or_else(|error| panic!("kernel page tables: {error:?}"));
    write_tables(&kernel_tables);
    unsafe extern "C" {
        fn switch_kernel_tables(root: u64);
    }
    // SAFETY: the new tables map the kernel, its stack, its heap, and the
    // UART at the same addresses as the boot tables do.
    unsafe { switch_kernel_tables(kernel_tables.table_frame(0) * PAGE_SIZE) };
    println!(
        "toykernel: kernel page tables on: {} tables",
        kernel_tables.table_count()
    );

    // `read_user` must refuse what user code may not read: here, a mapped
    // byte of the kernel. The core rejects kernel addresses before asking
    // for a copy, so no syscall exercises this.
    let mut byte = [0u8];
    let kernel_byte = (&raw const __kernel_start) as u64;
    assert_eq!(
        arch::read_user(&mut byte, kernel_byte),
        0,
        "read_user read the kernel"
    );

    if bootargs.split(' ').any(|arg| arg == SELFTEST_WRITE_TEXT) {
        println!("toykernel: writing to the kernel's code");
        // SAFETY: none: the write must fault, as the page tables map the
        // kernel's code read-only. If it does not, the kernel says so.
        unsafe { ptr::write_volatile((&raw const __kernel_start).cast_mut(), 0) };
        println!("toykernel: the kernel's code is writable");
    }

    // The first process: its code, copied from the kernel, and its stack.
    let code = frames.alloc().expect("a frame for init's code");
    let stack = frames.alloc().expect("a frame for init's stack");
    let program = arch::init_program();
    fill_frame(code, program);
    fill_frame(stack, &[]);
    // SAFETY: fill_frame just wrote the frame, which the kernel's tables map
    // at this address.
    let copied = unsafe {
        slice::from_raw_parts(
            (KERNEL_OFFSET + code * PAGE_SIZE) as *const u8,
            program.len(),
        )
    };
    arch::sync_instructions(copied);
    let init_tables = process::init_tables(&mut frames, code, stack)
        .unwrap_or_else(|error| panic!("init's page tables: {error:?}"));
    write_tables(&init_tables);
    let root = init_tables.table_frame(0) * PAGE_SIZE;

    // SAFETY: no reference to the kernel's state exists yet.
    unsafe {
        (&raw mut KERNEL).write(Some(Kernel {
            state: KernelState::new(),
            _frames: frames,
            _kernel_tables: kernel_tables,
            _init_tables: init_tables,
        }));
    }
    // SAFETY: init's tables are written, map its code executable by user
    // code, and the kernel's state is set.
    unsafe {
        arch::run_user(
            INIT_CODE_VPN * PAGE_SIZE,
            (INIT_STACK_VPN + 1) * PAGE_SIZE,
            root,
        )
    }
}

/// Carries out a syscall of the running process, and returns the value for
/// register x0.
pub fn syscall(number: u64, args: [u64; 6]) -> u64 {
    // SAFETY: a trap handler calls this, and holds no other reference.
    let kernel = unsafe { kernel() };
    let mut event = Event::Syscall { number, args };
    let mut value = None;
    loop {
        let mut next = None;
        for action in kernel::step(&mut kernel.state, event) {
            match action {
                Action::CopyFromUser {
                    address,
                    len,
                    to: Sink::Console,
                } => {
                    next = Some(Event::Copied {
                        len: copy_to_console(address, len),
                    });
                },
                Action::Return(result) => value = Some(result as u64),
                Action::Exit(status) => {
                    println!("toykernel: init exited with status {status}");
                    arch::system_off()
                },
                Action::Unimplemented(number) => {
                    println!("toykernel: unimplemented syscall {number}");
                },
            }
        }
        match next {
            Some(copied) => event = copied,
            None => break,
        }
    }
    value.expect("the core returns from every syscall")
}

/// Copies `len` bytes of user memory from `address` to the serial terminal,
/// and returns how many it copied before the first one user code may not
/// read.
fn copy_to_console(address: u64, len: u64) -> u64 {
    let mut buffer = [0u8; 256];
    let mut copied = 0;
    while copied < len {
        let chunk = (len - copied).min(buffer.len() as u64) as usize;
        let got = arch::read_user(&mut buffer[..chunk], address + copied);
        uart::write_bytes(&buffer[..got]);
        copied += got as u64;
        if got < chunk {
            break;
        }
    }
    copied
}

/// Writes `bytes` at the start of frame `frame`, and zeroes the rest.
fn fill_frame(frame: u64, bytes: &[u8]) {
    let base = (KERNEL_OFFSET + frame * PAGE_SIZE) as *mut u8;
    assert!(
        bytes.len() <= PAGE_SIZE as usize,
        "the bytes fit in a frame"
    );
    // SAFETY: the frame allocator handed out this frame for this purpose
    // alone, and the kernel's tables map all RAM as writable.
    unsafe {
        ptr::write_bytes(base, 0, PAGE_SIZE as usize);
        ptr::copy_nonoverlapping(bytes.as_ptr(), base, bytes.len());
    }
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

/// Writes `tables` to their frames.
fn write_tables(tables: &PageTables) {
    for t in 0..tables.table_count() {
        let base = (KERNEL_OFFSET + tables.table_frame(t) * PAGE_SIZE) as *mut u64;
        for k in 0..ENTRIES {
            // SAFETY: the frame allocator handed out this frame for this
            // table alone, and the current page tables map all RAM as normal,
            // writable memory.
            unsafe { base.add(k).write(tables.descriptor(t, k)) };
        }
    }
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
