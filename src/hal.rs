//! The HAL (hardware abstraction layer): boot code, devices, and every other
//! piece of code that touches the hardware. All `unsafe` code and all assembly
//! live here.

mod arch;
mod heap;
mod rtc;
mod uart;

use crate::core::{
    addr::PAGE_SIZE,
    cmdline, dtb, elf,
    frames::FrameAllocator,
    fs::{Fs, ROOT},
    kernel::{self, Action, Event, KernelState, Sink},
    memory::Memory,
    paging::{self, ENTRIES, KernelLayout, PageTables},
    perm::Creds,
    process::{self, INIT_CODE_VPN, INIT_STACK_VPN, STACK_BOTTOM, STACK_TOP},
    stack::{self, *},
};
use alloc::{collections::BTreeMap, vec, vec::Vec};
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
    /// The processes, and the rest the core keeps.
    state: KernelState,
    /// Kept for the steps to come, which switch between processes.
    _kernel_tables: PageTables,
    /// The time since 1970 at boot, in nanoseconds.
    epoch: u64,
    /// The running process's ID, and the registers of the others, by ID,
    /// which the core keeps no copy of.
    pid: u32,
    contexts: BTreeMap<u32, arch::Context>,
}

/// The initramfs: a cpio archive build.rs writes from
/// `initramfs/initramfs.list`.
static INITRAMFS: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/initramfs.cpio"));

/// Where init starts: its entry point, its stack pointer, and its page
/// tables.
struct Start {
    entry: u64,
    sp: u64,
    /// The frame allocator, and the process's memory, whose frames it
    /// allocated.
    frames: FrameAllocator,
    memory: Memory,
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
        rtc: rtc::PHYS_BASE / PAGE_SIZE,
        gic_start: arch::gic::PHYS_START / PAGE_SIZE,
        gic_end: arch::gic::PHYS_END / PAGE_SIZE,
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

    // Typed bytes raise the UART's interrupt, which the GIC signals as an
    // IRQ: to user code, which runs with IRQs unmasked, or to wake `wfi`
    // while a syscall waits.
    arch::gic::init();
    arch::gic::enable(uart::INTID);
    arch::gic::enable_private(arch::timer::INTID);
    uart::enable_receive();
    // The time since 1970 at boot, from the real-time clock.
    let epoch = (rtc::seconds() * 1_000_000_000).saturating_sub(arch::timer::now());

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

    let fs = Fs::from_archive(INITRAMFS).unwrap_or_else(|error| panic!("initramfs: {error:?}"));
    println!("toykernel: initramfs: {} inodes", fs.count());

    // The first process: the program `init=` names, looked up in the
    // initramfs as root, or, without one, the built-in test program.
    let init = cmdline::parse(bootargs.as_bytes());
    let start = match init.path.as_deref() {
        Some(path) => {
            let root = Creds { uid: 0, gid: 0 };
            let ino = fs.open_exec(ROOT, path, root).unwrap_or_else(|errno| {
                let path = str::from_utf8(path).unwrap_or("<not UTF-8>");
                panic!("cannot run init {path}: error {errno}")
            });
            let file = fs.get(ino);
            let data = &INITRAMFS[file.data_at..file.data_at + file.data_len];
            start_executable(frames, data, &init)
        },
        None => start_test_program(frames),
    };
    write_tables(start.memory.tables());
    let root = start.memory.tables().table_frame(0) * PAGE_SIZE;
    let (entry, sp, frames, memory) = (start.entry, start.sp, start.frames, start.memory);

    // SAFETY: no reference to the kernel's state exists yet.
    unsafe {
        (&raw mut KERNEL).write(Some(Kernel {
            state: KernelState::new(frames, memory, fs, INITRAMFS.len()),
            _kernel_tables: kernel_tables,
            epoch,
            pid: 1,
            contexts: BTreeMap::new(),
        }));
    }
    // SAFETY: init's tables are written, map its code executable by user
    // code, and the kernel's state is set.
    unsafe { arch::run_user(entry, sp, root) }
}

/// Sets up the built-in test program from init.s: its code, copied into a
/// page, and a page of stack.
fn start_test_program(mut frames: FrameAllocator) -> Start {
    let mut memory = Memory::new(&mut frames, (INIT_CODE_VPN + 1) * PAGE_SIZE)
        .expect("a frame for init's page tables");
    let (code, stack) = process::load_test_program(&mut memory, &mut frames)
        .expect("frames for init's code and stack");
    let program = arch::init_program();
    fill_frame(code, program);
    fill_frame(stack, &[]);
    arch::sync_instructions(frame_bytes(code, program.len()));
    Start {
        entry: INIT_CODE_VPN * PAGE_SIZE,
        sp: (INIT_STACK_VPN + 1) * PAGE_SIZE,
        frames,
        memory,
    }
}

/// Sets up the executable `file` as init, with the arguments and
/// environment the command line gives: its segments, and a stack laid out
/// as Linux does.
fn start_executable(mut frames: FrameAllocator, file: &[u8], init: &cmdline::InitCommand) -> Start {
    let exe = elf::parse(file).unwrap_or_else(|error| panic!("init's executable: {error:?}"));
    // The heap starts on the page after the last segment's end.
    let end = exe
        .segments
        .iter()
        .map(|s| s.vaddr + s.memsz)
        .max()
        .unwrap_or(0);
    let mut memory = Memory::new(&mut frames, end.div_ceil(PAGE_SIZE) * PAGE_SIZE)
        .expect("init's heap starts below MMAP_BASE, and a frame for its tables");
    let fills = process::load(&mut memory, &mut frames, &exe, file.len() as u64)
        .expect("frames for init's address space");
    for fill in &fills {
        let start = fill.offset as usize;
        fill_frame_at(
            fill.frame,
            fill.at as usize,
            &file[start..start + fill.len as usize],
        );
    }
    for fill in &fills {
        arch::sync_instructions(frame_bytes(fill.frame, PAGE_SIZE as usize));
    }

    // The program's name is its first argument.
    let mut args = Vec::new();
    args.push(init.path.clone().expect("init has a path"));
    args.extend(init.args.iter().cloned());
    let aux = [
        (AT_PHDR, exe.phdr),
        (AT_PHENT, exe.phent),
        (AT_PHNUM, exe.phnum),
        (AT_PAGESZ, PAGE_SIZE),
        (AT_BASE, 0),
        (AT_FLAGS, 0),
        (AT_ENTRY, exe.entry),
        (AT_UID, 0),
        (AT_EUID, 0),
        (AT_GID, 0),
        (AT_EGID, 0),
        // FP and ASIMD: every CPU the kernel runs on has both.
        (AT_HWCAP, 0b11),
        (AT_CLKTCK, 100),
        (AT_SECURE, 0),
    ];
    // shortcut: fixed bytes, not random ones; read a hardware random number
    // generator when the kernel has a driver for one.
    let random = *b"toykernel random";
    let path = init.path.as_deref().expect("init has a path");
    let image = stack::initial_stack(
        STACK_TOP,
        STACK_BOTTOM,
        &args,
        &init.env,
        path,
        &aux,
        random,
    )
    .expect("init's stack fits");
    let words: Vec<u8> = image
        .words
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect();
    write_user_memory(memory.tables(), image.sp, &words);
    write_user_memory(memory.tables(), image.bytes_at, &image.bytes);
    Start {
        entry: exe.entry,
        sp: image.sp,
        frames,
        memory,
    }
}

/// The first `len` bytes of frame `frame`, through the kernel's mapping.
fn frame_bytes(frame: u64, len: usize) -> &'static [u8] {
    // SAFETY: the kernel's tables map every frame of the RAM at this address.
    unsafe { slice::from_raw_parts((KERNEL_OFFSET + frame * PAGE_SIZE) as *const u8, len) }
}

/// Writes `bytes` into the memory of the process whose page tables are
/// `tables`, from address `address`, through the kernel's mapping of the
/// frames those pages map to.
fn write_user_memory(tables: &PageTables, address: u64, bytes: &[u8]) {
    let mut done = 0;
    while done < bytes.len() {
        let at = address + done as u64;
        let mapping = tables
            .lookup(at / PAGE_SIZE)
            .expect("the process's memory is mapped");
        let offset = (at % PAGE_SIZE) as usize;
        let len = (bytes.len() - done).min(PAGE_SIZE as usize - offset);
        fill_frame_at_offset(mapping.frame, offset, &bytes[done..done + len]);
        done += len;
    }
}

/// Carries out a syscall of the running process, whose registers its trap
/// saved in `frame`. After a switch, `frame` holds the registers of the
/// process that runs then.
pub fn syscall(frame: &mut arch::TrapFrame) {
    let x = &frame.x;
    let event = Event::Syscall {
        number: x[8],
        args: [x[0], x[1], x[2], x[3], x[4], x[5]],
    };
    if let Some(value) = run(event, Some(frame)) {
        frame.x[0] = value;
    }
}

/// Handles an IRQ from user space: typed bytes, which the core echoes and
/// keeps for the next read.
pub fn interrupt() {
    let intid = arch::gic::acknowledge();
    if intid == arch::gic::SPURIOUS {
        return;
    }
    if intid == uart::INTID {
        let bytes = uart::take_input();
        if !bytes.is_empty() {
            run(Event::Input { bytes }, None);
        }
    }
    arch::gic::end(intid);
}

/// Hands `event` to the core and carries out the actions it returns, and
/// those of the events they lead to, until none follows; returns the value a
/// syscall returns, if one does. `frame` holds the registers of the process
/// that trapped, for a syscall, which may fork or switch processes.
fn run(first: Event, mut frame: Option<&mut arch::TrapFrame>) -> Option<u64> {
    // SAFETY: a trap handler calls this, and holds no other reference.
    let kernel = unsafe { kernel() };
    let mut event = first;
    let mut value = None;
    loop {
        let mut next = None;
        for action in kernel::step(&mut kernel.state, event) {
            match action {
                Action::CopyFromUser {
                    address,
                    len,
                    to: Sink::Kernel,
                } => {
                    let mut bytes = vec![0u8; len as usize];
                    let got = arch::read_user(&mut bytes, address);
                    bytes.truncate(got);
                    next = Some(Event::CopiedIn { bytes });
                },
                Action::CopyToUser { address, bytes } => {
                    next = Some(Event::Copied {
                        len: arch::write_user(address, &bytes) as u64,
                    });
                },
                Action::Console(bytes) => uart::send(&bytes),
                Action::Block => {
                    next = Some(Event::Input {
                        bytes: wait_for_input(),
                    })
                },
                Action::ReadClock => next = Some(time(kernel.epoch)),
                Action::SleepUntil(deadline) => next = Some(sleep_until(deadline, kernel.epoch)),
                Action::CopyFileToUser { address, at, len } => {
                    let bytes = &INITRAMFS[at..at + len as usize];
                    next = Some(Event::Copied {
                        len: arch::write_user(address, bytes) as u64,
                    });
                },
                Action::ZeroFrame(frame) => fill_frame(frame, &[]),
                Action::SyncTables => {
                    write_tables(kernel.state.tables());
                    arch::sync_translations();
                },
                Action::Return(result) => value = Some(result as u64),
                Action::Exit(status) => {
                    println!("toykernel: init exited with status {status}");
                    arch::system_off()
                },
                Action::Unimplemented(number) => {
                    println!("toykernel: unimplemented syscall {number}");
                },
                Action::Fork { pid, sp, copies } => {
                    let frame = frame.as_deref().expect("only a syscall forks");
                    // shortcut: each copy invalidates the whole instruction
                    // cache; sync only executable pages' frames when forking
                    // grows slow.
                    for (from, to) in copies {
                        fill_frame(to, frame_bytes(from, PAGE_SIZE as usize));
                        arch::sync_instructions(frame_bytes(to, PAGE_SIZE as usize));
                    }
                    let mut child = arch::save_context(frame);
                    child.frame.x[0] = 0;
                    if sp != 0 {
                        child.frame.sp = sp;
                    }
                    kernel.contexts.insert(pid, child);
                },
                Action::Switch { pid, save } => {
                    let frame = frame.as_deref_mut().expect("only a syscall switches");
                    if save {
                        kernel
                            .contexts
                            .insert(kernel.pid, arch::save_context(frame));
                    }
                    let next = kernel
                        .contexts
                        .remove(&pid)
                        .expect("the core switches to a process that was running");
                    arch::load_context(frame, &next);
                    kernel.pid = pid;
                    let tables = kernel.state.tables();
                    write_tables(tables);
                    // SAFETY: the tables are written.
                    unsafe { arch::use_tables(tables.table_frame(0) * PAGE_SIZE) };
                },
                Action::Halt => panic!("no process can run"),
                Action::ReadFile { at, len } => {
                    next = Some(Event::CopiedIn {
                        bytes: INITRAMFS[at..at + len as usize].to_vec(),
                    });
                },
                Action::LoadPage {
                    frame,
                    offset,
                    from,
                    len,
                } => {
                    fill_frame_at(
                        frame,
                        offset as usize,
                        &INITRAMFS[from..from + len as usize],
                    );
                    arch::sync_instructions(frame_bytes(frame, PAGE_SIZE as usize));
                },
                Action::WriteFrame {
                    frame,
                    offset,
                    bytes,
                } => fill_frame_at_offset(frame, offset as usize, &bytes),
                Action::Exec { entry, sp } => {
                    let frame = frame
                        .as_deref_mut()
                        .expect("only a syscall starts a program");
                    arch::load_context(frame, &arch::fresh_context(entry, sp));
                    let tables = kernel.state.tables();
                    write_tables(tables);
                    // SAFETY: the tables are written.
                    unsafe { arch::use_tables(tables.table_frame(0) * PAGE_SIZE) };
                },
            }
        }
        match next {
            Some(reported) => event = reported,
            None => break,
        }
    }
    value
}

/// The time, as the core takes it: since boot, and since 1970.
fn time(epoch: u64) -> Event {
    let monotonic = arch::timer::now();
    Event::Time {
        monotonic,
        realtime: epoch.saturating_add(monotonic),
    }
}

/// Waits until the time since boot reaches `deadline` nanoseconds, and
/// returns the time; or until bytes are typed, and returns them, for the
/// core to echo before the sleep goes on. The timer's interrupt wakes `wfi`
/// as the UART's does.
fn sleep_until(deadline: u64, epoch: u64) -> Event {
    arch::timer::arm(deadline);
    loop {
        if arch::timer::now() >= deadline {
            arch::timer::disarm();
            return time(epoch);
        }
        let bytes = uart::take_input();
        if !bytes.is_empty() {
            arch::timer::disarm();
            return Event::Input { bytes };
        }
        arch::gic::wait();
    }
}

/// Waits until bytes are typed, and returns them. The UART's interrupt wakes
/// `wfi` though the kernel runs with IRQs masked; draining the UART lowers
/// it again, so no acknowledgement is needed.
fn wait_for_input() -> Vec<u8> {
    loop {
        let bytes = uart::take_input();
        if !bytes.is_empty() {
            return bytes;
        }
        arch::gic::wait();
    }
}

/// Zeroes frame `frame`, then writes `bytes` into it from byte `at`.
fn fill_frame_at(frame: u64, at: usize, bytes: &[u8]) {
    fill_frame(frame, &[]);
    fill_frame_at_offset(frame, at, bytes);
}

/// Writes `bytes` into frame `frame` from byte `at`, leaving the rest as it
/// is.
fn fill_frame_at_offset(frame: u64, at: usize, bytes: &[u8]) {
    assert!(
        at + bytes.len() <= PAGE_SIZE as usize,
        "the bytes fit in the frame"
    );
    // SAFETY: the frame allocator handed out this frame for this purpose
    // alone, and the kernel's tables map all RAM as writable.
    unsafe {
        let base = (KERNEL_OFFSET + frame * PAGE_SIZE) as *mut u8;
        ptr::copy_nonoverlapping(bytes.as_ptr(), base.add(at), bytes.len());
    }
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
