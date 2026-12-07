//! aarch64: the boot code, exception handling, the moves between the kernel
//! and user space, and power-off through PSCI.

pub mod gic;
mod psci;
mod signal;
pub mod timer;
mod trap;

pub use signal::{pop_signal_frame, push_signal_frame};
pub use trap::TrapFrame;

pub use psci::system_off;

core::arch::global_asm!(include_str!("aarch64/boot.s"));
core::arch::global_asm!(include_str!("aarch64/vectors.s"));
core::arch::global_asm!(include_str!("aarch64/init.s"));

/// Every physical address `pa` is mapped at `KERNEL_OFFSET + pa`, in the
/// upper half of the virtual address space, which TTBR1 translates.
pub const KERNEL_OFFSET: u64 = 0xffff_0000_0000_0000;

unsafe extern "C" {
    fn copy_from_user(dst: *mut u8, src: u64, len: usize) -> usize;
    fn copy_to_user(dst: u64, src: *const u8, len: usize) -> usize;
    fn flush_tlb();
    fn enter_user(entry: u64, sp: u64, ttbr0: u64) -> !;
    fn switch_tables(ttbr0: u64);
    fn save_fp(to: *mut FpRegisters);
    fn load_fp(from: *const FpRegisters);
    static init_program_start: u8;
    static init_program_end: u8;
}

/// Copies user memory from address `src` into `dst`, and returns how many
/// bytes it copied: all of them, or those before the first byte user code
/// may not read, such as an unmapped one or one in the kernel.
pub fn read_user(dst: &mut [u8], src: u64) -> usize {
    // SAFETY: `dst` is valid for its length; the loads check EL0's
    // permissions, and a fault on one ends the copy.
    unsafe { copy_from_user(dst.as_mut_ptr(), src, dst.len()) }
}

/// Copies `src` into user memory at address `dst`, and returns how many
/// bytes it copied: all of them, or those before the first byte user code
/// may not write, such as an unmapped one, a read-only one, or one in the
/// kernel.
pub fn write_user(dst: u64, src: &[u8]) -> usize {
    // SAFETY: `src` is valid for its length; the stores check EL0's
    // permissions, and a fault on one ends the copy.
    unsafe { copy_to_user(dst, src.as_ptr(), src.len()) }
}

/// Drops every cached translation, after the page tables changed.
pub fn sync_translations() {
    // SAFETY: flushing the TLB changes no memory.
    unsafe { flush_tlb() }
}

/// The floating-point and SIMD registers of a process: q0 to q31, then FPCR
/// and FPSR, as `save_fp` in vectors.s lays them out.
#[repr(C, align(16))]
#[derive(Clone)]
pub struct FpRegisters {
    q: [u128; 32],
    fpcr: u64,
    fpsr: u64,
}

/// What a process keeps of its registers while another runs: those its trap
/// saved, its thread pointer, TPIDR_EL0, and its floating-point registers.
#[derive(Clone)]
pub struct Context {
    pub frame: TrapFrame,
    tpidr: u64,
    fp: FpRegisters,
}

/// The registers of user code that trapped, with `frame` as its trap saved
/// them.
pub fn save_context(frame: &TrapFrame) -> Context {
    let tpidr;
    // SAFETY: reading TPIDR_EL0 has no side effects.
    unsafe { core::arch::asm!("mrs {}, tpidr_el0", out(reg) tpidr, options(nomem, nostack)) };
    let mut fp = FpRegisters {
        q: [0; 32],
        fpcr: 0,
        fpsr: 0,
    };
    // SAFETY: `fp` has the layout save_fp writes.
    unsafe { save_fp(&mut fp) };
    Context {
        frame: frame.clone(),
        tpidr,
        fp,
    }
}

/// The registers a new program starts with: every one 0, but the stack
/// pointer `sp` and the program counter `entry`, at EL0 with IRQs on, as
/// `enter_user` starts init.
pub fn fresh_context(entry: u64, sp: u64) -> Context {
    Context {
        frame: TrapFrame {
            x: [0; 31],
            sp,
            elr: entry,
            spsr: 0x340,
        },
        tpidr: 0,
        fp: FpRegisters {
            q: [0; 32],
            fpcr: 0,
            fpsr: 0,
        },
    }
}

/// Makes `context` the registers user code returns to: into `frame`, which
/// the trap restores, and into TPIDR_EL0 and the floating-point registers.
pub fn load_context(frame: &mut TrapFrame, context: &Context) {
    *frame = context.frame.clone();
    // SAFETY: TPIDR_EL0 is user code's; the kernel does not use it.
    unsafe {
        core::arch::asm!("msr tpidr_el0, {}", in(reg) context.tpidr, options(nomem, nostack))
    };
    // SAFETY: `context.fp` has the layout load_fp reads, and the kernel
    // never uses the registers it loads.
    unsafe { load_fp(&context.fp) };
}

/// Makes the user page tables whose level-0 table is at physical address
/// `ttbr0` the ones user code runs under.
///
/// # Safety
///
/// The tables must be written to their frames.
pub unsafe fn use_tables(ttbr0: u64) {
    // SAFETY: as the caller promises; the kernel's own mappings are TTBR1's.
    unsafe { switch_tables(ttbr0) }
}

/// Starts running user code at `entry`, with the stack pointer at `sp`,
/// under the page tables whose level-0 table is at physical address `ttbr0`.
///
/// # Safety
///
/// The tables must be written to their frames, and map `entry` executable
/// by user code; the kernel's state must be set up for the traps to come.
pub unsafe fn run_user(entry: u64, sp: u64, ttbr0: u64) -> ! {
    // SAFETY: as the caller promises.
    unsafe { enter_user(entry, sp, ttbr0) }
}

/// Makes instructions just written to memory through `code`, a kernel
/// address, visible to instruction fetch at any address that maps them:
/// cleans the data cache over them to the point of unification, then
/// invalidates the whole instruction cache. The whole of it, because an
/// instruction cache may tag lines by virtual address, and the user mapping's
/// address differs from the kernel's.
pub fn sync_instructions(code: &[u8]) {
    let ctr: u64;
    // SAFETY: reading CTR_EL0 has no side effects.
    unsafe { core::arch::asm!("mrs {}, ctr_el0", out(reg) ctr, options(nomem, nostack)) };
    // DminLine, bits 19 to 16: the log2 of the smallest data cache line, in
    // 4-byte words.
    let line = 4usize << ((ctr >> 16) & 0xf);
    let start = code.as_ptr() as usize & !(line - 1);
    let end = code.as_ptr() as usize + code.len();
    for address in (start..end).step_by(line) {
        // SAFETY: cleaning a cache line only writes its data back to memory.
        unsafe { core::arch::asm!("dc cvau, {}", in(reg) address, options(nostack)) };
    }
    // SAFETY: barriers and instruction cache invalidation change no data.
    unsafe { core::arch::asm!("dsb ish", "ic iallu", "dsb ish", "isb", options(nostack)) };
}

/// The first user program's machine code, from init.s.
pub fn init_program() -> &'static [u8] {
    let start = &raw const init_program_start;
    let end = &raw const init_program_end;
    // SAFETY: init.s places the program's bytes between the two symbols, in
    // read-only data.
    unsafe { core::slice::from_raw_parts(start, end as usize - start as usize) }
}
