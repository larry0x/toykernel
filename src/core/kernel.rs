//! The kernel's state machine: the core's side of its interface with the HAL.
//!
//! The HAL turns what happens on the machine into an [`Event`], hands it to
//! [`step`], and carries out the [`Action`]s it returns. A syscall that needs
//! user memory takes more than one step: the core asks for a copy, the HAL
//! attempts it and reports how far it got, and the core decides the result.

#[allow(
    unused_imports,
    reason = "the specifications use them, and the normal build erases those"
)]
use super::{
    elf::{self, PAGE},
    file::{
        self, AT_EMPTY_PATH, AT_FDCWD, AT_NO_AUTOMOUNT, AT_SYMLINK_NOFOLLOW, O_CLOEXEC, O_NONBLOCK,
        O_RDONLY, O_RDWR, O_WRONLY, ReadStart,
    },
    files::{self, EMFILE, ENFILE, Files, MAX_FDS, MAX_SHARED, OpenFile},
    frames::FrameAllocator,
    fs::{ENOTDIR, Fs, Kind, PATH_MAX, ROOT},
    memory::{HEAP, Memory},
    meta::{self, STAT_SIZE},
    paging::{Flags, Mapping, PageTables, VPN_LIMIT},
    perm::Creds,
    pipe::{self, MAX_PIPES, PIPE_SIZE, Pipe},
    procs::{
        self, INIT, Job, MAX_PROCS, Proc, SIG_DFL, SIG_IGN, SigAction, SigActions, WaitFor, Zombie,
    },
    tty::{self, TERMIOS_SIZE, Tty, WINSIZE_SIZE},
};
use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

/// Syscall numbers, from Linux's generic table, which aarch64 uses.
pub const SYS_DUP: u64 = 23;

pub const SYS_DUP3: u64 = 24;

pub const SYS_FCNTL: u64 = 25;

pub const SYS_IOCTL: u64 = 29;

pub const SYS_OPENAT: u64 = 56;

pub const SYS_CLOSE: u64 = 57;

pub const SYS_LSEEK: u64 = 62;

pub const SYS_READ: u64 = 63;

pub const SYS_GETDENTS64: u64 = 61;

pub const SYS_GETCWD: u64 = 17;

pub const SYS_FACCESSAT: u64 = 48;

pub const SYS_CHDIR: u64 = 49;

pub const SYS_READLINKAT: u64 = 78;

pub const SYS_NEWFSTATAT: u64 = 79;

pub const SYS_FSTAT: u64 = 80;

pub const SYS_WRITE: u64 = 64;

pub const SYS_WRITEV: u64 = 66;

pub const SYS_EXIT: u64 = 93;

pub const SYS_EXIT_GROUP: u64 = 94;

pub const SYS_SET_TID_ADDRESS: u64 = 96;

pub const SYS_CLONE: u64 = 220;

pub const SYS_WAIT4: u64 = 260;

pub const SYS_EXECVE: u64 = 221;

/// The signal a child's exit sends its parent.
pub const SIGCHLD: u64 = 17;

/// `wait4`'s options: `WNOHANG`, `WUNTRACED`, and those the kernel accepts
/// and ignores: `WCONTINUED`, `__WNOTHREAD`, `__WCLONE`, and `__WALL`.
pub const WNOHANG: u64 = 1;

pub const WUNTRACED: u64 = 2;

pub const WCONTINUED: u64 = 8;

pub const WAIT_OPTIONS: u64 = 0xe000_000b;

/// The size of a `struct rusage`, which `wait4` writes as zeros.
/// shortcut: no resource accounting; count time when a program reports it.
pub const RUSAGE_SIZE: u64 = 144;

pub const SYS_UNAME: u64 = 160;

pub const SYS_NANOSLEEP: u64 = 101;

pub const SYS_CLOCK_GETTIME: u64 = 113;

pub const SYS_CLOCK_NANOSLEEP: u64 = 115;

pub const SYS_GETTIMEOFDAY: u64 = 169;

/// Nanoseconds in a second, and `clock_nanosleep`'s flag for an absolute
/// time.
pub const NSEC_PER_SEC: u64 = 1_000_000_000;

pub const TIMER_ABSTIME: u64 = 1;

pub const SYS_PPOLL: u64 = 73;

pub const SYS_SENDFILE: u64 = 71;

pub const SYS_PIPE2: u64 = 59;

/// `poll`'s events: input to read, room to write, an error, a hangup, a
/// descriptor not open, and the "normal" forms of input and of room.
pub const POLLIN: u16 = 1;

pub const POLLOUT: u16 = 4;

pub const POLLERR: u16 = 8;

pub const POLLHUP: u16 = 0x10;

pub const POLLNVAL: u16 = 0x20;

pub const POLLRDNORM: u16 = 0x40;

pub const POLLWRNORM: u16 = 0x100;

pub const SYS_GETPID: u64 = 172;

pub const SYS_GETPPID: u64 = 173;

pub const SYS_SETPGID: u64 = 154;

pub const SYS_KILL: u64 = 129;

pub const SYS_TKILL: u64 = 130;

pub const SYS_TGKILL: u64 = 131;

pub const SYS_RT_SIGRETURN: u64 = 139;

pub const SYS_RT_SIGSUSPEND: u64 = 133;

/// Signals the kernel treats apart, and the highest signal.
pub const SIGKILL: u64 = 9;

pub const SIGCONT: u64 = 18;

/// The signal a hang-up sends.
pub const SIGHUP: u64 = 1;

pub const SIGSTOP: u64 = 19;

pub const SIGURG: u64 = 23;

pub const SIGWINCH: u64 = 28;

pub const NSIG: u64 = 64;

pub const SIGSEGV: u64 = 11;

pub const SIGPIPE: u64 = 13;

/// `sigaction`'s flags the kernel reads: pass the siginfo and the context,
/// run the handler without blocking its signal, and give the signal its
/// default action back once delivered.
pub const SA_SIGINFO: u64 = 4;

pub const SA_NODEFER: u64 = 0x4000_0000;

/// `sigaction`'s flag to restart a call the signal interrupts.
pub const SA_RESTART: u64 = 0x1000_0000;

pub const SA_RESETHAND: u64 = 0x8000_0000;

/// `sigaction`'s flag, for `SIGCHLD`, to get none when a child stops or
/// continues.
pub const SA_NOCLDSTOP: u64 = 1;

/// The bits of the stop signals: `SIGSTOP`, `SIGTSTP`, `SIGTTIN`, and
/// `SIGTTOU`.
pub const STOP_SIGNALS: u64 = (1 << 18) | (1 << 19) | (1 << 20) | (1 << 21);

/// The bytes of the signal frame the HAL writes on the user stack: Linux's
/// arm64 `struct rt_sigframe`, 4688 bytes, then a frame record.
pub const SIGFRAME_SIZE: u64 = 4704;

/// The signals whose default action stops a process.
pub const SIGTSTP: u64 = 20;

pub const SIGTTIN: u64 = 21;

pub const SIGTTOU: u64 = 22;

pub const SYS_GETPGID: u64 = 155;

pub const SYS_GETSID: u64 = 156;

pub const SYS_SETSID: u64 = 157;

pub const ESRCH: i64 = 3;

pub const EINTR: i64 = 4;

pub const EIO: i64 = 5;

pub const SYS_GETTID: u64 = 178;

pub const SYS_RT_SIGACTION: u64 = 134;

pub const SYS_RT_SIGPROCMASK: u64 = 135;

pub const SYS_SETGID: u64 = 144;

pub const SYS_SETUID: u64 = 146;

pub const SYS_GETUID: u64 = 174;

pub const SYS_GETEUID: u64 = 175;

pub const SYS_GETGID: u64 = 176;

pub const SYS_GETEGID: u64 = 177;

pub const SYS_BRK: u64 = 214;

pub const SYS_MUNMAP: u64 = 215;

pub const SYS_MPROTECT: u64 = 226;

pub const SYS_MMAP: u64 = 222;

/// Error numbers, from Linux. A failing syscall returns one, negated.
pub const EPERM: i64 = 1;

pub const EBADF: i64 = 9;

pub const ENOMEM: i64 = 12;

pub const EFAULT: i64 = 14;

pub const ENODEV: i64 = 19;

pub const EINVAL: i64 = 22;

pub const ENOTTY: i64 = 25;

pub const ENOSYS: i64 = 38;

pub const EAGAIN: i64 = 11;

pub const EPIPE: i64 = 32;

pub const ECHILD: i64 = 10;

pub const EBUSY: i64 = 16;

pub const E2BIG: i64 = 7;

pub const ENOEXEC: i64 = 8;

/// `execve`'s limits: at most this many bytes in one string, and in all its
/// strings, each with its zero byte; and at most [`stack::MAX_STRINGS`]
/// arguments, and as many variables.
pub const MAX_ARG_STRLEN: usize = 0x2_0000;

pub const ARG_MAX: usize = 0x2_0000;

pub const ENOENT: i64 = 2;

pub const ENAMETOOLONG: i64 = 36;

pub const EACCES: i64 = 13;

pub const ERANGE: i64 = 34;

pub const EROFS: i64 = 30;

/// One more than the highest user address: TTBR0 translates the addresses
/// whose bits 63 to 48 are zero.
pub const USER_LIMIT: u64 = 0x1_0000_0000_0000;

/// The most bytes one `read` or `write` moves: Linux's `MAX_RW_COUNT`, the
/// largest `int` rounded down to a page.
pub const MAX_RW_COUNT: u64 = 0x7fff_f000;

/// The most segments one `writev` takes: Linux's `UIO_MAXIOV`.
pub const UIO_MAXIOV: u64 = 1024;

/// The terminal `ioctl`s: read and set the settings (setting them after
/// output drains, or also flushing input), and read and set the window
/// size.
pub const TCGETS: u64 = 0x5401;

pub const TCSETS: u64 = 0x5402;

pub const TCSETSW: u64 = 0x5403;

pub const TCSETSF: u64 = 0x5404;

pub const TIOCGWINSZ: u64 = 0x5413;

pub const TIOCSWINSZ: u64 = 0x5414;

/// The controlling terminal's `ioctl` requests: make it the running
/// process's, and read or set its foreground process group, or read its
/// session.
pub const TIOCSCTTY: u64 = 0x540e;

pub const TIOCGPGRP: u64 = 0x540f;

pub const TIOCSPGRP: u64 = 0x5410;

pub const TIOCGSID: u64 = 0x5429;

/// `rt_sigprocmask`'s ways to change the mask.
pub const SIG_BLOCK: u64 = 0;

pub const SIG_UNBLOCK: u64 = 1;

pub const SIG_SETMASK: u64 = 2;

/// SIGKILL (9) and SIGSTOP (19): no mask blocks them. Signal `n` is bit
/// `n - 1`.
pub const UNBLOCKABLE: u64 = (1 << 8) | (1 << 18);

/// `mmap`'s protections and flags.
pub const PROT_READ: u64 = 1;

pub const PROT_WRITE: u64 = 2;

pub const PROT_EXEC: u64 = 4;

pub const MAP_SHARED: u64 = 1;

pub const MAP_PRIVATE: u64 = 2;

pub const MAP_FIXED: u64 = 0x10;

pub const MAP_ANONYMOUS: u64 = 0x20;

/// Something that happened, for the core to act on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The running process made a syscall: its number, from register x8,
    /// and its arguments, from registers x0 to x5.
    Syscall { number: u64, args: [u64; 6] },
    /// The HAL carried out the last [`Action::CopyFromUser`] to the console,
    /// or [`Action::CopyToUser`], and copied `len` bytes before it finished
    /// or hit a fault.
    Copied { len: u64 },
    /// The HAL carried out the last [`Action::CopyFromUser`] to the kernel:
    /// these are the bytes it copied before it finished or hit a fault.
    CopiedIn { bytes: Vec<u8> },
    /// These bytes were typed on the console.
    Input { bytes: Vec<u8> },
    /// The time, after an [`Action::ReadClock`] or [`Action::SleepUntil`]:
    /// nanoseconds since boot, and since 1970, as the clocks keep them.
    Time { monotonic: u64, realtime: u64 },
    /// The timer interrupted user code: a tick of the running process's
    /// time slice, at `monotonic` nanoseconds since boot.
    Tick { monotonic: u64 },
}

/// Where the bytes of an [`Action::CopyFromUser`] go: back to the core,
/// which the HAL reports with [`Event::CopiedIn`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sink {
    Kernel,
}

/// The most bytes a `write` or `writev` copies in at a time, to process
/// them for the terminal.
pub const CHUNK: u64 = 4096;

/// Something for the HAL to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Copy the `len` bytes of user memory from `address` to `to`, stopping
    /// at the first byte user code could not read.
    CopyFromUser { address: u64, len: u64, to: Sink },
    /// Copy `bytes` into user memory at `address`, stopping at the first
    /// byte user code could not write, then report with [`Event::Copied`].
    CopyToUser { address: u64, bytes: Vec<u8> },
    /// Send `bytes` to the serial console, as they are: the terminal has
    /// processed them.
    Console(Vec<u8>),
    /// The process waits: do not return to it, but report typed bytes with
    /// [`Event::Input`], until an action returns from the syscall.
    Block,
    /// Report the time with [`Event::Time`].
    ReadClock,
    /// The process sleeps until the time since boot reaches this many
    /// nanoseconds: report typed bytes meanwhile, then the time.
    SleepUntil(u64),
    /// Copy the `len` bytes of the initramfs from `at` into user memory at
    /// `address`, the same way.
    CopyFileToUser { address: u64, at: usize, len: u64 },
    /// Zero this frame: it is about to be mapped into user space.
    ZeroFrame(u64),
    /// Write the process's page tables to their frames, and flush the TLB.
    SyncTables,
    /// Return from the syscall with this value in register x0.
    Return(i64),
    /// The process ended with this exit status.
    Exit(u8),
    /// The process called a syscall the kernel does not implement; log its
    /// number.
    Unimplemented(u64),
    /// The running process forked process `pid`: copy each pair's first
    /// frame into its second, then give `pid` the running process's
    /// registers, with x0 0, and with sp `sp` unless `sp` is 0.
    Fork { pid: u32, sp: u64, copies: Vec<(u64, u64)> },
    /// Process `pid` runs from now on: keep the registers of the process that
    /// ran if `save`, or forget them, as it exited; restore `pid`'s, and load
    /// the page tables the state's [`KernelState::tables`] gives.
    Switch { pid: u32, save: bool },
    /// No process can run: stop the kernel.
    Halt,
    /// Copy the `len` bytes of the initramfs from `at` into the kernel,
    /// then report them with [`Event::CopiedIn`].
    ReadFile { at: usize, len: u64 },
    /// Zero frame `frame`, then copy the `len` bytes of the initramfs from
    /// `from` into it, from byte `offset`; it holds code or data of a
    /// program `execve` loads.
    LoadPage { frame: u64, offset: u64, from: usize, len: u64 },
    /// Make frame `frame`'s bytes visible to instruction fetch: its page
    /// became executable.
    SyncInstructions(u64),
    /// Write `bytes` into frame `frame`, from byte `offset`; if `code`, they
    /// are instructions, which instruction fetch must then see.
    WriteFrame { frame: u64, offset: u64, bytes: Vec<u8>, code: bool },
    /// Process `pid`, which was not running, ended: forget its registers.
    Reap(u32),
    /// On the way back to user code, run the handler at `handler` for
    /// signal `sig`: write a signal frame below the stack pointer, with the
    /// registers user code returns to, the mask `mask` to restore, and the
    /// siginfo; then point the registers at the handler, with `sig` in x0,
    /// the siginfo's and context's addresses in x1 and x2 if `info`, the
    /// stack pointer at the frame, and `restorer` in x30; report how many
    /// bytes of the frame were written with [`Event::Copied`].
    Deliver { sig: u64, handler: u64, restorer: u64, mask: u64, info: bool },
    /// Run the syscall again: move the program counter back to it; x0 holds
    /// its first argument still.
    Restart,
    /// Return from a handler: restore every register, and the
    /// floating-point ones, from the signal frame at the stack pointer;
    /// report the mask it saved with [`Event::CopiedIn`], or no bytes if
    /// the frame is unreadable or invalid.
    SigReturn,
    /// The running process starts a new program: every register 0, but the
    /// stack pointer `sp`, and the program counter `entry`; load the page
    /// tables the state's [`KernelState::tables`] gives.
    Exec { entry: u64, sp: u64 },
}

/// A syscall waiting for the HAL to report on a copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pending {
    Nothing,
    /// A `write` of `asked` bytes from `address`, `done` of them written,
    /// to pipe `pipe` if one, else to the console.
    Write { address: u64, asked: u64, done: u64, pipe: Option<usize> },
    /// A `writev` that asked for its `count` segments' addresses and
    /// lengths, to pipe `pipe` if one, else to the console.
    WritevSegments { count: u64, pipe: Option<usize>, nonblock: bool },
    /// A `writev` writing its segments, which the state keeps: segment
    /// `next` is being copied from offset `off`, and the segments before it
    /// were written, `done` bytes; to pipe `pipe` if one, else to the
    /// console.
    WritevData { next: usize, off: u64, done: u64, pipe: Option<usize> },
    /// An `ioctl` writing a terminal's settings or window size, or a
    /// `uname` writing its record: `size` bytes, after which it returns 0.
    Fill { size: u64 },
    /// An `ioctl` reading new settings, which flush input if `flush`.
    TermiosIn { flush: bool },
    /// An `ioctl` reading a new window size.
    WinsizeIn,
    /// An `rt_sigprocmask` that asked for the new mask, which changes the
    /// mask as `how` says, then writes the old one to `oset`, unless null.
    SigmaskNew { how: u64, oset: u64 },
    /// An `rt_sigprocmask` writing the old mask.
    SigmaskOld,
    /// An `openat` that asked for up to `asked` bytes of its path.
    OpenPath { dirfd: u64, flags: u64, asked: u64 },
    /// A `read` copying `asked` bytes of the file open descriptor `fd`
    /// refers to, from offset `offset`.
    Read { fd: usize, offset: u64, asked: u64 },
    /// A `newfstatat` that asked for up to `asked` bytes of its path, to
    /// write the `stat` record to `buf`.
    StatPath { dirfd: u64, flags: u64, buf: u64, asked: u64 },
    /// A `newfstatat` or `fstat` writing a `stat` record.
    StatOut,
    /// A `getdents64` writing `total` bytes of records, after which open
    /// descriptor `fd` is at position `pos`.
    Dents { fd: usize, pos: u64, total: u64 },
    /// A `chdir`, `faccessat`, or `readlinkat` that asked for up to `asked`
    /// bytes of its path.
    PathFor { call: PathCall, asked: u64 },
    /// A `getcwd`, `readlinkat`, or console `read` writing `len` bytes,
    /// which it returns.
    Out { len: u64 },
    /// A `read` of the console, of up to `count` bytes into `buf`, waiting
    /// for a line.
    ConsoleRead { buf: u64, count: u64 },
    /// A `read` of the console copying the start of the oldest line, up to
    /// `count` bytes, which it takes from the terminal once copied.
    ConsoleOut { count: u64 },
    /// A `clock_gettime` waiting for the time, to write it to `buf`: the
    /// time since 1970 if `wall`, since boot otherwise.
    ClockRead { wall: bool, buf: u64 },
    /// A `gettimeofday` waiting for the time, to write it to `tv`, then a
    /// zero timezone to `tz` unless null.
    TodRead { tv: u64, tz: u64 },
    /// A `gettimeofday` writing the time, then a zero timezone to `tz`
    /// unless null.
    TodOut { tz: u64 },
    /// A `wait4` that collected child `pid`, writing its status, then the
    /// resource usage to `rusage` unless null.
    WaitStatus { pid: u32, rusage: u64 },
    /// A `wait4` that collected child `pid`, writing the resource usage.
    WaitUsage { pid: u32 },
    /// An `execve` that asked for up to `asked` bytes of its path, with its
    /// lists of arguments and of variables at `argv` and `envp`.
    ExecPath { argv: u64, envp: u64, asked: u64 },
    /// An `execve` that asked for entry `index` of its list of variables if
    /// `env`, or of arguments.
    ExecPointer { env: bool, index: u64 },
    /// An `execve` that asked for `asked` bytes from `at` of that entry's
    /// string.
    ExecString { env: bool, index: u64, at: u64, asked: u64 },
    /// An `rt_sigaction` that asked for signal `sig`'s new action, after
    /// which it writes the old one to `oact`, unless null.
    SigactionNew { sig: u64, oact: u64 },
    /// An `execve` that asked for its file's ELF header, and then for its
    /// program headers.
    ExecHeader,
    ExecTable { header: elf::Header },
    /// A `nanosleep` or `clock_nanosleep` waiting for its request: a time
    /// on the clock since 1970 if `wall`, absolute if `abs`.
    SleepRequest { wall: bool, abs: bool },
    /// A sleep waiting for the time, to set its deadline from its request
    /// of `ns` nanoseconds.
    SleepClock { ns: u64, wall: bool, abs: bool },
    /// A sleep until the time since boot reaches `deadline` nanoseconds.
    Sleeping { deadline: u64 },
    /// A `ppoll` that asked for its timeout, after which it fails with
    /// `EINVAL` if `bad`, or asks for the `nfds` entries at `fds`.
    PollTimeout { fds: u64, nfds: u64, bad: bool },
    /// A `ppoll` that asked for its `nfds` entries at `fds`, then waits up
    /// to `timeout` nanoseconds, or with no end if `None`.
    PollFds { fds: u64, nfds: u64, timeout: Option<u64> },
    /// A `ppoll` waiting for the time, to set its deadline `ns` nanoseconds
    /// later.
    PollClock { fds: u64, ns: u64 },
    /// A `ppoll` waiting for one of its entries to be ready, until the time
    /// since boot reaches `end` nanoseconds, or with no end if `None`.
    Polling { fds: u64, end: Option<u64> },
    /// A `sendfile` of up to `count` bytes of descriptor `fd`, asking for
    /// its offset at `ptr`; `ttou` if its writes raise `SIGTTOU`.
    SendOffset { fd: usize, ptr: u64, count: u64, ttou: bool, pipe: Option<usize>, nonblock: bool },
    /// A `sendfile` of `asked` bytes of descriptor `fd`, whose file's data
    /// starts at `at` in the initramfs, from offset `pos`, `done` sent,
    /// which writes the offset after them at `ptr` unless 0.
    SendData {
        fd: usize,
        start: usize,
        pos: u64,
        asked: u64,
        done: u64,
        ptr: u64,
        pipe: Option<usize>,
    },
    /// A `sendfile` that sent `total` bytes, writing back its offset.
    SendDone { total: u64 },
    /// A `pipe2` writing its descriptors, `rd` and `wr`.
    PipeFds { rd: usize, wr: usize },
    /// A `read` copying the first `asked` bytes of the pipe in slot `slot`
    /// to user memory, which leave the pipe once copied.
    PipeRead { slot: usize, asked: u64 },
    /// A `ppoll` that waited while another process ran, asking for its
    /// `nfds` entries at `fds` again: it ends if one returns events, or if
    /// `expired`, its end passed; otherwise it waits on, until `end`.
    PollAgain { fds: u64, nfds: u64, end: Option<u64>, expired: bool },
    /// An `ioctl` reading the console's new foreground process group.
    PgrpIn,
    /// A signal frame being written, for a handler to run.
    Frame,
    /// An `rt_sigreturn` restoring the registers of a signal frame.
    SigReturn,
    /// An `rt_sigsuspend` reading its mask.
    SuspendMask,
    /// An `rt_sigsuspend` waiting, with no other process to run, until a
    /// signal arrives; then the mask `saved` comes back once its handler
    /// returns.
    Suspended { saved: u64 },
    /// A `read`, `write`, `writev`, or `sendfile` of a pipe waiting, with
    /// no other process to run, until it can go on; then it runs again.
    PipeWait,
    /// A `ppoll` writing back the returned events of entry `entry` of those at
    /// `fds`, which the state keeps with them, after which it writes the
    /// next entry's, or returns `count`.
    PollOut { fds: u64, count: u64, entry: u64 },
}

/// What a path copied in is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathCall {
    Chdir,
    /// `faccessat` with `mode`'s bits `R_OK`, `W_OK`, and `X_OK`.
    Access { dirfd: u64, mode: u64 },
    /// `readlinkat`, writing at most `size` bytes to `buf`.
    Readlink { dirfd: u64, buf: u64, size: u64 },
}

/// The session whose controlling terminal the console is, and its
/// foreground process group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ctty {
    pub sid: u32,
    pub pgrp: u32,
}

/// What the core remembers between events: the running process.
pub struct KernelState {
    pending: Pending,
    /// The real and effective user and group IDs.
    uid: u32,
    euid: u32,
    gid: u32,
    egid: u32,
    /// The blocked signals: bit `n - 1` for signal `n`.
    blocked: u64,
    /// The frame allocator, and the process's memory, whose frames it
    /// allocated.
    frames: FrameAllocator,
    memory: Memory,
    /// The segments of the `writev` in progress, each an address and a
    /// length.
    segments: Vec<(u64, u64)>,
    /// The entries of the `ppoll` in progress, as user memory holds them.
    pollfds: Vec<u8>,
    /// The file tree, filled from the initramfs, and the initramfs's length.
    fs: Fs,
    initramfs_len: usize,
    /// The process's descriptors, and its current directory.
    files: Files,
    cwd: usize,
    /// The pipes, [`MAX_PIPES`] slots, each in use while an open file is
    /// one of its ends.
    pipes: Vec<Pipe>,
    /// The console's terminal.
    tty: Tty,
    /// The running process's ID, and its parent's.
    pid: u32,
    ppid: u32,
    /// The processes that are not running, the zombies, and the next
    /// process's ID.
    procs: Vec<Proc>,
    zombies: Vec<Zombie>,
    next_pid: u32,
    /// The frames the kernel holds: no process owns them.
    kernel: Ghost<ISet<u64>>,
    /// An `execve` in progress.
    exec: ExecCopy,
    /// The running process's signal actions.
    sigactions: SigActions,
    /// The running process's process group and session.
    job: Job,
    /// The session the console controls, if any.
    ctty: Option<Ctty>,
    /// The running process's pending signals: bit `n - 1` for signal `n`.
    signals: u64,
    /// The mask to restore once the handler about to run returns, after
    /// `rt_sigsuspend`, as Linux's `saved_sigmask`.
    saved: Option<u64>,
    /// Whether the running process continued since it last stopped, which a
    /// `wait4` with `WCONTINUED` reports once.
    continued: bool,
    /// The ticks of its time slice the running process has used.
    ticks: u64,
}

/// What an `execve` in progress has: its file and the path it was given,
/// the addresses of its lists, the arguments and variables copied so far,
/// their bytes with their zero bytes, and the string being copied.
pub struct ExecCopy {
    ino: usize,
    path: Vec<u8>,
    argv: u64,
    envp: u64,
    args: Vec<Vec<u8>>,
    env: Vec<Vec<u8>>,
    total: usize,
    cur: Vec<u8>,
}

/// What the processes keep true, with process `pid` running, child of
/// `ppid`, with `memory` and the descriptors of `files`:
/// - IDs: every process's is distinct, from 1, below `next_pid`; there are
///   fewer than [`MAX_PROCS`].
/// - Parents: `init` is alive, and every other process's parent is alive,
///   zombies' too.
/// - Frames: each process's memory fits the allocator, no two own a frame,
///   and the running process's others' frames are exactly the kernel's and
///   the other processes'.
/// - Open files: the other processes' descriptors refer to open files, and
///   account for every reference not the running process's.
pub open spec fn table_ok(
    pid: u32,
    ppid: u32,
    procs: Seq<Proc>,
    zombies: Seq<Zombie>,
    next_pid: u32,
    frames: FrameAllocator,
    memory: Memory,
    files: Files,
    fs: Fs,
    kernel: ISet<u64>,
) -> bool {
    &&& ids_ok(pid, procs, zombies, next_pid)
    &&& parents_ok(pid, ppid, procs, zombies)
    &&& memory_ok(procs, frames, memory, fs, kernel)
    &&& fds_ok(procs, files)
}

/// The IDs of [`table_ok`].
#[verifier::opaque]
pub open spec fn ids_ok(pid: u32, procs: Seq<Proc>, zombies: Seq<Zombie>, next_pid: u32) -> bool {
    &&& 1 <= pid < next_pid
    &&& procs.len() + zombies.len() < MAX_PROCS
    &&& forall|k: int|
        0 <= k < procs.len() ==> 1 <= #[trigger] procs[k].pid < next_pid && procs[k].pid != pid
    &&& forall|k: int|
        0 <= k < zombies.len() ==> 1 <= #[trigger] zombies[k].pid < next_pid && zombies[k].pid
            != pid
    &&& forall|k: int, l: int|
        0 <= k < procs.len() && 0 <= l < procs.len() && k != l ==> #[trigger] procs[k].pid
            != #[trigger] procs[l].pid
    &&& forall|k: int, l: int|
        0 <= k < zombies.len() && 0 <= l < zombies.len() && k != l ==> #[trigger] zombies[k].pid
            != #[trigger] zombies[l].pid
    &&& forall|k: int, l: int|
        0 <= k < procs.len() && 0 <= l < zombies.len() ==> #[trigger] procs[k].pid
            != #[trigger] zombies[l].pid
}

/// The parents of [`table_ok`].
#[verifier::opaque]
pub open spec fn parents_ok(pid: u32, ppid: u32, procs: Seq<Proc>, zombies: Seq<Zombie>) -> bool {
    &&& procs::alive(pid, procs, INIT)
    &&& pid == INIT || ppid != pid && procs::alive(pid, procs, ppid)
    &&& forall|k: int|
        0 <= k < procs.len() ==> #[trigger] procs[k].pid == INIT || procs[k].ppid != procs[k].pid
            && procs::alive(pid, procs, procs[k].ppid)
    &&& forall|k: int|
        0 <= k < zombies.len() ==> procs::alive(pid, procs, #[trigger] zombies[k].ppid)
}

/// The frames, and the current directories, of [`table_ok`].
#[verifier::opaque]
pub open spec fn memory_ok(
    procs: Seq<Proc>,
    frames: FrameAllocator,
    memory: Memory,
    fs: Fs,
    kernel: ISet<u64>,
) -> bool {
    &&& forall|k: int|
        0 <= k < procs.len() ==> (#[trigger] procs[k]).memory.wf() && procs[k].memory.fits(frames)
            && fs.is_dir(procs[k].cwd as int)
    &&& forall|k: int, f: u64|
        0 <= k < procs.len() && #[trigger] procs[k].memory.owns(f) ==> !memory.owns(f)
            && !kernel.contains(f)
    &&& forall|k: int, l: int, f: u64|
        0 <= k < procs.len() && 0 <= l < procs.len() && k != l && #[trigger] procs[k].memory.owns(f)
            ==> !#[trigger] procs[l].memory.owns(f)
    &&& forall|f: u64| #[trigger]
        memory.others(frames).contains(f) <==> kernel.contains(f) || procs::owned_by(procs, f)
}

/// The open files of [`table_ok`].
#[verifier::opaque]
pub open spec fn fds_ok(procs: Seq<Proc>, files: Files) -> bool {
    &&& forall|k: int| 0 <= k < procs.len() ==> (#[trigger] procs[k]).fds.wf()
    &&& forall|k: int, d: int|
        0 <= k < procs.len() && 0 <= d < MAX_FDS && #[trigger] procs[k].fds.fd(d) is Some
            ==> procs[k].fds.fd(d).unwrap().file < MAX_FDS && files.file(
            procs[k].fds.fd(d).unwrap().file as int,
        ) is Some
    &&& forall|i: int| 0 <= i < MAX_FDS ==> #[trigger] files.others(i) == procs::shared(procs, i)
}

/// A change to the running process's memory that leaves its others' frames
/// as they were keeps [`table_ok`].
proof fn lemma_table_memory(
    pid: u32,
    ppid: u32,
    procs: Seq<Proc>,
    zombies: Seq<Zombie>,
    next_pid: u32,
    frames: FrameAllocator,
    memory: Memory,
    files: Files,
    fs: Fs,
    kernel: ISet<u64>,
    frames2: FrameAllocator,
    memory2: Memory,
)
    requires
        table_ok(pid, ppid, procs, zombies, next_pid, frames, memory, files, fs, kernel),
        memory.fits(frames),
        memory2.fits(frames2),
        memory2.others(frames2) == memory.others(frames),
        frames2.frames() == frames.frames(),
    ensures
        table_ok(pid, ppid, procs, zombies, next_pid, frames2, memory2, files, fs, kernel),
{
    reveal(ids_ok);
    reveal(parents_ok);
    reveal(memory_ok);
    reveal(fds_ok);
    assert forall|k: int| 0 <= k < procs.len() implies (#[trigger] procs[k]).memory.fits(frames2)
        && forall|f: u64| #[trigger] memory2.owns(f) ==> !procs[k].memory.owns(f) by {
        assert forall|f: u64| #[trigger] memory.owns(f) implies !procs[k].memory.owns(f) by {
            if procs[k].memory.owns(f) {
                assert(!memory.owns(f));
            }
        }
        Memory::lemma_shared(memory, memory2, procs[k].memory, frames, frames2);
    }
    assert forall|k: int, f: u64|
        0 <= k < procs.len() && #[trigger] procs[k].memory.owns(f) implies !memory2.owns(f)
        && !kernel.contains(f) by {
        assert(procs[k].memory.fits(frames2));
    }
}

/// A change to the running process's descriptors and the open files that
/// leaves the other processes' references as they were keeps
/// [`table_ok`].
proof fn lemma_table_files(
    pid: u32,
    ppid: u32,
    procs: Seq<Proc>,
    zombies: Seq<Zombie>,
    next_pid: u32,
    frames: FrameAllocator,
    memory: Memory,
    files: Files,
    fs: Fs,
    kernel: ISet<u64>,
    files2: Files,
)
    requires
        table_ok(pid, ppid, procs, zombies, next_pid, frames, memory, files, fs, kernel),
        files2.wf(),
        super::files::same_others(files, files2),
    ensures
        table_ok(pid, ppid, procs, zombies, next_pid, frames, memory, files2, fs, kernel),
{
    reveal(ids_ok);
    reveal(parents_ok);
    reveal(memory_ok);
    reveal(fds_ok);
    assert forall|k: int, d: int|
        0 <= k < procs.len() && 0 <= d < MAX_FDS && #[trigger] procs[k].fds.fd(
            d,
        ) is Some implies files2.file(procs[k].fds.fd(d).unwrap().file as int) is Some by {
        let i = procs[k].fds.fd(d).unwrap().file as int;
        assert(procs[k].fds.wf());
        procs[k].fds.lemma_held(d);
        assert forall|j: int| 0 <= j < procs.len() implies (#[trigger] procs[j]).fds.wf() by {}
        super::procs::lemma_shared_bound(procs, i);
        assert(files.others(i) == procs::shared(procs, i));
        assert(files2.others(i) == files.others(i));
        files2.lemma_shared_open(i);
    }
}

/// Whether the `len` bytes from `address` all lie in user space: Linux's
/// `access_ok`.
pub open spec fn user_range(address: u64, len: u64) -> bool {
    address as int + len as int <= USER_LIMIT as int
}

/// The bytes the next copy of a `write` or `writev` asks for, of `left`.
pub open spec fn chunk(left: u64) -> u64 {
    if left <= CHUNK {
        left
    } else {
        CHUNK
    }
}

/// Whether terminal `u` is `t` after writing `bytes`: the columns moved as
/// [`tty::out`] says, sending `sent`, and nothing else changed.
pub open spec fn wrote(t: Tty, u: Tty, bytes: Seq<u8>, sent: Seq<u8>) -> bool {
    let (s, col, canon) = tty::out(t.settings(), t.column(), t.canon(), bytes);
    &&& sent == s
    &&& u.column() == col && u.canon() == canon
    &&& u.settings() == t.settings() && u.window() == t.window() && u.line() == t.line()
        && u.lines() == t.lines()
    &&& u.cooked() == t.cooked() && u.taken() == t.taken()
}

/// What the copy of the next `got` bytes of a `write` or `writev`, which
/// asked for `want`, leads to, `total` bytes written: pipe `pipe` gets
/// them, if one, else the console, processed; then, after a short copy or
/// at the end, the call returns the bytes written, or `EFAULT` if none
/// were; otherwise the next copy, `next`, follows, with pending `then`.
pub open spec fn wrote_chunk(
    a: KernelState,
    b: KernelState,
    bytes: Seq<u8>,
    got: int,
    want: int,
    total: int,
    end: bool,
    next: Action,
    then: Pending,
    pipe: Option<usize>,
    actions: Seq<Action>,
) -> bool {
    &&& match pipe {
        None => {
            &&& actions.len() == 2 && b.pipes() == a.pipes()
            &&& actions[0] matches Action::Console(sent) && wrote(
                a.tty(),
                b.tty(),
                bytes.take(got),
                sent@,
            )
        },
        Some(p) => actions.len() == 1 && b.tty() == a.tty() && appended(
            a,
            b,
            p as int,
            bytes.take(got),
        ),
    }
    &&& if got < want || end {
        actions.last() == Action::Return(
            if total == 0 {
                (-EFAULT) as i64
            } else {
                total as i64
            },
        ) && b.pending() == Pending::Nothing
    } else {
        actions.last() == next && b.pending() == then
    }
}

/// Whether `b` has `a`'s pipes but pipe `p`, with `bytes` after its own.
pub open spec fn appended(a: KernelState, b: KernelState, p: int, bytes: Seq<u8>) -> bool {
    &&& b.pipes().len() == a.pipes().len()
    &&& b.pipes()[p].bytes() == a.pipes()[p].bytes() + bytes
    &&& b.pipes()[p].uid == a.pipes()[p].uid && b.pipes()[p].gid == a.pipes()[p].gid
    &&& forall|q: int|
        0 <= q < a.pipes().len() && q != p ==> #[trigger] b.pipes()[q] == a.pipes()[q]
}

/// What a write to a pipe with no read end open does, as Linux's
/// `pipe_write`: `SIGPIPE` to the caller, as `send_sig` sends it, which
/// ends it unless it is caught, blocked, or ignored; then `EPIPE`.
pub open spec fn epipe_spec(a: KernelState, b: KernelState, actions: Seq<Action>) -> bool {
    let init = a.pid() == INIT;
    let signals = sent(a.signals(), discards(a.blocked(), a.sigactions(), init, SIGPIPE), SIGPIPE);
    let (rest, fatal) = delivery(signals, a.blocked(), a.sigactions(), init, 1);
    match fatal {
        Some(s) => exit_spec(a, b, s as u16, actions),
        None => actions == seq![Action::Return((-EPIPE) as i64)] && b == a.with_mask(
            a.blocked(),
            rest,
        ),
    }
}

/// What a `write` of `len` bytes, more than none, from `address` to pipe
/// `p`'s write end does, as Linux's `pipe_write`: at most `MAX_RW_COUNT`;
/// with no read end open, as [`epipe_spec`] says; otherwise it copies in
/// as many as fit, as [`pipe::fits`] says, or, with none, waits, or gives
/// `EAGAIN` if `nonblock`.
pub open spec fn pipe_write_spec(
    a: KernelState,
    b: KernelState,
    p: int,
    address: u64,
    len: u64,
    nonblock: bool,
    actions: Seq<Action>,
) -> bool {
    let n = if len <= MAX_RW_COUNT {
        len
    } else {
        MAX_RW_COUNT
    };
    let k = pipe::fits(a.pipes()[p].bytes().len() as u64, n);
    if !pipe::has_end(a.files(), p, false) {
        epipe_spec(a, b, actions)
    } else if k == 0 && nonblock {
        refused(a, b, EAGAIN, actions)
    } else if k == 0 {
        // It waits, then runs again.
        actions == seq![Action::Block] && b == a.with_pending(Pending::PipeWait)
    } else {
        &&& actions == seq![Action::CopyFromUser { address, len: chunk(k), to: Sink::Kernel }]
        &&& b == a.with_pending(
            Pending::Write { address, asked: k, done: 0, pipe: Some(p as usize) },
        )
    }
}

/// The first `k` bytes of `segments`: the segments that end before, and
/// the part of the next up to it.
pub open spec fn cut(segments: Seq<(u64, u64)>, k: int) -> Seq<(u64, u64)>
    decreases segments.len(),
{
    if segments.len() == 0 || k <= 0 {
        Seq::empty()
    } else if k <= segments[0].1 {
        seq![(segments[0].0, k as u64)]
    } else {
        seq![segments[0]] + cut(segments.drop_first(), k - segments[0].1)
    }
}

/// The total from `from` to `to` is the total to `mid` and the total from
/// it.
proof fn lemma_total_split_at(segments: Seq<(u64, u64)>, from: int, mid: int, to: int)
    requires
        from <= mid <= to,
    ensures
        total(segments, from, to) == total(segments, from, mid) + total(segments, mid, to),
    decreases mid - from,
{
    if from < mid {
        lemma_total_split_at(segments, from + 1, mid, to);
    }
}

/// The total to `to + 1` is the total to `to` and segment `to`'s length.
proof fn lemma_total_split_last(segments: Seq<(u64, u64)>, from: int, to: int)
    requires
        from <= to,
    ensures
        total(segments, from, to + 1) == total(segments, from, to) + segments[to].1,
{
    lemma_total_split_at(segments, from, to, to + 1);
    assert(total(segments, to + 1, to + 1) == 0);
}

/// The total of segments after a first is theirs.
proof fn lemma_total_shift(x: (u64, u64), t: Seq<(u64, u64)>, from: int, to: int)
    requires
        0 <= from <= to <= t.len(),
    ensures
        total(seq![x] + t, from + 1, to + 1) == total(t, from, to),
    decreases to - from,
{
    if from < to {
        lemma_total_shift(x, t, from + 1, to);
        assert((seq![x] + t)[from + 1] == t[from]);
    }
}

/// The first `k` bytes of segments that hold more are segments in user
/// space, none empty, at most as many, that hold `k`, from the same start.
#[verifier::spinoff_prover]
proof fn lemma_cut(segments: Seq<(u64, u64)>, k: int)
    requires
        segments_ok(segments),
        0 < k <= total(segments, 0, segments.len() as int),
    ensures
        segments_ok(cut(segments, k)),
        0 < cut(segments, k).len() <= segments.len(),
        total(cut(segments, k), 0, cut(segments, k).len() as int) == k,
        cut(segments, k)[0].0 == segments[0].0,
    decreases segments.len(),
{
    let n = segments.len() as int;
    if n == 0 {
        assert(total(segments, 0, 0) == 0);
    }
    let c = cut(segments, k);
    if k <= segments[0].1 {
        assert(user_range(segments[0].0, segments[0].1));
        assert(total(c, 1, 1) == 0);
    } else {
        let t = segments.drop_first();
        assert(segments =~= seq![segments[0]] + t);
        lemma_total_shift(segments[0], t, 0, n - 1);
        assert forall|j: int| 0 <= j < t.len() implies user_range(#[trigger] t[j].0, t[j].1)
            && t[j].1 > 0 by {
            assert(t[j] == segments[j + 1]);
        }
        lemma_cut(t, k - segments[0].1);
        let r = cut(t, k - segments[0].1);
        assert(c == seq![segments[0]] + r);
        lemma_total_shift(segments[0], r, 0, r.len() as int);
        assert forall|j: int| 0 <= j < c.len() implies user_range(#[trigger] c[j].0, c[j].1)
            && c[j].1 > 0 by {
            if j > 0 {
                assert(c[j] == r[j - 1]);
            }
        }
    }
}

/// What a `writev` does with its `segments`, kept, more than none: to the
/// console, if `pipe` is `None`, it copies in the first; to a pipe's write
/// end, as [`pipe_write_spec`] says of their total, the segments cut to
/// as many bytes as fit, as [`cut`] says.
pub open spec fn writev_to(
    a: KernelState,
    b: KernelState,
    segments: Seq<(u64, u64)>,
    pipe: Option<usize>,
    nonblock: bool,
    actions: Seq<Action>,
) -> bool {
    match pipe {
        None => {
            &&& actions == seq![
                Action::CopyFromUser {
                    address: segments[0].0,
                    len: chunk(segments[0].1),
                    to: Sink::Kernel,
                },
            ]
            &&& b.pending() == Pending::WritevData { next: 0, off: 0, done: 0, pipe: None }
            &&& b.segments() == segments && b.blocked() == a.blocked()
        },
        Some(p) => {
            let k = pipe::fits(
                a.pipes()[p as int].bytes().len() as u64,
                total(segments, 0, segments.len() as int) as u64,
            );
            let s = cut(segments, k as int);
            if !pipe::has_end(a.files(), p as int, false) {
                epipe_spec(a.with_pending(Pending::Nothing), b, actions)
            } else if k == 0 && nonblock {
                &&& actions == seq![Action::Return((-EAGAIN) as i64)]
                &&& b.pending() == Pending::Nothing && b.blocked() == a.blocked()
            } else if k == 0 {
                &&& actions == seq![Action::Block]
                &&& b.pending() == Pending::PipeWait && b.blocked() == a.blocked()
            } else {
                &&& actions == seq![
                    Action::CopyFromUser { address: s[0].0, len: chunk(s[0].1), to: Sink::Kernel },
                ]
                &&& b.pending() == Pending::WritevData { next: 0, off: 0, done: 0, pipe }
                &&& b.segments() == s && b.blocked() == a.blocked()
            }
        },
    }
}

/// What a `writev` in progress keeps true: every segment lies in user space,
/// is not empty, and they total at most `MAX_RW_COUNT` bytes; segment `next`
/// is one of them; and `done` counts the bytes of the segments before it.
pub open spec fn writev_ok(segments: Seq<(u64, u64)>, next: int, done: u64) -> bool {
    &&& 0 <= next < segments.len() <= UIO_MAXIOV
    &&& forall|i: int|
        0 <= i < segments.len() ==> user_range(#[trigger] segments[i].0, segments[i].1)
            && segments[i].1 > 0
    &&& done as int + total(segments, next, segments.len() as int) <= MAX_RW_COUNT
}

/// The total length of segments `from` to `to - 1`.
pub open spec fn total(segments: Seq<(u64, u64)>, from: int, to: int) -> int
    decreases to - from,
{
    if from >= to {
        0
    } else {
        segments[from].1 + total(segments, from + 1, to)
    }
}

/// Segment `k` of an `iovec` array: its address and its length, each a
/// little-endian 64-bit number.
pub open spec fn iovec(bytes: Seq<u8>, k: int) -> (u64, u64) {
    (
        le_value(bytes.subrange(16 * k, 16 * k + 8)),
        le_value(bytes.subrange(16 * k + 8, 16 * k + 16)),
    )
}

/// The segments `writev` keeps, from segment `k` of the `count` in `bytes`
/// on, with `sum` bytes kept before it, by Linux's rules: a segment outside
/// user space ends the list; each is cut so the total stays within
/// `MAX_RW_COUNT`; an empty one, as cut, is skipped.
pub open spec fn kept(bytes: Seq<u8>, count: int, k: int, sum: int) -> Seq<(u64, u64)>
    decreases count - k,
{
    if k >= count {
        Seq::empty()
    } else {
        let (base, len) = iovec(bytes, k);
        if !user_range(base, len) {
            Seq::empty()
        } else {
            let cut = if len <= MAX_RW_COUNT - sum {
                len as int
            } else {
                MAX_RW_COUNT - sum
            };
            let rest = kept(bytes, count, k + 1, sum + cut);
            if cut > 0 {
                seq![(base, cut as u64)] + rest
            } else {
                rest
            }
        }
    }
}

/// What `writev` makes of its `count` segments in `bytes`: EINVAL if any
/// length is negative as a signed number; EFAULT if the first segment lies
/// outside user space; otherwise the segments it keeps.
pub open spec fn writev_plan(bytes: Seq<u8>, count: int) -> Result<Seq<(u64, u64)>, i64> {
    if exists|k: int| 0 <= k < count && #[trigger] iovec(bytes, k).1 > 0x7fff_ffff_ffff_ffff {
        Err((-EINVAL) as i64)
    } else if !user_range(iovec(bytes, 0).0, iovec(bytes, 0).1) {
        Err((-EFAULT) as i64)
    } else {
        Ok(kept(bytes, count, 0, 0))
    }
}

/// What starting a `writev` on its segments does: a return, or the copy of
/// the first segment kept, the rest waiting in the state.
pub open spec fn writev_started(
    a: KernelState,
    b: KernelState,
    bytes: Seq<u8>,
    count: int,
    pipe: Option<usize>,
    nonblock: bool,
    actions: Seq<Action>,
) -> bool {
    match writev_plan(bytes, count) {
        Err(error) => actions == seq![Action::Return(error)] && b.pending() == Pending::Nothing
            && b.blocked() == a.blocked(),
        Ok(segments) => if segments.len() == 0 {
            actions == seq![Action::Return(0)] && b.pending() == Pending::Nothing && b.blocked()
                == a.blocked()
        } else {
            writev_to(a, b, segments, pipe, nonblock, actions)
        },
    }
}

/// The little-endian bytes of `v`.
pub open spec fn le_bytes(v: u64) -> Seq<u8> {
    seq![
        (v & 0xff) as u8,
        ((v >> 8u64) & 0xff) as u8,
        ((v >> 16u64) & 0xff) as u8,
        ((v >> 24u64) & 0xff) as u8,
        ((v >> 32u64) & 0xff) as u8,
        ((v >> 40u64) & 0xff) as u8,
        ((v >> 48u64) & 0xff) as u8,
        ((v >> 56u64) & 0xff) as u8,
    ]
}

/// The number the first 8 bytes of `b` hold, little-endian.
pub open spec fn le_value(b: Seq<u8>) -> u64 {
    (b[0] as u64) | ((b[1] as u64) << 8u64) | ((b[2] as u64) << 16u64) | ((b[3] as u64) << 24u64)
        | ((b[4] as u64) << 32u64) | ((b[5] as u64) << 40u64) | ((b[6] as u64) << 48u64) | ((
    b[7] as u64) << 56u64)
}

/// The mask `rt_sigprocmask` sets, from the mask `old`, the way `how`, and
/// the requested set `set`, from which SIGKILL and SIGSTOP are dropped; or
/// `None` for an unknown `how`.
pub open spec fn new_mask(old: u64, how: u64, set: u64) -> Option<u64> {
    let set = set & !UNBLOCKABLE;
    if how == SIG_BLOCK {
        Some(old | set)
    } else if how == SIG_UNBLOCK {
        Some(old & !set)
    } else if how == SIG_SETMASK {
        Some(set)
    } else {
        None
    }
}

/// The bytes of action `a`, computed.
fn sigaction_bytes_of(a: SigAction) -> (r: Vec<u8>)
    ensures
        r@ == sigaction_bytes(a),
{
    let mut r = le_bytes_of(a.handler);
    let mut flags = le_bytes_of(a.flags);
    let mut restorer = le_bytes_of(a.restorer);
    let mut mask = le_bytes_of(a.mask);
    r.append(&mut flags);
    r.append(&mut restorer);
    r.append(&mut mask);
    r
}

/// The actions `actions` leave after `execve`.
fn exec_actions(actions: &SigActions) -> (r: SigActions)
    ensures
        forall|i: int| 0 <= i < 64 ==> #[trigger] r@[i] == exec_action(actions@[i]),
{
    let mut r = [SIG_DFL;64];
    let mut i = 0;
    while i < 64
        invariant
            i <= 64,
            r@.len() == 64,
            forall|j: int| 0 <= j < i ==> #[trigger] r@[j] == exec_action(actions@[j]),
        decreases 64 - i,
    {
        let handler = if actions[i].handler == SIG_IGN {
            SIG_IGN
        } else {
            0
        };
        r[i] = SigAction { handler, flags: 0, restorer: 0, mask: 0 };
        i += 1;
    }
    r
}

fn le_bytes_of(v: u64) -> (r: Vec<u8>)
    ensures
        r@ == le_bytes(v),
{
    let mut r = Vec::new();
    r.push((v & 0xff) as u8);
    r.push(((v >> 8u64) & 0xff) as u8);
    r.push(((v >> 16u64) & 0xff) as u8);
    r.push(((v >> 24u64) & 0xff) as u8);
    r.push(((v >> 32u64) & 0xff) as u8);
    r.push(((v >> 40u64) & 0xff) as u8);
    r.push(((v >> 48u64) & 0xff) as u8);
    r.push(((v >> 56u64) & 0xff) as u8);
    assert(r@ =~= le_bytes(v));
    r
}

impl KernelState {
    pub closed spec fn wf(&self) -> bool {
        &&& self.base_wf()
        &&& table_ok(
            self.pid,
            self.ppid,
            self.procs@,
            self.zombies@,
            self.next_pid,
            self.frames,
            self.memory,
            self.files,
            self.fs,
            self.kernel@,
        )
    }

    /// What an `execve` in progress keeps true: its file is a regular one,
    /// and its strings are within its limits.
    closed spec fn exec_ok(&self) -> bool {
        &&& self.exec.args@.len() <= super::stack::MAX_STRINGS
        &&& self.exec.env@.len() <= super::stack::MAX_STRINGS
        &&& self.exec.total <= ARG_MAX
        &&& self.exec.cur@.len() < MAX_ARG_STRLEN
        &&& self.pending matches Pending::ExecPath { asked, .. } ==> asked <= PATH_MAX
        &&& self.pending matches Pending::ExecString { at, asked, .. } ==> asked <= PAGE && at
            < USER_LIMIT
        &&& (self.pending is ExecPointer || self.pending is ExecString || self.pending is ExecHeader
            || self.pending is ExecTable) ==> self.exec.ino < self.fs.len() && self.fs.inode(
            self.exec.ino as int,
        ).kind == Kind::Regular
        &&& ((self.pending matches Pending::ExecPointer { env, .. } && env) || (
        self.pending matches Pending::ExecString { env, .. } && env) || self.pending is ExecHeader
            || self.pending is ExecTable) ==> self.exec.args@.len() >= 1
        &&& self.pending matches Pending::ExecTable { header } ==> header.phnum <= elf::MAX_PHNUM
            && header.phoff <= u64::MAX - elf::MAX_PHNUM * elf::PHENT
    }

    /// What the running process keeps true, apart from the processes.
    closed spec fn base_wf(&self) -> bool {
        &&& signals_ok(self.signals, self.blocked, self.sigactions@, self.pid, self.procs@)
        &&& self.memory.wf()
        &&& self.memory.fits(self.frames)
        &&& self.ticks < QUANTUM
        &&& self.segments@.len() <= UIO_MAXIOV
        &&& self.pending matches Pending::Write { address, asked, done, .. } ==> asked
            <= MAX_RW_COUNT && done < asked && user_range(address, asked)
        &&& self.pending matches Pending::WritevSegments { count, .. } ==> 1 <= count <= UIO_MAXIOV
        &&& self.pending matches Pending::WritevSegments { pipe: Some(p), .. } ==> p < MAX_PIPES
        &&& self.pending matches Pending::Write { asked, done, pipe: Some(p), .. } ==> p < MAX_PIPES
            && self.pipes@[p as int].bytes().len() + asked - done <= PIPE_SIZE
        &&& self.pending matches Pending::WritevData { next, off, pipe: Some(p), .. } ==> p
            < MAX_PIPES && self.pipes@[p as int].bytes().len() + total(
            self.segments@,
            next as int,
            self.segments@.len() as int,
        ) - off <= PIPE_SIZE
        &&& self.pending matches Pending::PollTimeout { nfds, bad, .. } ==> bad || nfds <= MAX_FDS
        &&& self.pending matches Pending::PollFds { fds, nfds, .. } ==> nfds <= MAX_FDS
            && user_range(fds, (8 * nfds) as u64)
        &&& self.pending matches Pending::PollAgain { fds, nfds, .. } ==> nfds <= MAX_FDS
            && user_range(fds, (8 * nfds) as u64)
        &&& self.pending matches Pending::SendOffset { pipe: Some(p), .. } ==> p < MAX_PIPES
        &&& self.pending matches Pending::SendData { asked, done, pipe: Some(p), .. } ==> p
            < MAX_PIPES && self.pipes@[p as int].bytes().len() + asked - done <= PIPE_SIZE
        &&& self.pending matches Pending::SendData { start, pos, asked, done, .. } ==> asked
            <= MAX_RW_COUNT && done < asked && start + pos + asked <= self.initramfs_len
        &&& self.pollfds@.len() <= 8 * MAX_FDS
        &&& self.pending matches Pending::PollClock { fds, .. } ==> self.pollfds@.len() == 0
            || user_range(fds, self.pollfds@.len() as u64)
        &&& self.pending matches Pending::Polling { fds, .. } ==> self.pollfds@.len() == 0
            || user_range(fds, self.pollfds@.len() as u64)
        &&& self.pending matches Pending::PollOut { fds, entry, .. } ==> 8 * entry + 8
            <= self.pollfds@.len() && user_range(fds, self.pollfds@.len() as u64)
        &&& self.pending matches Pending::WritevData { next, off, done, .. } ==> writev_ok(
            self.segments@,
            next as int,
            done,
        ) && off < self.segments@[next as int].1
        &&& self.tty.wf()
        &&& self.fs.wf()
        &&& self.fs.named_all()
        &&& self.fs.files_in(self.initramfs_len as int)
        &&& self.fs.is_dir(self.cwd as int)
        &&& self.files.wf()
        &&& file::files_ok(self.fs, self.files)
        &&& self.pipes@.len() == MAX_PIPES
        &&& forall|p: int| 0 <= p < MAX_PIPES ==> #[trigger] self.pipes@[p].ok()
        &&& self.pending matches Pending::OpenPath { asked, .. } ==> asked <= PATH_MAX
        &&& self.exec_ok()
        &&& self.pending matches Pending::PipeRead { slot: pipe, asked } ==> pipe < MAX_PIPES
            && asked <= self.pipes@[pipe as int].bytes().len()
        &&& self.pending matches Pending::Read { offset, asked, .. } ==> offset + asked <= u64::MAX
            && asked <= MAX_RW_COUNT
        &&& self.pending matches Pending::Out { len } ==> len <= 0x7fff_ffff
        &&& self.pending matches Pending::ConsoleRead { count, .. } ==> 0 < count <= MAX_RW_COUNT
        &&& self.pending matches Pending::ConsoleOut { count } ==> 0 < count <= MAX_RW_COUNT
        &&& self.pending matches Pending::PathFor { call: PathCall::Readlink { size, .. }, .. }
            ==> size <= 0x7fff_ffff
    }

    /// The console's terminal.
    pub closed spec fn tty(&self) -> Tty {
        self.tty
    }

    /// The file tree.
    pub closed spec fn fs(&self) -> Fs {
        self.fs
    }

    /// The process's descriptors.
    pub closed spec fn files(&self) -> Files {
        self.files
    }

    /// The pipes.
    pub closed spec fn pipes(&self) -> Seq<Pipe> {
        self.pipes@
    }

    /// Whether `other` is this state but for the descriptors, the pipes,
    /// and what is pending.
    pub closed spec fn but_files_pipes(self, other: KernelState) -> bool {
        other == KernelState {
            files: other.files,
            pipes: other.pipes,
            pending: other.pending,
            ..self
        }
    }

    /// This state, with `other`'s processes.
    pub closed spec fn with_procs_of(self, other: KernelState) -> KernelState {
        KernelState { procs: other.procs, ..self }
    }

    /// This state, with `other`'s pipes.
    pub closed spec fn with_pipes_of(self, other: KernelState) -> KernelState {
        KernelState { pipes: other.pipes, ..self }
    }

    /// Whether `other` is this state but for the pipes and what is pending.
    pub closed spec fn but_pipes(self, other: KernelState) -> bool {
        other == KernelState { pipes: other.pipes, pending: other.pending, ..self }
    }

    /// Whether `other` is this state but for the descriptors and what is
    /// pending.
    pub closed spec fn but_files(self, other: KernelState) -> bool {
        other == KernelState { files: other.files, pending: other.pending, ..self }
    }

    /// The process's current directory.
    pub closed spec fn cwd(&self) -> int {
        self.cwd as int
    }

    /// The initramfs's length.
    pub closed spec fn initramfs_len(&self) -> int {
        self.initramfs_len as int
    }

    /// The credentials file accesses use: the effective IDs.
    pub closed spec fn creds(&self) -> Creds {
        Creds { uid: self.euid, gid: self.egid }
    }

    /// The syscall waiting on a copy.
    pub closed spec fn pending(&self) -> Pending {
        self.pending
    }

    /// The blocked signals.
    pub closed spec fn blocked(&self) -> u64 {
        self.blocked
    }

    /// The segments of the `writev` in progress.
    pub closed spec fn segments(&self) -> Seq<(u64, u64)> {
        self.segments@
    }

    /// The entries of the `ppoll` in progress.
    pub closed spec fn pollfds(&self) -> Seq<u8> {
        self.pollfds@
    }

    /// The process's memory.
    pub closed spec fn memory(&self) -> Memory {
        self.memory
    }

    /// The frame allocator.
    pub closed spec fn frames(&self) -> FrameAllocator {
        self.frames
    }

    /// The running process's ID, and its parent's.
    pub closed spec fn pid(&self) -> u32 {
        self.pid
    }

    pub closed spec fn ppid(&self) -> u32 {
        self.ppid
    }

    /// The processes that are not running, the zombies, and the next
    /// process's ID.
    pub closed spec fn procs(&self) -> Seq<Proc> {
        self.procs@
    }

    pub closed spec fn zombies(&self) -> Seq<Zombie> {
        self.zombies@
    }

    pub closed spec fn next_pid(&self) -> u32 {
        self.next_pid
    }

    /// The running process's signal actions.
    pub closed spec fn sigactions(&self) -> Seq<SigAction> {
        self.sigactions@
    }

    /// The running process's process group and session.
    pub closed spec fn job(&self) -> Job {
        self.job
    }

    /// The ticks of its time slice the running process has used.
    pub closed spec fn ticks(&self) -> u64 {
        self.ticks
    }

    /// This state, with `ticks` used of the running process's time slice.
    pub closed spec fn with_ticks(self, ticks: u64) -> KernelState {
        KernelState { ticks, ..self }
    }

    /// Whether `other` is this state but for the processes not running.
    pub closed spec fn but_procs(self, other: KernelState) -> bool {
        other == KernelState { procs: other.procs, ..self }
    }

    /// Whether `other` is this state but for the terminal.
    pub closed spec fn but_tty(self, other: KernelState) -> bool {
        other == KernelState { tty: other.tty, ..self }
    }

    /// This state, with the terminal `tty`.
    pub closed spec fn with_tty(self, tty: Tty) -> KernelState {
        KernelState { tty, ..self }
    }

    /// The running process's pending signals.
    pub closed spec fn signals(&self) -> u64 {
        self.signals
    }

    /// The mask to restore once the handler about to run returns.
    pub closed spec fn saved(&self) -> Option<u64> {
        self.saved
    }

    /// Whether the running process continued since it last stopped.
    pub closed spec fn continued(&self) -> bool {
        self.continued
    }

    /// This state, with `saved` the mask to restore.
    pub closed spec fn with_saved(self, saved: Option<u64>) -> KernelState {
        KernelState { saved, ..self }
    }

    /// The session the console controls, and its foreground process group.
    pub closed spec fn ctty(&self) -> Option<Ctty> {
        self.ctty
    }

    /// This state, with no copy pending, and the running process blocking
    /// `blocked`, with `signals` pending.
    pub closed spec fn with_mask(self, blocked: u64, signals: u64) -> KernelState {
        KernelState { blocked, signals, pending: Pending::Nothing, ..self }
    }

    /// This state, with `pending` pending.
    pub closed spec fn with_pending(self, pending: Pending) -> KernelState {
        KernelState { pending, ..self }
    }

    /// This state, with the console controlling `ctty`.
    pub closed spec fn with_ctty(self, ctty: Option<Ctty>) -> KernelState {
        KernelState { ctty, ..self }
    }

    /// The file of the `execve` in progress.
    pub closed spec fn exec_file(&self) -> int {
        self.exec.ino as int
    }

    /// The real and effective user and group IDs.
    pub closed spec fn ids(&self) -> (u32, u32, u32, u32) {
        (self.uid, self.euid, self.gid, self.egid)
    }

    /// The state of a process running as root, with no signal blocked,
    /// with `memory`, whose frames `frames` allocated, and the file tree
    /// `fs` from an initramfs of
    /// `initramfs_len` bytes. Its current directory is the root, and, as
    /// Linux does for init, it has `/dev/console` open for reading and
    /// writing on descriptors 0, 1, and 2, if the tree has it.
    pub(in crate::core) fn new(
        frames: FrameAllocator,
        memory: Memory,
        fs: Fs,
        initramfs_len: usize,
    ) -> (r: Self)
        requires
            memory.wf(),
            memory.fits(frames),
            fs.wf(),
            fs.named_all(),
            fs.files_in(initramfs_len as int),
        ensures
            r.wf(),
            r.pending() == Pending::Nothing,
            r.ids() == (0u32, 0u32, 0u32, 0u32),
            r.fs() == fs,
            r.cwd() == ROOT,
    {
        let mut files = Files::new();
        let ghost fresh = files;
        let root = Creds { uid: 0, gid: 0 };
        proof {
            fs.lemma_root_is_its_own_parent();
        }
        let console = [0x2fu8, 0x64, 0x65, 0x76, 0x2f, 0x63, 0x6f, 0x6e, 0x73, 0x6f, 0x6c, 0x65];
        if file::open(&fs, &mut files, ROOT, AT_FDCWD, &console, O_RDWR, root) == 0 {
            file::dup(&fs, &mut files, 0);
            file::dup(&fs, &mut files, 0);
        }
        let mut pipes: Vec<Pipe> = Vec::new();
        while pipes.len() < MAX_PIPES
            invariant
                pipes@.len() <= MAX_PIPES,
                forall|p: int| 0 <= p < pipes@.len() ==> #[trigger] pipes@[p].ok(),
            decreases MAX_PIPES - pipes@.len(),
        {
            pipes.push(Pipe::new(0, 0));
        }
        let ghost others = memory.others(frames);
        let state = KernelState {
            pending: Pending::Nothing,
            uid: 0,
            euid: 0,
            gid: 0,
            egid: 0,
            blocked: 0,
            frames,
            memory,
            segments: Vec::new(),
            pollfds: Vec::new(),
            fs,
            initramfs_len,
            files,
            cwd: ROOT,
            pipes,
            tty: Tty::new(),
            pid: INIT,
            ppid: 0,
            procs: Vec::new(),
            zombies: Vec::new(),
            next_pid: INIT + 1,
            kernel: Ghost(memory.others(frames)),
            sigactions: [SIG_DFL;64],
            // As Linux starts init: in process group 0 and session 0.
            job: Job { pgid: 0, sid: 0, execed: false },
            // Opening the console gives no process a controlling terminal,
            // as on Linux.
            ctty: None,
            signals: 0,
            saved: None,
            continued: false,
            ticks: 0,
            exec: ExecCopy {
                ino: 0,
                path: Vec::new(),
                argv: 0,
                envp: 0,
                args: Vec::new(),
                env: Vec::new(),
                total: 0,
                cur: Vec::new(),
            },
        };
        proof {
            reveal(ids_ok);
            reveal(parents_ok);
            reveal(memory_ok);
            reveal(fds_ok);
            assert(procs::alive(INIT, state.procs@, INIT));
            assert forall|f: u64| #[trigger]
                state.memory.others(state.frames).contains(f) <==> state.kernel@.contains(f)
                    || procs::owned_by(state.procs@, f) by {}
            assert forall|i: int| 0 <= i < MAX_FDS implies #[trigger] state.files.others(i)
                == procs::shared(state.procs@, i) by {}
            reveal(signals_ok);
            lemma_settled_none(0, state.sigactions@, true);
        }
        state
    }

    /// The process's page tables, for the HAL to write.
    pub fn tables(&self) -> &PageTables {
        self.memory.tables()
    }
}

/// Whether `clone` takes `flags`: the exit signal `SIGCHLD`, with no other
/// flag, as `fork` passes it, or with `CLONE_VM` and `CLONE_VFORK`, as
/// `vfork` does, which the kernel treats as `fork`, as copying the memory
/// keeps what `vfork` promises.
/// shortcut: no threads, nor other flags; add them for a program that needs
/// them.
pub open spec fn clone_flags_ok(flags: u64) -> bool {
    flags & 0xff == SIGCHLD && (flags & !0xffu64 == 0 || flags & !0xffu64 == 0x4100)
}

/// Whether `b` is `a` with nothing changed but the frame allocator.
pub open spec fn same_but_frames(a: KernelState, b: KernelState) -> bool {
    &&& b.pending() == a.pending()
    &&& b.ids() == a.ids()
    &&& b.blocked() == a.blocked()
    &&& b.memory() == a.memory()
    &&& b.files() == a.files()
    &&& b.cwd() == a.cwd()
    &&& b.pid() == a.pid()
    &&& b.ppid() == a.ppid()
    &&& b.procs() == a.procs()
    &&& b.zombies() == a.zombies()
    &&& b.next_pid() == a.next_pid()
}

/// `clone(flags, sp, ...)`: a child with the next ID, a copy of the running
/// process: its memory, each page with the same flags in a frame of its own,
/// whose contents the HAL copies; its descriptors, sharing their open files;
/// its IDs, signal mask, and current directory. `EINVAL` for flags it does
/// not take, `EAGAIN` with the process table full, `ENOMEM` without frames
/// enough; none changes the processes.
pub open spec fn clone_spec(
    a: KernelState,
    b: KernelState,
    args: [u64; 6],
    actions: Seq<Action>,
) -> bool {
    let flags = args[0];
    if !clone_flags_ok(flags) {
        actions == seq![Action::Return((-EINVAL) as i64)] && b == a
    } else if a.procs().len() + a.zombies().len() + 1 >= MAX_PROCS || a.next_pid() == u32::MAX {
        actions == seq![Action::Return((-EAGAIN) as i64)] && b == a
    } else if actions == seq![Action::Return((-ENOMEM) as i64)] {
        same_but_frames(a, b)
    } else {
        let c = a.next_pid();
        let child = b.procs().last();
        &&& actions.len() == 2
        &&& actions[0] matches Action::Fork { pid, sp, copies } && pid == c && sp == args[1]
            && super::memory::pairs(a.memory(), child.memory, copies@)
        &&& actions[1] == Action::Return(c as i64)
        &&& b.procs().len() == a.procs().len() + 1
        &&& b.procs().drop_last() == a.procs()
        &&& child.pid == c && child.ppid == a.pid() && child.wait is None
        &&& (child.uid, child.euid, child.gid, child.egid) == a.ids()
        &&& child.blocked == a.blocked() && child.cwd == a.cwd()
        &&& child.sigactions@ == a.sigactions() && b.sigactions() == a.sigactions()
        &&& child.job == (Job { execed: false, ..a.job() }) && b.job() == a.job()
        &&& child.signals == 0 && b.signals() == a.signals()
        &&& forall|v: u64|
            v < VPN_LIMIT ==> (#[trigger] child.memory.translate(v) is Some
                <==> a.memory().translate(v) is Some)
        &&& forall|v: u64|
            v < VPN_LIMIT && #[trigger] child.memory.translate(v) is Some
                ==> child.memory.translate(v).unwrap().flags == a.memory().translate(
                v,
            ).unwrap().flags
        &&& forall|d: int| 0 <= d < MAX_FDS ==> #[trigger] child.fds.fd(d) == a.files().fd(d)
        &&& forall|d: int| 0 <= d < MAX_FDS ==> #[trigger] b.files().fd(d) == a.files().fd(d)
        &&& forall|i: int| 0 <= i < MAX_FDS ==> #[trigger] b.files().file(i) == a.files().file(i)
        &&& b.next_pid() == c + 1
        &&& b.zombies() == a.zombies()
        &&& b.pid() == a.pid() && b.ppid() == a.ppid()
        &&& b.pending() == a.pending() && b.ids() == a.ids() && b.blocked() == a.blocked()
        &&& b.memory() == a.memory() && b.cwd() == a.cwd()
    }
}

/// The bytes of the status `wait4` reports for a zombie with `status`, as
/// an `int`.
pub open spec fn exit_status(status: u16) -> Seq<u8> {
    seq![(status & 0xff) as u8, (status >> 8u16) as u8, 0u8, 0u8]
}

/// The wait status of an exit with `code`.
pub open spec fn exited(code: u8) -> u16 {
    ((code as u16) << 8u16) as u16
}

/// Whether `actions` and `pending` report collecting zombie `z` for a
/// `wait4` that writes the status to `status`, then the resource usage to
/// `rusage`, unless null; and returns `z`'s ID.
pub open spec fn collected(
    z: Zombie,
    status: u64,
    rusage: u64,
    pending: Pending,
    actions: Seq<Action>,
) -> bool {
    if status != 0 {
        &&& actions.len() == 1
        &&& actions[0] matches Action::CopyToUser { address, bytes } && address == status && bytes@
            == exit_status(z.status)
        &&& pending == Pending::WaitStatus { pid: z.pid, rusage }
    } else if rusage != 0 {
        &&& actions.len() == 1
        &&& actions[0] matches Action::CopyToUser { address, bytes } && address == rusage && bytes@
            == Seq::new(RUSAGE_SIZE as nat, |i: int| 0u8)
        &&& pending == Pending::WaitUsage { pid: z.pid }
    } else {
        actions == seq![Action::Return(z.pid as i64)] && pending == Pending::Nothing
    }
}

/// Whether no process of `b` has ID `pid`: not the running one, nor one
/// waiting, nor a zombie.
pub open spec fn gone(b: KernelState, pid: u32) -> bool {
    &&& !procs::alive(b.pid(), b.procs(), pid)
    &&& forall|l: int| 0 <= l < b.zombies().len() ==> #[trigger] b.zombies()[l].pid != pid
}

/// Whether `b` has `a`'s running process and processes, and the console's
/// session, but zombies and what it waits on.
pub open spec fn same_running(a: KernelState, b: KernelState) -> bool {
    &&& b.ids() == a.ids()
    &&& b.blocked() == a.blocked()
    &&& b.memory() == a.memory()
    &&& b.files() == a.files()
    &&& b.cwd() == a.cwd()
    &&& b.pid() == a.pid()
    &&& b.ppid() == a.ppid()
    &&& b.procs() == a.procs()
    &&& b.next_pid() == a.next_pid()
    &&& b.sigactions() == a.sigactions()
    &&& b.job() == a.job()
    &&& b.ctty() == a.ctty()
    &&& b.signals() == a.signals()
    &&& b.ticks() == a.ticks()
    &&& b.continued() == a.continued()
}

/// Whether `b` runs process `p`: its IDs, memory, descriptors, and
/// current directory.
pub open spec fn runs(b: KernelState, p: Proc) -> bool {
    &&& b.pid() == p.pid
    &&& b.ppid() == p.ppid
    &&& b.ids() == (p.uid, p.euid, p.gid, p.egid)
    &&& b.blocked() == p.blocked
    &&& b.memory() == p.memory
    &&& b.cwd() == p.cwd
    &&& b.sigactions() == p.sigactions@
    &&& b.job() == p.job
    &&& b.signals() == p.signals
    &&& b.continued() == p.continued
    &&& forall|d: int| 0 <= d < MAX_FDS ==> #[trigger] b.files().fd(d) == p.fds.fd(d)
}

/// Whether `b` and `actions` resume process `pid`, which runs now, with
/// zombies `zs`: if it was blocked in `wait4` on `wait`, it collects the
/// first zombie it waits for.
pub open spec fn resumed(
    zs: Seq<Zombie>,
    pid: u32,
    wait: Option<WaitFor>,
    b: KernelState,
    actions: Seq<Action>,
) -> bool {
    match wait {
        None => actions.len() == 0 && b.pending() == Pending::Nothing && b.zombies() == zs,
        Some(w) => {
            let c = next_caught(b.signals(), b.blocked(), b.sigactions(), 1);
            match w.on {
                procs::On::Children => if procs::zombie_for(zs, pid, w.want) {
                    exists|j: int| #[trigger]
                        procs::first_zombie(zs, pid, w.want, j) && b.zombies() == zs.remove(j)
                            && collected(zs[j], w.status, w.rusage, b.pending(), actions)
                } else if c is None {
                    // A child stopped or continued, which woke it: its wait4
                    // runs again, to look at its children, as do_wait does.
                    &&& b.zombies() == zs && b.pending() == Pending::Nothing && b.saved() == w.saved
                    &&& actions == seq![Action::Restart]
                } else {
                    // A caught signal interrupted the wait, as Linux's
                    // ERESTARTSYS: the call runs again once the handler returns if
                    // its action has SA_RESTART, or returns EINTR.
                    let s = next_caught(b.signals(), b.blocked(), b.sigactions(), 1).unwrap();
                    &&& b.zombies() == zs && b.pending() == Pending::Nothing && b.saved() == w.saved
                    &&& actions == if w.restart && b.sigactions()[s - 1].flags & SA_RESTART != 0 {
                        seq![Action::Restart]
                    } else {
                        seq![Action::Return((-EINTR) as i64)]
                    }
                },
                // A read of the console runs again, to take the line input
                // brought, or to wait on, as Linux's `n_tty_read` loops; a
                // caught signal with no line, though input may have woken
                // it, as another reader took the line, returns EINTR, as
                // ERESTARTSYS, unless its action has SA_RESTART.
                procs::On::Console { ready, .. } => {
                    &&& b.zombies() == zs && b.pending() == Pending::Nothing
                    &&& actions == seq![
                        match c {
                            Some(s) if !(ready && b.tty().lines().len() > 0) && b.sigactions()[s
                                - 1].flags & SA_RESTART == 0 => Action::Return((-EINTR) as i64),
                            _ => Action::Restart,
                        },
                    ]
                },
                // A call on a pipe runs again, to go on or to wait on, as
                // Linux's `pipe_read` and `pipe_write` loop; a caught
                // signal before the pipe woke it returns EINTR, as
                // ERESTARTSYS, unless its action has SA_RESTART.
                procs::On::Pipe { ready } => {
                    &&& b.zombies() == zs && b.pending() == Pending::Nothing
                    &&& actions == seq![
                        match c {
                            Some(s) if !ready && b.sigactions()[s - 1].flags & SA_RESTART
                                == 0 => Action::Return((-EINTR) as i64),
                            _ => Action::Restart,
                        },
                    ]
                },
                // A sleep ends once its end passed; a caught signal returns
                // EINTR before; otherwise it sleeps on.
                procs::On::Sleep { deadline, expired } => {
                    &&& b.zombies() == zs
                    &&& if expired {
                        actions == seq![Action::Return(0)] && b.pending() == Pending::Nothing
                    } else if c is Some {
                        actions == seq![Action::Return((-EINTR) as i64)] && b.pending()
                            == Pending::Nothing
                    } else {
                        actions == seq![Action::SleepUntil(deadline)] && b.pending()
                            == Pending::Sleeping { deadline }
                    }
                },
                // A `ppoll` asks for its entries again, as `do_poll` looks
                // at them again once woken; a caught signal before input or
                // the end returns EINTR.
                procs::On::Poll { fds, nfds, end, ready, expired } => {
                    &&& b.zombies() == zs
                    &&& if !(ready || expired) && c is Some {
                        actions == seq![Action::Return((-EINTR) as i64)] && b.pending()
                            == Pending::Nothing
                    } else if nfds == 0 && expired {
                        actions == seq![
                            Action::Return(
                                if user_range(fds, 0) {
                                    0
                                } else {
                                    (-EFAULT) as i64
                                },
                            ),
                        ] && b.pending() == Pending::Nothing
                    } else if nfds == 0 {
                        &&& b.pollfds() == Seq::<u8>::empty()
                        &&& b.pending() == Pending::Polling { fds, end }
                        &&& actions == seq![
                            match end {
                                None => Action::Block,
                                Some(d) => Action::SleepUntil(d),
                            },
                        ]
                    } else if !(nfds <= MAX_FDS && user_range(fds, (8 * nfds) as u64)) {
                        actions == seq![Action::Return((-EFAULT) as i64)] && b.pending()
                            == Pending::Nothing
                    } else {
                        &&& actions == seq![
                            Action::CopyFromUser {
                                address: fds,
                                len: (8 * nfds) as u64,
                                to: Sink::Kernel,
                            },
                        ]
                        &&& b.pending() == Pending::PollAgain { fds, nfds, end, expired }
                    }
                },
            }
        },
    }
}

/// `exit(code)`: init's ends the kernel. Another process first hangs up
/// what its exit leaves behind, as [`hangups`] says; then it becomes a
/// zombie, as [`exit_after`] says.
#[verifier::opaque]
pub open spec fn exit_spec(
    a: KernelState,
    b: KernelState,
    status: u16,
    actions: Seq<Action>,
) -> bool {
    if a.pid() == INIT {
        actions == seq![Action::Exit((status >> 8u16) as u8)] && b == a
    } else {
        let (procs3, zombies3, ppid3, ctty3, signals3, ended) = hangups(a);
        let reaps = ended.map_values(|pid: u32| Action::Reap(pid));
        let n = reaps.len() as int;
        &&& actions.len() >= n && actions.take(n) == reaps
        &&& exists|h: KernelState| #[trigger]
            but_signals(a, h) && h.procs() == procs3 && h.zombies() == zombies3 && h.ppid() == ppid3
                && h.ctty() == ctty3 && h.signals() == signals3 && exit_after(
                h,
                b,
                status,
                actions.skip(n),
            )
    }
}

/// What the exit of the running process of `a`, not init, does once it hung
/// up what it leaves behind: it becomes a zombie with `status`; its
/// children, zombies too, go to init; and the next process runs, as
/// [`procs::picked`] says, collecting a zombie if it was blocked in
/// `wait4`.
#[verifier::opaque]
pub open spec fn exit_after(
    a: KernelState,
    b: KernelState,
    status: u16,
    actions: Seq<Action>,
) -> bool {
    let zs = procs::adopt_zombies(a.zombies(), a.pid()).push(
        Zombie { pid: a.pid(), ppid: a.ppid(), status, pgid: a.job().pgid },
    );
    // Its parent gets SIGCHLD, which may let it run.
    let np = notify(a.procs(), a.ppid(), false);
    let rp = procs::adopt_procs(np, a.pid());
    if procs::none_picked(np, zs) {
        actions == seq![Action::Halt] && b.procs() == np && b.pid() == a.pid()
    } else {
        exists|k: int| #[trigger]
            procs::picked(np, zs, k) && runs(b, rp[k]) && b.procs() == rp.remove(k) && b.next_pid()
                == a.next_pid() && b.ctty() == released(a) && actions.len() >= 1 && actions[0]
                == Action::Switch { pid: rp[k].pid, save: false } && resumed(
                zs,
                rp[k].pid,
                rp[k].wait,
                b,
                actions.drop_first(),
            )
    }
}

/// The processes not running, the zombies, the running process's parent,
/// the console's session, and its pending signals, `s`, once signal `sig`
/// goes to process group `g` from the kernel, the running process of `a`
/// exiting, as [`kill_from`] says; with the ended processes.
pub open spec fn send_group(
    a: KernelState,
    g: u32,
    sig: u64,
    s: (Seq<Proc>, Seq<Zombie>, u32, Option<Ctty>, u64, Seq<u32>),
) -> (Seq<Proc>, Seq<Zombie>, u32, Option<Ctty>, u64, Seq<u32>) {
    kill_from(a, Who::Group(g), sig, s.0, s.1, s.2, s.3, s.4, 0, s.5)
}

/// Whether a process with parent `ppid`, in session `sid`, keeps process
/// group `g` from being orphaned, among `procs`, as Linux's
/// `will_become_orphaned_pgrp` checks: its parent, not init, is one of
/// `procs`, in another group of its session.
pub open spec fn anchored_by(procs: Seq<Proc>, ppid: u32, sid: u32, g: u32) -> bool {
    &&& ppid != INIT
    &&& exists|j: int|
        0 <= j < procs.len() && #[trigger] procs[j].pid == ppid && procs[j].job.pgid != g
            && procs[j].job.sid == sid
}

/// Whether process group `g` is orphaned among `procs`, the running
/// process, which exits, aside: none of its members is [`anchored_by`] a
/// parent among them.
#[verifier::opaque]
pub open spec fn orphan_among(procs: Seq<Proc>, g: u32) -> bool {
    forall|k: int|
        0 <= k < procs.len() && #[trigger] procs[k].job.pgid == g ==> !anchored_by(
            procs,
            procs[k].ppid,
            procs[k].job.sid,
            g,
        )
}

/// Whether a process of `procs` in process group `g` is stopped, as
/// Linux's `has_stopped_jobs` checks.
#[verifier::opaque]
pub open spec fn stopped_in(procs: Seq<Proc>, g: u32) -> bool {
    exists|k: int|
        0 <= k < procs.len() && #[trigger] procs[k].job.pgid == g && procs[k].stopped is Some
}

/// `s` once process group `g` hangs up, as Linux's `kill_orphaned_pgrp`
/// does, if the exit leaves it orphaned with a stopped member: `SIGHUP`,
/// then `SIGCONT`.
#[verifier::opaque]
pub open spec fn hang_up(
    a: KernelState,
    g: u32,
    s: (Seq<Proc>, Seq<Zombie>, u32, Option<Ctty>, u64, Seq<u32>),
) -> (Seq<Proc>, Seq<Zombie>, u32, Option<Ctty>, u64, Seq<u32>) {
    if orphan_among(s.0, g) && stopped_in(s.0, g) {
        send_group(a, g, SIGCONT, send_group(a, g, SIGHUP, s))
    } else {
        s
    }
}

/// `s` once the groups of the running process's children, from child `k`
/// of `a` on, hang up, as Linux's `reparent_leader` checks each: in its
/// session, outside its group.
pub open spec fn hang_up_children(
    a: KernelState,
    k: int,
    s: (Seq<Proc>, Seq<Zombie>, u32, Option<Ctty>, u64, Seq<u32>),
) -> (Seq<Proc>, Seq<Zombie>, u32, Option<Ctty>, u64, Seq<u32>)
    decreases a.procs().len() - k,
{
    if k < 0 || k >= a.procs().len() {
        s
    } else {
        let c = a.procs()[k];
        let s2 = if c.ppid == a.pid() && c.job.pgid != a.job().pgid && c.job.sid == a.job().sid {
            hang_up(a, c.job.pgid, s)
        } else {
            s
        };
        hang_up_children(a, k + 1, s2)
    }
}

/// Whether the process with ID `ppid` is one of `procs`, in another process
/// group than `g` of session `sid`.
pub open spec fn parent_in(procs: Seq<Proc>, ppid: u32, g: u32, sid: u32) -> bool {
    exists|j: int|
        0 <= j < procs.len() && #[trigger] procs[j].pid == ppid && procs[j].job.pgid != g
            && procs[j].job.sid == sid
}

/// What the exit of the running process of `a` sends first, as Linux's
/// `do_exit` does, as [`send_group`] says: as the console's session leader,
/// `SIGHUP` to its foreground process group, as `disassociate_ctty` hangs
/// it up; then each child's group hangs up, as [`hang_up_children`] says;
/// then its own, if its parent is in another group of its session, as
/// `exit_notify` checks.
/// shortcut: the console's typed input stays, where Linux's hang-up
/// discards it; a process that ends while not running hangs up nothing; a
/// process the hang-up's signals end hangs up nothing in turn.
#[verifier::opaque]
pub open spec fn hangups(a: KernelState) -> (
    Seq<Proc>,
    Seq<Zombie>,
    u32,
    Option<Ctty>,
    u64,
    Seq<u32>,
) {
    let s0 = (a.procs(), a.zombies(), a.ppid(), a.ctty(), a.signals(), Seq::<u32>::empty());
    let leads = a.ctty() is Some && a.ctty().unwrap().sid == a.pid() && a.job().sid == a.pid();
    let s1 = if leads {
        send_group(a, a.ctty().unwrap().pgrp, SIGHUP, s0)
    } else {
        s0
    };
    let s2 = hang_up_children(a, 0, s1);
    let parent = parent_in(s2.0, s2.2, a.job().pgid, a.job().sid);
    if parent {
        hang_up(a, a.job().pgid, s2)
    } else {
        s2
    }
}

/// `wait4(pid, status, options, rusage)`: collects the first zombie child
/// `pid` selects; otherwise, with `WUNTRACED`, reports the first stopped
/// child it selects that no `wait4` reported, as Linux's
/// `wait_task_stopped`; `ECHILD` with no such child; 0 with `WNOHANG`;
/// otherwise the process blocks, and the first process that may run runs.
/// shortcut: zombies come before stopped children, where Linux looks at
/// each child in turn; a blocked wait does not wake for a child that stops,
/// where Linux's does: the `SIGCHLD` of the stop interrupts it, if caught,
/// and it finds the child once it runs again.
#[verifier::opaque]
pub open spec fn wait4_spec(
    a: KernelState,
    b: KernelState,
    args: [u64; 6],
    actions: Seq<Action>,
) -> bool {
    let want = procs::want(args[0] as i32, a.job().pgid);
    let (status, options, rusage) = (args[1], args[2] & 0xffff_ffff, args[3]);
    if options & !WAIT_OPTIONS != 0 {
        actions == seq![Action::Return((-EINVAL) as i64)] && b == a
    } else if procs::zombie_for(a.zombies(), a.pid(), want) {
        exists|j: int| #[trigger]
            procs::first_zombie(a.zombies(), a.pid(), want, j) && b.zombies() == a.zombies().remove(
                j,
            ) && same_running(a, b) && collected(
                a.zombies()[j],
                status,
                rusage,
                b.pending(),
                actions,
            ) && gone(b, a.zombies()[j].pid)
    } else if options & WUNTRACED != 0 && procs::stop_for(a.procs(), a.pid(), want) {
        exists|k: int| #[trigger]
            procs::first_stop(a.procs(), a.pid(), want, k) && b.procs() == a.procs().update(
                k,
                procs::reported(a.procs()[k]),
            ) && b.zombies() == a.zombies() && same_but_procs(a, b) && collected(
                stop_report(a.procs()[k]),
                status,
                rusage,
                b.pending(),
                actions,
            )
    } else if options & WCONTINUED != 0 && procs::cont_for(a.procs(), a.pid(), want) {
        exists|k: int| #[trigger]
            procs::first_cont(a.procs(), a.pid(), want, k) && b.procs() == a.procs().update(
                k,
                Proc { continued: false, ..a.procs()[k] },
            ) && b.zombies() == a.zombies() && same_but_procs(a, b) && collected(
                cont_report(a.procs()[k]),
                status,
                rusage,
                b.pending(),
                actions,
            )
    } else if !procs::proc_for(a.procs(), a.pid(), want) {
        actions == seq![Action::Return((-ECHILD) as i64)] && b == a
    } else if options & WNOHANG != 0 {
        actions == seq![Action::Return(0)] && b == a
    } else {
        block_spec(
            a,
            b,
            Some(
                WaitFor {
                    want,
                    status,
                    rusage,
                    restart: true,
                    saved: None,
                    on: procs::On::Children,
                    woke: false,
                },
            ),
            actions,
        )
    }
}

/// Whether `b` has `a`'s running process, and its other state, but for the
/// processes not running.
pub open spec fn same_but_procs(a: KernelState, b: KernelState) -> bool {
    &&& b.ids() == a.ids() && b.blocked() == a.blocked() && b.memory() == a.memory()
    &&& b.files() == a.files() && b.cwd() == a.cwd() && b.pid() == a.pid()
    &&& b.ppid() == a.ppid() && b.next_pid() == a.next_pid() && b.sigactions() == a.sigactions()
    &&& b.job() == a.job() && b.ctty() == a.ctty() && b.signals() == a.signals()
    &&& b.ticks() == a.ticks()
}

/// Whether `b` is `a` once its running process, stopped by signal `s`, no
/// longer pending, gives way to process `k` of `np`: [`switched`]'s, with
/// the stopped process last.
pub open spec fn stopped_to(a: KernelState, b: KernelState, np: Seq<Proc>, k: int, s: u64) -> bool {
    let o = b.procs().last();
    &&& runs(b, np[k])
    &&& b.procs().len() == np.len() && b.procs().drop_last() == np.remove(k)
    &&& o.pid == a.pid() && o.ppid == a.ppid() && o.wait is None
    &&& (o.uid, o.euid, o.gid, o.egid) == a.ids() && o.blocked == a.blocked()
    &&& o.memory == a.memory() && o.cwd == a.cwd() && o.sigactions@ == a.sigactions()
    &&& o.job == a.job() && o.signals == a.signals() & !sig_bit(s)
    &&& o.stopped == Some(procs::Stop { sig: s, waited: false, held: 0 }) && !o.continued
    &&& forall|d: int| 0 <= d < MAX_FDS ==> #[trigger] o.fds.fd(d) == a.files().fd(d)
    &&& b.next_pid() == a.next_pid() && b.ctty() == a.ctty()
}

/// What stopping the running process by signal `s` does, as Linux's
/// `do_signal_stop`: its parent hears of it, as [`told`] says; then the
/// next process runs in its place, as [`procs::picked`] says and
/// [`stopped_to`] describes, the stopped one saved; with none, the kernel
/// halts.
#[verifier::opaque]
pub open spec fn stop_spec(a: KernelState, b: KernelState, s: u64, actions: Seq<Action>) -> bool {
    let np = notify(a.procs(), a.ppid(), true);
    if procs::none_picked(np, a.zombies()) {
        actions == seq![Action::Halt] && b.procs() == np && b.pid() == a.pid()
    } else {
        exists|k: int| #[trigger]
            procs::picked(np, a.zombies(), k) && stopped_to(a, b, np, k, s) && actions.len() >= 1
                && actions[0] == Action::Switch { pid: np[k].pid, save: true } && resumed(
                a.zombies(),
                np[k].pid,
                np[k].wait,
                b,
                actions.drop_first(),
            )
    }
}

/// Whether the running process, in pending state `p`, may stop: in user
/// code, or waiting on the console, a sleep, or `ppoll`, each of which runs
/// again once it continues, as Linux's `ERESTARTSYS`, `ERESTARTNOHAND`,
/// and `ERESTART_RESTARTBLOCK` without a handler.
/// shortcut: a process alone in `rt_sigsuspend` does not stop, its stop
/// signal pending; a sleep starts over, where Linux's goes on for the time
/// left.
pub open spec fn stoppable(p: Pending) -> bool {
    p is Nothing || p is ConsoleRead || p is Sleeping || p is Polling || p is PipeWait
}

/// What `wait4` reports for process `p`, which continued, as a zombie: its
/// status `0xffff`, as Linux's `wait_task_continued` reports it.
pub open spec fn cont_report(p: Proc) -> Zombie {
    Zombie { pid: p.pid, ppid: p.ppid, status: 0xffff, pgid: p.job.pgid }
}

/// What `wait4` reports for stopped process `p`, as a zombie: its status
/// `(sig << 8) | 0x7f`, for the signal that stopped it, as Linux's
/// `wait_task_stopped` reports it.
pub open spec fn stop_report(p: Proc) -> Zombie {
    Zombie {
        pid: p.pid,
        ppid: p.ppid,
        status: (((p.stopped.unwrap().sig as u16) << 8u16) | 0x7f) as u16,
        pgid: p.job.pgid,
    }
}

/// What blocking the running process on `w` does: the next process runs, as
/// [`procs::picked`] says: the first that may run, or, with none, the first
/// that waits on the console, a sleep, or a `ppoll`, to wait in the HAL;
/// the blocked one waits at the end of the processes. With neither, the
/// kernel halts.
pub open spec fn block_spec(
    a: KernelState,
    b: KernelState,
    w: Option<WaitFor>,
    actions: Seq<Action>,
) -> bool {
    if procs::none_picked(a.procs(), a.zombies()) {
        actions == seq![Action::Halt] && b == a
    } else {
        exists|k: int| #[trigger]
            procs::picked(a.procs(), a.zombies(), k) && runs(b, a.procs()[k]) && b.procs().len()
                == a.procs().len() && b.procs().drop_last() == a.procs().remove(k)
                && b.procs().last().pid == a.pid() && b.procs().last().wait == w
                && b.procs().last().memory == a.memory() && b.next_pid() == a.next_pid()
                && actions.len() >= 1 && actions[0] == Action::Switch {
                pid: a.procs()[k].pid,
                save: true,
            } && resumed(a.zombies(), a.procs()[k].pid, a.procs()[k].wait, b, actions.drop_first())
    }
}

/// Whether `syscall` `number`, with `args`, from the running process of
/// `a`, writes to a pipe, which, with no read end open, may end it, and run
/// another process.
pub open spec fn pipe_writes(a: KernelState, number: u64, args: [u64; 6]) -> bool {
    let fd = args[0] & 0xffff_ffff;
    &&& number == SYS_WRITE || number == SYS_WRITEV || number == SYS_SENDFILE
    &&& file::is_open(a.files(), fd) && file::open_file(a.files(), fd).pipe is Some
}

/// Whether `syscall` `number`, from the running process of `a`, may run
/// another process: exit, a `wait4` that blocks, a signal that ends or
/// stops the caller, or a use of the console from the background, as
/// [`background`] says, whose signal may stop it.
pub open spec fn switches(a: KernelState, number: u64) -> bool {
    number == SYS_EXIT || number == SYS_EXIT_GROUP || number == SYS_WAIT4 || number == SYS_KILL
        || number == SYS_TKILL || number == SYS_TGKILL || ((number == SYS_READ || number
        == SYS_WRITE || number == SYS_WRITEV || number == SYS_SENDFILE || number == SYS_IOCTL)
        && background(a))
}

/// The size of the `struct sigaction` `rt_sigaction` reads and writes.
pub const SIGACTION_SIZE: u64 = 32;

/// The bytes of action `a`, as aarch64's `struct sigaction` lays them out:
/// the handler, the flags, the restorer, then the mask.
pub open spec fn sigaction_bytes(a: SigAction) -> Seq<u8> {
    le_bytes(a.handler) + le_bytes(a.flags) + le_bytes(a.restorer) + le_bytes(a.mask)
}

/// The action the 32 bytes `b` give, its mask without `SIGKILL` and
/// `SIGSTOP`, which no handler may block.
pub open spec fn sigaction_of(b: Seq<u8>) -> SigAction {
    SigAction {
        handler: le_value(b.subrange(0, 8)),
        flags: le_value(b.subrange(8, 16)),
        restorer: le_value(b.subrange(16, 24)),
        mask: le_value(b.subrange(24, 32)) & !UNBLOCKABLE,
    }
}

/// Whether `sig` names a signal whose action may change: 1 to 64, but
/// `SIGKILL` and `SIGSTOP`.
pub open spec fn settable(sig: u64) -> bool {
    1 <= sig <= 64 && sig != 9 && sig != 19
}

/// Action `a` after `execve`: an ignored signal stays ignored, any other
/// gets the default; the flags, the restorer, and the mask are cleared.
pub open spec fn exec_action(a: SigAction) -> SigAction {
    SigAction {
        handler: if a.handler == SIG_IGN {
            SIG_IGN
        } else {
            0
        },
        flags: 0,
        restorer: 0,
        mask: 0,
    }
}

/// The ticks of a time slice.
pub const QUANTUM: u64 = 2;

/// A tick of the timer: the running process uses a tick of its time slice;
/// once it has used [`QUANTUM`] ticks, the first process that may run runs,
/// and the running one goes to the end of the processes, as one that may
/// run. The step is [`procs::fair`]: every other process that may run still
/// may, with fewer before it that may. A tick while a syscall waits on the
/// HAL changes nothing.
pub open spec fn tick_spec(a: KernelState, b: KernelState, actions: Seq<Action>) -> bool {
    if wait_of(a) is Some {
        // A tick while it waits in the HAL: it waits on.
        actions == seq![rewait(a)] && b == a
    } else if a.pending() != Pending::Nothing {
        actions.len() == 0 && b == a
    } else if a.ticks() + 1 < QUANTUM {
        actions.len() == 0 && b == a.with_ticks((a.ticks() + 1) as u64)
    } else if forall|k: int|
        0 <= k < a.procs().len() ==> !procs::runnable(#[trigger] a.procs()[k], a.zombies()) {
        actions.len() == 0 && b == a.with_ticks(0)
    } else {
        &&& block_spec(a, b, None, actions)
        &&& b.ticks() == 0
        &&& exists|k: int| #[trigger]
            procs::chosen(a.procs(), a.zombies(), k) && procs::fair(
                a.procs(),
                a.zombies(),
                k,
                b.procs(),
                b.zombies(),
            )
    }
}

/// The bytes a `sendfile` sends of a file of `len` bytes, from `pos`,
/// asked for `count`: no more than `MAX_RW_COUNT`, nor than the file holds
/// from `pos`.
pub open spec fn send_len(count: u64, pos: u64, len: u64) -> u64 {
    let c = if count <= MAX_RW_COUNT {
        count
    } else {
        MAX_RW_COUNT
    };
    let left = if pos < len {
        (len - pos) as u64
    } else {
        0
    };
    if c <= left {
        c
    } else {
        left
    }
}

/// What a `read` of `count` bytes to `buf` from pipe `p`'s read end does,
/// as Linux's `pipe_read`: at most `MAX_RW_COUNT`; 0 for none; with bytes
/// in the pipe, it copies the first, as many as asked for and the pipe
/// holds; empty, 0 at the end of the file, once no write end is open;
/// otherwise it waits, then runs again, or gives `EAGAIN` if `nonblock`.
pub open spec fn pipe_read_spec(
    a: KernelState,
    b: KernelState,
    p: int,
    buf: u64,
    count: u64,
    nonblock: bool,
    actions: Seq<Action>,
) -> bool {
    let count = if count <= MAX_RW_COUNT {
        count
    } else {
        MAX_RW_COUNT
    };
    let held = a.pipes()[p].bytes();
    if count == 0 {
        actions == seq![Action::Return(0)] && b == a
    } else if held.len() > 0 {
        let n = if count <= held.len() {
            count as int
        } else {
            held.len() as int
        };
        &&& actions.len() == 1
        &&& actions[0] matches Action::CopyToUser { address, bytes } && address == buf && bytes@
            == held.take(n)
        &&& b == a.with_pending(Pending::PipeRead { slot: p as usize, asked: n as u64 })
    } else if !pipe::has_end(a.files(), p, true) {
        actions == seq![Action::Return(0)] && b == a
    } else if nonblock {
        refused(a, b, EAGAIN, actions)
    } else {
        // It waits, then runs again.
        actions == seq![Action::Block] && b == a.with_pending(Pending::PipeWait)
    }
}

/// Whether `b` has `a`'s pipes but the first `n` bytes of pipe `p`.
pub open spec fn consumed(a: KernelState, b: KernelState, p: int, n: int) -> bool {
    &&& b.pipes().len() == a.pipes().len()
    &&& b.pipes()[p].bytes() == a.pipes()[p].bytes().skip(n)
    &&& b.pipes()[p].uid == a.pipes()[p].uid && b.pipes()[p].gid == a.pipes()[p].gid
    &&& forall|q: int|
        0 <= q < a.pipes().len() && q != p ==> #[trigger] b.pipes()[q] == a.pipes()[q]
}

/// What `a` shows of its pipes, by which their waits know to look at them
/// again: how many bytes each holds, and whether a read end and a write
/// end of it are open.
pub open spec fn pipe_view(a: KernelState) -> Seq<(nat, bool, bool)> {
    Seq::new(
        MAX_PIPES as nat,
        |p: int|
            (
                a.pipes()[p].bytes().len(),
                pipe::has_end(a.files(), p, false),
                pipe::has_end(a.files(), p, true),
            ),
    )
}

/// Whether `m2` and `acts2` are `m` and `acts`, after an event from `a`,
/// once the waits heard of what it did to the pipes: if bytes moved
/// through one, or an end of one closed, as [`pipe_view`] shows, each
/// stored wait on a pipe, or on a `ppoll`, wakes, as [`procs::stir`] says;
/// and the running process, if it waits in the HAL, instead of waiting on,
/// runs its call on a pipe again, or looks at its `ppoll`'s entries again,
/// as [`poll_goes_on`] says, as when a signal it ignores ended the last
/// writer while it waited.
///
/// shortcut: every pipe's waits wake, where Linux wakes the waits on the
/// pipe that changed; each looks again, and waits on, but one woken with a
/// caught signal pending runs again after the handler, where Linux's would
/// return `EINTR`; wake each pipe's own waits once that matters.
pub open spec fn stirred_spec(
    a: KernelState,
    m: KernelState,
    m2: KernelState,
    acts: Seq<Action>,
    acts2: Seq<Action>,
) -> bool {
    // The actions but the wait they end with, if they do.
    let head = if acts.len() > 0 && (acts.last() is Block || acts.last() is SleepUntil) {
        acts.drop_last()
    } else {
        acts
    };
    if pipe_view(m) != pipe_view(a) {
        &&& m2.procs() == procs::stir(m.procs())
        &&& match m.pending() {
            Pending::PipeWait => {
                &&& acts2 == head.push(Action::Restart)
                &&& m2 == m.with_procs_of(m2).with_pending(Pending::Nothing)
            },
            Pending::Polling { fds, end } => {
                &&& acts2.len() >= head.len() && acts2.take(head.len() as int) == head
                &&& poll_goes_on(m, m2, fds, end, acts2.skip(head.len() as int))
            },
            _ => acts2 == acts && m.but_procs(m2),
        }
    } else {
        m2 == m && acts2 == acts
    }
}

/// [`pipe_view`], computed.
fn pipe_view_of(state: &KernelState) -> (r: Vec<(u64, bool, bool)>)
    requires
        state.wf(),
    ensures
        r@.len() == MAX_PIPES,
        forall|p: int|
            0 <= p < MAX_PIPES ==> ((#[trigger] r@[p]).0 as nat, r@[p].1, r@[p].2) == pipe_view(
                *state,
            )[p],
{
    let (readers, writers) = pipe::ends_of(&state.files);
    let mut r: Vec<(u64, bool, bool)> = Vec::new();
    while r.len() < MAX_PIPES
        invariant
            state.wf(),
            r@.len() <= MAX_PIPES,
            readers@.len() == MAX_PIPES && writers@.len() == MAX_PIPES,
            forall|p: int|
                0 <= p < MAX_PIPES ==> #[trigger] readers@[p] == pipe::has_end(
                    state.files(),
                    p,
                    false,
                ),
            forall|p: int|
                0 <= p < MAX_PIPES ==> #[trigger] writers@[p] == pipe::has_end(
                    state.files(),
                    p,
                    true,
                ),
            forall|p: int|
                0 <= p < r@.len() ==> ((#[trigger] r@[p]).0 as nat, r@[p].1, r@[p].2) == pipe_view(
                    *state,
                )[p],
        decreases MAX_PIPES - r@.len(),
    {
        let p = r.len();
        assert(state.pipes@[p as int].ok());
        r.push((state.pipes[p].held(), readers[p], writers[p]));
    }
    r
}

/// Whether the views `a` and `b` give of the pipes differ.
fn views_differ(a: &[(u64, bool, bool)], b: &[(u64, bool, bool)]) -> (r: bool)
    requires
        a@.len() == b@.len(),
    ensures
        r == (a@ != b@),
{
    let mut p = 0;
    while p < a.len()
        invariant
            a@.len() == b@.len(),
            p <= a@.len(),
            forall|q: int| 0 <= q < p ==> a@[q] == b@[q],
        decreases a@.len() - p,
    {
        if a[p] != b[p] {
            return true;
        }
        p += 1;
    }
    assert(a@ =~= b@);
    false
}

/// Wakes each stored wait on a pipe, or on a `ppoll`, as [`procs::stir`]
/// says.
fn stir_waits(state: &mut KernelState)
    requires
        old(state).wf(),
    ensures
        final(state).wf(),
        old(state).but_procs(*final(state)),
        final(state).procs() == procs::stir(old(state).procs()),
{
    let ghost a = *state;
    let mut procs = Vec::new();
    core::mem::swap(&mut procs, &mut state.procs);
    let mut out: Vec<Proc> = Vec::new();
    let ghost all = procs@;
    proof {
        assert(procs@.skip(0) =~= procs@);
        assert(procs::stir(all).take(0) =~= Seq::<Proc>::empty());
    }
    while procs.len() > 0
        invariant
            all == a.procs@,
            out@.len() + procs@.len() == all.len(),
            procs@ == all.skip(out@.len() as int),
            out@ == procs::stir(all).take(out@.len() as int),
        decreases procs@.len(),
    {
        let ghost n = out@.len();
        let p = procs.remove(0);
        let q = procs::stirred_of(p);
        out.push(q);
        proof {
            assert(procs@ =~= all.skip(n as int + 1));
            assert(out@ =~= procs::stir(all).take(n as int + 1));
        }
    }
    proof {
        assert(out@ =~= procs::stir(all));
    }
    state.procs = out;
    proof {
        lemma_waits_only(a, state.procs@);
        assert(a.but_procs(*state));
    }
}

/// Whether `p` is the first pipe slot no open file of `files` uses.
pub open spec fn first_free(files: Files, p: int) -> bool {
    &&& 0 <= p < MAX_PIPES && !pipe::in_use(files, p)
    &&& forall|q: int| 0 <= q < p ==> #[trigger] pipe::in_use(files, q)
}

/// The write end of pipe `p` if `write`, else its read end, as `pipe2`
/// opens it with `flags`: of the pipe's flags, only `O_NONBLOCK` stays, as
/// `F_GETFL` reports it.
pub open spec fn pipe_end(p: int, flags: u64, write: bool) -> OpenFile {
    OpenFile {
        ino: ROOT,
        offset: 0,
        flags: (if write {
            O_WRONLY
        } else {
            O_RDONLY
        }) | (flags & O_NONBLOCK),
        pipe: Some(p as usize),
    }
}

/// `pipe2(fds, flags)`, as Linux's `do_pipe2`: `EINVAL` for a flag but
/// `O_CLOEXEC` and `O_NONBLOCK`; `ENFILE` with no pipe slot free, or fewer
/// than two open files; `EMFILE` with fewer than two descriptors closed;
/// otherwise the first free pipe, empty, owned by the caller's effective
/// IDs, its read end on the lowest closed descriptor and its write end on
/// the next, as `int`s written at `fds`.
///
/// shortcut: no `O_DIRECT`, for packets, nor `O_NOTIFICATION_PIPE`, which
/// give `EINVAL`; add them for a program that needs them.
#[verifier::opaque]
pub open spec fn pipe2_spec(
    a: KernelState,
    b: KernelState,
    args: [u64; 6],
    actions: Seq<Action>,
) -> bool {
    let (fds, flags) = (args[0], args[1] & 0xffff_ffff);
    if flags & !(O_CLOEXEC | O_NONBLOCK) != 0 {
        refused(a, b, EINVAL, actions)
    } else if (forall|p: int| 0 <= p < MAX_PIPES ==> #[trigger] pipe::in_use(a.files(), p))
        || !files::two_free(a.files()) {
        refused(a, b, ENFILE, actions)
    } else if !files::two_closed(a.files()) {
        refused(a, b, EMFILE, actions)
    } else {
        exists|p: int, d0: int, d1: int|
            #![trigger first_free(a.files(), p), a.files().lowest_closed(0, d0), a.files().lowest_closed(d0 + 1, d1)]
            first_free(a.files(), p) && files::opened_pair(
                a.files(),
                b.files(),
                d0,
                d1,
                pipe_end(p, flags, false),
                pipe_end(p, flags, true),
                flags & O_CLOEXEC != 0,
            ) && piped(a, b, p) && actions.len() == 1 && (actions[0] matches Action::CopyToUser {
                address,
                bytes,
            } && address == fds && bytes@ == meta::le(d0 as u64, 4) + meta::le(d1 as u64, 4))
                && b.pending() == Pending::PipeFds { rd: d0 as usize, wr: d1 as usize }
                && a.but_files_pipes(b)
    }
}

/// Whether `b` has `a`'s pipes but pipe `p`, empty, owned by the running
/// process's effective IDs.
pub open spec fn piped(a: KernelState, b: KernelState, p: int) -> bool {
    &&& b.pipes().len() == a.pipes().len()
    &&& b.pipes()[p].bytes() == Seq::<u8>::empty()
    &&& b.pipes()[p].uid == a.ids().1 && b.pipes()[p].gid == a.ids().3
    &&& forall|q: int|
        0 <= q < a.pipes().len() && q != p ==> #[trigger] b.pipes()[q] == a.pipes()[q]
}

/// `sendfile(out_fd, in_fd, offset, count)`, as Linux's `do_sendfile`
/// says: `EBADF` unless `in_fd` is open for reading and `out_fd` for
/// writing; `EINVAL` unless `in_fd` is a regular file; with `offset`, it
/// reads the offset there, `EFAULT` if it cannot; otherwise it starts at
/// the descriptor's, as [`send_start`] says. What a descriptor open for
/// writing writes to is the console.
///
/// shortcut: it reads regular files only, `EINVAL` for a device, where
/// Linux reads any file that can be spliced; and it checks the descriptors
/// before it reads the offset, where Linux reads the offset first, then
/// checks the input, the offset's sign, and the output; follow Linux once a
/// program depends on either.
#[verifier::opaque]
pub open spec fn sendfile_spec(
    a: KernelState,
    b: KernelState,
    args: [u64; 6],
    actions: Seq<Action>,
) -> bool {
    let out = args[0] & 0xffff_ffff;
    let fd = args[1] & 0xffff_ffff;
    let (ptr, count) = (args[2], args[3]);
    if !writer(a, out) || !file::is_open(a.files(), fd) || !file::readable(
        file::open_file(a.files(), fd).flags,
    ) {
        refused(a, b, EBADF, actions)
    } else if ptr != 0 && file::open_file(a.files(), fd).pipe is Some {
        // A pipe has no offset to read from, as Linux's FMODE_PREAD says.
        refused(a, b, file::ESPIPE, actions)
    } else if a.fs().inode(file::open_file(a.files(), fd).ino as int).kind != Kind::Regular {
        refused(a, b, EINVAL, actions)
    } else if ptr != 0 {
        if !user_range(ptr, 8) {
            refused(a, b, EFAULT, actions)
        } else {
            &&& actions == seq![Action::CopyFromUser { address: ptr, len: 8, to: Sink::Kernel }]
            &&& b == a.with_pending(
                Pending::SendOffset {
                    fd: fd as usize,
                    ptr,
                    count,
                    ttou: ttou_write(a, out),
                    pipe: file::open_file(a.files(), out).pipe,
                    nonblock: file::open_file(a.files(), out).flags & O_NONBLOCK != 0,
                },
            )
        }
    } else {
        send_start(
            a,
            b,
            fd as usize,
            file::open_file(a.files(), fd).offset,
            count,
            0,
            ttou_write(a, out),
            file::open_file(a.files(), out).pipe,
            file::open_file(a.files(), out).flags & O_NONBLOCK != 0,
            actions,
        )
    }
}

/// What a `sendfile` from descriptor `fd`, a regular file, at offset `pos`,
/// of up to `count` bytes, does: it asks for the first bytes it sends, as
/// [`send_len`] says, up to [`CHUNK`] of them, or, with none, ends, as
/// [`send_end`] says. If its writes raise `SIGTTOU` (`ttou`, as
/// [`ttou_write`] says), it sends none, as a write does: `EIO` in an
/// orphaned group, or the signal, as [`bg_spec`] says. To pipe `pipe`'s
/// write end, as Linux's `splice_file_to_pipe`, whatever it sends: with no
/// read end open, as [`epipe_spec`] says; full, it waits, then runs again,
/// or gives `EAGAIN` if `nonblock`; otherwise it sends no more than fit.
#[allow(clippy::too_many_arguments, reason = "the sendfile's parts")]
pub open spec fn send_start(
    a: KernelState,
    b: KernelState,
    fd: usize,
    pos: u64,
    count: u64,
    ptr: u64,
    ttou: bool,
    pipe: Option<usize>,
    nonblock: bool,
    actions: Seq<Action>,
) -> bool {
    let n = a.fs().inode(file::open_file(a.files(), fd as u64).ino as int);
    let asked = send_len(count, pos, n.data_len as u64);
    match pipe {
        Some(p) => {
            let room = (PIPE_SIZE - a.pipes()[p as int].bytes().len()) as u64;
            if !pipe::has_end(a.files(), p as int, false) {
                epipe_spec(a, b, actions)
            } else if room == 0 && nonblock {
                refused(a, b, EAGAIN, actions)
            } else if room == 0 {
                actions == seq![Action::Block] && b == a.with_pending(Pending::PipeWait)
            } else {
                send_go(
                    a,
                    b,
                    fd,
                    pos,
                    if asked <= room {
                        asked
                    } else {
                        room
                    },
                    ptr,
                    pipe,
                    actions,
                )
            }
        },
        None => if asked == 0 {
            send_end(a, b, fd, pos, 0, ptr, actions)
        } else if ttou && orphaned(a) {
            refused(a, b, EIO, actions)
        } else if ttou {
            bg_spec(a, b, SIGTTOU, actions)
        } else {
            send_go(a, b, fd, pos, asked, ptr, pipe, actions)
        },
    }
}

/// What a `sendfile` from descriptor `fd`, a regular file, at offset `pos`,
/// that sends `asked` bytes, to pipe `pipe` if one, else to the console,
/// does: it asks for the first, up to [`CHUNK`] of them, or, with none,
/// ends, as [`send_end`] says.
#[allow(clippy::too_many_arguments, reason = "the sendfile's parts")]
pub open spec fn send_go(
    a: KernelState,
    b: KernelState,
    fd: usize,
    pos: u64,
    asked: u64,
    ptr: u64,
    pipe: Option<usize>,
    actions: Seq<Action>,
) -> bool {
    let n = a.fs().inode(file::open_file(a.files(), fd as u64).ino as int);
    if asked == 0 {
        send_end(a, b, fd, pos, 0, ptr, actions)
    } else {
        &&& actions == seq![Action::ReadFile { at: (n.data_at + pos) as usize, len: chunk(asked) }]
        &&& b == a.with_pending(
            Pending::SendData { fd, start: n.data_at, pos, asked, done: 0, ptr, pipe },
        )
    }
}

/// How a `sendfile` from descriptor `fd`, at offset `pos`, that sent
/// `total` bytes, ends: with `ptr`, it writes the offset after them there,
/// then returns `total`; otherwise the descriptor's offset moves past
/// them, and it returns `total`.
pub open spec fn send_end(
    a: KernelState,
    b: KernelState,
    fd: usize,
    pos: u64,
    total: u64,
    ptr: u64,
    actions: Seq<Action>,
) -> bool {
    if ptr != 0 {
        &&& copies(actions, ptr, le_bytes((pos + total) as u64))
        &&& b == a.with_pending(Pending::SendDone { total })
    } else if total == 0 {
        actions == seq![Action::Return(0)] && b == a.with_pending(Pending::Nothing)
    } else {
        &&& actions.len() == 1
        &&& actions[0] matches Action::Return(r) && file::read_done_spec(
            a.files(),
            b.files(),
            fd,
            pos,
            total,
            total,
            r,
        )
        &&& b.pending() == Pending::Nothing && same_tree(a, b) && b.tty() == a.tty()
        &&& b.pipes() == a.pipes()
    }
}

/// Whether descriptor `fd` is open for writing.
pub open spec fn writer(a: KernelState, fd: u64) -> bool {
    file::is_open(a.files(), fd) && file::writable(file::open_file(a.files(), fd).flags)
}

/// Whether `n` is the position of the first zero byte of `bytes`.
pub open spec fn first_nul(bytes: Seq<u8>, n: int) -> bool {
    0 <= n < bytes.len() && bytes[n] == 0 && forall|k: int| 0 <= k < n ==> bytes[k] != 0
}

/// Whether `actions` and `b` complete an `openat` of `a`, now that its path
/// is copied in as `bytes`.
pub open spec fn open_done_spec(
    a: KernelState,
    b: KernelState,
    dirfd: u64,
    flags: u64,
    bytes: Seq<u8>,
    actions: Seq<Action>,
) -> bool {
    let nothing_else = b.pending() == Pending::Nothing && b.files() == a.files();
    if forall|k: int| 0 <= k < bytes.len() ==> bytes[k] != 0 {
        // No zero byte: a path too long, or a fault before its end.
        let error = if bytes.len() >= PATH_MAX {
            ENAMETOOLONG
        } else {
            EFAULT
        };
        actions == seq![Action::Return((-error) as i64)] && nothing_else
    } else {
        exists|n: int| #[trigger]
            first_nul(bytes, n) && if n == 0 {
                actions == seq![Action::Return((-ENOENT) as i64)] && nothing_else
            } else {
                &&& actions.len() == 1
                &&& b.pending() == Pending::Nothing
                &&& actions[0] matches Action::Return(r) && file::open_spec(
                    a.fs(),
                    a.files(),
                    b.files(),
                    a.cwd(),
                    dirfd,
                    bytes.take(n),
                    flags,
                    a.creds(),
                    r,
                )
            }
    }
}

/// The position of the first zero byte of `bytes`, if it has one.
pub open spec fn nul(bytes: Seq<u8>) -> int {
    choose|n: int| first_nul(bytes, n)
}

/// The first zero byte is the only first one.
proof fn lemma_nul(bytes: Seq<u8>, n: int)
    requires
        first_nul(bytes, n),
    ensures
        nul(bytes) == n,
{
    let m = nul(bytes);
    assert(first_nul(bytes, m));
    if m < n {
        assert(bytes[m] != 0);
    } else if n < m {
        assert(bytes[n] != 0);
    }
}

/// The credentials `faccessat` checks with: the real IDs.
pub open spec fn real_creds(a: KernelState) -> Creds {
    Creds { uid: a.ids().0, gid: a.ids().2 }
}

/// The directory, whether to follow a final symlink, and the credentials a
/// path copied in for `call` is looked up with.
pub open spec fn path_lookup(a: KernelState, call: PathCall) -> (u64, bool, Creds) {
    match call {
        PathCall::Chdir => (AT_FDCWD, true, a.creds()),
        PathCall::Access { dirfd, .. } => (dirfd, true, real_creds(a)),
        PathCall::Readlink { dirfd, .. } => (dirfd, false, a.creds()),
    }
}

/// What `call` does with inode `ino`, which its path, `n` bytes long,
/// named:
/// - `chdir`: `ENOTDIR` for a file, `EACCES` without search permission;
///   otherwise the current directory becomes `ino`.
/// - `faccessat`: 0 for `F_OK`; `EROFS` to write anything but a device, as
///   the tree is read-only; `EACCES` unless the real IDs may; 0 otherwise.
/// - `readlinkat`: for a symlink, its target, cut to `size` bytes;
///   otherwise `ENOENT` for an empty path and `EINVAL` for another.
pub open spec fn path_found(
    a: KernelState,
    b: KernelState,
    call: PathCall,
    n: int,
    ino: int,
    actions: Seq<Action>,
) -> bool {
    let fs = a.fs();
    let node = fs.inode(ino);
    let creds = path_lookup(a, call).2;
    let stay = b.pending() == Pending::Nothing && b.cwd() == a.cwd();
    match call {
        PathCall::Chdir => if !fs.is_dir(ino) {
            actions == seq![Action::Return((-ENOTDIR) as i64)] && stay
        } else if !super::perm::permitted(
            node.mode,
            node.uid,
            node.gid,
            creds,
            super::perm::MAY_EXEC,
        ) {
            actions == seq![Action::Return((-EACCES) as i64)] && stay
        } else {
            actions == seq![Action::Return(0)] && b.pending() == Pending::Nothing && b.cwd() == ino
        },
        PathCall::Access { mode, .. } => if mode != 0 && mode & 2 != 0 && node.kind
            != super::fs::Kind::CharDevice {
            actions == seq![Action::Return((-EROFS) as i64)] && stay
        } else if mode != 0 && !super::perm::permitted(
            node.mode,
            node.uid,
            node.gid,
            creds,
            mode as u32,
        ) {
            actions == seq![Action::Return((-EACCES) as i64)] && stay
        } else {
            actions == seq![Action::Return(0)] && stay
        },
        PathCall::Readlink { buf, size, .. } => if node.kind != super::fs::Kind::Symlink {
            actions == seq![
                Action::Return(
                    (-(if n == 0 {
                        ENOENT
                    } else {
                        EINVAL
                    })) as i64,
                ),
            ] && stay
        } else {
            let target = node.target@;
            let out = if target.len() <= size {
                target
            } else {
                target.take(size as int)
            };
            &&& actions.len() == 1
            &&& actions[0] matches Action::CopyToUser { address, bytes } && address == buf && bytes@
                == out
            &&& b.pending() == Pending::Out { len: out.len() as u64 }
            &&& b.cwd() == a.cwd()
        },
    }
}

/// Whether `actions` and `b` complete a `chdir`, `faccessat`, or
/// `readlinkat` of `a`, now that its path is copied in as `bytes`: the path
/// fails as `openat`'s does, but an empty one is `readlinkat`'s to judge;
/// then [`file::lookup_spec`], and [`path_found`] with what it found.
pub open spec fn path_done_spec(
    a: KernelState,
    b: KernelState,
    call: PathCall,
    bytes: Seq<u8>,
    actions: Seq<Action>,
) -> bool {
    let stay = b.pending() == Pending::Nothing && b.cwd() == a.cwd();
    let n = nul(bytes);
    let (dirfd, follow, creds) = path_lookup(a, call);
    if forall|k: int| 0 <= k < bytes.len() ==> bytes[k] != 0 {
        let error = if bytes.len() >= PATH_MAX {
            ENAMETOOLONG
        } else {
            EFAULT
        };
        actions == seq![Action::Return((-error) as i64)] && stay
    } else if n == 0 && !(call is Readlink) {
        actions == seq![Action::Return((-ENOENT) as i64)] && stay
    } else {
        exists|r: Result<usize, i64>| #[trigger]
            file::lookup_spec(a.fs(), a.files(), a.cwd(), dirfd, bytes.take(n), follow, creds, r)
                && match r {
                Err(e) => actions == seq![Action::Return((-e) as i64)] && stay,
                Ok(ino) => path_found(a, b, call, n, ino as int, actions),
            }
    }
}

/// Whether `newfstatat` with `flags` follows a final symlink.
pub open spec fn stat_follows(flags: u64) -> bool {
    flags & AT_SYMLINK_NOFOLLOW == 0
}

/// Whether `actions` and `b` write inode `ino`'s `stat` record to `buf`.
pub open spec fn pipe_stat_out(
    a: KernelState,
    b: KernelState,
    buf: u64,
    p: int,
    actions: Seq<Action>,
) -> bool {
    &&& actions.len() == 1
    &&& actions[0] matches Action::CopyToUser { address, bytes } && address == buf && bytes@
        == meta::pipe_stat_bytes(p, a.pipes()[p].uid, a.pipes()[p].gid)
    &&& b.pending() == Pending::StatOut
}

/// Whether `actions` and `b` copy the `stat` record of inode `ino` to
/// `buf`, as a `newfstatat` or `fstat` ends.
pub open spec fn stat_out(
    a: KernelState,
    b: KernelState,
    buf: u64,
    ino: int,
    actions: Seq<Action>,
) -> bool {
    &&& actions.len() == 1
    &&& actions[0] matches Action::CopyToUser { address, bytes } && address == buf && bytes@
        == meta::stat_bytes(a.fs(), ino)
    &&& b.pending() == Pending::StatOut
}

/// Whether `actions` and `b` complete a `newfstatat` of `a`, now that its
/// path is copied in as `bytes`: the same errors as `openat` for the path;
/// `ENOENT` for an empty one unless `AT_EMPTY_PATH`; `EINVAL` for another
/// flag; then the lookup, following a final symlink unless
/// `AT_SYMLINK_NOFOLLOW`.
pub open spec fn stat_done_spec(
    a: KernelState,
    b: KernelState,
    dirfd: u64,
    flags: u64,
    buf: u64,
    bytes: Seq<u8>,
    actions: Seq<Action>,
) -> bool {
    let nothing_else = b.pending() == Pending::Nothing;
    if forall|k: int| 0 <= k < bytes.len() ==> bytes[k] != 0 {
        let error = if bytes.len() >= PATH_MAX {
            ENAMETOOLONG
        } else {
            EFAULT
        };
        actions == seq![Action::Return((-error) as i64)] && nothing_else
    } else {
        exists|n: int| #[trigger]
            first_nul(bytes, n) && if n == 0 && flags & AT_EMPTY_PATH == 0 {
                actions == seq![Action::Return((-ENOENT) as i64)] && nothing_else
            } else if flags & !(AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT | AT_EMPTY_PATH) != 0 {
                actions == seq![Action::Return((-EINVAL) as i64)] && nothing_else
            } else if n == 0 && dirfd != AT_FDCWD && file::is_open(a.files(), dirfd)
                && file::open_file(a.files(), dirfd).pipe is Some {
                // A pipe, which has no inode in the tree.
                pipe_stat_out(
                    a,
                    b,
                    buf,
                    file::open_file(a.files(), dirfd).pipe.unwrap() as int,
                    actions,
                )
            } else {
                exists|r: Result<usize, i64>| #[trigger]
                    file::lookup_spec(
                        a.fs(),
                        a.files(),
                        a.cwd(),
                        dirfd,
                        bytes.take(n),
                        stat_follows(flags),
                        a.creds(),
                        r,
                    ) && match r {
                        Ok(ino) => stat_out(a, b, buf, ino as int, actions),
                        Err(e) => actions == seq![Action::Return((-e) as i64)] && nothing_else,
                    }
            }
    }
}

/// The bytes a console `read` of up to `count` takes from terminal `t`'s
/// oldest completed line: at most that line, as [`Tty::read`] takes them.
pub open spec fn line_out(t: Tty, count: u64) -> Seq<u8> {
    let first = t.lines()[0];
    if count >= first.len() {
        first
    } else {
        first.take(count as int)
    }
}

/// Whether terminal `u` is terminal `t` with [`line_out`] taken.
pub open spec fn took(t: Tty, u: Tty, count: u64) -> bool {
    let first = t.lines()[0];
    let out = line_out(t, count);
    &&& t.lines().len() > 0
    &&& u.lines() == if count >= first.len() {
        t.lines().drop_first()
    } else {
        t.lines().update(0, first.skip(count as int))
    }
    &&& u.taken() == t.taken() + out
    &&& u.line() == t.line() && u.settings() == t.settings() && u.window() == t.window()
    &&& u.column() == t.column() && u.canon() == t.canon() && u.cooked() == t.cooked()
}

/// Whether `actions` and `b` offer a console `read` of up to `count` bytes
/// into `buf` the start of `a`'s oldest completed line: an end of file is
/// taken, and returns 0 at once; otherwise the bytes are copied, and taken
/// only once the copy reports how many arrived.
pub open spec fn offered(
    a: KernelState,
    b: KernelState,
    buf: u64,
    count: u64,
    actions: Seq<Action>,
) -> bool {
    let out = line_out(a.tty(), count);
    if out.len() == 0 {
        &&& took(a.tty(), b.tty(), count)
        &&& actions == seq![Action::Return(0)]
        &&& b.pending() == Pending::Nothing
    } else {
        &&& b.tty() == a.tty()
        &&& actions.len() == 1
        &&& actions[0] matches Action::CopyToUser { address, bytes } && address == buf && bytes@
            == out
        &&& b.pending() == Pending::ConsoleOut { count }
    }
}

/// A `read` of the console, of up to `count` bytes into `buf`: 0 for no
/// byte; with a completed line, the bytes the terminal takes from it, at
/// most `count`, at most `MAX_RW_COUNT`; without one, `EAGAIN` if
/// `nonblock`, as Linux's `n_tty_read` returns, and otherwise the process
/// blocks.
/// Whether a read of a terminal with settings `t` never waits: in
/// non-canonical mode, with `VMIN` 0.
pub open spec fn polls(t: tty::Termios) -> bool {
    t.lflag & tty::ICANON == 0 && t.cc@[tty::VMIN as int] == 0
}

pub open spec fn console_read_spec(
    a: KernelState,
    b: KernelState,
    buf: u64,
    count: u64,
    nonblock: bool,
    actions: Seq<Action>,
) -> bool {
    // In the background, as Linux's `job_control`: SIGTTIN, or EIO if the
    // process ignores it, or its group is orphaned.
    if background(a) {
        if ignores(a, SIGTTIN) || orphaned(a) {
            actions == seq![Action::Return((-EIO) as i64)] && b.pending() == a.pending() && b.tty()
                == a.tty()
        } else {
            bg_spec(a, b, SIGTTIN, actions)
        }
    } else {
        let count = if count <= MAX_RW_COUNT {
            count
        } else {
            MAX_RW_COUNT
        };
        if count == 0 {
            actions == seq![Action::Return(0)] && b.pending() == a.pending() && b.tty() == a.tty()
        } else if a.tty().lines().len() == 0 && polls(a.tty().settings()) {
            // Non-canonical with VMIN 0: no wait, even without O_NONBLOCK.
            actions == seq![Action::Return(0)] && b.pending() == a.pending() && b.tty() == a.tty()
        } else if a.tty().lines().len() == 0 && nonblock {
            actions == seq![Action::Return((-EAGAIN) as i64)] && b.pending() == a.pending()
                && b.tty() == a.tty()
        } else if a.tty().lines().len() == 0 {
            actions == seq![Action::Block] && b.pending() == Pending::ConsoleRead { buf, count }
                && b.tty() == a.tty()
        } else {
            offered(a, b, buf, count, actions)
        }
    }
}

/// What typed `bytes` do: as [`typed_spec`] says; then, if they raise
/// signals and the console is a session's controlling terminal, each goes
/// to its foreground process group, as [`raised_spec`] says, as Linux's
/// `isig` does.
pub open spec fn input_spec(
    a: KernelState,
    b: KernelState,
    bytes: Seq<u8>,
    actions: Seq<Action>,
) -> bool {
    let sigs = tty::type_signals(a.tty().settings(), bytes);
    match a.ctty() {
        Some(c) if sigs.len() > 0 => exists|m: KernelState, acts: Seq<Action>| #[trigger]
            typed_spec(a, m, bytes, acts) && raised_spec(m, b, c.pgrp, sigs, acts, actions),
        _ => typed_spec(a, b, bytes, actions),
    }
}

/// What signals `sigs`, one after another, from the kernel to process
/// group `pgrp`, do to the processes not running, as [`kill_from`] says of
/// each, from `procs`, `zombies`, parent `ppid`, `ctty`, and the running
/// process's pending `signals`, after the IDs of `ended`.
pub open spec fn group_from(
    a: KernelState,
    pgrp: u32,
    sigs: Seq<u64>,
    procs: Seq<Proc>,
    zombies: Seq<Zombie>,
    ppid: u32,
    ctty: Option<Ctty>,
    signals: u64,
    ended: Seq<u32>,
) -> (Seq<Proc>, Seq<Zombie>, u32, Option<Ctty>, u64, Seq<u32>)
    decreases sigs.len(),
{
    if sigs.len() == 0 {
        (procs, zombies, ppid, ctty, signals, ended)
    } else {
        let (procs2, zombies2, ppid2, ctty2, signals2, ended2) = group_from(
            a,
            pgrp,
            sigs.drop_last(),
            procs,
            zombies,
            ppid,
            ctty,
            signals,
            ended,
        );
        kill_from(
            a,
            Who::Group(pgrp),
            sigs.last(),
            procs2,
            zombies2,
            ppid2,
            ctty2,
            signals2,
            0,
            ended2,
        )
    }
}

/// The pending signals `signals`, once each of `sigs`, one after another,
/// is sent to a process that blocks `blocked`, with `actions`, init if
/// `init`, as [`sent`] says.
pub open spec fn sent_each(
    signals: u64,
    blocked: u64,
    actions: Seq<SigAction>,
    init: bool,
    sigs: Seq<u64>,
) -> u64
    decreases sigs.len(),
{
    if sigs.len() == 0 {
        signals
    } else {
        let sig = sigs.last();
        sent(
            sent_each(signals, blocked, actions, init, sigs.drop_last()),
            discards(blocked, actions, init, sig),
            sig,
        )
    }
}

/// What typed signals `sigs` do, once typing left `m` and actions `acts`:
/// each goes to every process of group `pgrp`, the running one too, as
/// `kill` sends it, with no right needed. The processes they end end first,
/// each forgotten by the HAL. If the running process ends too, only the
/// echo of `acts` stays, before its end; otherwise `acts` follow as they
/// are.
/// shortcut: with the running process writing a result to user memory, or
/// waiting on anything but the console, a sleep, `ppoll`, or
/// `rt_sigsuspend`, typed signals are lost; the HAL takes input only while
/// a process runs or waits.
pub open spec fn raised_spec(
    m: KernelState,
    b: KernelState,
    pgrp: u32,
    sigs: Seq<u64>,
    acts: Seq<Action>,
    actions: Seq<Action>,
) -> bool {
    if !sends_ok(m.pending()) {
        b == m && actions == acts
    } else {
        let init = m.pid() == INIT;
        let (procs3, zombies3, ppid3, ctty3, signals3, ended) = group_from(
            m,
            pgrp,
            sigs,
            m.procs(),
            m.zombies(),
            m.ppid(),
            m.ctty(),
            m.signals(),
            Seq::empty(),
        );
        let signals = if m.job().pgid == pgrp {
            sent_each(signals3, m.blocked(), m.sigactions(), init, sigs)
        } else {
            signals3
        };
        let reaps = ended.map_values(|pid: u32| Action::Reap(pid));
        let n = reaps.len() as int;
        let (rest, fatal) = delivery(signals, m.blocked(), m.sigactions(), init, 1);
        let rest = unstopped(
            rest,
            m.blocked(),
            m.sigactions(),
            orphan_group(m.pid(), ppid3, m.job(), procs3, m.job().pgid),
        );
        &&& actions.len() >= n && actions.take(n) == reaps
        &&& match fatal {
            None => {
                // The running process goes on.
                let goes_on = b.signals() == rest && b.procs() == procs3 && b.zombies() == zombies3
                    && b.ppid() == ppid3 && b.ctty() == ctty3 && but_signals(m, b) && b.pollfds()
                    == m.pollfds();
                match next_caught(rest, m.blocked(), m.sigactions(), 1) {
                    Some(s) if interruptible(m.pending()) => {
                        // A caught signal interrupts the wait, as Linux's
                        // ERESTARTSYS for a read, which runs again once the
                        // handler returns if its action has SA_RESTART, and
                        // ERESTARTNOHAND or ERESTART_RESTARTBLOCK for the
                        // others, which return EINTR; once `rt_sigsuspend`'s
                        // handler returns, its saved mask comes back.
                        &&& acts.len() >= 1 && actions.skip(n) == seq![
                            acts[0],
                            if (m.pending() is ConsoleRead || m.pending() is PipeWait)
                                && m.sigactions()[s - 1].flags & SA_RESTART != 0 {
                                Action::Restart
                            } else {
                                Action::Return((-EINTR) as i64)
                            },
                        ]
                        &&& goes_on && b.pending() == Pending::Nothing
                        &&& m.pending() matches Pending::Suspended { saved } ==> b.saved() == Some(
                            saved,
                        )
                    },
                    _ => match stop_of(rest, m.blocked(), m.sigactions(), init) {
                        // Otherwise a stop signal stops it, its wait run
                        // again once it continues.
                        Some(s) if stoppable(m.pending()) => {
                            let k = if m.pending() is Nothing {
                                n + 1
                            } else {
                                n + 2
                            };
                            &&& acts.len() >= 1 && actions.len() >= k && actions[n] == acts[0]
                            &&& !(m.pending() is Nothing) ==> actions[n + 1] == Action::Restart
                            &&& exists|e: KernelState| #[trigger]
                                but_signals(m, e) && e.signals() == rest && e.procs() == procs3
                                    && e.zombies() == zombies3 && e.ppid() == ppid3 && e.ctty()
                                    == ctty3 && e.pending() == Pending::Nothing && stop_spec(
                                    e,
                                    b,
                                    s,
                                    actions.skip(k),
                                )
                        },
                        _ => goes_on && actions.skip(n) == acts && b.pending() == m.pending(),
                    },
                }
            },
            // The running process ends, by the signal.
            Some(s) => {
                &&& actions.len() > n && acts.len() >= 1 && actions[n] == acts[0]
                &&& exists|e: KernelState| #[trigger]
                    but_signals(m, e) && e.signals() == signals3 && e.procs() == procs3
                        && e.zombies() == zombies3 && e.ppid() == ppid3 && e.ctty() == ctty3
                        && exit_spec(e, b, s as u16, actions.skip(n + 1))
            },
        }
    }
}

/// What typed `bytes` do: the terminal takes them, as
/// [`tty::type_bytes`] says, and the console gets their echo. A `read` of
/// the console waiting for a line then takes it, if one is complete;
/// otherwise the process stays blocked. A sleep goes on.
pub open spec fn typed_spec(
    a: KernelState,
    b: KernelState,
    bytes: Seq<u8>,
    actions: Seq<Action>,
) -> bool {
    let t = a.tty();
    let (typed, echo) = tty::type_bytes(t.settings(), t.typing(), bytes);
    let (col, canon, line, lines) = typed;
    // What a signal character discarded, unread.
    let gone = tty::type_discards(t.settings(), t.typing(), bytes);
    &&& actions.len() >= 1
    &&& actions[0] matches Action::Console(sent) && sent@
        == echo
    // Stored waits on the console wake once it has a line.
    &&& b.procs() == procs::hear(a.procs(), b.tty().lines().len() > 0)
    &&& b.tty().settings() == t.settings() && b.tty().window() == t.window()
    &&& match a.pending() {
        Pending::ConsoleRead { buf, count } => if lines.len() == 0 {
            &&& actions == seq![actions[0], Action::Block]
            &&& b.pending() == a.pending()
            &&& b.tty().typing() == typed && b.tty().taken() == t.taken() + gone
        } else {
            let first = lines[0];
            let out = if count >= first.len() {
                first
            } else {
                first.take(count as int)
            };
            &&& b.tty().line() == line && b.tty().column() == col && b.tty().canon() == canon
            &&& if out.len() == 0 {
                // An end of file: taken, and 0 returned.
                &&& b.tty().lines() == lines.drop_first()
                &&& b.tty().taken() == t.taken() + gone
                &&& actions.drop_first() == seq![Action::Return(0)]
                &&& b.pending() == Pending::Nothing
            } else {
                &&& b.tty().lines() == lines
                &&& b.tty().taken() == t.taken() + gone
                &&& actions.len() == 2
                &&& actions[1] matches Action::CopyToUser { address, bytes } && address == buf
                    && bytes@ == out
                &&& b.pending() == Pending::ConsoleOut { count }
            }
        },
        Pending::Sleeping { deadline } => {
            // The sleep goes on.
            &&& actions == seq![actions[0], Action::SleepUntil(deadline)]
            &&& b.pending() == a.pending()
            &&& b.tty().typing() == typed && b.tty().taken() == t.taken() + gone
        },
        Pending::Suspended { .. } | Pending::PipeWait => {
            // The wait goes on, unless a typed signal interrupts it, as
            // [`raised_spec`] says.
            &&& actions == seq![actions[0], Action::Block]
            &&& b.pending() == a.pending()
            &&& b.tty().typing() == typed && b.tty().taken() == t.taken() + gone
        },
        Pending::Polling { fds, end } => {
            // A `ppoll` is done once an entry returns events; otherwise it
            // goes on.
            &&& b.tty().typing() == typed && b.tty().taken() == t.taken() + gone
            &&& poll_goes_on(a, b, fds, end, actions.drop_first())
        },
        _ => {
            &&& actions == seq![actions[0]]
            &&& b.pending() == a.pending()
            &&& b.tty().typing() == typed && b.tty().taken() == t.taken() + gone
        },
    }
}

/// The length of each field of `struct utsname`, and their number.
pub const UTS_FIELD: usize = 65;

pub const UTS_FIELDS: usize = 6;

/// A field of `struct utsname`: `text`, then zero bytes to its length.
pub open spec fn uts_field(text: Seq<u8>) -> Seq<u8> {
    text + Seq::new((UTS_FIELD - text.len()) as nat, |i: int| 0u8)
}

/// What `uname` reports, as `struct utsname`: the system `Linux`, so that
/// programs take the kernel for one; node name `(none)`, Linux's default
/// before one is set; release `6.12.0-toykernel`; version `#1`; machine
/// `aarch64`; and domain name `(none)`.
pub open spec fn utsname_bytes() -> Seq<u8> {
    uts_field(seq![0x4cu8, 0x69, 0x6e, 0x75, 0x78]) + uts_field(
        seq![0x28u8, 0x6e, 0x6f, 0x6e, 0x65, 0x29],
    ) + uts_field(
        seq![
            0x36u8,
            0x2e,
            0x31,
            0x32,
            0x2e,
            0x30,
            0x2d,
            0x74,
            0x6f,
            0x79,
            0x6b,
            0x65,
            0x72,
            0x6e,
            0x65,
            0x6c,
        ],
    ) + uts_field(seq![0x23u8, 0x31]) + uts_field(seq![0x61u8, 0x61, 0x72, 0x63, 0x68, 0x36, 0x34])
        + uts_field(seq![0x28u8, 0x6e, 0x6f, 0x6e, 0x65, 0x29])
}

/// Appends [`uts_field`] of `text` to `out`.
fn push_uts_field(out: &mut Vec<u8>, text: &[u8])
    requires
        text@.len() <= UTS_FIELD,
    ensures
        final(out)@ == old(out)@ + uts_field(text@),
{
    let ghost start = out@;
    let mut i: usize = 0;
    while i < UTS_FIELD
        invariant
            i <= UTS_FIELD,
            text@.len() <= UTS_FIELD,
            out@ == start + uts_field(text@).take(i as int),
        decreases UTS_FIELD - i,
    {
        out.push(
            if i < text.len() {
                text[i]
            } else {
                0
            },
        );
        i += 1;
        assert(out@ =~= start + uts_field(text@).take(i as int));
    }
    assert(uts_field(text@).take(UTS_FIELD as int) =~= uts_field(text@));
}

/// [`utsname_bytes`], computed.
fn utsname() -> (r: Vec<u8>)
    ensures
        r@ == utsname_bytes(),
        r@.len() == UTS_FIELD * UTS_FIELDS,
{
    // `Linux`, `(none)`, `6.12.0-toykernel`, `#1`, and `aarch64`, as arrays,
    // whose bytes Verus sees.
    let linux = [0x4cu8, 0x69, 0x6e, 0x75, 0x78];
    let none = [0x28u8, 0x6e, 0x6f, 0x6e, 0x65, 0x29];
    let release = [
        0x36u8,
        0x2e,
        0x31,
        0x32,
        0x2e,
        0x30,
        0x2d,
        0x74,
        0x6f,
        0x79,
        0x6b,
        0x65,
        0x72,
        0x6e,
        0x65,
        0x6c,
    ];
    let version = [0x23u8, 0x31];
    let machine = [0x61u8, 0x61, 0x72, 0x63, 0x68, 0x36, 0x34];
    let mut r = Vec::new();
    push_uts_field(&mut r, &linux);
    push_uts_field(&mut r, &none);
    push_uts_field(&mut r, &release);
    push_uts_field(&mut r, &version);
    push_uts_field(&mut r, &machine);
    push_uts_field(&mut r, &none);
    proof {
        assert(linux@ =~= seq![0x4cu8, 0x69, 0x6e, 0x75, 0x78]);
        assert(none@ =~= seq![0x28u8, 0x6e, 0x6f, 0x6e, 0x65, 0x29]);
        assert(release@ =~= seq![
            0x36u8,
            0x2e,
            0x31,
            0x32,
            0x2e,
            0x30,
            0x2d,
            0x74,
            0x6f,
            0x79,
            0x6b,
            0x65,
            0x72,
            0x6e,
            0x65,
            0x6c,
        ]);
        assert(version@ =~= seq![0x23u8, 0x31]);
        assert(machine@ =~= seq![0x61u8, 0x61, 0x72, 0x63, 0x68, 0x36, 0x34]);
        assert(r@ =~= utsname_bytes());
    }
    r
}

/// Whether clock `id` is one the kernel keeps: `Some(true)` for the clocks
/// of the time since 1970 (`CLOCK_REALTIME`, `_COARSE`, `_ALARM`, and
/// `CLOCK_TAI`, whose offset Linux starts at 0), `Some(false)` for those of
/// the time since boot (`CLOCK_MONOTONIC`, `_RAW`, `_COARSE`,
/// `CLOCK_BOOTTIME`, `_ALARM`, and the CPU-time clocks), `None` for others.
/// shortcut: the CPU-time clocks count the time since boot, as if the
/// process never waited; count each process's own time when a program
/// relies on it.
pub open spec fn clock_kind(id: u64) -> Option<bool> {
    if id == 0 || id == 5 || id == 8 || id == 11 {
        Some(true)
    } else if id == 1 || id == 2 || id == 3 || id == 4 || id == 6 || id == 7 || id == 9 {
        Some(false)
    } else {
        None
    }
}

/// The bytes of a `struct timespec` for `ns` nanoseconds: seconds, then
/// nanoseconds.
pub open spec fn timespec_bytes(ns: u64) -> Seq<u8> {
    meta::le(ns / NSEC_PER_SEC, 8) + meta::le(ns % NSEC_PER_SEC, 8)
}

/// The bytes of a `struct timeval` for `ns` nanoseconds: seconds, then
/// microseconds.
pub open spec fn timeval_bytes(ns: u64) -> Seq<u8> {
    meta::le(ns / NSEC_PER_SEC, 8) + meta::le(ns % NSEC_PER_SEC / 1000, 8)
}

/// The nanoseconds a `struct timespec` of `sec` and `nsec` holds, held at
/// `u64::MAX`; `None` if invalid: a negative field, or `nsec` of a second
/// or more, as Linux's `timespec64_valid` says.
pub open spec fn timespec_ns(sec: u64, nsec: u64) -> Option<u64> {
    if sec > i64::MAX as u64 || nsec >= NSEC_PER_SEC {
        None
    } else if sec as int * NSEC_PER_SEC + nsec > u64::MAX {
        Some(u64::MAX)
    } else {
        Some((sec as int * NSEC_PER_SEC + nsec) as u64)
    }
}

/// When a sleep of `ns` nanoseconds that starts at `monotonic` and
/// `realtime` ends, as nanoseconds since boot: `ns` later, or, if `abs`,
/// at `ns` on its clock; held at `u64::MAX`.
pub open spec fn deadline(ns: u64, wall: bool, abs: bool, monotonic: u64, realtime: u64) -> u64 {
    if !abs {
        if monotonic as int + ns > u64::MAX {
            u64::MAX
        } else {
            (monotonic + ns) as u64
        }
    } else if !wall {
        ns
    } else if ns <= realtime {
        monotonic
    } else if monotonic as int + (ns - realtime) > u64::MAX {
        u64::MAX
    } else {
        (monotonic + (ns - realtime)) as u64
    }
}

/// Whether `actions` copy `bytes` to user memory at `address`, and nothing
/// else.
pub open spec fn copies(actions: Seq<Action>, address: u64, bytes: Seq<u8>) -> bool {
    &&& actions.len() == 1
    &&& actions[0] matches Action::CopyToUser { address: x, bytes: y } && x == address && y@
        == bytes
}

/// What the time, `monotonic` and `realtime`, does to the syscall waiting
/// for it.
pub open spec fn time_spec(
    a: KernelState,
    b: KernelState,
    monotonic: u64,
    realtime: u64,
    actions: Seq<Action>,
) -> bool {
    match a.pending() {
        Pending::ClockRead { wall, buf } => {
            &&& copies(
                actions,
                buf,
                timespec_bytes(
                    if wall {
                        realtime
                    } else {
                        monotonic
                    },
                ),
            )
            &&& b.pending() == Pending::Fill { size: 16 }
        },
        Pending::TodRead { tv, tz } => {
            &&& copies(actions, tv, timeval_bytes(realtime))
            &&& b.pending() == Pending::TodOut { tz }
        },
        Pending::SleepClock { ns, wall, abs } => {
            let end = deadline(ns, wall, abs, monotonic, realtime);
            if end <= monotonic {
                actions == seq![Action::Return(0)] && b.pending() == Pending::Nothing
            } else {
                actions == seq![Action::SleepUntil(end)] && b.pending() == Pending::Sleeping {
                    deadline: end,
                }
            }
        },
        Pending::Sleeping { deadline } => if deadline <= monotonic {
            actions == seq![Action::Return(0)] && b.pending() == Pending::Nothing
        } else {
            actions == seq![Action::SleepUntil(deadline)] && b.pending() == a.pending()
        },
        Pending::PollClock { fds, ns } => {
            let end = deadline(ns, false, false, monotonic, realtime);
            if end <= monotonic {
                poll_done(a.pollfds(), b, fds, actions)
            } else {
                &&& actions == seq![Action::SleepUntil(end)]
                &&& b.pending() == Pending::Polling { fds, end: Some(end) }
                &&& b.pollfds() == a.pollfds()
            }
        },
        Pending::Polling { fds, end: Some(end) } => if end <= monotonic {
            poll_done(a.pollfds(), b, fds, actions)
        } else {
            actions == seq![Action::SleepUntil(end)] && b.pending() == a.pending() && b.pollfds()
                == a.pollfds()
        },
        _ => actions == Seq::<Action>::empty() && b.pending() == a.pending(),
    }
}

/// The descriptor of entry `k` of a `struct pollfd` array: its first four
/// bytes, an `int`.
pub open spec fn pollfd_fd(bytes: Seq<u8>, k: int) -> u32 {
    (bytes[8 * k] as u32) | ((bytes[8 * k + 1] as u32) << 8u32) | ((bytes[8 * k + 2] as u32)
        << 16u32) | ((bytes[8 * k + 3] as u32) << 24u32)
}

/// The events entry `k` asks for: its next two bytes, a `short`.
pub open spec fn pollfd_events(bytes: Seq<u8>, k: int) -> u16 {
    (bytes[8 * k + 4] as u16) | ((bytes[8 * k + 5] as u16) << 8u16)
}

/// The events descriptor `fd` reports, of `events`, as Linux's `do_pollfd`
/// says: none for a negative descriptor; `POLLNVAL` for one not open;
/// otherwise those it is ready for, of `events`, `POLLERR`, and `POLLHUP`.
/// Every file has room to write, and input to read but the console, which
/// has it if `readable`: the terminal has bytes for a `read`; and a pipe's
/// end, as Linux's `pipe_poll` says: a read end has input once the pipe
/// holds bytes, and `POLLHUP` once no write end is open; a write end has
/// room once a write of [`pipe::PIPE_BUF`] bytes fits, and `POLLERR` once
/// no read end is open.
pub open spec fn revents(
    files: Files,
    fs: Fs,
    pipes: Seq<Pipe>,
    readable: bool,
    fd: u32,
    events: u16,
) -> u16 {
    if fd >= 0x8000_0000 {
        0
    } else if !file::is_open(files, fd as u64) {
        POLLNVAL
    } else if file::open_file(files, fd as u64).pipe is Some {
        let f = file::open_file(files, fd as u64);
        let p = f.pipe.unwrap() as int;
        let held = pipes[p].bytes().len();
        let rd: u16 = if !file::readable(f.flags) {
            0
        } else {
            (if held > 0 {
                POLLIN | POLLRDNORM
            } else {
                0
            }) | (if !pipe::has_end(files, p, true) {
                POLLHUP
            } else {
                0
            })
        };
        let wr: u16 = if !file::writable(f.flags) {
            0
        } else {
            (if PIPE_SIZE - held >= pipe::PIPE_BUF {
                POLLOUT | POLLWRNORM
            } else {
                0
            }) | (if !pipe::has_end(files, p, false) {
                POLLERR
            } else {
                0
            })
        };
        (rd | wr) & (events | POLLERR | POLLHUP)
    } else {
        let ready = if file::console(fs, file::open_file(files, fd as u64).ino as int)
            && !readable {
            POLLOUT | POLLWRNORM
        } else {
            POLLIN | POLLRDNORM | POLLOUT | POLLWRNORM
        };
        ready & (events | POLLERR | POLLHUP)
    }
}

/// [`revents`] of entry `k` of `bytes`.
pub open spec fn revents_at(
    files: Files,
    fs: Fs,
    pipes: Seq<Pipe>,
    readable: bool,
    bytes: Seq<u8>,
    k: int,
) -> u16 {
    revents(files, fs, pipes, readable, pollfd_fd(bytes, k), pollfd_events(bytes, k))
}

/// The first `n` entries of `bytes`, each with its returned events, the
/// last two bytes, set to [`revents_at`].
pub open spec fn poll_out(
    files: Files,
    fs: Fs,
    pipes: Seq<Pipe>,
    readable: bool,
    bytes: Seq<u8>,
    n: int,
) -> Seq<u8>
    decreases n,
{
    if n <= 0 {
        Seq::empty()
    } else {
        let r = revents_at(files, fs, pipes, readable, bytes, n - 1);
        poll_out(files, fs, pipes, readable, bytes, n - 1) + bytes.subrange(
            8 * (n - 1),
            8 * (n - 1) + 6,
        ) + seq![(r & 0xff) as u8, (r >> 8u16) as u8]
    }
}

/// How many of the first `n` entries of `bytes` return events.
pub open spec fn poll_count(
    files: Files,
    fs: Fs,
    pipes: Seq<Pipe>,
    readable: bool,
    bytes: Seq<u8>,
    n: int,
) -> int
    decreases n,
{
    if n <= 0 {
        0
    } else {
        poll_count(files, fs, pipes, readable, bytes, n - 1) + if revents_at(
            files,
            fs,
            pipes,
            readable,
            bytes,
            n - 1,
        ) != 0 {
            1int
        } else {
            0
        }
    }
}

/// How many of `entries` return events, with `b`'s descriptors and
/// terminal.
pub open spec fn poll_ready(b: KernelState, entries: Seq<u8>) -> int {
    poll_count(
        b.files(),
        b.fs(),
        b.pipes(),
        b.tty().lines().len() > 0,
        entries,
        entries.len() as int / 8,
    )
}

/// Whether the `ppoll` of `entries` at `fds` ends as `b` and `actions` say:
/// the state keeps the entries with their returned events, with `b`'s
/// descriptors and terminal, and the call writes back the first entry's,
/// its last two bytes; Linux writes nothing else. With no entry, it returns
/// 0, or `EFAULT` for `fds` outside user space, which Linux's
/// `user_write_access_begin` checks even then.
pub open spec fn poll_done(
    entries: Seq<u8>,
    b: KernelState,
    fds: u64,
    actions: Seq<Action>,
) -> bool {
    let out = poll_out(
        b.files(),
        b.fs(),
        b.pipes(),
        b.tty().lines().len() > 0,
        entries,
        entries.len() as int / 8,
    );
    &&& b.pollfds() == out
    &&& if entries.len() < 8 {
        &&& actions == seq![
            Action::Return(
                if user_range(fds, 0) {
                    0
                } else {
                    (-EFAULT) as i64
                },
            ),
        ]
        &&& b.pending() == Pending::Nothing
    } else {
        &&& actions.len() == 1
        &&& actions[0] matches Action::CopyToUser { address, bytes } && address as int == fds + 6
            && bytes@ == out.subrange(6, 8)
        &&& b.pending() == Pending::PollOut { fds, count: poll_ready(b, entries) as u64, entry: 0 }
    }
}

/// What a `ppoll` of `entries` at `fds` does once it has them: it is done
/// if one returns events, or if `timeout` is 0; otherwise it waits, keeping
/// them, with no end if `timeout` is `None`, or until `timeout` nanoseconds
/// from the time it asks for.
pub open spec fn polled(
    entries: Seq<u8>,
    b: KernelState,
    fds: u64,
    timeout: Option<u64>,
    actions: Seq<Action>,
) -> bool {
    if poll_ready(b, entries) > 0 || timeout == Some(0u64) {
        poll_done(entries, b, fds, actions)
    } else {
        &&& b.pollfds() == entries
        &&& match timeout {
            None => actions == seq![Action::Block] && b.pending() == Pending::Polling {
                fds,
                end: None,
            },
            Some(ns) => actions == seq![Action::ReadClock] && b.pending() == Pending::PollClock {
                fds,
                ns,
            },
        }
    }
}

/// What a `ppoll` of `entries` at `fds`, which waited while another process
/// ran, does once it has them again: it is done if one returns events, or
/// if `expired`; otherwise a caught signal interrupts it; otherwise it waits
/// on, keeping them, until `end`.
pub open spec fn repolled(
    entries: Seq<u8>,
    b: KernelState,
    fds: u64,
    end: Option<u64>,
    expired: bool,
    actions: Seq<Action>,
) -> bool {
    if poll_ready(b, entries) > 0 || expired {
        poll_done(entries, b, fds, actions)
    } else if next_caught(b.signals(), b.blocked(), b.sigactions(), 1) is Some {
        // A caught signal, with no entry ready, interrupts it, as
        // ERESTARTNOHAND.
        actions == seq![Action::Return((-EINTR) as i64)] && b.pending() == Pending::Nothing
    } else {
        &&& b.pollfds() == entries
        &&& b.pending() == Pending::Polling { fds, end }
        &&& actions == seq![
            match end {
                None => Action::Block,
                Some(d) => Action::SleepUntil(d),
            },
        ]
    }
}

/// What the `ppoll` waiting in `a`, until `end`, does once the terminal is
/// as in `b`: it is done if an entry returns events; otherwise it goes on.
pub open spec fn poll_goes_on(
    a: KernelState,
    b: KernelState,
    fds: u64,
    end: Option<u64>,
    actions: Seq<Action>,
) -> bool {
    if poll_ready(b, a.pollfds()) > 0 {
        poll_done(a.pollfds(), b, fds, actions)
    } else {
        &&& b.pending() == a.pending()
        &&& b.pollfds() == a.pollfds()
        &&& actions == seq![
            match end {
                None => Action::Block,
                Some(d) => Action::SleepUntil(d),
            },
        ]
    }
}

/// What a `ppoll` of `nfds` entries at `fds`, which waits up to `timeout`,
/// does once its timeout and signal mask pass: with no entry, it goes on as
/// [`polled`] says; otherwise `EFAULT` if the entries do not lie in user
/// space, or it asks for them.
pub open spec fn poll_fds_spec(
    a: KernelState,
    b: KernelState,
    fds: u64,
    nfds: u64,
    timeout: Option<u64>,
    actions: Seq<Action>,
) -> bool {
    if nfds == 0 {
        polled(Seq::empty(), b, fds, timeout, actions)
    } else if !user_range(fds, (8 * nfds) as u64) {
        actions == seq![Action::Return((-EFAULT) as i64)] && b.pending() == Pending::Nothing
    } else {
        &&& actions == seq![
            Action::CopyFromUser { address: fds, len: (8 * nfds) as u64, to: Sink::Kernel },
        ]
        &&& b.pending() == Pending::PollFds { fds, nfds, timeout }
    }
}

/// Whether a process of `a`, running or not, is in process group `pgid`, and
/// in session `sid` unless `None`.
pub open spec fn group(a: KernelState, pgid: u32, sid: Option<u32>) -> bool {
    ||| a.job().pgid == pgid && (sid matches Some(s) ==> a.job().sid == s)
    ||| procs::in_group(a.procs(), pgid, sid)
}

/// Whether `b` and `actions` fail a syscall of `a` with `errno`, changing
/// nothing.
pub open spec fn refused(a: KernelState, b: KernelState, errno: i64, actions: Seq<Action>) -> bool {
    actions == seq![Action::Return((-errno) as i64)] && b == a
}

/// `setpgid(pid, pgid)`, as Linux checks it, in its order: `pid` 0 is the
/// running process, and `pgid` 0 is `pid`; `EINVAL` for a negative
/// `pgid`; `ESRCH` unless `pid` is the running process or a child of it;
/// for a child, `EPERM` if it is in another session, and `EACCES` if it ran
/// `execve`; `EPERM` for a session leader; and `EPERM` for joining a
/// process group that is not the process's own and has no process in the
/// running process's session. Otherwise the process moves to process group
/// `pgid`, and nothing else changes.
pub open spec fn setpgid_spec(
    a: KernelState,
    b: KernelState,
    args: [u64; 6],
    actions: Seq<Action>,
) -> bool {
    let pid = if args[0] & 0xffff_ffff == 0 {
        a.pid()
    } else {
        (args[0] & 0xffff_ffff) as u32
    };
    let pgid = if args[1] & 0xffff_ffff == 0 {
        pid
    } else {
        (args[1] & 0xffff_ffff) as u32
    };
    let joins = pgid == pid || group(a, pgid, Some(a.job().sid));
    let moved = actions == seq![Action::Return(0)] && b.pending() == a.pending() && b.ids()
        == a.ids() && b.blocked() == a.blocked() && b.memory() == a.memory() && b.pid() == a.pid()
        && b.ppid() == a.ppid() && b.zombies() == a.zombies() && b.next_pid() == a.next_pid()
        && b.sigactions() == a.sigactions() && b.ticks() == a.ticks();
    if pgid >= 0x8000_0000 {
        refused(a, b, EINVAL, actions)
    } else if pid >= 0x8000_0000 {
        refused(a, b, ESRCH, actions)
    } else if pid == a.pid() {
        if a.job().sid == a.pid() || !joins {
            refused(a, b, EPERM, actions)
        } else {
            moved && b.job() == (Job { pgid, ..a.job() }) && b.procs() == a.procs()
        }
    } else if exists|k: int|
        0 <= k < a.procs().len() && #[trigger] a.procs()[k].pid == pid && a.procs()[k].ppid
            == a.pid() {
        exists|k: int|
            0 <= k < a.procs().len() && #[trigger] a.procs()[k].pid == pid && a.procs()[k].ppid
                == a.pid() && {
                let c = a.procs()[k];
                if c.job.sid != a.job().sid {
                    refused(a, b, EPERM, actions)
                } else if c.job.execed {
                    refused(a, b, EACCES, actions)
                } else if c.job.sid == pid || !joins {
                    refused(a, b, EPERM, actions)
                } else {
                    &&& moved && b.job() == a.job()
                    &&& b.procs() == a.procs().update(k, Proc { job: Job { pgid, ..c.job }, ..c })
                }
            }
    } else {
        refused(a, b, ESRCH, actions)
    }
}

/// What `clock_gettime`, `gettimeofday`, `nanosleep`, `clock_nanosleep`,
/// and `ppoll` do.
#[verifier::opaque]
pub open spec fn clock_spec(
    a: KernelState,
    b: KernelState,
    number: u64,
    args: [u64; 6],
    actions: Seq<Action>,
) -> bool {
    let unchanged = b.pending() == a.pending() && b.ids() == a.ids() && b.blocked() == a.blocked()
        && b.memory() == a.memory();
    if number == SYS_CLOCK_GETTIME {
        match clock_kind(args[0] & 0xffff_ffff) {
            None => actions == seq![Action::Return((-EINVAL) as i64)] && unchanged,
            Some(wall) => actions == seq![Action::ReadClock] && b.pending() == Pending::ClockRead {
                wall,
                buf: args[1],
            },
        }
    } else if number == SYS_GETTIMEOFDAY {
        let (tv, tz) = (args[0], args[1]);
        if tv != 0 {
            actions == seq![Action::ReadClock] && b.pending() == Pending::TodRead { tv, tz }
        } else if tz != 0 {
            &&& actions.len() == 1
            &&& actions[0] matches Action::CopyToUser { address, bytes } && address == tz && bytes@
                == Seq::new(8, |i: int| 0u8)
            &&& b.pending() == Pending::Fill { size: 8 }
        } else {
            actions == seq![Action::Return(0)] && unchanged
        }
    } else if number == SYS_NANOSLEEP || number == SYS_CLOCK_NANOSLEEP {
        let (clock, flags, req) = if number == SYS_NANOSLEEP {
            (1u64, 0u64, args[0])
        } else {
            (args[0] & 0xffff_ffff, args[1] & 0xffff_ffff, args[2])
        };
        let kind = clock_kind(clock);
        if !(kind matches Some(_)) || clock == 2 || clock == 3 || clock == 4 || clock == 5 || clock
            == 6 {
            // Linux sleeps on the realtime, monotonic, boot-time, and TAI
            // clocks (and the alarm forms) only, not the raw, coarse, or
            // thread CPU-time ones.
            // shortcut: no sleeping on CLOCK_PROCESS_CPUTIME_ID.
            actions == seq![Action::Return((-EINVAL) as i64)] && unchanged
        } else if req >= USER_LIMIT {
            actions == seq![Action::Return((-EFAULT) as i64)] && unchanged
        } else {
            &&& actions == seq![Action::CopyFromUser { address: req, len: 16, to: Sink::Kernel }]
            &&& b.pending() == Pending::SleepRequest {
                wall: kind == Some(true),
                abs: flags & TIMER_ABSTIME != 0,
            }
        }
    } else {
        // ppoll.
        let (fds, nfds, tsp) = (args[0], args[1] & 0xffff_ffff, args[2]);
        // A signal mask of the wrong size, or more entries than descriptors.
        let bad = (args[3] != 0 && args[4] != 8) || nfds > MAX_FDS;
        if tsp != 0 {
            if !user_range(tsp, 16) {
                actions == seq![Action::Return((-EFAULT) as i64)] && unchanged
            } else {
                &&& actions == seq![
                    Action::CopyFromUser { address: tsp, len: 16, to: Sink::Kernel },
                ]
                &&& b.pending() == Pending::PollTimeout { fds, nfds, bad }
            }
        } else if bad {
            actions == seq![Action::Return((-EINVAL) as i64)] && unchanged
        } else {
            poll_fds_spec(a, b, fds, nfds, None, actions)
        }
    }
}

/// What `setpgid`, `setsid`, `getpgid`, and `getsid` do.
#[verifier::opaque]
pub open spec fn job_spec(
    a: KernelState,
    b: KernelState,
    number: u64,
    args: [u64; 6],
    actions: Seq<Action>,
) -> bool {
    let unchanged = b.pending() == a.pending() && b.ids() == a.ids() && b.blocked() == a.blocked()
        && b.memory() == a.memory();
    if number == SYS_SETPGID {
        setpgid_spec(a, b, args, actions)
    } else if number == SYS_SETSID {
        // EPERM for a session leader, or if a process group has the running
        // process's ID, its own included; otherwise it leads a new session
        // and process group of its ID.
        if a.job().sid == a.pid() || group(a, a.pid(), None) {
            refused(a, b, EPERM, actions)
        } else {
            &&& actions == seq![Action::Return(a.pid() as i64)]
            &&& b.job() == (Job { pgid: a.pid(), sid: a.pid(), ..a.job() })
            &&& b.procs() == a.procs() && b.pid() == a.pid() && b.ppid() == a.ppid()
            &&& b.zombies() == a.zombies() && b.next_pid() == a.next_pid()
            &&& b.sigactions() == a.sigactions() && b.ticks() == a.ticks()
            &&& unchanged
        }
    } else {
        // getpgid or getsid.
        // The process group or session of process `pid`, 0 for the running
        // one; ESRCH for no such process, a negative ID among them.
        // shortcut: zombies are not found, where Linux finds them until
        // they are collected; keep their process group and session when a
        // program asks for a zombie's.
        let pid = (args[0] & 0xffff_ffff) as u32;
        if pid >= 0x8000_0000 {
            actions == seq![Action::Return((-ESRCH) as i64)] && unchanged
        } else if pid == 0 || pid == a.pid() {
            actions == seq![Action::Return(job_id(number, a.job()))] && unchanged
        } else if exists|k: int| 0 <= k < a.procs().len() && #[trigger] a.procs()[k].pid == pid {
            &&& unchanged
            &&& exists|k: int|
                0 <= k < a.procs().len() && #[trigger] a.procs()[k].pid == pid && actions == seq![
                    Action::Return(job_id(number, a.procs()[k].job)),
                ]
        } else {
            actions == seq![Action::Return((-ESRCH) as i64)] && unchanged
        }
    }
}

/// Whether a process of `a`, running or not, has ID `pid`, and is in
/// session `sid` unless `None`.
pub open spec fn has_pid(a: KernelState, pid: u32, sid: Option<u32>) -> bool {
    ||| a.pid() == pid && (sid matches Some(s) ==> a.job().sid == s)
    ||| exists|k: int|
        0 <= k < a.procs().len() && #[trigger] a.procs()[k].pid == pid && (sid matches Some(s)
            ==> a.procs()[k].job.sid == s)
}

/// Whether the console is the running process's controlling terminal: its
/// session's.
pub open spec fn controls(a: KernelState) -> bool {
    a.ctty() matches Some(c) && c.sid == a.job().sid
}

/// Whether the running process of `a` is in the background of the console:
/// in the session the console controls, outside its foreground process
/// group, as Linux's `__tty_check_change` checks.
pub open spec fn background(a: KernelState) -> bool {
    a.ctty() matches Some(c) && c.sid == a.job().sid && c.pgrp != a.job().pgid
}

/// Whether the running process of `a` blocks or ignores signal `sig`, as
/// Linux's `is_ignored` says.
pub open spec fn ignores(a: KernelState, sig: u64) -> bool {
    a.blocked() & sig_bit(sig) != 0 || a.sigactions()[sig - 1].handler == SIG_IGN
}

/// Whether a process with parent `ppid`, in session `sid`, keeps process
/// group `g` from being orphaned, as Linux's `will_become_orphaned_pgrp`
/// checks: its parent, not init, is in another group of its session; the
/// parent is the running process, with ID `pid` and job `job`, or one of
/// `procs`.
pub open spec fn anchored(
    pid: u32,
    job: Job,
    procs: Seq<Proc>,
    ppid: u32,
    sid: u32,
    g: u32,
) -> bool {
    &&& ppid != INIT
    &&& (ppid == pid && job.pgid != g && job.sid == sid) || exists|k: int|
        0 <= k < procs.len() && #[trigger] procs[k].pid == ppid && procs[k].job.pgid != g
            && procs[k].job.sid == sid
}

/// Whether process group `g` is orphaned, as Linux's
/// `will_become_orphaned_pgrp` says, with the running process's ID `pid`,
/// parent `ppid`, and job `job`, and the other processes `procs`: none of
/// its members is [`anchored`].
pub open spec fn orphan_group(pid: u32, ppid: u32, job: Job, procs: Seq<Proc>, g: u32) -> bool {
    &&& !(job.pgid == g && anchored(pid, job, procs, ppid, job.sid, g))
    &&& forall|k: int|
        0 <= k < procs.len() && #[trigger] procs[k].job.pgid == g ==> !anchored(
            pid,
            job,
            procs,
            procs[k].ppid,
            procs[k].job.sid,
            g,
        )
}

/// Whether the running process of `a` is in an orphaned process group, as
/// [`orphan_group`] says, which Linux's `__tty_check_change` gives `EIO`
/// rather than a signal that would stop it for good.
pub open spec fn orphaned(a: KernelState) -> bool {
    orphan_group(a.pid(), a.ppid(), a.job(), a.procs(), a.job().pgid)
}

/// Whether a change to the console from the running process of `a` raises
/// `SIGTTOU`, as Linux's `tty_check_change` says: in the background, unless
/// it ignores the signal, when the change goes on.
pub open spec fn ttou(a: KernelState) -> bool {
    background(a) && !ignores(a, SIGTTOU)
}

/// Whether a write of descriptor `fd` from the running process of `a`
/// raises `SIGTTOU`, as Linux's `n_tty_write` says: to the console, with
/// `TOSTOP`, as [`ttou`] says.
pub open spec fn ttou_write(a: KernelState, fd: u64) -> bool {
    &&& file::console(a.fs(), file::open_file(a.files(), fd).ino as int)
    &&& a.tty().settings().lflag & tty::TOSTOP != 0
    &&& ttou(a)
}

/// What a call of the running process of `a`, in the background, that may
/// not use the console does, as Linux's `__tty_check_change`: signal `sig`
/// goes to its process group, as `kill_pgrp` sends it, the caller too;
/// then the call runs again, as `ERESTARTSYS`: once the caller continues,
/// if it stops; once the first handler to run returns, if its action has
/// `SA_RESTART`, or at once with none; otherwise it returns `EINTR` before
/// the handler runs.
#[verifier::opaque]
pub open spec fn bg_spec(a: KernelState, b: KernelState, sig: u64, actions: Seq<Action>) -> bool {
    let init = a.pid() == INIT;
    let (procs3, zombies3, ppid3, ctty3, signals3, ended) = kill_from(
        a,
        Who::Group(a.job().pgid),
        sig,
        a.procs(),
        a.zombies(),
        a.ppid(),
        a.ctty(),
        a.signals(),
        0,
        Seq::empty(),
    );
    let signals = sent(signals3, discards(a.blocked(), a.sigactions(), init, sig), sig);
    let reaps = ended.map_values(|pid: u32| Action::Reap(pid));
    let n = reaps.len() as int;
    let (rest, fatal) = delivery(signals, a.blocked(), a.sigactions(), init, 1);
    let rest = unstopped(
        rest,
        a.blocked(),
        a.sigactions(),
        orphan_group(a.pid(), ppid3, a.job(), procs3, a.job().pgid),
    );
    &&& actions.len() >= n && actions.take(n) == reaps
    &&& match fatal {
        Some(s) => exists|e: KernelState| #[trigger]
            but_signals(a, e) && e.signals() == signals3 && e.procs() == procs3 && e.zombies()
                == zombies3 && e.ppid() == ppid3 && e.ctty() == ctty3 && e.pending()
                == Pending::Nothing && exit_spec(e, b, s as u16, actions.skip(n)),
        None => match stop_of(rest, a.blocked(), a.sigactions(), init) {
            Some(s) => {
                &&& actions.len() > n && actions[n] == Action::Restart
                &&& exists|e: KernelState| #[trigger]
                    but_signals(a, e) && e.signals() == rest && e.procs() == procs3 && e.zombies()
                        == zombies3 && e.ppid() == ppid3 && e.ctty() == ctty3 && e.pending()
                        == Pending::Nothing && stop_spec(e, b, s, actions.skip(n + 1))
            },
            None => {
                // The handler that runs first decides, as Linux's
                // `handle_signal` does: the lowest caught signal's.
                &&& actions.skip(n) == seq![
                    match next_caught(rest, a.blocked(), a.sigactions(), 1) {
                        Some(c) if a.sigactions()[c - 1].flags & SA_RESTART == 0 => Action::Return(
                            (-EINTR) as i64,
                        ),
                        _ => Action::Restart,
                    },
                ]
                &&& b.signals() == rest && b.procs() == procs3 && b.zombies() == zombies3
                &&& b.ppid() == ppid3 && b.ctty() == ctty3 && but_signals(a, b)
                &&& b.pending() == Pending::Nothing
            },
        },
    }
}

/// The controlling terminal's `ioctl` requests.
pub open spec fn ctty_request(request: u64) -> bool {
    request == TIOCSCTTY || request == TIOCGPGRP || request == TIOCSPGRP || request == TIOCGSID
}

/// What the controlling terminal's `ioctl` requests do, as Linux's
/// `tiocsctty`, `tiocgpgrp`, `tiocspgrp`, and `tiocgsid` say. `EBADF` for a
/// descriptor not open, and `ENOTTY` for one not the console's. `TIOCSCTTY`
/// does nothing if the console is already the session leader's terminal;
/// otherwise `EPERM` unless the process leads its session, if the console
/// is another session's, unless `arg` is 1 from root, which takes it over,
/// or if the descriptor is not open to read, but for root. The others give
/// `ENOTTY` unless the console is the process's controlling terminal, and
/// `EFAULT` for an `int` at `arg` outside user space; then `TIOCSPGRP`
/// reads the new foreground process group, and the others write it, or
/// the session.
/// shortcut: root has every capability, as no capability is modelled.
#[verifier::opaque]
pub open spec fn ctty_spec(
    a: KernelState,
    b: KernelState,
    args: [u64; 6],
    actions: Seq<Action>,
) -> bool {
    let fd = args[0] & 0xffff_ffff;
    let request = args[1] & 0xffff_ffff;
    let arg = args[2];
    let root = a.ids().1 == 0;
    if !file::is_open(a.files(), fd) {
        refused(a, b, EBADF, actions)
    } else if !file::console(a.fs(), file::open_file(a.files(), fd).ino as int) {
        refused(a, b, ENOTTY, actions)
    } else if request == TIOCSCTTY {
        if a.job().sid == a.pid() && controls(a) {
            actions == seq![Action::Return(0)] && b == a
        } else if a.job().sid != a.pid() || (a.ctty() is Some && !(arg == 1 && root)) || (
        !file::readable(file::open_file(a.files(), fd).flags) && !root) {
            refused(a, b, EPERM, actions)
        } else {
            &&& actions == seq![Action::Return(0)]
            &&& b == a.with_ctty(Some(Ctty { sid: a.job().sid, pgrp: a.job().pgid }))
        }
    } else if !controls(a) {
        refused(a, b, ENOTTY, actions)
    } else if request == TIOCSPGRP && ttou(a) {
        // As Linux's `tiocspgrp` turns `EIO` into `ENOTTY`.
        if orphaned(a) {
            refused(a, b, ENOTTY, actions)
        } else {
            bg_spec(a, b, SIGTTOU, actions)
        }
    } else if !user_range(arg, 4) {
        refused(a, b, EFAULT, actions)
    } else if request == TIOCSPGRP {
        &&& actions == seq![Action::CopyFromUser { address: arg, len: 4, to: Sink::Kernel }]
        &&& b.pending() == Pending::PgrpIn && b.ctty() == a.ctty()
    } else {
        let c = a.ctty().unwrap();
        &&& copies(
            actions,
            arg,
            meta::le(
                if request == TIOCGPGRP {
                    c.pgrp
                } else {
                    c.sid
                } as u64,
                4,
            ),
        )
        &&& b.pending() == Pending::Fill { size: 4 } && b.ctty() == a.ctty()
    }
}

/// The `int` the first four bytes of `bytes` hold.
pub open spec fn int_at(bytes: Seq<u8>) -> u32 {
    (bytes[0] as u32) | ((bytes[1] as u32) << 8u32) | ((bytes[2] as u32) << 16u32) | ((
    bytes[3] as u32) << 24u32)
}

/// What a new foreground process group `bytes` hold does, as Linux's
/// `tiocspgrp` says: `EINVAL` if negative; `ESRCH` if no process has its
/// ID, as its own or as its process group; `EPERM` unless the process group
/// has a process in the running process's session, or, with none in it,
/// the process of its ID is in that session. Otherwise it is the console's
/// foreground process group.
pub open spec fn pgrp_in_spec(
    a: KernelState,
    b: KernelState,
    bytes: Seq<u8>,
    actions: Seq<Action>,
) -> bool {
    let g = int_at(bytes);
    let sid = a.job().sid;
    let ok = if group(a, g, None) {
        group(a, g, Some(sid))
    } else {
        has_pid(a, g, Some(sid))
    };
    &&& b.pending() == Pending::Nothing
    &&& if bytes.len() < 4 {
        actions == seq![Action::Return((-EFAULT) as i64)] && b.ctty() == a.ctty()
    } else if g >= 0x8000_0000 {
        actions == seq![Action::Return((-EINVAL) as i64)] && b.ctty() == a.ctty()
    } else if !(group(a, g, None) || has_pid(a, g, None)) {
        actions == seq![Action::Return((-ESRCH) as i64)] && b.ctty() == a.ctty()
    } else if !ok {
        actions == seq![Action::Return((-EPERM) as i64)] && b.ctty() == a.ctty()
    } else {
        &&& actions == seq![Action::Return(0)]
        &&& b.ctty() == match a.ctty() {
            Some(c) => Some(Ctty { pgrp: g, ..c }),
            None => None,
        }
    }
}

/// The console's controlling session once the running process of `a`
/// exits: none if it led that session, as Linux's `disassociate_ctty`
/// leaves it; [`hangups`] sends `SIGHUP` to its foreground process group
/// first.
pub open spec fn released(a: KernelState) -> Option<Ctty> {
    if a.ctty() matches Some(c) && c.sid == a.pid() && a.job().sid == a.pid() {
        None
    } else {
        a.ctty()
    }
}

/// Whether signal `sig`'s default action is to ignore it: `SIGCHLD`,
/// `SIGCONT`, `SIGURG`, and `SIGWINCH`, as Linux's `sig_kernel_ignore` says.
pub open spec fn ignored_by_default(sig: u64) -> bool {
    sig == SIGCHLD || sig == SIGCONT || sig == SIGURG || sig == SIGWINCH
}

/// Bit `sig - 1`, for signal `sig`, 1 to 64.
pub open spec fn sig_bit(sig: u64) -> u64 {
    1u64 << ((sig - 1) as u64)
}

/// Whether a process that blocks `blocked`, with `actions`, init if `init`,
/// discards signal `sig`, 1 to 64, sent to it, as Linux's `sig_ignored`
/// says: never while it blocks it; init discards `SIGKILL`, `SIGSTOP`, and
/// any signal with the default action; any process, a signal it ignores,
/// or whose default action ignores it.
pub open spec fn discards(blocked: u64, actions: Seq<SigAction>, init: bool, sig: u64) -> bool {
    let h = actions[sig - 1].handler;
    if blocked & sig_bit(sig) != 0 {
        false
    } else if init && (sig == SIGKILL || sig == SIGSTOP || h == SIG_DFL.handler) {
        true
    } else {
        h == SIG_IGN || (h == SIG_DFL.handler && ignored_by_default(sig))
    }
}

/// The pending signals `signals`, once `sig` is sent to a process, as
/// Linux's `prepare_signal` says, before it checks whether the process
/// ignores it: `SIGCONT` flushes the stop signals, and a stop signal
/// `SIGCONT`.
pub open spec fn flushed(signals: u64, sig: u64) -> u64 {
    if sig == SIGCONT {
        signals & !STOP_SIGNALS
    } else if stops(sig) {
        signals & !sig_bit(SIGCONT)
    } else {
        signals
    }
}

/// The pending signals `signals`, once `sig` is sent to a process that
/// discards it if `drop`, after [`flushed`]: signal 0 is none.
/// shortcut: a real-time signal sent again while pending is not queued
/// again, as a standard one is not.
pub open spec fn sent(signals: u64, drop: bool, sig: u64) -> u64 {
    let s = flushed(signals, sig);
    if sig == 0 || drop {
        s
    } else {
        s | sig_bit(sig)
    }
}

/// Whether a process with pending `signals`, blocking `blocked`, with
/// `actions`, stops by signal `sig`: pending, not blocked, with the default
/// action.
pub open spec fn halts(signals: u64, blocked: u64, actions: Seq<SigAction>, sig: u64) -> bool {
    signals & !blocked & sig_bit(sig) != 0 && actions[sig - 1].handler == SIG_DFL.handler
}

/// The signal that stops a process with pending `signals`, blocking
/// `blocked`, with `actions`, init if `init`, as Linux's `get_signal` finds
/// it: the lowest stop signal that [`halts`] it; none for init.
pub open spec fn stop_of(signals: u64, blocked: u64, actions: Seq<SigAction>, init: bool) -> Option<
    u64,
> {
    if init {
        None
    } else if halts(signals, blocked, actions, SIGSTOP) {
        Some(SIGSTOP)
    } else if halts(signals, blocked, actions, SIGTSTP) {
        Some(SIGTSTP)
    } else if halts(signals, blocked, actions, SIGTTIN) {
        Some(SIGTTIN)
    } else if halts(signals, blocked, actions, SIGTTOU) {
        Some(SIGTTOU)
    } else {
        None
    }
}

/// Signal `sig`'s bit if it [`halts`] a process with pending `signals`,
/// blocking `blocked`, with `actions`, or none.
pub open spec fn halt_bit(signals: u64, blocked: u64, actions: Seq<SigAction>, sig: u64) -> u64 {
    if halts(signals, blocked, actions, sig) {
        sig_bit(sig)
    } else {
        0
    }
}

/// The pending `signals` of a process blocking `blocked`, with `actions`,
/// in an orphaned process group if `orphan`, once the terminal's stop
/// signals that would stop it are discarded, as Linux's `get_signal`
/// discards `SIGTSTP`, `SIGTTIN`, and `SIGTTOU` for an orphaned group;
/// `SIGSTOP` still stops it.
pub open spec fn unstopped(
    signals: u64,
    blocked: u64,
    actions: Seq<SigAction>,
    orphan: bool,
) -> u64 {
    if orphan {
        signals & !(halt_bit(signals, blocked, actions, SIGTSTP) | halt_bit(
            signals,
            blocked,
            actions,
            SIGTTIN,
        ) | halt_bit(signals, blocked, actions, SIGTTOU))
    } else {
        signals
    }
}

/// Process `p`, not running, sent `sig`, once delivery leaves it pending
/// signals `rest`, and whether its parent hears of it, as Linux's
/// `prepare_signal` and `do_signal_stop` say: `SIGCONT` continues it if
/// stopped; otherwise, unless stopped, the signal [`stop_of`] says stops
/// it, no longer pending.
/// In an orphaned process group if `orphan`, the terminal's stop signals
/// are discarded first, as [`unstopped`] says.
pub open spec fn stop_cont(p: Proc, sig: u64, pending: u64, orphan: bool) -> (Proc, bool) {
    let rest = unstopped(pending, p.blocked, p.sigactions@, orphan);
    if sig == SIGCONT {
        (
            Proc { signals: rest, stopped: None, continued: p.continued || p.stopped is Some, ..p },
            p.stopped is Some,
        )
    } else if p.stopped is None && stop_of(rest, p.blocked, p.sigactions@, p.pid == INIT) is Some {
        let s = stop_of(rest, p.blocked, p.sigactions@, p.pid == INIT).unwrap();
        (
            Proc {
                signals: rest & !sig_bit(s),
                stopped: Some(procs::Stop { sig: s, waited: false, held: 0 }),
                continued: false,
                ..p
            },
            true,
        )
    } else {
        (Proc { signals: rest, ..p }, false)
    }
}

/// Whether the running process of `a` may signal a process with real and
/// effective user IDs `uid` and `euid`, as Linux's `kill_ok_by_cred` says:
/// as root, or with a real or effective user ID equal to its real or saved
/// one.
/// shortcut: no saved user ID is kept; the effective one stands for it.
pub open spec fn may_signal(a: KernelState, uid: u32, euid: u32) -> bool {
    a.ids().1 == 0 || a.ids().1 == uid || a.ids().1 == euid || a.ids().0 == uid || a.ids().0 == euid
}

/// Whom a signal goes to: as `kill`'s `pid` argument says, from the running
/// process, which needs the right to signal each; or a process group, from
/// the kernel, which may signal any.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Who {
    Kill(i32),
    Group(u32),
}

/// Whether `who`, from the running process of `a`, selects a process with
/// ID `pid` in process group `pgid`.
pub open spec fn who_selects(a: KernelState, who: Who, pid: u32, pgid: u32) -> bool {
    match who {
        Who::Kill(target) => kill_selects(a, target, pid, pgid),
        Who::Group(g) => pgid == g,
    }
}

/// Whether `who`, from the running process of `a`, may signal a process with
/// real and effective user IDs `uid` and `euid`.
pub open spec fn who_allows(a: KernelState, who: Who, uid: u32, euid: u32) -> bool {
    match who {
        Who::Kill(_) => may_signal(a, uid, euid),
        Who::Group(_) => true,
    }
}

/// Whether `kill`'s `pid` argument `target`, from the running process of
/// `a`, selects a process with ID `pid` in process group `pgid`: that one
/// above 0; the caller's process group for 0; every process but init and
/// the caller for -1; process group `-target` below -1.
pub open spec fn kill_selects(a: KernelState, target: i32, pid: u32, pgid: u32) -> bool {
    if target > 0 {
        pid as int == target as int
    } else if target == 0 {
        pgid == a.job().pgid
    } else if target == -1 {
        pid > 1 && pid != a.pid()
    } else {
        pgid as int == -(target as int)
    }
}

/// Whether handler `h` is a function of the program's: neither `SIG_DFL`
/// nor `SIG_IGN`.
pub open spec fn catches(h: u64) -> bool {
    h != SIG_DFL.handler && h != SIG_IGN
}

/// Whether a process with pending `signals`, blocking `blocked`, with
/// `actions`, init if `init`, has no pending signal delivery would end it
/// by, or discard: each it does not block has a handler, or stops it by
/// default, and it is not init.
pub open spec fn settled(signals: u64, blocked: u64, actions: Seq<SigAction>, init: bool) -> bool {
    forall|sig: u64|
        1 <= sig <= NSIG && #[trigger] (signals & !blocked & sig_bit(sig)) != 0 ==> catches(
            actions[sig - 1].handler,
        ) || (actions[sig - 1].handler == SIG_DFL.handler && stops(sig) && !init)
}

/// Whether the running process, with pending `signals`, blocking
/// `blocked`, with `actions`, as `pid`, and each process of `procs`, has its
/// signals [`settled`].
#[verifier::opaque]
pub open spec fn signals_ok(
    signals: u64,
    blocked: u64,
    actions: Seq<SigAction>,
    pid: u32,
    procs: Seq<Proc>,
) -> bool {
    &&& settled(signals, blocked, actions, pid == INIT)
    &&& forall|k: int|
        0 <= k < procs.len() ==> settled(
            (#[trigger] procs[k]).signals,
            procs[k].blocked,
            procs[k].sigactions@,
            procs[k].pid == INIT,
        )
}

/// Processes with the same signals, masks, actions, and IDs, one for one,
/// keep [`signals_ok`].
proof fn lemma_signals_same(
    signals: u64,
    blocked: u64,
    actions: Seq<SigAction>,
    pid: u32,
    procs: Seq<Proc>,
    procs2: Seq<Proc>,
)
    requires
        signals_ok(signals, blocked, actions, pid, procs),
        procs2.len() == procs.len(),
        forall|k: int|
            0 <= k < procs.len() ==> (#[trigger] procs2[k]).signals == procs[k].signals
                && procs2[k].blocked == procs[k].blocked && procs2[k].sigactions@
                == procs[k].sigactions@ && procs2[k].pid == procs[k].pid,
    ensures
        signals_ok(signals, blocked, actions, pid, procs2),
{
    reveal(signals_ok);
    assert forall|k: int| 0 <= k < procs2.len() implies settled(
        (#[trigger] procs2[k]).signals,
        procs2[k].blocked,
        procs2[k].sigactions@,
        procs2[k].pid == INIT,
    ) by {
        assert(settled(
            procs[k].signals,
            procs[k].blocked,
            procs[k].sigactions@,
            procs[k].pid == INIT,
        ));
    }
}

/// A new process with no pending signal keeps [`signals_ok`].
proof fn lemma_signals_push(
    signals: u64,
    blocked: u64,
    actions: Seq<SigAction>,
    pid: u32,
    procs: Seq<Proc>,
    child: Proc,
)
    requires
        signals_ok(signals, blocked, actions, pid, procs),
        child.signals == 0,
    ensures
        signals_ok(signals, blocked, actions, pid, procs.push(child)),
{
    reveal(signals_ok);
    lemma_settled_none(child.blocked, child.sigactions@, child.pid == INIT);
    let p2 = procs.push(child);
    assert forall|k: int| 0 <= k < p2.len() implies settled(
        (#[trigger] p2[k]).signals,
        p2[k].blocked,
        p2[k].sigactions@,
        p2[k].pid == INIT,
    ) by {
        if k < procs.len() {
            assert(p2[k] == procs[k]);
        }
    }
}

/// Process `k` running in place of the running process, which goes last
/// among the others as `out`, with its signals, keeps [`signals_ok`].
proof fn lemma_signals_switch(
    signals: u64,
    blocked: u64,
    actions: Seq<SigAction>,
    pid: u32,
    procs: Seq<Proc>,
    k: int,
    out: Proc,
)
    requires
        signals_ok(signals, blocked, actions, pid, procs),
        0 <= k < procs.len(),
        out.signals == signals && out.blocked == blocked && out.sigactions@ == actions && out.pid
            == pid,
    ensures
        signals_ok(
            procs[k].signals,
            procs[k].blocked,
            procs[k].sigactions@,
            procs[k].pid,
            procs.remove(k).push(out),
        ),
{
    reveal(signals_ok);
    let p2 = procs.remove(k).push(out);
    assert(settled(procs[k].signals, procs[k].blocked, procs[k].sigactions@, procs[k].pid == INIT));
    assert forall|j: int| 0 <= j < p2.len() implies settled(
        (#[trigger] p2[j]).signals,
        p2[j].blocked,
        p2[j].sigactions@,
        p2[j].pid == INIT,
    ) by {
        if j < k {
            assert(p2[j] == procs[j]);
        } else if j < procs.len() - 1 {
            assert(p2[j] == procs[j + 1]);
        }
    }
}

/// Process `k` running in place of the running process, which ends, its
/// children given to init, keeps [`signals_ok`].
proof fn lemma_signals_retire(
    signals: u64,
    blocked: u64,
    actions: Seq<SigAction>,
    pid: u32,
    procs: Seq<Proc>,
    k: int,
)
    requires
        signals_ok(signals, blocked, actions, pid, procs),
        0 <= k < procs.len(),
    ensures
        ({
            let rp = procs::adopt_procs(procs, pid);
            signals_ok(rp[k].signals, rp[k].blocked, rp[k].sigactions@, rp[k].pid, rp.remove(k))
        }),
{
    reveal(signals_ok);
    let rp = procs::adopt_procs(procs, pid);
    assert(settled(procs[k].signals, procs[k].blocked, procs[k].sigactions@, procs[k].pid == INIT));
    let p2 = rp.remove(k);
    assert forall|j: int| 0 <= j < p2.len() implies settled(
        (#[trigger] p2[j]).signals,
        p2[j].blocked,
        p2[j].sigactions@,
        p2[j].pid == INIT,
    ) by {
        let i = if j < k {
            j
        } else {
            j + 1
        };
        assert(p2[j] == rp[i]);
        assert(settled(
            procs[i].signals,
            procs[i].blocked,
            procs[i].sigactions@,
            procs[i].pid == INIT,
        ));
    }
}

/// Process `k` replaced by one whose signals are settled keeps
/// [`signals_ok`].
proof fn lemma_signals_update(
    signals: u64,
    blocked: u64,
    actions: Seq<SigAction>,
    pid: u32,
    procs: Seq<Proc>,
    k: int,
    q: Proc,
)
    requires
        signals_ok(signals, blocked, actions, pid, procs),
        0 <= k < procs.len(),
        settled(q.signals, q.blocked, q.sigactions@, q.pid == INIT),
    ensures
        signals_ok(signals, blocked, actions, pid, procs.update(k, q)),
{
    reveal(signals_ok);
    let p2 = procs.update(k, q);
    assert forall|j: int| 0 <= j < p2.len() implies settled(
        (#[trigger] p2[j]).signals,
        p2[j].blocked,
        p2[j].sigactions@,
        p2[j].pid == INIT,
    ) by {
        if j != k {
            assert(p2[j] == procs[j]);
        }
    }
}

/// The running process with settled signals keeps [`signals_ok`].
proof fn lemma_signals_running(
    signals: u64,
    blocked: u64,
    actions: Seq<SigAction>,
    pid: u32,
    procs: Seq<Proc>,
    signals2: u64,
    blocked2: u64,
    actions2: Seq<SigAction>,
)
    requires
        signals_ok(signals, blocked, actions, pid, procs),
        settled(signals2, blocked2, actions2, pid == INIT),
    ensures
        signals_ok(signals2, blocked2, actions2, pid, procs),
{
    reveal(signals_ok);
}

/// No pending signal is settled.
proof fn lemma_settled_none(blocked: u64, actions: Seq<SigAction>, init: bool)
    ensures
        settled(0, blocked, actions, init),
{
    assert forall|sig: u64| 1 <= sig <= NSIG implies #[trigger] (0u64 & !blocked & sig_bit(sig))
        == 0 by {
        let y = sig_bit(sig);
        assert(0u64 & !blocked & y == 0) by (bit_vector);
    }
}

/// Clearing bit `f` leaves every other bit as it was, and clears bit `f`.
proof fn lemma_bit_clear(s: u64, b: u64, f: u64, g: u64)
    requires
        1 <= f <= NSIG,
        1 <= g <= NSIG,
    ensures
        ((s & !sig_bit(f)) & !b & sig_bit(g) == 0) == (f == g || s & !b & sig_bit(g) == 0),
{
    let (x, y) = ((f - 1) as u64, (g - 1) as u64);
    assert(((s & !(1u64 << x)) & !b & (1u64 << y) == 0) == (x == y || s & !b & (1u64 << y) == 0))
        by (bit_vector)
        requires
            x < 64,
            y < 64,
    ;
}

/// Delivery that ends no process leaves its signals settled, given that
/// those below `from` were.
proof fn lemma_delivery_settles(
    signals: u64,
    blocked: u64,
    actions: Seq<SigAction>,
    init: bool,
    from: u64,
)
    requires
        1 <= from <= NSIG + 1,
        forall|sig: u64|
            1 <= sig < from && #[trigger] (signals & !blocked & sig_bit(sig)) != 0 ==> catches(
                actions[sig - 1].handler,
            ) || (actions[sig - 1].handler == SIG_DFL.handler && stops(sig) && !init),
    ensures
        delivery(signals, blocked, actions, init, from).1 is None ==> settled(
            delivery(signals, blocked, actions, init, from).0,
            blocked,
            actions,
            init,
        ),
    decreases 65 - from as int,
{
    if from > NSIG {
        assert forall|sig: u64|
            1 <= sig <= NSIG && #[trigger] (signals & !blocked & sig_bit(sig)) != 0 implies catches(
            actions[sig - 1].handler,
        ) || (actions[sig - 1].handler == SIG_DFL.handler && stops(sig) && !init) by {}
    } else if signals & !blocked & sig_bit(from) == 0 {
        lemma_delivery_settles(signals, blocked, actions, init, (from + 1) as u64);
    } else {
        let h = actions[from - 1].handler;
        if h == SIG_IGN || (h == SIG_DFL.handler && (ignored_by_default(from) || init)) {
            let s2 = signals & !sig_bit(from);
            assert forall|sig: u64|
                1 <= sig < from + 1 && #[trigger] (s2 & !blocked & sig_bit(sig))
                    != 0 implies catches(actions[sig - 1].handler) || (actions[sig - 1].handler
                == SIG_DFL.handler && stops(sig) && !init) by {
                lemma_bit_clear(signals, blocked, from, sig);
            }
            lemma_delivery_settles(s2, blocked, actions, init, (from + 1) as u64);
        } else if h == SIG_DFL.handler && !stops(from) {
        } else {
            lemma_delivery_settles(signals, blocked, actions, init, (from + 1) as u64);
        }
    }
}

/// Whether signal `sig`'s default action stops a process.
pub open spec fn stops(sig: u64) -> bool {
    sig == SIGSTOP || sig == SIGTSTP || sig == SIGTTIN || sig == SIGTTOU
}

/// What delivering the pending signals `signals`, from signal `from` up, of
/// a process that blocks `blocked`, with `actions`, init if `init`, leaves
/// pending, and the signal that ends the process, if one does: as Linux's
/// `get_signal` takes them, lowest first, a signal it blocks stays; one it
/// ignores, or whose default action ignores it, or init's with the default
/// action, goes; the first other one with the default action ends it.
/// A signal with a handler stays, for [`caught_spec`]; one whose default
/// action stops the process too, for [`stop_of`].
pub open spec fn delivery(
    signals: u64,
    blocked: u64,
    actions: Seq<SigAction>,
    init: bool,
    from: u64,
) -> (u64, Option<u64>)
    decreases 65 - from as int,
{
    if from == 0 || from > NSIG {
        (signals, None)
    } else if signals & !blocked & sig_bit(from) == 0 {
        delivery(signals, blocked, actions, init, (from + 1) as u64)
    } else {
        let h = actions[from - 1].handler;
        if h == SIG_IGN || (h == SIG_DFL.handler && (ignored_by_default(from) || init)) {
            delivery(signals & !sig_bit(from), blocked, actions, init, (from + 1) as u64)
        } else if h == SIG_DFL.handler && !stops(from) {
            (signals & !sig_bit(from), Some(from))
        } else {
            delivery(signals, blocked, actions, init, (from + 1) as u64)
        }
    }
}

/// Whether `m` has `a`'s running process, but for its pending signals and
/// its parent: the other processes, the zombies, and the console's session
/// may differ.
pub open spec fn but_signals(a: KernelState, m: KernelState) -> bool {
    &&& m.ids() == a.ids() && m.blocked() == a.blocked()
    &&& m.memory() == a.memory() && m.fs() == a.fs() && m.initramfs_len() == a.initramfs_len()
    &&& m.cwd() == a.cwd() && m.tty() == a.tty() && m.pid() == a.pid()
    &&& m.next_pid() == a.next_pid() && m.sigactions() == a.sigactions() && m.job() == a.job()
    &&& m.ticks() == a.ticks()
    &&& forall|d: int| 0 <= d < MAX_FDS ==> #[trigger] m.files().fd(d) == a.files().fd(d)
}

/// The lowest pending signal, from `from` up, of a process with `signals`,
/// blocking `blocked`, that it does not block and has a handler for in
/// `actions`.
pub open spec fn next_caught(
    signals: u64,
    blocked: u64,
    actions: Seq<SigAction>,
    from: u64,
) -> Option<u64>
    decreases 65 - from as int,
{
    if from == 0 || from > NSIG {
        None
    } else if signals & !blocked & sig_bit(from) != 0 && catches(actions[from - 1].handler) {
        Some(from)
    } else {
        next_caught(signals, blocked, actions, (from + 1) as u64)
    }
}

/// The mask a handler for signal `sig`, with action `act`, runs with, from
/// `blocked`: also the action's mask, and the signal unless `SA_NODEFER`,
/// as Linux's `signal_delivered` says. Neither mask holds `SIGKILL` or
/// `SIGSTOP`, which never have a handler.
pub open spec fn handler_mask(blocked: u64, act: SigAction, sig: u64) -> u64 {
    blocked | act.mask | if act.flags & SA_NODEFER != 0 {
        0
    } else {
        sig_bit(sig)
    }
}

/// Whether `b` has `m`'s state but for the running process's signals, its
/// mask, its actions, and what it waits on.
pub open spec fn but_caught(m: KernelState, b: KernelState) -> bool {
    &&& b.ids() == m.ids() && b.memory() == m.memory() && b.frames() == m.frames()
    &&& b.files() == m.files() && b.fs() == m.fs() && b.initramfs_len() == m.initramfs_len()
    &&& b.cwd() == m.cwd() && b.tty() == m.tty() && b.pid() == m.pid() && b.ppid() == m.ppid()
    &&& b.procs() == m.procs() && b.zombies() == m.zombies() && b.next_pid() == m.next_pid()
    &&& b.job() == m.job() && b.ctty() == m.ctty() && b.ticks() == m.ticks()
}

/// Whether `acts` leave the running process of `m` on its way back to user
/// code: no copy pending, and neither waiting nor stopping the kernel.
pub open spec fn back_to_user(m: KernelState, acts: Seq<Action>) -> bool {
    &&& m.pending() == Pending::Nothing
    &&& !(acts.len() > 0 && (acts.last() is Block || acts.last() is SleepUntil
        || acts.last() is Halt || acts.last() is Exit))
}

/// What `b` and `actions` do after `acts` take the kernel to `m`, once any
/// handler is set up: on the way back to user code, the terminal's stop
/// signals of an orphaned group are discarded, as [`unstopped`] says, and a
/// stop signal that stops the running process stops it, as [`stop_of`] and
/// [`stop_spec`] say, as Linux's `get_signal` does: so a stop signal stops
/// its process once unblocked, or once its action becomes the default.
pub open spec fn halt_spec(
    m: KernelState,
    b: KernelState,
    acts: Seq<Action>,
    actions: Seq<Action>,
) -> bool {
    if back_to_user(m, acts) {
        let rest = unstopped(m.signals(), m.blocked(), m.sigactions(), orphaned(m));
        exists|e: KernelState| #[trigger]
            but_signals(m, e) && e.signals() == rest && e.procs() == m.procs() && e.zombies()
                == m.zombies() && e.ppid() == m.ppid() && e.ctty() == m.ctty() && e.pending()
                == m.pending() && match stop_of(
                rest,
                m.blocked(),
                m.sigactions(),
                m.pid() == INIT,
            ) {
                Some(s) => actions.len() >= acts.len() && actions.take(acts.len() as int) == acts
                    && stop_spec(e, b, s, actions.skip(acts.len() as int)),
                None => actions == acts && b == e,
            }
    } else {
        actions == acts && b == m
    }
}

/// What `b` and `actions` do after `acts` take the kernel to `m`: on the
/// way back to user code, the handler of the lowest pending signal the
/// process does not block and has a handler for runs, as Linux's
/// `handle_signal` sets it up: the signal is no longer pending, the mask
/// grows as [`handler_mask`] says, the action goes back to the default
/// with `SA_RESETHAND`, and the HAL writes the frame.
/// shortcut: the siginfo holds the signal alone, not who sent it.
pub open spec fn caught_spec(
    m: KernelState,
    b: KernelState,
    acts: Seq<Action>,
    actions: Seq<Action>,
) -> bool {
    let next = next_caught(m.signals(), m.blocked(), m.sigactions(), 1);
    if back_to_user(m, acts) && next is Some {
        let s = next.unwrap();
        let act = m.sigactions()[s - 1];
        &&& actions == acts.push(
            Action::Deliver {
                sig: s,
                handler: act.handler,
                restorer: act.restorer,
                // The mask rt_sigsuspend saved, if it did.
                mask: match m.saved() {
                    Some(o) => o,
                    None => m.blocked(),
                },
                info: act.flags & SA_SIGINFO != 0,
            },
        )
        &&& b.saved() is None
        &&& b.signals() == m.signals() & !sig_bit(s)
        &&& b.blocked() == handler_mask(m.blocked(), act, s)
        &&& b.sigactions() == if act.flags & SA_RESETHAND != 0 {
            m.sigactions().update(s - 1, SigAction { handler: SIG_DFL.handler, ..act })
        } else {
            m.sigactions()
        }
        &&& b.pending() == Pending::Frame
        &&& but_caught(m, b)
    } else {
        actions == acts && b == m
    }
}

/// `kill(target, sig)`, as Linux's `kill_something_info` says: `ESRCH` for
/// the most negative `int`, or if `target` selects no process; `EINVAL` for
/// a signal above 64; for a process or a process group, `EPERM` unless the
/// caller may signal one of them; otherwise each selected process the
/// caller may signal gets the signal, as [`sent`] says, and the call
/// returns 0, for -1 even if it may signal none.
/// shortcut: zombies are not found, where Linux finds them, and signals
/// them to no effect.
pub open spec fn kill_spec(
    a: KernelState,
    b: KernelState,
    target: i32,
    sig: u64,
    actions: Seq<Action>,
) -> bool {
    let me = kill_selects(a, target, a.pid(), a.job().pgid);
    let some = me || exists|k: int|
        0 <= k < a.procs().len() && #[trigger] kill_selects(
            a,
            target,
            a.procs()[k].pid,
            a.procs()[k].job.pgid,
        );
    let ok = (me && may_signal(a, a.ids().0, a.ids().1)) || exists|k: int|
        0 <= k < a.procs().len() && #[trigger] kill_selects(
            a,
            target,
            a.procs()[k].pid,
            a.procs()[k].job.pgid,
        ) && may_signal(a, a.procs()[k].uid, a.procs()[k].euid);
    if target == i32::MIN || !some {
        refused(a, b, ESRCH, actions)
    } else if sig > NSIG {
        refused(a, b, EINVAL, actions)
    } else if target != -1 && !ok {
        refused(a, b, EPERM, actions)
    } else {
        // The other processes it ends, end, each forgotten by the HAL; the
        // caller gets SIGCHLD for each child among them.
        let (procs3, zombies3, ppid3, ctty3, signals3, ended) = kill_from(
            a,
            Who::Kill(target),
            sig,
            a.procs(),
            a.zombies(),
            a.ppid(),
            a.ctty(),
            a.signals(),
            0,
            Seq::empty(),
        );
        let signals = if me {
            sent(signals3, discards(a.blocked(), a.sigactions(), a.pid() == INIT, sig), sig)
        } else {
            signals3
        };
        let reaps = ended.map_values(|pid: u32| Action::Reap(pid));
        let (rest, fatal) = delivery(signals, a.blocked(), a.sigactions(), a.pid() == INIT, 1);
        let rest = unstopped(
            rest,
            a.blocked(),
            a.sigactions(),
            orphan_group(a.pid(), ppid3, a.job(), procs3, a.job().pgid),
        );
        &&& actions.len() >= reaps.len() && actions.take(reaps.len() as int) == reaps
        &&& match fatal {
            None => {
                let n = reaps.len() as int;
                &&& actions.len() > n && actions[n] == Action::Return(0)
                &&& match stop_of(rest, a.blocked(), a.sigactions(), a.pid() == INIT) {
                    None => {
                        &&& actions.len() == n + 1
                        &&& b.signals() == rest && b.procs() == procs3 && b.zombies() == zombies3
                        &&& b.ppid() == ppid3 && b.ctty() == ctty3 && but_signals(a, b)
                        &&& b.pending() == Pending::Nothing
                    },
                    // The caller stops, by the signal, once its call returns.
                    Some(s) => exists|e: KernelState| #[trigger]
                        but_signals(a, e) && e.signals() == rest && e.procs() == procs3
                            && e.zombies() == zombies3 && e.ppid() == ppid3 && e.ctty() == ctty3
                            && e.pending() == Pending::Nothing && stop_spec(
                            e,
                            b,
                            s,
                            actions.skip(n + 1),
                        ),
                }
            },
            // The caller ends, by the signal.
            Some(s) => exists|m: KernelState| #[trigger]
                but_signals(a, m) && m.signals() == signals3 && m.procs() == procs3 && m.zombies()
                    == zombies3 && m.ppid() == ppid3 && m.ctty() == ctty3 && m.pending()
                    == Pending::Nothing && exit_spec(
                    m,
                    b,
                    s as u16,
                    actions.skip(reaps.len() as int),
                ),
        }
    }
}

/// What `kill`, `tkill`, and `tgkill` do. `tkill(tid, sig)` is
/// `kill(tid, sig)` but `EINVAL` for a `tid` not above 0;
/// `tgkill(tgid, tid, sig)` too, `EINVAL` for a `tgid` not above 0, and
/// `ESRCH` unless `tgid` is `tid`, as each process has one thread.
#[verifier::opaque]
pub open spec fn signal_spec(
    a: KernelState,
    b: KernelState,
    number: u64,
    args: [u64; 6],
    actions: Seq<Action>,
) -> bool {
    if number == SYS_RT_SIGRETURN {
        actions == seq![Action::SigReturn] && b == a.with_pending(Pending::SigReturn)
    } else if number == SYS_RT_SIGSUSPEND {
        // EINVAL for a set of a size not 8; it reads the set.
        if args[1] != 8 {
            refused(a, b, EINVAL, actions)
        } else {
            &&& actions == seq![Action::CopyFromUser { address: args[0], len: 8, to: Sink::Kernel }]
            &&& b == a.with_pending(Pending::SuspendMask)
        }
    } else if number == SYS_KILL {
        kill_spec(a, b, args[0] as i32, args[1] & 0xffff_ffff, actions)
    } else if number == SYS_TKILL {
        if args[0] as i32 <= 0 {
            refused(a, b, EINVAL, actions)
        } else {
            kill_spec(a, b, args[0] as i32, args[1] & 0xffff_ffff, actions)
        }
    } else {
        if args[0] as i32 <= 0 || args[1] as i32 <= 0 {
            refused(a, b, EINVAL, actions)
        } else if args[0] as i32 != args[1] as i32 {
            refused(a, b, ESRCH, actions)
        } else {
            kill_spec(a, b, args[1] as i32, args[2] & 0xffff_ffff, actions)
        }
    }
}

/// What `getpgid`, or else `getsid`, returns of `job`.
pub open spec fn job_id(number: u64, job: Job) -> i64 {
    if number == SYS_GETPGID {
        job.pgid as i64
    } else {
        job.sid as i64
    }
}

/// What a syscall does when no copy is pending, as Linux defines it.
pub open spec fn syscall_spec(
    a: KernelState,
    b: KernelState,
    number: u64,
    args: [u64; 6],
    actions: Seq<Action>,
) -> bool {
    let unchanged = b.pending() == a.pending() && b.ids() == a.ids() && b.blocked() == a.blocked()
        && b.memory() == a.memory();
    if number == SYS_WRITE {
        let fd = args[0] & 0xffff_ffff;
        let (address, len) = (args[1], args[2]);
        if !writer(a, fd) {
            actions == seq![Action::Return((-EBADF) as i64)] && unchanged
        } else if !user_range(address, len) {
            actions == seq![Action::Return((-EFAULT) as i64)] && unchanged
        } else if len == 0 {
            actions == seq![Action::Return(0)] && unchanged
        } else if file::open_file(a.files(), fd).pipe is Some {
            pipe_write_spec(
                a,
                b,
                file::open_file(a.files(), fd).pipe.unwrap() as int,
                address,
                len,
                file::open_file(a.files(), fd).flags & O_NONBLOCK != 0,
                actions,
            )
        } else if ttou_write(a, fd) && orphaned(a) {
            actions == seq![Action::Return((-EIO) as i64)] && unchanged
        } else if ttou_write(a, fd) {
            bg_spec(a, b, SIGTTOU, actions)
        } else {
            let asked = if len <= MAX_RW_COUNT {
                len
            } else {
                MAX_RW_COUNT
            };
            &&& actions == seq![
                Action::CopyFromUser { address, len: chunk(asked), to: Sink::Kernel },
            ]
            &&& b.pending() == Pending::Write { address, asked, done: 0, pipe: None }
        }
    } else if number == SYS_SENDFILE {
        sendfile_spec(a, b, args, actions)
    } else if number == SYS_PIPE2 {
        pipe2_spec(a, b, args, actions)
    } else if number == SYS_WRITEV {
        let fd = args[0] & 0xffff_ffff;
        let (iov, count) = (args[1], args[2] & 0xffff_ffff);
        if !writer(a, fd) {
            actions == seq![Action::Return((-EBADF) as i64)] && unchanged
        } else if count > UIO_MAXIOV {
            // A negative `int` count is a large one here.
            actions == seq![Action::Return((-EINVAL) as i64)] && unchanged
        } else if count == 0 {
            actions == seq![Action::Return(0)] && unchanged
        } else if !user_range(iov, (16 * count) as u64) {
            actions == seq![Action::Return((-EFAULT) as i64)] && unchanged
        } else if ttou_write(a, fd) && orphaned(a) {
            actions == seq![Action::Return((-EIO) as i64)] && unchanged
        } else if ttou_write(a, fd) {
            bg_spec(a, b, SIGTTOU, actions)
        } else {
            &&& actions == seq![
                Action::CopyFromUser { address: iov, len: (16 * count) as u64, to: Sink::Kernel },
            ]
            &&& b.pending() == Pending::WritevSegments {
                count,
                pipe: file::open_file(a.files(), fd).pipe,
                nonblock: file::open_file(a.files(), fd).flags & O_NONBLOCK != 0,
            }
        }
    } else if number == SYS_IOCTL && ctty_request(args[1] & 0xffff_ffff) {
        ctty_spec(a, b, args, actions)
    } else if number == SYS_IOCTL {
        let fd = args[0] & 0xffff_ffff;
        let (request, arg) = (args[1] & 0xffff_ffff, args[2]);
        let size = if request == TCGETS || request == TCSETS || request == TCSETSW || request
            == TCSETSF {
            TERMIOS_SIZE as u64
        } else {
            WINSIZE_SIZE as u64
        };
        if !file::is_open(a.files(), fd) {
            actions == seq![Action::Return((-EBADF) as i64)] && unchanged
        } else if !file::console(a.fs(), file::open_file(a.files(), fd).ino as int) || !(request
            == TCGETS || request == TCSETS || request == TCSETSW || request == TCSETSF || request
            == TIOCGWINSZ || request == TIOCSWINSZ) {
            actions == seq![Action::Return((-ENOTTY) as i64)] && unchanged
        } else if (request == TCSETS || request == TCSETSW || request == TCSETSF) && ttou(a) {
            if orphaned(a) {
                actions == seq![Action::Return((-EIO) as i64)] && unchanged
            } else {
                bg_spec(a, b, SIGTTOU, actions)
            }
        } else if !user_range(arg, size) {
            actions == seq![Action::Return((-EFAULT) as i64)] && unchanged
        } else if request == TCGETS || request == TIOCGWINSZ {
            let out = if request == TCGETS {
                tty::termios_bytes(a.tty().settings())
            } else {
                tty::winsize_bytes(a.tty().window())
            };
            &&& actions.len() == 1
            &&& actions[0] matches Action::CopyToUser { address, bytes } && address == arg && bytes@
                == out
            &&& b.pending() == Pending::Fill { size }
        } else {
            &&& actions == seq![Action::CopyFromUser { address: arg, len: size, to: Sink::Kernel }]
            &&& b.pending() == if request == TIOCSWINSZ {
                Pending::WinsizeIn
            } else {
                Pending::TermiosIn { flush: request == TCSETSF }
            }
        }
    } else if number == SYS_EXIT || number == SYS_EXIT_GROUP {
        // The code is the low byte of the `int` argument.
        exit_spec(a, b, exited((args[0] & 0xff) as u8), actions)
    } else if number == SYS_CLONE {
        clone_spec(a, b, args, actions)
    } else if number == SYS_EXECVE {
        // The path, up to PATH_MAX bytes and no further than user space.
        let path = args[0];
        if path >= USER_LIMIT {
            actions == seq![Action::Return((-EFAULT) as i64)] && unchanged
        } else {
            let asked = if USER_LIMIT - path < PATH_MAX as u64 {
                (USER_LIMIT - path) as u64
            } else {
                PATH_MAX as u64
            };
            &&& actions == seq![
                Action::CopyFromUser { address: path, len: asked, to: Sink::Kernel },
            ]
            &&& b.pending() == Pending::ExecPath { argv: args[1], envp: args[2], asked }
        }
    } else if number == SYS_WAIT4 {
        wait4_spec(a, b, args, actions)
    } else if number == SYS_SET_TID_ADDRESS || number == SYS_GETPID || number == SYS_GETTID {
        // The running process's ID, which is its one thread's too.
        actions == seq![Action::Return(a.pid() as i64)] && unchanged
    } else if number == SYS_GETPPID {
        // Its parent's: 0 for init, which has none.
        actions == seq![Action::Return(a.ppid() as i64)] && unchanged
    } else if number == SYS_SETPGID || number == SYS_SETSID || number == SYS_GETPGID || number
        == SYS_GETSID {
        job_spec(a, b, number, args, actions)
    } else if number == SYS_KILL || number == SYS_TKILL || number == SYS_TGKILL || number
        == SYS_RT_SIGRETURN || number == SYS_RT_SIGSUSPEND {
        signal_spec(a, b, number, args, actions)
    } else if number == SYS_CLOCK_GETTIME || number == SYS_GETTIMEOFDAY || number == SYS_NANOSLEEP
        || number == SYS_CLOCK_NANOSLEEP || number == SYS_PPOLL {
        clock_spec(a, b, number, args, actions)
    } else if number == SYS_UNAME {
        let buf = args[0];
        if !user_range(buf, (UTS_FIELD * UTS_FIELDS) as u64) {
            actions == seq![Action::Return((-EFAULT) as i64)] && unchanged
        } else {
            &&& actions.len() == 1
            &&& actions[0] matches Action::CopyToUser { address, bytes } && address == buf && bytes@
                == utsname_bytes()
            &&& b.pending() == Pending::Fill { size: (UTS_FIELD * UTS_FIELDS) as u64 }
        }
    } else if number == SYS_GETUID {
        actions == seq![Action::Return(a.ids().0 as i64)] && unchanged
    } else if number == SYS_GETEUID {
        actions == seq![Action::Return(a.ids().1 as i64)] && unchanged
    } else if number == SYS_GETGID {
        actions == seq![Action::Return(a.ids().2 as i64)] && unchanged
    } else if number == SYS_GETEGID {
        actions == seq![Action::Return(a.ids().3 as i64)] && unchanged
    } else if number == SYS_SETUID || number == SYS_SETGID {
        let id = (args[0] & 0xffff_ffff) as u32;
        let (uid, euid, gid, egid) = a.ids();
        let user = number == SYS_SETUID;
        let real_id = if user {
            uid
        } else {
            gid
        };
        if id == 0xffff_ffff {
            // -1 is no valid ID.
            actions == seq![Action::Return((-EINVAL) as i64)] && unchanged
        } else if euid == 0 {
            // Root sets the real and the effective ID.
            &&& actions == seq![Action::Return(0)]
            &&& b.ids() == if user {
                (id, id, gid, egid)
            } else {
                (uid, euid, id, id)
            }
        } else if id == real_id {
            // Others may only set the effective ID to the real one.
            &&& actions == seq![Action::Return(0)]
            &&& b.ids() == if user {
                (uid, id, gid, egid)
            } else {
                (uid, euid, gid, id)
            }
        } else {
            actions == seq![Action::Return((-EPERM) as i64)] && unchanged
        }
    } else if number == SYS_RT_SIGACTION {
        // The order of Linux's checks: the set's size, the new action's copy,
        // then the signal; the old action last.
        let (sig, act, oact, size) = (args[0] & 0xffff_ffff, args[1], args[2], args[3]);
        if size != 8 {
            actions == seq![Action::Return((-EINVAL) as i64)] && unchanged
        } else if act != 0 {
            if !user_range(act, SIGACTION_SIZE) {
                actions == seq![Action::Return((-EFAULT) as i64)] && unchanged
            } else {
                &&& actions == seq![
                    Action::CopyFromUser { address: act, len: SIGACTION_SIZE, to: Sink::Kernel },
                ]
                &&& b.pending() == Pending::SigactionNew { sig, oact }
            }
        } else if !(1 <= sig <= 64) {
            actions == seq![Action::Return((-EINVAL) as i64)] && unchanged
        } else if oact != 0 {
            &&& actions.len() == 1
            &&& actions[0] matches Action::CopyToUser { address, bytes } && address == oact
                && bytes@ == sigaction_bytes(a.sigactions()[sig - 1])
            &&& b.pending() == Pending::Fill { size: SIGACTION_SIZE }
        } else {
            actions == seq![Action::Return(0)] && unchanged
        }
    } else if number == SYS_RT_SIGPROCMASK {
        let (how, set, oset, size) = (args[0], args[1], args[2], args[3]);
        if size != 8 {
            actions == seq![Action::Return((-EINVAL) as i64)] && unchanged
        } else if set != 0 {
            if !user_range(set, 8) {
                actions == seq![Action::Return((-EFAULT) as i64)] && unchanged
            } else {
                &&& actions == seq![Action::CopyFromUser { address: set, len: 8, to: Sink::Kernel }]
                &&& b.pending() == Pending::SigmaskNew { how, oset }
            }
        } else if oset != 0 {
            &&& actions.len() == 1
            &&& actions[0] matches Action::CopyToUser { address, bytes } && address == oset
                && bytes@ == le_bytes(a.blocked())
            &&& b.pending() == Pending::SigmaskOld
        } else {
            actions == seq![Action::Return(0)] && unchanged
        }
    } else if number == SYS_BRK || number == SYS_MMAP || number == SYS_MUNMAP || number
        == SYS_MPROTECT {
        memory_spec(a, b, number, args, actions)
    } else if number == SYS_OPENAT {
        let path = args[1];
        if path >= USER_LIMIT {
            actions == seq![Action::Return((-EFAULT) as i64)] && unchanged
        } else {
            // The path, up to PATH_MAX bytes, but none past user space.
            let asked = if USER_LIMIT - path < PATH_MAX {
                (USER_LIMIT - path) as u64
            } else {
                PATH_MAX as u64
            };
            &&& actions == seq![
                Action::CopyFromUser { address: path, len: asked, to: Sink::Kernel },
            ]
            &&& b.pending() == Pending::OpenPath {
                dirfd: args[0] & 0xffff_ffff,
                flags: args[2] & 0xffff_ffff,
                asked,
            }
        }
    } else if number == SYS_READ {
        let fd = args[0] & 0xffff_ffff;
        exists|start: ReadStart| #[trigger]
            file::read_spec(a.fs(), a.files(), fd, args[1], args[2], start) && match start {
                ReadStart::Return(v) => actions == seq![Action::Return(v)] && unchanged,
                ReadStart::Copy { fd, offset, at, len } => {
                    &&& actions == seq![Action::CopyFileToUser { address: args[1], at, len }]
                    &&& b.pending() == Pending::Read { fd, offset, asked: len }
                },
                ReadStart::Console { nonblock } => console_read_spec(
                    a,
                    b,
                    args[1],
                    args[2],
                    nonblock,
                    actions,
                ),
                ReadStart::Pipe { pipe, nonblock } => pipe_read_spec(
                    a,
                    b,
                    pipe as int,
                    args[1],
                    args[2],
                    nonblock,
                    actions,
                ),
            }
    } else if number == SYS_GETCWD {
        let (buf, size) = (args[0], args[1]);
        exists|names: Seq<Seq<u8>>| #[trigger]
            a.fs().leads(ROOT as int, names, a.cwd()) && {
                let path = super::fs::cwd_path(names) + seq![0u8];
                if path.len() > PATH_MAX {
                    actions == seq![Action::Return((-ENAMETOOLONG) as i64)] && unchanged
                } else if path.len() > size {
                    actions == seq![Action::Return((-ERANGE) as i64)] && unchanged
                } else {
                    &&& actions.len() == 1
                    &&& actions[0] matches Action::CopyToUser { address, bytes } && address == buf
                        && bytes@ == path
                    &&& b.pending() == Pending::Out { len: path.len() as u64 }
                }
            }
    } else if number == SYS_CHDIR || number == SYS_FACCESSAT || number == SYS_READLINKAT {
        let path = if number == SYS_CHDIR {
            args[0]
        } else {
            args[1]
        };
        let call = if number == SYS_CHDIR {
            PathCall::Chdir
        } else if number == SYS_FACCESSAT {
            PathCall::Access { dirfd: args[0] & 0xffff_ffff, mode: args[2] & 0xffff_ffff }
        } else {
            PathCall::Readlink {
                dirfd: args[0] & 0xffff_ffff,
                buf: args[2],
                size: args[3] & 0xffff_ffff,
            }
        };
        if number == SYS_FACCESSAT && args[2] & 0xffff_ffff & !7 != 0 {
            // A mode bit other than R_OK, W_OK, and X_OK.
            actions == seq![Action::Return((-EINVAL) as i64)] && unchanged
        } else if number == SYS_READLINKAT && (args[3] & 0xffff_ffff == 0 || args[3] & 0x8000_0000
            != 0) {
            // A size of 0, or a negative `int`.
            actions == seq![Action::Return((-EINVAL) as i64)] && unchanged
        } else if path >= USER_LIMIT {
            actions == seq![Action::Return((-EFAULT) as i64)] && unchanged
        } else {
            let asked = if USER_LIMIT - path < PATH_MAX {
                (USER_LIMIT - path) as u64
            } else {
                PATH_MAX as u64
            };
            &&& actions == seq![
                Action::CopyFromUser { address: path, len: asked, to: Sink::Kernel },
            ]
            &&& b.pending() == Pending::PathFor { call, asked }
        }
    } else if number == SYS_NEWFSTATAT {
        let path = args[1];
        if path >= USER_LIMIT {
            actions == seq![Action::Return((-EFAULT) as i64)] && unchanged
        } else {
            let asked = if USER_LIMIT - path < PATH_MAX {
                (USER_LIMIT - path) as u64
            } else {
                PATH_MAX as u64
            };
            &&& actions == seq![
                Action::CopyFromUser { address: path, len: asked, to: Sink::Kernel },
            ]
            &&& b.pending() == Pending::StatPath {
                dirfd: args[0] & 0xffff_ffff,
                flags: args[3] & 0xffff_ffff,
                buf: args[2],
                asked,
            }
        }
    } else if number == SYS_FSTAT {
        let fd = args[0] & 0xffff_ffff;
        if !file::is_open(a.files(), fd) {
            actions == seq![Action::Return((-EBADF) as i64)] && unchanged
        } else {
            match file::open_file(a.files(), fd).pipe {
                Some(p) => pipe_stat_out(a, b, args[1], p as int, actions),
                None => stat_out(a, b, args[1], file::open_file(a.files(), fd).ino as int, actions),
            }
        }
    } else if number == SYS_GETDENTS64 {
        let fd = args[0] & 0xffff_ffff;
        let f = file::open_file(a.files(), fd);
        let (bytes, next) = meta::dents(
            a.fs(),
            f.ino as int,
            f.offset as int,
            (args[2] & 0xffff_ffff) as int,
        );
        if !file::is_open(a.files(), fd) {
            actions == seq![Action::Return((-EBADF) as i64)] && unchanged
        } else if f.pipe is Some || !a.fs().is_dir(f.ino as int) {
            actions == seq![Action::Return((-ENOTDIR) as i64)] && unchanged
        } else if bytes.len() == 0 {
            // The end, or no room for the next record.
            let r = if f.offset < meta::entries(a.fs(), f.ino as int).len() {
                (-EINVAL) as i64
            } else {
                0
            };
            actions == seq![Action::Return(r)] && unchanged
        } else {
            &&& actions.len() == 1
            &&& actions[0] matches Action::CopyToUser { address, bytes: out } && address == args[1]
                && out@ == bytes
            &&& b.pending() == Pending::Dents {
                fd: fd as usize,
                pos: next as u64,
                total: bytes.len() as u64,
            }
        }
    } else if number == SYS_CLOSE || number == SYS_DUP || number == SYS_DUP3 || number == SYS_FCNTL
        || number == SYS_LSEEK {
        let fd = args[0] & 0xffff_ffff;
        let (fa, fb) = (a.files(), b.files());
        &&& actions.len() == 1
        &&& b.pending() == a.pending() && b.ids() == a.ids() && b.blocked() == a.blocked()
            && b.memory() == a.memory()
        &&& actions[0] matches Action::Return(r) && if number == SYS_CLOSE {
            file::close_spec(fa, fb, fd, r)
        } else if number == SYS_DUP {
            file::dup_spec(fa, fb, fd, r)
        } else if number == SYS_DUP3 {
            file::dup3_spec(fa, fb, fd, args[1] & 0xffff_ffff, args[2] & 0xffff_ffff, r)
        } else if number == SYS_FCNTL {
            file::fcntl_spec(fa, fb, fd, args[1] & 0xffff_ffff, args[2], r)
        } else {
            file::lseek_spec(a.fs(), fa, fb, fd, args[1] as i64, args[2] & 0xffff_ffff, r)
        }
    } else {
        actions == seq![Action::Unimplemented(number), Action::Return((-ENOSYS) as i64)]
            && unchanged
    }
}

/// The flags an `mmap` with protection `prot` maps its pages with: `None`
/// for no access, which reserves the addresses only.
pub open spec fn prot_flags(prot: u64) -> Option<Flags> {
    if prot & (PROT_READ | PROT_WRITE | PROT_EXEC) == 0 {
        None
    } else {
        Some(
            Flags {
                writable: prot & PROT_WRITE != 0,
                executable: prot & PROT_EXEC != 0,
                user: true,
                device: false,
            },
        )
    }
}

/// No page's translation, and no page's reservation, changes from `a` to
/// `b`.
pub open spec fn same_pages(a: Memory, b: Memory) -> bool {
    &&& forall|v: u64| v < VPN_LIMIT ==> #[trigger] b.translate(v) == a.translate(v)
    &&& same_reserved(a, b)
}

/// No page's reservation changes from `a` to `b`.
pub open spec fn same_reserved(a: Memory, b: Memory) -> bool {
    forall|v: u64| #[trigger] b.is_reserved(v) == a.is_reserved(v)
}

/// What the memory syscalls do: only the memory changes, and each ends
/// with a return.
pub open spec fn memory_spec(
    a: KernelState,
    b: KernelState,
    number: u64,
    args: [u64; 6],
    actions: Seq<Action>,
) -> bool {
    &&& actions.len() >= 1
    &&& b.pending() == a.pending()
    &&& b.ids() == a.ids()
    &&& b.blocked() == a.blocked()
    &&& if number == SYS_BRK {
        brk_spec(a.memory(), b.memory(), args[0], actions)
    } else if number == SYS_MMAP {
        mmap_spec(a.memory(), b.memory(), args, actions)
    } else if number == SYS_MPROTECT {
        mprotect_spec(a.memory(), b.memory(), args, actions)
    } else {
        munmap_spec(a.memory(), b.memory(), args, actions)
    }
}

/// `brk(addr)`: returns the new break. Refused, nothing changes; moved, the
/// pages between the old and the new end of the heap are mapped, each to a
/// zeroed frame as heap, or unmapped, and no other page changes.
pub open spec fn brk_spec(a: Memory, b: Memory, addr: u64, actions: Seq<Action>) -> bool {
    let (old_end, new_end) = (
        super::memory::heap_end(a.brk_value()),
        super::memory::heap_end(addr),
    );
    &&& actions.last() == Action::Return(b.brk_value() as i64)
    &&& same_reserved(a, b)
    &&& {
        ||| b.brk_value() == a.brk_value() && same_pages(a, b)
        ||| b.brk_value() == addr && forall|v: u64|
            v < VPN_LIMIT ==> if old_end <= v < new_end {
                a.translate(v) is None && (#[trigger] b.translate(v) matches Some(m) && m.flags
                    == HEAP && actions.contains(Action::ZeroFrame(m.frame)))
            } else if new_end <= v < old_end {
                b.translate(v) is None
            } else {
                b.translate(v) == a.translate(v)
            }
    }
}

/// `mmap(addr, len, prot, flags, fd, offset)`, anonymous only: Linux's
/// errors, in Linux's order, changing nothing; on success, the pages from
/// the returned address, for `len` bytes, were unmapped, and each now maps a
/// zeroed frame with the flags `prot` asks for, or, for no access, stays
/// unmapped; no other page changes.
pub open spec fn mmap_spec(a: Memory, b: Memory, args: [u64; 6], actions: Seq<Action>) -> bool {
    let (len, prot, flags, fd, offset) = (
        args[1],
        args[2],
        args[3],
        args[4] & 0xffff_ffff,
        args[5],
    );
    let map_type = flags & 3;
    if offset % PAGE != 0 || len == 0 || (map_type != MAP_SHARED && map_type != MAP_PRIVATE) {
        actions == seq![Action::Return((-EINVAL) as i64)] && same_pages(a, b)
    } else if len > USER_LIMIT {
        actions == seq![Action::Return((-ENOMEM) as i64)] && same_pages(a, b)
    } else if flags & MAP_ANONYMOUS == 0 {
        // The only open files, the terminal, cannot be mapped.
        actions == seq![
            Action::Return(
                if fd <= 2 {
                    (-ENODEV) as i64
                } else {
                    (-EBADF) as i64
                },
            ),
        ] && same_pages(a, b)
    } else if flags & MAP_FIXED != 0 {
        actions == seq![Action::Return((-EINVAL) as i64)] && same_pages(a, b)
    } else {
        let pages = (len as int + PAGE as int - 1) / PAGE as int;
        match actions.last() {
            Action::Return(address) => if address < 0 {
                address == (-ENOMEM) as i64 && same_pages(a, b)
            } else {
                let first = address as int / PAGE as int;
                &&& address as int % PAGE as int == 0
                &&& forall|v: u64|
                    first <= v < first + pages ==> a.translate(v) is None && match prot_flags(
                        prot,
                    ) {
                        Some(flags) => #[trigger] b.translate(v) matches Some(m) && m.flags == flags
                            && actions.contains(Action::ZeroFrame(m.frame)),
                        None => b.translate(v) is None,
                    }
                &&& forall|v: u64|
                    v < VPN_LIMIT && !(first <= v < first + pages) ==> #[trigger] b.translate(v)
                        == a.translate(
                        v,
                    )
                    // No page it returns was reserved; for no access, it
                    // reserves exactly them.
                &&& forall|v: u64| first <= v < first + pages ==> !#[trigger] a.is_reserved(v)
                &&& forall|v: u64| #[trigger]
                    b.is_reserved(v) == (a.is_reserved(v) || (prot_flags(prot) is None && first <= v
                        < first + pages))
            },
            _ => false,
        }
    }
}

/// `munmap(addr, len)`: EINVAL for an unaligned address, a zero length, or a
/// range outside user space, changing nothing; ENOMEM if splitting a
/// reservation would pass the most ranges allowed, changing nothing; on
/// success, exactly the range's pages are unmapped.
pub open spec fn munmap_spec(a: Memory, b: Memory, args: [u64; 6], actions: Seq<Action>) -> bool {
    let (addr, len) = (args[0], args[1]);
    let first = addr as int / PAGE as int;
    let pages = (len as int + PAGE as int - 1) / PAGE as int;
    if addr % PAGE != 0 || len == 0 || !user_range(addr, len) {
        actions == seq![Action::Return((-EINVAL) as i64)] && same_pages(a, b)
    } else {
        ||| actions == seq![Action::Return((-ENOMEM) as i64)] && same_pages(a, b)
        ||| {
            &&& actions.last() == Action::Return(0)
            &&& forall|v: u64| first <= v < first + pages ==> #[trigger] b.translate(v) is None
            &&& forall|v: u64|
                v < VPN_LIMIT && !(first <= v < first + pages) ==> #[trigger] b.translate(v)
                    == a.translate(v)
            &&& forall|v: u64| first <= v < first + pages ==> !#[trigger] b.is_reserved(v)
            &&& forall|v: u64|
                !(first <= v < first + pages) ==> #[trigger] b.is_reserved(v) == a.is_reserved(v)
        }
    }
}

/// What `mprotect` with access `flags` makes of page `v`, mapped or
/// reserved in `a`, in `b`: a mapped page keeps its frame, with the access,
/// or none; a reserved one gets a frame `actions` zero, with the access,
/// and is reserved no longer; or, without access, stays reserved. A page
/// made executable has its frame's bytes made visible to instruction fetch.
pub open spec fn mprotected(
    a: Memory,
    b: Memory,
    v: u64,
    flags: Option<Flags>,
    actions: Seq<Action>,
) -> bool {
    match a.translate(v) {
        Some(m) => {
            &&& b.translate(v) == Some(
                Mapping {
                    frame: m.frame,
                    flags: match flags {
                        Some(f) => f,
                        None => super::memory::NOACCESS,
                    },
                },
            )
            &&& flags is Some ==> !b.is_reserved(v)
            &&& flags is None ==> b.is_reserved(v) == a.is_reserved(v)
            &&& (flags matches Some(f) && f.executable) ==> actions.contains(
                Action::SyncInstructions(m.frame),
            )
        },
        None => match flags {
            Some(f) => b.translate(v) matches Some(m) && m.flags == f && actions.contains(
                Action::ZeroFrame(m.frame),
            ) && !b.is_reserved(v) && (f.executable ==> actions.contains(
                Action::SyncInstructions(m.frame),
            )),
            None => b.translate(v) is None && b.is_reserved(v) == a.is_reserved(v),
        },
    }
}

/// `mprotect(addr, len, prot)`: `EINVAL` for an address not on a page, or a
/// bit of `prot` other than `PROT_READ`, `PROT_WRITE`, and `PROT_EXEC`; 0
/// for no page; `ENOMEM` past user space, or for a page neither mapped nor
/// reserved. Otherwise each page gets the access, as [`mprotected`] says,
/// and no other page changes; or, without frames or room for the reserved
/// ranges, `ENOMEM`, and nothing changes.
/// shortcut: no `PROT_GROWSDOWN` nor `PROT_GROWSUP`, which give `EINVAL`;
/// and a failure changes no page, where Linux may have changed the first
/// ones.
pub open spec fn mprotect_spec(a: Memory, b: Memory, args: [u64; 6], actions: Seq<Action>) -> bool {
    let (addr, len, prot) = (args[0], args[1], args[2] & 0xffff_ffff);
    let first = addr as int / PAGE as int;
    let pages = (len as int + PAGE as int - 1) / PAGE as int;
    if addr % PAGE != 0 || prot & !(PROT_READ | PROT_WRITE | PROT_EXEC) != 0 {
        actions == seq![Action::Return((-EINVAL) as i64)] && same_pages(a, b)
    } else if len == 0 {
        actions == seq![Action::Return(0)] && same_pages(a, b)
    } else if !user_range(addr, len) || exists|v: u64|
        first <= v < first + pages && #[trigger] a.translate(v) is None && !a.is_reserved(v) {
        actions == seq![Action::Return((-ENOMEM) as i64)] && same_pages(a, b)
    } else {
        ||| actions == seq![Action::Return((-ENOMEM) as i64)] && same_pages(a, b)
        ||| {
            &&& actions.last() == Action::Return(0)
            &&& forall|v: u64|
                first <= v < first + pages ==> #[trigger] mprotected(
                    a,
                    b,
                    v,
                    prot_flags(prot),
                    actions,
                )
            &&& forall|v: u64|
                v < VPN_LIMIT && !(first <= v < first + pages) ==> #[trigger] b.translate(v)
                    == a.translate(v)
            &&& forall|v: u64|
                !(first <= v < first + pages) ==> #[trigger] b.is_reserved(v) == a.is_reserved(v)
        }
    }
}

/// What a reported copy does to the syscall waiting on it.
pub open spec fn copied_spec(
    a: KernelState,
    b: KernelState,
    len: u64,
    actions: Seq<Action>,
) -> bool {
    match a.pending() {
        Pending::WaitStatus { pid, rusage } => {
            &&& if len < 4 {
                actions == seq![Action::Return((-EFAULT) as i64)] && b.pending() == Pending::Nothing
            } else if rusage != 0 {
                &&& actions.len() == 1
                &&& actions[0] matches Action::CopyToUser { address, bytes } && address == rusage
                    && bytes@ == Seq::new(RUSAGE_SIZE as nat, |i: int| 0u8)
                &&& b.pending() == Pending::WaitUsage { pid }
            } else {
                actions == seq![Action::Return(pid as i64)] && b.pending() == Pending::Nothing
            }
        },
        // A `pipe2` whose descriptors could not be written leaves nothing,
        // as Linux installs them only once they are.
        Pending::PipeFds { rd, wr } => {
            &&& b.pending() == Pending::Nothing
            &&& if len >= 8 {
                actions == seq![Action::Return(0)] && b.files() == a.files()
            } else {
                &&& actions == seq![Action::Return((-EFAULT) as i64)]
                &&& if files::fresh_pair(a.files(), rd as int, wr as int) {
                    files::unopened_pair(a.files(), b.files(), rd as int, wr as int)
                } else {
                    b.files() == a.files()
                }
            }
            &&& a.but_files(b)
        },
        Pending::WaitUsage { pid } => {
            &&& actions == seq![
                Action::Return(
                    if len < RUSAGE_SIZE {
                        (-EFAULT) as i64
                    } else {
                        pid as i64
                    },
                ),
            ]
            &&& b.pending() == Pending::Nothing
        },
        Pending::SendDone { total } => {
            &&& actions == seq![
                Action::Return(
                    if len < 8 {
                        (-EFAULT) as i64
                    } else {
                        total as i64
                    },
                ),
            ]
            &&& b == a.with_pending(Pending::Nothing)
        },
        Pending::SigmaskOld => {
            &&& actions == seq![
                Action::Return(
                    if len < 8 {
                        (-EFAULT) as i64
                    } else {
                        0
                    },
                ),
            ]
            &&& b.pending() == Pending::Nothing
        },
        Pending::TodOut { tz } => {
            &&& if len < 16 {
                actions == seq![Action::Return((-EFAULT) as i64)] && b.pending() == Pending::Nothing
            } else if tz != 0 {
                &&& actions.len() == 1
                &&& actions[0] matches Action::CopyToUser { address, bytes } && address == tz
                    && bytes@ == Seq::new(8, |i: int| 0u8)
                &&& b.pending() == Pending::Fill { size: 8 }
            } else {
                actions == seq![Action::Return(0)] && b.pending() == Pending::Nothing
            }
        },
        Pending::Fill { size } => {
            &&& actions == seq![
                Action::Return(
                    if len < size {
                        (-EFAULT) as i64
                    } else {
                        0
                    },
                ),
            ]
            &&& b.pending() == Pending::Nothing
        },
        Pending::StatOut => {
            &&& actions == seq![
                Action::Return(
                    if len < STAT_SIZE {
                        (-EFAULT) as i64
                    } else {
                        0
                    },
                ),
            ]
            &&& b.pending() == Pending::Nothing
        },
        Pending::Out { len: total } => {
            &&& actions == seq![
                Action::Return(
                    if len < total {
                        (-EFAULT) as i64
                    } else {
                        total as i64
                    },
                ),
            ]
            &&& b.pending() == Pending::Nothing
        },
        Pending::ConsoleOut { count } => {
            // The bytes that arrived are taken, and their count returned;
            // EFAULT if none did, taking none, as Linux's iterate_tty_read
            // returns.
            let t = a.tty();
            let out = line_out(t, count);
            let got = if (len as int) < out.len() {
                len as int
            } else {
                out.len() as int
            };
            &&& b.pending() == Pending::Nothing
            &&& if t.lines().len() == 0 || got == 0 {
                actions == seq![Action::Return((-EFAULT) as i64)] && b.tty() == t
            } else {
                actions == seq![Action::Return(got as i64)] && took(t, b.tty(), got as u64)
            }
        },
        Pending::Dents { fd, pos, total } => {
            let f = a.files().open(fd as int).unwrap();
            &&& b.pending() == Pending::Nothing
            &&& if len < total {
                actions == seq![Action::Return((-EFAULT) as i64)] && b.files() == a.files()
            } else if !a.files().is_open(fd as int) {
                actions == seq![Action::Return((-EBADF) as i64)] && b.files() == a.files()
            } else {
                &&& actions == seq![Action::Return(total as i64)]
                &&& super::files::file_set(
                    a.files(),
                    b.files(),
                    fd as int,
                    OpenFile { offset: pos, ..f },
                )
            }
        },
        Pending::Frame => if len < SIGFRAME_SIZE {
            // The frame could not be written: SIGSEGV ends the process, as
            // Linux's force_sigsegv does; init too, which stops the kernel.
            if a.pid() == INIT {
                actions == seq![Action::Exit((128 + SIGSEGV) as u8)] && b == a
            } else {
                exit_spec(a.with_mask(a.blocked(), a.signals()), b, SIGSEGV as u16, actions)
            }
        } else {
            // The handler runs.
            actions == Seq::<Action>::empty() && b == a.with_mask(a.blocked(), a.signals())
        },
        Pending::PollOut { fds, count, entry } => {
            // Each entry's returned events, in turn; EFAULT at a fault.
            let out = a.pollfds();
            let at = 8 * (entry + 1);
            &&& b.pollfds() == out
            &&& if len < 2 {
                actions == seq![Action::Return((-EFAULT) as i64)] && b.pending() == Pending::Nothing
            } else if at + 8 <= out.len() {
                &&& actions.len() == 1
                &&& actions[0] matches Action::CopyToUser { address, bytes } && address as int
                    == fds + at + 6 && bytes@ == out.subrange(at + 6, at + 8)
                &&& b.pending() == Pending::PollOut { fds, count, entry: (entry + 1) as u64 }
            } else {
                actions == seq![Action::Return(count as i64)] && b.pending() == Pending::Nothing
            }
        },
        // The bytes copied leave the pipe; with none, `EFAULT`, as Linux's
        // `pipe_read` returns.
        Pending::PipeRead { slot: pipe, asked } => {
            let copied = if len <= asked {
                len
            } else {
                asked
            };
            &&& b.pending() == Pending::Nothing
            &&& if copied == 0 {
                actions == seq![Action::Return((-EFAULT) as i64)] && b.pipes() == a.pipes()
            } else {
                actions == seq![Action::Return(copied as i64)] && consumed(
                    a,
                    b,
                    pipe as int,
                    copied as int,
                )
            }
            &&& a.but_pipes(b)
        },
        Pending::Read { fd, offset, asked } => {
            &&& actions.len() == 1
            &&& b.pending() == Pending::Nothing
            &&& actions[0] matches Action::Return(r) && file::read_done_spec(
                a.files(),
                b.files(),
                fd,
                offset,
                asked,
                len,
                r,
            )
        },
        // A copy nobody asked for changes nothing.
        _ => actions == Seq::<Action>::empty() && b.pending() == a.pending() && b.blocked()
            == a.blocked(),
    }
}

/// What the next bytes of a `sendfile` of `asked` bytes of descriptor `fd`,
/// whose file's data starts at `at`, from offset `pos`, `done` sent, do,
/// once read from the initramfs as `bytes`: they go to pipe `pipe` if one,
/// else to the console, as a write's do; then it asks for the next, or
/// ends, as [`send_end`] says.
#[allow(clippy::too_many_arguments, reason = "one per field of the pending state")]
pub open spec fn send_chunk_spec(
    a: KernelState,
    b: KernelState,
    bytes: Seq<u8>,
    fd: usize,
    at: usize,
    pos: u64,
    asked: u64,
    done: u64,
    ptr: u64,
    pipe: Option<usize>,
    actions: Seq<Action>,
) -> bool {
    let want = chunk((asked - done) as u64) as int;
    let got = if bytes.len() < want {
        bytes.len() as int
    } else {
        want
    };
    let total = (done + got) as u64;
    // The state once the bytes went to their end, and the actions after.
    let (m, rest) = match pipe {
        None => (a.with_tty(b.tty()), actions.drop_first()),
        Some(p) => (a.with_pipes_of(b), actions),
    };
    &&& match pipe {
        None => actions.len() >= 1 && (actions[0] matches Action::Console(sent) && wrote(
            a.tty(),
            b.tty(),
            bytes.take(got),
            sent@,
        )),
        Some(p) => appended(a, m, p as int, bytes.take(got)),
    }
    &&& if got < want || total == asked {
        send_end(m.with_pending(Pending::Nothing), b, fd, pos, total, ptr, rest)
    } else {
        &&& rest == seq![
            Action::ReadFile {
                at: (at + pos + total) as usize,
                len: chunk((asked - total) as u64),
            },
        ]
        &&& b == m.with_pending(
            Pending::SendData { fd, start: at, pos, asked, done: total, ptr, pipe },
        )
    }
}

/// What bytes reported from user memory do to the syscall waiting on them.
pub open spec fn copied_in_spec(
    a: KernelState,
    b: KernelState,
    bytes: Seq<u8>,
    actions: Seq<Action>,
) -> bool {
    match a.pending() {
        Pending::WritevSegments { count, pipe, nonblock } => if bytes.len() < 16 * count {
            // The iovec array was not all readable.
            actions == seq![Action::Return((-EFAULT) as i64)] && b.pending() == Pending::Nothing
                && b.blocked() == a.blocked()
        } else {
            writev_started(a, b, bytes, count as int, pipe, nonblock, actions)
        },
        Pending::SigactionNew { sig, oact } => if bytes.len() < SIGACTION_SIZE {
            actions == seq![Action::Return((-EFAULT) as i64)] && b.pending() == Pending::Nothing
                && b.sigactions() == a.sigactions()
        } else if !settable(sig) {
            actions == seq![Action::Return((-EINVAL) as i64)] && b.pending() == Pending::Nothing
                && b.sigactions() == a.sigactions()
        } else {
            let acts2 = a.sigactions().update(sig - 1, sigaction_of(bytes));
            let h = sigaction_of(bytes).handler;
            // An action that ignores the signal discards it if pending,
            // blocked or not, as POSIX says and Linux's do_sigaction does.
            let signals2 = if h == SIG_IGN || (h == SIG_DFL.handler && ignored_by_default(sig)) {
                a.signals() & !sig_bit(sig)
            } else {
                a.signals()
            };
            let (rest, fatal) = delivery(signals2, a.blocked(), acts2, a.pid() == INIT, 1);
            match fatal {
                // A signal the new action makes fatal ends the process.
                Some(s) => exit_spec(a.with_mask(a.blocked(), a.signals()), b, s as u16, actions),
                None => {
                    &&& b.sigactions() == acts2 && b.signals() == rest
                    &&& if oact != 0 {
                        &&& actions.len() == 1
                        &&& actions[0] matches Action::CopyToUser { address, bytes } && address
                            == oact && bytes@ == sigaction_bytes(a.sigactions()[sig - 1])
                        &&& b.pending() == Pending::Fill { size: SIGACTION_SIZE }
                    } else {
                        actions == seq![Action::Return(0)] && b.pending() == Pending::Nothing
                    }
                },
            }
        },
        Pending::SigmaskNew { how, oset } => if bytes.len() < 8 {
            actions == seq![Action::Return((-EFAULT) as i64)] && b.pending() == Pending::Nothing
                && b.blocked() == a.blocked()
        } else {
            match new_mask(a.blocked(), how, le_value(bytes)) {
                None => actions == seq![Action::Return((-EINVAL) as i64)] && b.pending()
                    == Pending::Nothing && b.blocked() == a.blocked(),
                Some(mask) => {
                    let (rest, fatal) = delivery(
                        a.signals(),
                        mask,
                        a.sigactions(),
                        a.pid() == INIT,
                        1,
                    );
                    match fatal {
                        // A signal the new mask unblocks ends the process,
                        // which writes back no old mask.
                        Some(s) => exit_spec(
                            a.with_mask(a.blocked(), a.signals()),
                            b,
                            s as u16,
                            actions,
                        ),
                        None => {
                            &&& b.blocked() == mask && b.signals() == rest
                            &&& if oset != 0 {
                                &&& actions.len() == 1
                                &&& actions[0] matches Action::CopyToUser { address, bytes }
                                    && address == oset && bytes@ == le_bytes(a.blocked())
                                &&& b.pending() == Pending::SigmaskOld
                            } else {
                                actions == seq![Action::Return(0)] && b.pending()
                                    == Pending::Nothing
                            }
                        },
                    }
                },
            }
        },
        Pending::OpenPath { dirfd, flags, .. } => open_done_spec(
            a,
            b,
            dirfd,
            flags,
            bytes,
            actions,
        ),
        Pending::StatPath { dirfd, flags, buf, .. } => stat_done_spec(
            a,
            b,
            dirfd,
            flags,
            buf,
            bytes,
            actions,
        ),
        Pending::PathFor { call, .. } => path_done_spec(a, b, call, bytes, actions),
        Pending::SleepRequest { wall, abs } => if bytes.len() < 16 {
            actions == seq![Action::Return((-EFAULT) as i64)] && b.pending() == Pending::Nothing
        } else {
            match timespec_ns(le_value(bytes.subrange(0, 8)), le_value(bytes.subrange(8, 16))) {
                None => actions == seq![Action::Return((-EINVAL) as i64)] && b.pending()
                    == Pending::Nothing,
                Some(ns) => actions == seq![Action::ReadClock] && b.pending()
                    == Pending::SleepClock { ns, wall, abs },
            }
        },
        Pending::PgrpIn => pgrp_in_spec(a, b, bytes, actions),
        Pending::SuspendMask => if bytes.len() < 8 {
            actions == seq![Action::Return((-EFAULT) as i64)] && b == a.with_pending(
                Pending::Nothing,
            )
        } else {
            // The mask, but SIGKILL and SIGSTOP, applies until a handler
            // runs, which restores the mask it replaced, as Linux's
            // sigsuspend saves it.
            let mask = le_value(bytes) & !UNBLOCKABLE;
            match delivery(a.signals(), mask, a.sigactions(), a.pid() == INIT, 1) {
                (_, Some(s)) => exit_spec(
                    a.with_mask(a.blocked(), a.signals()),
                    b,
                    s as u16,
                    actions,
                ),
                (rest, None) => if next_caught(rest, mask, a.sigactions(), 1) is Some {
                    // A caught signal is pending: EINTR at once, as
                    // ERESTARTNOHAND, then its handler.
                    &&& actions == seq![Action::Return((-EINTR) as i64)]
                    &&& b == a.with_mask(mask, rest).with_saved(Some(a.blocked()))
                } else if stop_of(
                    unstopped(rest, mask, a.sigactions(), orphaned(a)),
                    mask,
                    a.sigactions(),
                    a.pid() == INIT,
                ) is Some {
                    // A stop signal the mask unblocks stops it, its mask
                    // restored, and its call run again once it continues,
                    // as Linux's ERESTARTNOHAND does with no handler.
                    let rest2 = unstopped(rest, mask, a.sigactions(), orphaned(a));
                    let s = stop_of(rest2, mask, a.sigactions(), a.pid() == INIT).unwrap();
                    &&& actions.len() >= 1 && actions[0] == Action::Restart
                    &&& stop_spec(a.with_mask(a.blocked(), rest2), b, s, actions.drop_first())
                } else if forall|k: int|
                    0 <= k < a.procs().len() ==> !procs::runnable(
                        #[trigger] a.procs()[k],
                        a.zombies(),
                    ) {
                    // With no other process to run, the kernel waits, the
                    // process sleeping, as Linux's would, rather than stop.
                    &&& actions == seq![Action::Block]
                    &&& b == a.with_mask(mask, rest).with_pending(
                        Pending::Suspended { saved: a.blocked() },
                    )
                } else {
                    // It waits for one, for no child, others running.
                    block_spec(
                        a.with_mask(mask, rest),
                        b,
                        Some(
                            WaitFor {
                                want: procs::Want::Nothing,
                                status: 0,
                                rusage: 0,
                                restart: false,
                                saved: Some(a.blocked()),
                                on: procs::On::Children,
                                woke: false,
                            },
                        ),
                        actions,
                    )
                },
            }
        },
        Pending::SigReturn => if bytes.len() < 8 {
            // The frame was unreadable or invalid: SIGSEGV ends the process,
            // as Linux's badframe does; init too, which stops the kernel.
            if a.pid() == INIT {
                actions == seq![Action::Exit((128 + SIGSEGV) as u8)] && b == a
            } else {
                exit_spec(a.with_mask(a.blocked(), a.signals()), b, SIGSEGV as u16, actions)
            }
        } else {
            // The mask the frame saved, but SIGKILL and SIGSTOP, comes back;
            // the registers came back with the frame, x0 among them.
            let mask = le_value(bytes) & !UNBLOCKABLE;
            match delivery(a.signals(), mask, a.sigactions(), a.pid() == INIT, 1) {
                (_, Some(s)) => exit_spec(
                    a.with_mask(a.blocked(), a.signals()),
                    b,
                    s as u16,
                    actions,
                ),
                (rest, None) => actions == Seq::<Action>::empty() && b == a.with_mask(mask, rest),
            }
        },
        Pending::PollTimeout { fds, nfds, bad } => if bytes.len() < 16 {
            actions == seq![Action::Return((-EFAULT) as i64)] && b.pending() == Pending::Nothing
        } else {
            // An invalid timeout, and a bad mask or count, both give EINVAL.
            match timespec_ns(le_value(bytes.subrange(0, 8)), le_value(bytes.subrange(8, 16))) {
                Some(ns) => if bad {
                    actions == seq![Action::Return((-EINVAL) as i64)] && b.pending()
                        == Pending::Nothing
                } else {
                    poll_fds_spec(a, b, fds, nfds, Some(ns), actions)
                },
                None => actions == seq![Action::Return((-EINVAL) as i64)] && b.pending()
                    == Pending::Nothing,
            }
        },
        Pending::PollFds { fds, nfds, timeout } => if bytes.len() < 8 * nfds {
            actions == seq![Action::Return((-EFAULT) as i64)] && b.pending() == Pending::Nothing
        } else {
            polled(bytes.take(8 * nfds as int), b, fds, timeout, actions)
        },
        Pending::SendOffset { fd, ptr, count, ttou, pipe, nonblock } => if bytes.len() < 8 {
            actions == seq![Action::Return((-EFAULT) as i64)] && b == a.with_pending(
                Pending::Nothing,
            )
        } else if le_value(bytes) >= 0x8000_0000_0000_0000 {
            // A negative offset.
            actions == seq![Action::Return((-EINVAL) as i64)] && b == a.with_pending(
                Pending::Nothing,
            )
        } else if !(file::is_open(a.files(), fd as u64) && a.fs().inode(
            file::open_file(a.files(), fd as u64).ino as int,
        ).kind == Kind::Regular) {
            // Closed while the copy was pending, which the HAL never lets
            // happen.
            actions == seq![Action::Return((-EBADF) as i64)] && b == a.with_pending(
                Pending::Nothing,
            )
        } else {
            send_start(
                a.with_pending(Pending::Nothing),
                b,
                fd,
                le_value(bytes),
                count,
                ptr,
                ttou,
                pipe,
                nonblock,
                actions,
            )
        },
        Pending::SendData { fd, start: at, pos, asked, done, ptr, pipe } => send_chunk_spec(
            a,
            b,
            bytes,
            fd,
            at,
            pos,
            asked,
            done,
            ptr,
            pipe,
            actions,
        ),
        Pending::PollAgain { fds, nfds, end, expired } => if bytes.len() < 8 * nfds {
            actions == seq![Action::Return((-EFAULT) as i64)] && b.pending() == Pending::Nothing
        } else {
            repolled(bytes.take(8 * nfds as int), b, fds, end, expired, actions)
        },
        Pending::Write { address, asked, done, pipe } => {
            let want = chunk((asked - done) as u64) as int;
            let got = if bytes.len() < want {
                bytes.len() as int
            } else {
                want
            };
            let total = done + got;
            wrote_chunk(
                a,
                b,
                bytes,
                got,
                want,
                total,
                total == asked,
                Action::CopyFromUser {
                    address: (address + total) as u64,
                    len: chunk((asked - total) as u64),
                    to: Sink::Kernel,
                },
                Pending::Write { address, asked, done: total as u64, pipe },
                pipe,
                actions,
            )
        },
        Pending::WritevData { next, off, done, pipe } => {
            let segments = a.segments();
            let segment = segments[next as int];
            let want = chunk((segment.1 - off) as u64) as int;
            let got = if bytes.len() < want {
                bytes.len() as int
            } else {
                want
            };
            let total = done + off + got;
            let off2 = off + got;
            let last = next + 1 == segments.len();
            &&& b.segments() == segments
            &&& if off2 < segment.1 {
                wrote_chunk(
                    a,
                    b,
                    bytes,
                    got,
                    want,
                    total,
                    false,
                    Action::CopyFromUser {
                        address: (segment.0 + off2) as u64,
                        len: chunk((segment.1 - off2) as u64),
                        to: Sink::Kernel,
                    },
                    Pending::WritevData { next, off: off2 as u64, done, pipe },
                    pipe,
                    actions,
                )
            } else {
                let following = if last {
                    segment
                } else {
                    segments[next + 1]
                };
                wrote_chunk(
                    a,
                    b,
                    bytes,
                    got,
                    want,
                    total,
                    last,
                    Action::CopyFromUser {
                        address: following.0,
                        len: chunk(following.1),
                        to: Sink::Kernel,
                    },
                    Pending::WritevData {
                        next: (next + 1) as usize,
                        off: 0,
                        done: total as u64,
                        pipe,
                    },
                    pipe,
                    actions,
                )
            }
        },
        Pending::TermiosIn { flush } => {
            let t = a.tty();
            let u = b.tty();
            &&& b.pending() == Pending::Nothing
            &&& if bytes.len() < TERMIOS_SIZE {
                actions == seq![Action::Return((-EFAULT) as i64)] && u == t
            } else {
                &&& actions == seq![Action::Return(0)]
                &&& tty::termios_bytes(u.settings()) == bytes.take(TERMIOS_SIZE as int)
                &&& if flush {
                    // Flushed before the settings change, as Linux does.
                    &&& u.window() == t.window() && u.cooked() == t.cooked()
                    &&& u.line().len() == 0 && u.lines().len() == 0
                    &&& u.taken() == t.taken() + tty::flat(t.lines())
                } else {
                    tty::retuned(t, u)
                }
            }
        },
        Pending::WinsizeIn => {
            let t = a.tty();
            let u = b.tty();
            &&& b.pending() == Pending::Nothing
            &&& if bytes.len() < WINSIZE_SIZE {
                actions == seq![Action::Return((-EFAULT) as i64)] && u == t
            } else {
                &&& actions == seq![Action::Return(0)]
                &&& tty::winsize_bytes(u.window()) == bytes.take(WINSIZE_SIZE as int)
                &&& u.settings() == t.settings() && u.line() == t.line() && u.lines() == t.lines()
                &&& u.cooked() == t.cooked() && u.taken() == t.taken()
            }
        },
        Pending::ExecPath { .. }
        | Pending::ExecPointer { .. }
        | Pending::ExecString { .. }
        | Pending::ExecHeader
        | Pending::ExecTable { .. } => exec_copied_spec(a, b, bytes, actions),
        _ => actions == Seq::<Action>::empty() && b.pending() == a.pending() && b.blocked()
            == a.blocked(),
    }
}

/// Whether typed `bytes` raise a signal, with `a`'s terminal settings,
/// which may end the running process.
pub open spec fn raises(a: KernelState, bytes: Seq<u8>) -> bool {
    tty::type_signals(a.tty().settings(), bytes).len() > 0
}

/// Whether `event`, with `a` waiting on what it was, may change the
/// descriptors.
pub open spec fn changes_files(a: KernelState, event: Event) -> bool {
    match event {
        Event::Input { bytes } => raises(a, bytes@),
        Event::Time { .. } => false,
        Event::Tick { .. } => true,
        Event::Syscall { number, args } => number == SYS_CLOSE || number == SYS_DUP || number
            == SYS_DUP3 || number == SYS_FCNTL || number == SYS_LSEEK || number == SYS_CLONE
            || number == SYS_PIPE2 || switches(a, number) || pipe_writes(a, number, args),
        Event::Copied { .. } => a.pending() is Read || a.pending() is Dents || a.pending() is Frame
            || a.pending() is PipeFds,
        Event::CopiedIn { .. } => a.pending() is OpenPath || a.pending() is ExecTable
            || a.pending() is SigmaskNew || a.pending() is SigactionNew || a.pending() is SigReturn
            || a.pending() is SuspendMask || a.pending() is SendOffset || a.pending() is SendData
            || (a.pending() matches Pending::WritevSegments { pipe, .. } && pipe is Some),
    }
}

/// Whether `b` has `a`'s file tree, initramfs length, and current
/// directory, which no event changes yet.
pub open spec fn same_tree(a: KernelState, b: KernelState) -> bool {
    same_fs(a, b) && b.cwd() == a.cwd()
}

/// Whether `b` has `a`'s file tree and initramfs length, which no event
/// changes yet.
pub open spec fn same_fs(a: KernelState, b: KernelState) -> bool {
    b.fs() == a.fs() && b.initramfs_len() == a.initramfs_len()
}

/// Whether `event`, with `a` waiting on what it was, may change the
/// terminal: typed bytes, a `read`, which may take a line, new settings or
/// a new window size arriving, or bytes to write.
pub open spec fn changes_tty(a: KernelState, event: Event) -> bool {
    ||| event is Input
    ||| event is Copied && a.pending() is ConsoleOut
    ||| event matches Event::Syscall { number, .. } && number == SYS_READ
    ||| event is CopiedIn && (a.pending() is TermiosIn || a.pending() is WinsizeIn
        || a.pending() is Write || a.pending() is WritevData || a.pending() is SendData)
}

/// Whether `event`, with `a` waiting on what it was, may change the current
/// directory: a `chdir` whose path arrives, or a switch to another process.
pub open spec fn changes_cwd(a: KernelState, event: Event) -> bool {
    ||| event is CopiedIn && (a.pending() is SigmaskNew || a.pending() is SigactionNew
        || a.pending() is ExecTable || a.pending() is SigReturn || a.pending() is SuspendMask
        || a.pending() is SendOffset || (a.pending() matches Pending::WritevSegments { pipe, .. }
        && pipe is Some) || (a.pending() matches Pending::PathFor { call: PathCall::Chdir, .. }))
    ||| event matches Event::Syscall { number, args } && (switches(a, number) || pipe_writes(
        a,
        number,
        args,
    ))
    ||| event is Tick
    ||| event is Copied && a.pending() is Frame
    ||| event matches Event::Input { bytes } && raises(a, bytes@)
}

/// Whether `m` is `a` once the time since boot is `now`: the stored waits
/// whose end passed have expired, as [`procs::timed`] says.
pub open spec fn expired(a: KernelState, m: KernelState, now: u64) -> bool {
    a.but_procs(m) && m.procs() == procs::time_all(a.procs(), now)
}

/// A stored wait on `on`, for nothing else.
pub open spec fn io_wait(on: procs::On) -> WaitFor {
    WaitFor {
        want: procs::Want::Nothing,
        status: 0,
        rusage: 0,
        restart: false,
        saved: None,
        on,
        woke: false,
    }
}

/// What the running process of `a` waits on, as a stored wait, if it waits
/// in the HAL: a read of the console, a sleep, a `ppoll`, or
/// `rt_sigsuspend` alone, which waits for no child, its mask restored once
/// the handler returns.
pub open spec fn wait_of(a: KernelState) -> Option<WaitFor> {
    match a.pending() {
        Pending::ConsoleRead { buf, count } => Some(
            io_wait(procs::On::Console { buf, count, ready: false }),
        ),
        Pending::Sleeping { deadline } => Some(
            io_wait(procs::On::Sleep { deadline, expired: false }),
        ),
        Pending::PipeWait => Some(io_wait(procs::On::Pipe { ready: false })),
        Pending::Polling { fds, end } => Some(
            io_wait(
                procs::On::Poll {
                    fds,
                    nfds: (a.pollfds().len() / 8) as u64,
                    end,
                    ready: false,
                    expired: false,
                },
            ),
        ),
        Pending::Suspended { saved } => Some(
            WaitFor {
                want: procs::Want::Nothing,
                status: 0,
                rusage: 0,
                restart: false,
                saved: Some(saved),
                on: procs::On::Children,
                woke: false,
            },
        ),
        _ => None,
    }
}

/// The action that has the HAL wait on for the running process of `a`,
/// which waits as [`wait_of`] says: until its end, if it has one.
pub open spec fn rewait(a: KernelState) -> Action {
    match a.pending() {
        Pending::Sleeping { deadline } => Action::SleepUntil(deadline),
        Pending::Polling { end: Some(d), .. } => Action::SleepUntil(d),
        _ => Action::Block,
    }
}

/// What `m`, with `acts`, does once the event is done, before any handler
/// runs: if the running process waits in the HAL, as [`wait_of`] says, and another may run, it
/// waits as a stored process, and the next runs, as [`block_spec`] says,
/// in place of the wait.
pub open spec fn yield_spec(
    m: KernelState,
    b: KernelState,
    acts: Seq<Action>,
    actions: Seq<Action>,
) -> bool {
    let n = acts.len() as int - 1;
    if wait_of(m) is Some && acts.len() >= 1 && (acts.last() is Block || acts.last() is SleepUntil)
        && !(forall|k: int|
        0 <= k < m.procs().len() ==> !procs::runnable(#[trigger] m.procs()[k], m.zombies())) {
        &&& actions.len() >= n && actions.take(n) == acts.drop_last()
        &&& block_spec(m, b, wait_of(m), actions.skip(n))
    } else {
        actions == acts && b == m
    }
}

/// What `event` does, before any handler runs.
pub open spec fn event_spec(
    a: KernelState,
    b: KernelState,
    event: Event,
    actions: Seq<Action>,
) -> bool {
    match event {
        Event::Syscall { number, args } => syscall_spec(a, b, number, args, actions),
        Event::Copied { len } => copied_spec(a, b, len, actions),
        Event::CopiedIn { bytes } => copied_in_spec(a, b, bytes@, actions),
        Event::Input { bytes } => input_spec(a, b, bytes@, actions),
        Event::Time { monotonic, realtime } => exists|m: KernelState| #[trigger]
            expired(a, m, monotonic) && time_spec(m, b, monotonic, realtime, actions),
        Event::Tick { monotonic } => exists|m: KernelState| #[trigger]
            expired(a, m, monotonic) && tick_spec(m, b, actions),
    }
}

/// Carries out `event`. Every event leads somewhere: the function is total
/// and never panics, which Verus checks, along with each outcome above.
pub fn step(state: &mut KernelState, event: Event) -> (actions: Vec<Action>)
    requires
        old(state).wf(),
    ensures
        final(state).wf(),
        same_fs(*old(state), *final(state)),
        !changes_tty(*old(state), event) ==> final(state).tty() == old(state).tty(),
        // The event, then, if it waits, giving way, then the handler of the
        // process that runs, on the way back to user code; the current
        // directory and the descriptors change only as the event may change
        // them, before giving way.
        exists|
            m: KernelState,
            m2: KernelState,
            n: KernelState,
            n2: KernelState,
            n3: KernelState,
            acts: Seq<Action>,
            acts1: Seq<Action>,
            acts2: Seq<Action>,
            acts3: Seq<Action>,
            acts4: Seq<Action>,
        |
            #![trigger stirred_spec(*old(state), m, m2, acts, acts1), yield_spec(m2, n, acts1, acts2), caught_spec(n, n2, acts2, acts3), halt_spec(n2, n3, acts3, acts4)]
            event_spec(*old(state), m, event, acts) && stirred_spec(*old(state), m, m2, acts, acts1)
                && yield_spec(m2, n, acts1, acts2) && caught_spec(n, n2, acts2, acts3) && halt_spec(
                n2,
                n3,
                acts3,
                acts4,
            ) && caught_spec(n3, *final(state), acts4, actions@) && (!changes_cwd(
                *old(state),
                event,
            ) ==> m.cwd() == old(state).cwd()) && (!changes_files(*old(state), event) ==> m.files()
                == old(state).files()),
{
    let before = pipe_view_of(state);
    let mut actions = match event {
        Event::Syscall { number, args } => syscall(state, number, args),
        Event::Copied { len } => copied(state, len),
        Event::CopiedIn { bytes } => copied_in(state, bytes.as_slice()),
        Event::Input { bytes } => input(state, bytes.as_slice()),
        Event::Time { monotonic, realtime } => {
            expire_waits(state, monotonic);
            time(state, monotonic, realtime)
        },
        Event::Tick { monotonic } => {
            expire_waits(state, monotonic);
            tick(state)
        },
    };
    let ghost m = *state;
    let ghost acts = actions@;
    let after = pipe_view_of(state);
    if views_differ(before.as_slice(), after.as_slice()) {
        stir_waits(state);
        let ghost s = *state;
        let waits = matches!(actions.last(), Some(Action::Block) | Some(Action::SleepUntil(_)));
        if let Pending::PipeWait = state.pending {
            if waits {
                actions.pop();
            }
            state.pending = Pending::Nothing;
            actions.push(Action::Restart);
            proof {
                assert(*state == m.with_procs_of(*state).with_pending(Pending::Nothing));
            }
        } else if let Pending::Polling { fds, end } = state.pending {
            if waits {
                actions.pop();
            }
            let ghost head = actions@;
            let mut more = poll_input(state, fds, end);
            let ghost tail = more@;
            actions.append(&mut more);
            proof {
                assert(actions@.take(head.len() as int) =~= head);
                assert(actions@.skip(head.len() as int) =~= tail);
                assert(s.pollfds() == m.pollfds() && s.pending() == m.pending());
            }
        }
    }
    proof {
        assert(before@ =~= after@ <==> pipe_view(*old(state)) =~= pipe_view(m)) by {
            if before@ =~= after@ {
                assert forall|p: int| 0 <= p < MAX_PIPES implies #[trigger] pipe_view(
                    *old(state),
                )[p] == pipe_view(m)[p] by {
                    assert(before@[p] == after@[p]);
                }
            }
            if pipe_view(*old(state)) =~= pipe_view(m) {
                assert forall|p: int| 0 <= p < MAX_PIPES implies #[trigger] before@[p]
                    == after@[p] by {
                    assert(pipe_view(*old(state))[p] == pipe_view(m)[p]);
                }
            }
        }
    }
    let ghost m2 = *state;
    let ghost acts1 = actions@;
    give_way(state, &mut actions);
    let ghost n = *state;
    let ghost acts2 = actions@;
    deliver_caught(state, &mut actions);
    let ghost n2 = *state;
    let ghost acts3 = actions@;
    halt_if_stopped(state, &mut actions);
    // The handler of the process that runs in place of one that stopped.
    let ghost n3 = *state;
    let ghost acts4 = actions@;
    deliver_caught(state, &mut actions);
    proof {
        assert(halt_spec(n2, n3, acts3, acts4));
        assert(event_spec(*old(state), m, event, acts));
        assert(stirred_spec(*old(state), m, m2, acts, acts1));
        assert(yield_spec(m2, n, acts1, acts2));
        assert(caught_spec(n, n2, acts2, acts3));
        assert(!changes_cwd(*old(state), event) ==> m.cwd() == old(state).cwd());
        assert(!changes_files(*old(state), event) ==> m.files() == old(state).files());
    }
    actions
}

/// Has each process of `state` that is not running be `f` of itself, where
/// `f` changes only what it waits on.
proof fn lemma_waits_only(a: KernelState, procs2: Seq<Proc>)
    requires
        a.wf(),
        procs2.len() == a.procs().len(),
        forall|k: int|
            0 <= k < a.procs().len() ==> (Proc {
                wait: (#[trigger] procs2[k]).wait,
                ..a.procs()[k]
            }) == procs2[k],
    ensures
        table_ok(
            a.pid,
            a.ppid,
            procs2,
            a.zombies@,
            a.next_pid,
            a.frames,
            a.memory,
            a.files,
            a.fs,
            a.kernel@,
        ),
        signals_ok(a.signals, a.blocked, a.sigactions@, a.pid, procs2),
{
    assert forall|k: int| 0 <= k < a.procs().len() implies (#[trigger] procs2[k]).pid
        == a.procs()[k].pid && procs2[k].ppid == a.procs()[k].ppid && procs2[k].memory
        == a.procs()[k].memory && procs2[k].fds == a.procs()[k].fds && procs2[k].cwd
        == a.procs()[k].cwd by {
        assert((Proc { wait: procs2[k].wait, ..a.procs()[k] }) == procs2[k]);
    }
    lemma_table_reshape(
        a.pid,
        a.ppid,
        a.procs@,
        a.zombies@,
        a.next_pid,
        a.frames,
        a.memory,
        a.files,
        a.fs,
        a.kernel@,
        procs2,
    );
    reveal(signals_ok);
    assert forall|k: int| 0 <= k < procs2.len() implies settled(
        (#[trigger] procs2[k]).signals,
        procs2[k].blocked,
        procs2[k].sigactions@,
        procs2[k].pid == INIT,
    ) by {
        assert((Proc { wait: procs2[k].wait, ..a.procs()[k] }) == procs2[k]);
        assert(settled(
            a.procs@[k].signals,
            a.procs@[k].blocked,
            a.procs@[k].sigactions@,
            a.procs@[k].pid == INIT,
        ));
    }
}

/// [`procs::timed`], computed.
fn timed_of(p: Proc, now: u64) -> (r: Proc)
    ensures
        r == procs::timed(p, now),
{
    let mut q = p;
    if let Some(w) = q.wait {
        match w.on {
            procs::On::Sleep { deadline, .. } => {
                if deadline <= now {
                    q.wait = Some(
                        WaitFor { on: procs::On::Sleep { deadline, expired: true }, ..w },
                    );
                }
            },
            procs::On::Poll { fds, nfds, end, ready, .. } => {
                if let Some(d) = end {
                    if d <= now {
                        q.wait = Some(
                            WaitFor {
                                on: procs::On::Poll { fds, nfds, end, ready, expired: true },
                                ..w
                            },
                        );
                    }
                }
            },
            _ => {},
        }
    }
    q
}

/// [`procs::heard`], computed.
fn heard_of(p: Proc, line: bool) -> (r: Proc)
    ensures
        r == procs::heard(p, line),
{
    let mut q = p;
    if !line {
        return q;
    }
    if let Some(w) = q.wait {
        match w.on {
            procs::On::Console { buf, count, .. } => {
                q.wait = Some(WaitFor { on: procs::On::Console { buf, count, ready: true }, ..w });
            },
            procs::On::Poll { fds, nfds, end, expired, .. } if nfds > 0 => {
                q.wait = Some(
                    WaitFor { on: procs::On::Poll { fds, nfds, end, ready: true, expired }, ..w },
                );
            },
            _ => {},
        }
    }
    q
}

/// Marks the stored waits whose end passed by `now` as expired, as
/// [`expired`] says.
fn expire_waits(state: &mut KernelState, now: u64)
    requires
        old(state).wf(),
    ensures
        final(state).wf(),
        expired(*old(state), *final(state), now),
        same_tree(*old(state), *final(state)),
        final(state).files() == old(state).files(),
        final(state).tty() == old(state).tty(),
{
    let ghost a = *state;
    let mut procs = Vec::new();
    core::mem::swap(&mut procs, &mut state.procs);
    let mut out: Vec<Proc> = Vec::new();
    let ghost all = procs@;
    proof {
        assert(procs@.skip(0) =~= procs@);
        assert(procs::time_all(all, now).take(0) =~= Seq::<Proc>::empty());
    }
    while procs.len() > 0
        invariant
            all == a.procs@,
            out@.len() + procs@.len() == all.len(),
            procs@ == all.skip(out@.len() as int),
            out@ == procs::time_all(all, now).take(out@.len() as int),
        decreases procs@.len(),
    {
        let ghost n = out@.len();
        let p = procs.remove(0);
        let q = timed_of(p, now);
        out.push(q);
        proof {
            assert(procs@ =~= all.skip(n as int + 1));
            assert(out@ =~= procs::time_all(all, now).take(n as int + 1));
        }
    }
    proof {
        assert(out@ =~= procs::time_all(all, now));
    }
    state.procs = out;
    proof {
        lemma_waits_only(a, state.procs@);
        assert(a.but_procs(*state));
    }
}

/// Marks the stored waits that input, which left the console with a line if
/// the terminal has one, wakes as ready, as [`procs::hear`] says.
fn hear_waits(state: &mut KernelState)
    requires
        old(state).wf(),
    ensures
        final(state).wf(),
        old(state).but_procs(*final(state)),
        final(state).procs() == procs::hear(old(state).procs(), old(state).tty().lines().len() > 0),
{
    let ghost a = *state;
    let line = state.tty.has_line();
    let mut procs = Vec::new();
    core::mem::swap(&mut procs, &mut state.procs);
    let mut out: Vec<Proc> = Vec::new();
    let ghost all = procs@;
    proof {
        assert(procs@.skip(0) =~= procs@);
        assert(procs::hear(all, line).take(0) =~= Seq::<Proc>::empty());
    }
    while procs.len() > 0
        invariant
            all == a.procs@,
            out@.len() + procs@.len() == all.len(),
            procs@ == all.skip(out@.len() as int),
            out@ == procs::hear(all, line).take(out@.len() as int),
        decreases procs@.len(),
    {
        let ghost n = out@.len();
        let p = procs.remove(0);
        let q = heard_of(p, line);
        out.push(q);
        proof {
            assert(procs@ =~= all.skip(n as int + 1));
            assert(out@ =~= procs::hear(all, line).take(n as int + 1));
        }
    }
    proof {
        assert(out@ =~= procs::hear(all, line));
    }
    state.procs = out;
    proof {
        lemma_waits_only(a, state.procs@);
        assert(a.but_procs(*state));
    }
}

/// Stops the running process, on its way back to user code, by a stop
/// signal that stops it, as [`halt_spec`] says.
fn halt_if_stopped(state: &mut KernelState, actions: &mut Vec<Action>)
    requires
        old(state).wf(),
    ensures
        final(state).wf(),
        same_fs(*old(state), *final(state)),
        final(state).tty() == old(state).tty(),
        halt_spec(*old(state), *final(state), old(actions)@, final(actions)@),
{
    let waits =
        matches!(
        actions.last(),
        Some(Action::Block) | Some(Action::SleepUntil(_)) | Some(Action::Halt) | Some(Action::Exit(_))
    );
    if !(matches!(state.pending, Pending::Nothing) && !waits) {
        return;
    }
    let ghost m = *state;
    let init = state.pid == INIT;
    let orphan = orphan_group_of(state, state.job.pgid);
    let rest = unstopped_of(state.signals, state.blocked, &state.sigactions, orphan);
    proof {
        reveal(signals_ok);
        lemma_settled_unstopped(m.signals, m.blocked, m.sigactions@, init, orphan);
        lemma_signals_running(
            m.signals,
            m.blocked,
            m.sigactions@,
            m.pid,
            m.procs@,
            rest,
            m.blocked,
            m.sigactions@,
        );
    }
    state.signals = rest;
    let ghost e = *state;
    if let Some(s) = stop_of_exec(rest, state.blocked, &state.sigactions, init) {
        let ghost acts = actions@;
        let mut more = stop_running(state, s);
        let ghost t = more@;
        actions.append(&mut more);
        proof {
            assert(actions@.take(acts.len() as int) =~= acts);
            assert(actions@.skip(acts.len() as int) =~= t);
            assert(but_signals(m, e));
        }
        return;
    }
    proof {
        assert(but_signals(m, e));
    }
}

/// [`wait_of`], computed.
fn wait_of_exec(state: &KernelState) -> (r: Option<WaitFor>)
    ensures
        r == wait_of(*state),
{
    let io = |on: procs::On| -> (w: WaitFor)
        ensures
            w == io_wait(on),
        {
            WaitFor {
                want: procs::Want::Nothing,
                status: 0,
                rusage: 0,
                restart: false,
                saved: None,
                on,
                woke: false,
            }
        };
    match state.pending {
        Pending::ConsoleRead { buf, count } => Some(
            io(procs::On::Console { buf, count, ready: false }),
        ),
        Pending::Sleeping { deadline } => Some(io(procs::On::Sleep { deadline, expired: false })),
        Pending::PipeWait => Some(io(procs::On::Pipe { ready: false })),
        Pending::Polling { fds, end } => Some(
            io(
                procs::On::Poll {
                    fds,
                    nfds: (state.pollfds.len() / 8) as u64,
                    end,
                    ready: false,
                    expired: false,
                },
            ),
        ),
        Pending::Suspended { saved } => Some(
            WaitFor {
                want: procs::Want::Nothing,
                status: 0,
                rusage: 0,
                restart: false,
                saved: Some(saved),
                on: procs::On::Children,
                woke: false,
            },
        ),
        _ => None,
    }
}

/// Has the running process, if it waits in the HAL and another may run,
/// wait as a stored process, as [`yield_spec`] says.
fn give_way(state: &mut KernelState, actions: &mut Vec<Action>)
    requires
        old(state).wf(),
    ensures
        final(state).wf(),
        same_fs(*old(state), *final(state)),
        final(state).tty() == old(state).tty(),
        yield_spec(*old(state), *final(state), old(actions)@, final(actions)@),
        final(state).pid() == old(state).pid() ==> final(state).cwd() == old(state).cwd()
            && final(state).files() == old(state).files(),
{
    let w = match wait_of_exec(state) {
        Some(w) => w,
        None => {
            return;
        },
    };
    let waits = matches!(actions.last(), Some(Action::Block) | Some(Action::SleepUntil(_)));
    if !waits || procs::first_runnable(state.procs.as_slice(), state.zombies.as_slice()).is_none() {
        return;
    }
    let ghost acts = actions@;
    let ghost a = *state;
    actions.pop();
    let mut more = block(state, Some(w));
    let ghost r = more@;
    actions.append(&mut more);
    proof {
        reveal(ids_ok);
        assert(!procs::none_picked(a.procs(), a.zombies()));
        let k = choose|k: int| #[trigger]
            procs::picked(a.procs(), a.zombies(), k) && runs(*state, a.procs()[k])
                && state.procs().len() == a.procs().len() && state.procs().drop_last()
                == a.procs().remove(k) && state.procs().last().pid == a.pid()
                && state.procs().last().wait == Some(w) && state.procs().last().memory == a.memory()
                && state.next_pid() == a.next_pid() && r.len() >= 1 && r[0] == Action::Switch {
                pid: a.procs()[k].pid,
                save: true,
            } && resumed(a.zombies(), a.procs()[k].pid, a.procs()[k].wait, *state, r.drop_first());
        assert(state.pid() != a.pid());
        let n = acts.len() as int - 1;
        assert(actions@.take(n) =~= acts.drop_last());
        assert(actions@.skip(n) =~= r);
    }
}

/// [`next_caught`] from signal 1, computed.
pub(in crate::core) fn next_caught_of(signals: u64, blocked: u64, actions: &SigActions) -> (r:
    Option<u64>)
    ensures
        r == next_caught(signals, blocked, actions@, 1),
        r matches Some(s) ==> 1 <= s <= NSIG,
{
    let mut sig: u64 = 1;
    while sig <= NSIG
        invariant
            1 <= sig <= NSIG + 1,
            next_caught(signals, blocked, actions@, 1) == next_caught(
                signals,
                blocked,
                actions@,
                sig,
            ),
        decreases NSIG + 1 - sig,
    {
        let h = actions[(sig - 1) as usize].handler;
        if signals & !blocked & (1u64 << (sig - 1)) != 0 && h != SIG_DFL.handler && h != SIG_IGN {
            return Some(sig);
        }
        sig += 1;
    }
    None
}

/// A delivered signal, gone from the pending ones, with a mask that only
/// grows, and an action changed for that signal alone, keeps the signals
/// settled.
proof fn lemma_settled_caught(
    signals: u64,
    blocked: u64,
    actions: Seq<SigAction>,
    init: bool,
    sig: u64,
    blocked2: u64,
    actions2: Seq<SigAction>,
)
    requires
        settled(signals, blocked, actions, init),
        1 <= sig <= NSIG,
        blocked2 & blocked == blocked,
        actions.len() == NSIG,
        actions2.len() == actions.len(),
        forall|i: int|
            0 <= i < actions.len() && i != sig - 1 ==> #[trigger] actions2[i] == actions[i],
    ensures
        settled(signals & !sig_bit(sig), blocked2, actions2, init),
{
    let s2 = signals & !sig_bit(sig);
    assert forall|g: u64|
        1 <= g <= NSIG && #[trigger] (s2 & !blocked2 & sig_bit(g)) != 0 implies catches(
        actions2[g - 1].handler,
    ) || (actions2[g - 1].handler == SIG_DFL.handler && stops(g) && !init) by {
        let (x, y) = ((sig - 1) as u64, (g - 1) as u64);
        assert(s2 & !blocked2 & sig_bit(g) == (signals & !(1u64 << x)) & !blocked2 & (1u64 << y));
        assert(((signals & !(1u64 << x)) & !blocked2 & (1u64 << y)) != 0 ==> (x != y && (signals
            & !blocked & (1u64 << y)) != 0)) by (bit_vector)
            requires
                x < 64,
                y < 64,
                blocked2 & blocked == blocked,
        ;
        assert(g != sig);
        assert(signals & !blocked & sig_bit(g) != 0);
        assert(actions2[g - 1] == actions[g - 1]);
    }
}

/// On the way back to user code, runs the handler of the lowest pending
/// signal the running process has one for, as [`caught_spec`] says,
/// after `actions`.
fn deliver_caught(state: &mut KernelState, actions: &mut Vec<Action>)
    requires
        old(state).wf(),
    ensures
        final(state).wf(),
        same_tree(*old(state), *final(state)),
        final(state).files() == old(state).files(),
        final(state).tty() == old(state).tty(),
        caught_spec(*old(state), *final(state), old(actions)@, final(actions)@),
{
    let waits =
        matches!(
        actions.last(),
        Some(Action::Block) | Some(Action::SleepUntil(_)) | Some(Action::Halt) | Some(Action::Exit(_))
    );
    let back = matches!(state.pending, Pending::Nothing) && !waits;
    if !back {
        return;
    }
    let s = match next_caught_of(state.signals, state.blocked, &state.sigactions) {
        Some(s) => s,
        None => return,
    };
    let ghost m = *state;
    let act = state.sigactions[(s - 1) as usize];
    let defer = if act.flags & SA_NODEFER != 0 {
        0
    } else {
        1u64 << (s - 1)
    };
    let mask = state.blocked | act.mask | defer;
    let restore = match state.saved {
        Some(o) => o,
        None => state.blocked,
    };
    state.saved = None;
    actions.push(
        Action::Deliver {
            sig: s,
            handler: act.handler,
            restorer: act.restorer,
            mask: restore,
            info: act.flags & SA_SIGINFO != 0,
        },
    );
    state.signals &= !(1u64 << (s - 1));
    state.blocked = mask;
    if act.flags & SA_RESETHAND != 0 {
        state.sigactions[(s - 1) as usize] = SigAction { handler: SIG_DFL.handler, ..act };
    }
    state.pending = Pending::Frame;
    proof {
        let b = m.blocked;
        let am = act.mask;
        assert(mask & b == b) by (bit_vector)
            requires
                mask == b | am | defer,
        ;
        reveal(signals_ok);
        lemma_settled_caught(
            m.signals,
            m.blocked,
            m.sigactions@,
            m.pid == INIT,
            s,
            mask,
            state.sigactions@,
        );
        assert(state.sigactions@ == if act.flags & SA_RESETHAND != 0 {
            m.sigactions().update(s - 1, SigAction { handler: SIG_DFL.handler, ..act })
        } else {
            m.sigactions()
        });
    }
}

#[verifier::spinoff_prover]
fn syscall(state: &mut KernelState, number: u64, args: [u64; 6]) -> (actions: Vec<Action>)
    requires
        old(state).wf(),
    ensures
        final(state).wf(),
        same_fs(*old(state), *final(state)),
        !(switches(*old(state), number) || pipe_writes(*old(state), number, args))
            ==> final(state).cwd() == old(state).cwd(),
        number != SYS_READ ==> final(state).tty() == old(state).tty(),
        !(number == SYS_CLOSE || number == SYS_DUP || number == SYS_DUP3 || number == SYS_FCNTL
            || number == SYS_LSEEK || number == SYS_CLONE || number == SYS_PIPE2 || switches(
            *old(state),
            number,
        ) || pipe_writes(*old(state), number, args)) ==> final(state).files() == old(state).files(),
        syscall_spec(*old(state), *final(state), number, args, actions@),
{
    let mut actions = Vec::new();
    if number == SYS_WRITE {
        let fd = args[0] & 0xffff_ffff;
        let address = args[1];
        let len = args[2];
        if !is_writer(&state.files, fd) {
            actions.push(Action::Return(-EBADF));
        } else if address > USER_LIMIT || len > USER_LIMIT - address {
            actions.push(Action::Return(-EFAULT));
        } else if len == 0 {
            actions.push(Action::Return(0));
        } else if let Some(p) = pipe_of(state, fd) {
            let nonblock = state.files.get(fd).unwrap().flags & O_NONBLOCK != 0;
            return pipe_write(state, p, address, len, nonblock);
        } else if ttou_write_of(state, fd) {
            if orphan_group_of(state, state.job.pgid) {
                actions.push(Action::Return(-EIO));
                return actions;
            }
            return bg_signal(state, SIGTTOU);
        } else {
            let asked = if len <= MAX_RW_COUNT {
                len
            } else {
                MAX_RW_COUNT
            };
            state.pending = Pending::Write { address, asked, done: 0, pipe: None };
            actions.push(
                Action::CopyFromUser {
                    address,
                    len: if asked <= CHUNK {
                        asked
                    } else {
                        CHUNK
                    },
                    to: Sink::Kernel,
                },
            );
        }
    } else if number == SYS_SENDFILE {
        return sendfile(state, args);
    } else if number == SYS_PIPE2 {
        return pipe2(state, args);
    } else if number == SYS_WRITEV {
        let fd = args[0] & 0xffff_ffff;
        let iov = args[1];
        let count = args[2] & 0xffff_ffff;
        if !is_writer(&state.files, fd) {
            actions.push(Action::Return(-EBADF));
        } else if count > UIO_MAXIOV {
            actions.push(Action::Return(-EINVAL));
        } else if count == 0 {
            actions.push(Action::Return(0));
        } else if iov > USER_LIMIT - 16 * count {
            actions.push(Action::Return(-EFAULT));
        } else if ttou_write_of(state, fd) {
            if orphan_group_of(state, state.job.pgid) {
                actions.push(Action::Return(-EIO));
                return actions;
            }
            return bg_signal(state, SIGTTOU);
        } else {
            let nonblock = state.files.get(fd).unwrap().flags & O_NONBLOCK != 0;
            state.pending = Pending::WritevSegments { count, pipe: pipe_of(state, fd), nonblock };
            actions.push(Action::CopyFromUser { address: iov, len: 16 * count, to: Sink::Kernel });
        }
    } else if number == SYS_IOCTL && (args[1] & 0xffff_ffff == TIOCSCTTY || args[1] & 0xffff_ffff
        == TIOCGPGRP || args[1] & 0xffff_ffff == TIOCSPGRP || args[1] & 0xffff_ffff == TIOCGSID) {
        return ctty_ioctl(state, args);
    } else if number == SYS_IOCTL {
        let fd = args[0] & 0xffff_ffff;
        let request = args[1] & 0xffff_ffff;
        let arg = args[2];
        let open = state.files.get(fd);
        let console = match open {
            Some(f) => {
                proof {
                    assert(state.files.file(
                        state.files.fd(fd as int).unwrap().file as int,
                    ) is Some);
                }
                is_console(&state.fs, f.ino)
            },
            None => false,
        };
        let termios = request == TCGETS || request == TCSETS || request == TCSETSW || request
            == TCSETSF;
        let known = termios || request == TIOCGWINSZ || request == TIOCSWINSZ;
        let size = if termios {
            TERMIOS_SIZE as u64
        } else {
            WINSIZE_SIZE as u64
        };
        if open.is_none() {
            actions.push(Action::Return(-EBADF));
        } else if !console || !known {
            actions.push(Action::Return(-ENOTTY));
        } else if (request == TCSETS || request == TCSETSW || request == TCSETSF) && ttou_of(
            state,
        ) {
            if orphan_group_of(state, state.job.pgid) {
                actions.push(Action::Return(-EIO));
                return actions;
            }
            return bg_signal(state, SIGTTOU);
        } else if arg > USER_LIMIT - size {
            actions.push(Action::Return(-EFAULT));
        } else if request == TCGETS || request == TIOCGWINSZ {
            let bytes = if request == TCGETS {
                tty::termios_to_bytes(state.tty.get_termios())
            } else {
                tty::winsize_to_bytes(state.tty.get_winsize())
            };
            state.pending = Pending::Fill { size };
            actions.push(Action::CopyToUser { address: arg, bytes });
        } else {
            state.pending = if request == TIOCSWINSZ {
                Pending::WinsizeIn
            } else {
                Pending::TermiosIn { flush: request == TCSETSF }
            };
            actions.push(Action::CopyFromUser { address: arg, len: size, to: Sink::Kernel });
        }
    } else if number == SYS_EXIT || number == SYS_EXIT_GROUP {
        proof {
            let status = args[0];
            assert(status & 0xff <= 0xff) by (bit_vector);
        }
        let code = (args[0] & 0xff) as u8;
        let status = (code as u16) << 8u16;
        proof {
            assert(((code as u16) << 8u16) >> 8u16 == code as u16) by (bit_vector);
        }
        if state.pid == INIT {
            actions.push(Action::Exit(code));
            proof {
                reveal(exit_spec);
            }
        } else {
            return exit_process(state, status);
        }
    } else if number == SYS_CLONE {
        return fork(state, args);
    } else if number == SYS_EXECVE {
        let path = args[0];
        if path >= USER_LIMIT {
            actions.push(Action::Return(-EFAULT));
        } else {
            let asked = if USER_LIMIT - path < PATH_MAX as u64 {
                USER_LIMIT - path
            } else {
                PATH_MAX as u64
            };
            state.pending = Pending::ExecPath { argv: args[1], envp: args[2], asked };
            actions.push(Action::CopyFromUser { address: path, len: asked, to: Sink::Kernel });
        }
    } else if number == SYS_WAIT4 {
        return wait4(state, args);
    } else if number == SYS_SET_TID_ADDRESS || number == SYS_GETPID || number == SYS_GETTID {
        actions.push(Action::Return(state.pid as i64));
    } else if number == SYS_GETPPID {
        actions.push(Action::Return(state.ppid as i64));
    } else if number == SYS_KILL || number == SYS_TKILL || number == SYS_TGKILL || number
        == SYS_RT_SIGRETURN || number == SYS_RT_SIGSUSPEND {
        return signal_syscall(state, number, args);
    } else if number == SYS_SETPGID || number == SYS_SETSID || number == SYS_GETPGID || number
        == SYS_GETSID {
        return job_syscall(state, number, args);
    } else if number == SYS_CLOCK_GETTIME || number == SYS_GETTIMEOFDAY || number == SYS_NANOSLEEP
        || number == SYS_CLOCK_NANOSLEEP || number == SYS_PPOLL {
        return clock_syscall(state, number, args);
    } else if number == SYS_UNAME {
        let buf = args[0];
        let size = (UTS_FIELD * UTS_FIELDS) as u64;
        if buf > USER_LIMIT - size {
            actions.push(Action::Return(-EFAULT));
        } else {
            state.pending = Pending::Fill { size };
            actions.push(Action::CopyToUser { address: buf, bytes: utsname() });
        }
    } else if number == SYS_GETUID {
        actions.push(Action::Return(state.uid as i64));
    } else if number == SYS_GETEUID {
        actions.push(Action::Return(state.euid as i64));
    } else if number == SYS_GETGID {
        actions.push(Action::Return(state.gid as i64));
    } else if number == SYS_GETEGID {
        actions.push(Action::Return(state.egid as i64));
    } else if number == SYS_SETUID || number == SYS_SETGID {
        proof {
            let x = args[0];
            assert(x & 0xffff_ffff <= 0xffff_ffff) by (bit_vector);
        }
        let id = (args[0] & 0xffff_ffff) as u32;
        let user = number == SYS_SETUID;
        let real_id = if user {
            state.uid
        } else {
            state.gid
        };
        if id == 0xffff_ffff {
            actions.push(Action::Return(-EINVAL));
        } else if state.euid == 0 {
            if user {
                state.uid = id;
                state.euid = id;
            } else {
                state.gid = id;
                state.egid = id;
            }
            actions.push(Action::Return(0));
        } else if id == real_id {
            if user {
                state.euid = id;
            } else {
                state.egid = id;
            }
            actions.push(Action::Return(0));
        } else {
            actions.push(Action::Return(-EPERM));
        }
    } else if number == SYS_RT_SIGACTION {
        let (sig, act, oact) = (args[0] & 0xffff_ffff, args[1], args[2]);
        if args[3] != 8 {
            actions.push(Action::Return(-EINVAL));
        } else if act != 0 {
            if act > USER_LIMIT - SIGACTION_SIZE {
                actions.push(Action::Return(-EFAULT));
            } else {
                state.pending = Pending::SigactionNew { sig, oact };
                actions.push(
                    Action::CopyFromUser { address: act, len: SIGACTION_SIZE, to: Sink::Kernel },
                );
            }
        } else if sig < 1 || sig > 64 {
            actions.push(Action::Return(-EINVAL));
        } else if oact != 0 {
            state.pending = Pending::Fill { size: SIGACTION_SIZE };
            let bytes = sigaction_bytes_of(state.sigactions[(sig - 1) as usize]);
            actions.push(Action::CopyToUser { address: oact, bytes });
        } else {
            actions.push(Action::Return(0));
        }
    } else if number == SYS_RT_SIGPROCMASK {
        let how = args[0];
        let set = args[1];
        let oset = args[2];
        if args[3] != 8 {
            actions.push(Action::Return(-EINVAL));
        } else if set != 0 {
            if set > USER_LIMIT - 8 {
                actions.push(Action::Return(-EFAULT));
            } else {
                state.pending = Pending::SigmaskNew { how, oset };
                actions.push(Action::CopyFromUser { address: set, len: 8, to: Sink::Kernel });
            }
        } else if oset != 0 {
            state.pending = Pending::SigmaskOld;
            actions.push(Action::CopyToUser { address: oset, bytes: le_bytes_of(state.blocked) });
        } else {
            actions.push(Action::Return(0));
        }
    } else if number == SYS_BRK || number == SYS_MMAP || number == SYS_MUNMAP || number
        == SYS_MPROTECT {
        return memory_syscall(state, number, args);
    } else if number == SYS_OPENAT {
        let path = args[1];
        if path >= USER_LIMIT {
            actions.push(Action::Return(-EFAULT));
        } else {
            let asked = if USER_LIMIT - path < PATH_MAX as u64 {
                USER_LIMIT - path
            } else {
                PATH_MAX as u64
            };
            state.pending = Pending::OpenPath {
                dirfd: args[0] & 0xffff_ffff,
                flags: args[2] & 0xffff_ffff,
                asked,
            };
            actions.push(Action::CopyFromUser { address: path, len: asked, to: Sink::Kernel });
        }
    } else if number == SYS_READ {
        let fd = args[0] & 0xffff_ffff;
        let start = file::read(&state.fs, &state.files, fd, args[1], args[2], state.initramfs_len);
        match start {
            ReadStart::Return(v) => actions.push(Action::Return(v)),
            ReadStart::Copy { fd, offset, at, len } => {
                state.pending = Pending::Read { fd, offset, asked: len };
                actions.push(Action::CopyFileToUser { address: args[1], at, len });
            },
            ReadStart::Console { nonblock } => {
                return console_read(state, args[1], args[2], nonblock);
            },
            ReadStart::Pipe { pipe, nonblock } => {
                return pipe_read(state, pipe, args[1], args[2], nonblock);
            },
        }
        proof {
            assert(file::read_spec(
                old(state).fs(),
                old(state).files(),
                fd,
                args[1],
                args[2],
                start,
            ));
        }
    } else if number == SYS_GETCWD {
        let mut path = state.fs.path_of(state.cwd);
        let ghost names = choose|names: Seq<Seq<u8>>| #[trigger]
            state.fs.leads(ROOT as int, names, state.cwd as int) && path@ == super::fs::cwd_path(
                names,
            ) && super::fs::components(path@) == names;
        let ghost before = path@;
        path.push(0);
        proof {
            assert(path@ == super::fs::cwd_path(names) + seq![0u8]);
        }
        if path.len() > PATH_MAX {
            actions.push(Action::Return(-ENAMETOOLONG));
        } else if path.len() as u64 > args[1] {
            actions.push(Action::Return(-ERANGE));
        } else {
            state.pending = Pending::Out { len: path.len() as u64 };
            actions.push(Action::CopyToUser { address: args[0], bytes: path });
        }
        proof {
            let a = *old(state);
            let p = super::fs::cwd_path(names) + seq![0u8];
            assert(a.fs().leads(ROOT as int, names, a.cwd()));
            assert(p.len() > PATH_MAX ==> actions@ == seq![Action::Return((-ENAMETOOLONG) as i64)]);
            assert(p.len() <= PATH_MAX && p.len() > args[1] ==> actions@ == seq![
                Action::Return((-ERANGE) as i64),
            ]);
        }
    } else if number == SYS_CHDIR || number == SYS_FACCESSAT || number == SYS_READLINKAT {
        let path = if number == SYS_CHDIR {
            args[0]
        } else {
            args[1]
        };
        let call = if number == SYS_CHDIR {
            PathCall::Chdir
        } else if number == SYS_FACCESSAT {
            PathCall::Access { dirfd: args[0] & 0xffff_ffff, mode: args[2] & 0xffff_ffff }
        } else {
            PathCall::Readlink {
                dirfd: args[0] & 0xffff_ffff,
                buf: args[2],
                size: args[3] & 0xffff_ffff,
            }
        };
        // A mode bit other than R_OK, W_OK, and X_OK; or a size of 0, or a
        // negative `int`.
        let bad_mode = number == SYS_FACCESSAT && args[2] & 0xffff_ffff & !7 != 0;
        let bad_size = number == SYS_READLINKAT && (args[3] & 0xffff_ffff == 0 || args[3]
            & 0x8000_0000 != 0);
        if bad_mode || bad_size {
            actions.push(Action::Return(-EINVAL));
        } else if path >= USER_LIMIT {
            actions.push(Action::Return(-EFAULT));
        } else {
            proof {
                let x = args[3];
                assert(x & 0x8000_0000u64 == 0 ==> x & 0xffff_ffffu64 <= 0x7fff_ffffu64)
                    by (bit_vector);
            }
            let asked = if USER_LIMIT - path < PATH_MAX as u64 {
                USER_LIMIT - path
            } else {
                PATH_MAX as u64
            };
            state.pending = Pending::PathFor { call, asked };
            actions.push(Action::CopyFromUser { address: path, len: asked, to: Sink::Kernel });
        }
    } else if number == SYS_NEWFSTATAT {
        let path = args[1];
        if path >= USER_LIMIT {
            actions.push(Action::Return(-EFAULT));
        } else {
            let asked = if USER_LIMIT - path < PATH_MAX as u64 {
                USER_LIMIT - path
            } else {
                PATH_MAX as u64
            };
            state.pending = Pending::StatPath {
                dirfd: args[0] & 0xffff_ffff,
                flags: args[3] & 0xffff_ffff,
                buf: args[2],
                asked,
            };
            actions.push(Action::CopyFromUser { address: path, len: asked, to: Sink::Kernel });
        }
    } else if number == SYS_FSTAT {
        let fd = args[0] & 0xffff_ffff;
        match state.files.get(fd) {
            Some(f) => {
                proof {
                    assert(state.files.file(
                        state.files.fd(fd as int).unwrap().file as int,
                    ) is Some);
                }
                state.pending = Pending::StatOut;
                let bytes = match f.pipe {
                    Some(p) => {
                        proof {
                            assert(p < MAX_PIPES);
                        }
                        meta::pipe_stat(p, state.pipes[p].uid, state.pipes[p].gid)
                    },
                    None => meta::stat(&state.fs, f.ino),
                };
                actions.push(Action::CopyToUser { address: args[1], bytes });
            },
            None => actions.push(Action::Return(-EBADF)),
        }
    } else if number == SYS_GETDENTS64 {
        let fd = args[0] & 0xffff_ffff;
        match state.files.get(fd) {
            Some(f) => {
                proof {
                    assert(state.files.file(
                        state.files.fd(fd as int).unwrap().file as int,
                    ) is Some);
                    state.fs.lemma_children(f.ino as int);
                }
                if f.pipe.is_some()
                    || !matches!(state.fs.get(f.ino).kind, super::fs::Kind::Directory) {
                    actions.push(Action::Return(-ENOTDIR));
                } else {
                    let (bytes, next) = meta::getdents(
                        &state.fs,
                        f.ino,
                        f.offset,
                        args[2] & 0xffff_ffff,
                    );
                    if bytes.len() == 0 {
                        let size = state.fs.list(f.ino).len() as u64 + 2;
                        actions.push(
                            Action::Return(
                                if f.offset < size {
                                    -EINVAL
                                } else {
                                    0
                                },
                            ),
                        );
                    } else {
                        let total = bytes.len() as u64;
                        state.pending = Pending::Dents { fd: fd as usize, pos: next, total };
                        actions.push(Action::CopyToUser { address: args[1], bytes });
                    }
                }
            },
            None => actions.push(Action::Return(-EBADF)),
        }
    } else if number == SYS_CLOSE || number == SYS_DUP || number == SYS_DUP3 || number == SYS_FCNTL
        || number == SYS_LSEEK {
        let fd = args[0] & 0xffff_ffff;
        let ghost files = state.files;
        let r = if number == SYS_CLOSE {
            file::close(&state.fs, &mut state.files, fd)
        } else if number == SYS_DUP {
            file::dup(&state.fs, &mut state.files, fd)
        } else if number == SYS_DUP3 {
            file::dup3(
                &state.fs,
                &mut state.files,
                fd,
                args[1] & 0xffff_ffff,
                args[2] & 0xffff_ffff,
            )
        } else if number == SYS_FCNTL {
            file::fcntl(&state.fs, &mut state.files, fd, args[1] & 0xffff_ffff, args[2])
        } else {
            file::lseek(&state.fs, &mut state.files, fd, args[1] as i64, args[2] & 0xffff_ffff)
        };
        proof {
            lemma_table_files(
                state.pid,
                state.ppid,
                state.procs@,
                state.zombies@,
                state.next_pid,
                state.frames,
                state.memory,
                files,
                state.fs,
                state.kernel@,
                state.files,
            );
        }
        actions.push(Action::Return(r));
    } else {
        actions.push(Action::Unimplemented(number));
        actions.push(Action::Return(-ENOSYS));
        assert(actions@ =~= seq![Action::Unimplemented(number), Action::Return((-ENOSYS) as i64)]);
    }
    proof {
        assert(actions@ =~= actions@);
    }
    actions
}

/// `clock_gettime`, `gettimeofday`, `nanosleep`, `clock_nanosleep`, and
/// `ppoll`, as [`clock_spec`] says.
fn clock_syscall(state: &mut KernelState, number: u64, args: [u64; 6]) -> (actions: Vec<Action>)
    requires
        old(state).wf(),
        number == SYS_CLOCK_GETTIME || number == SYS_GETTIMEOFDAY || number == SYS_NANOSLEEP
            || number == SYS_CLOCK_NANOSLEEP || number == SYS_PPOLL,
    ensures
        final(state).wf(),
        same_tree(*old(state), *final(state)),
        final(state).tty() == old(state).tty(),
        final(state).files() == old(state).files(),
        clock_spec(*old(state), *final(state), number, args, actions@),
{
    reveal(clock_spec);
    let mut actions = Vec::new();
    if number == SYS_CLOCK_GETTIME {
        match clock_kind_of(args[0] & 0xffff_ffff) {
            None => actions.push(Action::Return(-EINVAL)),
            Some(wall) => {
                state.pending = Pending::ClockRead { wall, buf: args[1] };
                actions.push(Action::ReadClock);
            },
        }
    } else if number == SYS_GETTIMEOFDAY {
        let (tv, tz) = (args[0], args[1]);
        if tv != 0 {
            state.pending = Pending::TodRead { tv, tz };
            actions.push(Action::ReadClock);
        } else if tz != 0 {
            state.pending = Pending::Fill { size: 8 };
            actions.push(Action::CopyToUser { address: tz, bytes: zeros(8) });
        } else {
            actions.push(Action::Return(0));
        }
    } else if number == SYS_PPOLL {
        let (fds, nfds, tsp) = (args[0], args[1] & 0xffff_ffff, args[2]);
        // shortcut: the signal mask is checked for its size, then neither
        // copied nor applied; apply it while the call waits when a program
        // relies on it.
        let bad = (args[3] != 0 && args[4] != 8) || nfds > MAX_FDS as u64;
        if tsp != 0 {
            if tsp > USER_LIMIT - 16 {
                actions.push(Action::Return(-EFAULT));
            } else {
                state.pending = Pending::PollTimeout { fds, nfds, bad };
                actions.push(Action::CopyFromUser { address: tsp, len: 16, to: Sink::Kernel });
            }
        } else if bad {
            actions.push(Action::Return(-EINVAL));
        } else {
            return poll_fds(state, fds, nfds, None);
        }
    } else if number == SYS_NANOSLEEP || number == SYS_CLOCK_NANOSLEEP {
        let (clock, flags, req) = if number == SYS_NANOSLEEP {
            (1u64, 0u64, args[0])
        } else {
            (args[0] & 0xffff_ffff, args[1] & 0xffff_ffff, args[2])
        };
        let kind = clock_kind_of(clock);
        if kind.is_none() || clock == 2 || clock == 3 || clock == 4 || clock == 5 || clock == 6 {
            actions.push(Action::Return(-EINVAL));
        } else if req >= USER_LIMIT {
            actions.push(Action::Return(-EFAULT));
        } else {
            let wall = matches!(kind, Some(true));
            state.pending = Pending::SleepRequest { wall, abs: flags & TIMER_ABSTIME != 0 };
            actions.push(Action::CopyFromUser { address: req, len: 16, to: Sink::Kernel });
        }
    }
    actions
}

/// [`discards`], computed.
fn discards_of(blocked: u64, actions: &SigActions, init: bool, sig: u64) -> (r: bool)
    requires
        1 <= sig <= NSIG,
    ensures
        r == discards(blocked, actions@, init, sig),
{
    let h = actions[(sig - 1) as usize].handler;
    if blocked & (1u64 << (sig - 1)) != 0 {
        false
    } else if init && (sig == SIGKILL || sig == SIGSTOP || h == SIG_DFL.handler) {
        true
    } else {
        h == SIG_IGN || (h == SIG_DFL.handler && (sig == SIGCHLD || sig == SIGCONT || sig == SIGURG
            || sig == SIGWINCH))
    }
}

/// [`sent`], computed.
fn sent_of(signals: u64, drop: bool, sig: u64) -> (r: u64)
    requires
        sig <= NSIG,
    ensures
        r == sent(signals, drop, sig),
{
    let s = if sig == SIGCONT {
        signals & !STOP_SIGNALS
    } else if sig == SIGSTOP || sig == SIGTSTP || sig == SIGTTIN || sig == SIGTTOU {
        signals & !(1u64 << (SIGCONT - 1))
    } else {
        signals
    };
    if sig == 0 || drop {
        s
    } else {
        s | (1u64 << (sig - 1))
    }
}

/// [`halts`], computed.
fn halts_of(signals: u64, blocked: u64, actions: &SigActions, sig: u64) -> (r: bool)
    requires
        1 <= sig <= NSIG,
    ensures
        r == halts(signals, blocked, actions@, sig),
{
    signals & !blocked & (1u64 << (sig - 1)) != 0 && actions[(sig - 1) as usize].handler
        == SIG_DFL.handler
}

/// [`stop_of`], computed.
fn stop_of_exec(signals: u64, blocked: u64, actions: &SigActions, init: bool) -> (r: Option<u64>)
    ensures
        r == stop_of(signals, blocked, actions@, init),
        r matches Some(s) ==> 1 <= s <= NSIG,
{
    if init {
        None
    } else if halts_of(signals, blocked, actions, SIGSTOP) {
        Some(SIGSTOP)
    } else if halts_of(signals, blocked, actions, SIGTSTP) {
        Some(SIGTSTP)
    } else if halts_of(signals, blocked, actions, SIGTTIN) {
        Some(SIGTTIN)
    } else if halts_of(signals, blocked, actions, SIGTTOU) {
        Some(SIGTTOU)
    } else {
        None
    }
}

/// [`unstopped`], computed.
fn unstopped_of(signals: u64, blocked: u64, actions: &SigActions, orphan: bool) -> (r: u64)
    ensures
        r == unstopped(signals, blocked, actions@, orphan),
{
    if !orphan {
        return signals;
    }
    let a = if halts_of(signals, blocked, actions, SIGTSTP) {
        1u64 << (SIGTSTP - 1)
    } else {
        0
    };
    let b = if halts_of(signals, blocked, actions, SIGTTIN) {
        1u64 << (SIGTTIN - 1)
    } else {
        0
    };
    let c = if halts_of(signals, blocked, actions, SIGTTOU) {
        1u64 << (SIGTTOU - 1)
    } else {
        0
    };
    signals & !(a | b | c)
}

/// Delivery only takes pending signals away.
proof fn lemma_delivery_subset(
    signals: u64,
    blocked: u64,
    actions: Seq<SigAction>,
    init: bool,
    from: u64,
)
    ensures
        delivery(signals, blocked, actions, init, from).0 & !signals == 0,
    decreases 65 - from as int,
{
    if from == 0 || from > NSIG {
        assert(signals & !signals == 0) by (bit_vector);
    } else if signals & !blocked & sig_bit(from) == 0 {
        lemma_delivery_subset(signals, blocked, actions, init, (from + 1) as u64);
    } else {
        let h = actions[from - 1].handler;
        let b = sig_bit(from);
        let s2 = signals & !b;
        if h == SIG_IGN || (h == SIG_DFL.handler && (ignored_by_default(from) || init)) {
            lemma_delivery_subset(s2, blocked, actions, init, (from + 1) as u64);
            let r = delivery(s2, blocked, actions, init, (from + 1) as u64).0;
            assert(r & !(signals & !b) == 0 ==> r & !signals == 0) by (bit_vector);
        } else if h == SIG_DFL.handler && !stops(from) {
            assert((signals & !b) & !signals == 0) by (bit_vector);
        } else {
            lemma_delivery_subset(signals, blocked, actions, init, (from + 1) as u64);
        }
    }
}

/// Some of settled signals, with the same mask, are settled.
proof fn lemma_settled_subset(
    sub: u64,
    signals: u64,
    blocked: u64,
    actions: Seq<SigAction>,
    init: bool,
)
    requires
        settled(signals, blocked, actions, init),
        sub & !signals == 0,
    ensures
        settled(sub, blocked, actions, init),
{
    assert forall|g: u64|
        1 <= g <= NSIG && #[trigger] (sub & !blocked & sig_bit(g)) != 0 implies catches(
        actions[g - 1].handler,
    ) || (actions[g - 1].handler == SIG_DFL.handler && stops(g) && !init) by {
        let b = sig_bit(g);
        assert((sub & !signals == 0 && (sub & !blocked & b) != 0) ==> (signals & !blocked & b) != 0)
            by (bit_vector);
    }
}

/// [`unstopped`] only takes pending signals away.
proof fn lemma_unstopped_subset(signals: u64, blocked: u64, actions: Seq<SigAction>, orphan: bool)
    ensures
        unstopped(signals, blocked, actions, orphan) & !signals == 0,
{
    if orphan {
        let m = halt_bit(signals, blocked, actions, SIGTSTP) | halt_bit(
            signals,
            blocked,
            actions,
            SIGTTIN,
        ) | halt_bit(signals, blocked, actions, SIGTTOU);
        assert((signals & !m) & !signals == 0) by (bit_vector);
    } else {
        assert(signals & !signals == 0) by (bit_vector);
    }
}

/// Discarding pending signals keeps the signals settled.
proof fn lemma_settled_mask(signals: u64, blocked: u64, actions: Seq<SigAction>, init: bool, m: u64)
    requires
        settled(signals, blocked, actions, init),
    ensures
        settled(signals & !m, blocked, actions, init),
{
    assert forall|g: u64|
        1 <= g <= NSIG && #[trigger] ((signals & !m) & !blocked & sig_bit(g)) != 0 implies catches(
        actions[g - 1].handler,
    ) || (actions[g - 1].handler == SIG_DFL.handler && stops(g) && !init) by {
        let y = (g - 1) as u64;
        assert(sig_bit(g) == 1u64 << y);
        assert(((signals & !m) & !blocked & (1u64 << y)) != 0 ==> (signals & !blocked & (1u64 << y))
            != 0) by (bit_vector);
    }
}

/// [`unstopped`] keeps the signals settled.
proof fn lemma_settled_unstopped(
    signals: u64,
    blocked: u64,
    actions: Seq<SigAction>,
    init: bool,
    orphan: bool,
)
    requires
        settled(signals, blocked, actions, init),
    ensures
        settled(unstopped(signals, blocked, actions, orphan), blocked, actions, init),
{
    if orphan {
        lemma_settled_mask(
            signals,
            blocked,
            actions,
            init,
            halt_bit(signals, blocked, actions, SIGTSTP) | halt_bit(
                signals,
                blocked,
                actions,
                SIGTTIN,
            ) | halt_bit(signals, blocked, actions, SIGTTOU),
        );
    }
}

/// Clearing a pending signal keeps the signals settled.
proof fn lemma_settled_clear(
    signals: u64,
    blocked: u64,
    actions: Seq<SigAction>,
    init: bool,
    f: u64,
)
    requires
        settled(signals, blocked, actions, init),
        1 <= f <= NSIG,
    ensures
        settled(signals & !sig_bit(f), blocked, actions, init),
{
    assert forall|g: u64|
        1 <= g <= NSIG && #[trigger] ((signals & !sig_bit(f)) & !blocked & sig_bit(g))
            != 0 implies catches(actions[g - 1].handler) || (actions[g - 1].handler
        == SIG_DFL.handler && stops(g) && !init) by {
        lemma_bit_clear(signals, blocked, f, g);
    }
}

/// [`may_signal`], computed.
fn may_signal_of(state: &KernelState, uid: u32, euid: u32) -> (r: bool)
    ensures
        r == may_signal(*state, uid, euid),
{
    state.euid == 0 || state.euid == uid || state.euid == euid || state.uid == uid || state.uid
        == euid
}

/// [`kill_selects`], computed.
fn kill_selects_of(state: &KernelState, target: i32, pid: u32, pgid: u32) -> (r: bool)
    ensures
        r == kill_selects(*state, target, pid, pgid),
{
    if target > 0 {
        pid as i64 == target as i64
    } else if target == 0 {
        pgid == state.job.pgid
    } else if target == -1 {
        pid > 1 && pid != state.pid
    } else {
        pgid as i64 == -(target as i64)
    }
}

/// `kill`, `tkill`, and `tgkill`, as [`signal_spec`] says.
fn signal_syscall(state: &mut KernelState, number: u64, args: [u64; 6]) -> (actions: Vec<Action>)
    requires
        old(state).wf(),
        number == SYS_KILL || number == SYS_TKILL || number == SYS_TGKILL || number
            == SYS_RT_SIGRETURN || number == SYS_RT_SIGSUSPEND,
    ensures
        final(state).wf(),
        same_fs(*old(state), *final(state)),
        final(state).tty() == old(state).tty(),
        (number == SYS_RT_SIGRETURN || number == SYS_RT_SIGSUSPEND) ==> final(state).cwd() == old(
            state,
        ).cwd() && final(state).files() == old(state).files(),
        signal_spec(*old(state), *final(state), number, args, actions@),
{
    reveal(signal_spec);
    let mut actions = Vec::new();
    if number == SYS_RT_SIGRETURN {
        state.pending = Pending::SigReturn;
        actions.push(Action::SigReturn);
        return actions;
    }
    if number == SYS_RT_SIGSUSPEND {
        if args[1] != 8 {
            actions.push(Action::Return(-EINVAL));
        } else {
            state.pending = Pending::SuspendMask;
            actions.push(Action::CopyFromUser { address: args[0], len: 8, to: Sink::Kernel });
        }
        return actions;
    }
    if number == SYS_KILL {
        return kill(state, args[0] as i32, args[1] & 0xffff_ffff);
    } else if number == SYS_TKILL {
        if args[0] as i32 <= 0 {
            actions.push(Action::Return(-EINVAL));
            return actions;
        }
        return kill(state, args[0] as i32, args[1] & 0xffff_ffff);
    } else {
        if args[0] as i32 <= 0 || args[1] as i32 <= 0 {
            actions.push(Action::Return(-EINVAL));
        } else if args[0] as i32 != args[1] as i32 {
            actions.push(Action::Return(-ESRCH));
        } else {
            return kill(state, args[1] as i32, args[2] & 0xffff_ffff);
        }
    }
    actions
}

/// [`who_selects`], computed.
fn who_selects_of(state: &KernelState, who: Who, pid: u32, pgid: u32) -> (r: bool)
    ensures
        r == who_selects(*state, who, pid, pgid),
{
    match who {
        Who::Kill(target) => kill_selects_of(state, target, pid, pgid),
        Who::Group(g) => pgid == g,
    }
}

/// [`who_allows`], computed.
fn who_allows_of(state: &KernelState, who: Who, uid: u32, euid: u32) -> (r: bool)
    ensures
        r == who_allows(*state, who, uid, euid),
{
    match who {
        Who::Kill(_) => may_signal_of(state, uid, euid),
        Who::Group(_) => true,
    }
}

/// Sends `sig` from the running process of `a`, as it was, to each process
/// not running `who` selects and allows, as [`kill_from`] says, after those
/// in `ended`: a process it ends ends, its ID appended to `ended`, and an
/// [`Action::Reap`] for it to `actions`.
#[verifier::spinoff_prover]
#[verifier::rlimit(20)]
fn send_to(
    state: &mut KernelState,
    Ghost(a): Ghost<KernelState>,
    who: Who,
    sig: u64,
    ended: &mut Vec<u32>,
    actions: &mut Vec<Action>,
)
    requires
        old(state).wf(),
        sends_ok(old(state).pending()),
        sig <= NSIG,
        old(state).pid() == a.pid() && old(state).job() == a.job() && old(state).ids() == a.ids()
            && old(state).blocked() == a.blocked() && old(state).sigactions() == a.sigactions(),
    ensures
        final(state).wf(),
        same_fs(*old(state), *final(state)),
        final(state).tty() == old(state).tty(),
        but_signals(*old(state), *final(state)),
        final(state).pending() == old(state).pending(),
        final(state).pollfds() == old(state).pollfds(),
        kill_from(
            a,
            who,
            sig,
            old(state).procs(),
            old(state).zombies(),
            old(state).ppid(),
            old(state).ctty(),
            old(state).signals(),
            0,
            old(ended)@,
        ) == (
            final(state).procs(),
            final(state).zombies(),
            final(state).ppid(),
            final(state).ctty(),
            final(state).signals(),
            final(ended)@,
        ),
        final(ended)@.len() >= old(ended)@.len(),
        final(ended)@.take(old(ended)@.len() as int) == old(ended)@,
        final(actions)@ == old(actions)@ + final(ended)@.skip(old(ended)@.len() as int).map_values(
            |pid: u32| Action::Reap(pid),
        ),
{
    let ghost s0 = *old(state);
    let ghost e0 = ended@;
    let ghost a0 = actions@;
    let mut k: usize = 0;
    proof {
        assert(ended@.skip(e0.len() as int) =~= Seq::<u32>::empty());
        assert(a0 + Seq::<u32>::empty().map_values(|pid: u32| Action::Reap(pid)) =~= a0);
    }
    while k < state.procs.len()
        invariant
            state.wf(),
            state.pending() == s0.pending(),
            state.pollfds() == s0.pollfds(),
            sends_ok(state.pending()),
            same_fs(s0, *state),
            state.tty() == s0.tty(),
            but_signals(s0, *state),
            s0.pid() == a.pid() && s0.job() == a.job() && s0.ids() == a.ids() && s0.blocked()
                == a.blocked() && s0.sigactions() == a.sigactions(),
            sig <= NSIG,
            k <= state.procs@.len(),
            ended@.len() >= e0.len() && ended@.take(e0.len() as int) == e0,
            kill_from(
                a,
                who,
                sig,
                s0.procs(),
                s0.zombies(),
                s0.ppid(),
                s0.ctty(),
                s0.signals(),
                0,
                e0,
            ) == kill_from(
                a,
                who,
                sig,
                state.procs(),
                state.zombies(),
                state.ppid(),
                state.ctty(),
                state.signals(),
                k as int,
                ended@,
            ),
            actions@ == a0 + ended@.skip(e0.len() as int).map_values(|pid: u32| Action::Reap(pid)),
        decreases state.procs@.len() - k,
    {
        let p = &state.procs[k];
        if who_selects_of(state, who, p.pid, p.job.pgid) && who_allows_of(
            state,
            who,
            p.uid,
            p.euid,
        ) {
            let init = p.pid == INIT;
            let pid = p.pid;
            let drop = sig != 0 && discards_of(p.blocked, &p.sigactions, init, sig);
            let (hold, pending) = match p.stopped {
                Some(st) => (
                    sig != SIGKILL && sig != SIGCONT,
                    if sig == SIGCONT {
                        p.signals | st.held
                    } else {
                        p.signals
                    },
                ),
                None => (false, p.signals),
            };
            if hold {
                // A stopped process holds it until it continues.
                let ghost before = *state;
                let mut q = state.procs.remove(k);
                let st = q.stopped.unwrap();
                q.stopped = Some(procs::Stop { held: sent_of(st.held, drop, sig), ..st });
                let ghost r = q;
                state.procs.insert(k, q);
                proof {
                    assert(state.procs@ =~= before.procs@.update(k as int, r));
                    lemma_table_reshape(
                        before.pid,
                        before.ppid,
                        before.procs@,
                        before.zombies@,
                        before.next_pid,
                        before.frames,
                        before.memory,
                        before.files,
                        before.fs,
                        before.kernel@,
                        state.procs@,
                    );
                    reveal(signals_ok);
                    lemma_signals_update(
                        before.signals,
                        before.blocked,
                        before.sigactions@,
                        before.pid,
                        before.procs@,
                        k as int,
                        r,
                    );
                }
                k += 1;
                continue;
            }
            let sent = sent_of(pending, drop, sig);
            let (rest, fatal) = delivery_of(sent, p.blocked, &p.sigactions, init);
            match fatal {
                None => {
                    let orphan = orphan_group_of(state, p.job.pgid);
                    let ghost before = *state;
                    let mut q = state.procs.remove(k);
                    let ppid = q.ppid;
                    let rest0 = rest;
                    let rest = unstopped_of(rest0, q.blocked, &q.sigactions, orphan);
                    q.signals = rest;
                    let mut tell = false;
                    if sig == SIGCONT {
                        tell = q.stopped.is_some();
                        q.continued = q.continued || q.stopped.is_some();
                        q.stopped = None;
                    } else if q.stopped.is_none() {
                        if let Some(s) = stop_of_exec(rest, q.blocked, &q.sigactions, init) {
                            q.signals = rest & !(1u64 << (s - 1));
                            q.stopped = Some(procs::Stop { sig: s, waited: false, held: 0 });
                            q.continued = false;
                            tell = true;
                        }
                    }
                    let ghost r = q;
                    state.procs.insert(k, q);
                    proof {
                        assert(state.procs@ =~= before.procs@.update(k as int, r));
                        lemma_table_reshape(
                            before.pid,
                            before.ppid,
                            before.procs@,
                            before.zombies@,
                            before.next_pid,
                            before.frames,
                            before.memory,
                            before.files,
                            before.fs,
                            before.kernel@,
                            state.procs@,
                        );
                        lemma_delivery_settles(sent, r.blocked, r.sigactions@, init, 1);
                        lemma_settled_unstopped(rest0, r.blocked, r.sigactions@, init, orphan);
                        if r.signals != rest {
                            lemma_settled_clear(
                                rest,
                                r.blocked,
                                r.sigactions@,
                                init,
                                r.stopped.unwrap().sig,
                            );
                        }
                        lemma_signals_update(
                            before.signals,
                            before.blocked,
                            before.sigactions@,
                            before.pid,
                            before.procs@,
                            k as int,
                            r,
                        );
                        assert((r, tell) == stop_cont(before.procs@[k as int], sig, rest0, orphan));
                    }
                    if tell {
                        notify_parent(state, ppid, true);
                    }
                    k += 1;
                },
                Some(s) => {
                    let ghost before_ended = ended@;
                    reap(state, k, s as u16);
                    ended.push(pid);
                    actions.push(Action::Reap(pid));
                    proof {
                        assert(ended@.take(e0.len() as int) =~= e0);
                        assert(ended@.skip(e0.len() as int) =~= before_ended.skip(
                            e0.len() as int,
                        ).push(pid));
                        assert(actions@ =~= a0 + ended@.skip(e0.len() as int).map_values(
                            |pid: u32| Action::Reap(pid),
                        ));
                    }
                },
            }
        } else {
            k += 1;
        }
    }
    proof {
        assert(kill_from(
            a,
            who,
            sig,
            state.procs(),
            state.zombies(),
            state.ppid(),
            state.ctty(),
            state.signals(),
            k as int,
            ended@,
        ) == (state.procs(), state.zombies(), state.ppid(), state.ctty(), state.signals(), ended@));
    }
}

/// Stops the running process by signal `s`, as [`stop_spec`] says.
#[verifier::spinoff_prover]
fn stop_running(state: &mut KernelState, s: u64) -> (actions: Vec<Action>)
    requires
        old(state).wf(),
        old(state).pid() != INIT,
        1 <= s <= NSIG,
    ensures
        final(state).wf(),
        same_fs(*old(state), *final(state)),
        final(state).tty() == old(state).tty(),
        stop_spec(*old(state), *final(state), s, actions@),
{
    reveal(stop_spec);
    reveal(procs::caught);
    let ghost a = *state;
    proof {
        reveal(parents_ok);
        reveal(signals_ok);
        lemma_settled_clear(a.signals, a.blocked, a.sigactions@, a.pid == INIT, s);
        lemma_signals_running(
            a.signals,
            a.blocked,
            a.sigactions@,
            a.pid,
            a.procs@,
            a.signals & !sig_bit(s),
            a.blocked,
            a.sigactions@,
        );
    }
    state.signals &= !(1u64 << (s - 1));
    let ppid = state.ppid;
    notify_parent(state, ppid, true);
    let ghost n = *state;
    let k = match procs::pick(state.procs.as_slice(), state.zombies.as_slice()) {
        Some(k) => k,
        None => {
            let mut actions = Vec::new();
            actions.push(Action::Halt);
            proof {
                assert(actions@ =~= seq![Action::Halt]);
            }
            return actions;
        },
    };
    let pid = state.procs[k].pid;
    let (_, wait) = switch_to(state, k, None);
    let ghost m = *state;
    let j = state.procs.len() - 1;
    let mut o = state.procs.remove(j);
    o.stopped = Some(procs::Stop { sig: s, waited: false, held: 0 });
    o.continued = false;
    let ghost r = o;
    state.procs.push(o);
    proof {
        assert(state.procs@ =~= m.procs@.update(j as int, r));
        lemma_table_reshape(
            m.pid,
            m.ppid,
            m.procs@,
            m.zombies@,
            m.next_pid,
            m.frames,
            m.memory,
            m.files,
            m.fs,
            m.kernel@,
            state.procs@,
        );
        reveal(signals_ok);
        lemma_signals_update(m.signals, m.blocked, m.sigactions@, m.pid, m.procs@, j as int, r);
    }
    let mut actions = Vec::new();
    actions.push(Action::Switch { pid, save: true });
    let mut rest = resume(state, wait);
    let ghost t = rest@;
    actions.append(&mut rest);
    proof {
        let np = notify(a.procs(), a.ppid(), true);
        assert(n.procs() == np && n.zombies() == a.zombies());
        assert(actions@.drop_first() =~= t);
        assert(procs::picked(np, a.zombies(), k as int));
        assert(state.procs().drop_last() =~= np.remove(k as int));
        assert(stopped_to(a, *state, np, k as int, s));
    }
    actions
}

/// Sends `sig` to the running process's group, it too, and has its call
/// run again, as [`bg_spec`] says.
fn bg_signal(state: &mut KernelState, sig: u64) -> (actions: Vec<Action>)
    requires
        old(state).wf(),
        1 <= sig <= NSIG,
    ensures
        final(state).wf(),
        same_fs(*old(state), *final(state)),
        final(state).tty() == old(state).tty(),
        bg_spec(*old(state), *final(state), sig, actions@),
{
    reveal(bg_spec);
    let ghost a = *state;
    // A syscall has no copy pending.
    state.pending = Pending::Nothing;
    let mut ended: Vec<u32> = Vec::new();
    let mut actions = Vec::new();
    let g = state.job.pgid;
    proof {
        assert(but_signals(a, *state));
    }
    send_to(state, Ghost(a), Who::Group(g), sig, &mut ended, &mut actions);
    proof {
        assert(ended@.skip(0) =~= ended@);
        assert(Seq::<Action>::empty() + ended@.map_values(|pid: u32| Action::Reap(pid))
            =~= ended@.map_values(|pid: u32| Action::Reap(pid)));
    }
    let init = state.pid == INIT;
    let drop = discards_of(state.blocked, &state.sigactions, init, sig);
    let mine = sent_of(state.signals, drop, sig);
    let (rest, fatal) = delivery_of(mine, state.blocked, &state.sigactions, init);
    let ghost m = *state;
    let ghost head = actions@;
    if let Some(s) = fatal {
        proof {
            assert(but_signals(a, m));
        }
        let mut tail = exit_process(state, s as u16);
        let ghost t = tail@;
        actions.append(&mut tail);
        proof {
            assert(actions@.take(head.len() as int) =~= head);
            assert(actions@.skip(head.len() as int) =~= t);
        }
        return actions;
    }
    let orphan = orphan_group_of(state, state.job.pgid);
    let rest0 = rest;
    let rest = unstopped_of(rest0, state.blocked, &state.sigactions, orphan);
    state.signals = rest;
    proof {
        lemma_delivery_settles(mine, m.blocked, m.sigactions@, init, 1);
        lemma_settled_unstopped(rest0, m.blocked, m.sigactions@, init, orphan);
        lemma_signals_running(
            m.signals,
            m.blocked,
            m.sigactions@,
            m.pid,
            m.procs@,
            rest,
            m.blocked,
            m.sigactions@,
        );
    }
    if let Some(s) = stop_of_exec(rest, state.blocked, &state.sigactions, init) {
        actions.push(Action::Restart);
        let ghost e = *state;
        let ghost h = actions@;
        let mut tail = stop_running(state, s);
        let ghost t = tail@;
        actions.append(&mut tail);
        proof {
            assert(actions@.take(head.len() as int) =~= head);
            assert(actions@.skip(h.len() as int) =~= t);
            assert(but_signals(a, e));
        }
        return actions;
    }
    let r = match next_caught_of(rest, state.blocked, &state.sigactions) {
        Some(c) => if state.sigactions[(c - 1) as usize].flags & SA_RESTART != 0 {
            Action::Restart
        } else {
            Action::Return(-EINTR)
        },
        None => Action::Restart,
    };
    actions.push(r);
    proof {
        assert(actions@.take(head.len() as int) =~= head);
        assert(actions@.skip(head.len() as int) =~= seq![r]);
    }
    actions
}

/// [`background`], computed.
fn background_of(state: &KernelState) -> (r: bool)
    ensures
        r == background(*state),
{
    match state.ctty {
        Some(c) => c.sid == state.job.sid && c.pgrp != state.job.pgid,
        None => false,
    }
}

/// [`anchored`], computed, for the processes of `state`.
fn anchored_of(state: &KernelState, ppid: u32, sid: u32, g: u32) -> (r: bool)
    requires
        state.wf(),
    ensures
        r == anchored(state.pid(), state.job(), state.procs(), ppid, sid, g),
{
    proof {
        reveal(ids_ok);
    }
    if ppid == INIT {
        return false;
    }
    if ppid == state.pid {
        proof {
            assert forall|k: int| 0 <= k < state.procs@.len() implies #[trigger] state.procs@[k].pid
                != ppid by {}
        }
        return state.job.pgid != g && state.job.sid == sid;
    }
    match procs::index_of(&state.procs, ppid) {
        Some(k) => {
            let p = &state.procs[k];
            proof {
                assert forall|j: int|
                    0 <= j < state.procs@.len() && #[trigger] state.procs@[j].pid == ppid implies j
                    == k by {
                    if j != k {
                        assert(state.procs@[j].pid != state.procs@[k as int].pid);
                    }
                }
            }
            p.job.pgid != g && p.job.sid == sid
        },
        None => false,
    }
}

/// [`orphan_group`], computed, for the processes of `state`.
fn orphan_group_of(state: &KernelState, g: u32) -> (r: bool)
    requires
        state.wf(),
    ensures
        r == orphan_group(state.pid(), state.ppid(), state.job(), state.procs(), g),
{
    if state.job.pgid == g && anchored_of(state, state.ppid, state.job.sid, g) {
        return false;
    }
    let mut k: usize = 0;
    while k < state.procs.len()
        invariant
            state.wf(),
            k <= state.procs@.len(),
            forall|j: int|
                0 <= j < k && #[trigger] state.procs@[j].job.pgid == g ==> !anchored(
                    state.pid(),
                    state.job(),
                    state.procs(),
                    state.procs@[j].ppid,
                    state.procs@[j].job.sid,
                    g,
                ),
        decreases state.procs@.len() - k,
    {
        let p = &state.procs[k];
        if p.job.pgid == g && anchored_of(state, p.ppid, p.job.sid, g) {
            return false;
        }
        k += 1;
    }
    true
}

/// [`ttou`], computed.
fn ttou_of(state: &KernelState) -> (r: bool)
    ensures
        r == ttou(*state),
{
    background_of(state) && !ignores_of(state, SIGTTOU)
}

/// [`ttou_write`], computed, for an open descriptor `fd`.
fn ttou_write_of(state: &KernelState, fd: u64) -> (r: bool)
    requires
        state.wf(),
        file::is_open(state.files(), fd),
    ensures
        r == ttou_write(*state, fd),
{
    let f = state.files.get(fd).unwrap();
    proof {
        assert(state.files.file(state.files.fd(fd as int).unwrap().file as int) is Some);
    }
    is_console(&state.fs, f.ino) && state.tty.get_termios().lflag & tty::TOSTOP != 0 && ttou_of(
        state,
    )
}

/// [`ignores`], computed.
fn ignores_of(state: &KernelState, sig: u64) -> (r: bool)
    requires
        1 <= sig <= NSIG,
    ensures
        r == ignores(*state, sig),
{
    state.blocked & (1u64 << (sig - 1)) != 0 || state.sigactions[(sig - 1) as usize].handler
        == SIG_IGN
}

/// `kill(target, sig)`, as [`kill_spec`] says.
fn kill(state: &mut KernelState, target: i32, sig: u64) -> (actions: Vec<Action>)
    requires
        old(state).wf(),
    ensures
        final(state).wf(),
        same_fs(*old(state), *final(state)),
        final(state).tty() == old(state).tty(),
        kill_spec(*old(state), *final(state), target, sig, actions@),
{
    let ghost a = *old(state);
    let mut actions = Vec::new();
    if target == i32::MIN {
        actions.push(Action::Return(-ESRCH));
        return actions;
    }
    // Which processes it selects, and which of those it may signal.

    let me = kill_selects_of(state, target, state.pid, state.job.pgid);
    let mut some = me;
    let mut ok = me && may_signal_of(state, state.uid, state.euid);
    let mut k = 0;
    while k < state.procs.len()
        invariant
            *state == a,
            k <= a.procs().len(),
            some == (me || exists|j: int|
                0 <= j < k && #[trigger] kill_selects(
                    a,
                    target,
                    a.procs()[j].pid,
                    a.procs()[j].job.pgid,
                )),
            ok == ((me && may_signal(a, a.ids().0, a.ids().1)) || exists|j: int|
                0 <= j < k && #[trigger] kill_selects(
                    a,
                    target,
                    a.procs()[j].pid,
                    a.procs()[j].job.pgid,
                ) && may_signal(a, a.procs()[j].uid, a.procs()[j].euid)),
        decreases a.procs().len() - k,
    {
        let p = &state.procs[k];
        if kill_selects_of(state, target, p.pid, p.job.pgid) {
            some = true;
            if may_signal_of(state, p.uid, p.euid) {
                ok = true;
            }
        }
        k += 1;
    }
    if !some {
        actions.push(Action::Return(-ESRCH));
        return actions;
    }
    if sig > NSIG {
        actions.push(Action::Return(-EINVAL));
        return actions;
    }
    if target != -1 && !ok {
        actions.push(Action::Return(-EPERM));
        return actions;
    }
    // A syscall has no copy pending.

    state.pending = Pending::Nothing;
    proof {
        assert(but_signals(a, *state));
    }
    let mut ended: Vec<u32> = Vec::new();
    send_to(state, Ghost(a), Who::Kill(target), sig, &mut ended, &mut actions);
    proof {
        assert(ended@.skip(0) =~= ended@);
        assert(Seq::<Action>::empty() + ended@.map_values(|pid: u32| Action::Reap(pid))
            =~= ended@.map_values(|pid: u32| Action::Reap(pid)));
    }
    let mine = if me {
        let drop = sig != 0 && discards_of(
            state.blocked,
            &state.sigactions,
            state.pid == INIT,
            sig,
        );
        sent_of(state.signals, drop, sig)
    } else {
        state.signals
    };
    let (rest, fatal) = delivery_of(mine, state.blocked, &state.sigactions, state.pid == INIT);
    let ghost m = *state;
    if let Some(s) = fatal {
        proof {
            assert(but_signals(a, m));
        }
        let mut rest_actions = exit_process(state, s as u16);
        let ghost r = rest_actions@;
        let ghost head = actions@;
        actions.append(&mut rest_actions);
        proof {
            assert(actions@.take(head.len() as int) =~= head);
            assert(actions@.skip(head.len() as int) =~= r);
        }
        return actions;
    }
    let orphan = orphan_group_of(state, state.job.pgid);
    let rest0 = rest;
    let rest = unstopped_of(rest0, state.blocked, &state.sigactions, orphan);
    state.signals = rest;
    proof {
        lemma_delivery_settles(mine, m.blocked, m.sigactions@, m.pid == INIT, 1);
        lemma_settled_unstopped(rest0, m.blocked, m.sigactions@, m.pid == INIT, orphan);
        lemma_signals_running(
            m.signals,
            m.blocked,
            m.sigactions@,
            m.pid,
            m.procs@,
            rest,
            m.blocked,
            m.sigactions@,
        );
    }
    let ghost head = actions@;
    actions.push(Action::Return(0));
    proof {
        assert(actions@.take(head.len() as int) =~= head);
    }
    if let Some(s) = stop_of_exec(rest, state.blocked, &state.sigactions, state.pid == INIT) {
        let ghost e = *state;
        let mut tail = stop_running(state, s);
        let ghost t = tail@;
        let ghost h = actions@;
        actions.append(&mut tail);
        proof {
            assert(actions@.take(head.len() as int) =~= head);
            assert(actions@.skip(h.len() as int) =~= t);
            assert(but_signals(a, e));
        }
        return actions;
    }
    actions
}

/// [`delivery`] from signal 1, computed; a signal that ends the process is
/// never init's.
fn delivery_of(signals: u64, blocked: u64, actions: &SigActions, init: bool) -> (r: (
    u64,
    Option<u64>,
))
    ensures
        r == delivery(signals, blocked, actions@, init, 1),
        r.1 matches Some(s) ==> !init && 1 <= s <= NSIG,
{
    let mut rest = signals;
    let mut sig: u64 = 1;
    while sig <= NSIG
        invariant
            1 <= sig <= NSIG + 1,
            delivery(signals, blocked, actions@, init, 1) == delivery(
                rest,
                blocked,
                actions@,
                init,
                sig,
            ),
        decreases NSIG + 1 - sig,
    {
        let bit = 1u64 << (sig - 1);
        if rest & !blocked & bit != 0 {
            let h = actions[(sig - 1) as usize].handler;
            if h == SIG_IGN || (h == SIG_DFL.handler && (sig == SIGCHLD || sig == SIGCONT || sig
                == SIGURG || sig == SIGWINCH || init)) {
                rest &= !bit;
            } else if h == SIG_DFL.handler && !(sig == SIGSTOP || sig == SIGTSTP || sig == SIGTTIN
                || sig == SIGTTOU) {
                return (rest & !bit, Some(sig));
            }
        }
        sig += 1;
    }
    (rest, None)
}

/// `setpgid`, `setsid`, `getpgid`, and `getsid`, as [`job_spec`] says.
fn job_syscall(state: &mut KernelState, number: u64, args: [u64; 6]) -> (actions: Vec<Action>)
    requires
        old(state).wf(),
        number == SYS_SETPGID || number == SYS_SETSID || number == SYS_GETPGID || number
            == SYS_GETSID,
    ensures
        final(state).wf(),
        same_tree(*old(state), *final(state)),
        final(state).tty() == old(state).tty(),
        final(state).files() == old(state).files(),
        job_spec(*old(state), *final(state), number, args, actions@),
{
    reveal(job_spec);
    let mut actions = Vec::new();
    if number == SYS_SETPGID {
        return setpgid(state, args);
    } else if number == SYS_SETSID {
        let me = state.pid;
        if state.job.sid == me || state.job.pgid == me || procs::has_group(&state.procs, me, None) {
            actions.push(Action::Return(-EPERM));
        } else {
            state.job = Job { pgid: me, sid: me, ..state.job };
            actions.push(Action::Return(me as i64));
        }
    } else if number == SYS_GETPGID || number == SYS_GETSID {
        let pid = (args[0] & 0xffff_ffff) as u32;
        let job = if pid >= 0x8000_0000 {
            None
        } else if pid == 0 || pid == state.pid {
            Some(state.job)
        } else {
            match procs::index_of(&state.procs, pid) {
                Some(k) => {
                    proof {
                        assert(state.procs@[k as int].pid == pid);
                    }
                    Some(state.procs[k].job)
                },
                None => None,
            }
        };
        match job {
            None => actions.push(Action::Return(-ESRCH)),
            Some(j) => actions.push(
                Action::Return(
                    if number == SYS_GETPGID {
                        j.pgid as i64
                    } else {
                        j.sid as i64
                    },
                ),
            ),
        }
    }
    actions
}

/// `setpgid`, as [`setpgid_spec`] says.
fn setpgid(state: &mut KernelState, args: [u64; 6]) -> (actions: Vec<Action>)
    requires
        old(state).wf(),
    ensures
        final(state).wf(),
        same_tree(*old(state), *final(state)),
        final(state).tty() == old(state).tty(),
        final(state).files() == old(state).files(),
        setpgid_spec(*old(state), *final(state), args, actions@),
{
    let mut actions = Vec::new();
    let pid = if args[0] & 0xffff_ffff == 0 {
        state.pid
    } else {
        (args[0] & 0xffff_ffff) as u32
    };
    let pgid = if args[1] & 0xffff_ffff == 0 {
        pid
    } else {
        (args[1] & 0xffff_ffff) as u32
    };
    let sid = state.job.sid;
    let joins = pgid == pid || (state.job.pgid == pgid && state.job.sid == sid) || procs::has_group(
        &state.procs,
        pgid,
        Some(sid),
    );
    if pgid >= 0x8000_0000 {
        actions.push(Action::Return(-EINVAL));
    } else if pid >= 0x8000_0000 {
        actions.push(Action::Return(-ESRCH));
    } else if pid == state.pid {
        if state.job.sid == state.pid || !joins {
            actions.push(Action::Return(-EPERM));
        } else {
            state.job.pgid = pgid;
            actions.push(Action::Return(0));
        }
    } else {
        let found = procs::index_of(&state.procs, pid);
        let child = match found {
            Some(k) => state.procs[k].ppid == state.pid,
            None => false,
        };
        if !child {
            proof {
                reveal(ids_ok);
                if let Some(k) = found {
                    assert forall|j: int|
                        0 <= j < state.procs@.len() && #[trigger] state.procs@[j].pid
                            == pid implies state.procs@[j].ppid != state.pid by {
                        assert(j == k);
                    }
                }
            }
            actions.push(Action::Return(-ESRCH));
        } else if let Some(k) = found {
            let c = state.procs[k].job;
            proof {
                assert(old(state).procs()[k as int].pid == pid && old(state).procs()[k as int].ppid
                    == old(state).pid());
            }
            if c.sid != sid {
                actions.push(Action::Return(-EPERM));
            } else if c.execed {
                actions.push(Action::Return(-EACCES));
            } else if c.sid == pid || !joins {
                actions.push(Action::Return(-EPERM));
            } else {
                let ghost before = state.procs@;
                let mut p = state.procs.remove(k);
                p.job = Job { pgid, ..c };
                let ghost q = p;
                state.procs.insert(k, p);
                proof {
                    assert(state.procs@ =~= before.update(k as int, q));
                    assert(q == Proc { job: Job { pgid, ..c }, ..before[k as int] });
                    lemma_table_job(
                        state.pid,
                        state.ppid,
                        before,
                        state.zombies@,
                        state.next_pid,
                        state.frames,
                        state.memory,
                        state.files,
                        state.fs,
                        state.kernel@,
                        k as int,
                        Job { pgid, ..c },
                    );
                    lemma_signals_same(
                        state.signals,
                        state.blocked,
                        state.sigactions@,
                        state.pid,
                        before,
                        state.procs@,
                    );
                }
                actions.push(Action::Return(0));
            }
        }
    }
    actions
}

/// The controlling terminal's `ioctl` requests, as [`ctty_spec`] says.
fn ctty_ioctl(state: &mut KernelState, args: [u64; 6]) -> (actions: Vec<Action>)
    requires
        old(state).wf(),
        ctty_request(args[1] & 0xffff_ffff),
    ensures
        final(state).wf(),
        same_fs(*old(state), *final(state)),
        !background(*old(state)) ==> final(state).cwd() == old(state).cwd() && final(state).files()
            == old(state).files(),
        final(state).tty() == old(state).tty(),
        ctty_spec(*old(state), *final(state), args, actions@),
{
    reveal(ctty_spec);
    let fd = args[0] & 0xffff_ffff;
    let request = args[1] & 0xffff_ffff;
    let arg = args[2];
    let root = state.euid == 0;
    let mut actions = Vec::new();
    let open = state.files.get(fd);
    let f = match open {
        Some(f) => f,
        None => {
            actions.push(Action::Return(-EBADF));
            return actions;
        },
    };
    proof {
        assert(state.files.file(state.files.fd(fd as int).unwrap().file as int) is Some);
    }
    if !is_console(&state.fs, f.ino) {
        actions.push(Action::Return(-ENOTTY));
        return actions;
    }
    let sid = state.job.sid;
    let controls = match state.ctty {
        Some(c) => c.sid == sid,
        None => false,
    };
    if request == TIOCSCTTY {
        let leader = sid == state.pid;
        if leader && controls {
            actions.push(Action::Return(0));
        } else if !leader || (state.ctty.is_some() && !(arg == 1 && root)) || (!(f.flags & 3 == 0
            || f.flags & 3 == 2) && !root) {
            actions.push(Action::Return(-EPERM));
        } else {
            state.ctty = Some(Ctty { sid, pgrp: state.job.pgid });
            actions.push(Action::Return(0));
        }
    } else if !controls {
        actions.push(Action::Return(-ENOTTY));
    } else if request == TIOCSPGRP && ttou_of(state) {
        if orphan_group_of(state, state.job.pgid) {
            actions.push(Action::Return(-ENOTTY));
            return actions;
        }
        return bg_signal(state, SIGTTOU);
    } else if arg > USER_LIMIT - 4 {
        actions.push(Action::Return(-EFAULT));
    } else if request == TIOCSPGRP {
        state.pending = Pending::PgrpIn;
        actions.push(Action::CopyFromUser { address: arg, len: 4, to: Sink::Kernel });
    } else if let Some(c) = state.ctty {
        let mut bytes = Vec::new();
        meta::push_le(
            &mut bytes,
            if request == TIOCGPGRP {
                c.pgrp
            } else {
                c.sid
            } as u64,
            4,
        );
        proof {
            assert(bytes@ =~= Seq::<u8>::empty() + meta::le(
                if request == TIOCGPGRP {
                    c.pgrp
                } else {
                    c.sid
                } as u64,
                4,
            ));
        }
        state.pending = Pending::Fill { size: 4 };
        actions.push(Action::CopyToUser { address: arg, bytes });
    }
    actions
}

/// A new foreground process group for the console, as [`pgrp_in_spec`]
/// says.
fn pgrp_in(state: &mut KernelState, bytes: &[u8]) -> (actions: Vec<Action>)
    requires
        old(state).wf(),
        old(state).pending() == Pending::PgrpIn,
    ensures
        final(state).wf(),
        same_tree(*old(state), *final(state)),
        final(state).tty() == old(state).tty(),
        final(state).files() == old(state).files(),
        pgrp_in_spec(*old(state), *final(state), bytes@, actions@),
{
    state.pending = Pending::Nothing;
    let mut actions = Vec::new();
    if bytes.len() < 4 {
        actions.push(Action::Return(-EFAULT));
        return actions;
    }
    let g = (bytes[0] as u32) | ((bytes[1] as u32) << 8u32) | ((bytes[2] as u32) << 16u32) | ((
    bytes[3] as u32) << 24u32);
    if g >= 0x8000_0000 {
        actions.push(Action::Return(-EINVAL));
        return actions;
    }
    let sid = state.job.sid;
    let member = state.job.pgid == g || procs::has_group(&state.procs, g, None);
    let member_here = (state.job.pgid == g && state.job.sid == sid) || procs::has_group(
        &state.procs,
        g,
        Some(sid),
    );
    let found = if g == state.pid {
        Some(state.job.sid)
    } else {
        match procs::index_of(&state.procs, g) {
            Some(k) => Some(state.procs[k].job.sid),
            None => None,
        }
    };
    proof {
        reveal(ids_ok);
        let a = *old(state);
        // The process of ID `g`, if any, is the one found: IDs are distinct.
        if g == a.pid {
            assert forall|k: int| 0 <= k < a.procs@.len() implies #[trigger] a.procs@[k].pid
                != g by {}
        }
    }
    if !member && found.is_none() {
        actions.push(Action::Return(-ESRCH));
    } else if !(if member {
        member_here
    } else {
        match found {
            Some(s) => s == sid,
            None => false,
        }
    }) {
        actions.push(Action::Return(-EPERM));
    } else {
        if let Some(c) = state.ctty {
            state.ctty = Some(Ctty { pgrp: g, ..c });
        }
        actions.push(Action::Return(0));
    }
    actions
}

/// Whether descriptor `fd` is open for writing.
/// The pipe whose end descriptor `fd` is, if it is open and one.
fn pipe_of(state: &KernelState, fd: u64) -> (r: Option<usize>)
    requires
        state.wf(),
    ensures
        r == if file::is_open(state.files(), fd) {
            file::open_file(state.files(), fd).pipe
        } else {
            None
        },
        r matches Some(p) ==> p < MAX_PIPES,
{
    match state.files.get(fd) {
        Some(f) => {
            proof {
                assert(state.files.file(state.files.fd(fd as int).unwrap().file as int) is Some);
            }
            f.pipe
        },
        None => None,
    }
}

/// Puts the first `got` bytes of `bytes` after pipe `p`'s, as [`appended`]
/// says.
fn append(state: &mut KernelState, p: usize, bytes: &[u8], got: usize)
    requires
        old(state).wf(),
        p < MAX_PIPES,
        got <= bytes@.len(),
        old(state).pipes()[p as int].bytes().len() + got <= PIPE_SIZE,
    ensures
        appended(*old(state), *final(state), p as int, bytes@.take(got as int)),
        old(state).but_pipes(*final(state)),
        final(state).pending() == old(state).pending(),
        final(state).pipes().len() == MAX_PIPES,
        forall|q: int| 0 <= q < MAX_PIPES ==> #[trigger] final(state).pipes()[q].ok(),
{
    let ghost before = state.pipes@;
    assert(state.pipes@[p as int].ok());
    let mut q = state.pipes.remove(p);
    q.push(bytes, got);
    state.pipes.insert(p, q);
    proof {
        assert(state.pipes@ =~= before.update(p as int, q));
    }
}

/// Sends `SIGPIPE` to the running process, and returns `EPIPE`, as
/// [`epipe_spec`] says.
fn epipe(state: &mut KernelState) -> (actions: Vec<Action>)
    requires
        old(state).wf(),
    ensures
        final(state).wf(),
        same_fs(*old(state), *final(state)),
        final(state).tty() == old(state).tty(),
        epipe_spec(*old(state), *final(state), actions@),
{
    let ghost a = *state;
    let init = state.pid == INIT;
    let drop = discards_of(state.blocked, &state.sigactions, init, SIGPIPE);
    let mine = sent_of(state.signals, drop, SIGPIPE);
    let (rest, fatal) = delivery_of(mine, state.blocked, &state.sigactions, init);
    if let Some(s) = fatal {
        return exit_process(state, s as u16);
    }
    state.signals = rest;
    state.pending = Pending::Nothing;
    proof {
        reveal(signals_ok);
        lemma_delivery_settles(mine, a.blocked, a.sigactions@, init, 1);
        lemma_signals_running(
            a.signals,
            a.blocked,
            a.sigactions@,
            a.pid,
            a.procs@,
            rest,
            a.blocked,
            a.sigactions@,
        );
        assert(*state == a.with_mask(a.blocked(), rest));
    }
    let mut actions = Vec::new();
    actions.push(Action::Return(-EPIPE));
    actions
}

/// A `write` of `len` bytes from `address` to pipe `p`, as
/// [`pipe_write_spec`] says.
fn pipe_write(
    state: &mut KernelState,
    p: usize,
    address: u64,
    len: u64,
    nonblock: bool,
) -> (actions: Vec<Action>)
    requires
        old(state).wf(),
        p < MAX_PIPES,
        user_range(address, len),
    ensures
        final(state).wf(),
        same_fs(*old(state), *final(state)),
        final(state).tty() == old(state).tty(),
        pipe_write_spec(*old(state), *final(state), p as int, address, len, nonblock, actions@),
{
    let n = if len <= MAX_RW_COUNT {
        len
    } else {
        MAX_RW_COUNT
    };
    if !pipe::end_of(&state.files, p, false) {
        return epipe(state);
    }
    let k = pipe::fits_of(state.pipes[p].held(), n);
    let mut actions = Vec::new();
    if k == 0 {
        if nonblock {
            actions.push(Action::Return(-EAGAIN));
        } else {
            state.pending = Pending::PipeWait;
            actions.push(Action::Block);
        }
        return actions;
    }
    state.pending = Pending::Write { address, asked: k, done: 0, pipe: Some(p) };
    actions.push(
        Action::CopyFromUser {
            address,
            len: if k <= CHUNK {
                k
            } else {
                CHUNK
            },
            to: Sink::Kernel,
        },
    );
    actions
}

/// [`cut`], computed.
fn cut_of(segments: &[(u64, u64)], k: u64) -> (r: Vec<(u64, u64)>)
    ensures
        r@ == cut(segments@, k as int),
{
    let mut r = Vec::new();
    let mut left = k;
    let mut i = 0;
    assert(segments@.subrange(0, segments@.len() as int) =~= segments@);
    assert(r@ + cut(segments@, k as int) =~= cut(segments@, k as int));
    while i < segments.len() && left > 0
        invariant
            i <= segments@.len(),
            r@ + cut(segments@.subrange(i as int, segments@.len() as int), left as int) == cut(
                segments@,
                k as int,
            ),
        decreases segments@.len() - i,
    {
        let ghost rest = segments@.subrange(i as int, segments@.len() as int);
        assert(rest[0] == segments@[i as int]);
        assert(rest.drop_first() =~= segments@.subrange(i + 1, segments@.len() as int));
        let s = segments[i];
        if left <= s.1 {
            r.push((s.0, left));
            proof {
                assert(cut(rest, left as int) == seq![(s.0, left)]);
                assert(cut(segments@.subrange(i + 1, segments@.len() as int), 0) == Seq::<
                    (u64, u64),
                >::empty());
            }
            assert(r@ + cut(segments@.subrange(i + 1, segments@.len() as int), 0) =~= cut(
                segments@,
                k as int,
            ));
            left = 0;
        } else {
            let ghost before = r@;
            r.push(s);
            proof {
                assert(cut(rest, left as int) == seq![s] + cut(rest.drop_first(), left - s.1));
                assert(r@ + cut(rest.drop_first(), left - s.1) =~= before + cut(rest, left as int));
            }
            left -= s.1;
        }
        i += 1;
    }
    proof {
        let rest = segments@.subrange(i as int, segments@.len() as int);
        assert(cut(rest, left as int) == Seq::<(u64, u64)>::empty());
        assert(r@ + cut(rest, left as int) =~= r@);
    }
    r
}

/// What a `writev` does with its segments, kept, as [`writev_to`] says.
#[verifier::spinoff_prover]
fn writev_into(
    state: &mut KernelState,
    segments: Vec<(u64, u64)>,
    pipe: Option<usize>,
    nonblock: bool,
) -> (actions: Vec<Action>)
    requires
        old(state).wf(),
        old(state).pending() == Pending::Nothing,
        0 < segments@.len() <= UIO_MAXIOV,
        segments_ok(segments@),
        total(segments@, 0, segments@.len() as int) <= MAX_RW_COUNT,
        pipe matches Some(p) ==> p < MAX_PIPES,
    ensures
        final(state).wf(),
        same_fs(*old(state), *final(state)),
        final(state).tty() == old(state).tty(),
        pipe is None ==> final(state).files() == old(state).files() && final(state).cwd() == old(
            state,
        ).cwd(),
        writev_to(*old(state), *final(state), segments@, pipe, nonblock, actions@),
{
    let mut actions = Vec::new();
    let segs = match pipe {
        None => {
            proof {
                assert(writev_ok(segments@, 0, 0));
            }
            segments
        },
        Some(p) => {
            if !pipe::end_of(&state.files, p, false) {
                return epipe(state);
            }
            let mut sum: u64 = 0;
            let mut i = 0;
            while i < segments.len()
                invariant
                    i <= segments@.len(),
                    sum as int == total(segments@, 0, i as int),
                    total(segments@, 0, segments@.len() as int) <= MAX_RW_COUNT,
                decreases segments@.len() - i,
            {
                proof {
                    lemma_total_split_last(segments@, 0, i as int);
                    lemma_total_nonnegative(segments@, i as int + 1, segments@.len() as int);
                    lemma_total_split_at(segments@, 0, i as int + 1, segments@.len() as int);
                }
                sum += segments[i].1;
                i += 1;
            }
            let k = pipe::fits_of(state.pipes[p].held(), sum);
            if k == 0 {
                if nonblock {
                    actions.push(Action::Return(-EAGAIN));
                } else {
                    state.pending = Pending::PipeWait;
                    actions.push(Action::Block);
                }
                return actions;
            }
            let s = cut_of(segments.as_slice(), k);
            proof {
                lemma_cut(segments@, k as int);
                assert(writev_ok(s@, 0, 0));
            }
            s
        },
    };
    let first = segs[0];
    state.segments = segs;
    state.pending = Pending::WritevData { next: 0, off: 0, done: 0, pipe };
    let len = if first.1 <= CHUNK {
        first.1
    } else {
        CHUNK
    };
    actions.push(Action::CopyFromUser { address: first.0, len, to: Sink::Kernel });
    actions
}

fn is_writer(files: &Files, fd: u64) -> (r: bool)
    requires
        files.wf(),
    ensures
        r == (file::is_open(*files, fd) && file::writable(file::open_file(*files, fd).flags)),
{
    match files.get(fd) {
        Some(f) => f.flags & 3 == 1 || f.flags & 3 == 2,
        None => false,
    }
}

/// Whether inode `ino` is the console.
fn is_console(fs: &Fs, ino: usize) -> (r: bool)
    requires
        fs.wf(),
        ino < fs.len(),
    ensures
        r == file::console(*fs, ino as int),
{
    let n = fs.get(ino);
    matches!(n.kind, super::fs::Kind::CharDevice) && n.rdev_major == file::CONSOLE_MAJOR
        && n.rdev_minor == file::CONSOLE_MINOR
}

/// A [`Action::ZeroFrame`] for each of `frames`, then a
/// [`Action::SyncTables`] and a [`Action::Return`] of `value`.
fn zero_sync_return(frames: &[u64], value: i64) -> (actions: Vec<Action>)
    ensures
        actions@.len() >= 1,
        actions@.last() == Action::Return(value),
        forall|f: u64| #[trigger] frames@.contains(f) ==> actions@.contains(Action::ZeroFrame(f)),
{
    let mut actions = Vec::new();
    let mut i: usize = 0;
    while i < frames.len()
        invariant
            i <= frames@.len(),
            actions@.len() == i,
            forall|j: int| 0 <= j < i ==> #[trigger] actions@[j] == Action::ZeroFrame(frames@[j]),
        decreases frames@.len() - i,
    {
        actions.push(Action::ZeroFrame(frames[i]));
        i += 1;
    }
    actions.push(Action::SyncTables);
    actions.push(Action::Return(value));
    proof {
        assert forall|f: u64| #[trigger] frames@.contains(f) implies actions@.contains(
            Action::ZeroFrame(f),
        ) by {
            let j = choose|j: int| 0 <= j < frames@.len() && frames@[j] == f;
            assert(actions@[j] == Action::ZeroFrame(f));
        }
    }
    actions
}

/// Part of [`lemma_table_fork`].
proof fn lemma_table_fork_ids(
    pid: u32,
    ppid: u32,
    procs0: Seq<Proc>,
    zombies: Seq<Zombie>,
    next_pid: u32,
    frames: FrameAllocator,
    memory: Memory,
    files: Files,
    fs: Fs,
    kernel: ISet<u64>,
    fb: FrameAllocator,
    files2: Files,
    kid: Proc,
)
    requires
        table_ok(pid, ppid, procs0, zombies, next_pid, frames, memory, files, fs, kernel),
        procs0.len() + zombies.len() + 1 < MAX_PROCS,
        next_pid < u32::MAX,
        memory.wf(),
        memory.fits(frames),
        memory.fits(fb),
        files.wf(),
        files2.wf(),
        fb.wf(),
        fb.frames() == frames.frames(),
        kid.pid == next_pid,
        kid.ppid == pid,
        kid.memory.wf(),
        kid.memory.fits(fb),
        kid.memory.others(fb) == frames.allocated(),
        kid.fds.wf(),
        fs.is_dir(kid.cwd as int),
        forall|d: int| 0 <= d < MAX_FDS ==> #[trigger] kid.fds.fd(d) == files.fd(d),
        forall|i: int| 0 <= i < MAX_FDS ==> #[trigger] kid.fds.held(i) == files.held(i),
        forall|i: int| 0 <= i < MAX_FDS ==> #[trigger] files2.file(i) == files.file(i),
        forall|i: int|
            0 <= i < MAX_FDS ==> #[trigger] files2.others(i) == files.others(i) + files.held(i),
    ensures
        ids_ok(pid, procs0.push(kid), zombies, (next_pid + 1) as u32),
{
    reveal(ids_ok);
    let next2 = (next_pid + 1) as u32;
    let procs = procs0.push(kid);
    let a_procs = procs0;
    assert(procs[procs.len() - 1] == kid);
    assert forall|k: int, l: int|
        0 <= k < procs.len() && 0 <= l < procs.len() && k != l implies #[trigger] procs[k].pid
        != #[trigger] procs[l].pid by {
        if k < procs0.len() {
            assert(procs[k] == procs0[k]);
        }
        if l < procs0.len() {
            assert(procs[l] == procs0[l]);
        }
    }
    assert forall|k: int, l: int|
        0 <= k < procs.len() && 0 <= l < zombies.len() implies #[trigger] procs[k].pid
        != #[trigger] zombies[l].pid by {
        if k < procs0.len() {
            assert(procs[k] == procs0[k]);
        }
    }
    assert forall|k: int| 0 <= k < procs.len() implies 1 <= #[trigger] procs[k].pid < next2
        && procs[k].pid != pid by {
        if k < procs0.len() {
            assert(procs[k] == procs0[k]);
        }
    }
}

/// Part of [`lemma_table_fork`].
proof fn lemma_table_fork_parents(
    pid: u32,
    ppid: u32,
    procs0: Seq<Proc>,
    zombies: Seq<Zombie>,
    next_pid: u32,
    frames: FrameAllocator,
    memory: Memory,
    files: Files,
    fs: Fs,
    kernel: ISet<u64>,
    fb: FrameAllocator,
    files2: Files,
    kid: Proc,
)
    requires
        table_ok(pid, ppid, procs0, zombies, next_pid, frames, memory, files, fs, kernel),
        procs0.len() + zombies.len() + 1 < MAX_PROCS,
        next_pid < u32::MAX,
        memory.wf(),
        memory.fits(frames),
        memory.fits(fb),
        files.wf(),
        files2.wf(),
        fb.wf(),
        fb.frames() == frames.frames(),
        kid.pid == next_pid,
        kid.ppid == pid,
        kid.memory.wf(),
        kid.memory.fits(fb),
        kid.memory.others(fb) == frames.allocated(),
        kid.fds.wf(),
        fs.is_dir(kid.cwd as int),
        forall|d: int| 0 <= d < MAX_FDS ==> #[trigger] kid.fds.fd(d) == files.fd(d),
        forall|i: int| 0 <= i < MAX_FDS ==> #[trigger] kid.fds.held(i) == files.held(i),
        forall|i: int| 0 <= i < MAX_FDS ==> #[trigger] files2.file(i) == files.file(i),
        forall|i: int|
            0 <= i < MAX_FDS ==> #[trigger] files2.others(i) == files.others(i) + files.held(i),
    ensures
        parents_ok(pid, ppid, procs0.push(kid), zombies),
{
    reveal(ids_ok);
    reveal(parents_ok);
    let next2 = (next_pid + 1) as u32;
    let procs = procs0.push(kid);
    let a_procs = procs0;
    assert(procs[procs.len() - 1] == kid);
    assert forall|p: u32| #[trigger] procs::alive(pid, procs0, p) implies procs::alive(
        pid,
        procs,
        p,
    ) by {
        if p != pid {
            let k = choose|k: int| 0 <= k < procs0.len() && #[trigger] procs0[k].pid == p;
            assert(procs[k] == procs0[k]);
        }
    }
    assert forall|k: int| 0 <= k < procs.len() implies #[trigger] procs[k].pid == INIT
        || procs[k].ppid != procs[k].pid && procs::alive(pid, procs, procs[k].ppid) by {
        if k < procs0.len() {
            assert(procs[k] == procs0[k]);
        }
    }
    assert forall|k: int| 0 <= k < zombies.len() implies procs::alive(
        pid,
        procs,
        #[trigger] zombies[k].ppid,
    ) by {}
}

/// Part of [`lemma_table_fork`].
proof fn lemma_table_fork_memory(
    pid: u32,
    ppid: u32,
    procs0: Seq<Proc>,
    zombies: Seq<Zombie>,
    next_pid: u32,
    frames: FrameAllocator,
    memory: Memory,
    files: Files,
    fs: Fs,
    kernel: ISet<u64>,
    fb: FrameAllocator,
    files2: Files,
    kid: Proc,
)
    requires
        table_ok(pid, ppid, procs0, zombies, next_pid, frames, memory, files, fs, kernel),
        procs0.len() + zombies.len() + 1 < MAX_PROCS,
        next_pid < u32::MAX,
        memory.wf(),
        memory.fits(frames),
        memory.fits(fb),
        files.wf(),
        files2.wf(),
        fb.wf(),
        fb.frames() == frames.frames(),
        kid.pid == next_pid,
        kid.ppid == pid,
        kid.memory.wf(),
        kid.memory.fits(fb),
        kid.memory.others(fb) == frames.allocated(),
        kid.fds.wf(),
        fs.is_dir(kid.cwd as int),
        forall|d: int| 0 <= d < MAX_FDS ==> #[trigger] kid.fds.fd(d) == files.fd(d),
        forall|i: int| 0 <= i < MAX_FDS ==> #[trigger] kid.fds.held(i) == files.held(i),
        forall|i: int| 0 <= i < MAX_FDS ==> #[trigger] files2.file(i) == files.file(i),
        forall|i: int|
            0 <= i < MAX_FDS ==> #[trigger] files2.others(i) == files.others(i) + files.held(i),
    ensures
        memory_ok(procs0.push(kid), fb, memory, fs, kernel),
{
    reveal(memory_ok);
    let next2 = (next_pid + 1) as u32;
    let procs = procs0.push(kid);
    let a_procs = procs0;
    assert(procs[procs.len() - 1] == kid);
    // The frames allocated before stay allocated, and the copy's
    // are new.
    assert forall|f: u64| #[trigger] frames.allocated().contains(f) implies fb.allocated().contains(
        f,
    ) by {
        kid.memory.lemma_others_def(fb, f);
    }
    assert forall|f: u64| #[trigger] kid.memory.owns(f) implies !frames.allocated().contains(f) by {
        kid.memory.lemma_others_def(fb, f);
        kid.memory.lemma_owns_allocated(fb, f);
    }
    assert forall|k: int| 0 <= k < procs.len() implies (#[trigger] procs[k]).memory.wf()
        && procs[k].memory.fits(fb) && fs.is_dir(procs[k].cwd as int) by {
        if k < procs0.len() {
            assert(procs[k] == procs0[k]);
            procs[k].memory.lemma_grow(frames, fb);
        }
    }
    assert forall|k: int, f: u64|
        0 <= k < procs.len() && #[trigger] procs[k].memory.owns(f) implies !memory.owns(f)
        && !kernel.contains(f) by {
        if k < procs0.len() {
            assert(procs[k] == procs0[k]);
        } else {
            if memory.owns(f) {
                memory.lemma_owns_allocated(frames, f);
            }
            if kernel.contains(f) {
                assert(memory.others(frames).contains(f));
                memory.lemma_others_def(frames, f);
            }
        }
    }
    assert forall|k: int, l: int, f: u64|
        0 <= k < procs.len() && 0 <= l < procs.len() && k != l && #[trigger] procs[k].memory.owns(
            f,
        ) implies !#[trigger] procs[l].memory.owns(f) by {
        if k < procs0.len() && l < procs0.len() {
            assert(procs[k] == procs0[k] && procs[l] == procs0[l]);
        } else if k < procs0.len() {
            assert(procs[k] == procs0[k]);
            procs0[k].memory.lemma_owns_allocated(frames, f);
        } else {
            assert(procs[l] == procs0[l]);
            if procs[l].memory.owns(f) {
                procs0[l].memory.lemma_owns_allocated(frames, f);
            }
        }
    }
    assert forall|f: u64| #[trigger]
        memory.others(fb).contains(f) <==> kernel.contains(f) || procs::owned_by(procs, f) by {
        memory.lemma_others_def(fb, f);
        memory.lemma_others_def(frames, f);
        kid.memory.lemma_others_def(fb, f);
        if kid.memory.owns(f) {
            kid.memory.lemma_owns_allocated(fb, f);
            assert(procs[procs.len() - 1].memory.owns(f));
            if memory.owns(f) {
                memory.lemma_owns_allocated(frames, f);
            }
        }
        if procs::owned_by(procs0, f) {
            let k = choose|k: int| 0 <= k < procs0.len() && #[trigger] procs0[k].memory.owns(f);
            assert(procs[k] == procs0[k]);
        }
        if procs::owned_by(procs, f) {
            let k = choose|k: int| 0 <= k < procs.len() && #[trigger] procs[k].memory.owns(f);
            if k < procs0.len() {
                assert(procs[k] == procs0[k]);
                assert(procs::owned_by(procs0, f));
            }
        }
    }
}

/// Part of [`lemma_table_fork`].
proof fn lemma_table_fork_fds(
    pid: u32,
    ppid: u32,
    procs0: Seq<Proc>,
    zombies: Seq<Zombie>,
    next_pid: u32,
    frames: FrameAllocator,
    memory: Memory,
    files: Files,
    fs: Fs,
    kernel: ISet<u64>,
    fb: FrameAllocator,
    files2: Files,
    kid: Proc,
)
    requires
        table_ok(pid, ppid, procs0, zombies, next_pid, frames, memory, files, fs, kernel),
        procs0.len() + zombies.len() + 1 < MAX_PROCS,
        next_pid < u32::MAX,
        memory.wf(),
        memory.fits(frames),
        memory.fits(fb),
        files.wf(),
        files2.wf(),
        fb.wf(),
        fb.frames() == frames.frames(),
        kid.pid == next_pid,
        kid.ppid == pid,
        kid.memory.wf(),
        kid.memory.fits(fb),
        kid.memory.others(fb) == frames.allocated(),
        kid.fds.wf(),
        fs.is_dir(kid.cwd as int),
        forall|d: int| 0 <= d < MAX_FDS ==> #[trigger] kid.fds.fd(d) == files.fd(d),
        forall|i: int| 0 <= i < MAX_FDS ==> #[trigger] kid.fds.held(i) == files.held(i),
        forall|i: int| 0 <= i < MAX_FDS ==> #[trigger] files2.file(i) == files.file(i),
        forall|i: int|
            0 <= i < MAX_FDS ==> #[trigger] files2.others(i) == files.others(i) + files.held(i),
    ensures
        fds_ok(procs0.push(kid), files2),
{
    reveal(fds_ok);
    let next2 = (next_pid + 1) as u32;
    let procs = procs0.push(kid);
    let a_procs = procs0;
    assert(procs[procs.len() - 1] == kid);
    assert forall|k: int| 0 <= k < procs.len() implies (#[trigger] procs[k]).fds.wf() by {
        if k < procs0.len() {
            assert(procs[k] == procs0[k]);
        }
    }
    assert forall|k: int, d: int|
        0 <= k < procs.len() && 0 <= d < MAX_FDS && #[trigger] procs[k].fds.fd(
            d,
        ) is Some implies procs[k].fds.fd(d).unwrap().file < MAX_FDS && files2.file(
        procs[k].fds.fd(d).unwrap().file as int,
    ) is Some by {
        if k < procs0.len() {
            assert(procs[k] == procs0[k]);
            assert(procs0[k].fds.fd(d) is Some);
            let i = procs0[k].fds.fd(d).unwrap().file as int;
            assert(i < MAX_FDS && files.file(i) is Some);
            assert(files2.file(i) == files.file(i));
        } else {
            assert(procs[k] == kid);
            assert(kid.fds.fd(d) == files.fd(d));
            assert(files.fd(d) is Some);
            files.lemma_fd_open(d);
            assert(files2.file(files.fd(d).unwrap().file as int) is Some);
        }
    }
    assert forall|i: int| 0 <= i < MAX_FDS implies #[trigger] files2.others(i) == procs::shared(
        procs,
        i,
    ) by {
        super::procs::lemma_shared_push(procs0, kid, i);
    }
}

/// Forking keeps [`table_ok`]: the child, with the next ID, a copy of the
/// running process's memory in new frames, and its descriptors, joins the
/// processes that are not running.
proof fn lemma_table_fork(
    pid: u32,
    ppid: u32,
    procs0: Seq<Proc>,
    zombies: Seq<Zombie>,
    next_pid: u32,
    frames: FrameAllocator,
    memory: Memory,
    files: Files,
    fs: Fs,
    kernel: ISet<u64>,
    fb: FrameAllocator,
    files2: Files,
    kid: Proc,
)
    requires
        table_ok(pid, ppid, procs0, zombies, next_pid, frames, memory, files, fs, kernel),
        procs0.len() + zombies.len() + 1 < MAX_PROCS,
        next_pid < u32::MAX,
        memory.wf(),
        memory.fits(frames),
        memory.fits(fb),
        files.wf(),
        files2.wf(),
        fb.wf(),
        fb.frames() == frames.frames(),
        kid.pid == next_pid,
        kid.ppid == pid,
        kid.memory.wf(),
        kid.memory.fits(fb),
        kid.memory.others(fb) == frames.allocated(),
        kid.fds.wf(),
        fs.is_dir(kid.cwd as int),
        forall|d: int| 0 <= d < MAX_FDS ==> #[trigger] kid.fds.fd(d) == files.fd(d),
        forall|i: int| 0 <= i < MAX_FDS ==> #[trigger] kid.fds.held(i) == files.held(i),
        forall|i: int| 0 <= i < MAX_FDS ==> #[trigger] files2.file(i) == files.file(i),
        forall|i: int|
            0 <= i < MAX_FDS ==> #[trigger] files2.others(i) == files.others(i) + files.held(i),
    ensures
        table_ok(
            pid,
            ppid,
            procs0.push(kid),
            zombies,
            (next_pid + 1) as u32,
            fb,
            memory,
            files2,
            fs,
            kernel,
        ),
{
    lemma_table_fork_ids(
        pid,
        ppid,
        procs0,
        zombies,
        next_pid,
        frames,
        memory,
        files,
        fs,
        kernel,
        fb,
        files2,
        kid,
    );
    lemma_table_fork_parents(
        pid,
        ppid,
        procs0,
        zombies,
        next_pid,
        frames,
        memory,
        files,
        fs,
        kernel,
        fb,
        files2,
        kid,
    );
    lemma_table_fork_memory(
        pid,
        ppid,
        procs0,
        zombies,
        next_pid,
        frames,
        memory,
        files,
        fs,
        kernel,
        fb,
        files2,
        kid,
    );
    lemma_table_fork_fds(
        pid,
        ppid,
        procs0,
        zombies,
        next_pid,
        frames,
        memory,
        files,
        fs,
        kernel,
        fb,
        files2,
        kid,
    );
}

/// Changing the processes that are not running, but for each its ID, its
/// parent, its memory, its descriptors, and its current directory, keeps
/// [`table_ok`].
proof fn lemma_table_reshape(
    pid: u32,
    ppid: u32,
    procs: Seq<Proc>,
    zombies: Seq<Zombie>,
    next_pid: u32,
    frames: FrameAllocator,
    memory: Memory,
    files: Files,
    fs: Fs,
    kernel: ISet<u64>,
    procs2: Seq<Proc>,
)
    requires
        table_ok(pid, ppid, procs, zombies, next_pid, frames, memory, files, fs, kernel),
        procs2.len() == procs.len(),
        forall|k: int|
            0 <= k < procs.len() ==> (#[trigger] procs2[k]).pid == procs[k].pid && procs2[k].ppid
                == procs[k].ppid && procs2[k].memory == procs[k].memory && procs2[k].fds
                == procs[k].fds && procs2[k].cwd == procs[k].cwd,
    ensures
        table_ok(pid, ppid, procs2, zombies, next_pid, frames, memory, files, fs, kernel),
{
    reveal(ids_ok);
    reveal(parents_ok);
    reveal(memory_ok);
    reveal(fds_ok);
    assert forall|p: u32| procs::alive(pid, procs2, p) == procs::alive(pid, procs, p) by {
        if p != pid && procs::alive(pid, procs, p) {
            let j = choose|j: int| 0 <= j < procs.len() && #[trigger] procs[j].pid == p;
            assert(procs2[j].pid == p);
        }
        if p != pid && procs::alive(pid, procs2, p) {
            let j = choose|j: int| 0 <= j < procs2.len() && #[trigger] procs2[j].pid == p;
            assert(procs[j].pid == p);
        }
    }
    assert forall|f: u64| procs::owned_by(procs2, f) == procs::owned_by(procs, f) by {
        if procs::owned_by(procs, f) {
            let j = choose|j: int| 0 <= j < procs.len() && #[trigger] procs[j].memory.owns(f);
            assert(procs2[j].memory.owns(f));
        }
        if procs::owned_by(procs2, f) {
            let j = choose|j: int| 0 <= j < procs2.len() && #[trigger] procs2[j].memory.owns(f);
            assert(procs[j].memory.owns(f));
        }
    }
    assert forall|k: int| 0 <= k < procs.len() implies #[trigger] procs2[k].fds == procs[k].fds by {
        assert(procs2[k].fds == procs[k].fds);
    }
    assert forall|i: int| #[trigger] procs::shared(procs2, i) == procs::shared(procs, i) by {
        lemma_shared_same(procs, procs2, i);
    }
}

/// Processes with the same descriptors, one for one, share each open file
/// as often.
proof fn lemma_shared_same(procs: Seq<Proc>, procs2: Seq<Proc>, i: int)
    requires
        procs2.len() == procs.len(),
        forall|k: int| 0 <= k < procs.len() ==> #[trigger] procs2[k].fds == procs[k].fds,
    ensures
        procs::shared(procs2, i) == procs::shared(procs, i),
    decreases procs.len(),
{
    if procs.len() > 0 {
        let (d, d2) = (procs.drop_last(), procs2.drop_last());
        assert forall|k: int| 0 <= k < d.len() implies #[trigger] d2[k].fds == d[k].fds by {
            assert(procs2[k].fds == procs[k].fds);
        }
        lemma_shared_same(d, d2, i);
        assert(procs2.last().fds == procs.last().fds);
    }
}

/// Changing only the job of process `k`, which is not running, keeps
/// [`table_ok`].
proof fn lemma_table_job(
    pid: u32,
    ppid: u32,
    procs: Seq<Proc>,
    zombies: Seq<Zombie>,
    next_pid: u32,
    frames: FrameAllocator,
    memory: Memory,
    files: Files,
    fs: Fs,
    kernel: ISet<u64>,
    k: int,
    job: Job,
)
    requires
        table_ok(pid, ppid, procs, zombies, next_pid, frames, memory, files, fs, kernel),
        0 <= k < procs.len(),
    ensures
        table_ok(
            pid,
            ppid,
            procs.update(k, Proc { job, ..procs[k] }),
            zombies,
            next_pid,
            frames,
            memory,
            files,
            fs,
            kernel,
        ),
{
    let p2 = procs.update(k, Proc { job, ..procs[k] });
    assert forall|j: int| 0 <= j < procs.len() implies #[trigger] p2[j].pid == procs[j].pid
        && p2[j].ppid == procs[j].ppid && p2[j].memory == procs[j].memory && p2[j].fds
        == procs[j].fds && p2[j].cwd == procs[j].cwd by {}
    lemma_table_reshape(pid, ppid, procs, zombies, next_pid, frames, memory, files, fs, kernel, p2);
}

/// What [`table_ok`] says of process `k`, which is not running.
proof fn lemma_table_stored(
    pid: u32,
    ppid: u32,
    procs: Seq<Proc>,
    zombies: Seq<Zombie>,
    next_pid: u32,
    frames: FrameAllocator,
    memory: Memory,
    files: Files,
    fs: Fs,
    kernel: ISet<u64>,
    k: int,
)
    requires
        table_ok(pid, ppid, procs, zombies, next_pid, frames, memory, files, fs, kernel),
        files.wf(),
        0 <= k < procs.len(),
    ensures
        procs[k].memory.wf(),
        procs[k].memory.fits(frames),
        procs[k].fds.wf(),
        fs.is_dir(procs[k].cwd as int),
        procs[k].pid != pid,
        forall|d: int|
            0 <= d < MAX_FDS && #[trigger] procs[k].fds.fd(d) is Some ==> procs[k].fds.fd(
                d,
            ).unwrap().file < MAX_FDS && files.file(
                procs[k].fds.fd(d).unwrap().file as int,
            ) is Some,
        forall|i: int| 0 <= i < MAX_FDS ==> #[trigger] procs[k].fds.held(i) <= files.others(i),
        forall|i: int|
            0 <= i < MAX_FDS ==> #[trigger] files.others(i) + files.held(i) - procs[k].fds.held(i)
                <= MAX_SHARED,
        forall|i: int|
            0 <= i < MAX_FDS ==> #[trigger] files.others(i) + files.held(i) <= MAX_SHARED,
{
    reveal(ids_ok);
    reveal(parents_ok);
    reveal(memory_ok);
    reveal(fds_ok);
    assert(procs[k].memory.wf());
    assert forall|i: int| 0 <= i < MAX_FDS implies #[trigger] files.others(i) == procs::shared(
        procs,
        i,
    ) && procs[k].fds.held(i) <= procs::shared(procs, i) && 0 <= procs::shared(procs, i)
        && procs::shared(procs, i) + files.held(i) <= MAX_SHARED by {
        assert forall|j: int| 0 <= j < procs.len() implies (#[trigger] procs[j]).fds.wf() by {}
        procs::lemma_shared_bound(procs, i);
        files.lemma_bound(i);
        assert(procs.len() * MAX_FDS <= MAX_PROCS * MAX_FDS) by (nonlinear_arith)
            requires
                procs.len() < MAX_PROCS,
        ;
    }
    assert forall|i: int| 0 <= i < MAX_FDS implies #[trigger] procs[k].fds.held(i) <= files.others(
        i,
    ) by {
        assert(files.others(i) == procs::shared(procs, i));
    }
    assert forall|i: int| 0 <= i < MAX_FDS implies #[trigger] files.others(i) + files.held(i)
        <= MAX_SHARED by {
        assert(files.others(i) == procs::shared(procs, i));
    }
    assert forall|i: int| 0 <= i < MAX_FDS implies #[trigger] files.others(i) + files.held(i)
        - procs[k].fds.held(i) <= MAX_SHARED by {
        assert(files.others(i) == procs::shared(procs, i));
    }
}

/// Collecting zombie `j` keeps [`table_ok`], and leaves no process with its
/// ID.
proof fn lemma_table_reap(
    pid: u32,
    ppid: u32,
    procs: Seq<Proc>,
    zombies: Seq<Zombie>,
    next_pid: u32,
    frames: FrameAllocator,
    memory: Memory,
    files: Files,
    fs: Fs,
    kernel: ISet<u64>,
    j: int,
)
    requires
        table_ok(pid, ppid, procs, zombies, next_pid, frames, memory, files, fs, kernel),
        0 <= j < zombies.len(),
    ensures
        table_ok(pid, ppid, procs, zombies.remove(j), next_pid, frames, memory, files, fs, kernel),
        !procs::alive(pid, procs, zombies[j].pid),
        forall|l: int|
            0 <= l < zombies.remove(j).len() ==> #[trigger] zombies.remove(j)[l].pid
                != zombies[j].pid,
{
    reveal(ids_ok);
    reveal(parents_ok);
    reveal(memory_ok);
    reveal(fds_ok);
    let zs = zombies.remove(j);
    assert forall|l: int| 0 <= l < zs.len() implies #[trigger] zs[l] == zombies[if l < j {
        l
    } else {
        l + 1
    }] by {}
    assert forall|l: int| 0 <= l < zs.len() implies #[trigger] zs[l].pid != zombies[j].pid by {
        assert(zs[l] == zombies[if l < j {
            l
        } else {
            l + 1
        }]);
    }
    if procs::alive(pid, procs, zombies[j].pid) {
        let k = choose|k: int| 0 <= k < procs.len() && #[trigger] procs[k].pid == zombies[j].pid;
        assert(procs[k].pid != zombies[j].pid);
    }
    assert forall|k: int, l: int|
        0 <= k < procs.len() && 0 <= l < zs.len() implies #[trigger] procs[k].pid
        != #[trigger] zs[l].pid by {
        assert(zs[l] == zombies[if l < j {
            l
        } else {
            l + 1
        }]);
    }
    assert forall|k: int, l: int|
        0 <= k < zs.len() && 0 <= l < zs.len() && k != l implies #[trigger] zs[k].pid
        != #[trigger] zs[l].pid by {
        assert(zs[k] == zombies[if k < j {
            k
        } else {
            k + 1
        }]);
        assert(zs[l] == zombies[if l < j {
            l
        } else {
            l + 1
        }]);
    }
    assert forall|l: int| 0 <= l < zs.len() implies 1 <= #[trigger] zs[l].pid < next_pid
        && zs[l].pid != pid && procs::alive(pid, procs, zs[l].ppid) by {
        assert(zs[l] == zombies[if l < j {
            l
        } else {
            l + 1
        }]);
    }
}

/// Whether `procs2` is `procs` with process `k` taken out and `out` put at
/// the end, and `x` the IDs of the processes alive with `pid` running.
spec fn moved(procs: Seq<Proc>, k: int, out: Proc, procs2: Seq<Proc>) -> bool {
    procs2 == procs.remove(k).push(out)
}

/// Process `procs2[i]` is `procs[i]`, or the one after it, or `out`.
proof fn lemma_moved(procs: Seq<Proc>, k: int, out: Proc, i: int)
    requires
        0 <= k < procs.len(),
        0 <= i < procs.len(),
    ensures
        procs.remove(k).push(out)[i] == if i < k {
            procs[i]
        } else if i < procs.len() - 1 {
            procs[i + 1]
        } else {
            out
        },
{
}

/// Part of [`lemma_table_block`].
proof fn lemma_table_block_ids(
    pid: u32,
    ppid: u32,
    procs: Seq<Proc>,
    zombies: Seq<Zombie>,
    next_pid: u32,
    frames: FrameAllocator,
    memory: Memory,
    files: Files,
    fs: Fs,
    kernel: ISet<u64>,
    k: int,
    out: Proc,
    files2: Files,
)
    requires
        table_ok(pid, ppid, procs, zombies, next_pid, frames, memory, files, fs, kernel),
        0 <= k < procs.len(),
        memory.wf(),
        memory.fits(frames),
        files.wf(),
        files2.wf(),
        out.pid == pid,
        out.ppid == ppid,
        out.memory == memory,
        out.fds.wf(),
        fs.is_dir(out.cwd as int),
        forall|d: int| 0 <= d < MAX_FDS ==> #[trigger] out.fds.fd(d) == files.fd(d),
        forall|i: int| 0 <= i < MAX_FDS ==> #[trigger] out.fds.held(i) == files.held(i),
        forall|i: int| 0 <= i < MAX_FDS ==> #[trigger] files2.file(i) == files.file(i),
        forall|i: int|
            0 <= i < MAX_FDS ==> #[trigger] files2.others(i) == files.others(i) + files.held(i)
                - procs[k].fds.held(i),
    ensures
        ids_ok(procs[k].pid, procs.remove(k).push(out), zombies, next_pid),
{
    reveal(ids_ok);
    let p = procs[k];
    let rest = procs.remove(k);
    let procs2 = rest.push(out);
    let n = procs.len();
    assert(procs2.len() == n);
    assert forall|i: int| 0 <= i < n implies #[trigger] procs2[i] == if i < k {
        procs[i]
    } else if i < n - 1 {
        procs[i + 1]
    } else {
        out
    } by {
        lemma_moved(procs, k, out, i);
    }
    assert forall|i: int| 0 <= i < n implies 1 <= #[trigger] procs2[i].pid < next_pid
        && procs2[i].pid != p.pid by {}
    assert forall|i: int, l: int|
        0 <= i < n && 0 <= l < n && i != l implies #[trigger] procs2[i].pid
        != #[trigger] procs2[l].pid by {}
    assert forall|i: int, l: int|
        0 <= i < n && 0 <= l < zombies.len() implies #[trigger] procs2[i].pid
        != #[trigger] zombies[l].pid by {}
    assert forall|l: int| 0 <= l < zombies.len() implies 1 <= #[trigger] zombies[l].pid < next_pid
        && zombies[l].pid != p.pid by {}
}

/// Part of [`lemma_table_block`].
proof fn lemma_table_block_parents(
    pid: u32,
    ppid: u32,
    procs: Seq<Proc>,
    zombies: Seq<Zombie>,
    next_pid: u32,
    frames: FrameAllocator,
    memory: Memory,
    files: Files,
    fs: Fs,
    kernel: ISet<u64>,
    k: int,
    out: Proc,
    files2: Files,
)
    requires
        table_ok(pid, ppid, procs, zombies, next_pid, frames, memory, files, fs, kernel),
        0 <= k < procs.len(),
        memory.wf(),
        memory.fits(frames),
        files.wf(),
        files2.wf(),
        out.pid == pid,
        out.ppid == ppid,
        out.memory == memory,
        out.fds.wf(),
        fs.is_dir(out.cwd as int),
        forall|d: int| 0 <= d < MAX_FDS ==> #[trigger] out.fds.fd(d) == files.fd(d),
        forall|i: int| 0 <= i < MAX_FDS ==> #[trigger] out.fds.held(i) == files.held(i),
        forall|i: int| 0 <= i < MAX_FDS ==> #[trigger] files2.file(i) == files.file(i),
        forall|i: int|
            0 <= i < MAX_FDS ==> #[trigger] files2.others(i) == files.others(i) + files.held(i)
                - procs[k].fds.held(i),
    ensures
        parents_ok(procs[k].pid, procs[k].ppid, procs.remove(k).push(out), zombies),
{
    reveal(parents_ok);
    let p = procs[k];
    let rest = procs.remove(k);
    let procs2 = rest.push(out);
    let n = procs.len();
    assert(procs2.len() == n);
    assert forall|i: int| 0 <= i < n implies #[trigger] procs2[i] == if i < k {
        procs[i]
    } else if i < n - 1 {
        procs[i + 1]
    } else {
        out
    } by {
        lemma_moved(procs, k, out, i);
    }
    // The same processes are alive.
    assert forall|x: u32| #[trigger] procs::alive(pid, procs, x) implies procs::alive(
        p.pid,
        procs2,
        x,
    ) by {
        if x == pid {
            assert(procs2[n - 1].pid == x);
        } else if x != p.pid {
            let i = choose|i: int| 0 <= i < n && #[trigger] procs[i].pid == x;
            if i < k {
                assert(procs2[i] == procs[i]);
            } else {
                assert(i != k);
                assert(procs2[i - 1] == procs[i]);
            }
        }
    }
    assert forall|i: int| 0 <= i < n implies #[trigger] procs2[i].pid == INIT || procs2[i].ppid
        != procs2[i].pid && procs::alive(p.pid, procs2, procs2[i].ppid) by {
        if i < n - 1 {
            let o = if i < k {
                i
            } else {
                i + 1
            };
            assert(procs2[i] == procs[o]);
            if procs[o].pid != INIT {
                assert(procs::alive(pid, procs, procs[o].ppid));
            }
        } else if pid != INIT {
            assert(procs::alive(pid, procs, ppid));
        }
    }
    assert forall|l: int| 0 <= l < zombies.len() implies procs::alive(
        p.pid,
        procs2,
        #[trigger] zombies[l].ppid,
    ) by {
        assert(procs::alive(pid, procs, zombies[l].ppid));
    }
    if p.pid != INIT {
        assert(procs::alive(pid, procs, p.ppid));
    }
}

/// Part of [`lemma_table_block`].
#[verifier::spinoff_prover]
proof fn lemma_table_block_memory(
    pid: u32,
    ppid: u32,
    procs: Seq<Proc>,
    zombies: Seq<Zombie>,
    next_pid: u32,
    frames: FrameAllocator,
    memory: Memory,
    files: Files,
    fs: Fs,
    kernel: ISet<u64>,
    k: int,
    out: Proc,
    files2: Files,
)
    requires
        table_ok(pid, ppid, procs, zombies, next_pid, frames, memory, files, fs, kernel),
        0 <= k < procs.len(),
        memory.wf(),
        memory.fits(frames),
        files.wf(),
        files2.wf(),
        out.pid == pid,
        out.ppid == ppid,
        out.memory == memory,
        out.fds.wf(),
        fs.is_dir(out.cwd as int),
        forall|d: int| 0 <= d < MAX_FDS ==> #[trigger] out.fds.fd(d) == files.fd(d),
        forall|i: int| 0 <= i < MAX_FDS ==> #[trigger] out.fds.held(i) == files.held(i),
        forall|i: int| 0 <= i < MAX_FDS ==> #[trigger] files2.file(i) == files.file(i),
        forall|i: int|
            0 <= i < MAX_FDS ==> #[trigger] files2.others(i) == files.others(i) + files.held(i)
                - procs[k].fds.held(i),
    ensures
        memory_ok(procs.remove(k).push(out), frames, procs[k].memory, fs, kernel),
{
    reveal(memory_ok);
    let p = procs[k];
    let rest = procs.remove(k);
    let procs2 = rest.push(out);
    let n = procs.len();
    assert(procs2.len() == n);
    assert forall|i: int| 0 <= i < n implies #[trigger] procs2[i] == if i < k {
        procs[i]
    } else if i < n - 1 {
        procs[i + 1]
    } else {
        out
    } by {
        lemma_moved(procs, k, out, i);
    }
    // Frames.
    assert forall|i: int| 0 <= i < n implies (#[trigger] procs2[i]).memory.wf()
        && procs2[i].memory.fits(frames) && fs.is_dir(procs2[i].cwd as int) by {}
    assert forall|i: int, f: u64|
        0 <= i < n && #[trigger] procs2[i].memory.owns(f) implies !p.memory.owns(f)
        && !kernel.contains(f) by {
        if i == n - 1 {
            assert(procs2[i].memory == memory);
            if kernel.contains(f) {
                assert(memory.others(frames).contains(f));
                memory.lemma_others_def(frames, f);
            }
        } else {
            let o = if i < k {
                i
            } else {
                i + 1
            };
            assert(procs2[i] == procs[o]);
        }
    }
    assert forall|i: int, l: int, f: u64|
        0 <= i < n && 0 <= l < n && i != l && #[trigger] procs2[i].memory.owns(
            f,
        ) implies !#[trigger] procs2[l].memory.owns(f) by {
        if i < n - 1 && l < n - 1 {
            let o = if i < k {
                i
            } else {
                i + 1
            };
            let q = if l < k {
                l
            } else {
                l + 1
            };
            assert(procs2[i] == procs[o] && procs2[l] == procs[q]);
        } else if i < n - 1 {
            let o = if i < k {
                i
            } else {
                i + 1
            };
            assert(procs2[i] == procs[o]);
        } else {
            let q = if l < k {
                l
            } else {
                l + 1
            };
            assert(procs2[l] == procs[q]);
        }
    }
    assert forall|f: u64| #[trigger]
        p.memory.others(frames).contains(f) <==> kernel.contains(f) || procs::owned_by(
            procs2,
            f,
        ) by {
        p.memory.lemma_others_def(frames, f);
        memory.lemma_others_def(frames, f);
        if memory.owns(f) {
            memory.lemma_owns_allocated(frames, f);
            assert(procs2[n - 1].memory.owns(f));
        }
        if procs::owned_by(procs, f) {
            let i = choose|i: int| 0 <= i < n && #[trigger] procs[i].memory.owns(f);
            if i != k {
                let o = if i < k {
                    i
                } else {
                    i - 1
                };
                assert(procs2[o] == procs[i]);
            }
        }
        if procs::owned_by(procs2, f) {
            let i = choose|i: int| 0 <= i < n && #[trigger] procs2[i].memory.owns(f);
            if i < n - 1 {
                let o = if i < k {
                    i
                } else {
                    i + 1
                };
                assert(procs2[i] == procs[o]);
                assert(procs::owned_by(procs, f));
                procs[o].memory.lemma_owns_allocated(frames, f);
            }
        }
    }
}

/// Part of [`lemma_table_block`].
proof fn lemma_table_block_fds(
    pid: u32,
    ppid: u32,
    procs: Seq<Proc>,
    zombies: Seq<Zombie>,
    next_pid: u32,
    frames: FrameAllocator,
    memory: Memory,
    files: Files,
    fs: Fs,
    kernel: ISet<u64>,
    k: int,
    out: Proc,
    files2: Files,
)
    requires
        table_ok(pid, ppid, procs, zombies, next_pid, frames, memory, files, fs, kernel),
        0 <= k < procs.len(),
        memory.wf(),
        memory.fits(frames),
        files.wf(),
        files2.wf(),
        out.pid == pid,
        out.ppid == ppid,
        out.memory == memory,
        out.fds.wf(),
        fs.is_dir(out.cwd as int),
        forall|d: int| 0 <= d < MAX_FDS ==> #[trigger] out.fds.fd(d) == files.fd(d),
        forall|i: int| 0 <= i < MAX_FDS ==> #[trigger] out.fds.held(i) == files.held(i),
        forall|i: int| 0 <= i < MAX_FDS ==> #[trigger] files2.file(i) == files.file(i),
        forall|i: int|
            0 <= i < MAX_FDS ==> #[trigger] files2.others(i) == files.others(i) + files.held(i)
                - procs[k].fds.held(i),
    ensures
        fds_ok(procs.remove(k).push(out), files2),
{
    reveal(fds_ok);
    let p = procs[k];
    let rest = procs.remove(k);
    let procs2 = rest.push(out);
    let n = procs.len();
    assert(procs2.len() == n);
    assert forall|i: int| 0 <= i < n implies #[trigger] procs2[i] == if i < k {
        procs[i]
    } else if i < n - 1 {
        procs[i + 1]
    } else {
        out
    } by {
        lemma_moved(procs, k, out, i);
    }
    // Open files.
    assert forall|i: int, d: int|
        0 <= i < n && 0 <= d < MAX_FDS && #[trigger] procs2[i].fds.fd(
            d,
        ) is Some implies procs2[i].fds.fd(d).unwrap().file < MAX_FDS && files2.file(
        procs2[i].fds.fd(d).unwrap().file as int,
    ) is Some by {
        if i == n - 1 {
            files.lemma_fd_open(d);
        } else {
            let o = if i < k {
                i
            } else {
                i + 1
            };
            assert(procs2[i] == procs[o]);
        }
    }
    assert forall|i: int| 0 <= i < MAX_FDS implies #[trigger] files2.others(i) == procs::shared(
        procs2,
        i,
    ) by {
        procs::lemma_shared_remove(procs, k, i);
        procs::lemma_shared_push(rest, out, i);
    }
}

/// Blocking the running process in `wait4` and running process `k` keeps
/// [`table_ok`].
proof fn lemma_table_block(
    pid: u32,
    ppid: u32,
    procs: Seq<Proc>,
    zombies: Seq<Zombie>,
    next_pid: u32,
    frames: FrameAllocator,
    memory: Memory,
    files: Files,
    fs: Fs,
    kernel: ISet<u64>,
    k: int,
    out: Proc,
    files2: Files,
)
    requires
        table_ok(pid, ppid, procs, zombies, next_pid, frames, memory, files, fs, kernel),
        0 <= k < procs.len(),
        memory.wf(),
        memory.fits(frames),
        files.wf(),
        files2.wf(),
        out.pid == pid,
        out.ppid == ppid,
        out.memory == memory,
        out.fds.wf(),
        fs.is_dir(out.cwd as int),
        forall|d: int| 0 <= d < MAX_FDS ==> #[trigger] out.fds.fd(d) == files.fd(d),
        forall|i: int| 0 <= i < MAX_FDS ==> #[trigger] out.fds.held(i) == files.held(i),
        forall|i: int| 0 <= i < MAX_FDS ==> #[trigger] files2.file(i) == files.file(i),
        forall|i: int|
            0 <= i < MAX_FDS ==> #[trigger] files2.others(i) == files.others(i) + files.held(i)
                - procs[k].fds.held(i),
    ensures
        table_ok(
            procs[k].pid,
            procs[k].ppid,
            procs.remove(k).push(out),
            zombies,
            next_pid,
            frames,
            procs[k].memory,
            files2,
            fs,
            kernel,
        ),
{
    lemma_table_block_ids(
        pid,
        ppid,
        procs,
        zombies,
        next_pid,
        frames,
        memory,
        files,
        fs,
        kernel,
        k,
        out,
        files2,
    );
    lemma_table_block_parents(
        pid,
        ppid,
        procs,
        zombies,
        next_pid,
        frames,
        memory,
        files,
        fs,
        kernel,
        k,
        out,
        files2,
    );
    lemma_table_block_memory(
        pid,
        ppid,
        procs,
        zombies,
        next_pid,
        frames,
        memory,
        files,
        fs,
        kernel,
        k,
        out,
        files2,
    );
    lemma_table_block_fds(
        pid,
        ppid,
        procs,
        zombies,
        next_pid,
        frames,
        memory,
        files,
        fs,
        kernel,
        k,
        out,
        files2,
    );
}

/// Part of [`lemma_table_exit`].
proof fn lemma_table_exit_ids(
    pid: u32,
    ppid: u32,
    procs: Seq<Proc>,
    zombies: Seq<Zombie>,
    next_pid: u32,
    frames: FrameAllocator,
    memory: Memory,
    files: Files,
    fs: Fs,
    kernel: ISet<u64>,
    status: u16,
    pgid: u32,
    k: int,
    files1: Files,
    files2: Files,
    fb: FrameAllocator,
)
    requires
        table_ok(pid, ppid, procs, zombies, next_pid, frames, memory, files, fs, kernel),
        pid != INIT,
        0 <= k < procs.len(),
        memory.wf(),
        memory.fits(frames),
        files.wf(),
        files1.wf(),
        files1.none_open(),
        super::files::same_others(files, files1),
        files2.wf(),
        forall|i: int| 0 <= i < MAX_FDS ==> #[trigger] files2.file(i) == files1.file(i),
        forall|i: int|
            0 <= i < MAX_FDS ==> #[trigger] files2.others(i) == files1.others(i) + files1.held(i)
                - procs[k].fds.held(i),
        fb.wf(),
        fb.frames() == frames.frames(),
        fb.allocated() == memory.others(frames),
    ensures
        ({
            let rp = procs::adopt_procs(procs, pid);
            let zs = procs::adopt_zombies(zombies, pid).push(Zombie { pid, ppid, status, pgid });
            ids_ok(rp[k].pid, rp.remove(k), zs, next_pid)
        }),
{
    reveal(ids_ok);
    let rp = procs::adopt_procs(procs, pid);
    let zs = procs::adopt_zombies(zombies, pid).push(Zombie { pid, ppid, status, pgid });
    let procs2 = rp.remove(k);
    let p = procs[k];
    let n = procs.len();
    let m = zombies.len();
    assert forall|i: int| 0 <= i < n - 1 implies #[trigger] procs2[i] == procs::adopted(
        procs[if i < k {
            i
        } else {
            i + 1
        }],
        pid,
    ) by {}
    assert forall|l: int| 0 <= l < m + 1 implies #[trigger] zs[l] == if l < m {
        procs::adopted_zombie(zombies[l], pid)
    } else {
        Zombie { pid, ppid, status, pgid }
    } by {}
    assert(rp[k].pid == p.pid && rp[k].memory == p.memory && rp[k].fds == p.fds);
    // IDs.
    assert forall|i: int| 0 <= i < n - 1 implies 1 <= #[trigger] procs2[i].pid < next_pid
        && procs2[i].pid != p.pid by {
        let o = if i < k {
            i
        } else {
            i + 1
        };
        assert(procs2[i].pid == procs[o].pid);
    }
    assert forall|i: int, l: int|
        0 <= i < n - 1 && 0 <= l < n - 1 && i != l implies #[trigger] procs2[i].pid
        != #[trigger] procs2[l].pid by {
        let o = if i < k {
            i
        } else {
            i + 1
        };
        let q = if l < k {
            l
        } else {
            l + 1
        };
        assert(procs2[i].pid == procs[o].pid && procs2[l].pid == procs[q].pid);
    }
    assert forall|l: int| 0 <= l < m + 1 implies 1 <= #[trigger] zs[l].pid < next_pid && zs[l].pid
        != p.pid by {}
    assert forall|i: int, l: int|
        0 <= i < m + 1 && 0 <= l < m + 1 && i != l implies #[trigger] zs[i].pid
        != #[trigger] zs[l].pid by {}
    assert forall|i: int, l: int| 0 <= i < n - 1 && 0 <= l < m + 1 implies #[trigger] procs2[i].pid
        != #[trigger] zs[l].pid by {
        let o = if i < k {
            i
        } else {
            i + 1
        };
        assert(procs2[i].pid == procs[o].pid);
    }
}

/// Part of [`lemma_table_exit`].
#[verifier::spinoff_prover]
proof fn lemma_table_exit_parents(
    pid: u32,
    ppid: u32,
    procs: Seq<Proc>,
    zombies: Seq<Zombie>,
    next_pid: u32,
    frames: FrameAllocator,
    memory: Memory,
    files: Files,
    fs: Fs,
    kernel: ISet<u64>,
    status: u16,
    pgid: u32,
    k: int,
    files1: Files,
    files2: Files,
    fb: FrameAllocator,
)
    requires
        table_ok(pid, ppid, procs, zombies, next_pid, frames, memory, files, fs, kernel),
        pid != INIT,
        0 <= k < procs.len(),
        memory.wf(),
        memory.fits(frames),
        files.wf(),
        files1.wf(),
        files1.none_open(),
        super::files::same_others(files, files1),
        files2.wf(),
        forall|i: int| 0 <= i < MAX_FDS ==> #[trigger] files2.file(i) == files1.file(i),
        forall|i: int|
            0 <= i < MAX_FDS ==> #[trigger] files2.others(i) == files1.others(i) + files1.held(i)
                - procs[k].fds.held(i),
        fb.wf(),
        fb.frames() == frames.frames(),
        fb.allocated() == memory.others(frames),
    ensures
        ({
            let rp = procs::adopt_procs(procs, pid);
            let zs = procs::adopt_zombies(zombies, pid).push(Zombie { pid, ppid, status, pgid });
            parents_ok(rp[k].pid, rp[k].ppid, rp.remove(k), zs)
        }),
{
    reveal(parents_ok);
    reveal(ids_ok);
    let rp = procs::adopt_procs(procs, pid);
    let zs = procs::adopt_zombies(zombies, pid).push(Zombie { pid, ppid, status, pgid });
    let procs2 = rp.remove(k);
    let p = procs[k];
    let n = procs.len();
    let m = zombies.len();
    assert forall|i: int| 0 <= i < n - 1 implies #[trigger] procs2[i] == procs::adopted(
        procs[if i < k {
            i
        } else {
            i + 1
        }],
        pid,
    ) by {}
    assert forall|l: int| 0 <= l < m + 1 implies #[trigger] zs[l] == if l < m {
        procs::adopted_zombie(zombies[l], pid)
    } else {
        Zombie { pid, ppid, status, pgid }
    } by {}
    assert(rp[k].pid == p.pid && rp[k].memory == p.memory && rp[k].fds == p.fds);
    // Alive now: the processes that were, but `pid`.
    assert forall|x: u32| #[trigger] procs::alive(pid, procs, x) && x != pid implies procs::alive(
        p.pid,
        procs2,
        x,
    ) by {
        if x != p.pid {
            let i = choose|i: int| 0 <= i < n && #[trigger] procs[i].pid == x;
            assert(i != k);
            let o = if i < k {
                i
            } else {
                i - 1
            };
            assert(procs2[o].pid == x);
        }
    }
    assert forall|x: u32| #[trigger] procs::alive(p.pid, procs2, x) implies procs::alive(
        pid,
        procs,
        x,
    ) && x != pid by {
        if x == p.pid {
            assert(procs[k].pid == x);
        } else {
            let i = choose|i: int| 0 <= i < n - 1 && #[trigger] procs2[i].pid == x;
            let o = if i < k {
                i
            } else {
                i + 1
            };
            assert(procs[o].pid == x);
        }
    }
    assert(procs::alive(pid, procs, INIT));
    // Parents.
    assert forall|i: int| 0 <= i < n - 1 implies #[trigger] procs2[i].pid == INIT || procs2[i].ppid
        != procs2[i].pid && procs::alive(p.pid, procs2, procs2[i].ppid) by {
        let o = if i < k {
            i
        } else {
            i + 1
        };
        assert(procs2[i] == procs::adopted(procs[o], pid));
        if procs[o].pid != INIT && procs[o].ppid != pid {
            assert(procs::alive(pid, procs, procs[o].ppid));
        }
    }
    assert forall|l: int| 0 <= l < m + 1 implies procs::alive(
        p.pid,
        procs2,
        #[trigger] zs[l].ppid,
    ) by {
        if l < m {
            if zombies[l].ppid != pid {
                assert(procs::alive(pid, procs, zombies[l].ppid));
            }
        } else {
            assert(procs::alive(pid, procs, ppid));
        }
    }
    if p.pid != INIT && p.ppid != pid {
        assert(procs::alive(pid, procs, p.ppid));
    }
}

/// Part of [`lemma_table_exit`].
proof fn lemma_table_exit_memory(
    pid: u32,
    ppid: u32,
    procs: Seq<Proc>,
    zombies: Seq<Zombie>,
    next_pid: u32,
    frames: FrameAllocator,
    memory: Memory,
    files: Files,
    fs: Fs,
    kernel: ISet<u64>,
    status: u16,
    pgid: u32,
    k: int,
    files1: Files,
    files2: Files,
    fb: FrameAllocator,
)
    requires
        table_ok(pid, ppid, procs, zombies, next_pid, frames, memory, files, fs, kernel),
        pid != INIT,
        0 <= k < procs.len(),
        memory.wf(),
        memory.fits(frames),
        files.wf(),
        files1.wf(),
        files1.none_open(),
        super::files::same_others(files, files1),
        files2.wf(),
        forall|i: int| 0 <= i < MAX_FDS ==> #[trigger] files2.file(i) == files1.file(i),
        forall|i: int|
            0 <= i < MAX_FDS ==> #[trigger] files2.others(i) == files1.others(i) + files1.held(i)
                - procs[k].fds.held(i),
        fb.wf(),
        fb.frames() == frames.frames(),
        fb.allocated() == memory.others(frames),
    ensures
        procs[k].memory.fits(fb),
        ({
            let rp = procs::adopt_procs(procs, pid);
            let zs = procs::adopt_zombies(zombies, pid).push(Zombie { pid, ppid, status, pgid });
            memory_ok(rp.remove(k), fb, procs[k].memory, fs, kernel)
        }),
{
    reveal(memory_ok);
    let rp = procs::adopt_procs(procs, pid);
    let zs = procs::adopt_zombies(zombies, pid).push(Zombie { pid, ppid, status, pgid });
    let procs2 = rp.remove(k);
    let p = procs[k];
    let n = procs.len();
    let m = zombies.len();
    assert forall|i: int| 0 <= i < n - 1 implies #[trigger] procs2[i] == procs::adopted(
        procs[if i < k {
            i
        } else {
            i + 1
        }],
        pid,
    ) by {}
    assert forall|l: int| 0 <= l < m + 1 implies #[trigger] zs[l] == if l < m {
        procs::adopted_zombie(zombies[l], pid)
    } else {
        Zombie { pid, ppid, status, pgid }
    } by {}
    assert(rp[k].pid == p.pid && rp[k].memory == p.memory && rp[k].fds == p.fds);
    // Frames: the exiting process's are free, and the others fit.
    assert forall|i: int| 0 <= i < n implies (#[trigger] procs[i]).memory.fits(fb) by {
        assert forall|f: u64| #[trigger] procs[i].memory.owns(f) implies fb.allocated().contains(
            f,
        ) by {
            assert(procs::owned_by(procs, f));
            assert(memory.others(frames).contains(f));
        }
        procs[i].memory.lemma_refit(frames, fb);
    }
    assert forall|i: int| 0 <= i < n - 1 implies (#[trigger] procs2[i]).memory.wf()
        && procs2[i].memory.fits(fb) && fs.is_dir(procs2[i].cwd as int) by {
        let o = if i < k {
            i
        } else {
            i + 1
        };
        assert(procs2[i].memory == procs[o].memory);
    }
    assert forall|i: int, f: u64|
        0 <= i < n - 1 && #[trigger] procs2[i].memory.owns(f) implies !p.memory.owns(f)
        && !kernel.contains(f) by {
        let o = if i < k {
            i
        } else {
            i + 1
        };
        assert(procs2[i].memory == procs[o].memory);
    }
    assert forall|i: int, l: int, f: u64|
        0 <= i < n - 1 && 0 <= l < n - 1 && i != l && #[trigger] procs2[i].memory.owns(
            f,
        ) implies !#[trigger] procs2[l].memory.owns(f) by {
        let o = if i < k {
            i
        } else {
            i + 1
        };
        let q = if l < k {
            l
        } else {
            l + 1
        };
        assert(procs2[i].memory == procs[o].memory && procs2[l].memory == procs[q].memory);
    }
    assert forall|f: u64| #[trigger]
        p.memory.others(fb).contains(f) <==> kernel.contains(f) || procs::owned_by(procs2, f) by {
        p.memory.lemma_others_def(fb, f);
        memory.lemma_others_def(frames, f);
        if procs::owned_by(procs, f) {
            let i = choose|i: int| 0 <= i < n && #[trigger] procs[i].memory.owns(f);
            if i != k {
                let o = if i < k {
                    i
                } else {
                    i - 1
                };
                assert(procs2[o].memory == procs[i].memory);
            }
        }
        if procs::owned_by(procs2, f) {
            let i = choose|i: int| 0 <= i < n - 1 && #[trigger] procs2[i].memory.owns(f);
            let o = if i < k {
                i
            } else {
                i + 1
            };
            assert(procs2[i].memory == procs[o].memory);
            assert(procs::owned_by(procs, f));
        }
        if kernel.contains(f) {
            assert(!p.memory.owns(f));
        }
    }
}

/// Part of [`lemma_table_exit`].
proof fn lemma_table_exit_fds(
    pid: u32,
    ppid: u32,
    procs: Seq<Proc>,
    zombies: Seq<Zombie>,
    next_pid: u32,
    frames: FrameAllocator,
    memory: Memory,
    files: Files,
    fs: Fs,
    kernel: ISet<u64>,
    status: u16,
    pgid: u32,
    k: int,
    files1: Files,
    files2: Files,
    fb: FrameAllocator,
)
    requires
        table_ok(pid, ppid, procs, zombies, next_pid, frames, memory, files, fs, kernel),
        pid != INIT,
        0 <= k < procs.len(),
        memory.wf(),
        memory.fits(frames),
        files.wf(),
        files1.wf(),
        files1.none_open(),
        super::files::same_others(files, files1),
        files2.wf(),
        forall|i: int| 0 <= i < MAX_FDS ==> #[trigger] files2.file(i) == files1.file(i),
        forall|i: int|
            0 <= i < MAX_FDS ==> #[trigger] files2.others(i) == files1.others(i) + files1.held(i)
                - procs[k].fds.held(i),
        fb.wf(),
        fb.frames() == frames.frames(),
        fb.allocated() == memory.others(frames),
    ensures
        ({
            let rp = procs::adopt_procs(procs, pid);
            let zs = procs::adopt_zombies(zombies, pid).push(Zombie { pid, ppid, status, pgid });
            fds_ok(rp.remove(k), files2)
        }),
{
    reveal(fds_ok);
    let rp = procs::adopt_procs(procs, pid);
    let zs = procs::adopt_zombies(zombies, pid).push(Zombie { pid, ppid, status, pgid });
    let procs2 = rp.remove(k);
    let p = procs[k];
    let n = procs.len();
    let m = zombies.len();
    assert forall|i: int| 0 <= i < n - 1 implies #[trigger] procs2[i] == procs::adopted(
        procs[if i < k {
            i
        } else {
            i + 1
        }],
        pid,
    ) by {}
    assert forall|l: int| 0 <= l < m + 1 implies #[trigger] zs[l] == if l < m {
        procs::adopted_zombie(zombies[l], pid)
    } else {
        Zombie { pid, ppid, status, pgid }
    } by {}
    assert(rp[k].pid == p.pid && rp[k].memory == p.memory && rp[k].fds == p.fds);
    // Open files: the exiting process's references are gone.
    assert forall|i: int| 0 <= i < MAX_FDS implies #[trigger] files1.held(i) == 0 by {
        files1.lemma_none_held(i);
    }
    assert forall|i: int, d: int|
        0 <= i < n - 1 && 0 <= d < MAX_FDS && #[trigger] procs2[i].fds.fd(
            d,
        ) is Some implies procs2[i].fds.fd(d).unwrap().file < MAX_FDS && files2.file(
        procs2[i].fds.fd(d).unwrap().file as int,
    ) is Some by {
        let o = if i < k {
            i
        } else {
            i + 1
        };
        assert(procs2[i].fds == procs[o].fds);
        let g = procs[o].fds.fd(d).unwrap().file as int;
        procs[o].fds.lemma_held(d);
        assert forall|j: int| 0 <= j < n implies (#[trigger] procs[j]).fds.wf() by {}
        procs::lemma_shared_bound(procs, g);
        files1.lemma_shared_open(g);
    }
    assert forall|i: int| 0 <= i < MAX_FDS implies #[trigger] files2.others(i) == procs::shared(
        procs2,
        i,
    ) by {
        procs::lemma_shared_remove(procs, k, i);
        assert forall|j: int| 0 <= j < n - 1 implies (#[trigger] procs2[j]).fds == procs.remove(
            k,
        )[j].fds by {
            let o = if j < k {
                j
            } else {
                j + 1
            };
            assert(procs.remove(k)[j] == procs[o]);
        }
        procs::lemma_shared_same(procs2, procs.remove(k), i);
    }
}

/// The exit of the running process, which is not init, keeps
/// [`table_ok`]: it joins the zombies, its children go to init, and
/// process `k` runs.
proof fn lemma_table_exit(
    pid: u32,
    ppid: u32,
    procs: Seq<Proc>,
    zombies: Seq<Zombie>,
    next_pid: u32,
    frames: FrameAllocator,
    memory: Memory,
    files: Files,
    fs: Fs,
    kernel: ISet<u64>,
    status: u16,
    pgid: u32,
    k: int,
    files1: Files,
    files2: Files,
    fb: FrameAllocator,
)
    requires
        table_ok(pid, ppid, procs, zombies, next_pid, frames, memory, files, fs, kernel),
        pid != INIT,
        0 <= k < procs.len(),
        memory.wf(),
        memory.fits(frames),
        files.wf(),
        files1.wf(),
        files1.none_open(),
        super::files::same_others(files, files1),
        files2.wf(),
        forall|i: int| 0 <= i < MAX_FDS ==> #[trigger] files2.file(i) == files1.file(i),
        forall|i: int|
            0 <= i < MAX_FDS ==> #[trigger] files2.others(i) == files1.others(i) + files1.held(i)
                - procs[k].fds.held(i),
        fb.wf(),
        fb.frames() == frames.frames(),
        fb.allocated() == memory.others(frames),
    ensures
        procs[k].memory.fits(fb),
        ({
            let rp = procs::adopt_procs(procs, pid);
            let zs = procs::adopt_zombies(zombies, pid).push(Zombie { pid, ppid, status, pgid });
            table_ok(
                rp[k].pid,
                rp[k].ppid,
                rp.remove(k),
                zs,
                next_pid,
                fb,
                procs[k].memory,
                files2,
                fs,
                kernel,
            )
        }),
{
    lemma_table_exit_ids(
        pid,
        ppid,
        procs,
        zombies,
        next_pid,
        frames,
        memory,
        files,
        fs,
        kernel,
        status,
        pgid,
        k,
        files1,
        files2,
        fb,
    );
    lemma_table_exit_parents(
        pid,
        ppid,
        procs,
        zombies,
        next_pid,
        frames,
        memory,
        files,
        fs,
        kernel,
        status,
        pgid,
        k,
        files1,
        files2,
        fb,
    );
    lemma_table_exit_memory(
        pid,
        ppid,
        procs,
        zombies,
        next_pid,
        frames,
        memory,
        files,
        fs,
        kernel,
        status,
        pgid,
        k,
        files1,
        files2,
        fb,
    );
    lemma_table_exit_fds(
        pid,
        ppid,
        procs,
        zombies,
        next_pid,
        frames,
        memory,
        files,
        fs,
        kernel,
        status,
        pgid,
        k,
        files1,
        files2,
        fb,
    );
}

#[verifier::spinoff_prover]
fn fork(state: &mut KernelState, args: [u64; 6]) -> (actions: Vec<Action>)
    requires
        old(state).wf(),
    ensures
        final(state).wf(),
        same_tree(*old(state), *final(state)),
        final(state).tty() == old(state).tty(),
        clone_spec(*old(state), *final(state), args, actions@),
{
    let mut actions = Vec::new();
    proof {
        reveal(ids_ok);
        reveal(parents_ok);
        reveal(memory_ok);
        reveal(fds_ok);
    }
    let flags = args[0];
    let rest = flags & !0xffu64;
    if flags & 0xff != SIGCHLD || (rest != 0 && rest != 0x4100) {
        actions.push(Action::Return(-EINVAL));
        return actions;
    }
    if state.procs.len() + state.zombies.len() + 1 >= MAX_PROCS || state.next_pid == u32::MAX {
        actions.push(Action::Return(-EAGAIN));
        return actions;
    }
    let ghost a = *state;
    proof {
        reveal(ids_ok);
        reveal(parents_ok);
        reveal(memory_ok);
        reveal(fds_ok);
        assert forall|k: int| 0 <= k < a.procs@.len() implies (
        #[trigger] a.procs@[k]).fds.wf() by {}
        assert forall|i: int| 0 <= i < MAX_FDS implies a.files.others(i) + a.files.held(i)
            <= MAX_SHARED by {
            super::procs::lemma_shared_bound(a.procs@, i);
            a.files.lemma_bound(i);
            assert(a.procs@.len() * MAX_FDS <= MAX_PROCS * MAX_FDS) by (nonlinear_arith)
                requires
                    a.procs@.len() < MAX_PROCS,
            ;
        }
    }
    match state.memory.copy(&mut state.frames) {
        None => {
            proof {
                assert forall|f: u64| #[trigger]
                    state.memory.others(state.frames).contains(f) == a.memory.others(
                        a.frames,
                    ).contains(f) by {
                    state.memory.lemma_others_def(state.frames, f);
                    a.memory.lemma_others_def(a.frames, f);
                }
                assert(state.memory.others(state.frames) =~= a.memory.others(a.frames));
                lemma_table_memory(
                    a.pid,
                    a.ppid,
                    a.procs@,
                    a.zombies@,
                    a.next_pid,
                    a.frames,
                    a.memory,
                    a.files,
                    a.fs,
                    a.kernel@,
                    state.frames,
                    state.memory,
                );
            }
            actions.push(Action::Return(-ENOMEM));
            proof {
                assert(actions@ =~= seq![Action::Return((-ENOMEM) as i64)]);
            }
            actions
        },
        Some((memory, copies)) => {
            let ghost fb = state.frames;
            let fds = state.files.fork();
            let c = state.next_pid;
            state.next_pid = c + 1;
            let child = Proc {
                pid: c,
                ppid: state.pid,
                wait: None,
                uid: state.uid,
                euid: state.euid,
                gid: state.gid,
                egid: state.egid,
                blocked: state.blocked,
                memory,
                fds,
                cwd: state.cwd,
                sigactions: state.sigactions,
                job: Job { execed: false, ..state.job },
                // As Linux's fork leaves the child none pending.
                signals: 0,
                stopped: None,
                continued: false,
            };
            let ghost kid = child;
            state.procs.push(child);
            actions.push(Action::Fork { pid: c, sp: args[1], copies });
            actions.push(Action::Return(c as i64));
            proof {
                lemma_table_fork(
                    a.pid,
                    a.ppid,
                    a.procs@,
                    a.zombies@,
                    a.next_pid,
                    a.frames,
                    a.memory,
                    a.files,
                    a.fs,
                    a.kernel@,
                    fb,
                    state.files,
                    kid,
                );
                assert(state.procs@ =~= a.procs@.push(kid));
                assert(state.procs@.drop_last() =~= a.procs@);
                assert(file::files_ok(state.fs, state.files));
                assert(super::memory::pairs(a.memory, kid.memory, copies@));
                lemma_signals_push(a.signals, a.blocked, a.sigactions@, a.pid, a.procs@, kid);
            }
            actions
        },
    }
}

/// Collects zombie `j`, a child of the running process, for a `wait4` that
/// writes the status to `status`, then the resource usage to `rusage`,
/// unless null.
fn collect(state: &mut KernelState, j: usize, status: u64, rusage: u64) -> (actions: Vec<Action>)
    requires
        old(state).wf(),
        j < old(state).zombies@.len(),
    ensures
        final(state).wf(),
        same_fs(*old(state), *final(state)),
        final(state).tty() == old(state).tty(),
        final(state).zombies() == old(state).zombies().remove(j as int),
        same_running(*old(state), *final(state)),
        collected(old(state).zombies()[j as int], status, rusage, final(state).pending(), actions@),
        gone(*final(state), old(state).zombies()[j as int].pid),
{
    let ghost a = *state;
    proof {
        lemma_table_reap(
            a.pid,
            a.ppid,
            a.procs@,
            a.zombies@,
            a.next_pid,
            a.frames,
            a.memory,
            a.files,
            a.fs,
            a.kernel@,
            j as int,
        );
    }
    let z = state.zombies.remove(j);
    report_status(state, z, status, rusage)
}

/// Has `wait4` report `z`: writes its status to `status`, then zeros to
/// `rusage`, then returns its ID, as [`collected`] says.
fn report_status(state: &mut KernelState, z: Zombie, status: u64, rusage: u64) -> (actions: Vec<
    Action,
>)
    requires
        old(state).wf(),
    ensures
        final(state).wf(),
        same_fs(*old(state), *final(state)),
        final(state).tty() == old(state).tty(),
        final(state).zombies() == old(state).zombies(),
        same_running(*old(state), *final(state)),
        collected(z, status, rusage, final(state).pending(), actions@),
{
    let mut actions = Vec::new();
    if status != 0 {
        state.pending = Pending::WaitStatus { pid: z.pid, rusage };
        let mut bytes = Vec::new();
        bytes.push((z.status & 0xff) as u8);
        bytes.push((z.status >> 8u16) as u8);
        bytes.push(0u8);
        bytes.push(0u8);
        assert(bytes@ =~= exit_status(z.status));
        actions.push(Action::CopyToUser { address: status, bytes });
    } else if rusage != 0 {
        state.pending = Pending::WaitUsage { pid: z.pid };
        actions.push(Action::CopyToUser { address: rusage, bytes: zeros(RUSAGE_SIZE as usize) });
    } else {
        state.pending = Pending::Nothing;
        actions.push(Action::Return(z.pid as i64));
    }
    actions
}

/// Has `wait4` report stopped process `k`, as [`stop_report`] says, once.
fn report_stop(state: &mut KernelState, k: usize, status: u64, rusage: u64) -> (actions: Vec<
    Action,
>)
    requires
        old(state).wf(),
        k < old(state).procs().len(),
        old(state).procs()[k as int].stopped is Some,
    ensures
        final(state).wf(),
        same_fs(*old(state), *final(state)),
        final(state).tty() == old(state).tty(),
        final(state).procs() == old(state).procs().update(
            k as int,
            procs::reported(old(state).procs()[k as int]),
        ),
        final(state).zombies() == old(state).zombies(),
        same_but_procs(*old(state), *final(state)),
        collected(
            stop_report(old(state).procs()[k as int]),
            status,
            rusage,
            final(state).pending(),
            actions@,
        ),
{
    let ghost a = *state;
    let mut q = state.procs.remove(k);
    let st = q.stopped.unwrap();
    q.stopped = Some(procs::Stop { waited: true, ..st });
    let z = Zombie {
        pid: q.pid,
        ppid: q.ppid,
        status: ((st.sig as u16) << 8u16) | 0x7f,
        pgid: q.job.pgid,
    };
    let ghost r = q;
    state.procs.insert(k, q);
    proof {
        assert(state.procs@ =~= a.procs@.update(k as int, r));
        lemma_table_reshape(
            a.pid,
            a.ppid,
            a.procs@,
            a.zombies@,
            a.next_pid,
            a.frames,
            a.memory,
            a.files,
            a.fs,
            a.kernel@,
            state.procs@,
        );
        reveal(signals_ok);
        lemma_signals_update(a.signals, a.blocked, a.sigactions@, a.pid, a.procs@, k as int, r);
        assert(z == stop_report(a.procs()[k as int]));
    }
    report_status(state, z, status, rusage)
}

/// Has `wait4` report process `k`, which continued, as [`cont_report`]
/// says, once.
fn report_cont(state: &mut KernelState, k: usize, status: u64, rusage: u64) -> (actions: Vec<
    Action,
>)
    requires
        old(state).wf(),
        k < old(state).procs().len(),
    ensures
        final(state).wf(),
        same_fs(*old(state), *final(state)),
        final(state).tty() == old(state).tty(),
        final(state).procs() == old(state).procs().update(
            k as int,
            Proc { continued: false, ..old(state).procs()[k as int] },
        ),
        final(state).zombies() == old(state).zombies(),
        same_but_procs(*old(state), *final(state)),
        collected(
            cont_report(old(state).procs()[k as int]),
            status,
            rusage,
            final(state).pending(),
            actions@,
        ),
{
    let ghost a = *state;
    let mut q = state.procs.remove(k);
    q.continued = false;
    let z = Zombie { pid: q.pid, ppid: q.ppid, status: 0xffff, pgid: q.job.pgid };
    let ghost r = q;
    state.procs.insert(k, q);
    proof {
        assert(state.procs@ =~= a.procs@.update(k as int, r));
        lemma_table_reshape(
            a.pid,
            a.ppid,
            a.procs@,
            a.zombies@,
            a.next_pid,
            a.frames,
            a.memory,
            a.files,
            a.fs,
            a.kernel@,
            state.procs@,
        );
        reveal(signals_ok);
        lemma_signals_update(a.signals, a.blocked, a.sigactions@, a.pid, a.procs@, k as int, r);
        assert(z == cont_report(a.procs()[k as int]));
    }
    report_status(state, z, status, rusage)
}

/// Resumes the running process, which was not running: if it was blocked in
/// `wait4` on `wait`, it collects the first zombie it waits for.
fn resume(state: &mut KernelState, wait: Option<WaitFor>) -> (actions: Vec<Action>)
    requires
        old(state).wf(),
        old(state).pending() == Pending::Nothing,
        wait matches Some(w) ==> (w.on is Children ==> procs::zombie_for(
            old(state).zombies(),
            old(state).pid(),
            w.want,
        ) || next_caught(
            old(state).signals(),
            old(state).blocked(),
            old(state).sigactions(),
            1,
        ) is Some || w.woke),
    ensures
        final(state).wf(),
        same_fs(*old(state), *final(state)),
        final(state).tty() == old(state).tty(),
        same_running(*old(state), *final(state)),
        resumed(old(state).zombies(), old(state).pid(), wait, *final(state), actions@),
{
    let w = match wait {
        None => {
            return Vec::new();
        },
        Some(w) => w,
    };
    let c = next_caught_of(state.signals, state.blocked, &state.sigactions);
    match w.on {
        procs::On::Children => {},
        procs::On::Console { ready, .. } => {
            let mut actions = Vec::new();
            let r = match c {
                Some(s) => if !(ready && state.tty.has_line()) && state.sigactions[(s
                    - 1) as usize].flags & SA_RESTART == 0 {
                    Action::Return(-EINTR)
                } else {
                    Action::Restart
                },
                None => Action::Restart,
            };
            actions.push(r);
            return actions;
        },
        procs::On::Pipe { ready } => {
            let mut actions = Vec::new();
            let r = match c {
                Some(s) => if !ready && state.sigactions[(s - 1) as usize].flags & SA_RESTART == 0 {
                    Action::Return(-EINTR)
                } else {
                    Action::Restart
                },
                None => Action::Restart,
            };
            actions.push(r);
            return actions;
        },
        procs::On::Sleep { deadline, expired } => {
            let mut actions = Vec::new();
            if expired {
                actions.push(Action::Return(0));
            } else if c.is_some() {
                actions.push(Action::Return(-EINTR));
            } else {
                state.pending = Pending::Sleeping { deadline };
                actions.push(Action::SleepUntil(deadline));
            }
            return actions;
        },
        procs::On::Poll { fds, nfds, end, ready, expired } => {
            let mut actions = Vec::new();
            if !(ready || expired) && c.is_some() {
                actions.push(Action::Return(-EINTR));
            } else if nfds == 0 && expired {
                actions.push(
                    Action::Return(
                        if fds <= USER_LIMIT {
                            0
                        } else {
                            -EFAULT
                        },
                    ),
                );
            } else if nfds == 0 {
                state.pollfds = Vec::new();
                state.pending = Pending::Polling { fds, end };
                actions.push(
                    match end {
                        None => Action::Block,
                        Some(d) => Action::SleepUntil(d),
                    },
                );
            } else if !(nfds <= MAX_FDS as u64 && fds <= USER_LIMIT && 8 * nfds <= USER_LIMIT
                - fds) {
                actions.push(Action::Return(-EFAULT));
            } else {
                state.pending = Pending::PollAgain { fds, nfds, end, expired };
                actions.push(
                    Action::CopyFromUser { address: fds, len: 8 * nfds, to: Sink::Kernel },
                );
            }
            return actions;
        },
    }
    {
        match procs::find_zombie(state.zombies.as_slice(), state.pid, w.want) {
            Some(j) => collect(state, j, w.status, w.rusage),
            None => {
                let mut actions = Vec::new();
                state.saved = w.saved;
                match next_caught_of(state.signals, state.blocked, &state.sigactions) {
                    Some(s) => {
                        if w.restart && state.sigactions[(s - 1) as usize].flags & SA_RESTART != 0 {
                            actions.push(Action::Restart);
                        } else {
                            actions.push(Action::Return(-EINTR));
                        }
                    },
                    None => actions.push(Action::Restart),
                }
                actions
            },
        }
    }
}

/// Whether `b` is `a` once process `k`, which is not running, runs in place
/// of the running process, which waits on `w`, last among the others.
pub open spec fn switched(a: KernelState, b: KernelState, k: int, w: Option<WaitFor>) -> bool {
    let o = b.procs().last();
    &&& runs(b, a.procs()[k])
    &&& b.procs().len() == a.procs().len() && b.procs().drop_last() == a.procs().remove(k)
    &&& o.pid == a.pid() && o.ppid == a.ppid() && o.wait == w
    &&& (o.uid, o.euid, o.gid, o.egid) == a.ids() && o.blocked == a.blocked()
    &&& o.memory == a.memory() && o.cwd == a.cwd() && o.sigactions@ == a.sigactions()
    &&& o.job == a.job() && o.signals == a.signals() && o.stopped is None
    &&& o.continued == a.continued()
    &&& forall|d: int| 0 <= d < MAX_FDS ==> #[trigger] o.fds.fd(d) == a.files().fd(d)
    &&& b.zombies() == a.zombies() && b.next_pid() == a.next_pid() && b.ctty() == a.ctty()
    &&& b.pending() == Pending::Nothing && b.ticks() == 0
}

/// Runs process `k` in place of the running process, which waits on `w`,
/// as [`switched`] says; returns process `k`'s ID, and what it waits on.
fn switch_to(state: &mut KernelState, k: usize, w: Option<WaitFor>) -> (r: (u32, Option<WaitFor>))
    requires
        old(state).wf(),
        k < old(state).procs().len(),
    ensures
        final(state).wf(),
        same_fs(*old(state), *final(state)),
        final(state).tty() == old(state).tty(),
        switched(*old(state), *final(state), k as int, w),
        final(state).pollfds() == old(state).pollfds(),
        r.0 == old(state).procs()[k as int].pid && r.1 == old(state).procs()[k as int].wait,
{
    let ghost a = *state;
    proof {
        lemma_table_stored(
            a.pid,
            a.ppid,
            a.procs@,
            a.zombies@,
            a.next_pid,
            a.frames,
            a.memory,
            a.files,
            a.fs,
            a.kernel@,
            k as int,
        );
    }
    let ghost p = a.procs@[k as int];
    let Proc {
        pid,
        ppid,
        wait,
        uid,
        euid,
        gid,
        egid,
        blocked,
        memory,
        fds,
        cwd,
        sigactions,
        job,
        signals,
        stopped: _,
        continued,
    } = state.procs.remove(k);
    let mut m = memory;
    core::mem::swap(&mut state.memory, &mut m);
    let out_fds = state.files.switch(fds);
    let out = Proc {
        pid: state.pid,
        ppid: state.ppid,
        wait: w,
        uid: state.uid,
        euid: state.euid,
        gid: state.gid,
        egid: state.egid,
        blocked: state.blocked,
        memory: m,
        fds: out_fds,
        cwd: state.cwd,
        sigactions: state.sigactions,
        job: state.job,
        signals: state.signals,
        stopped: None,
        continued: state.continued,
    };
    let ghost o = out;
    state.procs.push(out);
    state.pid = pid;
    state.ppid = ppid;
    state.uid = uid;
    state.euid = euid;
    state.gid = gid;
    state.egid = egid;
    state.blocked = blocked;
    state.cwd = cwd;
    state.sigactions = sigactions;
    state.job = job;
    state.continued = continued;
    state.signals = signals;
    state.ticks = 0;
    state.pending = Pending::Nothing;
    state.segments = Vec::new();
    proof {
        lemma_table_block(
            a.pid,
            a.ppid,
            a.procs@,
            a.zombies@,
            a.next_pid,
            a.frames,
            a.memory,
            a.files,
            a.fs,
            a.kernel@,
            k as int,
            o,
            state.files,
        );
        assert(state.procs@ =~= a.procs@.remove(k as int).push(o));
        assert(state.procs@.drop_last() =~= a.procs@.remove(k as int));
        assert forall|i: int| 0 <= i < MAX_FDS implies #[trigger] state.files.file(i)
            == a.files.file(i) by {}
        assert(file::files_ok(state.fs, state.files));
        lemma_signals_switch(a.signals, a.blocked, a.sigactions@, a.pid, a.procs@, k as int, o);
    }
    (pid, wait)
}

/// Blocks the running process in `wait4` on `w`, and runs the first process
/// that may run; with none, halts.
fn block(state: &mut KernelState, w: Option<WaitFor>) -> (actions: Vec<Action>)
    requires
        old(state).wf(),
    ensures
        final(state).wf(),
        same_fs(*old(state), *final(state)),
        final(state).tty() == old(state).tty(),
        block_spec(*old(state), *final(state), w, actions@),
        !(forall|k: int|
            0 <= k < old(state).procs().len() ==> !procs::runnable(
                #[trigger] old(state).procs()[k],
                old(state).zombies(),
            )) ==> final(state).ticks() == 0,
{
    reveal(procs::caught);
    let k = match procs::pick(state.procs.as_slice(), state.zombies.as_slice()) {
        Some(k) => k,
        None => {
            let mut actions = Vec::new();
            actions.push(Action::Halt);
            return actions;
        },
    };
    let ghost a = *state;
    let ghost p = a.procs@[k as int];
    let (pid, wait) = switch_to(state, k, w);
    let mut actions = Vec::new();
    actions.push(Action::Switch { pid, save: true });
    let ghost mid = *state;
    let mut rest = resume(state, wait);
    let ghost r = rest@;
    actions.append(&mut rest);
    proof {
        assert(actions@.drop_first() =~= r);
        assert(wait == p.wait && pid == p.pid);
        assert(procs::picked(a.procs(), a.zombies(), k as int));
        assert(!procs::none_picked(a.procs(), a.zombies()));
        assert(procs::picked(a.procs(), a.zombies(), k as int) && runs(*state, a.procs()[k as int])
            && state.procs().len() == a.procs().len() && state.procs().drop_last()
            == a.procs().remove(k as int) && state.procs().last().pid == a.pid()
            && state.procs().last().wait == w && state.procs().last().memory == a.memory()
            && state.next_pid() == a.next_pid() && actions@.len() >= 1 && actions@[0]
            == Action::Switch { pid: a.procs()[k as int].pid, save: true } && resumed(
            a.zombies(),
            a.procs()[k as int].pid,
            a.procs()[k as int].wait,
            *state,
            actions@.drop_first(),
        ));
    }
    actions
}

fn wait4(state: &mut KernelState, args: [u64; 6]) -> (actions: Vec<Action>)
    requires
        old(state).wf(),
    ensures
        final(state).wf(),
        same_fs(*old(state), *final(state)),
        final(state).tty() == old(state).tty(),
        wait4_spec(*old(state), *final(state), args, actions@),
{
    reveal(wait4_spec);
    let want = procs::want_of(args[0] as i32, state.job.pgid);
    let (status, options, rusage) = (args[1], args[2] & 0xffff_ffff, args[3]);
    let mut actions = Vec::new();
    if options & !WAIT_OPTIONS != 0 {
        actions.push(Action::Return(-EINVAL));
        return actions;
    }
    if let Some(j) = procs::find_zombie(state.zombies.as_slice(), state.pid, want) {
        return collect(state, j, status, rusage);
    }
    if options & WUNTRACED != 0 {
        if let Some(k) = procs::find_stop(state.procs.as_slice(), state.pid, want) {
            return report_stop(state, k, status, rusage);
        }
    }
    if options & WCONTINUED != 0 {
        if let Some(k) = procs::find_cont(state.procs.as_slice(), state.pid, want) {
            return report_cont(state, k, status, rusage);
        }
    }
    if !procs::has_proc(state.procs.as_slice(), state.pid, want) {
        actions.push(Action::Return(-ECHILD));
        return actions;
    }
    if options & WNOHANG != 0 {
        actions.push(Action::Return(0));
        return actions;
    }
    block(
        state,
        Some(
            WaitFor {
                want,
                status,
                rusage,
                restart: true,
                saved: None,
                on: procs::On::Children,
                woke: false,
            },
        ),
    )
}

/// The pending signals `signals` of a process that blocks `blocked`, with
/// `actions`, init if `init`, once a child of it ends: `SIGCHLD` sent, as
/// Linux's `do_notify_parent` sends it, and [`sent`] says.
/// shortcut: a parent that ignores SIGCHLD, or asks SA_NOCLDWAIT, still
/// gets zombies, which Linux would reap at once; reap them when a program
/// relies on it.
pub open spec fn chld(signals: u64, blocked: u64, actions: Seq<SigAction>, init: bool) -> u64 {
    sent(signals, discards(blocked, actions, init, SIGCHLD), SIGCHLD)
}

/// The pending `signals` of a process that blocks `blocked`, with
/// `actions`, init if `init`, once a child of it ends, or, if `stop`, stops
/// or continues: [`chld`], as Linux's `do_notify_parent` and
/// `do_notify_parent_cldstop` send it, but none for a stop or a continue if
/// its action for `SIGCHLD` has `SA_NOCLDSTOP`.
pub open spec fn cld(
    signals: u64,
    blocked: u64,
    actions: Seq<SigAction>,
    init: bool,
    stop: bool,
) -> u64 {
    if stop && actions[SIGCHLD - 1].flags & SA_NOCLDSTOP != 0 {
        signals
    } else {
        chld(signals, blocked, actions, init)
    }
}

/// Process `p`, once a child of it ends, or, if `stop`, stops or continues.
pub open spec fn notified(p: Proc, stop: bool) -> Proc {
    Proc {
        signals: cld(p.signals, p.blocked, p.sigactions@, p.pid == INIT, stop),
        wait: if stop {
            woke_wait(p.wait)
        } else {
            p.wait
        },
        ..p
    }
}

/// Wait `wait`, once a child stopped or continued: a `wait4`'s wakes, as
/// Linux's `do_notify_parent_cldstop` wakes the parent, to look at its
/// children again; not `rt_sigsuspend`'s, which waits for no child.
pub open spec fn woke_wait(wait: Option<WaitFor>) -> Option<WaitFor> {
    match wait {
        Some(w) => if w.on is Children && !(w.want is Nothing) {
            Some(WaitFor { woke: true, ..w })
        } else {
            wait
        },
        None => wait,
    }
}

/// `procs`, once a child of process `ppid` ends, or, if `stop`, stops or
/// continues.
pub open spec fn notify(procs: Seq<Proc>, ppid: u32, stop: bool) -> Seq<Proc> {
    procs.map_values(
        |p: Proc|
            if p.pid == ppid {
                notified(p, stop)
            } else {
                p
            },
    )
}

/// Whether `b` is `a` once a child of process `ppid` ends, or, if `stop`,
/// stops or continues: `ppid`, running or not, gets `SIGCHLD`, as [`cld`]
/// says.
pub open spec fn told(a: KernelState, b: KernelState, ppid: u32, stop: bool) -> bool {
    &&& b.procs() == notify(a.procs(), ppid, stop)
    &&& b.signals() == if a.pid() == ppid {
        cld(a.signals(), a.blocked(), a.sigactions(), a.pid() == INIT, stop)
    } else {
        a.signals()
    }
    &&& b.pid() == a.pid() && b.ppid() == a.ppid() && b.ids() == a.ids()
    &&& b.blocked() == a.blocked() && b.memory() == a.memory() && b.cwd() == a.cwd()
    &&& b.sigactions() == a.sigactions() && b.job() == a.job() && b.next_pid() == a.next_pid()
    &&& b.pending() == a.pending() && b.ticks() == a.ticks() && b.zombies() == a.zombies()
    &&& b.ctty() == a.ctty()
    &&& forall|d: int| 0 <= d < MAX_FDS ==> #[trigger] b.files().fd(d) == a.files().fd(d)
}

/// Sending SIGCHLD, which is ignored by default, keeps the signals settled.
proof fn lemma_settled_chld(signals: u64, blocked: u64, actions: Seq<SigAction>, init: bool)
    requires
        settled(signals, blocked, actions, init),
    ensures
        settled(chld(signals, blocked, actions, init), blocked, actions, init),
{
    let s2 = chld(signals, blocked, actions, init);
    if !discards(blocked, actions, init, SIGCHLD) {
        assert forall|g: u64|
            1 <= g <= NSIG && #[trigger] (s2 & !blocked & sig_bit(g)) != 0 implies catches(
            actions[g - 1].handler,
        ) || (actions[g - 1].handler == SIG_DFL.handler && stops(g) && !init) by {
            let (x, y) = ((SIGCHLD - 1) as u64, (g - 1) as u64);
            assert(s2 & !blocked & sig_bit(g) == (signals | (1u64 << x)) & !blocked & (1u64 << y));
            assert(((signals | (1u64 << x)) & !blocked & (1u64 << y)) != 0 ==> (x == y && blocked
                & (1u64 << x) == 0) || (signals & !blocked & (1u64 << y)) != 0) by (bit_vector)
                requires
                    x < 64,
                    y < 64,
            ;
            if g != SIGCHLD {
                assert(signals & !blocked & sig_bit(g) != 0);
            }
        }
    }
}

/// Sends `SIGCHLD` to process `ppid`, running or not, as [`told`] says, for
/// a child that ends, or, if `stop`, stops or continues.
fn notify_parent(state: &mut KernelState, ppid: u32, stop: bool)
    requires
        old(state).wf(),
    ensures
        final(state).wf(),
        same_fs(*old(state), *final(state)),
        final(state).tty() == old(state).tty(),
        told(*old(state), *final(state), ppid, stop),
        final(state).pollfds() == old(state).pollfds(),
{
    let ghost a = *state;
    proof {
        reveal(ids_ok);
    }
    if state.pid == ppid {
        let drop = discards_of(state.blocked, &state.sigactions, state.pid == INIT, SIGCHLD);
        if !(stop && state.sigactions[(SIGCHLD - 1) as usize].flags & SA_NOCLDSTOP != 0) {
            state.signals = sent_of(state.signals, drop, SIGCHLD);
        }
        proof {
            reveal(signals_ok);
            lemma_settled_chld(a.signals, a.blocked, a.sigactions@, a.pid == INIT);
            assert forall|j: int| 0 <= j < a.procs@.len() implies #[trigger] a.procs@[j].pid
                != ppid by {}
            assert(notify(a.procs(), ppid, stop) =~= a.procs());
        }
        return;
    }
    match procs::index_of(&state.procs, ppid) {
        None => {
            proof {
                assert(notify(a.procs(), ppid, stop) =~= a.procs());
            }
        },
        Some(j) => {
            let ghost before = state.procs@;
            let mut q = state.procs.remove(j);
            let drop = discards_of(q.blocked, &q.sigactions, q.pid == INIT, SIGCHLD);
            if !(stop && q.sigactions[(SIGCHLD - 1) as usize].flags & SA_NOCLDSTOP != 0) {
                q.signals = sent_of(q.signals, drop, SIGCHLD);
            }
            if stop {
                if let Some(w) = q.wait {
                    if matches!(w.on, procs::On::Children)
                        && !matches!(w.want, procs::Want::Nothing) {
                        q.wait = Some(WaitFor { woke: true, ..w });
                    }
                }
            }
            let ghost r = q;
            state.procs.insert(j, q);
            proof {
                assert(state.procs@ =~= before.update(j as int, r));
                assert(r == notified(before[j as int], stop));
                assert forall|i: int|
                    0 <= i < before.len() && i != j implies #[trigger] before[i].pid != ppid by {
                    assert(before[i].pid != before[j as int].pid);
                }
                assert(state.procs@ =~= notify(before, ppid, stop));
                lemma_table_reshape(
                    a.pid,
                    a.ppid,
                    before,
                    a.zombies@,
                    a.next_pid,
                    a.frames,
                    a.memory,
                    a.files,
                    a.fs,
                    a.kernel@,
                    state.procs@,
                );
                reveal(signals_ok);
                lemma_settled_chld(
                    before[j as int].signals,
                    before[j as int].blocked,
                    before[j as int].sigactions@,
                    before[j as int].pid == INIT,
                );
                lemma_signals_update(
                    a.signals,
                    a.blocked,
                    a.sigactions@,
                    a.pid,
                    before,
                    j as int,
                    r,
                );
            }
        },
    }
}

/// Whether `b` is `a` once its running process, which is not init, ends
/// with `status`, and process `k` runs in its place: the running process
/// becomes a zombie, its children go to init, its memory and descriptors
/// go, and the console no longer controls its session if it led it.
pub open spec fn torn_down(a: KernelState, b: KernelState, k: int, status: u16) -> bool {
    let zs = procs::adopt_zombies(a.zombies(), a.pid()).push(
        Zombie { pid: a.pid(), ppid: a.ppid(), status, pgid: a.job().pgid },
    );
    let rp = procs::adopt_procs(a.procs(), a.pid());
    &&& runs(b, rp[k]) && b.procs() == rp.remove(k) && b.zombies() == zs
    &&& b.next_pid() == a.next_pid() && b.ctty() == released(a)
    &&& b.pending() == Pending::Nothing && b.ticks() == 0
}

/// Whether the running process may have process ends happen around it in
/// pending state `p`: in user code, or waiting on the console, a sleep,
/// `ppoll`, or `rt_sigsuspend`, or writing a read's or `ppoll`'s results.
pub open spec fn sends_ok(p: Pending) -> bool {
    p is Nothing || p is ConsoleRead || p is ConsoleOut || p is Sleeping || p is Polling
        || p is PollOut || p is Suspended || p is PipeWait
}

/// Whether the running process, in pending state `p`, waits on what a
/// caught signal interrupts: the console, a sleep, `ppoll`, or
/// `rt_sigsuspend`.
/// shortcut: an interrupted sleep does not write the time left, as Linux
/// does to `nanosleep`'s `rem`.
pub open spec fn interruptible(p: Pending) -> bool {
    p is ConsoleRead || p is Sleeping || p is Polling || p is Suspended || p is PipeWait
}

/// Whether `b` is `a` once process `k`, which is not running, ends with
/// `status`: it becomes a zombie, its children go to init, the running
/// process among them, its memory and descriptors go, and the console no
/// longer controls its session if it led it; the running process goes on.
pub open spec fn reaped(a: KernelState, b: KernelState, k: int, status: u16) -> bool {
    let p = a.procs()[k];
    &&& b.procs() == procs::adopt_procs(notify(a.procs(), p.ppid, false).remove(k), p.pid)
    &&& b.zombies() == procs::adopt_zombies(a.zombies(), p.pid).push(
        Zombie { pid: p.pid, ppid: p.ppid, status, pgid: p.job.pgid },
    )
    &&& b.ppid() == if a.ppid() == p.pid {
        INIT
    } else {
        a.ppid()
    }
    &&& b.ctty() == if a.ctty() matches Some(c) && c.sid == p.pid && p.job.sid == p.pid {
        None
    } else {
        a.ctty()
    }
    &&& b.pid() == a.pid() && b.ids() == a.ids() && b.blocked() == a.blocked()
    &&& b.memory() == a.memory() && b.cwd() == a.cwd() && b.sigactions() == a.sigactions()
    &&& b.job() == a.job() && b.next_pid() == a.next_pid()
    &&& b.signals() == if a.pid() == p.ppid {
        chld(a.signals(), a.blocked(), a.sigactions(), a.pid() == INIT)
    } else {
        a.signals()
    }
    &&& b.pending() == a.pending() && b.ticks() == a.ticks()
    &&& forall|d: int| 0 <= d < MAX_FDS ==> #[trigger] b.files().fd(d) == a.files().fd(d)
}

/// The signal that ends process `p` once its pending signals are
/// delivered, if one does.
pub open spec fn fatal_of(p: Proc) -> Option<u64> {
    delivery(p.signals, p.blocked, p.sigactions@, p.pid == INIT, 1).1
}

/// What signal `sig`, from the running process of `a` to `who`, does, from
/// process `k` on, to each process of `procs` `who` selects and allows:
/// the signal is sent, as [`sent`] says, and delivered, as [`delivery`]
/// says; a process it ends ends there, as [`reaped`] says, and the others
/// keep what delivery leaves pending. Returns the processes, the zombies,
/// the running process's parent, the console's session, and the IDs of
/// those ended, after `done`.
pub open spec fn kill_from(
    a: KernelState,
    who: Who,
    sig: u64,
    procs: Seq<Proc>,
    zombies: Seq<Zombie>,
    ppid: u32,
    ctty: Option<Ctty>,
    signals: u64,
    k: int,
    done: Seq<u32>,
) -> (Seq<Proc>, Seq<Zombie>, u32, Option<Ctty>, u64, Seq<u32>)
    decreases procs.len() - k,
{
    if k < 0 || k >= procs.len() {
        (procs, zombies, ppid, ctty, signals, done)
    } else {
        let p = procs[k];
        if !(who_selects(a, who, p.pid, p.job.pgid) && who_allows(a, who, p.uid, p.euid)) {
            kill_from(a, who, sig, procs, zombies, ppid, ctty, signals, k + 1, done)
        } else if p.stopped is Some && sig != SIGKILL && sig != SIGCONT {
            // A stopped process holds it until it continues.
            let st = p.stopped.unwrap();
            let held = sent(st.held, discards(p.blocked, p.sigactions@, p.pid == INIT, sig), sig);
            kill_from(
                a,
                who,
                sig,
                procs.update(k, Proc { stopped: Some(procs::Stop { held, ..st }), ..p }),
                zombies,
                ppid,
                ctty,
                signals,
                k + 1,
                done,
            )
        } else {
            let init = p.pid == INIT;
            // SIGCONT gives a stopped process what it held.
            let pending = if sig == SIGCONT && p.stopped is Some {
                p.signals | p.stopped.unwrap().held
            } else {
                p.signals
            };
            let (rest, fatal) = delivery(
                sent(pending, discards(p.blocked, p.sigactions@, init, sig), sig),
                p.blocked,
                p.sigactions@,
                init,
                1,
            );
            match fatal {
                // It may stop or continue, its parent told.
                None => {
                    let (q, tell) = stop_cont(
                        p,
                        sig,
                        rest,
                        orphan_group(a.pid(), ppid, a.job(), procs, p.job.pgid),
                    );
                    kill_from(
                        a,
                        who,
                        sig,
                        if tell {
                            notify(procs.update(k, q), p.ppid, true)
                        } else {
                            procs.update(k, q)
                        },
                        zombies,
                        ppid,
                        ctty,
                        if tell && p.ppid == a.pid() {
                            cld(signals, a.blocked(), a.sigactions(), a.pid() == INIT, true)
                        } else {
                            signals
                        },
                        k + 1,
                        done,
                    )
                },
                Some(s) => kill_from(
                    a,
                    who,
                    sig,
                    procs::adopt_procs(notify(procs, p.ppid, false).remove(k), p.pid),
                    procs::adopt_zombies(zombies, p.pid).push(
                        Zombie { pid: p.pid, ppid: p.ppid, status: s as u16, pgid: p.job.pgid },
                    ),
                    if ppid == p.pid {
                        INIT
                    } else {
                        ppid
                    },
                    if ctty matches Some(c) && c.sid == p.pid && p.job.sid == p.pid {
                        None
                    } else {
                        ctty
                    },
                    // The caller gets SIGCHLD for a child it ends.
                    if p.ppid == a.pid() {
                        chld(signals, a.blocked(), a.sigactions(), a.pid() == INIT)
                    } else {
                        signals
                    },
                    k,
                    done.push(p.pid),
                ),
            }
        }
    }
}

/// Init is never ended by a signal.
proof fn lemma_delivery_init(signals: u64, blocked: u64, actions: Seq<SigAction>, from: u64)
    ensures
        delivery(signals, blocked, actions, true, from).1 is None,
    decreases 65 - from as int,
{
    if from != 0 && from <= NSIG {
        if signals & !blocked & sig_bit(from) == 0 {
            lemma_delivery_init(signals, blocked, actions, (from + 1) as u64);
        } else {
            let h = actions[from - 1].handler;
            if h == SIG_IGN || h == SIG_DFL.handler {
                lemma_delivery_init(signals & !sig_bit(from), blocked, actions, (from + 1) as u64);
            } else {
                lemma_delivery_init(signals, blocked, actions, (from + 1) as u64);
            }
        }
    }
}

/// Ends process `k`, which is not running, with `status`, as [`reaped`]
/// says.
#[verifier::spinoff_prover]
fn reap(state: &mut KernelState, k: usize, status: u16)
    requires
        old(state).wf(),
        k < old(state).procs().len(),
        old(state).procs()[k as int].pid != INIT,
        sends_ok(old(state).pending()),
    ensures
        final(state).wf(),
        same_fs(*old(state), *final(state)),
        final(state).tty() == old(state).tty(),
        final(state).pollfds() == old(state).pollfds(),
        reaped(*old(state), *final(state), k as int, status),
{
    let ghost a = *state;
    let ticks = state.ticks;
    let pending = state.pending;
    let ppid = state.procs[k].ppid;
    proof {
        reveal(parents_ok);
        assert(a.procs()[k as int].ppid != a.procs()[k as int].pid);
    }
    notify_parent(state, ppid, false);
    let ghost n = *state;
    let _ = switch_to(state, k, None);
    let ghost m = *state;
    let j = state.procs.len() - 1;
    let _ = teardown(state, j, status);
    state.ticks = ticks;
    state.pending = pending;
    proof {
        let p = a.procs()[k as int];
        assert(n.procs()[k as int] == p);
        let o = m.procs().last();
        let s1 = n.procs().remove(k as int);
        assert(m.procs() =~= s1.push(o));
        let rp = procs::adopt_procs(m.procs(), p.pid);
        assert(rp =~= procs::adopt_procs(s1, p.pid).push(procs::adopted(o, p.pid)));
        assert(rp.remove(j as int) =~= procs::adopt_procs(s1, p.pid));
        assert(m.pid() == p.pid && m.ppid() == p.ppid && m.job() == p.job);
        assert(o.pid == n.pid() && o.signals == n.signals());
    }
}

/// Ends the running process with `status`, and runs process `k` in its
/// place, as [`torn_down`] says; returns what process `k` waits on.
fn teardown(state: &mut KernelState, k: usize, status: u16) -> (w: Option<WaitFor>)
    requires
        old(state).wf(),
        old(state).pid() != INIT,
        k < old(state).procs().len(),
    ensures
        final(state).wf(),
        same_fs(*old(state), *final(state)),
        final(state).tty() == old(state).tty(),
        torn_down(*old(state), *final(state), k as int, status),
        final(state).pollfds() == old(state).pollfds(),
        w == old(state).procs()[k as int].wait,
{
    let zs = {
        let mut zs = procs::adopt_zombies_of(state.zombies.as_slice(), state.pid);
        zs.push(Zombie { pid: state.pid, ppid: state.ppid, status, pgid: state.job.pgid });
        zs
    };
    let ghost a = *state;
    proof {
        lemma_table_stored(
            a.pid,
            a.ppid,
            a.procs@,
            a.zombies@,
            a.next_pid,
            a.frames,
            a.memory,
            a.files,
            a.fs,
            a.kernel@,
            k as int,
        );
    }
    file::close_all(&state.fs, &mut state.files);
    let ghost files1 = state.files;
    proof {
        assert forall|i: int| 0 <= i < MAX_FDS implies #[trigger] files1.held(i) == 0 by {
            files1.lemma_none_held(i);
        }
        let g = a.procs@[k as int].fds;
        assert forall|d: int| 0 <= d < MAX_FDS && #[trigger] g.fd(d) is Some implies files1.file(
            g.fd(d).unwrap().file as int,
        ) is Some by {
            let i = g.fd(d).unwrap().file as int;
            g.lemma_held(d);
            files1.lemma_shared_open(i);
        }
    }
    if state.job.sid == state.pid {
        if let Some(c) = state.ctty {
            if c.sid == state.pid {
                state.ctty = None;
            }
        }
    }
    assert(state.ctty == released(a));
    procs::adopt(&mut state.procs, state.pid);
    state.zombies = zs;
    let ghost rp = state.procs@;
    let Proc {
        pid,
        ppid,
        wait,
        uid,
        euid,
        gid,
        egid,
        blocked,
        memory,
        fds,
        cwd,
        sigactions,
        job,
        signals,
        stopped: _,
        continued,
    } = state.procs.remove(k);
    let mut m = memory;
    core::mem::swap(&mut state.memory, &mut m);
    let _ = state.files.switch(fds);
    let ghost files2 = state.files;
    m.release(&mut state.frames);
    state.pid = pid;
    state.ppid = ppid;
    state.uid = uid;
    state.euid = euid;
    state.gid = gid;
    state.egid = egid;
    state.blocked = blocked;
    state.cwd = cwd;
    state.sigactions = sigactions;
    state.job = job;
    state.continued = continued;
    state.signals = signals;
    state.ticks = 0;
    state.pending = Pending::Nothing;
    state.segments = Vec::new();
    proof {
        lemma_table_exit(
            a.pid,
            a.ppid,
            a.procs@,
            a.zombies@,
            a.next_pid,
            a.frames,
            a.memory,
            a.files,
            a.fs,
            a.kernel@,
            status,
            a.job.pgid,
            k as int,
            files1,
            files2,
            state.frames,
        );
        assert(state.procs@ =~= rp.remove(k as int));
        assert forall|i: int| 0 <= i < MAX_FDS implies #[trigger] state.files.file(i)
            == files1.file(i) by {}
        assert(rp[k as int] == procs::adopted(a.procs@[k as int], a.pid));
        assert(wait == a.procs@[k as int].wait && pid == a.procs@[k as int].pid);
        assert(file::files_ok(state.fs, state.files));
        lemma_signals_retire(a.signals, a.blocked, a.sigactions@, a.pid, a.procs@, k as int);
    }
    proof {
        let rps = procs::adopt_procs(a.procs@, a.pid);
        assert(rps == rp);
        assert(runs(*state, rps[k as int]));
    }
    wait
}

/// Ends the running process, not init, with `status`, as [`exit_spec`]
/// says.
fn exit_process(state: &mut KernelState, status: u16) -> (actions: Vec<Action>)
    requires
        old(state).wf(),
        old(state).pid() != INIT,
    ensures
        final(state).wf(),
        same_fs(*old(state), *final(state)),
        final(state).tty() == old(state).tty(),
        exit_spec(*old(state), *final(state), status, actions@),
{
    reveal(exit_spec);
    let ghost a = *state;
    let mut ended: Vec<u32> = Vec::new();
    let mut actions: Vec<Action> = Vec::new();
    hang_ups(state, Ghost(a), &mut ended, &mut actions);
    let ghost h = *state;
    let ghost head = actions@;
    let mut rest = leave(state, status);
    let ghost r = rest@;
    actions.append(&mut rest);
    proof {
        let reaps = ended@.map_values(|pid: u32| Action::Reap(pid));
        assert(actions@.take(head.len() as int) =~= head);
        assert(actions@.skip(head.len() as int) =~= r);
        assert(head == reaps);
    }
    actions
}

/// Sends what the exit of the running process of `a`, which `state` is but
/// for the processes not running and their consequences, hangs up, as
/// [`hangups`] says; the ended processes' IDs go to `ended`, and an
/// [`Action::Reap`] for each to `actions`.
fn hang_ups(
    state: &mut KernelState,
    Ghost(a): Ghost<KernelState>,
    ended: &mut Vec<u32>,
    actions: &mut Vec<Action>,
)
    requires
        old(state).wf(),
        *old(state) == a,
        old(ended)@.len() == 0,
        old(actions)@.len() == 0,
    ensures
        final(state).wf(),
        but_signals(a, *final(state)),
        (
            final(state).procs(),
            final(state).zombies(),
            final(state).ppid(),
            final(state).ctty(),
            final(state).signals(),
            final(ended)@,
        ) == hangups(a),
        final(actions)@ == final(ended)@.map_values(|pid: u32| Action::Reap(pid)),
        final(state).pending() == Pending::Nothing,
{
    reveal(hangups);
    // The children's groups, as they were.
    let mut kids: Vec<(u32, u32, u32)> = Vec::new();
    let mut i: usize = 0;
    while i < state.procs.len()
        invariant
            *state == a,
            i <= a.procs().len(),
            kids@.len() == i,
            forall|j: int|
                0 <= j < i ==> #[trigger] kids@[j] == (
                    a.procs()[j].ppid,
                    a.procs()[j].job.pgid,
                    a.procs()[j].job.sid,
                ),
        decreases a.procs().len() - i,
    {
        let p = &state.procs[i];
        kids.push((p.ppid, p.job.pgid, p.job.sid));
        i += 1;
    }
    // An exiting process has no copy pending.
    state.pending = Pending::Nothing;
    proof {
        assert(but_signals(a, *state));
        assert(Seq::<u32>::empty().map_values(|pid: u32| Action::Reap(pid)) =~= actions@);
        assert(ended@ =~= Seq::<u32>::empty());
    }
    let ghost s0 = (a.procs(), a.zombies(), a.ppid(), a.ctty(), a.signals(), Seq::<u32>::empty());
    if let Some(c) = state.ctty {
        if c.sid == state.pid && state.job.sid == state.pid {
            send_to(state, Ghost(a), Who::Group(c.pgrp), SIGHUP, ended, actions);
            proof {
                assert(ended@.skip(0) =~= ended@);
                assert(Seq::<Action>::empty() + ended@.map_values(|pid: u32| Action::Reap(pid))
                    =~= ended@.map_values(|pid: u32| Action::Reap(pid)));
            }
        }
    }
    let ghost s1 = (
        state.procs(),
        state.zombies(),
        state.ppid(),
        state.ctty(),
        state.signals(),
        ended@,
    );
    proof {
        let leads = a.ctty() is Some && a.ctty().unwrap().sid == a.pid() && a.job().sid == a.pid();
        assert(s1 == if leads {
            send_group(a, a.ctty().unwrap().pgrp, SIGHUP, s0)
        } else {
            s0
        });
    }
    let pid = state.pid;
    let job = state.job;
    let mut k: usize = 0;
    while k < kids.len()
        invariant
            state.wf(),
            but_signals(a, *state),
            state.pending() == Pending::Nothing,
            pid == a.pid() && job == a.job(),
            kids@.len() == a.procs().len(),
            forall|j: int|
                0 <= j < kids@.len() ==> #[trigger] kids@[j] == (
                    a.procs()[j].ppid,
                    a.procs()[j].job.pgid,
                    a.procs()[j].job.sid,
                ),
            k <= kids@.len(),
            actions@ == ended@.map_values(|pid: u32| Action::Reap(pid)),
            hang_up_children(a, 0, s1) == hang_up_children(
                a,
                k as int,
                (
                    state.procs(),
                    state.zombies(),
                    state.ppid(),
                    state.ctty(),
                    state.signals(),
                    ended@,
                ),
            ),
        decreases kids@.len() - k,
    {
        let (ppid, g, sid) = kids[k];
        if ppid == pid && g != job.pgid && sid == job.sid {
            hang_up_group(state, Ghost(a), g, ended, actions);
        }
        k += 1;
    }
    let ghost s2 = (
        state.procs(),
        state.zombies(),
        state.ppid(),
        state.ctty(),
        state.signals(),
        ended@,
    );
    proof {
        assert(hang_up_children(a, k as int, s2) == s2);
    }
    let ppid = state.ppid;
    let mut parent = false;
    let mut j: usize = 0;
    while j < state.procs.len()
        invariant
            j <= state.procs@.len(),
            state.ppid() == ppid,
            parent == exists|l: int|
                0 <= l < j && #[trigger] state.procs@[l].pid == ppid && state.procs@[l].job.pgid
                    != job.pgid && state.procs@[l].job.sid == job.sid,
        decreases state.procs@.len() - j,
    {
        let q = &state.procs[j];
        if q.pid == ppid && q.job.pgid != job.pgid && q.job.sid == job.sid {
            parent = true;
        }
        j += 1;
    }
    proof {
        assert(state.procs() == s2.0 && state.ppid() == s2.2);
        assert(parent == parent_in(s2.0, s2.2, a.job().pgid, a.job().sid));
        assert(hang_up_children(a, 0, s1) == s2);
    }
    if parent {
        hang_up_group(state, Ghost(a), job.pgid, ended, actions);
    }
    proof {
        reveal(hangups);
        let leads = a.ctty() is Some && a.ctty().unwrap().sid == a.pid() && a.job().sid == a.pid();
        assert(s0 == (
            a.procs(),
            a.zombies(),
            a.ppid(),
            a.ctty(),
            a.signals(),
            Seq::<u32>::empty(),
        ));
        assert(s1 == if leads {
            send_group(a, a.ctty().unwrap().pgrp, SIGHUP, s0)
        } else {
            s0
        });
        let t2 = hang_up_children(a, 0, s1);
        assert(t2 == s2);
        let par = parent_in(t2.0, t2.2, a.job().pgid, a.job().sid);
        assert(par == parent);
        assert(hangups(a) == if par {
            hang_up(a, a.job().pgid, t2)
        } else {
            t2
        });
        assert(hangups(a) == if parent {
            hang_up(a, a.job().pgid, s2)
        } else {
            s2
        });
    }
}

/// Hangs up process group `g`, as [`hang_up`] says.
fn hang_up_group(
    state: &mut KernelState,
    Ghost(a): Ghost<KernelState>,
    g: u32,
    ended: &mut Vec<u32>,
    actions: &mut Vec<Action>,
)
    requires
        old(state).wf(),
        old(state).pending() == Pending::Nothing,
        but_signals(a, *old(state)),
        old(actions)@ == old(ended)@.map_values(|pid: u32| Action::Reap(pid)),
    ensures
        final(state).wf(),
        but_signals(a, *final(state)),
        final(state).pending() == Pending::Nothing,
        (
            final(state).procs(),
            final(state).zombies(),
            final(state).ppid(),
            final(state).ctty(),
            final(state).signals(),
            final(ended)@,
        ) == hang_up(
            a,
            g,
            (
                old(state).procs(),
                old(state).zombies(),
                old(state).ppid(),
                old(state).ctty(),
                old(state).signals(),
                old(ended)@,
            ),
        ),
        final(actions)@ == final(ended)@.map_values(|pid: u32| Action::Reap(pid)),
{
    reveal(hang_up);
    if !(orphan_among_of(state, g) && stopped_in_of(state, g)) {
        return;
    }
    let ghost e0 = ended@;
    send_to(state, Ghost(a), Who::Group(g), SIGHUP, ended, actions);
    proof {
        assert(ended@ =~= e0 + ended@.skip(e0.len() as int));
        assert(actions@ =~= ended@.map_values(|pid: u32| Action::Reap(pid)));
    }
    let ghost e1 = ended@;
    send_to(state, Ghost(a), Who::Group(g), SIGCONT, ended, actions);
    proof {
        assert(ended@ =~= e1 + ended@.skip(e1.len() as int));
        assert(actions@ =~= ended@.map_values(|pid: u32| Action::Reap(pid)));
    }
}

/// [`anchored_by`], computed, for the processes of `state`.
fn anchored_by_of(state: &KernelState, ppid: u32, sid: u32, g: u32) -> (r: bool)
    requires
        state.wf(),
    ensures
        r == anchored_by(state.procs(), ppid, sid, g),
{
    proof {
        reveal(ids_ok);
    }
    if ppid == INIT {
        return false;
    }
    match procs::index_of(&state.procs, ppid) {
        Some(k) => {
            let p = &state.procs[k];
            proof {
                assert forall|j: int|
                    0 <= j < state.procs@.len() && #[trigger] state.procs@[j].pid == ppid implies j
                    == k by {
                    if j != k {
                        assert(state.procs@[j].pid != state.procs@[k as int].pid);
                    }
                }
            }
            p.job.pgid != g && p.job.sid == sid
        },
        None => false,
    }
}

/// [`orphan_among`], computed, for the processes of `state`.
fn orphan_among_of(state: &KernelState, g: u32) -> (r: bool)
    requires
        state.wf(),
    ensures
        r == orphan_among(state.procs(), g),
{
    reveal(orphan_among);
    let mut k: usize = 0;
    while k < state.procs.len()
        invariant
            state.wf(),
            k <= state.procs@.len(),
            forall|j: int|
                0 <= j < k && #[trigger] state.procs@[j].job.pgid == g ==> !anchored_by(
                    state.procs(),
                    state.procs@[j].ppid,
                    state.procs@[j].job.sid,
                    g,
                ),
        decreases state.procs@.len() - k,
    {
        proof {
            reveal(orphan_among);
        }
        let p = &state.procs[k];
        if p.job.pgid == g && anchored_by_of(state, p.ppid, p.job.sid, g) {
            return false;
        }
        k += 1;
    }
    true
}

/// [`stopped_in`], computed, for the processes of `state`.
fn stopped_in_of(state: &KernelState, g: u32) -> (r: bool)
    ensures
        r == stopped_in(state.procs(), g),
{
    reveal(stopped_in);
    let mut k: usize = 0;
    while k < state.procs.len()
        invariant
            k <= state.procs@.len(),
            forall|j: int|
                0 <= j < k ==> !(#[trigger] state.procs@[j].job.pgid == g
                    && state.procs@[j].stopped is Some),
        decreases state.procs@.len() - k,
    {
        proof {
            reveal(stopped_in);
        }
        let p = &state.procs[k];
        if p.job.pgid == g && p.stopped.is_some() {
            return true;
        }
        k += 1;
    }
    false
}

fn leave(state: &mut KernelState, status: u16) -> (actions: Vec<Action>)
    requires
        old(state).wf(),
        old(state).pid() != INIT,
    ensures
        final(state).wf(),
        same_fs(*old(state), *final(state)),
        final(state).tty() == old(state).tty(),
        exit_after(*old(state), *final(state), status, actions@),
{
    reveal(exit_after);
    reveal(procs::caught);
    let ghost a = *state;
    let ppid = state.ppid;
    notify_parent(state, ppid, false);
    let ghost n = *state;
    proof {
        reveal(parents_ok);
    }
    let mut zs = procs::adopt_zombies_of(state.zombies.as_slice(), state.pid);
    zs.push(Zombie { pid: state.pid, ppid: state.ppid, status, pgid: state.job.pgid });
    let k = match procs::pick(state.procs.as_slice(), zs.as_slice()) {
        Some(k) => k,
        None => {
            let mut actions = Vec::new();
            actions.push(Action::Halt);
            proof {
                assert(actions@ =~= seq![Action::Halt]);
                assert(zs@ =~= procs::adopt_zombies(a.zombies@, a.pid).push(
                    Zombie { pid: a.pid, ppid: a.ppid, status, pgid: a.job.pgid },
                ));
            }
            return actions;
        },
    };
    let pid = state.procs[k].pid;
    let wait = teardown(state, k, status);
    let mut actions = Vec::new();
    actions.push(Action::Switch { pid, save: false });
    let mut rest = resume(state, wait);
    let ghost r = rest@;
    actions.append(&mut rest);
    proof {
        let np = notify(a.procs(), a.ppid(), false);
        let rpa = procs::adopt_procs(np, a.pid());
        let zsa = procs::adopt_zombies(a.zombies(), a.pid()).push(
            Zombie { pid: a.pid(), ppid: a.ppid(), status, pgid: a.job().pgid },
        );
        assert(n.procs() == np && n.pid() == a.pid() && n.ppid() == a.ppid());
        assert(zs@ == zsa);
        assert(actions@.drop_first() =~= r);
        assert(rpa[k as int].pid == np[k as int].pid && rpa[k as int].wait == np[k as int].wait);
        assert(procs::picked(np, zsa, k as int));
        assert(!procs::none_picked(np, zsa));
        assert(released(n) == released(a));
        assert(procs::picked(np, zsa, k as int) && runs(*state, rpa[k as int]) && state.procs()
            == rpa.remove(k as int) && state.next_pid() == a.next_pid() && state.ctty() == released(
            a,
        ) && actions@.len() >= 1 && actions@[0] == Action::Switch {
            pid: rpa[k as int].pid,
            save: false,
        } && resumed(zsa, rpa[k as int].pid, rpa[k as int].wait, *state, actions@.drop_first()));
    }
    actions
}

/// After an operation that left the frames allocated as they were, the
/// memory still fits, and [`table_ok`] holds.
proof fn lemma_table_same_frames(a: KernelState, frames2: FrameAllocator)
    requires
        a.wf(),
        frames2.wf(),
        frames2.frames() == a.frames.frames(),
        frames2.allocated() == a.frames.allocated(),
    ensures
        a.memory.fits(frames2),
        table_ok(
            a.pid,
            a.ppid,
            a.procs@,
            a.zombies@,
            a.next_pid,
            frames2,
            a.memory,
            a.files,
            a.fs,
            a.kernel@,
        ),
{
    a.memory.lemma_grow(a.frames, frames2);
    assert forall|f: u64| #[trigger]
        a.memory.others(frames2).contains(f) == a.memory.others(a.frames).contains(f) by {
        a.memory.lemma_others_def(frames2, f);
        a.memory.lemma_others_def(a.frames, f);
    }
    assert(a.memory.others(frames2) =~= a.memory.others(a.frames));
    lemma_table_memory(
        a.pid,
        a.ppid,
        a.procs@,
        a.zombies@,
        a.next_pid,
        a.frames,
        a.memory,
        a.files,
        a.fs,
        a.kernel@,
        frames2,
        a.memory,
    );
}

/// `execve` replacing memory `m` with `m2`, built in frames that were free,
/// then freeing `m`'s, keeps [`table_ok`].
proof fn lemma_table_exec(
    pid: u32,
    ppid: u32,
    procs: Seq<Proc>,
    zombies: Seq<Zombie>,
    next_pid: u32,
    fa: FrameAllocator,
    m: Memory,
    files: Files,
    fs: Fs,
    kernel: ISet<u64>,
    m2: Memory,
    fb: FrameAllocator,
    fc: FrameAllocator,
)
    requires
        table_ok(pid, ppid, procs, zombies, next_pid, fa, m, files, fs, kernel),
        m.wf(),
        m.fits(fa),
        m2.wf(),
        m2.fits(fb),
        m2.others(fb) == fa.allocated(),
        fb.wf(),
        fb.frames() == fa.frames(),
        fc.wf(),
        fc.frames() == fa.frames(),
        fc.allocated() == m.others(fb),
    ensures
        m2.fits(fc),
        table_ok(pid, ppid, procs, zombies, next_pid, fc, m2, files, fs, kernel),
{
    reveal(memory_ok);
    let n = procs.len();
    // The frames allocated before stay allocated, and m2's are new.
    assert forall|f: u64| #[trigger] fa.allocated().contains(f) implies fb.allocated().contains(
        f,
    ) by {
        m2.lemma_others_def(fb, f);
    }
    assert forall|f: u64| #[trigger] m2.owns(f) implies !fa.allocated().contains(f)
        && fc.allocated().contains(f) by {
        m2.lemma_others_def(fb, f);
        m2.lemma_owns_allocated(fb, f);
        m.lemma_others_def(fb, f);
        if m.owns(f) {
            m.lemma_owns_allocated(fa, f);
        }
    }
    m2.lemma_refit(fb, fc);
    assert forall|k: int| 0 <= k < n implies (#[trigger] procs[k]).memory.fits(fc) by {
        assert forall|f: u64| #[trigger] procs[k].memory.owns(f) implies fc.allocated().contains(
            f,
        ) by {
            assert(procs::owned_by(procs, f));
            assert(m.others(fa).contains(f));
            m.lemma_others_def(fa, f);
            m.lemma_others_def(fb, f);
        }
        procs[k].memory.lemma_refit(fa, fc);
    }
    assert forall|k: int, f: u64| 0 <= k < n && #[trigger] procs[k].memory.owns(f) implies !m2.owns(
        f,
    ) && !kernel.contains(f) by {
        procs[k].memory.lemma_owns_allocated(fa, f);
    }
    assert forall|f: u64| #[trigger]
        m2.others(fc).contains(f) <==> kernel.contains(f) || procs::owned_by(procs, f) by {
        m2.lemma_others_def(fc, f);
        m2.lemma_others_def(fb, f);
        m.lemma_others_def(fb, f);
        m.lemma_others_def(fa, f);
        if m2.owns(f) {
            m2.lemma_owns_allocated(fb, f);
        }
        if m.owns(f) {
            m.lemma_owns_allocated(fa, f);
        }
        if kernel.contains(f) || procs::owned_by(procs, f) {
            assert(m.others(fa).contains(f));
        }
    }
}

/// Whether memory `m` maps a page to frame `frame`.
pub open spec fn maps_frame(m: Memory, frame: u64) -> bool {
    exists|v: u64|
        v < VPN_LIMIT && #[trigger] m.translate(v) is Some && m.translate(v).unwrap().frame == frame
}

/// Whether `action` loads or writes a frame of memory `m`, within the frame,
/// reading the initramfs only within the file of `len` bytes from `at`.
pub open spec fn loads_into(m: Memory, at: int, len: int, action: Action) -> bool {
    match action {
        Action::LoadPage { frame, offset, from, len: n } => {
            &&& offset + n <= PAGE
            &&& at <= from && from + n <= at + len
            &&& maps_frame(m, frame)
        },
        Action::WriteFrame { frame, offset, bytes, .. } => offset + bytes@.len() <= PAGE
            && maps_frame(m, frame),
        _ => false,
    }
}

/// Whether `b` and `actions` go on with the `execve` of `a`: they ask for
/// more bytes, or end it with an error, the process as it was.
pub open spec fn exec_progress(a: KernelState, b: KernelState, actions: Seq<Action>) -> bool {
    &&& exec_frame(a, b)
    &&& actions.len() == 1
    &&& match actions[0] {
        Action::Return(r) => r < 0 && b.pending() == Pending::Nothing,
        Action::CopyFromUser { to, .. } => to == Sink::Kernel && (b.pending() is ExecPointer
            || b.pending() is ExecString),
        Action::ReadFile { .. } => b.pending() is ExecHeader || b.pending() is ExecTable,
        _ => false,
    }
}

/// The actions `execve` gives the signals of a process with `actions`, as
/// [`exec_action`] says.
pub open spec fn exec_reset(actions: Seq<SigAction>) -> Seq<SigAction> {
    Seq::new(64, |i: int| exec_action(actions[i]))
}

/// Whether `b` and `actions` load the program of the `execve` of `a`, as
/// [`exec_started`] says, but for the signals.
pub open spec fn exec_loaded(a: KernelState, b: KernelState, actions: Seq<Action>) -> bool {
    let n = a.fs().inode(a.exec_file());
    &&& b.pending() == Pending::Nothing
    &&& actions.len() >= 1
    &&& forall|k: int|
        0 <= k < actions.len() - 1 ==> loads_into(
            b.memory(),
            n.data_at as int,
            n.data_len as int,
            #[trigger] actions[k],
        )
    &&& actions.last() matches Action::Exec { sp, .. } && super::process::STACK_BOTTOM <= sp
        < super::process::STACK_TOP
    &&& forall|d: int|
        0 <= d < MAX_FDS ==> #[trigger] b.files().fd(d) == file::exec_fd(a.files(), d)
    &&& b.ids() == a.ids() && b.blocked() == a.blocked() && b.cwd() == a.cwd()
    &&& b.job() == (Job { execed: true, ..a.job() })
    &&& b.pid() == a.pid() && b.ppid() == a.ppid() && b.procs() == a.procs()
    &&& b.zombies() == a.zombies() && b.next_pid() == a.next_pid()
}

/// Whether `b` and `actions` start the program of the `execve` of `a`: a
/// signal the actions it gives make fatal ends it instead, as
/// [`exec_ended`] says; otherwise the signals get those actions, and
/// delivery leaves those pending it leaves.
pub open spec fn exec_started(a: KernelState, b: KernelState, actions: Seq<Action>) -> bool {
    let (rest, fatal) = delivery(
        a.signals(),
        a.blocked(),
        exec_reset(a.sigactions()),
        a.pid() == INIT,
        1,
    );
    &&& exec_loaded(a, b, actions)
    &&& fatal is None
    &&& forall|i: int|
        0 <= i < 64 ==> #[trigger] b.sigactions()[i] == exec_action(a.sigactions()[i])
    &&& b.signals() == rest
}

/// Whether `b` and `actions` end the process of the `execve` of `a`, its
/// program loaded, by a signal the actions `execve` gives its signals make
/// fatal.
pub open spec fn exec_ended(a: KernelState, b: KernelState, actions: Seq<Action>) -> bool {
    match delivery(a.signals(), a.blocked(), exec_reset(a.sigactions()), a.pid() == INIT, 1).1 {
        None => false,
        Some(s) => exists|m: KernelState, loads: Seq<Action>| #[trigger]
            exec_loaded(a, m, loads) && m.sigactions() == a.sigactions() && m.signals()
                == a.signals() && exit_spec(m, b, s as u16, actions),
    }
}

/// What the bytes an `execve` asked for do: it goes on, or, once it has its
/// file's program headers, starts the program.
pub open spec fn exec_copied_spec(
    a: KernelState,
    b: KernelState,
    bytes: Seq<u8>,
    actions: Seq<Action>,
) -> bool {
    exec_progress(a, b, actions) || (a.pending() is ExecTable && (exec_started(a, b, actions)
        || exec_ended(a, b, actions)))
}

/// Whether `b` keeps `a`'s process and processes, but for the `execve`
/// in progress: what it waits on, and its strings.
pub open spec fn exec_frame(a: KernelState, b: KernelState) -> bool {
    &&& b.ids() == a.ids()
    &&& b.blocked() == a.blocked()
    &&& b.memory() == a.memory()
    &&& b.files() == a.files()
    &&& b.cwd() == a.cwd()
    &&& b.pid() == a.pid()
    &&& b.ppid() == a.ppid()
    &&& b.procs() == a.procs()
    &&& b.zombies() == a.zombies()
    &&& b.next_pid() == a.next_pid()
}

/// The bytes `execve` asks for at once of a string from `at`: up to the end
/// of its page, so that a fault ends the copy at a page.
fn string_chunk(at: u64) -> (r: u64)
    ensures
        1 <= r <= PAGE,
        r == PAGE - at % PAGE,
{
    PAGE - at % PAGE
}

/// Ends the `execve` in progress with error `e`.
fn exec_fail(state: &mut KernelState, e: i64) -> (actions: Vec<Action>)
    requires
        old(state).wf(),
        0 < e <= 4095,
    ensures
        final(state).wf(),
        same_fs(*old(state), *final(state)),
        final(state).tty() == old(state).tty(),
        exec_frame(*old(state), *final(state)),
        actions@ == seq![Action::Return((-e) as i64)],
        final(state).pending() == Pending::Nothing,
{
    state.pending = Pending::Nothing;
    state.exec.args = Vec::new();
    state.exec.env = Vec::new();
    state.exec.cur = Vec::new();
    state.exec.total = 0;
    let mut actions = Vec::new();
    actions.push(Action::Return(-e));
    actions
}

/// Asks for the file's ELF header, the lists copied.
fn exec_header(state: &mut KernelState) -> (actions: Vec<Action>)
    requires
        old(state).wf(),
        old(state).exec.ino < old(state).fs.len(),
        old(state).fs.inode(old(state).exec.ino as int).kind == Kind::Regular,
        old(state).exec.args@.len() >= 1,
    ensures
        final(state).wf(),
        same_fs(*old(state), *final(state)),
        final(state).tty() == old(state).tty(),
        exec_frame(*old(state), *final(state)),
        exec_progress(*old(state), *final(state), actions@),
{
    let n = state.fs.get(state.exec.ino);
    if (n.data_len as u64) < elf::HEADER_SIZE {
        return exec_fail(state, ENOEXEC);
    }
    state.pending = Pending::ExecHeader;
    let mut actions = Vec::new();
    actions.push(Action::ReadFile { at: n.data_at, len: elf::HEADER_SIZE });
    actions
}

/// Asks for entry `index` of the list of variables if `env`, or of
/// arguments; at the end of a null list, goes on as after its last entry.
fn exec_next(state: &mut KernelState, env: bool, index: u64) -> (actions: Vec<Action>)
    requires
        old(state).wf(),
        old(state).exec.ino < old(state).fs.len(),
        old(state).fs.inode(old(state).exec.ino as int).kind == Kind::Regular,
        env ==> old(state).exec.args@.len() >= 1,
    ensures
        final(state).wf(),
        same_fs(*old(state), *final(state)),
        final(state).tty() == old(state).tty(),
        exec_frame(*old(state), *final(state)),
        exec_progress(*old(state), *final(state), actions@),
{
    let list = if env {
        state.exec.envp
    } else {
        state.exec.argv
    };
    if list == 0 {
        return if env {
            exec_header(state)
        } else {
            exec_args_end(state)
        };
    }
    if list >= USER_LIMIT || (USER_LIMIT - list) / 8 <= index {
        return exec_fail(state, EFAULT);
    }
    state.pending = Pending::ExecPointer { env, index };
    let mut actions = Vec::new();
    actions.push(Action::CopyFromUser { address: list + 8 * index, len: 8, to: Sink::Kernel });
    actions
}

/// Ends the list of arguments: an empty one gets an empty string, as Linux
/// gives it; then asks for the first variable.
fn exec_args_end(state: &mut KernelState) -> (actions: Vec<Action>)
    requires
        old(state).wf(),
        old(state).exec.ino < old(state).fs.len(),
        old(state).fs.inode(old(state).exec.ino as int).kind == Kind::Regular,
    ensures
        final(state).wf(),
        same_fs(*old(state), *final(state)),
        final(state).tty() == old(state).tty(),
        exec_frame(*old(state), *final(state)),
        exec_progress(*old(state), *final(state), actions@),
{
    if state.exec.args.len() == 0 {
        if state.exec.total >= ARG_MAX {
            return exec_fail(state, E2BIG);
        }
        state.exec.args.push(Vec::new());
        state.exec.total += 1;
    }
    let list = state.exec.envp;
    if list == 0 {
        return exec_header(state);
    }
    if list >= USER_LIMIT || (USER_LIMIT - list) / 8 == 0 {
        return exec_fail(state, EFAULT);
    }
    state.pending = Pending::ExecPointer { env: true, index: 0 };
    let mut actions = Vec::new();
    actions.push(Action::CopyFromUser { address: list, len: 8, to: Sink::Kernel });
    actions
}

/// The first `n` bytes of `bytes` hold no zero byte; returns where the first
/// is, if one is.
fn find_nul(bytes: &[u8]) -> (r: Option<usize>)
    ensures
        match r {
            Some(n) => n < bytes@.len() && bytes@[n as int] == 0 && forall|k: int|
                0 <= k < n ==> bytes@[k] != 0,
            None => forall|k: int| 0 <= k < bytes@.len() ==> bytes@[k] != 0,
        },
{
    let mut n: usize = 0;
    while n < bytes.len()
        invariant
            n <= bytes@.len(),
            forall|k: int| 0 <= k < n ==> bytes@[k] != 0,
        decreases bytes@.len() - n,
    {
        if bytes[n] == 0 {
            return Some(n);
        }
        n += 1;
    }
    None
}

/// What the bytes an `execve` asked for do.
fn exec_copied(state: &mut KernelState, bytes: &[u8]) -> (actions: Vec<Action>)
    requires
        old(state).wf(),
        old(state).pending() is ExecPath || old(state).pending() is ExecPointer || old(
            state,
        ).pending() is ExecString || old(state).pending() is ExecHeader || old(
            state,
        ).pending() is ExecTable,
    ensures
        final(state).wf(),
        same_fs(*old(state), *final(state)),
        final(state).tty() == old(state).tty(),
        !(old(state).pending() is ExecTable) ==> exec_frame(*old(state), *final(state)),
        // Unless a signal ended the process once its program loaded.
        !exec_ended(*old(state), *final(state), actions@) ==> final(state).pid() == old(state).pid()
            && final(state).ppid() == old(state).ppid() && final(state).procs() == old(
            state,
        ).procs() && final(state).zombies() == old(state).zombies() && final(state).cwd() == old(
            state,
        ).cwd(),
        exec_copied_spec(*old(state), *final(state), bytes@, actions@),
{
    match state.pending {
        Pending::ExecPath { argv, envp, .. } => {
            state.pending = Pending::Nothing;
            let n = match find_nul(bytes) {
                Some(n) => n,
                None => {
                    let e = if bytes.len() >= PATH_MAX {
                        ENAMETOOLONG
                    } else {
                        EFAULT
                    };
                    return exec_fail(state, e);
                },
            };
            if n == 0 {
                return exec_fail(state, ENOENT);
            }
            let path = slice_prefix(bytes, n);
            let creds = Creds { uid: state.euid, gid: state.egid };
            match state.fs.open_exec(state.cwd, path.as_slice(), creds) {
                Err(e) => exec_fail(state, e),
                Ok(ino) => {
                    state.exec.ino = ino;
                    state.exec.path = path;
                    state.exec.argv = argv;
                    state.exec.envp = envp;
                    state.exec.args = Vec::new();
                    state.exec.env = Vec::new();
                    state.exec.cur = Vec::new();
                    state.exec.total = 0;
                    exec_next(state, false, 0)
                },
            }
        },
        Pending::ExecPointer { env, index } => {
            if bytes.len() < 8 {
                return exec_fail(state, EFAULT);
            }
            let ptr = read_u64(bytes, 0);
            if ptr == 0 {
                return if env {
                    exec_header(state)
                } else {
                    exec_args_end(state)
                };
            }
            let count = if env {
                state.exec.env.len()
            } else {
                state.exec.args.len()
            };
            if count >= super::stack::MAX_STRINGS {
                return exec_fail(state, E2BIG);
            }
            if ptr >= USER_LIMIT {
                return exec_fail(state, EFAULT);
            }
            state.exec.cur = Vec::new();
            let asked = string_chunk(ptr);
            state.pending = Pending::ExecString { env, index, at: ptr, asked };
            let mut actions = Vec::new();
            actions.push(Action::CopyFromUser { address: ptr, len: asked, to: Sink::Kernel });
            actions
        },
        Pending::ExecString { env, index, at, asked } => {
            match find_nul(bytes) {
                Some(n) => {
                    if n >= MAX_ARG_STRLEN - state.exec.cur.len() {
                        return exec_fail(state, E2BIG);
                    }
                    let len = state.exec.cur.len() + n;
                    if state.exec.total + len + 1 > ARG_MAX {
                        return exec_fail(state, E2BIG);
                    }
                    let mut string = Vec::new();
                    core::mem::swap(&mut string, &mut state.exec.cur);
                    let mut k = 0;
                    while k < n
                        invariant
                            k <= n < bytes@.len(),
                            string@.len() == len - n + k,
                        decreases n - k,
                    {
                        string.push(bytes[k]);
                        k += 1;
                    }
                    let count = if env {
                        state.exec.env.len()
                    } else {
                        state.exec.args.len()
                    };
                    if count >= super::stack::MAX_STRINGS || index == u64::MAX {
                        return exec_fail(state, E2BIG);
                    }
                    if env {
                        state.exec.env.push(string);
                    } else {
                        state.exec.args.push(string);
                    }
                    state.exec.total = state.exec.total + len + 1;
                    exec_next(state, env, index + 1)
                },
                None => {
                    if (bytes.len() as u64) < asked {
                        return exec_fail(state, EFAULT);
                    }
                    if bytes.len() >= MAX_ARG_STRLEN - state.exec.cur.len() {
                        return exec_fail(state, E2BIG);
                    }
                    let mut k = 0;
                    while k < bytes.len()
                        invariant
                            k <= bytes@.len(),
                            state.exec.cur@.len() == old(state).exec.cur@.len() + k,
                        decreases bytes@.len() - k,
                    {
                        state.exec.cur.push(bytes[k]);
                        k += 1;
                    }
                    let next = at + asked;
                    if next >= USER_LIMIT {
                        return exec_fail(state, EFAULT);
                    }
                    let more = string_chunk(next);
                    state.pending = Pending::ExecString { env, index, at: next, asked: more };
                    let mut actions = Vec::new();
                    actions.push(
                        Action::CopyFromUser { address: next, len: more, to: Sink::Kernel },
                    );
                    actions
                },
            }
        },
        Pending::ExecHeader => {
            let n = state.fs.get(state.exec.ino);
            let (data_at, data_len) = (n.data_at, n.data_len as u64);
            let h = match elf::parse_header(bytes) {
                Ok(h) => h,
                // shortcut: no `#!` scripts; run their interpreter when a
                // program needs one.
                Err(_) => return exec_fail(state, ENOEXEC),
            };
            let size = h.phnum * elf::PHENT;
            if h.phoff > data_len || size > data_len - h.phoff {
                return exec_fail(state, ENOEXEC);
            }
            proof {
                state.fs.lemma_file_in(state.initramfs_len as int, state.exec.ino as int);
            }
            state.pending = Pending::ExecTable { header: h };
            let mut actions = Vec::new();
            actions.push(Action::ReadFile { at: data_at + h.phoff as usize, len: size });
            actions
        },
        Pending::ExecTable { header } => {
            let n = state.fs.get(state.exec.ino);
            let (data_at, data_len) = (n.data_at, n.data_len);
            proof {
                state.fs.lemma_file_in(state.initramfs_len as int, state.exec.ino as int);
            }
            match elf::parse_segments(header, bytes, data_len as u64) {
                // shortcut: no dynamic linking; load the interpreter when a
                // program needs one.
                Err(_) => exec_fail(state, ENOEXEC),
                Ok(exe) => exec_load(state, exe, data_at, data_len),
            }
        },
        _ => Vec::new(),
    }
}

/// The auxiliary vector of program `exe`, for a process with IDs `ids`.
fn aux_vector(exe: &elf::Executable, ids: (u32, u32, u32, u32)) -> (r: Vec<(u64, u64)>)
    ensures
        r@.len() == 14,
{
    use super::stack::*;
    let mut aux = Vec::new();
    aux.push((AT_PHDR, exe.phdr));
    aux.push((AT_PHENT, exe.phent));
    aux.push((AT_PHNUM, exe.phnum));
    aux.push((AT_PAGESZ, PAGE));
    aux.push((AT_BASE, 0));
    aux.push((AT_FLAGS, 0));
    aux.push((AT_ENTRY, exe.entry));
    aux.push((AT_UID, ids.0 as u64));
    aux.push((AT_EUID, ids.1 as u64));
    aux.push((AT_GID, ids.2 as u64));
    aux.push((AT_EGID, ids.3 as u64));
    // FP and ASIMD: every CPU the kernel runs on has both.
    aux.push((AT_HWCAP, 0b11));
    aux.push((AT_CLKTCK, 100));
    aux.push((AT_SECURE, 0));
    aux
}

/// Adds to `actions` the writes that put `bytes` in `memory` at `address`,
/// each into the frame its page maps; returns false if a page is not
/// mapped.
fn write_through(memory: &Memory, address: u64, bytes: &[u8], actions: &mut Vec<Action>) -> (r:
    bool)
    requires
        memory.wf(),
        address + bytes@.len() <= USER_LIMIT,
    ensures
        final(actions)@.len() >= old(actions)@.len(),
        forall|j: int|
            0 <= j < old(actions)@.len() ==> #[trigger] final(actions)@[j] == old(actions)@[j],
        forall|j: int, at: int, len: int|
            old(actions)@.len() <= j < final(actions)@.len() ==> #[trigger] loads_into(
                *memory,
                at,
                len,
                final(actions)@[j],
            ),
{
    let total = bytes.len();
    let ghost before = actions@;
    let mut done: usize = 0;
    while done < total
        invariant
            memory.wf(),
            address + bytes@.len() <= USER_LIMIT,
            total == bytes@.len(),
            done <= bytes@.len(),
            actions@.len() >= before.len(),
            before == old(actions)@,
            forall|j: int| 0 <= j < before.len() ==> #[trigger] actions@[j] == before[j],
            forall|j: int, at: int, len: int|
                before.len() <= j < actions@.len() ==> #[trigger] loads_into(
                    *memory,
                    at,
                    len,
                    actions@[j],
                ),
        decreases bytes@.len() - done,
    {
        let at = address + done as u64;
        let offset = at % PAGE;
        let room = (PAGE - offset) as usize;
        let n = if total - done < room {
            total - done
        } else {
            room
        };
        assert(at / PAGE < VPN_LIMIT) by {
            assert(USER_LIMIT <= VPN_LIMIT * PAGE);
        }
        let m = match memory.tables().lookup(at / PAGE) {
            Some(m) => m,
            None => return false,
        };
        let mut piece: Vec<u8> = Vec::new();
        let mut k: usize = 0;
        while k < n
            invariant
                done + n <= bytes@.len(),
                total == bytes@.len(),
                k <= n,
                piece@.len() == k,
            decreases n - k,
        {
            piece.push(bytes[done + k]);
            k += 1;
        }
        proof {
            assert(memory.translate(at / PAGE) is Some);
            assert(maps_frame(*memory, m.frame));
        }
        let ghost prior = actions@;
        actions.push(Action::WriteFrame { frame: m.frame, offset, bytes: piece, code: false });
        proof {
            assert forall|j: int, at2: int, len2: int|
                before.len() <= j < actions@.len() implies #[trigger] loads_into(
                *memory,
                at2,
                len2,
                actions@[j],
            ) by {
                if j < prior.len() {
                    assert(actions@[j] == prior[j]);
                }
            }
        }
        done += n;
    }
    true
}

/// Loads program `exe`, from the file of `data_len` bytes at `data_at` in
/// the initramfs, in place of the running process's memory, with the
/// arguments and variables the `execve` copied.
fn exec_load(
    state: &mut KernelState,
    exe: elf::Executable,
    data_at: usize,
    data_len: usize,
) -> (actions: Vec<Action>)
    requires
        old(state).wf(),
        old(state).exec.args@.len() >= 1,
        data_at + data_len <= old(state).initramfs_len,
        old(state).pending() is ExecTable,
        data_at == old(state).fs().inode(old(state).exec_file()).data_at,
        data_len == old(state).fs().inode(old(state).exec_file()).data_len,
        forall|i: int|
            0 <= i < exe.segments@.len() ==> elf::segment_ok(
                #[trigger] exe.segments@[i],
                data_len as int,
            ),
    ensures
        final(state).wf(),
        same_fs(*old(state), *final(state)),
        final(state).tty() == old(state).tty(),
        exec_progress(*old(state), *final(state), actions@) || exec_ended(
            *old(state),
            *final(state),
            actions@,
        ) || exec_started(*old(state), *final(state), actions@),
{
    // The heap starts on the page after the last segment's end.
    let mut end: u64 = 0;
    let mut i = 0;
    while i < exe.segments.len()
        invariant
            end <= USER_LIMIT,
            forall|i: int|
                0 <= i < exe.segments@.len() ==> elf::segment_ok(
                    #[trigger] exe.segments@[i],
                    data_len as int,
                ),
        decreases exe.segments@.len() - i,
    {
        let s = exe.segments[i];
        assert(elf::segment_ok(s, data_len as int));
        if s.vaddr + s.memsz > end {
            end = s.vaddr + s.memsz;
        }
        i += 1;
    }
    let brk = (end + (PAGE - 1)) / PAGE * PAGE;
    let ids = (state.uid, state.euid, state.gid, state.egid);
    let aux = aux_vector(&exe, ids);
    // shortcut: fixed bytes, not random ones; read a hardware random number
    // generator when the kernel has a driver for one.
    let random = [
        0x74u8,
        0x6f,
        0x79,
        0x6b,
        0x65,
        0x72,
        0x6e,
        0x65,
        0x6c,
        0x20,
        0x72,
        0x61,
        0x6e,
        0x64,
        0x6f,
        0x6d,
    ];
    let image = match super::stack::initial_stack(
        super::process::STACK_TOP,
        super::process::STACK_BOTTOM,
        state.exec.args.as_slice(),
        state.exec.env.as_slice(),
        state.exec.path.as_slice(),
        aux.as_slice(),
        random,
    ) {
        Some(image) => image,
        None => return exec_fail(state, E2BIG),
    };
    let ghost a = *state;
    let ghost fa = state.frames;
    proof {
        a.memory.lemma_fits_frames(fa);
    }
    let mut memory = match Memory::new(&mut state.frames, brk) {
        Some(memory) => memory,
        None => {
            proof {
                lemma_table_same_frames(a, state.frames);
            }
            return exec_fail(state, ENOMEM);
        },
    };
    let ghost fb0 = state.frames;
    let fills = match super::process::load(&mut memory, &mut state.frames, &exe, data_len as u64) {
        Some(fills) => fills,
        None => {
            memory.release(&mut state.frames);
            proof {
                lemma_table_same_frames(a, state.frames);
            }
            return exec_fail(state, ENOMEM);
        },
    };
    let mut actions = Vec::new();
    let mut k = 0;
    while k < fills.len()
        invariant
            data_at + data_len <= a.initramfs_len,
            super::process::fills_ok(memory, fills@, data_len as u64),
            forall|j: int|
                0 <= j < actions@.len() ==> loads_into(
                    memory,
                    data_at as int,
                    data_len as int,
                    #[trigger] actions@[j],
                ),
        decreases fills@.len() - k,
    {
        let fill = fills[k];
        assert(fill.offset + fill.len <= data_len);
        actions.push(
            Action::LoadPage {
                frame: fill.frame,
                offset: fill.at,
                from: data_at + fill.offset as usize,
                len: fill.len,
            },
        );
        proof {
            assert(memory.translate(fill.vpn) is Some);
            assert(maps_frame(memory, fill.frame));
        }
        k += 1;
    }
    // The stack: its words, then its strings.
    let mut words = Vec::new();
    let mut w = 0;
    while w < image.words.len()
        decreases image.words@.len() - w,
    {
        meta::push_le(&mut words, image.words[w], 8);
        w += 1;
    }
    if image.bytes_at > USER_LIMIT || image.bytes.len() as u64 > USER_LIMIT - image.bytes_at
        || image.sp > USER_LIMIT || words.len() as u64 > USER_LIMIT - image.sp || !write_through(
        &memory,
        image.sp,
        words.as_slice(),
        &mut actions,
    ) || !write_through(&memory, image.bytes_at, image.bytes.as_slice(), &mut actions) {
        memory.release(&mut state.frames);
        proof {
            lemma_table_same_frames(a, state.frames);
        }
        return exec_fail(state, ENOMEM);
    }
    // No error can happen from here: the new memory replaces the old.

    let ghost fb = state.frames;
    let ghost fresh = memory;
    proof {
        assert forall|f: u64| #[trigger] fa.allocated().contains(f) implies fb.allocated().contains(
            f,
        ) by {
            fresh.lemma_others_def(fb, f);
        }
        fresh.lemma_fits_frames(fb);
        a.memory.lemma_grow(fa, fb);
    }
    core::mem::swap(&mut state.memory, &mut memory);
    memory.release(&mut state.frames);
    proof {
        lemma_table_exec(
            a.pid,
            a.ppid,
            a.procs@,
            a.zombies@,
            a.next_pid,
            fa,
            a.memory,
            a.files,
            a.fs,
            a.kernel@,
            fresh,
            fb,
            state.frames,
        );
    }
    let ghost files = state.files;
    file::close_cloexec(&state.fs, &mut state.files);
    let reset = exec_actions(&state.sigactions);
    proof {
        assert(reset@ =~= exec_reset(a.sigactions()));
    }
    state.job.execed = true;
    proof {
        lemma_table_files(
            state.pid,
            state.ppid,
            state.procs@,
            state.zombies@,
            state.next_pid,
            state.frames,
            state.memory,
            files,
            state.fs,
            state.kernel@,
            state.files,
        );
    }
    state.pending = Pending::Nothing;
    state.segments = Vec::new();
    state.exec.args = Vec::new();
    state.exec.env = Vec::new();
    state.exec.cur = Vec::new();
    state.exec.total = 0;
    let ghost before = actions@;
    actions.push(Action::Exec { entry: exe.entry, sp: image.sp });
    proof {
        assert(state.memory == fresh);
        assert forall|k: int| 0 <= k < actions@.len() - 1 implies loads_into(
            state.memory,
            data_at as int,
            data_len as int,
            #[trigger] actions@[k],
        ) by {
            assert(actions@[k] == before[k]);
        }
        assert(image.words@.len() >= 1);
        assert(state.pending() == Pending::Nothing);
        assert(actions@.last() == Action::Exec { entry: exe.entry, sp: image.sp });
        assert(super::process::STACK_BOTTOM <= image.sp < super::process::STACK_TOP);
        assert(forall|d: int|
            0 <= d < MAX_FDS ==> #[trigger] state.files().fd(d) == file::exec_fd(a.files(), d));
        assert(state.ids() == a.ids() && state.blocked() == a.blocked() && state.cwd() == a.cwd());
        assert(state.pid() == a.pid() && state.ppid() == a.ppid() && state.procs() == a.procs());
        assert(state.zombies() == a.zombies() && state.next_pid() == a.next_pid());
        assert(exec_loaded(a, *state, actions@));
    }
    let (rest, fatal) = delivery_of(state.signals, state.blocked, &reset, state.pid == INIT);
    if let Some(s) = fatal {
        // The program loaded, a signal its actions make fatal ends it.
        let ghost m = *state;
        let ghost loads = actions@;
        let ended = exit_process(state, s as u16);
        proof {
            assert(exec_loaded(a, m, loads) && m.sigactions() == a.sigactions() && m.signals()
                == a.signals());
        }
        return ended;
    }
    let ghost m = *state;
    state.sigactions = reset;
    state.signals = rest;
    proof {
        lemma_delivery_settles(m.signals, m.blocked, reset@, m.pid == INIT, 1);
        lemma_signals_running(
            m.signals,
            m.blocked,
            m.sigactions@,
            m.pid,
            m.procs@,
            rest,
            m.blocked,
            reset@,
        );
        assert(exec_loaded(a, *state, actions@));
    }
    actions
}

/// Why the kernel's state could not be made: the frames lie past what page
/// tables translate, or leave none for a memory; or the initramfs is not a
/// valid archive.
#[derive(Debug)]
pub enum BootError {
    Frames,
    Archive(super::fs::Error),
}

/// A copy of `bytes`.
fn copy_bytes(bytes: &[u8]) -> (r: Vec<u8>)
    ensures
        r@ == bytes@,
{
    let mut r = Vec::new();
    let mut k = 0;
    while k < bytes.len()
        invariant
            k <= bytes@.len(),
            r@ == bytes@.take(k as int),
        decreases bytes@.len() - k,
    {
        r.push(bytes[k]);
        k += 1;
        proof {
            assert(r@ =~= bytes@.take(k as int));
        }
    }
    proof {
        assert(bytes@.take(bytes@.len() as int) =~= bytes@);
    }
    r
}

/// A copy of each of `list`'s strings, and their bytes with a zero byte
/// each; `None` if one has `MAX_ARG_STRLEN` bytes or more, or they have
/// more than `ARG_MAX` in all, with `total` before them.
fn copy_strings(list: &[Vec<u8>], total: usize) -> (r: Option<(Vec<Vec<u8>>, usize)>)
    requires
        total <= ARG_MAX,
    ensures
        r matches Some((copy, t)) ==> copy@.len() == list@.len() && t <= ARG_MAX,
{
    let mut copy: Vec<Vec<u8>> = Vec::new();
    let mut t = total;
    let mut i = 0;
    while i < list.len()
        invariant
            i <= list@.len(),
            copy@.len() == i,
            t <= ARG_MAX,
        decreases list@.len() - i,
    {
        let s = &list[i];
        if s.len() >= MAX_ARG_STRLEN || s.len() + 1 > ARG_MAX - t {
            return None;
        }
        t = t + s.len() + 1;
        copy.push(copy_bytes(s.as_slice()));
        i += 1;
    }
    Some((copy, t))
}

impl KernelState {
    /// The kernel's state at boot, with frames from `frames`, and the file
    /// tree from the initramfs `archive`: init, as root, in the root, with
    /// an empty memory and `/dev/console` open on descriptors 0 to 2.
    pub fn boot(frames: FrameAllocator, archive: &[u8]) -> (r: Result<Self, BootError>)
        requires
            frames.wf(),
        ensures
            r matches Ok(state) ==> state.wf() && state.pending() == Pending::Nothing,
    {
        let mut frames = frames;
        if !frames.below(super::paging::FRAME_LIMIT) {
            return Err(BootError::Frames);
        }
        let fs = match Fs::from_archive(archive) {
            Ok(fs) => fs,
            Err(e) => return Err(BootError::Archive(e)),
        };
        let memory = match Memory::new(&mut frames, 0) {
            Some(memory) => memory,
            None => return Err(BootError::Frames),
        };
        Ok(KernelState::new(frames, memory, fs, archive.len()))
    }

    /// The number of inodes in the file tree.
    pub fn inode_count(&self) -> usize
        requires
            self.wf(),
    {
        self.fs.count()
    }

    /// Starts init, as `execve` would start program `path`, with the
    /// arguments `args` and the variables `env`: the actions to carry out,
    /// whose events go to [`step`]. They end in the program's start, or in
    /// `Return` with an error, for a path that names no executable file,
    /// lists beyond `execve`'s limits, or a program that cannot load.
    pub fn start_init(&mut self, path: &[u8], args: &[Vec<u8>], env: &[Vec<u8>]) -> (actions: Vec<
        Action,
    >)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
    {
        let mut actions = Vec::new();
        if !matches!(self.pending, Pending::Nothing) {
            actions.push(Action::Return(-EBUSY));
            return actions;
        }
        if args.len() > super::stack::MAX_STRINGS || env.len() > super::stack::MAX_STRINGS {
            actions.push(Action::Return(-E2BIG));
            return actions;
        }
        let (mut copied_args, total) = match copy_strings(args, 0) {
            Some(r) => r,
            None => {
                actions.push(Action::Return(-E2BIG));
                return actions;
            },
        };
        let (copied_env, total) = match copy_strings(env, total) {
            Some(r) => r,
            None => {
                actions.push(Action::Return(-E2BIG));
                return actions;
            },
        };
        let mut total = total;
        if copied_args.len() == 0 {
            if total >= ARG_MAX {
                actions.push(Action::Return(-E2BIG));
                return actions;
            }
            copied_args.push(Vec::new());
            total += 1;
        }
        let creds = Creds { uid: self.euid, gid: self.egid };
        match self.fs.open_exec(self.cwd, path, creds) {
            Err(e) => {
                actions.push(Action::Return(-e));
                actions
            },
            Ok(ino) => {
                self.exec = ExecCopy {
                    ino,
                    path: copy_bytes(path),
                    argv: 0,
                    envp: 0,
                    args: copied_args,
                    env: copied_env,
                    total,
                    cur: Vec::new(),
                };
                exec_header(self)
            },
        }
    }

    /// Starts the built-in test program, `program`, as init: its code in a
    /// page at [`INIT_CODE_VPN`](super::process::INIT_CODE_VPN), and a page
    /// of stack, in a new memory that replaces the running process's. The
    /// actions end in the program's start, or in `Return` with an error,
    /// for a program over a page or without frames enough.
    pub fn start_builtin(&mut self, program: &[u8]) -> (actions: Vec<Action>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
    {
        use super::process::{INIT_CODE_VPN, INIT_STACK_VPN};
        let mut actions = Vec::new();
        if !matches!(self.pending, Pending::Nothing) {
            actions.push(Action::Return(-EBUSY));
            return actions;
        }
        if program.len() as u64 > PAGE {
            actions.push(Action::Return(-E2BIG));
            return actions;
        }
        let ghost a = *self;
        let ghost fa = self.frames;
        proof {
            a.memory.lemma_fits_frames(fa);
        }
        let mut memory = match Memory::new(&mut self.frames, (INIT_CODE_VPN + 1) * PAGE) {
            Some(memory) => memory,
            None => {
                proof {
                    lemma_table_same_frames(a, self.frames);
                }
                actions.push(Action::Return(-ENOMEM));
                return actions;
            },
        };
        let (code, stack) = match super::process::load_test_program(&mut memory, &mut self.frames) {
            Some(frames) => frames,
            None => {
                memory.release(&mut self.frames);
                proof {
                    lemma_table_same_frames(a, self.frames);
                }
                actions.push(Action::Return(-ENOMEM));
                return actions;
            },
        };
        let ghost fb = self.frames;
        let ghost fresh = memory;
        proof {
            assert forall|f: u64| #[trigger]
                fa.allocated().contains(f) implies fb.allocated().contains(f) by {
                fresh.lemma_others_def(fb, f);
            }
            fresh.lemma_fits_frames(fb);
            a.memory.lemma_grow(fa, fb);
        }
        core::mem::swap(&mut self.memory, &mut memory);
        memory.release(&mut self.frames);
        proof {
            lemma_table_exec(
                a.pid,
                a.ppid,
                a.procs@,
                a.zombies@,
                a.next_pid,
                fa,
                a.memory,
                a.files,
                a.fs,
                a.kernel@,
                fresh,
                fb,
                self.frames,
            );
        }
        actions.push(Action::ZeroFrame(code));
        actions.push(
            Action::WriteFrame { frame: code, offset: 0, bytes: copy_bytes(program), code: true },
        );
        actions.push(Action::ZeroFrame(stack));
        actions.push(Action::Exec { entry: INIT_CODE_VPN * PAGE, sp: (INIT_STACK_VPN + 1) * PAGE });
        actions
    }
}

/// Adds a [`Action::SyncInstructions`] for the frame of each mapped page of
/// the `count` from `first` in `memory`, which became executable.
fn sync_code(memory: &Memory, first: u64, count: u64, actions: &mut Vec<Action>)
    requires
        memory.wf(),
        first + count <= VPN_LIMIT,
    ensures
        forall|x: Action| #[trigger] old(actions)@.contains(x) ==> final(actions)@.contains(x),
        forall|j: int|
            0 <= j < old(actions)@.len() ==> #[trigger] final(actions)@[j] == old(actions)@[j],
        final(actions)@.len() >= old(actions)@.len(),
        forall|v: u64|
            first <= v < first + count && #[trigger] memory.translate(v) is Some
                ==> final(actions)@.contains(
                Action::SyncInstructions(memory.translate(v).unwrap().frame),
            ),
{
    let ghost start = actions@;
    let mut v = first;
    while v < first + count
        invariant
            memory.wf(),
            first + count <= VPN_LIMIT,
            first <= v <= first + count,
            actions@.len() >= start.len(),
            start == old(actions)@,
            forall|j: int| 0 <= j < start.len() ==> #[trigger] actions@[j] == start[j],
            forall|w: u64|
                first <= w < v && #[trigger] memory.translate(w) is Some ==> actions@.contains(
                    Action::SyncInstructions(memory.translate(w).unwrap().frame),
                ),
        decreases first + count - v,
    {
        let ghost prior = actions@;
        if let Some(m) = memory.tables().lookup(v) {
            actions.push(Action::SyncInstructions(m.frame));
        }
        proof {
            assert forall|w: u64|
                first <= w < v + 1 && #[trigger] memory.translate(
                    w,
                ) is Some implies actions@.contains(
                Action::SyncInstructions(memory.translate(w).unwrap().frame),
            ) by {
                if w < v {
                    let i = choose|i: int|
                        0 <= i < prior.len() && prior[i] == Action::SyncInstructions(
                            memory.translate(w).unwrap().frame,
                        );
                    assert(actions@[i] == prior[i]);
                } else {
                    assert(actions@[actions@.len() - 1] == Action::SyncInstructions(
                        memory.translate(w).unwrap().frame,
                    ));
                }
            }
        }
        v += 1;
    }
    proof {
        assert forall|x: Action| #[trigger] start.contains(x) implies actions@.contains(x) by {
            let i = choose|i: int| 0 <= i < start.len() && start[i] == x;
            assert(actions@[i] == start[i]);
        }
    }
}

/// A tick of the timer.
fn tick(state: &mut KernelState) -> (actions: Vec<Action>)
    requires
        old(state).wf(),
    ensures
        final(state).wf(),
        same_fs(*old(state), *final(state)),
        final(state).tty() == old(state).tty(),
        tick_spec(*old(state), *final(state), actions@),
{
    match state.pending {
        Pending::ConsoleRead { .. }
        | Pending::Suspended { .. }
        | Pending::PipeWait
        | Pending::Polling { end: None, .. } => {
            let mut actions = Vec::new();
            actions.push(Action::Block);
            return actions;
        },
        Pending::Sleeping { deadline } | Pending::Polling { end: Some(deadline), .. } => {
            let mut actions = Vec::new();
            actions.push(Action::SleepUntil(deadline));
            return actions;
        },
        Pending::Nothing => {},
        _ => {
            return Vec::new();
        },
    }
    if state.ticks + 1 < QUANTUM {
        state.ticks += 1;
        return Vec::new();
    }
    if procs::first_runnable(state.procs.as_slice(), state.zombies.as_slice()).is_none() {
        state.ticks = 0;
        return Vec::new();
    }
    let ghost a = *state;
    let actions = block(state, None);
    proof {
        reveal(ids_ok);
        let k = choose|k: int| #[trigger]
            procs::chosen(a.procs(), a.zombies(), k) && runs(*state, a.procs()[k])
                && state.procs().len() == a.procs().len() && state.procs().drop_last()
                == a.procs().remove(k) && state.procs().last().pid == a.pid()
                && state.procs().last().wait == None::<WaitFor> && state.procs().last().memory
                == a.memory() && state.next_pid() == a.next_pid() && actions@.len() >= 1
                && actions@[0] == Action::Switch { pid: a.procs()[k].pid, save: true } && resumed(
                a.zombies(),
                a.procs()[k].pid,
                a.procs()[k].wait,
                *state,
                actions@.drop_first(),
            );
        let out = state.procs().last();
        assert(state.procs() =~= a.procs().remove(k).push(out));
        let (za, zb) = (a.zombies(), state.zombies());
        // Collecting a zombie of the process that runs lets no other run
        // that could not, nor stops one that could; a caught signal that
        // woke it collects none.
        assert forall|p: Proc| #[trigger] procs::runnable(p, zb) implies procs::runnable(p, za) by {
            if let Some(w) = a.procs()[k].wait {
                if w.on is Children && procs::zombie_for(za, a.procs()[k].pid, w.want) {
                    let j = choose|j: int| #[trigger]
                        procs::first_zombie(za, a.procs()[k].pid, w.want, j) && zb == za.remove(j)
                            && collected(
                            za[j],
                            w.status,
                            w.rusage,
                            state.pending(),
                            actions@.drop_first(),
                        );
                    if let Some(pw) = p.wait {
                        if pw.on is Children && procs::zombie_for(zb, p.pid, pw.want) {
                            let l = choose|l: int|
                                0 <= l < zb.len() && #[trigger] zb[l].ppid == p.pid
                                    && procs::selects(pw.want, zb[l].pid, zb[l].pgid);
                            let o = if l < j {
                                l
                            } else {
                                l + 1
                            };
                            assert(za[o] == zb[l]);
                        }
                    }
                }
            }
        }
        assert forall|i: int|
            0 <= i < a.procs().len() && i != k && #[trigger] procs::runnable(
                a.procs()[i],
                za,
            ) implies procs::runnable(a.procs()[i], zb) by {
            if let Some(w) = a.procs()[k].wait {
                if w.on is Children && procs::zombie_for(za, a.procs()[k].pid, w.want) {
                    let j = choose|j: int| #[trigger]
                        procs::first_zombie(za, a.procs()[k].pid, w.want, j) && zb == za.remove(j)
                            && collected(
                            za[j],
                            w.status,
                            w.rusage,
                            state.pending(),
                            actions@.drop_first(),
                        );
                    if let Some(pw) = a.procs()[i].wait {
                        if pw.on is Children && procs::zombie_for(za, a.procs()[i].pid, pw.want) {
                            let l = choose|l: int|
                                0 <= l < za.len() && #[trigger] za[l].ppid == a.procs()[i].pid
                                    && procs::selects(pw.want, za[l].pid, za[l].pgid);
                            assert(a.procs()[i].pid != a.procs()[k].pid);
                            assert(l != j);
                            let o = if l < j {
                                l
                            } else {
                                l - 1
                            };
                            assert(zb[o] == za[l]);
                        }
                    }
                }
            }
        }
        procs::lemma_fair(a.procs(), za, k, out, zb);
    }
    actions
}

fn memory_syscall(state: &mut KernelState, number: u64, args: [u64; 6]) -> (actions: Vec<Action>)
    requires
        old(state).wf(),
        number == SYS_BRK || number == SYS_MMAP || number == SYS_MUNMAP || number == SYS_MPROTECT,
    ensures
        final(state).wf(),
        same_tree(*old(state), *final(state)),
        final(state).tty() == old(state).tty(),
        final(state).files() == old(state).files(),
        memory_spec(*old(state), *final(state), number, args, actions@),
{
    let ghost a = *state;
    let actions = memory_op(state, number, args);
    proof {
        lemma_table_memory(
            a.pid,
            a.ppid,
            a.procs@,
            a.zombies@,
            a.next_pid,
            a.frames,
            a.memory,
            a.files,
            a.fs,
            a.kernel@,
            state.frames,
            state.memory,
        );
    }
    actions
}

/// The memory syscalls, on the running process's memory alone, which
/// leaves its others' frames as they were.
fn memory_op(state: &mut KernelState, number: u64, args: [u64; 6]) -> (actions: Vec<Action>)
    requires
        old(state).base_wf(),
        number == SYS_BRK || number == SYS_MMAP || number == SYS_MUNMAP || number == SYS_MPROTECT,
    ensures
        final(state).base_wf(),
        same_tree(*old(state), *final(state)),
        final(state).tty() == old(state).tty(),
        final(state).files() == old(state).files(),
        memory_spec(*old(state), *final(state), number, args, actions@),
        final(state).memory.others(final(state).frames) == old(state).memory.others(
            old(state).frames,
        ),
        final(state).frames.frames() == old(state).frames.frames(),
        final(state).pid == old(state).pid,
        final(state).ppid == old(state).ppid,
        final(state).procs@ == old(state).procs@,
        final(state).zombies@ == old(state).zombies@,
        final(state).next_pid == old(state).next_pid,
        final(state).files == old(state).files,
        final(state).fs == old(state).fs,
        final(state).kernel@ == old(state).kernel@,
{
    let mut actions = Vec::new();
    if number == SYS_BRK {
        let ghost before = state.memory;
        let (value, frames) = state.memory.brk(&mut state.frames, args[0]);
        let actions = zero_sync_return(&frames, value as i64);
        proof {
            let (old_end, new_end) = (
                super::memory::heap_end(before.brk_value()),
                super::memory::heap_end(args[0]),
            );
            if state.memory.brk_value() == args[0] && !(state.memory.brk_value()
                == before.brk_value() && same_pages(before, state.memory)) {
                assert forall|v: u64| v < VPN_LIMIT && old_end <= v < new_end implies (
                #[trigger] state.memory.translate(v) matches Some(m) && m.flags == HEAP
                    && actions@.contains(Action::ZeroFrame(m.frame))) by {
                    let k = v - old_end;
                    assert(0 <= k < frames@.len());
                    assert(frames@.contains(frames@[k]));
                }
            }
        }
        return actions;
    }
    let address = args[0];
    let len = args[1];
    if number == SYS_MUNMAP {
        if address % PAGE != 0 || len == 0 || len > USER_LIMIT || address > USER_LIMIT - len {
            actions.push(Action::Return(-EINVAL));
            return actions;
        }
        if !state.memory.munmap(&mut state.frames, address / PAGE, (len + PAGE - 1) / PAGE) {
            // Splitting a reservation would pass the most ranges allowed.
            actions.push(Action::Return(-ENOMEM));
            assert(actions@ =~= seq![Action::Return((-ENOMEM) as i64)]);
            return actions;
        }
        actions.push(Action::SyncTables);
        actions.push(Action::Return(0));
        return actions;
    }
    if number == SYS_MPROTECT {
        let prot = args[2] & 0xffff_ffff;
        if address % PAGE != 0 || prot & !(PROT_READ | PROT_WRITE | PROT_EXEC) != 0 {
            actions.push(Action::Return(-EINVAL));
            return actions;
        }
        if len == 0 {
            actions.push(Action::Return(0));
            return actions;
        }
        if len > USER_LIMIT || address > USER_LIMIT - len {
            actions.push(Action::Return(-ENOMEM));
            return actions;
        }
        let flags = if prot & (PROT_READ | PROT_WRITE | PROT_EXEC) == 0 {
            None
        } else {
            Some(
                Flags {
                    writable: prot & PROT_WRITE != 0,
                    executable: prot & PROT_EXEC != 0,
                    user: true,
                    device: false,
                },
            )
        };
        let ghost before = state.memory;
        let (first, pages) = (address / PAGE, (len + PAGE - 1) / PAGE);
        match state.memory.mprotect(&mut state.frames, first, pages, flags) {
            None => {
                actions.push(Action::Return(-ENOMEM));
                proof {
                    assert(actions@ =~= seq![Action::Return((-ENOMEM) as i64)]);
                }
                return actions;
            },
            Some(fresh) => {
                let mut actions = Vec::new();
                let mut k = 0;
                while k < fresh.len()
                    invariant
                        k <= fresh@.len(),
                        actions@.len() == k,
                        forall|j: int|
                            0 <= j < k ==> #[trigger] actions@[j] == Action::ZeroFrame(fresh@[j]),
                    decreases fresh@.len() - k,
                {
                    actions.push(Action::ZeroFrame(fresh[k]));
                    k += 1;
                }
                let ghost zeroed = actions@;
                proof {
                    assert forall|j: int| 0 <= j < fresh@.len() implies #[trigger] zeroed.contains(
                        Action::ZeroFrame(fresh@[j]),
                    ) by {
                        assert(zeroed[j] == Action::ZeroFrame(fresh@[j]));
                    }
                }
                if prot & PROT_EXEC != 0 {
                    sync_code(&state.memory, first, pages, &mut actions);
                }
                let ghost synced = actions@;
                actions.push(Action::SyncTables);
                actions.push(Action::Return(0));
                proof {
                    assert(flags == prot_flags(prot));
                    // What the actions held, they still hold.
                    assert forall|x: Action| #[trigger]
                        synced.contains(x) implies actions@.contains(x) by {
                        let i = choose|i: int| 0 <= i < synced.len() && synced[i] == x;
                        assert(actions@[i] == synced[i]);
                    }
                    assert forall|x: Action| #[trigger] zeroed.contains(x) implies synced.contains(
                        x,
                    ) by {
                        let i = choose|i: int| 0 <= i < zeroed.len() && zeroed[i] == x;
                        assert(synced[i] == zeroed[i]);
                    }
                    assert forall|v: u64| first <= v < first + pages implies #[trigger] mprotected(
                        before,
                        state.memory,
                        v,
                        flags,
                        actions@,
                    ) by {
                        assert(super::memory::protected(before, state.memory, v, flags, fresh@));
                        if before.translate(v) is None && flags is Some {
                            let m = state.memory.translate(v).unwrap();
                            let j = choose|j: int| 0 <= j < fresh@.len() && fresh@[j] == m.frame;
                            assert(zeroed.contains(Action::ZeroFrame(fresh@[j])));
                        }
                        if prot & PROT_EXEC != 0 {
                            assert(prot & 4 != 0 ==> prot & 7 != 0) by (bit_vector);
                            assert(PROT_READ | PROT_WRITE | PROT_EXEC == 7) by (compute);
                            assert(flags is Some);
                            assert(state.memory.translate(v) is Some);
                        }
                    }
                }
                return actions;
            },
        }
    }
    // mmap

    let prot = args[2];
    let flags = args[3];
    let offset = args[5];
    let map_type = flags & 3;
    if offset % PAGE != 0 || len == 0 || (map_type != MAP_SHARED && map_type != MAP_PRIVATE) {
        actions.push(Action::Return(-EINVAL));
    } else if len > USER_LIMIT {
        actions.push(Action::Return(-ENOMEM));
    } else if flags & MAP_ANONYMOUS == 0 {
        // A file mapping: the only open files, the terminal, cannot be
        // mapped.
        let fd = args[4] & 0xffff_ffff;
        actions.push(
            Action::Return(
                if fd <= 2 {
                    -ENODEV
                } else {
                    -EBADF
                },
            ),
        );
    } else if flags & MAP_FIXED != 0 {
        // shortcut: no fixed mappings; support them when a program needs
        // them.
        actions.push(Action::Return(-EINVAL));
    } else {
        // shortcut: a shared anonymous mapping is private, so a forked child
        // gets a copy; share it when a program relies on it.
        let pages = (len + PAGE - 1) / PAGE;
        let mapping = if prot & (PROT_READ | PROT_WRITE | PROT_EXEC) == 0 {
            None
        } else {
            Some(
                Flags {
                    writable: prot & PROT_WRITE != 0,
                    executable: prot & PROT_EXEC != 0,
                    user: true,
                    device: false,
                },
            )
        };
        match state.memory.mmap(&mut state.frames, pages, mapping) {
            Some((address, frames)) => {
                let actions = zero_sync_return(&frames, address as i64);
                proof {
                    assert(mapping == prot_flags(prot));
                    assert forall|v: u64|
                        address / PAGE <= v < address / PAGE + pages && mapping is Some implies (
                    #[trigger] state.memory.translate(v) matches Some(m) && m.flags
                        == mapping.unwrap() && actions@.contains(Action::ZeroFrame(m.frame))) by {
                        let k = v - address / PAGE;
                        assert(0 <= k < frames@.len());
                        assert(frames@.contains(frames@[k]));
                    }
                }
                return actions;
            },
            None => actions.push(Action::Return(-ENOMEM)),
        }
    }
    actions
}

/// The little-endian number of the 8 bytes of `bytes` from `at`.
fn read_u64(bytes: &[u8], at: usize) -> (r: u64)
    requires
        at + 8 <= bytes@.len(),
    ensures
        r == le_value(bytes@.subrange(at as int, at + 8)),
{
    // The vector's length is a usize, which bounds the positions.
    let _ = bytes.len();
    (bytes[at] as u64) | ((bytes[at + 1] as u64) << 8u64) | ((bytes[at + 2] as u64) << 16u64) | ((
    bytes[at + 3] as u64) << 24u64) | ((bytes[at + 4] as u64) << 32u64) | ((bytes[at + 5] as u64)
        << 40u64) | ((bytes[at + 6] as u64) << 48u64) | ((bytes[at + 7] as u64) << 56u64)
}

/// The total of the segments from `from` splits into the first one and the
/// rest.
proof fn lemma_total_split(segments: Seq<(u64, u64)>, from: int, to: int)
    requires
        0 <= from < to,
    ensures
        total(segments, from, to) == segments[from].1 + total(segments, from + 1, to),
{
}

/// Once segment `next` of a `writev` that had written `done` bytes is
/// written, making `written`, what is left fits as it did.
#[verifier::spinoff_prover]
proof fn lemma_writev_next(segments: Seq<(u64, u64)>, next: int, done: u64, written: u64)
    requires
        writev_ok(segments, next, done),
        next + 1 < segments.len(),
        written as int == done as int + segments[next].1,
    ensures
        writev_ok(segments, next + 1, written),
        0 < segments[next + 1].1,
{
    let len = segments.len() as int;
    lemma_total_split(segments, next, len);
    let rest = total(segments, next + 1, len);
    assert(written as int + rest == done as int + total(segments, next, len));
    assert(written as int + rest <= MAX_RW_COUNT);
    assert(user_range(segments[next + 1].0, segments[next + 1].1) && segments[next + 1].1 > 0);
    assert forall|i: int| 0 <= i < len implies user_range(#[trigger] segments[i].0, segments[i].1)
        && segments[i].1 > 0 by {}
}

/// A total is never negative.
proof fn lemma_total_nonnegative(segments: Seq<(u64, u64)>, from: int, to: int)
    ensures
        total(segments, from, to) >= 0,
    decreases to - from,
{
    if from < to {
        lemma_total_nonnegative(segments, from + 1, to);
    }
}

/// Appending a segment adds its length to the total from `from`.
proof fn lemma_total_push(segments: Seq<(u64, u64)>, segment: (u64, u64), from: int)
    requires
        0 <= from <= segments.len(),
    ensures
        total(segments.push(segment), from, segments.len() + 1 as int) == total(
            segments,
            from,
            segments.len() as int,
        ) + segment.1,
    decreases segments.len() - from,
{
    let longer = segments.push(segment);
    let n = segments.len() as int;
    if from < n {
        lemma_total_push(segments, segment, from + 1);
        assert(longer[from] == segments[from]);
        assert(total(longer, from, n + 1) == longer[from].1 + total(longer, from + 1, n + 1));
        assert(total(segments, from, n) == segments[from].1 + total(segments, from + 1, n));
    } else {
        assert(total(longer, n + 1, n + 1) == 0);
        assert(total(longer, n, n + 1) == longer[n].1 + total(longer, n + 1, n + 1));
        assert(total(segments, n, n) == 0);
    }
}

/// Whether every segment lies in user space and is not empty.
pub open spec fn segments_ok(segments: Seq<(u64, u64)>) -> bool {
    forall|k: int|
        0 <= k < segments.len() ==> user_range(#[trigger] segments[k].0, segments[k].1)
            && segments[k].1 > 0
}

/// Appends the segment of `len` bytes at `base` to `segments`, unless it is
/// empty.
#[verifier::spinoff_prover]
fn add_segment(segments: &mut Vec<(u64, u64)>, base: u64, len: u64)
    requires
        segments_ok(old(segments)@),
        user_range(base, len),
    ensures
        segments_ok(final(segments)@),
        final(segments)@ == if len > 0 {
            old(segments)@.push((base, len))
        } else {
            old(segments)@
        },
        total(final(segments)@, 0, final(segments)@.len() as int) == total(
            old(segments)@,
            0,
            old(segments)@.len() as int,
        ) + len,
{
    if len == 0 {
        return;
    }
    proof {
        lemma_total_push(segments@, (base, len), 0);
    }
    let ghost before = segments@;
    segments.push((base, len));
    proof {
        assert forall|k: int| 0 <= k < segments@.len() implies user_range(
            #[trigger] segments@[k].0,
            segments@[k].1,
        ) && segments@[k].1 > 0 by {
            if k < before.len() {
                assert(segments@[k] == before[k]);
                assert(user_range(before[k].0, before[k].1) && before[k].1 > 0);
            } else {
                assert(segments@[k] == (base, len));
            }
        }
        assert(segments_ok(segments@));
    }
}

/// Starts a `writev` on the `count` segments in `bytes`, by Linux's rules: a
/// negative length is EINVAL; the first segment outside user space is
/// EFAULT, and a later one ends the list; the total is cut to
/// `MAX_RW_COUNT`; empty segments are skipped.
#[verifier::spinoff_prover]
fn start_writev(
    state: &mut KernelState,
    bytes: &[u8],
    count: u64,
    pipe: Option<usize>,
    nonblock: bool,
) -> (actions: Vec<Action>)
    requires
        old(state).wf(),
        old(state).pending() == Pending::Nothing,
        1 <= count <= UIO_MAXIOV,
        bytes@.len() >= 16 * count,
        pipe matches Some(p) ==> p < MAX_PIPES,
    ensures
        final(state).wf(),
        same_fs(*old(state), *final(state)),
        final(state).tty() == old(state).tty(),
        pipe is None ==> final(state).files() == old(state).files() && final(state).cwd() == old(
            state,
        ).cwd(),
        writev_started(*old(state), *final(state), bytes@, count as int, pipe, nonblock, actions@),
{
    let mut actions = Vec::new();
    // Negative lengths first: Linux rejects them before anything else.
    let mut i: u64 = 0;
    while i < count
        invariant
            i <= count <= UIO_MAXIOV,
            bytes@.len() >= 16 * count,
            state.wf(),
            state.pending() == Pending::Nothing,
            state.blocked() == old(state).blocked(),
            *state == *old(state),
            actions@.len() == 0,
            forall|k: int| 0 <= k < i ==> #[trigger] iovec(bytes@, k).1 <= 0x7fff_ffff_ffff_ffff,
        decreases count - i,
    {
        if read_u64(bytes, (16 * i + 8) as usize) > 0x7fff_ffff_ffff_ffff {
            actions.push(Action::Return(-EINVAL));
            proof {
                assert(iovec(bytes@, i as int).1 > 0x7fff_ffff_ffff_ffff);
                assert(actions@ =~= seq![Action::Return((-EINVAL) as i64)]);
            }
            return actions;
        }
        i += 1;
    }
    assert(!(exists|k: int|
        0 <= k < count && #[trigger] iovec(bytes@, k).1 > 0x7fff_ffff_ffff_ffff));
    let mut segments: Vec<(u64, u64)> = Vec::new();
    let mut sum: u64 = 0;
    let mut i: u64 = 0;
    // Set when a segment after the first lies outside user space: it ends
    // the list.
    let mut stopped = false;
    while i < count && !stopped
        invariant
            i <= count <= UIO_MAXIOV,
            bytes@.len() >= 16 * count,
            state.wf(),
            state.pending() == Pending::Nothing,
            state.blocked() == old(state).blocked(),
            *state == *old(state),
            actions@.len() == 0,
            segments@.len() <= i,
            sum <= MAX_RW_COUNT,
            sum as int == total(segments@, 0, segments@.len() as int),
            segments_ok(segments@),
            !(exists|k: int|
                0 <= k < count && #[trigger] iovec(bytes@, k).1 > 0x7fff_ffff_ffff_ffff),
            i > 0 ==> user_range(iovec(bytes@, 0).0, iovec(bytes@, 0).1),
            stopped ==> i > 0,
            segments@ + (if stopped {
                Seq::empty()
            } else {
                kept(bytes@, count as int, i as int, sum as int)
            }) == kept(bytes@, count as int, 0, 0),
        decreases
                count - i + (if stopped {
                    0int
                } else {
                    1int
                }),
    {
        let base = read_u64(bytes, (16 * i) as usize);
        let mut len = read_u64(bytes, (16 * i + 8) as usize);
        proof {
            assert(iovec(bytes@, i as int) == (base, len));
        }
        if base > USER_LIMIT || len > USER_LIMIT - base {
            if i == 0 {
                actions.push(Action::Return(-EFAULT));
                assert(actions@ =~= seq![Action::Return((-EFAULT) as i64)]);
                return actions;
            }
            proof {
                assert(segments@ + Seq::<(u64, u64)>::empty() =~= segments@);
            }
            stopped = true;
        } else {
            let ghost before = segments@;
            let ghost sum_before = sum as int;
            if len > MAX_RW_COUNT - sum {
                len = MAX_RW_COUNT - sum;
            }
            add_segment(&mut segments, base, len);
            sum += len;
            proof {
                let rest = kept(bytes@, count as int, i + 1, sum as int);
                if len > 0 {
                    assert(before + (seq![(base, len)] + rest) =~= before.push((base, len)) + rest);
                } else {
                    assert(before + rest =~= segments@ + rest);
                }
                let _ = sum_before;
            }
            i += 1;
        }
    }
    proof {
        if !stopped {
            assert(kept(bytes@, count as int, i as int, sum as int) == Seq::<(u64, u64)>::empty());
        }
        assert(segments@ + Seq::<(u64, u64)>::empty() =~= segments@);
        assert(segments@ == kept(bytes@, count as int, 0, 0));
    }
    if segments.len() == 0 {
        actions.push(Action::Return(0));
        assert(actions@ =~= seq![Action::Return(0)]);
        return actions;
    }
    proof {
        // Each part of writev_ok, from the loop's invariants.
        assert(0 < segments@.len() <= UIO_MAXIOV);
        assert(segments_ok(segments@));
        assert(total(segments@, 0, segments@.len() as int) <= MAX_RW_COUNT);
    }
    writev_into(state, segments, pipe, nonblock)
}

fn copied(state: &mut KernelState, len: u64) -> (actions: Vec<Action>)
    requires
        old(state).wf(),
    ensures
        final(state).wf(),
        same_fs(*old(state), *final(state)),
        !(old(state).pending() is Frame) ==> final(state).cwd() == old(state).cwd(),
        !(old(state).pending() is ConsoleOut) ==> final(state).tty() == old(state).tty(),
        !(old(state).pending() is Read || old(state).pending() is Dents || old(
            state,
        ).pending() is Frame || old(state).pending() is PipeFds) ==> final(state).files() == old(
            state,
        ).files(),
        copied_spec(*old(state), *final(state), len, actions@),
{
    let mut actions = Vec::new();
    match state.pending {
        Pending::Frame => {
            state.pending = Pending::Nothing;
            if len < SIGFRAME_SIZE {
                if state.pid == INIT {
                    state.pending = Pending::Frame;
                    actions.push(Action::Exit((128 + SIGSEGV) as u8));
                    return actions;
                }
                return exit_process(state, SIGSEGV as u16);
            }
        },
        Pending::PollOut { fds, count, entry } => {
            let at = (8 * (entry + 1)) as usize;
            if len < 2 {
                state.pending = Pending::Nothing;
                actions.push(Action::Return(-EFAULT));
            } else if at + 8 <= state.pollfds.len() {
                let mut bytes = Vec::new();
                bytes.push(state.pollfds[at + 6]);
                bytes.push(state.pollfds[at + 7]);
                proof {
                    assert(bytes@ =~= state.pollfds@.subrange(at + 6, at + 8));
                }
                state.pending = Pending::PollOut { fds, count, entry: entry + 1 };
                actions.push(Action::CopyToUser { address: fds + at as u64 + 6, bytes });
            } else {
                state.pending = Pending::Nothing;
                actions.push(Action::Return(count as i64));
            }
        },
        Pending::WaitStatus { pid, rusage } => {
            if len < 4 {
                state.pending = Pending::Nothing;
                actions.push(Action::Return(-EFAULT));
            } else if rusage != 0 {
                state.pending = Pending::WaitUsage { pid };
                actions.push(
                    Action::CopyToUser { address: rusage, bytes: zeros(RUSAGE_SIZE as usize) },
                );
            } else {
                state.pending = Pending::Nothing;
                actions.push(Action::Return(pid as i64));
            }
        },
        Pending::PipeFds { rd, wr } => {
            return pipe_copied(state, len, rd, wr);
        },
        Pending::WaitUsage { pid } => {
            state.pending = Pending::Nothing;
            actions.push(
                Action::Return(
                    if len < RUSAGE_SIZE {
                        -EFAULT
                    } else {
                        pid as i64
                    },
                ),
            );
        },
        Pending::SendDone { total } => {
            state.pending = Pending::Nothing;
            actions.push(
                Action::Return(
                    if len < 8 {
                        -EFAULT
                    } else {
                        total as i64
                    },
                ),
            );
        },
        Pending::SigmaskOld => {
            state.pending = Pending::Nothing;
            actions.push(
                Action::Return(
                    if len < 8 {
                        -EFAULT
                    } else {
                        0
                    },
                ),
            );
        },
        Pending::TodOut { tz } => {
            if len < 16 {
                state.pending = Pending::Nothing;
                actions.push(Action::Return(-EFAULT));
            } else if tz != 0 {
                state.pending = Pending::Fill { size: 8 };
                actions.push(Action::CopyToUser { address: tz, bytes: zeros(8) });
            } else {
                state.pending = Pending::Nothing;
                actions.push(Action::Return(0));
            }
        },
        Pending::Fill { size } => {
            state.pending = Pending::Nothing;
            actions.push(
                Action::Return(
                    if len < size {
                        -EFAULT
                    } else {
                        0
                    },
                ),
            );
        },
        Pending::StatOut => {
            state.pending = Pending::Nothing;
            actions.push(
                Action::Return(
                    if len < STAT_SIZE as u64 {
                        -EFAULT
                    } else {
                        0
                    },
                ),
            );
        },
        Pending::Out { len: total } => {
            state.pending = Pending::Nothing;
            actions.push(
                Action::Return(
                    if len < total {
                        -EFAULT
                    } else {
                        total as i64
                    },
                ),
            );
        },
        Pending::ConsoleOut { count } => {
            state.pending = Pending::Nothing;
            match state.tty.peek(count as usize) {
                Some(out) => {
                    let got = if len < out.len() as u64 {
                        len
                    } else {
                        out.len() as u64
                    };
                    if got == 0 {
                        actions.push(Action::Return(-EFAULT));
                    } else {
                        state.tty.read(got as usize);
                        actions.push(Action::Return(got as i64));
                    }
                },
                None => actions.push(Action::Return(-EFAULT)),
            }
        },
        Pending::Dents { fd, pos, total } => {
            state.pending = Pending::Nothing;
            if len < total {
                actions.push(Action::Return(-EFAULT));
            } else {
                match state.files.get(fd as u64) {
                    Some(f) => {
                        let ghost before = state.files;
                        let ghost files = state.files;
                        state.files.set_file(fd, OpenFile { offset: pos, ..f });
                        proof {
                            lemma_table_files(
                                state.pid,
                                state.ppid,
                                state.procs@,
                                state.zombies@,
                                state.next_pid,
                                state.frames,
                                state.memory,
                                files,
                                state.fs,
                                state.kernel@,
                                state.files,
                            );
                        }
                        proof {
                            file::lemma_files_ok_set(
                                state.fs,
                                before,
                                state.files,
                                before.fd(fd as int).unwrap().file as int,
                            );
                        }
                        actions.push(Action::Return(total as i64));
                    },
                    None => actions.push(Action::Return(-EBADF)),
                }
            }
        },
        Pending::PipeRead { slot: pipe, asked } => {
            return pipe_consumed(state, len, pipe, asked);
        },
        Pending::Read { fd, offset, asked } => {
            state.pending = Pending::Nothing;
            let ghost files = state.files;
            let r = file::read_done(&state.fs, &mut state.files, fd, offset, asked, len);
            proof {
                lemma_table_files(
                    state.pid,
                    state.ppid,
                    state.procs@,
                    state.zombies@,
                    state.next_pid,
                    state.frames,
                    state.memory,
                    files,
                    state.fs,
                    state.kernel@,
                    state.files,
                );
            }
            actions.push(Action::Return(r));
        },
        _ => {},
    }
    proof {
        assert(actions@ =~= actions@);
    }
    actions
}

/// [`clock_kind`], computed.
fn clock_kind_of(id: u64) -> (r: Option<bool>)
    ensures
        r == clock_kind(id),
{
    if id == 0 || id == 5 || id == 8 || id == 11 {
        Some(true)
    } else if id == 1 || id == 2 || id == 3 || id == 4 || id == 6 || id == 7 || id == 9 {
        Some(false)
    } else {
        None
    }
}

/// `n` zero bytes.
fn zeros(n: usize) -> (r: Vec<u8>)
    ensures
        r@ == Seq::new(n as nat, |i: int| 0u8),
{
    let mut r = Vec::new();
    meta::push_zeros(&mut r, n);
    assert(r@ =~= Seq::new(n as nat, |i: int| 0u8));
    r
}

/// The bytes of a `timespec`, or of a `timeval` if `micro`, for `ns`
/// nanoseconds.
fn time_bytes(ns: u64, micro: bool) -> (r: Vec<u8>)
    ensures
        r@ == if micro {
            timeval_bytes(ns)
        } else {
            timespec_bytes(ns)
        },
{
    let mut r = Vec::new();
    meta::push_le(&mut r, ns / NSEC_PER_SEC, 8);
    meta::push_le(
        &mut r,
        if micro {
            ns % NSEC_PER_SEC / 1000
        } else {
            ns % NSEC_PER_SEC
        },
        8,
    );
    r
}

/// What the time does to the syscall waiting for it.
fn time(state: &mut KernelState, monotonic: u64, realtime: u64) -> (actions: Vec<Action>)
    requires
        old(state).wf(),
    ensures
        final(state).wf(),
        same_tree(*old(state), *final(state)),
        final(state).files() == old(state).files(),
        final(state).tty() == old(state).tty(),
        time_spec(*old(state), *final(state), monotonic, realtime, actions@),
{
    let mut actions = Vec::new();
    match state.pending {
        Pending::ClockRead { wall, buf } => {
            state.pending = Pending::Fill { size: 16 };
            actions.push(
                Action::CopyToUser {
                    address: buf,
                    bytes: time_bytes(
                        if wall {
                            realtime
                        } else {
                            monotonic
                        },
                        false,
                    ),
                },
            );
        },
        Pending::TodRead { tv, tz } => {
            state.pending = Pending::TodOut { tz };
            actions.push(Action::CopyToUser { address: tv, bytes: time_bytes(realtime, true) });
        },
        Pending::SleepClock { ns, wall, abs } => {
            let end = if !abs {
                if monotonic > u64::MAX - ns {
                    u64::MAX
                } else {
                    monotonic + ns
                }
            } else if !wall {
                ns
            } else if ns <= realtime {
                monotonic
            } else if monotonic > u64::MAX - (ns - realtime) {
                u64::MAX
            } else {
                monotonic + (ns - realtime)
            };
            if end <= monotonic {
                state.pending = Pending::Nothing;
                actions.push(Action::Return(0));
            } else {
                state.pending = Pending::Sleeping { deadline: end };
                actions.push(Action::SleepUntil(end));
            }
        },
        Pending::Sleeping { deadline } => {
            if deadline <= monotonic {
                state.pending = Pending::Nothing;
                actions.push(Action::Return(0));
            } else {
                actions.push(Action::SleepUntil(deadline));
            }
        },
        Pending::PollClock { fds, ns } => {
            let end = if monotonic > u64::MAX - ns {
                u64::MAX
            } else {
                monotonic + ns
            };
            if end <= monotonic {
                return poll_finish(state, fds);
            }
            state.pending = Pending::Polling { fds, end: Some(end) };
            actions.push(Action::SleepUntil(end));
        },
        Pending::Polling { fds, end: Some(end) } => {
            if end <= monotonic {
                return poll_finish(state, fds);
            }
            actions.push(Action::SleepUntil(end));
        },
        _ => {},
    }
    proof {
        assert(actions@ =~= actions@);
    }
    actions
}

/// A `read` of the console, of up to `count` bytes into `buf`.
fn console_read(state: &mut KernelState, buf: u64, count: u64, nonblock: bool) -> (actions: Vec<
    Action,
>)
    requires
        old(state).wf(),
    ensures
        final(state).wf(),
        same_fs(*old(state), *final(state)),
        !background(*old(state)) ==> final(state).cwd() == old(state).cwd() && final(state).files()
            == old(state).files(),
        console_read_spec(*old(state), *final(state), buf, count, nonblock, actions@),
{
    if background_of(state) {
        if ignores_of(state, SIGTTIN) || orphan_group_of(state, state.job.pgid) {
            let mut actions = Vec::new();
            actions.push(Action::Return(-EIO));
            return actions;
        }
        return bg_signal(state, SIGTTIN);
    }
    let count = if count <= MAX_RW_COUNT {
        count
    } else {
        MAX_RW_COUNT
    };
    let mut actions = Vec::new();
    let t = state.tty.get_termios();
    // Nothing to read, or nothing waiting in non-canonical mode with VMIN 0:
    // no wait, even without O_NONBLOCK.
    if count == 0 || (!state.tty.has_line() && t.lflag & tty::ICANON == 0 && t.cc[tty::VMIN] == 0) {
        actions.push(Action::Return(0));
    } else if !state.tty.has_line() && nonblock {
        actions.push(Action::Return(-EAGAIN));
    } else if !state.tty.has_line() {
        state.pending = Pending::ConsoleRead { buf, count };
        actions.push(Action::Block);
    } else {
        return offer_line(state, buf, count);
    }
    actions
}

/// Offers a console `read` into `buf` up to `count` bytes of the
/// terminal's oldest completed line: an end of file is taken at once;
/// other bytes are copied, and taken once the copy reports.
fn offer_line(state: &mut KernelState, buf: u64, count: u64) -> (actions: Vec<Action>)
    requires
        old(state).wf(),
        old(state).tty().lines().len() > 0,
        0 < count <= MAX_RW_COUNT,
    ensures
        final(state).procs() == old(state).procs(),
        final(state).wf(),
        same_tree(*old(state), *final(state)),
        final(state).files() == old(state).files(),
        offered(*old(state), *final(state), buf, count, actions@),
{
    let mut actions = Vec::new();
    if let Some(out) = state.tty.peek(count as usize) {
        if out.len() == 0 {
            state.tty.read(count as usize);
            state.pending = Pending::Nothing;
            actions.push(Action::Return(0));
        } else {
            state.pending = Pending::ConsoleOut { count };
            actions.push(Action::CopyToUser { address: buf, bytes: out });
        }
    }
    actions
}

/// Takes typed `bytes`, as [`input_spec`] says.
#[verifier::spinoff_prover]
fn input(state: &mut KernelState, bytes: &[u8]) -> (actions: Vec<Action>)
    requires
        old(state).wf(),
    ensures
        final(state).wf(),
        same_fs(*old(state), *final(state)),
        !raises(*old(state), bytes@) ==> final(state).cwd() == old(state).cwd()
            && final(state).files() == old(state).files(),
        input_spec(*old(state), *final(state), bytes@, actions@),
{
    let ctty = state.ctty;
    let (mut actions, raised) = typed(state, bytes);
    let ghost m = *state;
    let ghost acts = actions@;
    if raised.len() == 0 {
        return actions;
    }
    let pgrp = match ctty {
        Some(c) => c.pgrp,
        None => {
            return actions;
        },
    };
    if !sends_ok_of(&state.pending) {
        return actions;
    }
    // The stored processes of the group first.

    let mut ended: Vec<u32> = Vec::new();
    let mut reaps: Vec<Action> = Vec::new();
    let mut i: usize = 0;
    proof {
        assert(raised@.take(0) =~= Seq::<u64>::empty());
        assert(Seq::<u32>::empty().map_values(|pid: u32| Action::Reap(pid)) =~= Seq::<
            Action,
        >::empty());
    }
    while i < raised.len()
        invariant
            state.wf(),
            i <= raised@.len(),
            forall|j: int|
                0 <= j < raised@.len() ==> raised@[j] == 2 || raised@[j] == 3 || raised@[j] == 20,
            but_signals(m, *state),
            same_fs(m, *state),
            state.pending() == m.pending(),
            state.pollfds() == m.pollfds(),
            sends_ok(m.pending()),
            group_from(
                m,
                pgrp,
                raised@.take(i as int),
                m.procs(),
                m.zombies(),
                m.ppid(),
                m.ctty(),
                m.signals(),
                Seq::empty(),
            ) == (
                state.procs(),
                state.zombies(),
                state.ppid(),
                state.ctty(),
                state.signals(),
                ended@,
            ),
            reaps@ == ended@.map_values(|pid: u32| Action::Reap(pid)),
        decreases raised@.len() - i,
    {
        let ghost e0 = ended@;
        let ghost r0 = reaps@;
        send_to(state, Ghost(m), Who::Group(pgrp), raised[i], &mut ended, &mut reaps);
        proof {
            assert(raised@.take(i + 1).drop_last() =~= raised@.take(i as int));
            assert(ended@ =~= e0 + ended@.skip(e0.len() as int));
            assert(reaps@ =~= ended@.map_values(|pid: u32| Action::Reap(pid)));
        }
        i += 1;
    }
    proof {
        assert(raised@.take(i as int) =~= raised@);
    }
    // Then the running process, if in the group.
    let init = state.pid == INIT;
    let mut mine = state.signals;
    if state.job.pgid == pgrp {
        let mut j: usize = 0;
        proof {
            assert(raised@.take(0) =~= Seq::<u64>::empty());
        }
        while j < raised.len()
            invariant
                j <= raised@.len(),
                forall|k: int|
                    0 <= k < raised@.len() ==> raised@[k] == 2 || raised@[k] == 3 || raised@[k]
                        == 20,
                mine == sent_each(
                    state.signals(),
                    state.blocked(),
                    state.sigactions(),
                    init,
                    raised@.take(j as int),
                ),
            decreases raised@.len() - j,
        {
            let sig = raised[j];
            let drop = discards_of(state.blocked, &state.sigactions, init, sig);
            mine = sent_of(mine, drop, sig);
            proof {
                assert(raised@.take(j + 1).drop_last() =~= raised@.take(j as int));
            }
            j += 1;
        }
        proof {
            assert(raised@.take(j as int) =~= raised@);
        }
    }
    let (rest, fatal) = delivery_of(mine, state.blocked, &state.sigactions, init);
    let ghost e = *state;
    if let Some(s) = fatal {
        // Only the echo stays, before the end.
        let echo = actions.remove(0);
        let mut exit = exit_process(state, s as u16);
        let ghost x = exit@;
        let ghost n = reaps@.len();
        reaps.push(echo);
        reaps.append(&mut exit);
        proof {
            assert(reaps@.take(n as int) =~= ended@.map_values(|pid: u32| Action::Reap(pid)));
            assert(reaps@.skip(n as int + 1) =~= x);
        }
        return reaps;
    }
    let orphan = orphan_group_of(state, state.job.pgid);
    let rest0 = rest;
    let rest = unstopped_of(rest0, state.blocked, &state.sigactions, orphan);
    state.signals = rest;
    proof {
        lemma_delivery_settles(mine, e.blocked, e.sigactions@, init, 1);
        lemma_settled_unstopped(rest0, e.blocked, e.sigactions@, init, orphan);
        lemma_signals_running(
            e.signals,
            e.blocked,
            e.sigactions@,
            e.pid,
            e.procs@,
            rest,
            e.blocked,
            e.sigactions@,
        );
    }
    let ghost n = reaps@.len();
    if let Some(s) = next_caught_of(rest, state.blocked, &state.sigactions) {
        let r = match state.pending {
            Pending::ConsoleRead { .. } | Pending::PipeWait => if state.sigactions[(s
                - 1) as usize].flags & SA_RESTART != 0 {
                Some(Action::Restart)
            } else {
                Some(Action::Return(-EINTR))
            },
            Pending::Sleeping { .. } | Pending::Polling { .. } => Some(Action::Return(-EINTR)),
            Pending::Suspended { saved } => {
                state.saved = Some(saved);
                Some(Action::Return(-EINTR))
            },
            _ => None,
        };
        if let Some(r) = r {
            state.pending = Pending::Nothing;
            let echo = actions.remove(0);
            reaps.push(echo);
            reaps.push(r);
            proof {
                assert(reaps@.take(n as int) =~= ended@.map_values(|pid: u32| Action::Reap(pid)));
                assert(reaps@.skip(n as int) =~= seq![acts[0], r]);
            }
            return reaps;
        }
    }
    if let Some(s) = stop_of_exec(rest, state.blocked, &state.sigactions, init) {
        let restart = match state.pending {
            Pending::Nothing => Some(false),
            Pending::ConsoleRead { .. }
            | Pending::Sleeping { .. }
            | Pending::Polling { .. }
            | Pending::PipeWait => Some(true),
            _ => None,
        };
        if let Some(restart) = restart {
            state.pending = Pending::Nothing;
            let echo = actions.remove(0);
            reaps.push(echo);
            if restart {
                reaps.push(Action::Restart);
            }
            let ghost e = *state;
            let ghost h = reaps@;
            let mut tail = stop_running(state, s);
            let ghost t = tail@;
            reaps.append(&mut tail);
            proof {
                assert(reaps@.take(n as int) =~= ended@.map_values(|pid: u32| Action::Reap(pid)));
                assert(reaps@.skip(h.len() as int) =~= t);
                assert(but_signals(m, e));
                let k = if m.pending() is Nothing {
                    n + 1
                } else {
                    n + 2
                };
                assert(h.len() == k);
                assert(reaps@[n as int] == acts[0]);
                assert(!(m.pending() is Nothing) ==> reaps@[n as int + 1] == Action::Restart);
                assert(stoppable(m.pending()));
                assert(next_caught(rest, m.blocked(), m.sigactions(), 1) is Some ==> !interruptible(
                    m.pending(),
                ));
                assert(stop_of(rest, m.blocked(), m.sigactions(), init) == Some(s));
                assert(stop_spec(e, *state, s, reaps@.skip(k as int)));
            }
            return reaps;
        }
    }
    reaps.append(&mut actions);
    proof {
        assert(reaps@.take(n as int) =~= ended@.map_values(|pid: u32| Action::Reap(pid)));
        assert(reaps@.skip(n as int) =~= acts);
    }
    reaps
}

/// [`sends_ok`], computed.
fn sends_ok_of(p: &Pending) -> (r: bool)
    ensures
        r == sends_ok(*p),
{
    matches!(
        p,
        Pending::Nothing | Pending::ConsoleRead { .. } | Pending::ConsoleOut { .. }
            | Pending::Sleeping { .. } | Pending::Polling { .. } | Pending::PollOut { .. }
            | Pending::Suspended { .. } | Pending::PipeWait
    )
}

/// Takes typed `bytes`, as [`typed_spec`] says: echoes them, and completes
/// a console `read` waiting for a line, once one is complete; returns the
/// signals they raise, as [`tty::type_signals`] says.
fn typed(state: &mut KernelState, bytes: &[u8]) -> (r: (Vec<Action>, Vec<u64>))
    requires
        old(state).wf(),
    ensures
        final(state).wf(),
        same_tree(*old(state), *final(state)),
        final(state).files() == old(state).files(),
        typed_spec(*old(state), *final(state), bytes@, r.0@),
        r.1@ == tty::type_signals(old(state).tty().settings(), bytes@),
        forall|i: int| 0 <= i < r.1@.len() ==> r.1@[i] == 2 || r.1@[i] == 3 || r.1@[i] == 20,
{
    let (echo, raised) = state.tty.feed(bytes);
    let mut actions = Vec::new();
    actions.push(Action::Console(echo));
    if let Pending::ConsoleRead { buf, count } = state.pending {
        if state.tty.has_line() {
            let mut more = offer_line(state, buf, count);
            let ghost taken = more@;
            actions.append(&mut more);
            proof {
                assert(actions@.drop_first() =~= taken);
            }
        } else {
            actions.push(Action::Block);
            proof {
                assert(actions@ =~= seq![actions@[0], Action::Block]);
            }
        }
    } else if let Pending::Sleeping { deadline } = state.pending {
        actions.push(Action::SleepUntil(deadline));
        proof {
            assert(actions@ =~= seq![actions@[0], Action::SleepUntil(deadline)]);
        }
    } else if let Pending::Suspended { .. }
    | Pending::PipeWait = state.pending {
        actions.push(Action::Block);
        proof {
            assert(actions@ =~= seq![actions@[0], Action::Block]);
        }
    } else if let Pending::Polling { fds, end } = state.pending {
        let mut more = poll_input(state, fds, end);
        let ghost goes_on = more@;
        actions.append(&mut more);
        proof {
            assert(actions@.drop_first() =~= goes_on);
        }
    } else {
        proof {
            assert(actions@ =~= seq![actions@[0]]);
        }
    }
    let ghost mid = *state;
    hear_waits(state);
    proof {
        assert(state.tty() == mid.tty() && state.pending() == mid.pending() && state.pollfds()
            == mid.pollfds() && state.files() == mid.files() && state.fs() == mid.fs()
            && state.cwd() == mid.cwd() && state.initramfs_len() == mid.initramfs_len());
    }
    (actions, raised)
}

/// [`revents`], computed.
fn revents_of(files: &Files, fs: &Fs, pipes: &[Pipe], readable: bool, fd: u32, events: u16) -> (r:
    u16)
    requires
        files.wf(),
        fs.wf(),
        file::files_ok(*fs, *files),
        pipes@.len() == MAX_PIPES,
        forall|p: int| 0 <= p < MAX_PIPES ==> #[trigger] pipes@[p].ok(),
    ensures
        r == revents(*files, *fs, pipes@, readable, fd, events),
{
    if fd >= 0x8000_0000 {
        return 0;
    }
    match files.get(fd as u64) {
        None => POLLNVAL,
        Some(f) => {
            proof {
                assert(files.file(files.fd(fd as int).unwrap().file as int) is Some);
            }
            if let Some(p) = f.pipe {
                let held = pipes[p].held();
                let access = f.flags & 3;
                let rd: u16 = if !(access == 0 || access == 2) {
                    0
                } else {
                    (if held > 0 {
                        POLLIN | POLLRDNORM
                    } else {
                        0
                    }) | (if !pipe::end_of(files, p, true) {
                        POLLHUP
                    } else {
                        0
                    })
                };
                let wr: u16 = if !(access == 1 || access == 2) {
                    0
                } else {
                    (if PIPE_SIZE - held >= pipe::PIPE_BUF {
                        POLLOUT | POLLWRNORM
                    } else {
                        0
                    }) | (if !pipe::end_of(files, p, false) {
                        POLLERR
                    } else {
                        0
                    })
                };
                return (rd | wr) & (events | POLLERR | POLLHUP);
            }
            let ready = if is_console(fs, f.ino) && !readable {
                POLLOUT | POLLWRNORM
            } else {
                POLLIN | POLLRDNORM | POLLOUT | POLLWRNORM
            };
            ready & (events | POLLERR | POLLHUP)
        },
    }
}

/// [`poll_out`] and [`poll_count`] of every entry of `bytes`, computed.
fn poll_scan(files: &Files, fs: &Fs, pipes: &[Pipe], readable: bool, bytes: &[u8]) -> (r: (
    Vec<u8>,
    u64,
))
    requires
        files.wf(),
        fs.wf(),
        file::files_ok(*fs, *files),
        pipes@.len() == MAX_PIPES,
        forall|p: int| 0 <= p < MAX_PIPES ==> #[trigger] pipes@[p].ok(),
    ensures
        r.0@ == poll_out(*files, *fs, pipes@, readable, bytes@, bytes@.len() as int / 8),
        r.1 as int == poll_count(*files, *fs, pipes@, readable, bytes@, bytes@.len() as int / 8),
        r.0@.len() <= bytes@.len(),
        bytes@.len() >= 8 ==> r.0@.len() >= 8,
{
    let n = bytes.len() / 8;
    let mut out = Vec::new();
    let mut count: u64 = 0;
    let mut k: usize = 0;
    while k < n
        invariant
            n == bytes@.len() / 8,
            k <= n,
            count <= k,
            files.wf(),
            fs.wf(),
            file::files_ok(*fs, *files),
            pipes@.len() == MAX_PIPES,
            forall|p: int| 0 <= p < MAX_PIPES ==> #[trigger] pipes@[p].ok(),
            out@ == poll_out(*files, *fs, pipes@, readable, bytes@, k as int),
            out@.len() == 8 * k,
            count as int == poll_count(*files, *fs, pipes@, readable, bytes@, k as int),
        decreases n - k,
    {
        let i = 8 * k;
        let fd = (bytes[i] as u32) | ((bytes[i + 1] as u32) << 8u32) | ((bytes[i + 2] as u32)
            << 16u32) | ((bytes[i + 3] as u32) << 24u32);
        let events = (bytes[i + 4] as u16) | ((bytes[i + 5] as u16) << 8u16);
        let r = revents_of(files, fs, pipes, readable, fd, events);
        let ghost before = out@;
        let mut j = i;
        while j < i + 6
            invariant
                i == 8 * k,
                i + 8 <= bytes@.len(),
                i <= j <= i + 6,
                out@ == before + bytes@.subrange(i as int, j as int),
            decreases i + 6 - j,
        {
            out.push(bytes[j]);
            j += 1;
            assert(out@ =~= before + bytes@.subrange(i as int, j as int));
        }
        out.push((r & 0xff) as u8);
        out.push((r >> 8u16) as u8);
        if r != 0 {
            count += 1;
        }
        k += 1;
        assert(out@ =~= poll_out(*files, *fs, pipes@, readable, bytes@, k as int));
    }
    (out, count)
}

/// Ends the `ppoll` in progress, of the entries the state keeps at `fds`,
/// as [`poll_done`] says.
fn poll_finish(state: &mut KernelState, fds: u64) -> (actions: Vec<Action>)
    requires
        old(state).wf(),
        old(state).pollfds().len() == 0 || user_range(fds, old(state).pollfds().len() as u64),
    ensures
        final(state).procs() == old(state).procs(),
        final(state).pipes() == old(state).pipes(),
        final(state).wf(),
        same_tree(*old(state), *final(state)),
        final(state).files() == old(state).files(),
        final(state).tty() == old(state).tty(),
        poll_done(old(state).pollfds(), *final(state), fds, actions@),
{
    let (out, count) = poll_scan(
        &state.files,
        &state.fs,
        state.pipes.as_slice(),
        state.tty.has_line(),
        &state.pollfds,
    );
    let mut actions = Vec::new();
    if state.pollfds.len() < 8 {
        state.pollfds = out;
        state.pending = Pending::Nothing;
        actions.push(
            Action::Return(
                if fds <= USER_LIMIT {
                    0
                } else {
                    -EFAULT
                },
            ),
        );
    } else {
        let mut first = Vec::new();
        first.push(out[6]);
        first.push(out[7]);
        proof {
            assert(first@ =~= out@.subrange(6, 8));
        }
        state.pollfds = out;
        state.pending = Pending::PollOut { fds, count, entry: 0 };
        actions.push(Action::CopyToUser { address: fds + 6, bytes: first });
    }
    actions
}

/// Goes on with the `ppoll` waiting until `end`, as [`poll_goes_on`] says,
/// after bytes were typed.
fn poll_input(state: &mut KernelState, fds: u64, end: Option<u64>) -> (actions: Vec<Action>)
    requires
        old(state).wf(),
        old(state).pending() == (Pending::Polling { fds, end }),
    ensures
        final(state).procs() == old(state).procs(),
        final(state).wf(),
        same_tree(*old(state), *final(state)),
        final(state).files() == old(state).files(),
        final(state).tty() == old(state).tty(),
        poll_goes_on(*old(state), *final(state), fds, end, actions@),
{
    let (_, count) = poll_scan(
        &state.files,
        &state.fs,
        state.pipes.as_slice(),
        state.tty.has_line(),
        &state.pollfds,
    );
    if count > 0 {
        return poll_finish(state, fds);
    }
    let mut actions = Vec::new();
    actions.push(
        match end {
            None => Action::Block,
            Some(d) => Action::SleepUntil(d),
        },
    );
    actions
}

/// Goes on with the `ppoll` in progress, its entries copied, as [`polled`]
/// says.
/// A `ppoll` of the entries the state keeps at `fds`, which waited while
/// another process ran, as [`repolled`] says.
fn poll_again(state: &mut KernelState, fds: u64, end: Option<u64>, expired: bool) -> (actions: Vec<
    Action,
>)
    requires
        old(state).wf(),
        old(state).pollfds().len() == 0 || user_range(fds, old(state).pollfds().len() as u64),
    ensures
        final(state).wf(),
        same_tree(*old(state), *final(state)),
        final(state).files() == old(state).files(),
        final(state).tty() == old(state).tty(),
        repolled(old(state).pollfds(), *final(state), fds, end, expired, actions@),
{
    let (_, count) = poll_scan(
        &state.files,
        &state.fs,
        state.pipes.as_slice(),
        state.tty.has_line(),
        &state.pollfds,
    );
    if count > 0 || expired {
        return poll_finish(state, fds);
    }
    let mut actions = Vec::new();
    if next_caught_of(state.signals, state.blocked, &state.sigactions).is_some() {
        state.pending = Pending::Nothing;
        actions.push(Action::Return(-EINTR));
        return actions;
    }
    state.pending = Pending::Polling { fds, end };
    actions.push(
        match end {
            None => Action::Block,
            Some(d) => Action::SleepUntil(d),
        },
    );
    actions
}

fn poll_wait(state: &mut KernelState, fds: u64, timeout: Option<u64>) -> (actions: Vec<Action>)
    requires
        old(state).wf(),
        old(state).pollfds().len() == 0 || user_range(fds, old(state).pollfds().len() as u64),
    ensures
        final(state).wf(),
        same_tree(*old(state), *final(state)),
        final(state).files() == old(state).files(),
        final(state).tty() == old(state).tty(),
        polled(old(state).pollfds(), *final(state), fds, timeout, actions@),
{
    let (_, count) = poll_scan(
        &state.files,
        &state.fs,
        state.pipes.as_slice(),
        state.tty.has_line(),
        &state.pollfds,
    );
    if count > 0 || matches!(timeout, Some(0)) {
        return poll_finish(state, fds);
    }
    let mut actions = Vec::new();
    match timeout {
        None => {
            state.pending = Pending::Polling { fds, end: None };
            actions.push(Action::Block);
        },
        Some(ns) => {
            state.pending = Pending::PollClock { fds, ns };
            actions.push(Action::ReadClock);
        },
    }
    actions
}

/// Goes on with a `ppoll` of `nfds` entries at `fds`, as [`poll_fds_spec`]
/// says.
fn poll_fds(state: &mut KernelState, fds: u64, nfds: u64, timeout: Option<u64>) -> (actions: Vec<
    Action,
>)
    requires
        old(state).wf(),
        nfds <= MAX_FDS,
    ensures
        final(state).wf(),
        same_tree(*old(state), *final(state)),
        final(state).files() == old(state).files(),
        final(state).tty() == old(state).tty(),
        poll_fds_spec(*old(state), *final(state), fds, nfds, timeout, actions@),
{
    let mut actions = Vec::new();
    if nfds == 0 {
        state.pending = Pending::Nothing;
        state.pollfds = Vec::new();
        return poll_wait(state, fds, timeout);
    } else if fds > USER_LIMIT - 8 * nfds {
        state.pending = Pending::Nothing;
        actions.push(Action::Return(-EFAULT));
    } else {
        state.pending = Pending::PollFds { fds, nfds, timeout };
        actions.push(Action::CopyFromUser { address: fds, len: 8 * nfds, to: Sink::Kernel });
    }
    actions
}

/// Sends the first `got` bytes of `bytes` to the console, processed by the
/// terminal.
fn send(state: &mut KernelState, bytes: &[u8], got: usize) -> (r: Action)
    requires
        old(state).wf(),
        got <= bytes@.len(),
    ensures
        final(state).wf(),
        same_tree(*old(state), *final(state)),
        final(state).files() == old(state).files(),
        final(state).pending() == old(state).pending(),
        final(state).segments() == old(state).segments(),
        old(state).but_tty(*final(state)),
        r matches Action::Console(sent) && wrote(
            old(state).tty(),
            final(state).tty(),
            bytes@.take(got as int),
            sent@,
        ),
{
    let chunk = slice_prefix(bytes, got);
    Action::Console(state.tty.output(chunk.as_slice()))
}

/// A `read` of pipe `p`, as [`pipe_read_spec`] says.
fn pipe_read(state: &mut KernelState, p: usize, buf: u64, count: u64, nonblock: bool) -> (actions:
    Vec<Action>)
    requires
        old(state).wf(),
        p < MAX_PIPES,
    ensures
        final(state).wf(),
        same_tree(*old(state), *final(state)),
        final(state).files() == old(state).files(),
        final(state).tty() == old(state).tty(),
        pipe_read_spec(*old(state), *final(state), p as int, buf, count, nonblock, actions@),
{
    let count = if count <= MAX_RW_COUNT {
        count
    } else {
        MAX_RW_COUNT
    };
    let mut actions = Vec::new();
    let held = state.pipes[p].held();
    if count == 0 {
        actions.push(Action::Return(0));
    } else if held > 0 {
        let n = if count <= held {
            count
        } else {
            held
        };
        let bytes = state.pipes[p].take(n as usize);
        state.pending = Pending::PipeRead { slot: p, asked: n };
        actions.push(Action::CopyToUser { address: buf, bytes });
    } else if pipe::end_of(&state.files, p, true) {
        if nonblock {
            actions.push(Action::Return(-EAGAIN));
        } else {
            state.pending = Pending::PipeWait;
            actions.push(Action::Block);
        }
    } else {
        actions.push(Action::Return(0));
    }
    actions
}

/// A `read` of pipe `p` that asked for `asked` bytes, `len` of them copied,
/// as [`copied_spec`] says.
fn pipe_consumed(state: &mut KernelState, len: u64, p: usize, asked: u64) -> (actions: Vec<Action>)
    requires
        old(state).wf(),
        old(state).pending() == (Pending::PipeRead { slot: p, asked }),
    ensures
        final(state).wf(),
        same_tree(*old(state), *final(state)),
        final(state).files() == old(state).files(),
        final(state).tty() == old(state).tty(),
        copied_spec(*old(state), *final(state), len, actions@),
{
    state.pending = Pending::Nothing;
    let mut actions = Vec::new();
    let copied = if len <= asked {
        len
    } else {
        asked
    };
    if copied == 0 {
        actions.push(Action::Return(-EFAULT));
        return actions;
    }
    let ghost before = state.pipes@;
    assert(state.pipes@[p as int].ok());
    let mut q = state.pipes.remove(p);
    let ghost q0 = q;
    assert(q0 == before[p as int]);
    proof {
        q0.lemma_len();
    }
    assert(copied <= q0.bytes().len() <= PIPE_SIZE);
    q.consume(copied as usize);
    state.pipes.insert(p, q);
    proof {
        let a = *old(state);
        assert(state.pipes@ =~= before.update(p as int, q));
        assert(state.pipes().len() == a.pipes().len());
        assert(state.pipes()[p as int] == q);
        assert(q.bytes() == q0.bytes().skip(copied as int));
        assert(consumed(a, *state, p as int, copied as int));
        assert(a.but_pipes(*state));
    }
    actions.push(Action::Return(copied as i64));
    actions
}

/// `pipe2(fds, flags)`, as [`pipe2_spec`] says.
#[verifier::spinoff_prover]
fn pipe2(state: &mut KernelState, args: [u64; 6]) -> (actions: Vec<Action>)
    requires
        old(state).wf(),
    ensures
        final(state).wf(),
        same_tree(*old(state), *final(state)),
        final(state).tty() == old(state).tty(),
        pipe2_spec(*old(state), *final(state), args, actions@),
{
    reveal(pipe2_spec);
    let fds = args[0];
    let flags = args[1] & 0xffff_ffff;
    let mut actions = Vec::new();
    if flags & !(O_CLOEXEC | O_NONBLOCK) != 0 {
        actions.push(Action::Return(-EINVAL));
        return actions;
    }
    let p = match pipe::free_pipe(&state.files, state.pipes.len()) {
        Some(p) => p,
        None => {
            actions.push(Action::Return(-ENFILE));
            return actions;
        },
    };
    let nonblock = flags & O_NONBLOCK;
    let rd = OpenFile { ino: ROOT, offset: 0, flags: O_RDONLY | nonblock, pipe: Some(p) };
    let wr = OpenFile { ino: ROOT, offset: 0, flags: O_WRONLY | nonblock, pipe: Some(p) };
    let ghost files = state.files;
    let (d0, d1) = match state.files.open_pair(rd, wr, flags & O_CLOEXEC != 0) {
        Ok(pair) => pair,
        Err(e) => {
            actions.push(Action::Return(-e));
            proof {
                assert(*state == *old(state));
                assert(!(forall|q: int| 0 <= q < MAX_PIPES ==> #[trigger] pipe::in_use(files, q)));
            }
            return actions;
        },
    };
    proof {
        assert(rd == pipe_end(p as int, flags, false) && wr == pipe_end(p as int, flags, true));
        assert(nonblock == flags & O_NONBLOCK);
        let (x, y) = (rd.flags, wr.flags);
        assert(x <= 0xffff_ffff && x & 3 <= 1 && !(x & 3 == 1 || x & 3 == 2)) by (bit_vector)
            requires
                x == 0u64 | (flags & 0o4000u64),
        ;
        assert(y <= 0xffff_ffff && y & 3 <= 1) by (bit_vector)
            requires
                y == 1u64 | (flags & 0o4000u64),
        ;
        assert(state.fs.is_dir(state.cwd as int));
        file::lemma_files_ok_pair(
            state.fs,
            files,
            state.files,
            d0 as int,
            d1 as int,
            rd,
            wr,
            flags & O_CLOEXEC != 0,
        );
        lemma_table_files(
            state.pid,
            state.ppid,
            state.procs@,
            state.zombies@,
            state.next_pid,
            state.frames,
            state.memory,
            files,
            state.fs,
            state.kernel@,
            state.files,
        );
    }
    let ghost before = state.pipes@;
    state.pipes.set(p, Pipe::new(state.euid, state.egid));
    state.pending = Pending::PipeFds { rd: d0, wr: d1 };
    let mut bytes = Vec::new();
    meta::push_le(&mut bytes, d0 as u64, 4);
    meta::push_le(&mut bytes, d1 as u64, 4);
    actions.push(Action::CopyToUser { address: fds, bytes });
    proof {
        assert(first_free(files, p as int));
        assert(files.lowest_closed(0, d0 as int) && files.lowest_closed(d0 + 1, d1 as int));
        assert(forall|q: int|
            0 <= q < MAX_PIPES && q != p ==> #[trigger] state.pipes@[q] == before[q]);
        let a = *old(state);
        assert(piped(a, *state, p as int));
        assert(a.but_files_pipes(*state));
        assert(files::opened_pair(
            a.files(),
            state.files,
            d0 as int,
            d1 as int,
            pipe_end(p as int, flags, false),
            pipe_end(p as int, flags, true),
            flags & O_CLOEXEC != 0,
        ));
        assert(actions@[0] matches Action::CopyToUser { address, bytes } && address == fds && bytes@
            == meta::le(d0 as u64, 4) + meta::le(d1 as u64, 4));
        assert(files::two_free(files) && files::two_closed(files)) by {
            let (i0, i1) = (
                state.files.fd(d0 as int).unwrap().file as int,
                state.files.fd(d1 as int).unwrap().file as int,
            );
            state.files.lemma_fd_open(d0 as int);
            state.files.lemma_fd_open(d1 as int);
            assert(files.file(i0) is None && files.file(i1) is None);
            assert(!files.is_open(d0 as int) && !files.is_open(d1 as int));
        }
    }
    actions
}

/// A `pipe2`'s descriptors `rd` and `wr`, `len` bytes of them written, as
/// [`copied_spec`] says.
fn pipe_copied(state: &mut KernelState, len: u64, rd: usize, wr: usize) -> (actions: Vec<Action>)
    requires
        old(state).wf(),
        old(state).pending() == (Pending::PipeFds { rd, wr }),
    ensures
        final(state).wf(),
        same_tree(*old(state), *final(state)),
        final(state).tty() == old(state).tty(),
        copied_spec(*old(state), *final(state), len, actions@),
{
    state.pending = Pending::Nothing;
    let mut actions = Vec::new();
    if len >= 8 {
        actions.push(Action::Return(0));
        return actions;
    }
    let ghost files = state.files;
    state.files.close_pair(rd, wr);
    proof {
        file::lemma_files_ok_fewer(state.fs, files, state.files);
        lemma_table_files(
            state.pid,
            state.ppid,
            state.procs@,
            state.zombies@,
            state.next_pid,
            state.frames,
            state.memory,
            files,
            state.fs,
            state.kernel@,
            state.files,
        );
    }
    actions.push(Action::Return(-EFAULT));
    actions
}

/// `sendfile(out_fd, in_fd, offset, count)`, as [`sendfile_spec`] says.
#[verifier::spinoff_prover]
fn sendfile(state: &mut KernelState, args: [u64; 6]) -> (actions: Vec<Action>)
    requires
        old(state).wf(),
    ensures
        final(state).wf(),
        same_fs(*old(state), *final(state)),
        !(background(*old(state)) || pipe_writes(*old(state), SYS_SENDFILE, args))
            ==> final(state).files() == old(state).files() && final(state).cwd() == old(
            state,
        ).cwd(),
        final(state).tty() == old(state).tty(),
        sendfile_spec(*old(state), *final(state), args, actions@),
{
    reveal(sendfile_spec);
    let out = args[0] & 0xffff_ffff;
    let fd = args[1] & 0xffff_ffff;
    let (ptr, count) = (args[2], args[3]);
    let mut actions = Vec::new();
    if !is_writer(&state.files, out) {
        actions.push(Action::Return(-EBADF));
        return actions;
    }
    let (ino, flags, from_pipe) = match state.files.get(fd) {
        Some(f) => {
            proof {
                assert(state.files.file(state.files.fd(fd as int).unwrap().file as int) is Some);
            }
            (f.ino, f.flags, f.pipe.is_some())
        },
        None => {
            actions.push(Action::Return(-EBADF));
            return actions;
        },
    };
    let access = flags & 3;
    if access != 0 && access != 2 {
        actions.push(Action::Return(-EBADF));
        return actions;
    }
    if ptr != 0 && from_pipe {
        actions.push(Action::Return(-file::ESPIPE));
        return actions;
    }
    if !matches!(state.fs.get(ino).kind, Kind::Regular) {
        actions.push(Action::Return(-EINVAL));
        return actions;
    }
    if ptr != 0 {
        if ptr > USER_LIMIT - 8 {
            actions.push(Action::Return(-EFAULT));
            return actions;
        }
        let ttou = ttou_write_of(state, out);
        let pipe = pipe_of(state, out);
        let nonblock = state.files.get(out).unwrap().flags & O_NONBLOCK != 0;
        state.pending = Pending::SendOffset { fd: fd as usize, ptr, count, ttou, pipe, nonblock };
        actions.push(Action::CopyFromUser { address: ptr, len: 8, to: Sink::Kernel });
        return actions;
    }
    let offset = state.files.get(fd).unwrap().offset;
    let ttou = ttou_write_of(state, out);
    let pipe = pipe_of(state, out);
    let nonblock = state.files.get(out).unwrap().flags & O_NONBLOCK != 0;
    send_start_exec(state, fd as usize, offset, count, 0, ttou, pipe, nonblock)
}

/// [`send_len`], computed.
fn send_len_of(count: u64, pos: u64, len: u64) -> (r: u64)
    ensures
        r == send_len(count, pos, len),
{
    let c = if count <= MAX_RW_COUNT {
        count
    } else {
        MAX_RW_COUNT
    };
    let left = len.saturating_sub(pos);
    if c <= left {
        c
    } else {
        left
    }
}

/// Starts a `sendfile` from descriptor `fd`, a regular file, at `pos`, as
/// [`send_start`] says.
#[allow(clippy::too_many_arguments, reason = "the sendfile's parts")]
fn send_start_exec(
    state: &mut KernelState,
    fd: usize,
    pos: u64,
    count: u64,
    ptr: u64,
    ttou: bool,
    pipe: Option<usize>,
    nonblock: bool,
) -> (actions: Vec<Action>)
    requires
        old(state).wf(),
        file::is_open(old(state).files(), fd as u64),
        old(state).fs().inode(file::open_file(old(state).files(), fd as u64).ino as int).kind
            == Kind::Regular,
        pipe matches Some(p) ==> p < MAX_PIPES,
    ensures
        final(state).wf(),
        same_fs(*old(state), *final(state)),
        !ttou && pipe is None ==> final(state).files() == old(state).files() && final(state).cwd()
            == old(state).cwd(),
        final(state).tty() == old(state).tty(),
        send_start(*old(state), *final(state), fd, pos, count, ptr, ttou, pipe, nonblock, actions@),
{
    let ino = state.files.get(fd as u64).unwrap().ino;
    proof {
        assert(state.files.file(state.files.fd(fd as int).unwrap().file as int) is Some);
    }
    let n = state.fs.get(ino);
    let (data_at, data_len) = (n.data_at, n.data_len);
    let mut asked = send_len_of(count, pos, data_len as u64);
    if let Some(p) = pipe {
        if !pipe::end_of(&state.files, p, false) {
            return epipe(state);
        }
        let room = PIPE_SIZE - state.pipes[p].held();
        if room == 0 {
            let mut actions = Vec::new();
            if nonblock {
                actions.push(Action::Return(-EAGAIN));
            } else {
                state.pending = Pending::PipeWait;
                actions.push(Action::Block);
            }
            return actions;
        }
        if asked > room {
            asked = room;
        }
    } else if asked != 0 && ttou {
        if orphan_group_of(state, state.job.pgid) {
            let mut actions = Vec::new();
            actions.push(Action::Return(-EIO));
            return actions;
        }
        return bg_signal(state, SIGTTOU);
    }
    if asked == 0 {
        return send_end_exec(state, fd, pos, 0, ptr);
    }
    proof {
        state.fs.lemma_file_in(state.initramfs_len as int, ino as int);
    }
    state.pending = Pending::SendData { fd, start: data_at, pos, asked, done: 0, ptr, pipe };
    let mut actions = Vec::new();
    actions.push(
        Action::ReadFile {
            at: data_at + pos as usize,
            len: if asked <= CHUNK {
                asked
            } else {
                CHUNK
            },
        },
    );
    actions
}

/// Ends a `sendfile` from descriptor `fd`, at `pos`, that sent `total`
/// bytes, as [`send_end`] says.
fn send_end_exec(state: &mut KernelState, fd: usize, pos: u64, total: u64, ptr: u64) -> (actions:
    Vec<Action>)
    requires
        old(state).wf(),
        total <= MAX_RW_COUNT,
        pos + total <= u64::MAX,
    ensures
        final(state).wf(),
        same_tree(*old(state), *final(state)),
        final(state).tty() == old(state).tty(),
        final(state).pipes() == old(state).pipes(),
        ptr != 0 || total == 0 ==> final(state).files() == old(state).files(),
        send_end(*old(state), *final(state), fd, pos, total, ptr, actions@),
{
    let mut actions = Vec::new();
    if ptr != 0 {
        state.pending = Pending::SendDone { total };
        actions.push(Action::CopyToUser { address: ptr, bytes: le_bytes_of(pos + total) });
        return actions;
    }
    state.pending = Pending::Nothing;
    if total == 0 {
        actions.push(Action::Return(0));
        return actions;
    }
    let ghost files = state.files;
    let r = file::read_done(&state.fs, &mut state.files, fd, pos, total, total);
    proof {
        lemma_table_files(
            state.pid,
            state.ppid,
            state.procs@,
            state.zombies@,
            state.next_pid,
            state.frames,
            state.memory,
            files,
            state.fs,
            state.kernel@,
            state.files,
        );
    }
    actions.push(Action::Return(r));
    actions
}

/// A `sendfile`'s offset, copied in as `bytes`, as [`copied_in_spec`] says.
fn send_offset(
    state: &mut KernelState,
    bytes: &[u8],
    fd: usize,
    ptr: u64,
    count: u64,
    ttou: bool,
    pipe: Option<usize>,
    nonblock: bool,
) -> (actions: Vec<Action>)
    requires
        old(state).wf(),
        old(state).pending() == (Pending::SendOffset { fd, ptr, count, ttou, pipe, nonblock }),
    ensures
        final(state).wf(),
        same_fs(*old(state), *final(state)),
        final(state).tty() == old(state).tty(),
        copied_in_spec(*old(state), *final(state), bytes@, actions@),
{
    state.pending = Pending::Nothing;
    let mut actions = Vec::new();
    if bytes.len() < 8 {
        actions.push(Action::Return(-EFAULT));
        return actions;
    }
    let pos = read_u64(bytes, 0);
    if pos >= 0x8000_0000_0000_0000 {
        actions.push(Action::Return(-EINVAL));
        return actions;
    }
    let ino = match state.files.get(fd as u64) {
        Some(f) => {
            proof {
                assert(state.files.file(state.files.fd(fd as int).unwrap().file as int) is Some);
            }
            f.ino
        },
        None => {
            actions.push(Action::Return(-EBADF));
            return actions;
        },
    };
    if !matches!(state.fs.get(ino).kind, Kind::Regular) {
        actions.push(Action::Return(-EBADF));
        return actions;
    }
    send_start_exec(state, fd, pos, count, ptr, ttou, pipe, nonblock)
}

/// A `sendfile`'s next bytes, read from the initramfs as `bytes`, as
/// [`copied_in_spec`] says: they go to the console.
#[allow(clippy::too_many_arguments, reason = "one per field of the pending state")]
#[verifier::spinoff_prover]
fn send_data(
    state: &mut KernelState,
    bytes: &[u8],
    fd: usize,
    at: usize,
    pos: u64,
    asked: u64,
    done: u64,
    ptr: u64,
    pipe: Option<usize>,
) -> (actions: Vec<Action>)
    requires
        old(state).wf(),
        old(state).pending() == (Pending::SendData { fd, start: at, pos, asked, done, ptr, pipe }),
    ensures
        final(state).wf(),
        same_tree(*old(state), *final(state)),
        send_chunk_spec(
            *old(state),
            *final(state),
            bytes@,
            fd,
            at,
            pos,
            asked,
            done,
            ptr,
            pipe,
            actions@,
        ),
        copied_in_spec(*old(state), *final(state), bytes@, actions@),
{
    let want = if asked - done <= CHUNK {
        asked - done
    } else {
        CHUNK
    };
    let got = if (bytes.len() as u64) < want {
        bytes.len() as u64
    } else {
        want
    };
    let mut actions = Vec::new();
    match pipe {
        None => {
            let r = send(state, bytes, got as usize);
            actions.push(r);
        },
        Some(p) => append(state, p, bytes, got as usize),
    }
    let ghost head = actions@;
    let ghost sent = if pipe is None {
        match actions@[0] {
            Action::Console(v) => v@,
            _ => Seq::empty(),
        }
    } else {
        Seq::empty()
    };
    let total = done + got;
    let ghost m = *state;
    proof {
        if pipe is None {
            assert(head.len() == 1);
            assert(wrote(old(state).tty(), m.tty(), bytes@.take(got as int), sent));
            assert(m == old(state).with_tty(m.tty()));
        } else {
            assert(head.len() == 0);
            assert(m == old(state).with_pipes_of(m));
        }
    }
    if got < want || total == asked {
        state.pending = Pending::Nothing;
        proof {
            assert(*state == m.with_pending(Pending::Nothing));
        }
        let mut more = send_end_exec(state, fd, pos, total, ptr);
        let ghost t = more@;
        actions.append(&mut more);
        proof {
            assert(actions@ =~= head + t);
            if pipe is None {
                assert(actions@.drop_first() =~= t);
            } else {
                assert(actions@ =~= t);
            }
        }
    } else {
        let left = asked - total;
        state.pending = Pending::SendData { fd, start: at, pos, asked, done: total, ptr, pipe };
        actions.push(
            Action::ReadFile {
                at: at + (pos + total) as usize,
                len: if left <= CHUNK {
                    left
                } else {
                    CHUNK
                },
            },
        );
        proof {
            if pipe is None {
                assert(actions@.drop_first() =~= seq![actions@[1]]);
            } else {
                assert(actions@ =~= seq![actions@[0]]);
            }
            assert(*state == m.with_pending(
                Pending::SendData { fd, start: at, pos, asked, done: total, ptr, pipe },
            ));
        }
    }
    proof {
        assert(state.tty() == m.tty());
        assert(state.pipes() == m.pipes());
        if pipe is None {
            assert(actions@[0] matches Action::Console(v) && v@ == sent);
        }
    }
    actions
}

/// Carries on a `write` of `asked` bytes from `address`, `done` written,
/// now that the next of them are copied in as `bytes`.
fn write_done(
    state: &mut KernelState,
    bytes: &[u8],
    address: u64,
    asked: u64,
    done: u64,
    pipe: Option<usize>,
) -> (actions: Vec<Action>)
    requires
        old(state).wf(),
        old(state).pending() == (Pending::Write { address, asked, done, pipe }),
    ensures
        final(state).wf(),
        same_tree(*old(state), *final(state)),
        final(state).files() == old(state).files(),
        copied_in_spec(*old(state), *final(state), bytes@, actions@),
{
    let want = if asked - done <= CHUNK {
        asked - done
    } else {
        CHUNK
    };
    let got = if (bytes.len() as u64) < want {
        bytes.len() as u64
    } else {
        want
    };
    let mut actions = Vec::new();
    match pipe {
        None => actions.push(send(state, bytes, got as usize)),
        Some(p) => append(state, p, bytes, got as usize),
    }
    let total = done + got;
    if got < want || total == asked {
        state.pending = Pending::Nothing;
        actions.push(
            Action::Return(
                if total == 0 {
                    -EFAULT
                } else {
                    total as i64
                },
            ),
        );
    } else {
        let left = asked - total;
        state.pending = Pending::Write { address, asked, done: total, pipe };
        actions.push(
            Action::CopyFromUser {
                address: address + total,
                len: if left <= CHUNK {
                    left
                } else {
                    CHUNK
                },
                to: Sink::Kernel,
            },
        );
    }
    actions
}

/// Carries on a `writev` at segment `next`, offset `off`, the segments
/// before it written, `done` bytes, now that the next bytes are copied in
/// as `bytes`.
fn writev_done(
    state: &mut KernelState,
    bytes: &[u8],
    next: usize,
    off: u64,
    done: u64,
    pipe: Option<usize>,
) -> (actions: Vec<Action>)
    requires
        old(state).wf(),
        old(state).pending() == (Pending::WritevData { next, off, done, pipe }),
    ensures
        final(state).wf(),
        same_tree(*old(state), *final(state)),
        final(state).files() == old(state).files(),
        copied_in_spec(*old(state), *final(state), bytes@, actions@),
{
    let segment = state.segments[next];
    let want = if segment.1 - off <= CHUNK {
        segment.1 - off
    } else {
        CHUNK
    };
    let got = if (bytes.len() as u64) < want {
        bytes.len() as u64
    } else {
        want
    };
    proof {
        lemma_total_split(state.segments@, next as int, state.segments@.len() as int);
        lemma_total_nonnegative(state.segments@, next as int + 1, state.segments@.len() as int);
    }
    let ghost a = *state;
    let mut actions = Vec::new();
    match pipe {
        None => actions.push(send(state, bytes, got as usize)),
        Some(p) => append(state, p, bytes, got as usize),
    }
    proof {
        // Sending changed the terminal or the pipe alone: the writev's
        // segments, and what it has done, are as they were.
        assert(state.segments@ == a.segments@);
        assert(writev_ok(state.segments@, next as int, done));
    }
    let total = done + off + got;
    let off2 = off + got;
    let last = next + 1 == state.segments.len();
    if got < want {
        state.pending = Pending::Nothing;
        actions.push(
            Action::Return(
                if total == 0 {
                    -EFAULT
                } else {
                    total as i64
                },
            ),
        );
    } else if off2 < segment.1 {
        let left = segment.1 - off2;
        proof {
            assert(off2 < state.segments@[next as int].1);
        }
        state.pending = Pending::WritevData { next, off: off2, done, pipe };
        actions.push(
            Action::CopyFromUser {
                address: segment.0 + off2,
                len: if left <= CHUNK {
                    left
                } else {
                    CHUNK
                },
                to: Sink::Kernel,
            },
        );
    } else if last {
        state.pending = Pending::Nothing;
        actions.push(
            Action::Return(
                if total == 0 {
                    -EFAULT
                } else {
                    total as i64
                },
            ),
        );
    } else {
        let following = state.segments[next + 1];
        proof {
            // The segment is done: what is left fits as it did.
            assert(segment == state.segments@[next as int] && off2 == segment.1);
            lemma_writev_next(state.segments@, next as int, done, total);
        }
        state.pending = Pending::WritevData { next: next + 1, off: 0, done: total, pipe };
        actions.push(
            Action::CopyFromUser {
                address: following.0,
                len: if following.1 <= CHUNK {
                    following.1
                } else {
                    CHUNK
                },
                to: Sink::Kernel,
            },
        );
    }
    actions
}

/// Completes an `openat` whose path was copied in as `bytes`.
fn open_done(state: &mut KernelState, dirfd: u64, flags: u64, bytes: &[u8]) -> (actions: Vec<
    Action,
>)
    requires
        old(state).wf(),
        old(state).pending() == Pending::Nothing,
    ensures
        final(state).wf(),
        same_tree(*old(state), *final(state)),
        final(state).tty() == old(state).tty(),
        open_done_spec(*old(state), *final(state), dirfd, flags, bytes@, actions@),
{
    let mut actions = Vec::new();
    let mut n: usize = 0;
    while n < bytes.len() && bytes[n] != 0
        invariant
            n <= bytes@.len(),
            forall|k: int| 0 <= k < n ==> bytes@[k] != 0,
        decreases bytes@.len() - n,
    {
        n += 1;
    }
    if n == bytes.len() {
        let error = if bytes.len() >= PATH_MAX {
            ENAMETOOLONG
        } else {
            EFAULT
        };
        actions.push(Action::Return(-error));
        return actions;
    }
    proof {
        assert(first_nul(bytes@, n as int));
    }
    if n == 0 {
        actions.push(Action::Return(-ENOENT));
        return actions;
    }
    let creds = Creds { uid: state.euid, gid: state.egid };
    let path = slice_prefix(bytes, n);
    let ghost files = state.files;
    let r = file::open(
        &state.fs,
        &mut state.files,
        state.cwd,
        dirfd,
        path.as_slice(),
        flags,
        creds,
    );
    proof {
        lemma_table_files(
            state.pid,
            state.ppid,
            state.procs@,
            state.zombies@,
            state.next_pid,
            state.frames,
            state.memory,
            files,
            state.fs,
            state.kernel@,
            state.files,
        );
    }
    actions.push(Action::Return(r));
    proof {
        assert(path@ == bytes@.take(n as int));
    }
    actions
}

/// Completes a `newfstatat` whose path was copied in as `bytes`.
#[verifier::spinoff_prover]
fn stat_done(state: &mut KernelState, dirfd: u64, flags: u64, buf: u64, bytes: &[u8]) -> (actions:
    Vec<Action>)
    requires
        old(state).wf(),
        old(state).pending() == Pending::Nothing,
    ensures
        final(state).wf(),
        same_tree(*old(state), *final(state)),
        final(state).tty() == old(state).tty(),
        final(state).files() == old(state).files(),
        stat_done_spec(*old(state), *final(state), dirfd, flags, buf, bytes@, actions@),
{
    let mut actions = Vec::new();
    let mut n: usize = 0;
    while n < bytes.len() && bytes[n] != 0
        invariant
            n <= bytes@.len(),
            forall|k: int| 0 <= k < n ==> bytes@[k] != 0,
        decreases bytes@.len() - n,
    {
        n += 1;
    }
    if n == bytes.len() {
        let error = if bytes.len() >= PATH_MAX {
            ENAMETOOLONG
        } else {
            EFAULT
        };
        actions.push(Action::Return(-error));
        return actions;
    }
    proof {
        assert(first_nul(bytes@, n as int));
    }
    if n == 0 && flags & AT_EMPTY_PATH == 0 {
        actions.push(Action::Return(-ENOENT));
        return actions;
    }
    if flags & !(AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT | AT_EMPTY_PATH) != 0 {
        actions.push(Action::Return(-EINVAL));
        return actions;
    }
    if n == 0 && dirfd != AT_FDCWD {
        if let Some(p) = pipe_of(state, dirfd) {
            state.pending = Pending::StatOut;
            actions.push(
                Action::CopyToUser {
                    address: buf,
                    bytes: meta::pipe_stat(p, state.pipes[p].uid, state.pipes[p].gid),
                },
            );
            return actions;
        }
    }
    let creds = Creds { uid: state.euid, gid: state.egid };
    let path = slice_prefix(bytes, n);
    let r = file::lookup(
        &state.fs,
        &state.files,
        state.cwd,
        dirfd,
        path.as_slice(),
        flags & AT_SYMLINK_NOFOLLOW == 0,
        creds,
    );
    proof {
        assert(path@ == bytes@.take(n as int));
        assert(file::lookup_spec(
            state.fs,
            state.files,
            state.cwd as int,
            dirfd,
            bytes@.take(n as int),
            stat_follows(flags),
            creds,
            r,
        ));
    }
    let ghost a = *old(state);
    match r {
        Ok(ino) => {
            state.pending = Pending::StatOut;
            actions.push(Action::CopyToUser { address: buf, bytes: meta::stat(&state.fs, ino) });
            proof {
                assert(stat_out(a, *state, buf, ino as int, actions@));
            }
        },
        Err(e) => {
            actions.push(Action::Return(-e));
            proof {
                assert(actions@ =~= seq![Action::Return((-e) as i64)]);
            }
        },
    }
    proof {
        assert(file::lookup_spec(
            a.fs(),
            a.files(),
            a.cwd(),
            dirfd,
            bytes@.take(n as int),
            stat_follows(flags),
            a.creds(),
            r,
        ));
    }
    actions
}

/// Completes a `chdir`, `faccessat`, or `readlinkat` whose path was copied
/// in as `bytes`.
fn path_done(state: &mut KernelState, call: PathCall, bytes: &[u8]) -> (actions: Vec<Action>)
    requires
        old(state).wf(),
        old(state).pending() == Pending::Nothing,
        call matches PathCall::Readlink { size, .. } ==> size <= 0x7fff_ffff,
    ensures
        final(state).wf(),
        same_fs(*old(state), *final(state)),
        final(state).tty() == old(state).tty(),
        final(state).files() == old(state).files(),
        !(call is Chdir) ==> final(state).cwd() == old(state).cwd(),
        path_done_spec(*old(state), *final(state), call, bytes@, actions@),
{
    let mut actions = Vec::new();
    let mut n: usize = 0;
    while n < bytes.len() && bytes[n] != 0
        invariant
            n <= bytes@.len(),
            forall|k: int| 0 <= k < n ==> bytes@[k] != 0,
        decreases bytes@.len() - n,
    {
        n += 1;
    }
    if n == bytes.len() {
        let error = if bytes.len() >= PATH_MAX {
            ENAMETOOLONG
        } else {
            EFAULT
        };
        actions.push(Action::Return(-error));
        return actions;
    }
    proof {
        lemma_nul(bytes@, n as int);
    }
    let readlink = matches!(call, PathCall::Readlink { .. });
    if n == 0 && !readlink {
        actions.push(Action::Return(-ENOENT));
        return actions;
    }
    let (dirfd, follow, creds) = match call {
        PathCall::Chdir => (AT_FDCWD, true, Creds { uid: state.euid, gid: state.egid }),
        PathCall::Access { dirfd, .. } => (dirfd, true, Creds { uid: state.uid, gid: state.gid }),
        PathCall::Readlink { dirfd, .. } => (
            dirfd,
            false,
            Creds { uid: state.euid, gid: state.egid },
        ),
    };
    let path = slice_prefix(bytes, n);
    let r = file::lookup(&state.fs, &state.files, state.cwd, dirfd, path.as_slice(), follow, creds);
    let ghost a = *old(state);
    proof {
        assert(path@ == bytes@.take(n as int));
        assert((dirfd, follow, creds) == path_lookup(a, call));
        assert(file::lookup_spec(
            a.fs(),
            a.files(),
            a.cwd(),
            dirfd,
            bytes@.take(n as int),
            follow,
            creds,
            r,
        ));
    }
    match r {
        Err(e) => {
            actions.push(Action::Return(-e));
            proof {
                assert(actions@ =~= seq![Action::Return((-e) as i64)]);
            }
            actions
        },
        Ok(ino) => found(state, call, n, ino, creds),
    }
}

/// [`path_found`], carried out.
fn found(state: &mut KernelState, call: PathCall, n: usize, ino: usize, creds: Creds) -> (actions:
    Vec<Action>)
    requires
        old(state).wf(),
        old(state).pending() == Pending::Nothing,
        ino < old(state).fs().len(),
        creds == path_lookup(*old(state), call).2,
        call matches PathCall::Readlink { size, .. } ==> size <= 0x7fff_ffff,
    ensures
        final(state).wf(),
        same_fs(*old(state), *final(state)),
        final(state).tty() == old(state).tty(),
        final(state).files() == old(state).files(),
        !(call is Chdir) ==> final(state).cwd() == old(state).cwd(),
        path_found(*old(state), *final(state), call, n as int, ino as int, actions@),
{
    let mut actions = Vec::new();
    let node = state.fs.get(ino);
    match call {
        PathCall::Chdir => {
            if !matches!(node.kind, super::fs::Kind::Directory) {
                actions.push(Action::Return(-ENOTDIR));
            } else if !super::perm::permission(
                node.mode,
                node.uid,
                node.gid,
                creds,
                super::perm::MAY_EXEC,
            ) {
                actions.push(Action::Return(-EACCES));
            } else {
                state.cwd = ino;
                actions.push(Action::Return(0));
            }
        },
        PathCall::Access { mode, .. } => {
            if mode != 0 && mode & 2 != 0 && !matches!(node.kind, super::fs::Kind::CharDevice) {
                actions.push(Action::Return(-EROFS));
            } else if mode != 0 && !super::perm::permission(
                node.mode,
                node.uid,
                node.gid,
                creds,
                mode as u32,
            ) {
                actions.push(Action::Return(-EACCES));
            } else {
                actions.push(Action::Return(0));
            }
        },
        PathCall::Readlink { buf, size, .. } => {
            if !matches!(node.kind, super::fs::Kind::Symlink) {
                actions.push(
                    Action::Return(
                        if n == 0 {
                            -ENOENT
                        } else {
                            -EINVAL
                        },
                    ),
                );
            } else {
                let target = node.target.as_slice();
                let len = if target.len() as u64 <= size {
                    target.len()
                } else {
                    size as usize
                };
                let out = slice_prefix(target, len);
                proof {
                    if target@.len() <= size {
                        assert(target@.take(len as int) =~= target@);
                    }
                }
                state.pending = Pending::Out { len: len as u64 };
                actions.push(Action::CopyToUser { address: buf, bytes: out });
            }
        },
    }
    actions
}

/// The first `n` bytes of `bytes`.
fn slice_prefix(bytes: &[u8], n: usize) -> (r: Vec<u8>)
    requires
        n <= bytes@.len(),
    ensures
        r@ == bytes@.take(n as int),
{
    let mut r = Vec::new();
    let mut i: usize = 0;
    while i < n
        invariant
            i <= n <= bytes@.len(),
            r@ == bytes@.take(i as int),
        decreases n - i,
    {
        r.push(bytes[i]);
        i += 1;
        assert(r@ =~= bytes@.take(i as int));
    }
    r
}

/// The nanoseconds of the `struct timespec` at the start of `bytes`, as
/// [`timespec_ns`] says.
fn timespec_of(bytes: &[u8]) -> (r: Option<u64>)
    requires
        bytes@.len() >= 16,
    ensures
        r == timespec_ns(le_value(bytes@.subrange(0, 8)), le_value(bytes@.subrange(8, 16))),
{
    let sec = read_u64(bytes, 0);
    let nsec = read_u64(bytes, 8);
    if sec > i64::MAX as u64 || nsec >= NSEC_PER_SEC {
        return None;
    }
    // The nanoseconds, held at u64::MAX: `q` seconds is the most that
    // fits with `nsec` more.

    let q = (u64::MAX - nsec) / NSEC_PER_SEC;
    let ns = if sec > q {
        proof {
            assert(sec as int * NSEC_PER_SEC >= (q + 1) * NSEC_PER_SEC) by (nonlinear_arith)
                requires
                    sec >= q + 1,
            ;
            assert((q + 1) * NSEC_PER_SEC > u64::MAX - nsec) by (nonlinear_arith)
                requires
                    q as int == (u64::MAX - nsec) as int / NSEC_PER_SEC as int,
                    nsec < NSEC_PER_SEC,
            ;
        }
        u64::MAX
    } else {
        proof {
            assert(sec as int * NSEC_PER_SEC <= q * NSEC_PER_SEC) by (nonlinear_arith)
                requires
                    sec <= q,
            ;
            assert(q * NSEC_PER_SEC <= u64::MAX - nsec) by (nonlinear_arith)
                requires
                    q as int == (u64::MAX - nsec) as int / NSEC_PER_SEC as int,
                    nsec < NSEC_PER_SEC,
            ;
        }
        sec * NSEC_PER_SEC + nsec
    };
    Some(ns)
}

/// `rt_sigsuspend`'s mask, in `bytes`, as [`copied_in_spec`] says.
#[verifier::spinoff_prover]
fn suspend_mask(state: &mut KernelState, bytes: &[u8]) -> (actions: Vec<Action>)
    requires
        old(state).wf(),
        old(state).pending() == Pending::SuspendMask,
    ensures
        final(state).wf(),
        same_fs(*old(state), *final(state)),
        final(state).tty() == old(state).tty(),
        copied_in_spec(*old(state), *final(state), bytes@, actions@),
{
    let ghost a = *old(state);
    state.pending = Pending::Nothing;
    let mut actions = Vec::new();
    if bytes.len() < 8 {
        actions.push(Action::Return(-EFAULT));
        return actions;
    }
    let mask = read_u64(bytes, 0) & !UNBLOCKABLE;
    let (rest, fatal) = delivery_of(state.signals, mask, &state.sigactions, state.pid == INIT);
    if let Some(s) = fatal {
        return exit_process(state, s as u16);
    }
    let ghost m = *state;
    let old_mask = state.blocked;
    state.blocked = mask;
    state.signals = rest;
    proof {
        lemma_delivery_settles(m.signals, mask, m.sigactions@, m.pid == INIT, 1);
        lemma_signals_running(
            m.signals,
            m.blocked,
            m.sigactions@,
            m.pid,
            m.procs@,
            rest,
            mask,
            m.sigactions@,
        );
        assert(*state == a.with_mask(mask, rest));
    }
    if next_caught_of(rest, mask, &state.sigactions).is_some() {
        state.saved = Some(old_mask);
        actions.push(Action::Return(-EINTR));
        return actions;
    }
    let orphan = orphan_group_of(state, state.job.pgid);
    let rest2 = unstopped_of(rest, mask, &state.sigactions, orphan);
    if let Some(s) = stop_of_exec(rest2, mask, &state.sigactions, state.pid == INIT) {
        proof {
            reveal(signals_ok);
            lemma_delivery_subset(m.signals, mask, m.sigactions@, m.pid == INIT, 1);
            lemma_unstopped_subset(rest, mask, m.sigactions@, orphan);
            let ms = m.signals;
            assert(rest2 & !rest == 0 && rest & !ms == 0 ==> rest2 & !ms == 0) by (bit_vector);
            lemma_settled_subset(rest2, m.signals, m.blocked, m.sigactions@, m.pid == INIT);
            lemma_signals_running(
                m.signals,
                m.blocked,
                m.sigactions@,
                m.pid,
                m.procs@,
                rest2,
                m.blocked,
                m.sigactions@,
            );
        }
        state.blocked = old_mask;
        state.signals = rest2;
        proof {
            assert(*state == a.with_mask(a.blocked(), rest2));
        }
        actions.push(Action::Restart);
        let mut tail = stop_running(state, s);
        let ghost t = tail@;
        actions.append(&mut tail);
        proof {
            assert(actions@.drop_first() =~= t);
        }
        return actions;
    }
    if procs::first_runnable(state.procs.as_slice(), state.zombies.as_slice()).is_none() {
        state.pending = Pending::Suspended { saved: old_mask };
        actions.push(Action::Block);
        return actions;
    }
    block(
        state,
        Some(
            WaitFor {
                want: procs::Want::Nothing,
                status: 0,
                rusage: 0,
                restart: false,
                saved: Some(old_mask),
                on: procs::On::Children,
                woke: false,
            },
        ),
    )
}

/// The mask a signal frame saved, in `bytes`, for `rt_sigreturn`, as
/// [`copied_in_spec`] says.
fn sig_return(state: &mut KernelState, bytes: &[u8]) -> (actions: Vec<Action>)
    requires
        old(state).wf(),
        old(state).pending() == Pending::SigReturn,
    ensures
        final(state).wf(),
        same_fs(*old(state), *final(state)),
        final(state).tty() == old(state).tty(),
        copied_in_spec(*old(state), *final(state), bytes@, actions@),
{
    let ghost a = *old(state);
    state.pending = Pending::Nothing;
    let mut actions = Vec::new();
    if bytes.len() < 8 {
        if state.pid == INIT {
            state.pending = Pending::SigReturn;
            actions.push(Action::Exit((128 + SIGSEGV) as u8));
            return actions;
        }
        return exit_process(state, SIGSEGV as u16);
    }
    let mask = read_u64(bytes, 0) & !UNBLOCKABLE;
    let (rest, fatal) = delivery_of(state.signals, mask, &state.sigactions, state.pid == INIT);
    if let Some(s) = fatal {
        return exit_process(state, s as u16);
    }
    let ghost m = *state;
    state.blocked = mask;
    state.signals = rest;
    proof {
        lemma_delivery_settles(m.signals, mask, m.sigactions@, m.pid == INIT, 1);
        lemma_signals_running(
            m.signals,
            m.blocked,
            m.sigactions@,
            m.pid,
            m.procs@,
            rest,
            mask,
            m.sigactions@,
        );
    }
    actions
}

/// `rt_sigaction`'s new action, in `bytes`, for signal `sig`, writing the
/// old one to `oact` unless null, as [`copied_in_spec`] says.
fn sigaction_new(state: &mut KernelState, sig: u64, oact: u64, bytes: &[u8]) -> (actions: Vec<
    Action,
>)
    requires
        old(state).wf(),
        old(state).pending() == (Pending::SigactionNew { sig, oact }),
    ensures
        final(state).wf(),
        same_fs(*old(state), *final(state)),
        final(state).tty() == old(state).tty(),
        copied_in_spec(*old(state), *final(state), bytes@, actions@),
{
    let ghost a = *old(state);
    state.pending = Pending::Nothing;
    let mut actions = Vec::new();
    if (bytes.len() as u64) < SIGACTION_SIZE {
        actions.push(Action::Return(-EFAULT));
        return actions;
    }
    if sig < 1 || sig > 64 || sig == 9 || sig == 19 {
        actions.push(Action::Return(-EINVAL));
        return actions;
    }
    let previous = state.sigactions[(sig - 1) as usize];
    let new = SigAction {
        handler: read_u64(bytes, 0),
        flags: read_u64(bytes, 8),
        restorer: read_u64(bytes, 16),
        mask: read_u64(bytes, 24) & !UNBLOCKABLE,
    };
    let mut acts2 = state.sigactions;
    acts2[(sig - 1) as usize] = new;
    proof {
        assert(new == sigaction_of(bytes@));
        assert(acts2@ =~= a.sigactions().update(sig - 1, sigaction_of(bytes@)));
    }
    let h = new.handler;
    let signals2 = if h == SIG_IGN || (h == SIG_DFL.handler && (sig == SIGCHLD || sig == SIGCONT
        || sig == SIGURG || sig == SIGWINCH)) {
        state.signals & !(1u64 << (sig - 1))
    } else {
        state.signals
    };
    let (rest, fatal) = delivery_of(signals2, state.blocked, &acts2, state.pid == INIT);
    if let Some(s) = fatal {
        proof {
            assert(*state == a.with_mask(a.blocked(), a.signals()));
        }
        return exit_process(state, s as u16);
    }
    let ghost m = *state;
    state.sigactions = acts2;
    state.signals = rest;
    proof {
        lemma_delivery_settles(signals2, m.blocked, acts2@, m.pid == INIT, 1);
        lemma_signals_running(
            m.signals,
            m.blocked,
            m.sigactions@,
            m.pid,
            m.procs@,
            rest,
            m.blocked,
            acts2@,
        );
    }
    if oact != 0 {
        state.pending = Pending::Fill { size: SIGACTION_SIZE };
        actions.push(Action::CopyToUser { address: oact, bytes: sigaction_bytes_of(previous) });
    } else {
        actions.push(Action::Return(0));
    }
    actions
}

/// `rt_sigprocmask`'s new set, in `bytes`, changing the mask the way `how`
/// says, then writing the old one to `oset` unless null, as
/// [`copied_in_spec`] says.
fn sigmask_new(state: &mut KernelState, how: u64, oset: u64, bytes: &[u8]) -> (actions: Vec<Action>)
    requires
        old(state).wf(),
        old(state).pending() == (Pending::SigmaskNew { how, oset }),
    ensures
        final(state).wf(),
        same_fs(*old(state), *final(state)),
        final(state).tty() == old(state).tty(),
        copied_in_spec(*old(state), *final(state), bytes@, actions@),
{
    let ghost a = *old(state);
    state.pending = Pending::Nothing;
    let mut actions = Vec::new();
    if bytes.len() < 8 {
        actions.push(Action::Return(-EFAULT));
        return actions;
    }
    let set = (bytes[0] as u64) | ((bytes[1] as u64) << 8u64) | ((bytes[2] as u64) << 16u64) | ((
    bytes[3] as u64) << 24u64) | ((bytes[4] as u64) << 32u64) | ((bytes[5] as u64) << 40u64) | ((
    bytes[6] as u64) << 48u64) | ((bytes[7] as u64) << 56u64);
    let old_mask = state.blocked;
    let set = set & !UNBLOCKABLE;
    let mask = if how == SIG_BLOCK {
        old_mask | set
    } else if how == SIG_UNBLOCK {
        old_mask & !set
    } else if how == SIG_SETMASK {
        set
    } else {
        actions.push(Action::Return(-EINVAL));
        return actions;
    };
    let (rest, fatal) = delivery_of(state.signals, mask, &state.sigactions, state.pid == INIT);
    if let Some(s) = fatal {
        proof {
            assert(*state == a.with_mask(a.blocked(), a.signals()));
        }
        return exit_process(state, s as u16);
    }
    let ghost m = *state;
    state.blocked = mask;
    state.signals = rest;
    proof {
        lemma_delivery_settles(m.signals, mask, m.sigactions@, m.pid == INIT, 1);
        lemma_signals_running(
            m.signals,
            m.blocked,
            m.sigactions@,
            m.pid,
            m.procs@,
            rest,
            mask,
            m.sigactions@,
        );
    }
    if oset != 0 {
        state.pending = Pending::SigmaskOld;
        actions.push(Action::CopyToUser { address: oset, bytes: le_bytes_of(old_mask) });
    } else {
        actions.push(Action::Return(0));
    }
    actions
}

fn copied_in(state: &mut KernelState, bytes: &[u8]) -> (actions: Vec<Action>)
    requires
        old(state).wf(),
    ensures
        final(state).wf(),
        same_fs(*old(state), *final(state)),
        !((old(state).pending() matches Pending::PathFor { call: PathCall::Chdir, .. }) || old(
            state,
        ).pending() is SigmaskNew || old(state).pending() is SigactionNew || old(
            state,
        ).pending() is ExecTable || old(state).pending() is SigReturn || old(
            state,
        ).pending() is SuspendMask || old(state).pending() is SendOffset || (old(
            state,
        ).pending() matches Pending::WritevSegments { pipe, .. } && pipe is Some))
            ==> final(state).cwd() == old(state).cwd(),
        !(old(state).pending() is OpenPath || old(state).pending() is ExecTable || old(
            state,
        ).pending() is SigmaskNew || old(state).pending() is SigactionNew || old(
            state,
        ).pending() is SigReturn || old(state).pending() is SuspendMask || old(
            state,
        ).pending() is SendOffset || old(state).pending() is SendData || (old(
            state,
        ).pending() matches Pending::WritevSegments { pipe, .. } && pipe is Some))
            ==> final(state).files() == old(state).files(),
        !(old(state).pending() is TermiosIn || old(state).pending() is WinsizeIn || old(
            state,
        ).pending() is Write || old(state).pending() is WritevData || old(
            state,
        ).pending() is SendData) ==> final(state).tty() == old(state).tty(),
        copied_in_spec(*old(state), *final(state), bytes@, actions@),
{
    let mut actions = Vec::new();
    if let Pending::OpenPath { dirfd, flags, .. } = state.pending {
        state.pending = Pending::Nothing;
        return open_done(state, dirfd, flags, bytes);
    }
    let exec =
        matches!(
        state.pending,
        Pending::ExecPath { .. } | Pending::ExecPointer { .. } | Pending::ExecString { .. }
            | Pending::ExecHeader | Pending::ExecTable { .. }
    );
    if exec {
        return exec_copied(state, bytes);
    }
    if let Pending::Write { address, asked, done, pipe } = state.pending {
        return write_done(state, bytes, address, asked, done, pipe);
    }
    if let Pending::SendOffset { fd, ptr, count, ttou, pipe, nonblock } = state.pending {
        return send_offset(state, bytes, fd, ptr, count, ttou, pipe, nonblock);
    }
    if let Pending::SendData { fd, start: at, pos, asked, done, ptr, pipe } = state.pending {
        return send_data(state, bytes, fd, at, pos, asked, done, ptr, pipe);
    }
    if let Pending::WritevData { next, off, done, pipe } = state.pending {
        return writev_done(state, bytes, next, off, done, pipe);
    }
    if let Pending::PgrpIn = state.pending {
        return pgrp_in(state, bytes);
    }
    if let Pending::SigReturn = state.pending {
        return sig_return(state, bytes);
    }
    if let Pending::SuspendMask = state.pending {
        return suspend_mask(state, bytes);
    }
    if let Pending::PollTimeout { fds, nfds, bad } = state.pending {
        state.pending = Pending::Nothing;
        if bytes.len() < 16 {
            actions.push(Action::Return(-EFAULT));
            return actions;
        }
        match timespec_of(bytes) {
            Some(ns) if !bad => return poll_fds(state, fds, nfds, Some(ns)),
            _ => actions.push(Action::Return(-EINVAL)),
        }
        return actions;
    }
    if let Pending::PollAgain { fds, nfds, end, expired } = state.pending {
        state.pending = Pending::Nothing;
        let len = (8 * nfds) as usize;
        if bytes.len() < len {
            actions.push(Action::Return(-EFAULT));
            return actions;
        }
        let mut copy = Vec::new();
        let mut i: usize = 0;
        while i < len
            invariant
                i <= len <= bytes@.len(),
                copy@ == bytes@.take(i as int),
            decreases len - i,
        {
            copy.push(bytes[i]);
            i += 1;
            assert(copy@ =~= bytes@.take(i as int));
        }
        state.pollfds = copy;
        return poll_again(state, fds, end, expired);
    }
    if let Pending::PollFds { fds, nfds, timeout } = state.pending {
        state.pending = Pending::Nothing;
        let len = (8 * nfds) as usize;
        if bytes.len() < len {
            actions.push(Action::Return(-EFAULT));
            return actions;
        }
        let mut copy = Vec::new();
        let mut i: usize = 0;
        while i < len
            invariant
                i <= len <= bytes@.len(),
                copy@ == bytes@.take(i as int),
            decreases len - i,
        {
            copy.push(bytes[i]);
            i += 1;
            assert(copy@ =~= bytes@.take(i as int));
        }
        state.pollfds = copy;
        return poll_wait(state, fds, timeout);
    }
    if let Pending::SleepRequest { wall, abs } = state.pending {
        state.pending = Pending::Nothing;
        if bytes.len() < 16 {
            actions.push(Action::Return(-EFAULT));
            return actions;
        }
        match timespec_of(bytes) {
            None => actions.push(Action::Return(-EINVAL)),
            Some(ns) => {
                state.pending = Pending::SleepClock { ns, wall, abs };
                actions.push(Action::ReadClock);
            },
        }
        return actions;
    }
    if let Pending::TermiosIn { flush } = state.pending {
        state.pending = Pending::Nothing;
        if bytes.len() < TERMIOS_SIZE {
            actions.push(Action::Return(-EFAULT));
        } else {
            if flush {
                state.tty.flush();
            }
            state.tty.set_termios(tty::termios_from_bytes(bytes));
            actions.push(Action::Return(0));
        }
        return actions;
    }
    if let Pending::WinsizeIn = state.pending {
        state.pending = Pending::Nothing;
        if bytes.len() < WINSIZE_SIZE {
            actions.push(Action::Return(-EFAULT));
        } else {
            state.tty.set_winsize(tty::winsize_from_bytes(bytes));
            actions.push(Action::Return(0));
        }
        return actions;
    }
    if let Pending::PathFor { call, .. } = state.pending {
        state.pending = Pending::Nothing;
        let ghost mid = *state;
        let actions = path_done(state, call, bytes);
        proof {
            let a = *old(state);
            assert(mid.fs() == a.fs() && mid.files() == a.files() && mid.cwd() == a.cwd()
                && mid.creds() == a.creds() && mid.ids() == a.ids());
            assert(path_lookup(mid, call) == path_lookup(a, call));
            assert(path_done_spec(a, *state, call, bytes@, actions@)) by {
                if !(forall|k: int| 0 <= k < bytes@.len() ==> bytes@[k] != 0) && !(nul(bytes@) == 0
                    && !(call is Readlink)) {
                    let (dirfd, follow, creds) = path_lookup(a, call);
                    let r = choose|r: Result<usize, i64>| #[trigger]
                        file::lookup_spec(
                            mid.fs(),
                            mid.files(),
                            mid.cwd(),
                            dirfd,
                            bytes@.take(nul(bytes@)),
                            follow,
                            creds,
                            r,
                        ) && match r {
                            Err(e) => actions@ == seq![Action::Return((-e) as i64)]
                                && state.pending() == Pending::Nothing && state.cwd() == mid.cwd(),
                            Ok(ino) => path_found(
                                mid,
                                *state,
                                call,
                                nul(bytes@),
                                ino as int,
                                actions@,
                            ),
                        };
                    assert(file::lookup_spec(
                        a.fs(),
                        a.files(),
                        a.cwd(),
                        dirfd,
                        bytes@.take(nul(bytes@)),
                        follow,
                        creds,
                        r,
                    ));
                }
            }
        }
        return actions;
    }
    if let Pending::StatPath { dirfd, flags, buf, .. } = state.pending {
        state.pending = Pending::Nothing;
        let ghost mid = *state;
        let actions = stat_done(state, dirfd, flags, buf, bytes);
        proof {
            let a = *old(state);
            assert(mid.fs() == a.fs() && mid.files() == a.files() && mid.cwd() == a.cwd()
                && mid.creds() == a.creds());
            if !(forall|k: int| 0 <= k < bytes@.len() ==> bytes@[k] != 0) {
                let n = choose|n: int| #[trigger]
                    first_nul(bytes@, n) && if n == 0 && flags & AT_EMPTY_PATH == 0 {
                        actions@ == seq![Action::Return((-ENOENT) as i64)] && state.pending()
                            == Pending::Nothing
                    } else if flags & !(AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT | AT_EMPTY_PATH)
                        != 0 {
                        actions@ == seq![Action::Return((-EINVAL) as i64)] && state.pending()
                            == Pending::Nothing
                    } else if n == 0 && dirfd != AT_FDCWD && file::is_open(mid.files(), dirfd)
                        && file::open_file(mid.files(), dirfd).pipe is Some {
                        pipe_stat_out(
                            mid,
                            *state,
                            buf,
                            file::open_file(mid.files(), dirfd).pipe.unwrap() as int,
                            actions@,
                        )
                    } else {
                        exists|r: Result<usize, i64>| #[trigger]
                            file::lookup_spec(
                                mid.fs(),
                                mid.files(),
                                mid.cwd(),
                                dirfd,
                                bytes@.take(n),
                                stat_follows(flags),
                                mid.creds(),
                                r,
                            ) && match r {
                                Ok(ino) => stat_out(mid, *state, buf, ino as int, actions@),
                                Err(e) => actions@ == seq![Action::Return((-e) as i64)]
                                    && state.pending() == Pending::Nothing,
                            }
                    };
                assert(first_nul(bytes@, n));
            }
        }
        return actions;
    }
    if let Pending::WritevSegments { count, pipe, nonblock } = state.pending {
        state.pending = Pending::Nothing;
        if (bytes.len() as u64) < 16 * count {
            actions.push(Action::Return(-EFAULT));
            return actions;
        }
        return start_writev(state, bytes, count, pipe, nonblock);
    }
    if let Pending::SigactionNew { sig, oact } = state.pending {
        return sigaction_new(state, sig, oact, bytes);
    }
    if let Pending::SigmaskNew { how, oset } = state.pending {
        return sigmask_new(state, how, oset, bytes);
    }
    actions
}

} // verus!

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::fs;
    use alloc::vec;

    /// A process with no memory mapped, room for 32 frames, and a file tree
    /// with the console, a file, and a directory.
    fn state() -> KernelState {
        state_with(FrameAllocator::new(0x80000, 32))
    }

    /// The same, with `frames`.
    fn state_with(mut frames: FrameAllocator) -> KernelState {
        let archive = crate::core::cpio::tests::archive(&[
            ("dev", 0o040755, b""),
            ("dev/console", 0o020600, b""),
            ("etc", 0o040755, b""),
            ("etc/passwd", 0o100644, b"root:x:0:0:root:/root:/bin/sh\n"),
            ("etc/shell", 0o120777, b"/bin/sh"),
            ("secret", 0o100040, b""),
        ]);
        let fs = Fs::from_archive(&archive).unwrap();
        let memory = Memory::new(&mut frames, 0x56_2000).unwrap();
        KernelState::new(frames, memory, fs, archive.len())
    }

    fn syscall(state: &mut KernelState, number: u64, args: [u64; 6]) -> Vec<Action> {
        step(state, Event::Syscall { number, args })
    }

    #[test]
    fn write_copies_in_then_sends_the_processed_bytes() {
        let mut state = state();
        assert_eq!(
            syscall(&mut state, SYS_WRITE, [1, 0x1000, 15, 0, 0, 0]),
            [Action::CopyFromUser {
                address: 0x1000,
                len: 15,
                to: Sink::Kernel
            }]
        );
        // The terminal sends each newline as a carriage return and a newline.
        assert_eq!(
            step(
                &mut state,
                Event::CopiedIn {
                    bytes: b"hello, world!\n\n".to_vec()
                }
            ),
            [
                Action::Console(b"hello, world!\r\n\r\n".to_vec()),
                Action::Return(15)
            ]
        );
    }

    #[test]
    fn write_returns_a_partial_count_or_efault() {
        let mut state = state();
        syscall(&mut state, SYS_WRITE, [1, 0x1000, 8, 0, 0, 0]);
        assert_eq!(
            step(
                &mut state,
                Event::CopiedIn {
                    bytes: b"abc".to_vec()
                }
            ),
            [Action::Console(b"abc".to_vec()), Action::Return(3)]
        );
        syscall(&mut state, SYS_WRITE, [1, 0x1000, 8, 0, 0, 0]);
        assert_eq!(
            step(&mut state, Event::CopiedIn { bytes: vec![] }),
            [Action::Console(vec![]), Action::Return(-EFAULT)]
        );
    }

    #[test]
    fn write_checks_the_descriptor_then_the_range() {
        let mut state = state();
        assert_eq!(
            syscall(&mut state, SYS_WRITE, [3, 0x1000, 1, 0, 0, 0]),
            [Action::Return(-EBADF)]
        );
        // A file descriptor is an `int`: the upper 32 bits do not count.
        assert_eq!(
            syscall(&mut state, SYS_WRITE, [1 << 32 | 1, 0x1000, 0, 0, 0, 0]),
            [Action::Return(0)]
        );
        // A kernel address, and a range that runs past user space.
        assert_eq!(
            syscall(
                &mut state,
                SYS_WRITE,
                [1, 0xffff_0000_4020_0000, 1, 0, 0, 0]
            ),
            [Action::Return(-EFAULT)]
        );
        assert_eq!(
            syscall(&mut state, SYS_WRITE, [1, USER_LIMIT - 1, 2, 0, 0, 0]),
            [Action::Return(-EFAULT)]
        );
        // A bad descriptor is reported before a bad range.
        assert_eq!(
            syscall(&mut state, SYS_WRITE, [7, u64::MAX, 2, 0, 0, 0]),
            [Action::Return(-EBADF)]
        );
    }

    #[test]
    fn write_copies_in_chunks() {
        let mut state = state();
        assert_eq!(
            syscall(&mut state, SYS_WRITE, [1, 0x1000, 5000, 0, 0, 0]),
            [Action::CopyFromUser {
                address: 0x1000,
                len: CHUNK,
                to: Sink::Kernel
            }]
        );
        assert_eq!(
            step(
                &mut state,
                Event::CopiedIn {
                    bytes: vec![b'a'; 4096]
                }
            ),
            [
                Action::Console(vec![b'a'; 4096]),
                Action::CopyFromUser {
                    address: 0x1000 + 4096,
                    len: 904,
                    to: Sink::Kernel
                }
            ]
        );
        assert_eq!(
            step(
                &mut state,
                Event::CopiedIn {
                    bytes: vec![b'b'; 904]
                }
            ),
            [Action::Console(vec![b'b'; 904]), Action::Return(5000)]
        );
    }

    #[test]
    fn exit_takes_the_low_byte_of_the_status() {
        let mut state = state();
        assert_eq!(
            syscall(&mut state, SYS_EXIT_GROUP, [0x1_0203, 0, 0, 0, 0, 0]),
            [Action::Exit(3)]
        );
        assert_eq!(
            syscall(&mut state, SYS_EXIT, [u64::MAX, 0, 0, 0, 0, 0]),
            [Action::Exit(0xff)]
        );
    }

    #[test]
    fn an_unknown_syscall_is_logged_and_returns_enosys() {
        let mut state = state();
        assert_eq!(
            syscall(&mut state, 999, [0; 6]),
            [Action::Unimplemented(999), Action::Return(-ENOSYS)]
        );
    }

    #[test]
    fn a_copy_nobody_asked_for_changes_nothing() {
        let mut state = state();
        assert_eq!(step(&mut state, Event::Copied { len: 4 }), []);
        assert_eq!(step(&mut state, Event::CopiedIn { bytes: vec![0; 8] }), []);
    }

    #[test]
    fn root_sets_both_ids_and_others_only_the_effective_one() {
        let mut state = state();
        assert_eq!(
            syscall(&mut state, SYS_SETUID, [1000, 0, 0, 0, 0, 0]),
            [Action::Return(0)]
        );
        assert_eq!(
            syscall(&mut state, SYS_GETUID, [0; 6]),
            [Action::Return(1000)]
        );
        assert_eq!(
            syscall(&mut state, SYS_GETEUID, [0; 6]),
            [Action::Return(1000)]
        );
        // No longer root: back to 0 is refused; to the real ID is allowed.
        assert_eq!(
            syscall(&mut state, SYS_SETUID, [0, 0, 0, 0, 0, 0]),
            [Action::Return(-EPERM)]
        );
        assert_eq!(
            syscall(&mut state, SYS_SETUID, [1000, 0, 0, 0, 0, 0]),
            [Action::Return(0)]
        );
        assert_eq!(
            syscall(&mut state, SYS_SETGID, [u32::MAX as u64, 0, 0, 0, 0, 0]),
            [Action::Return(-EINVAL)]
        );
    }

    #[test]
    fn sigprocmask_reads_the_new_mask_and_writes_the_old_one() {
        let mut state = state();
        // Block SIGINT (2) and SIGKILL (9): SIGKILL stays unblocked.
        let set = (1u64 << 1) | (1 << 8);
        assert_eq!(
            syscall(
                &mut state,
                SYS_RT_SIGPROCMASK,
                [SIG_BLOCK, 0x1000, 0x2000, 8, 0, 0]
            ),
            [Action::CopyFromUser {
                address: 0x1000,
                len: 8,
                to: Sink::Kernel
            }]
        );
        assert_eq!(
            step(
                &mut state,
                Event::CopiedIn {
                    bytes: set.to_le_bytes().to_vec()
                }
            ),
            [Action::CopyToUser {
                address: 0x2000,
                bytes: 0u64.to_le_bytes().to_vec()
            }]
        );
        assert_eq!(
            step(&mut state, Event::Copied { len: 8 }),
            [Action::Return(0)]
        );
        // The old mask, now: SIGINT only.
        assert_eq!(
            syscall(
                &mut state,
                SYS_RT_SIGPROCMASK,
                [SIG_BLOCK, 0, 0x2000, 8, 0, 0]
            ),
            [Action::CopyToUser {
                address: 0x2000,
                bytes: (1u64 << 1).to_le_bytes().to_vec()
            }]
        );
        assert_eq!(
            step(&mut state, Event::Copied { len: 8 }),
            [Action::Return(0)]
        );
        assert_eq!(
            syscall(&mut state, SYS_RT_SIGPROCMASK, [SIG_BLOCK, 0, 0, 4, 0, 0]),
            [Action::Return(-EINVAL)]
        );
    }

    #[test]
    fn brk_grows_the_heap_with_zeroed_pages_and_refuses_to_go_below_it() {
        let mut state = state();
        assert_eq!(
            syscall(&mut state, SYS_BRK, [0; 6]).last(),
            Some(&Action::Return(0x56_2000))
        );
        let actions = syscall(&mut state, SYS_BRK, [0x56_3800, 0, 0, 0, 0, 0]);
        assert_eq!(actions.last(), Some(&Action::Return(0x56_3800)));
        let zeroed = actions
            .iter()
            .filter(|a| matches!(a, Action::ZeroFrame(_)))
            .count();
        assert_eq!(zeroed, 2);
        let mapped = state.tables().lookup(0x563).unwrap();
        assert!(actions.contains(&Action::ZeroFrame(mapped.frame)));
        assert_eq!(
            syscall(&mut state, SYS_BRK, [0x1000, 0, 0, 0, 0, 0]).last(),
            Some(&Action::Return(0x56_3800))
        );
    }

    #[test]
    fn mmap_maps_fresh_zeroed_pages_and_munmap_unmaps_them() {
        let mut state = state();
        let rw = PROT_READ | PROT_WRITE;
        let anon = MAP_PRIVATE | MAP_ANONYMOUS;
        let actions = syscall(&mut state, SYS_MMAP, [0, 0x2000, rw, anon, u64::MAX, 0]);
        let Some(&Action::Return(address)) = actions.last() else {
            panic!("{actions:?}")
        };
        assert_eq!(address as u64, crate::core::memory::MMAP_BASE);
        assert_eq!(
            actions
                .iter()
                .filter(|a| matches!(a, Action::ZeroFrame(_)))
                .count(),
            2
        );
        let second = syscall(&mut state, SYS_MMAP, [0, 1, PROT_READ, anon, u64::MAX, 0]);
        assert_eq!(second.last(), Some(&Action::Return(address + 0x2000)));
        let page = address as u64 / PAGE;
        assert!(state.tables().lookup(page).is_some());
        assert_eq!(
            syscall(&mut state, SYS_MUNMAP, [address as u64, 0x2000, 0, 0, 0, 0]).last(),
            Some(&Action::Return(0))
        );
        assert!(state.tables().lookup(page).is_none());
    }

    #[test]
    fn mmap_checks_its_arguments() {
        let mut state = state();
        let anon = MAP_PRIVATE | MAP_ANONYMOUS;
        assert_eq!(
            syscall(&mut state, SYS_MMAP, [0, 0, PROT_READ, anon, u64::MAX, 0]),
            [Action::Return(-EINVAL)]
        );
        assert_eq!(
            syscall(&mut state, SYS_MMAP, [0, 1, PROT_READ, anon, u64::MAX, 1]),
            [Action::Return(-EINVAL)]
        );
        assert_eq!(
            syscall(
                &mut state,
                SYS_MMAP,
                [0, 1, PROT_READ, MAP_ANONYMOUS, u64::MAX, 0]
            ),
            [Action::Return(-EINVAL)]
        );
        assert_eq!(
            syscall(&mut state, SYS_MMAP, [0, 1, PROT_READ, MAP_PRIVATE, 1, 0]),
            [Action::Return(-ENODEV)]
        );
        assert_eq!(
            syscall(&mut state, SYS_MMAP, [0, 1, PROT_READ, MAP_PRIVATE, 7, 0]),
            [Action::Return(-EBADF)]
        );
        // More pages than frames: nothing changes.
        assert_eq!(
            syscall(
                &mut state,
                SYS_MMAP,
                [0, 64 * PAGE, PROT_READ, anon, u64::MAX, 0]
            ),
            [Action::Return(-ENOMEM)]
        );
        assert!(
            state
                .tables()
                .lookup(crate::core::memory::MMAP_BASE / PAGE)
                .is_none()
        );
    }

    /// The `iovec` array bytes for these segments.
    fn iovecs(segments: &[(u64, u64)]) -> Vec<u8> {
        segments
            .iter()
            .flat_map(|(base, len)| [base.to_le_bytes(), len.to_le_bytes()])
            .flatten()
            .collect()
    }

    #[test]
    fn writev_writes_each_segment_in_turn() {
        let mut state = state();
        assert_eq!(
            syscall(&mut state, SYS_WRITEV, [1, 0x1000, 3, 0, 0, 0]),
            [Action::CopyFromUser {
                address: 0x1000,
                len: 48,
                to: Sink::Kernel
            }]
        );
        // The empty middle segment is skipped.
        let bytes = iovecs(&[(0x2000, 5), (0x3000, 0), (0x4000, 7)]);
        assert_eq!(
            step(&mut state, Event::CopiedIn { bytes }),
            [Action::CopyFromUser {
                address: 0x2000,
                len: 5,
                to: Sink::Kernel
            }]
        );
        assert_eq!(
            step(
                &mut state,
                Event::CopiedIn {
                    bytes: b"hello".to_vec()
                }
            ),
            [
                Action::Console(b"hello".to_vec()),
                Action::CopyFromUser {
                    address: 0x4000,
                    len: 7,
                    to: Sink::Kernel
                }
            ]
        );
        assert_eq!(
            step(
                &mut state,
                Event::CopiedIn {
                    bytes: b" world\n".to_vec()
                }
            ),
            [Action::Console(b" world\r\n".to_vec()), Action::Return(12)]
        );
    }

    #[test]
    fn writev_copies_a_long_segment_in_chunks_then_the_next() {
        let mut state = state();
        syscall(&mut state, SYS_WRITEV, [1, 0x1000, 2, 0, 0, 0]);
        assert_eq!(
            step(
                &mut state,
                Event::CopiedIn {
                    bytes: iovecs(&[(0x10000, 5000), (0x20000, 10)])
                }
            ),
            [Action::CopyFromUser {
                address: 0x10000,
                len: CHUNK,
                to: Sink::Kernel
            }]
        );
        // The rest of the first segment, from offset 4096.
        assert_eq!(
            step(
                &mut state,
                Event::CopiedIn {
                    bytes: vec![b'a'; 4096]
                }
            ),
            [
                Action::Console(vec![b'a'; 4096]),
                Action::CopyFromUser {
                    address: 0x10000 + 4096,
                    len: 904,
                    to: Sink::Kernel
                }
            ]
        );
        // Then the second segment, from its start.
        assert_eq!(
            step(
                &mut state,
                Event::CopiedIn {
                    bytes: vec![b'b'; 904]
                }
            ),
            [
                Action::Console(vec![b'b'; 904]),
                Action::CopyFromUser {
                    address: 0x20000,
                    len: 10,
                    to: Sink::Kernel
                }
            ]
        );
        // A short copy there ends the call: 5,000 bytes, and 3 more.
        assert_eq!(
            step(
                &mut state,
                Event::CopiedIn {
                    bytes: b"xyz".to_vec()
                }
            ),
            [Action::Console(b"xyz".to_vec()), Action::Return(5003)]
        );
    }

    #[test]
    fn writev_stops_at_a_short_copy() {
        let mut state = state();
        syscall(&mut state, SYS_WRITEV, [1, 0x1000, 2, 0, 0, 0]);
        step(
            &mut state,
            Event::CopiedIn {
                bytes: iovecs(&[(0x2000, 5), (0x4000, 7)]),
            },
        );
        assert_eq!(
            step(
                &mut state,
                Event::CopiedIn {
                    bytes: b"ab".to_vec()
                }
            ),
            [Action::Console(b"ab".to_vec()), Action::Return(2)]
        );
        syscall(&mut state, SYS_WRITEV, [1, 0x1000, 1, 0, 0, 0]);
        step(
            &mut state,
            Event::CopiedIn {
                bytes: iovecs(&[(0x2000, 5)]),
            },
        );
        assert_eq!(
            step(&mut state, Event::CopiedIn { bytes: vec![] }),
            [Action::Console(vec![]), Action::Return(-EFAULT)]
        );
    }

    #[test]
    fn writev_checks_counts_lengths_and_ranges() {
        let mut state = state();
        assert_eq!(
            syscall(&mut state, SYS_WRITEV, [5, 0x1000, 1, 0, 0, 0]),
            [Action::Return(-EBADF)]
        );
        assert_eq!(
            syscall(&mut state, SYS_WRITEV, [1, 0x1000, 1025, 0, 0, 0]),
            [Action::Return(-EINVAL)]
        );
        assert_eq!(
            syscall(
                &mut state,
                SYS_WRITEV,
                [1, 0x1000, u32::MAX as u64, 0, 0, 0]
            ),
            [Action::Return(-EINVAL)]
        );
        assert_eq!(
            syscall(&mut state, SYS_WRITEV, [1, 0x1000, 0, 0, 0, 0]),
            [Action::Return(0)]
        );
        // A negative length.
        syscall(&mut state, SYS_WRITEV, [1, 0x1000, 1, 0, 0, 0]);
        assert_eq!(
            step(
                &mut state,
                Event::CopiedIn {
                    bytes: iovecs(&[(0x2000, u64::MAX)])
                }
            ),
            [Action::Return(-EINVAL)]
        );
        // The first segment outside user space; then a later one, which ends
        // the list.
        syscall(&mut state, SYS_WRITEV, [1, 0x1000, 1, 0, 0, 0]);
        assert_eq!(
            step(
                &mut state,
                Event::CopiedIn {
                    bytes: iovecs(&[(USER_LIMIT, 1)])
                }
            ),
            [Action::Return(-EFAULT)]
        );
        syscall(&mut state, SYS_WRITEV, [1, 0x1000, 2, 0, 0, 0]);
        assert_eq!(
            step(
                &mut state,
                Event::CopiedIn {
                    bytes: iovecs(&[(0x2000, 3), (USER_LIMIT, 1)])
                }
            ),
            [Action::CopyFromUser {
                address: 0x2000,
                len: 3,
                to: Sink::Kernel
            }]
        );
        assert_eq!(
            step(
                &mut state,
                Event::CopiedIn {
                    bytes: b"abc".to_vec()
                }
            ),
            [Action::Console(b"abc".to_vec()), Action::Return(3)]
        );
        // A short iovec array.
        syscall(&mut state, SYS_WRITEV, [1, 0x1000, 2, 0, 0, 0]);
        assert_eq!(
            step(&mut state, Event::CopiedIn { bytes: vec![0; 20] }),
            [Action::Return(-EFAULT)]
        );
    }

    #[test]
    fn ioctl_reads_and_sets_the_terminal() {
        let mut state = state();
        // The window size starts empty, as Linux's serial console has it.
        assert_eq!(
            syscall(&mut state, SYS_IOCTL, [1, TIOCGWINSZ, 0x1000, 0, 0, 0]),
            [Action::CopyToUser {
                address: 0x1000,
                bytes: vec![0; 8]
            }]
        );
        assert_eq!(
            step(&mut state, Event::Copied { len: 8 }),
            [Action::Return(0)]
        );
        assert_eq!(
            syscall(&mut state, SYS_IOCTL, [1, TIOCSWINSZ, 0x1000, 0, 0, 0]),
            [Action::CopyFromUser {
                address: 0x1000,
                len: 8,
                to: Sink::Kernel
            }]
        );
        let size = vec![24, 0, 80, 0, 0, 0, 0, 0];
        assert_eq!(
            step(
                &mut state,
                Event::CopiedIn {
                    bytes: size.clone()
                }
            ),
            [Action::Return(0)]
        );
        assert_eq!(
            syscall(&mut state, SYS_IOCTL, [0, TIOCGWINSZ, 0x1000, 0, 0, 0]),
            [Action::CopyToUser {
                address: 0x1000,
                bytes: size
            }]
        );
        step(&mut state, Event::Copied { len: 8 });
        // TCGETS: the console's settings, 36 bytes; c_lflag at 12, with
        // ICANON and ECHO; VERASE, DEL, at 17 + 2.
        let Action::CopyToUser { bytes, .. } =
            &syscall(&mut state, SYS_IOCTL, [1, TCGETS, 0x2000, 0, 0, 0])[0]
        else {
            panic!()
        };
        assert_eq!(bytes.len(), 36);
        let lflag = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
        assert_eq!(lflag & (tty::ICANON | tty::ECHO), tty::ICANON | tty::ECHO);
        assert_eq!(bytes[19], tty::DEL);
        assert_eq!(
            step(&mut state, Event::Copied { len: 35 }),
            [Action::Return(-EFAULT)]
        );
        // TCSETS with echo off, read back.
        let mut quiet = bytes.clone();
        quiet[12] &= !(tty::ECHO as u8);
        syscall(&mut state, SYS_IOCTL, [1, TCSETS, 0x2000, 0, 0, 0]);
        assert_eq!(
            step(
                &mut state,
                Event::CopiedIn {
                    bytes: quiet.clone()
                }
            ),
            [Action::Return(0)]
        );
        assert_eq!(
            syscall(&mut state, SYS_IOCTL, [1, TCGETS, 0x2000, 0, 0, 0]),
            [Action::CopyToUser {
                address: 0x2000,
                bytes: quiet
            }]
        );
        step(&mut state, Event::Copied { len: 36 });
        // A short copy in changes nothing.
        syscall(&mut state, SYS_IOCTL, [1, TCSETSF, 0x2000, 0, 0, 0]);
        assert_eq!(
            step(&mut state, Event::CopiedIn { bytes: vec![0; 35] }),
            [Action::Return(-EFAULT)]
        );
        // Another request, another file, or no file.
        assert_eq!(
            syscall(&mut state, SYS_IOCTL, [1, 0x5409, 0x1000, 0, 0, 0]),
            [Action::Return(-ENOTTY)]
        );
        let fd = open(&mut state, b"/etc/passwd", file::O_RDONLY) as u64;
        assert_eq!(
            syscall(&mut state, SYS_IOCTL, [fd, TCGETS, 0x1000, 0, 0, 0]),
            [Action::Return(-ENOTTY)]
        );
        assert_eq!(
            syscall(&mut state, SYS_IOCTL, [9, TIOCGWINSZ, 0x1000, 0, 0, 0]),
            [Action::Return(-EBADF)]
        );
        assert_eq!(
            syscall(&mut state, SYS_IOCTL, [1, TCGETS, USER_LIMIT - 35, 0, 0, 0]),
            [Action::Return(-EFAULT)]
        );
    }

    #[test]
    fn mapping_and_unmapping_in_a_loop_does_not_grow_the_tables() {
        // Room for 2 MiB of pages and their tables.
        let frames = FrameAllocator::new(0x80000, 600);
        let mut state = state_with(frames);
        let rw = PROT_READ | PROT_WRITE;
        let anon = MAP_PRIVATE | MAP_ANONYMOUS;
        let mut counts = Vec::new();
        for _ in 0..1000 {
            let actions = syscall(&mut state, SYS_MMAP, [0, 0x20_0000, rw, anon, u64::MAX, 0]);
            let Some(&Action::Return(address)) = actions.last() else {
                panic!("{actions:?}")
            };
            assert_eq!(
                address as u64,
                crate::core::memory::MMAP_BASE,
                "the same addresses, reused"
            );
            syscall(
                &mut state,
                SYS_MUNMAP,
                [address as u64, 0x20_0000, 0, 0, 0, 0],
            );
            counts.push(state.tables().table_count());
        }
        assert!(
            counts.iter().all(|&c| c == counts[0]),
            "the tables grew: {counts:?}"
        );
    }

    #[test]
    fn a_reservation_is_not_handed_out_until_unmapped() {
        let mut state = state();
        let anon = MAP_PRIVATE | MAP_ANONYMOUS;
        let mmap = |state: &mut KernelState, prot| match syscall(
            state,
            SYS_MMAP,
            [0, PAGE, prot, anon, u64::MAX, 0],
        )
        .last()
        {
            Some(&Action::Return(address)) => address as u64,
            other => panic!("{other:?}"),
        };
        let reserved = mmap(&mut state, 0);
        let mapped = mmap(&mut state, PROT_READ);
        assert_eq!(mapped, reserved + PAGE);
        syscall(&mut state, SYS_MUNMAP, [reserved, PAGE, 0, 0, 0, 0]);
        assert_eq!(mmap(&mut state, PROT_READ), reserved);
    }

    #[test]
    fn a_huge_reservation_is_one_entry_and_quick_to_skip() {
        let mut state = state();
        let anon = MAP_PRIVATE | MAP_ANONYMOUS;
        let gib4 = 4 << 30;
        let reserved = match syscall(&mut state, SYS_MMAP, [0, gib4, 0, anon, u64::MAX, 0]).last() {
            Some(&Action::Return(address)) => address as u64,
            other => panic!("{other:?}"),
        };
        let started = std::time::Instant::now();
        let next = syscall(
            &mut state,
            SYS_MMAP,
            [0, PAGE, PROT_READ, anon, u64::MAX, 0],
        );
        assert_eq!(next.last(), Some(&Action::Return((reserved + gib4) as i64)));
        assert!(
            started.elapsed().as_secs() < 1,
            "skipping the reservation took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn unmapping_the_middle_of_a_reservation_frees_only_the_middle() {
        let mut state = state();
        let anon = MAP_PRIVATE | MAP_ANONYMOUS;
        let reserved =
            match syscall(&mut state, SYS_MMAP, [0, 3 * PAGE, 0, anon, u64::MAX, 0]).last() {
                Some(&Action::Return(address)) => address as u64,
                other => panic!("{other:?}"),
            };
        syscall(&mut state, SYS_MUNMAP, [reserved + PAGE, PAGE, 0, 0, 0, 0]);
        // The freed middle page fits a one-page mapping; a two-page one goes
        // past the reservation's last page.
        assert_eq!(
            syscall(
                &mut state,
                SYS_MMAP,
                [0, PAGE, PROT_READ, anon, u64::MAX, 0]
            )
            .last(),
            Some(&Action::Return((reserved + PAGE) as i64))
        );
        assert_eq!(
            syscall(&mut state, SYS_MMAP, [0, 2 * PAGE, 0, anon, u64::MAX, 0]).last(),
            Some(&Action::Return((reserved + 3 * PAGE) as i64))
        );
    }

    #[test]
    fn too_many_reservations_fail_with_enomem() {
        let mut state = state();
        let anon = MAP_PRIVATE | MAP_ANONYMOUS;
        for _ in 0..crate::core::memory::MAX_RESERVATIONS {
            assert!(
                matches!(syscall(&mut state, SYS_MMAP, [0, PAGE, 0, anon, u64::MAX, 0]).last(), Some(Action::Return(a)) if *a > 0)
            );
        }
        assert_eq!(
            syscall(&mut state, SYS_MMAP, [0, PAGE, 0, anon, u64::MAX, 0]),
            [Action::Return(-ENOMEM)]
        );
    }

    #[test]
    fn splitting_reservations_past_the_cap_fails_with_enomem() {
        let mut state = state();
        let anon = MAP_PRIVATE | MAP_ANONYMOUS;
        let pages = 2 * crate::core::memory::MAX_RESERVATIONS as u64 + 2;
        let reserved = match syscall(
            &mut state,
            SYS_MMAP,
            [0, pages * PAGE, 0, anon, u64::MAX, 0],
        )
        .last()
        {
            Some(&Action::Return(address)) => address as u64,
            other => panic!("{other:?}"),
        };
        // Unmapping every other page splits the reservation once each time,
        // until one more range would pass the cap.
        let mut failed = None;
        for k in 0..pages / 2 {
            let page = reserved + (2 * k + 1) * PAGE;
            match syscall(&mut state, SYS_MUNMAP, [page, PAGE, 0, 0, 0, 0]).last() {
                Some(Action::Return(0)) => {},
                Some(Action::Return(e)) if *e == -ENOMEM => {
                    failed = Some(k);
                    break;
                },
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(
            failed,
            Some(crate::core::memory::MAX_RESERVATIONS as u64 - 1)
        );
    }

    /// Opens `path` with `flags`, copying in the path, and returns the
    /// result.
    fn open(state: &mut KernelState, path: &[u8], flags: u64) -> i64 {
        let actions = syscall(state, SYS_OPENAT, [AT_FDCWD, 0x1000, flags, 0, 0, 0]);
        assert_eq!(
            actions,
            [Action::CopyFromUser {
                address: 0x1000,
                len: PATH_MAX as u64,
                to: Sink::Kernel
            }]
        );
        let mut bytes = path.to_vec();
        bytes.push(0);
        match step(state, Event::CopiedIn { bytes }).as_slice() {
            [Action::Return(r)] => *r,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn init_has_the_console_on_descriptors_0_to_2() {
        let mut state = state();
        for fd in 0..3 {
            assert_eq!(
                syscall(&mut state, SYS_FCNTL, [fd, file::F_GETFL, 0, 0, 0, 0]),
                [Action::Return((file::O_RDWR | file::O_LARGEFILE) as i64)]
            );
        }
        assert_eq!(
            syscall(&mut state, SYS_FCNTL, [3, file::F_GETFL, 0, 0, 0, 0]),
            [Action::Return(-EBADF)]
        );
    }

    #[test]
    fn open_read_seek_and_close_a_file() {
        let mut state = state();
        let fd = open(&mut state, b"/etc/passwd", file::O_RDONLY);
        assert_eq!(fd, 3);
        let Action::CopyFileToUser { address, at, len } =
            syscall(&mut state, SYS_READ, [3, 0x2000, 10, 0, 0, 0])[0]
        else {
            panic!()
        };
        assert_eq!((address, len), (0x2000, 10));
        // A short copy: the offset moves by what was copied.
        assert_eq!(
            step(&mut state, Event::Copied { len: 4 }),
            [Action::Return(4)]
        );
        let Action::CopyFileToUser { at: next, len, .. } =
            syscall(&mut state, SYS_READ, [3, 0x2000, 100, 0, 0, 0])[0]
        else {
            panic!()
        };
        // The rest of the 30-byte file, from byte 4.
        assert_eq!((next, len), (at + 4, 26));
        assert_eq!(
            step(&mut state, Event::Copied { len: 26 }),
            [Action::Return(26)]
        );
        assert_eq!(
            syscall(&mut state, SYS_READ, [3, 0x2000, 100, 0, 0, 0]),
            [Action::Return(0)]
        );
        assert_eq!(
            syscall(
                &mut state,
                SYS_LSEEK,
                [3, (-5i64) as u64, file::SEEK_END, 0, 0, 0]
            ),
            [Action::Return(25)]
        );
        assert_eq!(
            syscall(
                &mut state,
                SYS_LSEEK,
                [3, (-26i64) as u64, file::SEEK_CUR, 0, 0, 0]
            ),
            [Action::Return(-EINVAL)]
        );
        assert_eq!(
            syscall(&mut state, SYS_LSEEK, [1, 0, file::SEEK_SET, 0, 0, 0]),
            [Action::Return(-file::ESPIPE)]
        );
        // Not open for writing, and not a terminal.
        assert_eq!(
            syscall(&mut state, SYS_WRITE, [3, 0x2000, 1, 0, 0, 0]),
            [Action::Return(-EBADF)]
        );
        assert_eq!(
            syscall(&mut state, SYS_IOCTL, [3, TIOCGWINSZ, 0x2000, 0, 0, 0]),
            [Action::Return(-ENOTTY)]
        );
        assert_eq!(
            syscall(&mut state, SYS_CLOSE, [3, 0, 0, 0, 0, 0]),
            [Action::Return(0)]
        );
        assert_eq!(
            syscall(&mut state, SYS_CLOSE, [3, 0, 0, 0, 0, 0]),
            [Action::Return(-EBADF)]
        );
    }

    /// The offset of descriptor `fd`.
    fn offset(state: &mut KernelState, fd: u64) -> Vec<Action> {
        syscall(state, SYS_LSEEK, [fd, 0, file::SEEK_CUR, 0, 0, 0])
    }

    #[test]
    fn sendfile_sends_the_file_to_the_console_and_moves_the_offset() {
        let mut state = state();
        let fd = open(&mut state, b"/etc/passwd", file::O_RDONLY) as u64;
        let [Action::ReadFile { at, len: 30 }] =
            syscall(&mut state, SYS_SENDFILE, [1, fd, 0, 100, 0, 0])[..]
        else {
            panic!()
        };
        assert_eq!(
            copied_in(&mut state, b"root:x:0:0:root:/root:/bin/sh\n"),
            [
                Action::Console(b"root:x:0:0:root:/root:/bin/sh\r\n".to_vec()),
                Action::Return(30)
            ]
        );
        assert_eq!(offset(&mut state, fd), [Action::Return(30)]);
        // At the end of the file, it sends nothing.
        assert_eq!(
            syscall(&mut state, SYS_SENDFILE, [1, fd, 0, 100, 0, 0]),
            [Action::Return(0)]
        );
        // Up to the count, and fewer if the file's bytes come short.
        syscall(&mut state, SYS_LSEEK, [fd, 0, file::SEEK_SET, 0, 0, 0]);
        assert_eq!(
            syscall(&mut state, SYS_SENDFILE, [1, fd, 0, 10, 0, 0]),
            [Action::ReadFile { at, len: 10 }]
        );
        assert_eq!(
            copied_in(&mut state, b"root"),
            [Action::Console(b"root".to_vec()), Action::Return(4)]
        );
        assert_eq!(offset(&mut state, fd), [Action::Return(4)]);
        assert_eq!(
            syscall(&mut state, SYS_SENDFILE, [1, fd, 0, 0, 0, 0]),
            [Action::Return(0)]
        );
    }

    #[test]
    fn sendfile_with_an_offset_reads_and_writes_it_back() {
        let mut state = state();
        let fd = open(&mut state, b"/etc/passwd", file::O_RDONLY) as u64;
        // Where the file starts, as a read says; it moves the offset to 1.
        let [Action::CopyFileToUser { at: start, .. }] =
            syscall(&mut state, SYS_READ, [fd, 0x2000, 1, 0, 0, 0])[..]
        else {
            panic!()
        };
        assert_eq!(
            step(&mut state, Event::Copied { len: 1 }),
            [Action::Return(1)]
        );
        assert_eq!(
            syscall(&mut state, SYS_SENDFILE, [1, fd, 0x3000, 10, 0, 0]),
            [Action::CopyFromUser {
                address: 0x3000,
                len: 8,
                to: Sink::Kernel
            }]
        );
        // From the offset there, past the file's start.
        assert_eq!(
            copied_in(&mut state, &5u64.to_le_bytes()),
            [Action::ReadFile {
                at: start + 5,
                len: 10
            }]
        );
        assert_eq!(
            copied_in(&mut state, b"x:0:0:root"),
            [
                Action::Console(b"x:0:0:root".to_vec()),
                Action::CopyToUser {
                    address: 0x3000,
                    bytes: 15u64.to_le_bytes().to_vec()
                }
            ]
        );
        assert_eq!(
            step(&mut state, Event::Copied { len: 8 }),
            [Action::Return(10)]
        );
        // The descriptor's offset stays.
        assert_eq!(offset(&mut state, fd), [Action::Return(1)]);
        // Past the end, it sends nothing, and writes the offset back as is.
        syscall(&mut state, SYS_SENDFILE, [1, fd, 0x3000, 10, 0, 0]);
        assert_eq!(
            copied_in(&mut state, &100u64.to_le_bytes()),
            [Action::CopyToUser {
                address: 0x3000,
                bytes: 100u64.to_le_bytes().to_vec()
            }]
        );
        // A fault writing it back.
        assert_eq!(
            step(&mut state, Event::Copied { len: 0 }),
            [Action::Return(-EFAULT)]
        );
        // A negative offset, and a fault reading it.
        syscall(&mut state, SYS_SENDFILE, [1, fd, 0x3000, 10, 0, 0]);
        assert_eq!(
            copied_in(&mut state, &(-1i64).to_le_bytes()),
            [Action::Return(-EINVAL)]
        );
        syscall(&mut state, SYS_SENDFILE, [1, fd, 0x3000, 10, 0, 0]);
        assert_eq!(copied_in(&mut state, &[0; 7]), [Action::Return(-EFAULT)]);
        assert_eq!(
            syscall(&mut state, SYS_SENDFILE, [1, fd, USER_LIMIT - 4, 10, 0, 0]),
            [Action::Return(-EFAULT)]
        );
    }

    #[test]
    fn sendfile_sends_a_large_file_in_chunks() {
        let data = vec![b'a'; 5000];
        let archive = crate::core::cpio::tests::archive(&[
            ("dev", 0o040755, b""),
            ("dev/console", 0o020600, b""),
            ("big", 0o100644, &data),
        ]);
        let fs = Fs::from_archive(&archive).unwrap();
        let mut frames = FrameAllocator::new(0x80000, 32);
        let memory = Memory::new(&mut frames, 0x56_2000).unwrap();
        let mut state = KernelState::new(frames, memory, fs, archive.len());
        let fd = open(&mut state, b"/big", file::O_RDONLY) as u64;
        let [Action::ReadFile { at, len: 4096 }] =
            syscall(&mut state, SYS_SENDFILE, [1, fd, 0, 6000, 0, 0])[..]
        else {
            panic!()
        };
        assert_eq!(
            copied_in(&mut state, &data[..4096]),
            [
                Action::Console(data[..4096].to_vec()),
                Action::ReadFile {
                    at: at + 4096,
                    len: 904
                }
            ]
        );
        assert_eq!(
            copied_in(&mut state, &data[4096..]),
            [Action::Console(data[4096..].to_vec()), Action::Return(5000)]
        );
        assert_eq!(offset(&mut state, fd), [Action::Return(5000)]);
    }

    #[test]
    fn sendfile_checks_the_descriptors() {
        let mut state = state();
        let fd = open(&mut state, b"/etc/passwd", file::O_RDONLY) as u64;
        let dir = open(&mut state, b"/etc", file::O_RDONLY) as u64;
        // The output not open for writing, or the input not for reading.
        for (out, from) in [(fd, fd), (9, fd), (1, 9), (1 << 32 | 9, fd)] {
            assert_eq!(
                syscall(&mut state, SYS_SENDFILE, [out, from, 0, 10, 0, 0]),
                [Action::Return(-EBADF)],
                "{out} {from}"
            );
        }
        // The input not a regular file.
        for from in [0, dir] {
            assert_eq!(
                syscall(&mut state, SYS_SENDFILE, [1, from, 0, 10, 0, 0]),
                [Action::Return(-EINVAL)]
            );
        }
    }

    /// Makes a pipe with `flags`, its descriptors written at `0x3000`, and
    /// returns its read end and its write end.
    fn pipe(state: &mut KernelState, flags: u64) -> (u64, u64) {
        let [
            Action::CopyToUser {
                address: 0x3000,
                ref bytes,
            },
        ] = syscall(state, SYS_PIPE2, [0x3000, flags, 0, 0, 0, 0])[..]
        else {
            panic!()
        };
        let rd = u32::from_le_bytes(bytes[..4].try_into().unwrap()) as u64;
        let wr = u32::from_le_bytes(bytes[4..].try_into().unwrap()) as u64;
        assert_eq!(step(state, Event::Copied { len: 8 }), [Action::Return(0)]);
        (rd, wr)
    }

    /// Writes `bytes` to descriptor `fd`, all copied in, and returns what
    /// the call does once they are.
    fn write_all(state: &mut KernelState, fd: u64, bytes: &[u8]) -> Vec<Action> {
        let mut actions = syscall(
            state,
            SYS_WRITE,
            [fd, 0x10_0000, bytes.len() as u64, 0, 0, 0],
        );
        let mut done = 0;
        while let [Action::CopyFromUser { address, len, .. }] = actions[..] {
            let from = (address - 0x10_0000) as usize;
            assert_eq!(from, done);
            done += len as usize;
            actions = copied_in(state, &bytes[from..done]);
        }
        actions
    }

    /// Reads up to `count` bytes of descriptor `fd`, all copied out, and
    /// returns them, or what the call returned instead.
    fn read_all(state: &mut KernelState, fd: u64, count: u64) -> Result<Vec<u8>, Vec<Action>> {
        match &syscall(state, SYS_READ, [fd, 0x2000, count, 0, 0, 0])[..] {
            [
                Action::CopyToUser {
                    address: 0x2000,
                    bytes,
                },
            ] => {
                let bytes = bytes.clone();
                assert_eq!(
                    step(
                        state,
                        Event::Copied {
                            len: bytes.len() as u64
                        }
                    ),
                    [Action::Return(bytes.len() as i64)]
                );
                Ok(bytes)
            },
            other => Err(other.to_vec()),
        }
    }

    #[test]
    fn pipe2_opens_a_read_end_and_a_write_end() {
        let mut state = state();
        assert_eq!(pipe(&mut state, 0), (3, 4));
        let getfl = |state: &mut KernelState, fd| {
            syscall(state, SYS_FCNTL, [fd, file::F_GETFL, 0, 0, 0, 0])
        };
        let getfd = |state: &mut KernelState, fd| {
            syscall(state, SYS_FCNTL, [fd, file::F_GETFD, 0, 0, 0, 0])
        };
        assert_eq!(
            getfl(&mut state, 3),
            [Action::Return(file::O_RDONLY as i64)]
        );
        assert_eq!(
            getfl(&mut state, 4),
            [Action::Return(file::O_WRONLY as i64)]
        );
        assert_eq!(getfd(&mut state, 4), [Action::Return(0)]);
        // O_NONBLOCK stays as F_GETFL reports it; O_CLOEXEC is the
        // descriptors'.
        let (rd, wr) = pipe(&mut state, file::O_NONBLOCK | file::O_CLOEXEC);
        assert_eq!((rd, wr), (5, 6));
        assert_eq!(
            getfl(&mut state, wr),
            [Action::Return((file::O_WRONLY | file::O_NONBLOCK) as i64)]
        );
        assert_eq!(
            getfd(&mut state, rd),
            [Action::Return(file::FD_CLOEXEC as i64)]
        );
        // Another flag, such as O_DIRECT, gives EINVAL.
        assert_eq!(
            syscall(&mut state, SYS_PIPE2, [0x3000, 0o40000, 0, 0, 0, 0]),
            [Action::Return(-EINVAL)]
        );
        // A fault writing the descriptors leaves none open.
        syscall(&mut state, SYS_PIPE2, [0x3000, 0, 0, 0, 0, 0]);
        assert_eq!(
            step(&mut state, Event::Copied { len: 4 }),
            [Action::Return(-EFAULT)]
        );
        assert_eq!(getfl(&mut state, 7), [Action::Return(-EBADF)]);
        assert_eq!(getfl(&mut state, 8), [Action::Return(-EBADF)]);
        assert_eq!(pipe(&mut state, 0), (7, 8));
    }

    #[test]
    fn a_pipe_gives_what_was_written_in_order() {
        let mut state = state();
        let (rd, wr) = pipe(&mut state, 0);
        // Written bytes go to the pipe, not the console.
        assert_eq!(write_all(&mut state, wr, b"hello"), [Action::Return(5)]);
        assert_eq!(write_all(&mut state, wr, b", world"), [Action::Return(7)]);
        assert_eq!(read_all(&mut state, rd, 3), Ok(b"hel".to_vec()));
        assert_eq!(read_all(&mut state, rd, 100), Ok(b"lo, world".to_vec()));
        // A copy that faults takes nothing.
        write_all(&mut state, wr, b"abc");
        syscall(&mut state, SYS_READ, [rd, 0x2000, 10, 0, 0, 0]);
        assert_eq!(
            step(&mut state, Event::Copied { len: 0 }),
            [Action::Return(-EFAULT)]
        );
        // A short one takes what it copied.
        syscall(&mut state, SYS_READ, [rd, 0x2000, 10, 0, 0, 0]);
        assert_eq!(
            step(&mut state, Event::Copied { len: 1 }),
            [Action::Return(1)]
        );
        assert_eq!(read_all(&mut state, rd, 10), Ok(b"bc".to_vec()));
        // Nothing to read for none.
        assert_eq!(read_all(&mut state, rd, 0), Err(vec![Action::Return(0)]));
        // Empty, with a write end open, it waits, with no other process to
        // run, in the HAL.
        assert_eq!(read_all(&mut state, rd, 10), Err(vec![Action::Block]));
        assert_eq!(state.pending, Pending::PipeWait);
        state.pending = Pending::Nothing;
        // With none, the end of the file.
        syscall(&mut state, SYS_CLOSE, [wr, 0, 0, 0, 0, 0]);
        assert_eq!(read_all(&mut state, rd, 10), Err(vec![Action::Return(0)]));
    }

    #[test]
    fn writev_to_a_pipe_writes_every_segment() {
        let mut state = state();
        let (rd, wr) = pipe(&mut state, 0);
        assert_eq!(
            syscall(&mut state, SYS_WRITEV, [wr, 0x1000, 2, 0, 0, 0]),
            [Action::CopyFromUser {
                address: 0x1000,
                len: 32,
                to: Sink::Kernel
            }]
        );
        let mut iov = Vec::new();
        for (base, len) in [(0x2000u64, 3u64), (0x3000, 2)] {
            iov.extend(base.to_le_bytes());
            iov.extend(len.to_le_bytes());
        }
        assert_eq!(
            copied_in(&mut state, &iov),
            [Action::CopyFromUser {
                address: 0x2000,
                len: 3,
                to: Sink::Kernel
            }]
        );
        assert_eq!(
            copied_in(&mut state, b"abc"),
            [Action::CopyFromUser {
                address: 0x3000,
                len: 2,
                to: Sink::Kernel
            }]
        );
        assert_eq!(copied_in(&mut state, b"de"), [Action::Return(5)]);
        assert_eq!(read_all(&mut state, rd, 10), Ok(b"abcde".to_vec()));
    }

    #[test]
    fn a_pipe_holds_64_kib_and_writes_up_to_pipe_buf_go_whole() {
        // With O_NONBLOCK, a write that would wait gives EAGAIN.
        let mut state = state();
        let (rd, wr) = pipe(&mut state, file::O_NONBLOCK);
        assert_eq!(
            read_all(&mut state, rd, 1),
            Err(vec![Action::Return(-EAGAIN)])
        );
        let full = vec![b'x'; 65536];
        assert_eq!(write_all(&mut state, wr, &full), [Action::Return(65536)]);
        assert_eq!(write_all(&mut state, wr, b"y"), [Action::Return(-EAGAIN)]);
        // Room for 100: a write of more than PIPE_BUF puts as many.
        assert_eq!(read_all(&mut state, rd, 100), Ok(vec![b'x'; 100]));
        assert_eq!(
            write_all(&mut state, wr, &[b'y'; 5000]),
            [Action::Return(100)]
        );
        // Room for 10: a write of 20, at most PIPE_BUF, waits for room for
        // all.
        assert_eq!(read_all(&mut state, rd, 10), Ok(vec![b'x'; 10]));
        assert_eq!(
            write_all(&mut state, wr, &[b'z'; 20]),
            [Action::Return(-EAGAIN)]
        );
        assert_eq!(write_all(&mut state, wr, &[b'z'; 10]), [Action::Return(10)]);
    }

    #[test]
    fn a_pipe_keeps_its_bytes_in_order_around_its_buffer() {
        let mut state = state();
        let (rd, wr) = pipe(&mut state, 0);
        let first: Vec<u8> = (0..65536u32).map(|i| (i % 251) as u8).collect();
        assert_eq!(write_all(&mut state, wr, &first), [Action::Return(65536)]);
        assert_eq!(read_all(&mut state, rd, 65000), Ok(first[..65000].to_vec()));
        // These wrap around the end of the buffer.
        let second: Vec<u8> = (0..60000u32).map(|i| (i % 241) as u8).collect();
        assert_eq!(write_all(&mut state, wr, &second), [Action::Return(60000)]);
        let mut rest = first[65000..].to_vec();
        rest.extend(&second);
        let mut got = Vec::new();
        while let Ok(bytes) = read_all(&mut state, rd, 4000) {
            got.extend(bytes);
        }
        assert_eq!(got, rest);
    }

    #[test]
    fn at_most_16_pipes_are_open_at_once() {
        let mut state = state();
        let ends: Vec<(u64, u64)> = (0..16).map(|_| pipe(&mut state, 0)).collect();
        assert_eq!(
            syscall(&mut state, SYS_PIPE2, [0x3000, 0, 0, 0, 0, 0]),
            [Action::Return(-ENFILE)]
        );
        // A pipe whose ends are both closed is free again.
        syscall(&mut state, SYS_CLOSE, [ends[3].0, 0, 0, 0, 0, 0]);
        assert_eq!(
            syscall(&mut state, SYS_PIPE2, [0x3000, 0, 0, 0, 0, 0]),
            [Action::Return(-ENFILE)]
        );
        syscall(&mut state, SYS_CLOSE, [ends[3].1, 0, 0, 0, 0, 0]);
        assert_eq!(pipe(&mut state, 0), ends[3]);
    }

    #[test]
    fn a_reader_waits_for_the_writer_as_a_stored_wait() {
        let mut state = state();
        let (rd, wr) = pipe(&mut state, 0);
        let child = fork(&mut state);
        // The parent's read waits, and the child runs in its place.
        assert_eq!(
            syscall(&mut state, SYS_READ, [rd, 0x2000, 10, 0, 0, 0]),
            [Action::Switch {
                pid: child,
                save: true
            }]
        );
        assert_eq!(
            state.procs[0].wait.unwrap().on,
            procs::On::Pipe { ready: false }
        );
        // The child's write wakes it.
        assert_eq!(write_all(&mut state, wr, b"hi"), [Action::Return(2)]);
        assert_eq!(
            state.procs[0].wait.unwrap().on,
            procs::On::Pipe { ready: true }
        );
        // Once the child ends, the parent's read runs again, and takes
        // the bytes.
        assert_eq!(
            syscall(&mut state, SYS_EXIT_GROUP, [0, 0, 0, 0, 0, 0]),
            [
                Action::Switch {
                    pid: 1,
                    save: false
                },
                Action::Restart
            ]
        );
        assert_eq!(read_all(&mut state, rd, 10), Ok(b"hi".to_vec()));
    }

    #[test]
    fn a_reader_wakes_at_the_end_of_the_file_once_the_last_writer_closes() {
        let mut state = state();
        let (rd, wr) = pipe(&mut state, 0);
        let child = fork(&mut state);
        syscall(&mut state, SYS_CLOSE, [wr, 0, 0, 0, 0, 0]);
        assert_eq!(
            syscall(&mut state, SYS_READ, [rd, 0x2000, 10, 0, 0, 0]),
            [Action::Switch {
                pid: child,
                save: true
            }]
        );
        // A close that leaves both ends open wakes nothing.
        syscall(&mut state, SYS_CLOSE, [rd, 0, 0, 0, 0, 0]);
        assert_eq!(
            state.procs[0].wait.unwrap().on,
            procs::On::Pipe { ready: false }
        );
        // The child's exit closes the last write end.
        assert_eq!(
            syscall(&mut state, SYS_EXIT_GROUP, [0, 0, 0, 0, 0, 0]),
            [
                Action::Switch {
                    pid: 1,
                    save: false
                },
                Action::Restart
            ]
        );
        assert_eq!(read_all(&mut state, rd, 10), Err(vec![Action::Return(0)]));
    }

    #[test]
    fn a_writer_waits_for_room_and_wakes_once_the_reader_reads() {
        let mut state = state();
        let (rd, wr) = pipe(&mut state, 0);
        let child = fork(&mut state);
        assert_eq!(
            write_all(&mut state, wr, &[b'x'; 65536]),
            [Action::Return(65536)]
        );
        assert_eq!(
            syscall(&mut state, SYS_WRITE, [wr, 0x1000, 1, 0, 0, 0]),
            [Action::Switch {
                pid: child,
                save: true
            }]
        );
        assert_eq!(read_all(&mut state, rd, 1), Ok(vec![b'x']));
        assert_eq!(
            state.procs[0].wait.unwrap().on,
            procs::On::Pipe { ready: true }
        );
        // An event that moves nothing through a pipe wakes nothing.
        state.procs[0].wait = Some(WaitFor {
            on: procs::On::Pipe { ready: false },
            ..state.procs[0].wait.unwrap()
        });
        syscall(&mut state, SYS_GETPID, [0, 0, 0, 0, 0, 0]);
        assert_eq!(
            state.procs[0].wait.unwrap().on,
            procs::On::Pipe { ready: false }
        );
    }

    #[test]
    fn a_write_with_no_read_end_raises_sigpipe() {
        // Init ignores SIGPIPE's default action: EPIPE alone.
        let mut state = state();
        let (rd, wr) = pipe(&mut state, 0);
        syscall(&mut state, SYS_CLOSE, [rd, 0, 0, 0, 0, 0]);
        assert_eq!(write_all(&mut state, wr, b"a"), [Action::Return(-EPIPE)]);
        // Caught, it runs the handler after EPIPE.
        set_action(&mut state, SIGPIPE, 0x40_1000, 0, 0);
        assert_eq!(
            write_all(&mut state, wr, b"a"),
            [
                Action::Return(-EPIPE),
                Action::Deliver {
                    sig: SIGPIPE,
                    handler: 0x40_1000,
                    restorer: 0x40_5678,
                    mask: 0,
                    info: false
                }
            ]
        );
        // A child it ends, by default; its parent collects it.
        let mut state = super::tests::state();
        let (rd, wr) = pipe(&mut state, 0);
        syscall(&mut state, SYS_CLOSE, [rd, 0, 0, 0, 0, 0]);
        run_child(&mut state);
        assert_eq!(
            syscall(&mut state, SYS_WRITE, [wr, 0x1000, 1, 0, 0, 0]),
            collected(SIGPIPE as u16)
        );
    }

    #[test]
    fn sendfile_to_a_pipe_puts_the_file_in_it() {
        let mut state = state();
        let (rd, wr) = pipe(&mut state, 0);
        let fd = open(&mut state, b"/etc/passwd", file::O_RDONLY) as u64;
        let [Action::ReadFile { len: 30, .. }] =
            syscall(&mut state, SYS_SENDFILE, [wr, fd, 0, 100, 0, 0])[..]
        else {
            panic!()
        };
        assert_eq!(
            copied_in(&mut state, b"root:x:0:0:root:/root:/bin/sh\n"),
            [Action::Return(30)]
        );
        assert_eq!(
            read_all(&mut state, rd, 100),
            Ok(b"root:x:0:0:root:/root:/bin/sh\n".to_vec())
        );
        // From a pipe: EINVAL, or ESPIPE with an offset.
        assert_eq!(
            syscall(&mut state, SYS_SENDFILE, [1, rd, 0, 10, 0, 0]),
            [Action::Return(-EINVAL)]
        );
        assert_eq!(
            syscall(&mut state, SYS_SENDFILE, [1, rd, 0x3000, 10, 0, 0]),
            [Action::Return(-file::ESPIPE)]
        );
        // With no read end: EPIPE, even for nothing.
        syscall(&mut state, SYS_CLOSE, [rd, 0, 0, 0, 0, 0]);
        assert_eq!(
            syscall(&mut state, SYS_SENDFILE, [wr, fd, 0, 0, 0, 0]),
            [Action::Return(-EPIPE)]
        );
    }

    #[test]
    fn a_pipe_is_no_file_of_the_tree() {
        let mut state = state();
        let (rd, wr) = pipe(&mut state, 0);
        // Each end is open one way.
        assert_eq!(
            syscall(&mut state, SYS_READ, [wr, 0x2000, 1, 0, 0, 0]),
            [Action::Return(-EBADF)]
        );
        assert_eq!(
            syscall(&mut state, SYS_WRITE, [rd, 0x1000, 1, 0, 0, 0]),
            [Action::Return(-EBADF)]
        );
        assert_eq!(
            syscall(&mut state, SYS_LSEEK, [rd, 0, file::SEEK_SET, 0, 0, 0]),
            [Action::Return(-file::ESPIPE)]
        );
        assert_eq!(
            syscall(&mut state, SYS_GETDENTS64, [rd, 0x2000, 1000, 0, 0, 0]),
            [Action::Return(-ENOTDIR)]
        );
        assert_eq!(
            fstatat(&mut state, rd, b"etc", 0),
            [Action::Return(-ENOTDIR)]
        );
        assert_eq!(ioctl(&mut state, rd, TCGETS, 0x2000), -ENOTTY);
        // fstat, and newfstatat with AT_EMPTY_PATH, report a FIFO.
        let stat = &syscall(&mut state, SYS_FSTAT, [wr, 0x3000, 0, 0, 0, 0]);
        assert_eq!(mode(stat), 0o10600);
        step(
            &mut state,
            Event::Copied {
                len: STAT_SIZE as u64,
            },
        );
        assert_eq!(&fstatat(&mut state, rd, b"", AT_EMPTY_PATH), stat);
    }

    #[test]
    fn open_refuses_as_linux_does() {
        let mut state = state();
        assert_eq!(open(&mut state, b"/etc/nope", file::O_RDONLY), -ENOENT);
        assert_eq!(open(&mut state, b"", file::O_RDONLY), -ENOENT);
        assert_eq!(
            open(&mut state, b"/etc/passwd", file::O_WRONLY),
            -file::EROFS
        );
        assert_eq!(open(&mut state, b"/etc", file::O_RDWR), -file::EISDIR);
        assert_eq!(
            open(
                &mut state,
                b"/etc/passwd",
                file::O_RDONLY | file::O_DIRECTORY
            ),
            -fs::ENOTDIR
        );
        assert_eq!(
            open(&mut state, b"/etc/passwd", file::O_CREAT | file::O_EXCL),
            -file::EEXIST
        );
        assert_eq!(open(&mut state, b"/etc/new", file::O_CREAT), -file::EROFS);
        // A directory opens for reading, but reads give EISDIR.
        let dir = open(&mut state, b"/etc", file::O_RDONLY);
        assert_eq!(
            syscall(&mut state, SYS_READ, [dir as u64, 0x2000, 1, 0, 0, 0]),
            [Action::Return(-file::EISDIR)]
        );
        // The path: a fault before its end, or no end within PATH_MAX.
        syscall(&mut state, SYS_OPENAT, [AT_FDCWD, 0x1000, 0, 0, 0, 0]);
        assert_eq!(
            step(
                &mut state,
                Event::CopiedIn {
                    bytes: b"/etc".to_vec()
                }
            ),
            [Action::Return(-EFAULT)]
        );
        syscall(&mut state, SYS_OPENAT, [AT_FDCWD, 0x1000, 0, 0, 0, 0]);
        assert_eq!(
            step(
                &mut state,
                Event::CopiedIn {
                    bytes: vec![b'a'; PATH_MAX]
                }
            ),
            [Action::Return(-ENAMETOOLONG)]
        );
        assert_eq!(
            syscall(&mut state, SYS_OPENAT, [AT_FDCWD, USER_LIMIT, 0, 0, 0, 0]),
            [Action::Return(-EFAULT)]
        );
    }

    #[test]
    fn open_relative_to_a_directory_descriptor() {
        let mut state = state();
        let etc = open(&mut state, b"/etc", file::O_RDONLY | file::O_DIRECTORY) as u64;
        syscall(&mut state, SYS_OPENAT, [etc, 0x1000, 0, 0, 0, 0]);
        assert_eq!(
            step(
                &mut state,
                Event::CopiedIn {
                    bytes: b"passwd\0".to_vec()
                }
            ),
            [Action::Return(4)]
        );
        // A descriptor that is not a directory, or not open.
        syscall(&mut state, SYS_OPENAT, [4, 0x1000, 0, 0, 0, 0]);
        assert_eq!(
            step(
                &mut state,
                Event::CopiedIn {
                    bytes: b"x\0".to_vec()
                }
            ),
            [Action::Return(-fs::ENOTDIR)]
        );
        syscall(&mut state, SYS_OPENAT, [9, 0x1000, 0, 0, 0, 0]);
        assert_eq!(
            step(
                &mut state,
                Event::CopiedIn {
                    bytes: b"x\0".to_vec()
                }
            ),
            [Action::Return(-EBADF)]
        );
    }

    #[test]
    fn dup_dup3_and_fcntl_share_the_open_file() {
        let mut state = state();
        let fd = open(&mut state, b"/etc/passwd", file::O_RDONLY | file::O_CLOEXEC) as u64;
        assert_eq!(
            syscall(&mut state, SYS_FCNTL, [fd, file::F_GETFD, 0, 0, 0, 0]),
            [Action::Return(1)]
        );
        assert_eq!(
            syscall(&mut state, SYS_DUP, [fd, 0, 0, 0, 0, 0]),
            [Action::Return(4)]
        );
        assert_eq!(
            syscall(&mut state, SYS_FCNTL, [4, file::F_GETFD, 0, 0, 0, 0]),
            [Action::Return(0)]
        );
        assert_eq!(
            syscall(
                &mut state,
                SYS_FCNTL,
                [fd, file::F_DUPFD_CLOEXEC, 10, 0, 0, 0]
            ),
            [Action::Return(10)]
        );
        // dup3 onto the console's descriptor 1 replaces it; its offset is
        // the file's.
        assert_eq!(
            syscall(&mut state, SYS_DUP3, [fd, 1, 0, 0, 0, 0]),
            [Action::Return(1)]
        );
        syscall(&mut state, SYS_LSEEK, [fd, 7, file::SEEK_SET, 0, 0, 0]);
        assert_eq!(
            syscall(&mut state, SYS_LSEEK, [1, 0, file::SEEK_CUR, 0, 0, 0]),
            [Action::Return(7)]
        );
        assert_eq!(
            syscall(&mut state, SYS_DUP3, [fd, fd, 0, 0, 0, 0]),
            [Action::Return(-EINVAL)]
        );
        assert_eq!(
            syscall(&mut state, SYS_DUP3, [fd, 5, 1, 0, 0, 0]),
            [Action::Return(-EINVAL)]
        );
        assert_eq!(
            syscall(&mut state, SYS_DUP3, [fd, MAX_FDS as u64, 0, 0, 0, 0]),
            [Action::Return(-EBADF)]
        );
        // F_SETFL changes O_APPEND and O_NONBLOCK, and nothing else.
        syscall(
            &mut state,
            SYS_FCNTL,
            [
                fd,
                file::F_SETFL,
                file::O_NONBLOCK | file::O_WRONLY,
                0,
                0,
                0,
            ],
        );
        assert_eq!(
            syscall(&mut state, SYS_FCNTL, [fd, file::F_GETFL, 0, 0, 0, 0]),
            [Action::Return(
                (file::O_NONBLOCK | file::O_LARGEFILE) as i64
            )]
        );
    }

    /// Runs `newfstatat(dirfd, path, 0x3000, flags)`, and returns its
    /// actions after the path is copied in.
    fn fstatat(state: &mut KernelState, dirfd: u64, path: &[u8], flags: u64) -> Vec<Action> {
        syscall(state, SYS_NEWFSTATAT, [dirfd, 0x1000, 0x3000, flags, 0, 0]);
        let mut bytes = path.to_vec();
        bytes.push(0);
        step(state, Event::CopiedIn { bytes })
    }

    /// The mode in the `stat` record `actions` write.
    fn mode(actions: &[Action]) -> u32 {
        match actions {
            [
                Action::CopyToUser {
                    address: 0x3000,
                    bytes,
                },
            ] => u32::from_le_bytes(bytes[16..20].try_into().unwrap()),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn stat_reports_files_and_fails_as_linux_does() {
        let mut state = state();
        assert_eq!(
            mode(&fstatat(&mut state, AT_FDCWD, b"/etc/passwd", 0)),
            0o100644
        );
        assert_eq!(
            step(&mut state, Event::Copied { len: 128 }),
            [Action::Return(0)]
        );
        // fstat on the console; a short copy is EFAULT.
        let Action::CopyToUser { bytes, .. } =
            &syscall(&mut state, SYS_FSTAT, [1, 0x3000, 0, 0, 0, 0])[0]
        else {
            panic!()
        };
        assert_eq!(
            u32::from_le_bytes(bytes[16..20].try_into().unwrap()),
            0o20600
        );
        assert_eq!(
            step(&mut state, Event::Copied { len: 127 }),
            [Action::Return(-EFAULT)]
        );
        assert_eq!(
            syscall(&mut state, SYS_FSTAT, [7, 0x3000, 0, 0, 0, 0]),
            [Action::Return(-EBADF)]
        );
        // An empty path: ENOENT, unless AT_EMPTY_PATH, which names dirfd.
        assert_eq!(
            fstatat(&mut state, AT_FDCWD, b"", 0),
            [Action::Return(-ENOENT)]
        );
        assert_eq!(mode(&fstatat(&mut state, 2, b"", AT_EMPTY_PATH)), 0o20600);
        assert_eq!(
            mode(&fstatat(&mut state, AT_FDCWD, b"", AT_EMPTY_PATH)),
            0o40755
        );
        assert_eq!(
            fstatat(&mut state, AT_FDCWD, b"/etc", 0x4),
            [Action::Return(-EINVAL)]
        );
        assert_eq!(
            fstatat(&mut state, AT_FDCWD, b"/nope", 0),
            [Action::Return(-ENOENT)]
        );
        assert_eq!(fstatat(&mut state, 9, b"x", 0), [Action::Return(-EBADF)]);
        assert_eq!(fstatat(&mut state, 1, b"x", 0), [Action::Return(-ENOTDIR)]);
    }

    #[test]
    fn getdents_lists_a_directory_and_moves_its_offset() {
        let mut state = state();
        let etc = open(&mut state, b"/etc", file::O_RDONLY | file::O_DIRECTORY) as u64;
        // Room for `.` (24 bytes) and `..` (24), not `passwd` (32).
        let Action::CopyToUser { address, bytes } =
            &syscall(&mut state, SYS_GETDENTS64, [etc, 0x4000, 50, 0, 0, 0])[0]
        else {
            panic!()
        };
        assert_eq!((*address, bytes.len()), (0x4000, 48));
        assert_eq!(
            step(&mut state, Event::Copied { len: 48 }),
            [Action::Return(48)]
        );
        // Too small for the next record.
        assert_eq!(
            syscall(&mut state, SYS_GETDENTS64, [etc, 0x4000, 31, 0, 0, 0]),
            [Action::Return(-EINVAL)]
        );
        let Action::CopyToUser { bytes, .. } =
            &syscall(&mut state, SYS_GETDENTS64, [etc, 0x4000, 4096, 0, 0, 0])[0]
        else {
            panic!()
        };
        assert_eq!(&bytes[19..25], b"passwd");
        // A short copy is EFAULT, and leaves the offset.
        assert_eq!(
            step(&mut state, Event::Copied { len: 8 }),
            [Action::Return(-EFAULT)]
        );
        // `passwd` and `shell`, 32 bytes each.
        syscall(&mut state, SYS_GETDENTS64, [etc, 0x4000, 4096, 0, 0, 0]);
        assert_eq!(
            step(&mut state, Event::Copied { len: 64 }),
            [Action::Return(64)]
        );
        assert_eq!(
            syscall(&mut state, SYS_GETDENTS64, [etc, 0x4000, 4096, 0, 0, 0]),
            [Action::Return(0)]
        );
        assert_eq!(
            syscall(&mut state, SYS_GETDENTS64, [1, 0x4000, 4096, 0, 0, 0]),
            [Action::Return(-ENOTDIR)]
        );
        assert_eq!(
            syscall(&mut state, SYS_GETDENTS64, [9, 0x4000, 4096, 0, 0, 0]),
            [Action::Return(-EBADF)]
        );
    }

    /// Runs `number` with `args`, whose path is copied in as `path`, and
    /// returns its actions.
    fn with_path(state: &mut KernelState, number: u64, args: [u64; 6], path: &[u8]) -> Vec<Action> {
        assert!(matches!(
            syscall(state, number, args).as_slice(),
            [Action::CopyFromUser { .. }]
        ));
        let mut bytes = path.to_vec();
        bytes.push(0);
        step(state, Event::CopiedIn { bytes })
    }

    /// The bytes `actions` write to user memory.
    fn written(actions: &[Action]) -> Vec<u8> {
        match actions {
            [Action::CopyToUser { bytes, .. }] => bytes.clone(),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn chdir_moves_the_current_directory_and_getcwd_reports_it() {
        let mut state = state();
        assert_eq!(
            written(&syscall(&mut state, SYS_GETCWD, [0x5000, 4096, 0, 0, 0, 0])),
            b"/\0"
        );
        assert_eq!(
            step(&mut state, Event::Copied { len: 2 }),
            [Action::Return(2)]
        );
        assert_eq!(
            with_path(&mut state, SYS_CHDIR, [0x1000, 0, 0, 0, 0, 0], b"/etc"),
            [Action::Return(0)]
        );
        assert_eq!(
            written(&syscall(&mut state, SYS_GETCWD, [0x5000, 4096, 0, 0, 0, 0])),
            b"/etc\0"
        );
        assert_eq!(
            step(&mut state, Event::Copied { len: 1 }),
            [Action::Return(-EFAULT)]
        );
        assert_eq!(
            syscall(&mut state, SYS_GETCWD, [0x5000, 4, 0, 0, 0, 0]),
            [Action::Return(-ERANGE)]
        );
        // Relative paths now start at /etc.
        assert_eq!(open(&mut state, b"passwd", file::O_RDONLY), 3);
        assert_eq!(
            with_path(&mut state, SYS_CHDIR, [0x1000, 0, 0, 0, 0, 0], b"passwd"),
            [Action::Return(-ENOTDIR)]
        );
        assert_eq!(
            with_path(&mut state, SYS_CHDIR, [0x1000, 0, 0, 0, 0, 0], b""),
            [Action::Return(-ENOENT)]
        );
        assert_eq!(
            with_path(&mut state, SYS_CHDIR, [0x1000, 0, 0, 0, 0, 0], b".."),
            [Action::Return(0)]
        );
        assert_eq!(
            written(&syscall(&mut state, SYS_GETCWD, [0x5000, 4096, 0, 0, 0, 0])),
            b"/\0"
        );
    }

    #[test]
    fn readlinkat_returns_the_target_cut_to_the_buffer() {
        let mut state = state();
        let args = |size| [AT_FDCWD, 0x1000, 0x6000, size, 0, 0];
        assert_eq!(
            written(&with_path(
                &mut state,
                SYS_READLINKAT,
                args(100),
                b"/etc/shell"
            )),
            b"/bin/sh"
        );
        assert_eq!(
            step(&mut state, Event::Copied { len: 7 }),
            [Action::Return(7)]
        );
        assert_eq!(
            written(&with_path(
                &mut state,
                SYS_READLINKAT,
                args(4),
                b"/etc/shell"
            )),
            b"/bin"
        );
        assert_eq!(
            with_path(&mut state, SYS_READLINKAT, args(100), b"/etc/passwd"),
            [Action::Return(-EINVAL)]
        );
        assert_eq!(
            with_path(&mut state, SYS_READLINKAT, args(100), b""),
            [Action::Return(-ENOENT)]
        );
        assert_eq!(
            syscall(&mut state, SYS_READLINKAT, args(0)),
            [Action::Return(-EINVAL)]
        );
        assert_eq!(
            syscall(&mut state, SYS_READLINKAT, args(0xffff_ffff)),
            [Action::Return(-EINVAL)]
        );
    }

    #[test]
    fn faccessat_checks_with_the_real_ids() {
        let mut state = state();
        let args = |mode| [AT_FDCWD, 0x1000, mode, 0, 0, 0];
        assert_eq!(
            with_path(&mut state, SYS_FACCESSAT, args(0), b"/etc/passwd"),
            [Action::Return(0)]
        );
        assert_eq!(
            with_path(&mut state, SYS_FACCESSAT, args(4), b"/etc/passwd"),
            [Action::Return(0)]
        );
        // No execute bit, even for root; nothing to write, but the console.
        assert_eq!(
            with_path(&mut state, SYS_FACCESSAT, args(1), b"/etc/passwd"),
            [Action::Return(-EACCES)]
        );
        assert_eq!(
            with_path(&mut state, SYS_FACCESSAT, args(2), b"/etc/passwd"),
            [Action::Return(-EROFS)]
        );
        assert_eq!(
            with_path(&mut state, SYS_FACCESSAT, args(6), b"/dev/console"),
            [Action::Return(0)]
        );
        assert_eq!(
            with_path(&mut state, SYS_FACCESSAT, args(0), b"/nope"),
            [Action::Return(-ENOENT)]
        );
        assert_eq!(
            syscall(&mut state, SYS_FACCESSAT, args(8)),
            [Action::Return(-EINVAL)]
        );
        // The real IDs decide, not the effective ones. No syscall yet sets
        // them apart, so the test sets the state's fields. The console is
        // mode 0600, owned by root.
        state.uid = 0;
        state.euid = 1000;
        assert_eq!(
            with_path(&mut state, SYS_FACCESSAT, args(4), b"/dev/console"),
            [Action::Return(0)]
        );
        state.uid = 1000;
        state.euid = 0;
        assert_eq!(
            with_path(&mut state, SYS_FACCESSAT, args(4), b"/dev/console"),
            [Action::Return(-EACCES)]
        );
        // /secret is mode 0040, owned by group 0: only the group may read.
        state.gid = 0;
        state.egid = 1000;
        assert_eq!(
            with_path(&mut state, SYS_FACCESSAT, args(4), b"/secret"),
            [Action::Return(0)]
        );
        state.gid = 1000;
        state.egid = 0;
        assert_eq!(
            with_path(&mut state, SYS_FACCESSAT, args(4), b"/secret"),
            [Action::Return(-EACCES)]
        );
    }

    fn typed(state: &mut KernelState, bytes: &[u8]) -> Vec<Action> {
        step(
            state,
            Event::Input {
                bytes: bytes.to_vec(),
            },
        )
    }

    #[test]
    fn a_console_read_blocks_until_a_line_is_complete() {
        let mut state = state();
        assert_eq!(
            syscall(&mut state, SYS_READ, [0, 0x7000, 100, 0, 0, 0]),
            [Action::Block]
        );
        // Typed bytes are echoed; without a line, the process stays blocked.
        assert_eq!(
            typed(&mut state, b"ab"),
            [Action::Console(b"ab".to_vec()), Action::Block]
        );
        assert_eq!(
            typed(&mut state, b"c\r"),
            [
                Action::Console(b"c\r\n".to_vec()),
                Action::CopyToUser {
                    address: 0x7000,
                    bytes: b"abc\n".to_vec()
                }
            ]
        );
        assert_eq!(
            step(&mut state, Event::Copied { len: 4 }),
            [Action::Return(4)]
        );
    }

    #[test]
    fn typing_ahead_waits_for_the_next_read() {
        let mut state = state();
        // No read waits: the bytes are echoed, and kept.
        assert_eq!(
            typed(&mut state, b"hello\rx"),
            [Action::Console(b"hello\r\nx".to_vec())]
        );
        // A read takes at most one line, and at most the bytes asked.
        assert_eq!(
            syscall(&mut state, SYS_READ, [0, 0x7000, 3, 0, 0, 0]),
            [Action::CopyToUser {
                address: 0x7000,
                bytes: b"hel".to_vec()
            }]
        );
        // A copy cut short by a fault: the bytes that arrived count, and
        // the rest stay for the next read; none arriving is EFAULT, taking
        // none.
        assert_eq!(
            step(&mut state, Event::Copied { len: 1 }),
            [Action::Return(1)]
        );
        syscall(&mut state, SYS_READ, [0, 0x7000, 100, 0, 0, 0]);
        assert_eq!(
            step(&mut state, Event::Copied { len: 0 }),
            [Action::Return(-EFAULT)]
        );
        assert_eq!(
            syscall(&mut state, SYS_READ, [0, 0x7000, 100, 0, 0, 0]),
            [Action::CopyToUser {
                address: 0x7000,
                bytes: b"ello\n".to_vec()
            }]
        );
        step(&mut state, Event::Copied { len: 5 });
        // `x` is no line yet: the next read blocks.
        assert_eq!(
            syscall(&mut state, SYS_READ, [0, 0x7000, 100, 0, 0, 0]),
            [Action::Block]
        );
        // End of file: the line so far, then 0.
        assert_eq!(
            typed(&mut state, b"\x04"),
            [
                Action::Console(vec![]),
                Action::CopyToUser {
                    address: 0x7000,
                    bytes: b"x".to_vec()
                }
            ]
        );
        step(&mut state, Event::Copied { len: 1 });
        typed(&mut state, b"\x04");
        assert_eq!(
            syscall(&mut state, SYS_READ, [0, 0x7000, 100, 0, 0, 0]),
            [Action::Return(0)]
        );
        // A read of no byte returns at once.
        assert_eq!(
            syscall(&mut state, SYS_READ, [0, 0x7000, 0, 0, 0, 0]),
            [Action::Return(0)]
        );
    }

    #[test]
    fn a_nonblocking_console_read_returns_eagain_without_a_line() {
        let mut state = state();
        syscall(
            &mut state,
            SYS_FCNTL,
            [0, file::F_SETFL, file::O_NONBLOCK, 0, 0, 0],
        );
        assert_eq!(
            syscall(&mut state, SYS_READ, [0, 0x7000, 100, 0, 0, 0]),
            [Action::Return(-EAGAIN)]
        );
        assert_eq!(
            syscall(&mut state, SYS_READ, [0, 0x7000, 0, 0, 0, 0]),
            [Action::Return(0)]
        );
        typed(&mut state, b"ok\r");
        assert_eq!(
            syscall(&mut state, SYS_READ, [0, 0x7000, 100, 0, 0, 0]),
            [Action::CopyToUser {
                address: 0x7000,
                bytes: b"ok\n".to_vec()
            }]
        );
    }

    #[test]
    fn uname_reports_linux_and_the_process_ids_are_the_first_process() {
        let mut state = state();
        assert_eq!(syscall(&mut state, SYS_GETPID, [0; 6]), [Action::Return(1)]);
        assert_eq!(syscall(&mut state, SYS_GETTID, [0; 6]), [Action::Return(1)]);
        assert_eq!(
            syscall(&mut state, SYS_GETPPID, [0; 6]),
            [Action::Return(0)]
        );
        let Action::CopyToUser { address, bytes } =
            &syscall(&mut state, SYS_UNAME, [0x8000, 0, 0, 0, 0, 0])[0]
        else {
            panic!()
        };
        assert_eq!((*address, bytes.len()), (0x8000, 390));
        let field = |k: usize| {
            let f = &bytes[65 * k..65 * (k + 1)];
            &f[..f.iter().position(|&b| b == 0).unwrap()]
        };
        assert_eq!(field(0), b"Linux");
        assert_eq!(field(4), b"aarch64");
        assert_eq!(
            step(&mut state, Event::Copied { len: 390 }),
            [Action::Return(0)]
        );
        assert_eq!(
            syscall(&mut state, SYS_UNAME, [USER_LIMIT - 1, 0, 0, 0, 0, 0]),
            [Action::Return(-EFAULT)]
        );
    }

    #[test]
    fn clock_gettime_and_gettimeofday_report_the_clocks() {
        let mut state = state();
        assert_eq!(
            syscall(&mut state, SYS_CLOCK_GETTIME, [1, 0x9000, 0, 0, 0, 0]),
            [Action::ReadClock]
        );
        let time = Event::Time {
            monotonic: 3 * NSEC_PER_SEC + 250,
            realtime: 1_800_000_000 * NSEC_PER_SEC + 7_000,
        };
        let Action::CopyToUser { address, bytes } = &step(&mut state, time.clone())[0] else {
            panic!()
        };
        assert_eq!(*address, 0x9000);
        assert_eq!(bytes[..8], 3u64.to_le_bytes());
        assert_eq!(bytes[8..], 250u64.to_le_bytes());
        assert_eq!(
            step(&mut state, Event::Copied { len: 16 }),
            [Action::Return(0)]
        );
        // CLOCK_REALTIME, and gettimeofday in microseconds with a timezone.
        syscall(&mut state, SYS_CLOCK_GETTIME, [0, 0x9000, 0, 0, 0, 0]);
        let Action::CopyToUser { bytes, .. } = &step(&mut state, time.clone())[0] else {
            panic!()
        };
        assert_eq!(bytes[..8], 1_800_000_000u64.to_le_bytes());
        step(&mut state, Event::Copied { len: 16 });
        syscall(&mut state, SYS_GETTIMEOFDAY, [0x9000, 0xa000, 0, 0, 0, 0]);
        let Action::CopyToUser { bytes, .. } = &step(&mut state, time)[0] else {
            panic!()
        };
        assert_eq!(bytes[8..], 7u64.to_le_bytes());
        assert_eq!(
            step(&mut state, Event::Copied { len: 16 }),
            [Action::CopyToUser {
                address: 0xa000,
                bytes: vec![0; 8]
            }]
        );
        assert_eq!(
            step(&mut state, Event::Copied { len: 8 }),
            [Action::Return(0)]
        );
        assert_eq!(
            syscall(&mut state, SYS_CLOCK_GETTIME, [10, 0x9000, 0, 0, 0, 0]),
            [Action::Return(-EINVAL)]
        );
    }

    /// A `struct timespec` of `sec` seconds and `nsec` nanoseconds.
    fn timespec(sec: u64, nsec: u64) -> Vec<u8> {
        let mut bytes = sec.to_le_bytes().to_vec();
        bytes.extend(nsec.to_le_bytes());
        bytes
    }

    #[test]
    fn nanosleep_sleeps_until_its_deadline() {
        let mut state = state();
        syscall(&mut state, SYS_NANOSLEEP, [0x9000, 0, 0, 0, 0, 0]);
        assert_eq!(
            step(
                &mut state,
                Event::CopiedIn {
                    bytes: timespec(1, 500)
                }
            ),
            [Action::ReadClock]
        );
        let at = |monotonic| Event::Time {
            monotonic,
            realtime: 0,
        };
        assert_eq!(
            step(&mut state, at(100)),
            [Action::SleepUntil(NSEC_PER_SEC + 600)]
        );
        // Typed bytes are echoed, and the sleep goes on; an early wake too.
        assert_eq!(
            step(
                &mut state,
                Event::Input {
                    bytes: b"x".to_vec()
                }
            ),
            [
                Action::Console(b"x".to_vec()),
                Action::SleepUntil(NSEC_PER_SEC + 600)
            ]
        );
        assert_eq!(
            step(&mut state, at(500)),
            [Action::SleepUntil(NSEC_PER_SEC + 600)]
        );
        assert_eq!(
            step(&mut state, at(NSEC_PER_SEC + 600)),
            [Action::Return(0)]
        );
        // An invalid request, and an absolute time already past.
        syscall(&mut state, SYS_NANOSLEEP, [0x9000, 0, 0, 0, 0, 0]);
        assert_eq!(
            step(
                &mut state,
                Event::CopiedIn {
                    bytes: timespec(0, NSEC_PER_SEC)
                }
            ),
            [Action::Return(-EINVAL)]
        );
        syscall(
            &mut state,
            SYS_CLOCK_NANOSLEEP,
            [1, TIMER_ABSTIME, 0x9000, 0, 0, 0],
        );
        step(
            &mut state,
            Event::CopiedIn {
                bytes: timespec(2, 0),
            },
        );
        assert_eq!(step(&mut state, at(3 * NSEC_PER_SEC)), [Action::Return(0)]);
        assert_eq!(
            syscall(&mut state, SYS_CLOCK_NANOSLEEP, [3, 0, 0x9000, 0, 0, 0]),
            [Action::Return(-EINVAL)]
        );
        // CLOCK_TAI, with Linux's offset 0 from the time since 1970.
        syscall(&mut state, SYS_CLOCK_NANOSLEEP, [11, 0, 0x9000, 0, 0, 0]);
        assert_eq!(
            step(
                &mut state,
                Event::CopiedIn {
                    bytes: timespec(0, 5)
                }
            ),
            [Action::ReadClock]
        );
        assert_eq!(step(&mut state, at(10)), [Action::SleepUntil(15)]);
    }

    /// Forks the running process with `fork`'s flags; returns the child's
    /// ID.
    fn fork(state: &mut KernelState) -> u32 {
        let actions = syscall(state, SYS_CLONE, [SIGCHLD, 0, 0, 0, 0, 0]);
        match actions.as_slice() {
            [Action::Fork { pid, sp: 0, .. }, Action::Return(r)] => {
                assert_eq!(*r, *pid as i64);
                *pid
            },
            other => panic!("fork: {other:?}"),
        }
    }

    const WAIT_ANY: u64 = 0xffff_ffff;

    #[test]
    fn fork_copies_every_page_and_shares_the_descriptors() {
        let mut state = state_with(FrameAllocator::new(0x80000, 64));
        syscall(&mut state, SYS_BRK, [0x56_4000, 0, 0, 0, 0, 0]);
        let actions = syscall(&mut state, SYS_CLONE, [SIGCHLD, 0x7000, 0, 0, 0, 0]);
        let [
            Action::Fork {
                pid: 2,
                sp: 0x7000,
                copies,
            },
            Action::Return(2),
        ] = actions.as_slice()
        else {
            panic!("{actions:?}");
        };
        // The heap's two pages, each to a frame of the child's own.
        assert_eq!(copies.len(), 2);
        for vpn in [0x562, 0x563] {
            let frame = state.tables().lookup(vpn).unwrap().frame;
            assert!(
                copies
                    .iter()
                    .any(|&(from, to)| from == frame && to != frame)
            );
        }
        // The parent runs on; the child waits, its child.
        assert_eq!(syscall(&mut state, SYS_GETPID, [0; 6]), [Action::Return(1)]);
        assert_eq!(state.procs.len(), 1);
        assert_eq!((state.procs[0].pid, state.procs[0].ppid), (2, 1));
    }

    #[test]
    fn clone_refuses_threads_and_takes_vfork() {
        let mut state = state();
        for flags in [0x100 | SIGCHLD, SIGCHLD | 0x1_0000, 0] {
            assert_eq!(
                syscall(&mut state, SYS_CLONE, [flags, 0, 0, 0, 0, 0]),
                [Action::Return(-EINVAL)],
                "flags {flags:#x}"
            );
        }
        let actions = syscall(&mut state, SYS_CLONE, [0x4100 | SIGCHLD, 0, 0, 0, 0, 0]);
        assert!(matches!(actions[0], Action::Fork { pid: 2, .. }));
    }

    #[test]
    fn clone_runs_out_of_processes_then_frames() {
        let mut full = state_with(FrameAllocator::new(0x80000, 200));
        for _ in 0..crate::core::procs::MAX_PROCS - 1 {
            fork(&mut full);
        }
        assert_eq!(
            syscall(&mut full, SYS_CLONE, [SIGCHLD, 0, 0, 0, 0, 0]),
            [Action::Return(-EAGAIN)]
        );
        // Each copy takes a frame for its tables; 32 frames run out first.
        let mut state = state();
        let mut forks = 0;
        loop {
            match syscall(&mut state, SYS_CLONE, [SIGCHLD, 0, 0, 0, 0, 0]).as_slice() {
                [Action::Return(r)] => {
                    assert_eq!(*r, -ENOMEM);
                    break;
                },
                _ => forks += 1,
            }
        }
        assert_eq!(forks, 31);
        assert_eq!(state.procs.len(), 31);
    }

    #[test]
    fn wait4_blocks_until_the_child_exits_then_reports_its_status() {
        let mut state = state();
        assert_eq!(
            syscall(&mut state, SYS_WAIT4, [WAIT_ANY, 0, 0, 0, 0, 0]),
            [Action::Return(-ECHILD)]
        );
        let child = fork(&mut state);
        assert_eq!(
            syscall(&mut state, SYS_WAIT4, [WAIT_ANY, 0, WNOHANG, 0, 0, 0]),
            [Action::Return(0)]
        );
        assert_eq!(
            syscall(&mut state, SYS_WAIT4, [WAIT_ANY, 0, 0x10, 0, 0, 0]),
            [Action::Return(-EINVAL)]
        );
        // The parent blocks, and the child runs.
        assert_eq!(
            syscall(&mut state, SYS_WAIT4, [child as u64, 0x7f00, 0, 0, 0, 0]),
            [Action::Switch {
                pid: child,
                save: true
            }]
        );
        assert_eq!(
            syscall(&mut state, SYS_GETPID, [0; 6]),
            [Action::Return(child as i64)]
        );
        assert_eq!(
            syscall(&mut state, SYS_GETPPID, [0; 6]),
            [Action::Return(1)]
        );
        // The child exits with 3: the parent runs, and collects it.
        assert_eq!(
            syscall(&mut state, SYS_EXIT_GROUP, [0x103, 0, 0, 0, 0, 0]),
            [
                Action::Switch {
                    pid: 1,
                    save: false
                },
                Action::CopyToUser {
                    address: 0x7f00,
                    bytes: vec![0, 3, 0, 0]
                }
            ]
        );
        assert_eq!(
            step(&mut state, Event::Copied { len: 4 }),
            [Action::Return(child as i64)]
        );
        // The child is gone.
        assert_eq!(
            syscall(&mut state, SYS_WAIT4, [WAIT_ANY, 0, 0, 0, 0, 0]),
            [Action::Return(-ECHILD)]
        );
        assert!(state.zombies.is_empty() && state.procs.is_empty());
    }

    #[test]
    fn an_orphan_goes_to_init() {
        let mut state = state();
        let child = fork(&mut state);
        syscall(&mut state, SYS_WAIT4, [WAIT_ANY, 0, 0, 0, 0, 0]);
        // The child forks a grandchild, then exits: init runs, and collects
        // the child, with no address for its status.
        let grandchild = fork(&mut state);
        assert_eq!(
            syscall(&mut state, SYS_EXIT, [7, 0, 0, 0, 0, 0]),
            [
                Action::Switch {
                    pid: 1,
                    save: false
                },
                Action::Return(child as i64)
            ]
        );
        assert_eq!(state.procs.len(), 1);
        assert_eq!((state.procs[0].pid, state.procs[0].ppid), (grandchild, 1));
    }

    #[test]
    fn wait4_collects_a_zombie_at_once_and_writes_the_resource_usage() {
        let mut state = state();
        let first = fork(&mut state);
        let second = fork(&mut state);
        // Init waits for the second child; the first runs, and exits with 4,
        // which wakes no one: the second runs.
        assert_eq!(
            syscall(&mut state, SYS_WAIT4, [second as u64, 0, 0, 0, 0, 0]),
            [Action::Switch {
                pid: first,
                save: true
            }]
        );
        assert_eq!(
            syscall(&mut state, SYS_EXIT, [4, 0, 0, 0, 0, 0]),
            [Action::Switch {
                pid: second,
                save: false
            }]
        );
        assert_eq!(
            syscall(&mut state, SYS_EXIT, [5, 0, 0, 0, 0, 0]),
            [
                Action::Switch {
                    pid: 1,
                    save: false
                },
                Action::Return(second as i64)
            ]
        );
        // The first child is a zombie: init collects it at once, writing its
        // status, then zeros for the resource usage, which faults.
        assert_eq!(
            syscall(&mut state, SYS_WAIT4, [WAIT_ANY, 0x7f00, 0, 0x7e00, 0, 0]),
            [Action::CopyToUser {
                address: 0x7f00,
                bytes: vec![0, 4, 0, 0]
            }]
        );
        assert_eq!(
            step(&mut state, Event::Copied { len: 4 }),
            [Action::CopyToUser {
                address: 0x7e00,
                bytes: vec![0; RUSAGE_SIZE as usize]
            }]
        );
        assert_eq!(
            step(&mut state, Event::Copied { len: 100 }),
            [Action::Return(-EFAULT)]
        );
        assert!(state.zombies.is_empty());
    }

    /// A static aarch64 executable of 512 bytes: its one segment, readable
    /// and executable, holds the whole file at 0x40_0000, its headers
    /// included; it starts at 0x40_0080.
    fn elf() -> Vec<u8> {
        let mut f = vec![0u8; 0x200];
        f[0..4].copy_from_slice(b"\x7fELF");
        f[4] = 2;
        f[5] = 1;
        f[6] = 1;
        f[16..18].copy_from_slice(&2u16.to_le_bytes());
        f[18..20].copy_from_slice(&183u16.to_le_bytes());
        f[24..32].copy_from_slice(&0x40_0080u64.to_le_bytes());
        f[32..40].copy_from_slice(&64u64.to_le_bytes());
        f[52..54].copy_from_slice(&64u16.to_le_bytes());
        f[54..56].copy_from_slice(&56u16.to_le_bytes());
        f[56..58].copy_from_slice(&1u16.to_le_bytes());
        let h = &mut f[64..120];
        h[0..4].copy_from_slice(&1u32.to_le_bytes());
        h[4..8].copy_from_slice(&5u32.to_le_bytes());
        h[16..24].copy_from_slice(&0x40_0000u64.to_le_bytes());
        h[24..32].copy_from_slice(&0x40_0000u64.to_le_bytes());
        h[32..40].copy_from_slice(&0x200u64.to_le_bytes());
        h[40..48].copy_from_slice(&0x200u64.to_le_bytes());
        h[48..56].copy_from_slice(&0x1000u64.to_le_bytes());
        f
    }

    /// A process with room for 200 frames, and a file tree with the
    /// program, a file that is executable but not ELF, and one that is not
    /// executable; and the archive.
    fn exec_state() -> (KernelState, Vec<u8>) {
        let program = elf();
        let archive = crate::core::cpio::tests::archive(&[
            ("bin", 0o040755, b""),
            ("bin/prog", 0o100755, &program),
            ("bin/script", 0o100755, &[b'#'; 100]),
            ("dev", 0o040755, b""),
            ("dev/console", 0o020600, b""),
            ("dev/null", 0o020666, b""),
            ("etc", 0o040755, b""),
            ("etc/passwd", 0o100644, b"root:x:0:0:root:/root:/bin/sh\n"),
        ]);
        let fs = Fs::from_archive(&archive).unwrap();
        let mut frames = FrameAllocator::new(0x80000, 200);
        let memory = Memory::new(&mut frames, 0x56_2000).unwrap();
        (KernelState::new(frames, memory, fs, archive.len()), archive)
    }

    /// Starts `execve` of `path`, with its lists at `argv` and `envp`.
    fn execve(state: &mut KernelState, path: &[u8], argv: u64, envp: u64) -> Vec<Action> {
        assert_eq!(
            syscall(state, SYS_EXECVE, [0x1000, argv, envp, 0, 0, 0]),
            [Action::CopyFromUser {
                address: 0x1000,
                len: PATH_MAX as u64,
                to: Sink::Kernel
            }]
        );
        let mut bytes = path.to_vec();
        bytes.push(0);
        step(state, Event::CopiedIn { bytes })
    }

    fn copied_in(state: &mut KernelState, bytes: &[u8]) -> Vec<Action> {
        step(
            state,
            Event::CopiedIn {
                bytes: bytes.to_vec(),
            },
        )
    }

    #[test]
    fn execve_refuses_paths_as_linux_does() {
        let (mut state, _) = exec_state();
        assert_eq!(
            syscall(&mut state, SYS_EXECVE, [USER_LIMIT, 0, 0, 0, 0, 0]),
            [Action::Return(-EFAULT)]
        );
        for (path, error) in [
            (&b""[..], ENOENT),
            (b"/bin/nope", ENOENT),
            (b"/etc/passwd", fs::EACCES),
            (b"/etc/passwd/x", ENOTDIR),
        ] {
            assert_eq!(
                execve(&mut state, path, 0, 0),
                [Action::Return(-error)],
                "{path:?}"
            );
        }
        // No zero byte: a fault before one.
        syscall(&mut state, SYS_EXECVE, [0x1000, 0, 0, 0, 0, 0]);
        assert_eq!(copied_in(&mut state, b"/bin"), [Action::Return(-EFAULT)]);
    }

    #[test]
    fn execve_loads_the_program_and_its_stack() {
        let (mut state, archive) = exec_state();
        let program = elf();
        let at = archive
            .windows(program.len())
            .position(|w| w == program.as_slice())
            .unwrap();
        // Descriptor 1, close-on-exec, closes; 0 and 2 stay.
        syscall(
            &mut state,
            SYS_FCNTL,
            [1, file::F_SETFD, file::FD_CLOEXEC, 0, 0, 0],
        );
        // argv at 0x2000: one argument, at 0x3000; no environment.
        assert_eq!(
            execve(&mut state, b"/bin/prog", 0x2000, 0),
            [Action::CopyFromUser {
                address: 0x2000,
                len: 8,
                to: Sink::Kernel
            }]
        );
        assert_eq!(
            copied_in(&mut state, &0x3000u64.to_le_bytes()),
            [Action::CopyFromUser {
                address: 0x3000,
                len: PAGE,
                to: Sink::Kernel
            }]
        );
        assert_eq!(
            copied_in(&mut state, b"prog\0"),
            [Action::CopyFromUser {
                address: 0x2008,
                len: 8,
                to: Sink::Kernel
            }]
        );
        assert_eq!(
            copied_in(&mut state, &0u64.to_le_bytes()),
            [Action::ReadFile { at, len: 64 }]
        );
        assert_eq!(
            copied_in(&mut state, &program[..64]),
            [Action::ReadFile {
                at: at + 64,
                len: 56
            }]
        );
        let actions = copied_in(&mut state, &program[64..120]);
        // The code page, from the file; the stack's pages, zeroed; then the
        // stack's contents; then the program's start.
        let Some(Action::Exec { entry, sp }) = actions.last() else {
            panic!("{actions:?}");
        };
        assert_eq!(*entry, 0x40_0080);
        assert!(*sp % 16 == 0 && *sp < crate::core::process::STACK_TOP);
        let code = state.tables().lookup(0x400).unwrap().frame;
        assert!(actions.contains(&Action::LoadPage {
            frame: code,
            offset: 0,
            from: at,
            len: 0x200
        }));
        let stack = state.tables().lookup(*sp / PAGE).unwrap().frame;
        assert!(actions.iter().any(
            |a| matches!(a, Action::WriteFrame { frame, offset, bytes, code: false } if *frame == stack
                && *offset == *sp % PAGE && bytes[..8] == 1u64.to_le_bytes())
        ));
        // AT_EXECFN's string is the path, not the first argument.
        assert!(
            actions
                .iter()
                .any(|a| matches!(a, Action::WriteFrame { bytes, .. }
            if bytes.windows(10).any(|w| w == b"/bin/prog\0")))
        );
        assert!(state.files.get(1).is_none());
        assert!(state.files.get(0).is_some() && state.files.get(2).is_some());
        assert_eq!(state.pending, Pending::Nothing);
    }

    #[test]
    fn execve_refuses_a_file_that_is_not_elf_and_long_arguments() {
        let (mut state, _) = exec_state();
        assert_eq!(
            execve(&mut state, b"/bin/script", 0, 0)[0],
            Action::ReadFile {
                at: match state.pending {
                    Pending::ExecHeader => {
                        let n = state.fs.get(state.exec.ino);
                        n.data_at
                    },
                    _ => panic!(),
                },
                len: 64
            }
        );
        assert_eq!(
            copied_in(&mut state, &[b'#'; 64]),
            [Action::Return(-ENOEXEC)]
        );
        // An argument of MAX_ARG_STRLEN bytes or more is too long.
        execve(&mut state, b"/bin/prog", 0x2000, 0);
        copied_in(&mut state, &0x3000u64.to_le_bytes());
        let page = [b'a'; PAGE as usize];
        for _ in 0..MAX_ARG_STRLEN / PAGE as usize - 1 {
            assert!(matches!(
                copied_in(&mut state, &page)[..],
                [Action::CopyFromUser { .. }]
            ));
        }
        assert_eq!(copied_in(&mut state, &page), [Action::Return(-E2BIG)]);
        // A fault inside an argument.
        execve(&mut state, b"/bin/prog", 0x2000, 0);
        copied_in(&mut state, &0x3000u64.to_le_bytes());
        assert_eq!(copied_in(&mut state, b"ab"), [Action::Return(-EFAULT)]);
        assert_eq!(state.pending, Pending::Nothing);
    }

    #[test]
    fn boot_refuses_a_bad_archive() {
        let frames = FrameAllocator::new(0x80000, 32);
        assert!(matches!(
            KernelState::boot(frames, b"not an archive"),
            Err(BootError::Archive(_))
        ));
    }

    #[test]
    fn start_init_refuses_what_execve_refuses() {
        let (mut state, _) = exec_state();
        let args = vec![b"/bin/nope".to_vec()];
        assert_eq!(
            state.start_init(b"/bin/nope", &args, &[]),
            [Action::Return(-ENOENT)]
        );
        let many = vec![b"x".to_vec(); crate::core::stack::MAX_STRINGS + 1];
        assert_eq!(
            state.start_init(b"/bin/prog", &many, &[]),
            [Action::Return(-E2BIG)]
        );
        // The file's header first, as for execve.
        let actions = state.start_init(b"/bin/prog", &args, &[]);
        assert!(matches!(actions[..], [Action::ReadFile { len: 64, .. }]));
        assert_eq!(state.pending, Pending::ExecHeader);
        // Not twice at once.
        assert_eq!(
            state.start_init(b"/bin/prog", &args, &[]),
            [Action::Return(-EBUSY)]
        );
    }

    #[test]
    fn start_builtin_loads_a_page_of_code_and_one_of_stack() {
        let mut state = state();
        assert_eq!(
            state.start_builtin(&[0u8; PAGE as usize + 1]),
            [Action::Return(-E2BIG)]
        );
        let actions = state.start_builtin(&[1, 2, 3, 4]);
        let code = state.tables().lookup(0x400).unwrap().frame;
        let stack = state.tables().lookup(0x7_ffff).unwrap().frame;
        assert_eq!(
            actions,
            [
                Action::ZeroFrame(code),
                Action::WriteFrame {
                    frame: code,
                    offset: 0,
                    bytes: vec![1, 2, 3, 4],
                    code: true
                },
                Action::ZeroFrame(stack),
                Action::Exec {
                    entry: 0x40_0000,
                    sp: 0x8000_0000
                }
            ]
        );
    }

    /// The bytes of an action: handler, flags, restorer, mask.
    fn action_bytes(handler: u64, flags: u64, restorer: u64, mask: u64) -> Vec<u8> {
        [handler, flags, restorer, mask]
            .iter()
            .flat_map(|v| v.to_le_bytes())
            .collect()
    }

    #[test]
    fn rt_sigaction_records_actions_as_linux_does() {
        let mut state = state();
        assert_eq!(
            syscall(&mut state, SYS_RT_SIGACTION, [2, 0x1000, 0, 4, 0, 0]),
            [Action::Return(-EINVAL)]
        );
        assert_eq!(
            syscall(&mut state, SYS_RT_SIGACTION, [2, USER_LIMIT, 0, 8, 0, 0]),
            [Action::Return(-EFAULT)]
        );
        // SIGINT gets a handler; its mask loses SIGKILL and SIGSTOP.
        assert_eq!(
            syscall(&mut state, SYS_RT_SIGACTION, [2, 0x1000, 0x2000, 8, 0, 0]),
            [Action::CopyFromUser {
                address: 0x1000,
                len: 32,
                to: Sink::Kernel
            }]
        );
        let new = action_bytes(0x40_1234, 0x0400_0000, 0x40_5678, u64::MAX);
        assert_eq!(
            copied_in(&mut state, &new),
            [Action::CopyToUser {
                address: 0x2000,
                bytes: action_bytes(0, 0, 0, 0)
            }]
        );
        assert_eq!(
            step(&mut state, Event::Copied { len: 32 }),
            [Action::Return(0)]
        );
        assert_eq!(
            syscall(&mut state, SYS_RT_SIGACTION, [2, 0, 0x2000, 8, 0, 0]),
            [Action::CopyToUser {
                address: 0x2000,
                bytes: action_bytes(0x40_1234, 0x0400_0000, 0x40_5678, !UNBLOCKABLE)
            }]
        );
        step(&mut state, Event::Copied { len: 32 });
        // SIGKILL's action cannot change, but can be read; there is no
        // signal 65; a short copy is a fault.
        syscall(&mut state, SYS_RT_SIGACTION, [9, 0x1000, 0, 8, 0, 0]);
        assert_eq!(copied_in(&mut state, &new), [Action::Return(-EINVAL)]);
        assert_eq!(
            syscall(&mut state, SYS_RT_SIGACTION, [9, 0, 0, 8, 0, 0]),
            [Action::Return(0)]
        );
        assert_eq!(
            syscall(&mut state, SYS_RT_SIGACTION, [65, 0, 0, 8, 0, 0]),
            [Action::Return(-EINVAL)]
        );
        syscall(&mut state, SYS_RT_SIGACTION, [2, 0x1000, 0, 8, 0, 0]);
        assert_eq!(copied_in(&mut state, &new[..31]), [Action::Return(-EFAULT)]);
        assert_eq!(state.sigactions[1].handler, 0x40_1234);
        // The old action's write faults: EFAULT, but the new action stays, as
        // Linux keeps it.
        syscall(&mut state, SYS_RT_SIGACTION, [2, 0x1000, 0x2000, 8, 0, 0]);
        let newer = action_bytes(0x40_9999, 0, 0, 0);
        copied_in(&mut state, &newer);
        assert_eq!(
            step(&mut state, Event::Copied { len: 10 }),
            [Action::Return(-EFAULT)]
        );
        assert_eq!(
            syscall(&mut state, SYS_RT_SIGACTION, [2, 0, 0x2000, 8, 0, 0]),
            [Action::CopyToUser {
                address: 0x2000,
                bytes: newer
            }]
        );
    }

    /// Sets the action of signal `sig` to `handler`.
    fn set_handler(state: &mut KernelState, sig: u64, handler: u64) {
        syscall(state, SYS_RT_SIGACTION, [sig, 0x1000, 0, 8, 0, 0]);
        let bytes = action_bytes(handler, 0x0400_0000, 0x40_5678, 0xff);
        assert_eq!(copied_in(state, &bytes), [Action::Return(0)]);
    }

    #[test]
    fn fork_copies_the_actions_and_execve_resets_them() {
        let (mut state, archive) = exec_state();
        set_handler(&mut state, 2, 0x40_1234);
        set_handler(&mut state, 13, SIG_IGN);
        fork(&mut state);
        assert_eq!(state.procs[0].sigactions, state.sigactions);
        // execve: the handled signal gets the default; the ignored one stays
        // ignored; flags, restorer, and mask are cleared.
        let program = elf();
        let at = archive
            .windows(program.len())
            .position(|w| w == program.as_slice())
            .unwrap();
        execve(&mut state, b"/bin/prog", 0, 0);
        copied_in(&mut state, &program[..64]);
        let actions = copied_in(&mut state, &program[64..120]);
        assert!(matches!(actions.last(), Some(Action::Exec { .. })), "{at}");
        assert!(state.job.execed && !state.procs[0].job.execed);
        assert_eq!(state.sigactions[1], SIG_DFL);
        assert_eq!(
            state.sigactions[12],
            SigAction {
                handler: SIG_IGN,
                flags: 0,
                restorer: 0,
                mask: 0
            }
        );
    }

    #[test]
    fn mprotect_changes_mapped_pages_and_opens_reserved_ones() {
        let mut state = state_with(FrameAllocator::new(0x80000, 64));
        let flags = |state: &KernelState, vpn: u64| state.tables().lookup(vpn).map(|m| m.flags);
        // The heap's page at 0x56_2000.
        syscall(&mut state, SYS_BRK, [0x56_3000, 0, 0, 0, 0, 0]);
        let frame = state.tables().lookup(0x562).unwrap().frame;
        for (args, r) in [
            ([0x56_2001, PAGE, PROT_READ], -EINVAL),
            ([0x56_2000, PAGE, 0x10], -EINVAL),
            ([0x56_2000, 0, PROT_READ], 0),
            ([0x56_2000, USER_LIMIT, PROT_READ], -ENOMEM),
            // The page after the heap is neither mapped nor reserved.
            ([0x56_2000, 2 * PAGE, PROT_READ], -ENOMEM),
        ] {
            assert_eq!(
                syscall(
                    &mut state,
                    SYS_MPROTECT,
                    [args[0], args[1], args[2], 0, 0, 0]
                ),
                [Action::Return(r)],
                "{args:?}"
            );
        }
        assert!(flags(&state, 0x562).unwrap().writable);
        // Read-only, then no access, keeping the frame.
        assert_eq!(
            syscall(&mut state, SYS_MPROTECT, [0x56_2000, 1, PROT_READ, 0, 0, 0]),
            [Action::SyncTables, Action::Return(0)]
        );
        assert!(!flags(&state, 0x562).unwrap().writable);
        syscall(&mut state, SYS_MPROTECT, [0x56_2000, PAGE, 0, 0, 0, 0]);
        assert_eq!(
            state.tables().lookup(0x562),
            Some(Mapping {
                frame,
                flags: crate::core::memory::NOACCESS
            })
        );
        // Two pages reserved without access: opening them maps two zeroed
        // frames.
        let actions = syscall(
            &mut state,
            SYS_MMAP,
            [0, 2 * PAGE, 0, MAP_PRIVATE | MAP_ANONYMOUS, u64::MAX, 0],
        );
        let Some(&Action::Return(address)) = actions.last() else {
            panic!("{actions:?}");
        };
        let first = address as u64 / PAGE;
        let actions = syscall(
            &mut state,
            SYS_MPROTECT,
            [address as u64, 2 * PAGE, PROT_READ | PROT_WRITE, 0, 0, 0],
        );
        for vpn in [first, first + 1] {
            let m = state.tables().lookup(vpn).unwrap();
            assert!(m.flags.writable && m.flags.user);
            assert!(actions.contains(&Action::ZeroFrame(m.frame)));
        }
        assert_eq!(actions[2..], [Action::SyncTables, Action::Return(0)]);
        // Made executable, the first page's bytes become visible to
        // instruction fetch.
        let frame = state.tables().lookup(first).unwrap().frame;
        assert_eq!(
            syscall(
                &mut state,
                SYS_MPROTECT,
                [address as u64, PAGE, PROT_READ | PROT_EXEC, 0, 0, 0],
            ),
            [
                Action::SyncInstructions(frame),
                Action::SyncTables,
                Action::Return(0)
            ]
        );
    }

    #[test]
    fn mprotect_takes_a_range_half_mapped_and_half_reserved() {
        let mut state = state_with(FrameAllocator::new(0x80000, 64));
        let actions = syscall(
            &mut state,
            SYS_MMAP,
            [0, 2 * PAGE, 0, MAP_PRIVATE | MAP_ANONYMOUS, u64::MAX, 0],
        );
        let Some(&Action::Return(address)) = actions.last() else {
            panic!("{actions:?}");
        };
        let first = address as u64 / PAGE;
        syscall(
            &mut state,
            SYS_MPROTECT,
            [address as u64, PAGE, PROT_READ, 0, 0, 0],
        );
        let mapped = state.tables().lookup(first).unwrap().frame;
        let actions = syscall(
            &mut state,
            SYS_MPROTECT,
            [address as u64, 2 * PAGE, PROT_READ | PROT_WRITE, 0, 0, 0],
        );
        // The mapped page keeps its frame; the reserved one gets a new one.
        assert_eq!(state.tables().lookup(first).unwrap().frame, mapped);
        let new = state.tables().lookup(first + 1).unwrap().frame;
        assert_eq!(
            actions,
            [
                Action::ZeroFrame(new),
                Action::SyncTables,
                Action::Return(0)
            ]
        );
    }

    /// Two ticks: a time slice.
    fn slice(state: &mut KernelState) -> Vec<Action> {
        assert_eq!(step(state, Event::Tick { monotonic: 0 }), []);
        step(state, Event::Tick { monotonic: 0 })
    }

    /// A child of init that waits on `on`, with no child to collect.
    fn waiting_child(state: &mut KernelState, on: procs::On) -> u32 {
        let child = fork(state);
        state.procs[0].wait = Some(WaitFor {
            want: procs::Want::Nothing,
            status: 0,
            rusage: 0,
            restart: false,
            saved: None,
            on,
            woke: false,
        });
        child
    }

    #[test]
    fn a_stored_wait_resumes_as_its_kind_says() {
        let switch = |pid| Action::Switch { pid, save: true };
        // A sleep whose end passed returns 0.
        let mut state = state();
        let child = waiting_child(
            &mut state,
            procs::On::Sleep {
                deadline: 5,
                expired: true,
            },
        );
        assert_eq!(slice(&mut state), [switch(child), Action::Return(0)]);
        // A read of the console that input woke runs again.
        let mut state = super::tests::state();
        let on = procs::On::Console {
            buf: 0x2000,
            count: 16,
            ready: true,
        };
        let child = waiting_child(&mut state, on);
        assert_eq!(slice(&mut state), [switch(child), Action::Restart]);
        // Not woken, it does not run.
        let mut state = super::tests::state();
        let on = procs::On::Console {
            buf: 0x2000,
            count: 16,
            ready: false,
        };
        waiting_child(&mut state, on);
        assert_eq!(slice(&mut state), []);
        // A caught signal without SA_RESTART interrupts it with EINTR; with
        // SA_RESTART, it runs again.
        for (flags, then) in [(0, Action::Return(-EINTR)), (SA_RESTART, Action::Restart)] {
            let mut state = super::tests::state();
            let child = waiting_child(&mut state, on);
            state.procs[0].sigactions[(SIGUSR1 - 1) as usize] = SigAction {
                handler: 0x40_1000,
                flags,
                restorer: 0x40_5678,
                mask: 0,
            };
            state.procs[0].signals = 1 << (SIGUSR1 - 1);
            let actions = slice(&mut state);
            assert_eq!(actions[..2], [switch(child), then]);
            assert!(matches!(actions[2], Action::Deliver { sig: SIGUSR1, .. }));
        }
        // A sleep a caught signal interrupts returns EINTR.
        let mut state = super::tests::state();
        let child = waiting_child(
            &mut state,
            procs::On::Sleep {
                deadline: 5,
                expired: false,
            },
        );
        state.procs[0].sigactions[(SIGUSR1 - 1) as usize].handler = 0x40_1000;
        state.procs[0].signals = 1 << (SIGUSR1 - 1);
        assert_eq!(
            slice(&mut state)[..2],
            [switch(child), Action::Return(-EINTR)]
        );
        // A ppoll asks for its entries again; past its end, it is done,
        // returning 0, its entry's events 0.
        let mut state = super::tests::state();
        let on = procs::On::Poll {
            fds: 0x3000,
            nfds: 1,
            end: Some(5),
            ready: false,
            expired: true,
        };
        let child = waiting_child(&mut state, on);
        assert_eq!(
            slice(&mut state),
            [
                switch(child),
                Action::CopyFromUser {
                    address: 0x3000,
                    len: 8,
                    to: Sink::Kernel
                }
            ]
        );
        assert_eq!(
            copied_in(&mut state, &[0, 0, 0, 0, 1, 0, 0, 0]),
            [Action::CopyToUser {
                address: 0x3006,
                bytes: vec![0, 0]
            }]
        );
        assert_eq!(
            step(&mut state, Event::Copied { len: 2 }),
            [Action::Return(0)]
        );
        // Woken by input with no line yet, it would wait on, until its end:
        // init, which may run, runs, the ppoll waiting as before.
        let mut state = super::tests::state();
        let on = procs::On::Poll {
            fds: 0x3000,
            nfds: 1,
            end: Some(5),
            ready: true,
            expired: false,
        };
        let child = waiting_child(&mut state, on);
        slice(&mut state);
        assert_eq!(
            copied_in(&mut state, &[0, 0, 0, 0, 1, 0, 0, 0]),
            [switch(1)]
        );
        let stored = state.procs.iter().find(|p| p.pid == child).unwrap();
        assert_eq!(
            stored.wait.unwrap().on,
            procs::On::Poll {
                fds: 0x3000,
                nfds: 1,
                end: Some(5),
                ready: false,
                expired: false
            }
        );
    }

    #[test]
    fn input_and_the_time_wake_stored_waits() {
        let switch = |pid| Action::Switch { pid, save: true };
        let tick = |monotonic| Event::Tick { monotonic };
        // A line typed, not part of one, wakes a read of the console, and a
        // ppoll with entries, not one without.
        let mut state = state();
        let on = procs::On::Console {
            buf: 0x2000,
            count: 16,
            ready: false,
        };
        let child = waiting_child(&mut state, on);
        let poll = |nfds| procs::On::Poll {
            fds: 0x3000,
            nfds,
            end: None,
            ready: false,
            expired: false,
        };
        let poller = fork(&mut state);
        state.procs[1].wait = Some(WaitFor {
            on: poll(1),
            ..state.procs[0].wait.unwrap()
        });
        let idle = fork(&mut state);
        state.procs[2].wait = Some(WaitFor {
            on: poll(0),
            ..state.procs[0].wait.unwrap()
        });
        type_in(&mut state, b"hi");
        assert_eq!(state.procs[0].wait.unwrap().on, on);
        type_in(&mut state, b"\r");
        let woke =
            |state: &KernelState, k: usize| procs::woken_of(state.procs[k].wait.unwrap().on, false);
        assert!(woke(&state, 0) && woke(&state, 1) && !woke(&state, 2));
        assert_eq!(state.procs[2].pid, idle);
        assert_eq!(state.procs[1].pid, poller);
        assert_eq!(slice(&mut state), [switch(child), Action::Restart]);
        // Ticks, with the time, expire a sleep once its end passes.
        let mut state = super::tests::state();
        let child = waiting_child(
            &mut state,
            procs::On::Sleep {
                deadline: 100,
                expired: false,
            },
        );
        assert_eq!(step(&mut state, tick(99)), []);
        assert_eq!(step(&mut state, tick(99)), []);
        assert_eq!(step(&mut state, tick(100)), []);
        assert_eq!(
            step(&mut state, tick(101)),
            [switch(child), Action::Return(0)]
        );
    }

    #[test]
    fn with_no_process_to_run_one_that_waits_on_the_time_waits_in_the_hal() {
        // Init waits for its child, which sleeps: the child runs, to sleep
        // on in the HAL, rather than the kernel halting.
        let mut state = state();
        let child = waiting_child(
            &mut state,
            procs::On::Sleep {
                deadline: 100,
                expired: false,
            },
        );
        assert_eq!(
            syscall(&mut state, SYS_WAIT4, [child as u64, 0, 0, 0, 0, 0]),
            [
                Action::Switch {
                    pid: child,
                    save: true
                },
                Action::SleepUntil(100)
            ]
        );
        assert_eq!(state.pending, Pending::Sleeping { deadline: 100 });
        // Once its sleep ends, it returns 0, and runs on.
        let now = Event::Time {
            monotonic: 100,
            realtime: 0,
        };
        assert_eq!(step(&mut state, now), [Action::Return(0)]);
    }

    #[test]
    fn a_waiting_process_gives_way_to_one_that_may_run() {
        let switch = |pid| Action::Switch { pid, save: true };
        let read = [0, 0x2000, 16, 0, 0, 0];
        // Init reads the console with no line typed, while its child may
        // run: the child runs; a line wakes init, which reads again.
        let mut state = state();
        let child = fork(&mut state);
        assert_eq!(syscall(&mut state, SYS_READ, read), [switch(child)]);
        let stored = state.procs.iter().find(|p| p.pid == 1).unwrap();
        assert_eq!(
            stored.wait.unwrap().on,
            procs::On::Console {
                buf: 0x2000,
                count: 16,
                ready: false
            }
        );
        assert_eq!(
            type_in(&mut state, b"x\r"),
            [Action::Console(b"x\r\n".to_vec())]
        );
        assert_eq!(slice(&mut state), [switch(1), Action::Restart]);
        // A tick while a process waits alone in the HAL: it waits on.
        let mut state = super::tests::state();
        assert_eq!(syscall(&mut state, SYS_READ, read), [Action::Block]);
        assert_eq!(
            step(&mut state, Event::Tick { monotonic: 7 }),
            [Action::Block]
        );
        // Its child sleeps until 100: the tick that sees that time wakes it,
        // and the reader gives way to it.
        let mut state = super::tests::state();
        let child = waiting_child(
            &mut state,
            procs::On::Sleep {
                deadline: 100,
                expired: false,
            },
        );
        assert_eq!(syscall(&mut state, SYS_READ, read), [Action::Block]);
        assert_eq!(
            step(&mut state, Event::Tick { monotonic: 99 }),
            [Action::Block]
        );
        assert_eq!(
            step(&mut state, Event::Tick { monotonic: 100 }),
            [switch(child), Action::Return(0)]
        );
    }

    #[test]
    fn a_handler_runs_before_its_process_sees_the_call_it_interrupted() {
        let switch = |pid| Action::Switch { pid, save: true };
        let usr1 = |state: &mut KernelState| {
            state.procs[0].sigactions[(SIGUSR1 - 1) as usize] = SigAction {
                handler: 0x40_1000,
                flags: 0,
                restorer: 0x40_5678,
                mask: 0,
            };
        };
        // Init signals its sleeping child, then reads the console with no
        // line: it gives way to the child, whose handler runs before it
        // sees its sleep return EINTR.
        let mut state = state();
        let child = waiting_child(
            &mut state,
            procs::On::Sleep {
                deadline: 100,
                expired: false,
            },
        );
        usr1(&mut state);
        syscall(&mut state, SYS_KILL, [child as u64, SIGUSR1, 0, 0, 0, 0]);
        let actions = syscall(&mut state, SYS_READ, [0, 0x2000, 16, 0, 0, 0]);
        assert_eq!(actions[..2], [switch(child), Action::Return(-EINTR)]);
        assert!(
            matches!(actions[2], Action::Deliver { sig: SIGUSR1, .. }),
            "{actions:?}"
        );
        // A ppoll, and a read of the console, woken by a line another reader
        // took, return EINTR for a caught signal, rather than wait on.
        let mut state = super::tests::state();
        let on = procs::On::Poll {
            fds: 0x3000,
            nfds: 1,
            end: None,
            ready: true,
            expired: false,
        };
        let child = waiting_child(&mut state, on);
        usr1(&mut state);
        state.procs[0].signals = 1 << (SIGUSR1 - 1);
        assert_eq!(slice(&mut state)[0], switch(child));
        let actions = copied_in(&mut state, &[0, 0, 0, 0, 1, 0, 0, 0]);
        assert_eq!(actions[0], Action::Return(-EINTR));
        assert!(
            matches!(actions[1], Action::Deliver { sig: SIGUSR1, .. }),
            "{actions:?}"
        );
        let mut state = super::tests::state();
        let on = procs::On::Console {
            buf: 0x2000,
            count: 16,
            ready: true,
        };
        let child = waiting_child(&mut state, on);
        usr1(&mut state);
        state.procs[0].signals = 1 << (SIGUSR1 - 1);
        assert_eq!(
            slice(&mut state)[..2],
            [switch(child), Action::Return(-EINTR)]
        );
    }

    #[test]
    fn an_exit_hangs_up_the_groups_it_leaves_orphaned_with_a_stopped_member() {
        // A child of init forks a grandchild into a group of its own, in its
        // session, then exits: the grandchild's group is orphaned.
        let run = |stop: bool| {
            let mut state = state();
            let child = run_child(&mut state);
            let grandchild = fork(&mut state);
            syscall(&mut state, SYS_SETPGID, [grandchild as u64, 0, 0, 0, 0, 0]);
            if stop {
                syscall(
                    &mut state,
                    SYS_KILL,
                    [grandchild as u64, SIGSTOP, 0, 0, 0, 0],
                );
            }
            let actions = syscall(&mut state, SYS_EXIT, [0; 6]);
            (state, child, grandchild, actions)
        };
        // Stopped, it gets SIGHUP, then SIGCONT, which gives it SIGHUP: it
        // ends, before init collects its parent.
        let (state, _, grandchild, actions) = run(true);
        assert_eq!(actions[0], Action::Reap(grandchild));
        assert_eq!(actions[1..], collected(0));
        assert!(
            state
                .zombies
                .iter()
                .any(|z| z.pid == grandchild && z.status == SIGHUP as u16)
        );
        // Not stopped, it is left alone.
        let (state, _, grandchild, actions) = run(false);
        assert_eq!(actions, collected(0));
        assert!(state.procs.iter().any(|p| p.pid == grandchild));
    }

    #[test]
    fn a_session_leader_s_exit_hangs_up_the_console_s_foreground_group() {
        // A child of init leads a session, with the console, and forks a
        // grandchild, in its group, the foreground one; then it exits.
        let mut state = state();
        let child = run_child(&mut state);
        assert_eq!(
            syscall(&mut state, SYS_SETSID, [0; 6]),
            [Action::Return(child as i64)]
        );
        state.ctty = Some(Ctty {
            sid: child,
            pgrp: child,
        });
        let grandchild = fork(&mut state);
        let actions = syscall(&mut state, SYS_EXIT, [0; 6]);
        // The grandchild gets SIGHUP, and ends; the console has no session.
        assert_eq!(actions[0], Action::Reap(grandchild));
        assert_eq!(actions[1..], collected(0));
        assert_eq!(state.ctty, None);
    }

    #[test]
    fn a_stop_signal_stops_its_process_once_unblocked() {
        let tstp = 1u64 << (SIGTSTP - 1);
        let unblock = |state: &mut KernelState| {
            syscall(state, SYS_RT_SIGPROCMASK, [SIG_UNBLOCK, 0x1000, 0, 8, 0, 0]);
            copied_in(state, &tstp.to_le_bytes())
        };
        // A job blocks SIGTSTP, which arrives: it stays pending; unblocked,
        // it stops the job once its call returns, and its parent, whose
        // wait runs again after its SIGCHLD handler, runs.
        let mut state = state();
        let (parent, job) = run_job(&mut state, true);
        state.blocked = tstp;
        state.signals = tstp;
        let mut stops = vec![Action::Return(0)];
        stops.extend(parent_told());
        stops[1] = Action::Switch {
            pid: parent,
            save: true,
        };
        assert_eq!(unblock(&mut state), stops);
        let stopped = state.procs.iter().find(|p| p.pid == job).unwrap();
        assert_eq!(
            (stopped.stopped.unwrap().sig, stopped.signals),
            (SIGTSTP, 0)
        );
        // rt_sigsuspend's mask unblocking it stops the job too, its call
        // run again once it continues, the mask it replaced restored.
        let mut state = super::tests::state();
        let (parent, job) = run_job(&mut state, true);
        state.blocked = tstp;
        state.signals = tstp;
        let mut stops = vec![Action::Restart];
        stops.extend(parent_told());
        stops[1] = Action::Switch {
            pid: parent,
            save: true,
        };
        assert_eq!(sigsuspend(&mut state, 0), stops);
        let stopped = state.procs.iter().find(|p| p.pid == job).unwrap();
        assert_eq!(
            (stopped.stopped.unwrap().sig, stopped.blocked),
            (SIGTSTP, tstp)
        );
        // In an orphaned group, as a child of init, it is discarded.
        let mut state = super::tests::state();
        run_child(&mut state);
        state.blocked = tstp;
        state.signals = tstp;
        assert_eq!(unblock(&mut state), [Action::Return(0)]);
        assert_eq!(state.signals, 0);
    }

    #[test]
    fn a_child_that_stops_wakes_its_parent_s_wait4() {
        // Init waits for its child with WUNTRACED, catching no SIGCHLD; the
        // child stops itself: init's wait4 runs again, and reports it.
        let mut state = state();
        let child = fork(&mut state);
        let wait = [child as u64, 0x7f00, WUNTRACED, 0, 0, 0];
        assert_eq!(
            syscall(&mut state, SYS_WAIT4, wait),
            [Action::Switch {
                pid: child,
                save: true
            }]
        );
        assert_eq!(
            syscall(&mut state, SYS_KILL, [child as u64, SIGSTOP, 0, 0, 0, 0]),
            [
                Action::Return(0),
                Action::Switch { pid: 1, save: true },
                Action::Restart
            ]
        );
        assert_eq!(
            syscall(&mut state, SYS_WAIT4, wait),
            [Action::CopyToUser {
                address: 0x7f00,
                bytes: vec![0x7f, SIGSTOP as u8, 0, 0]
            }]
        );
    }

    #[test]
    fn wait4_with_wcontinued_reports_a_continued_child_once() {
        let mut state = state();
        let child = fork(&mut state);
        let c = child as u64;
        let kill = |state: &mut KernelState, sig| {
            syscall(state, SYS_KILL, [c, sig, 0, 0, 0, 0]);
        };
        let wait = |state: &mut KernelState, options| {
            syscall(state, SYS_WAIT4, [c, 0x7f00, options | WNOHANG, 0, 0, 0])
        };
        kill(&mut state, SIGSTOP);
        kill(&mut state, SIGCONT);
        // Without WCONTINUED, it is not reported.
        assert_eq!(wait(&mut state, 0), [Action::Return(0)]);
        // With it, its status is 0xffff, then its ID; once only.
        assert_eq!(
            wait(&mut state, WCONTINUED),
            [Action::CopyToUser {
                address: 0x7f00,
                bytes: vec![0xff, 0xff, 0, 0]
            }]
        );
        assert_eq!(
            step(&mut state, Event::Copied { len: 4 }),
            [Action::Return(child as i64)]
        );
        assert_eq!(wait(&mut state, WCONTINUED), [Action::Return(0)]);
        // Continued, then stopped again, it is not reported as continued.
        kill(&mut state, SIGSTOP);
        kill(&mut state, SIGCONT);
        kill(&mut state, SIGSTOP);
        assert_eq!(wait(&mut state, WCONTINUED), [Action::Return(0)]);
    }

    #[test]
    fn a_tick_waits_for_the_slice_and_another_process() {
        let mut state = state();
        // Alone, the process runs on, its slice restarting.
        assert_eq!(slice(&mut state), []);
        assert_eq!(state.ticks, 0);
        // A tick while a syscall waits on the HAL changes nothing.
        syscall(&mut state, SYS_RT_SIGACTION, [2, 0x1000, 0, 8, 0, 0]);
        assert_eq!(step(&mut state, Event::Tick { monotonic: 0 }), []);
        assert_eq!(state.ticks, 0);
        assert!(matches!(state.pending, Pending::SigactionNew { .. }));
    }

    #[test]
    fn processes_take_turns_round_robin() {
        let mut state = state_with(FrameAllocator::new(0x80000, 64));
        let first = fork(&mut state);
        let second = fork(&mut state);
        for next in [first, second, 1, first] {
            assert_eq!(
                slice(&mut state),
                [Action::Switch {
                    pid: next,
                    save: true
                }]
            );
            assert_eq!(state.pid, next);
            // The process that ran waits at the end, ready to run.
            assert!(state.procs.last().unwrap().wait.is_none());
        }
    }

    #[test]
    fn a_tick_skips_a_process_blocked_in_wait4() {
        let mut state = state_with(FrameAllocator::new(0x80000, 64));
        let first = fork(&mut state);
        let second = fork(&mut state);
        // Init waits for the second child; the first runs.
        syscall(&mut state, SYS_WAIT4, [second as u64, 0, 0, 0, 0, 0]);
        assert_eq!(state.pid, first);
        assert_eq!(
            slice(&mut state),
            [Action::Switch {
                pid: second,
                save: true
            }]
        );
        // Init still waits: the first child runs again.
        assert_eq!(
            slice(&mut state),
            [Action::Switch {
                pid: first,
                save: true
            }]
        );
    }

    #[test]
    fn dev_null_opens_to_read_and_gives_end_of_file() {
        let (mut state, _) = exec_state();
        let open = |state: &mut KernelState, flags: u64| {
            syscall(state, SYS_OPENAT, [AT_FDCWD, 0x1000, flags, 0, 0, 0]);
            copied_in(state, b"/dev/null\0")
        };
        assert_eq!(open(&mut state, file::O_RDONLY), [Action::Return(3)]);
        assert_eq!(
            syscall(&mut state, SYS_READ, [3, 0x2000, 10, 0, 0, 0]),
            [Action::Return(0)]
        );
        // Writes reach only the console, for now.
        assert_eq!(
            open(&mut state, file::O_WRONLY),
            [Action::Return(-file::ENXIO)]
        );
    }

    #[test]
    fn a_tick_resumes_a_parent_whose_wait4_completes() {
        let mut state = state_with(FrameAllocator::new(0x80000, 64));
        let first = fork(&mut state);
        let second = fork(&mut state);
        // Init waits for the first child, which runs and exits; the second
        // child, before init in the queue, runs next.
        syscall(&mut state, SYS_WAIT4, [first as u64, 0, 0, 0, 0, 0]);
        assert_eq!(
            syscall(&mut state, SYS_EXIT, [7, 0, 0, 0, 0, 0]),
            [Action::Switch {
                pid: second,
                save: false
            }]
        );
        // A tick resumes init, whose wait4 returns the child's ID.
        assert_eq!(
            slice(&mut state),
            [
                Action::Switch { pid: 1, save: true },
                Action::Return(first as i64)
            ]
        );
    }

    #[test]
    fn a_non_canonical_read_with_vmin_0_does_not_wait() {
        let mut state = state();
        let mut t = state.tty.get_termios();
        t.lflag &= !tty::ICANON;
        t.cc[tty::VMIN] = 0;
        state.tty.set_termios(t);
        assert_eq!(
            syscall(&mut state, SYS_READ, [0, 0x1000, 10, 0, 0, 0]),
            [Action::Return(0)]
        );
        // With VMIN 1, it waits for a byte.
        t.cc[tty::VMIN] = 1;
        state.tty.set_termios(t);
        assert_eq!(
            syscall(&mut state, SYS_READ, [0, 0x1000, 10, 0, 0, 0]),
            [Action::Block]
        );
        assert_eq!(
            step(
                &mut state,
                Event::Input {
                    bytes: b"q".to_vec()
                }
            ),
            [
                Action::Console(b"q".to_vec()),
                Action::CopyToUser {
                    address: 0x1000,
                    bytes: b"q".to_vec()
                }
            ]
        );
    }

    /// A `struct pollfd` array of `entries`, each a descriptor, the events it
    /// asks for, and its returned events.
    fn pollfds(entries: &[(i32, u16, u16)]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for (fd, events, revents) in entries {
            bytes.extend(fd.to_le_bytes());
            bytes.extend(events.to_le_bytes());
            bytes.extend(revents.to_le_bytes());
        }
        bytes
    }

    /// The write back of entry `k`'s returned events `r`, of entries at
    /// 0x2000: its last two bytes.
    fn revents_out(k: u64, r: u16) -> Action {
        Action::CopyToUser {
            address: 0x2000 + 8 * k + 6,
            bytes: r.to_le_bytes().to_vec(),
        }
    }

    #[test]
    fn ppoll_reports_each_entrys_events() {
        let mut state = state();
        assert_eq!(open(&mut state, b"/etc/passwd", 0), 3);
        assert_eq!(
            syscall(&mut state, SYS_PPOLL, [0x2000, 5, 0, 0, 0, 0]),
            [Action::CopyFromUser {
                address: 0x2000,
                len: 40,
                to: Sink::Kernel
            }]
        );
        // The console has room to write but nothing to read; a file has
        // both; a closed descriptor is invalid, whatever it asks for; a
        // negative one is skipped. Returned events left in user memory are
        // overwritten.
        let asked = pollfds(&[
            (0, POLLIN | POLLOUT, 0),
            (3, POLLIN, 0),
            (7, 0, 0),
            (-1, POLLIN, 0x7777),
            (1, POLLIN, 0x7777),
        ]);
        // Only each entry's returned events are written back, in turn.
        assert_eq!(
            step(&mut state, Event::CopiedIn { bytes: asked }),
            [revents_out(0, POLLOUT)]
        );
        for (k, r) in [(1, POLLIN), (2, POLLNVAL), (3, 0), (4, 0)] {
            assert_eq!(
                step(&mut state, Event::Copied { len: 2 }),
                [revents_out(k, r)]
            );
        }
        assert_eq!(
            step(&mut state, Event::Copied { len: 2 }),
            [Action::Return(3)]
        );
        // Returned events that cannot be written back give EFAULT, at the
        // entry that faults.
        syscall(&mut state, SYS_PPOLL, [0x2000, 2, 0, 0, 0, 0]);
        step(
            &mut state,
            Event::CopiedIn {
                bytes: pollfds(&[(3, POLLIN, 0), (3, POLLIN, 0)]),
            },
        );
        assert_eq!(
            step(&mut state, Event::Copied { len: 2 }),
            [revents_out(1, POLLIN)]
        );
        assert_eq!(
            step(&mut state, Event::Copied { len: 1 }),
            [Action::Return(-EFAULT)]
        );
        // With no entry, the address is checked only at the end, after the
        // wait: Linux checks it before writing back nothing.
        syscall(&mut state, SYS_PPOLL, [USER_LIMIT + 1, 0, 0x3000, 0, 0, 0]);
        assert_eq!(
            step(
                &mut state,
                Event::CopiedIn {
                    bytes: timespec(0, 0)
                }
            ),
            [Action::Return(-EFAULT)]
        );
        syscall(&mut state, SYS_PPOLL, [USER_LIMIT, 0, 0x3000, 0, 0, 0]);
        assert_eq!(
            step(
                &mut state,
                Event::CopiedIn {
                    bytes: timespec(0, 0)
                }
            ),
            [Action::Return(0)]
        );
    }

    /// The events a `ppoll` with no timeout returns for `entries`, each a
    /// descriptor and the events it asks for, if it returns at once.
    fn poll_now(state: &mut KernelState, entries: &[(i32, u16)]) -> Vec<u16> {
        let n = entries.len() as u64;
        syscall(state, SYS_PPOLL, [0x2000, n, 0, 0, 0, 0]);
        let asked: Vec<(i32, u16, u16)> = entries.iter().map(|&(fd, e)| (fd, e, 0)).collect();
        let mut actions = copied_in(state, &pollfds(&asked));
        let mut out = Vec::new();
        for k in 0..n {
            let [Action::CopyToUser { address, ref bytes }] = actions[..] else {
                panic!("{actions:?}")
            };
            assert_eq!(address, 0x2000 + 8 * k + 6);
            out.push(u16::from_le_bytes([bytes[0], bytes[1]]));
            actions = step(state, Event::Copied { len: 2 });
        }
        let ready = out.iter().filter(|&&r| r != 0).count() as i64;
        assert_eq!(actions, [Action::Return(ready)]);
        out
    }

    #[test]
    fn ppoll_reports_a_pipes_ends_as_linuxs_pipe_poll() {
        let mut state = state();
        let (rd, wr) = pipe(&mut state, 0);
        let (rd, wr) = (rd as i32, wr as i32);
        let all = POLLIN | POLLOUT;
        // Empty: the write end has room, the read end no input.
        assert_eq!(poll_now(&mut state, &[(rd, all), (wr, all)]), [0, POLLOUT]);
        write_all(&mut state, wr as u64, b"x");
        assert_eq!(poll_now(&mut state, &[(rd, all)]), [POLLIN]);
        // Room for less than PIPE_BUF bytes is no room.
        write_all(&mut state, wr as u64, &[b'y'; 65536 - 4096]);
        assert_eq!(poll_now(&mut state, &[(rd, all), (wr, all)]), [POLLIN, 0]);
        // With no write end, POLLHUP, asked for or not.
        syscall(&mut state, SYS_CLOSE, [wr as u64, 0, 0, 0, 0, 0]);
        assert_eq!(poll_now(&mut state, &[(rd, 0)]), [POLLHUP]);
        // With no read end, POLLERR.
        let (rd, wr) = pipe(&mut state, 0);
        syscall(&mut state, SYS_CLOSE, [rd, 0, 0, 0, 0, 0]);
        assert_eq!(
            poll_now(&mut state, &[(wr as i32, POLLOUT)]),
            [POLLOUT | POLLERR]
        );
    }

    #[test]
    fn ppoll_on_a_pipe_wakes_once_bytes_go_in() {
        let mut state = state();
        let (rd, wr) = pipe(&mut state, 0);
        let child = fork(&mut state);
        syscall(&mut state, SYS_PPOLL, [0x2000, 1, 0, 0, 0, 0]);
        assert_eq!(
            copied_in(&mut state, &pollfds(&[(rd as i32, POLLIN, 0)])),
            [Action::Switch {
                pid: child,
                save: true
            }]
        );
        write_all(&mut state, wr, b"x");
        assert!(matches!(
            state.procs[0].wait.unwrap().on,
            procs::On::Poll { ready: true, .. }
        ));
        // Once the child ends, the parent's ppoll reads its entries again,
        // and looks at them.
        let actions = syscall(&mut state, SYS_EXIT_GROUP, [0, 0, 0, 0, 0, 0]);
        assert_eq!(
            actions.last(),
            Some(&Action::CopyFromUser {
                address: 0x2000,
                len: 8,
                to: Sink::Kernel
            })
        );
        assert_eq!(
            copied_in(&mut state, &pollfds(&[(rd as i32, POLLIN, 0)])),
            [revents_out(0, POLLIN)]
        );
    }

    #[test]
    fn ppoll_waits_for_the_console_to_have_input() {
        let mut state = state();
        syscall(&mut state, SYS_PPOLL, [0x2000, 1, 0, 0, 0, 0]);
        assert_eq!(
            step(
                &mut state,
                Event::CopiedIn {
                    bytes: pollfds(&[(0, POLLIN, 0)])
                }
            ),
            [Action::Block]
        );
        // In canonical mode, a byte alone is not yet input; a newline ends
        // the line.
        assert_eq!(
            step(
                &mut state,
                Event::Input {
                    bytes: b"a".to_vec()
                }
            ),
            [Action::Console(b"a".to_vec()), Action::Block]
        );
        assert_eq!(
            step(
                &mut state,
                Event::Input {
                    bytes: b"\n".to_vec()
                }
            ),
            [Action::Console(b"\r\n".to_vec()), revents_out(0, POLLIN)]
        );
        assert_eq!(
            step(&mut state, Event::Copied { len: 2 }),
            [Action::Return(1)]
        );
        // In non-canonical mode, a byte alone is.
        let mut raw = self::state();
        let mut t = raw.tty.get_termios();
        t.lflag &= !tty::ICANON;
        raw.tty.set_termios(t);
        syscall(&mut raw, SYS_PPOLL, [0x2000, 1, 0, 0, 0, 0]);
        step(
            &mut raw,
            Event::CopiedIn {
                bytes: pollfds(&[(0, POLLIN, 0)]),
            },
        );
        assert_eq!(
            step(
                &mut raw,
                Event::Input {
                    bytes: b"a".to_vec()
                }
            ),
            [Action::Console(b"a".to_vec()), revents_out(0, POLLIN)]
        );
    }

    #[test]
    fn ppoll_returns_0_once_its_timeout_passes() {
        let mut state = state();
        assert_eq!(
            syscall(&mut state, SYS_PPOLL, [0x2000, 1, 0x3000, 0, 0, 0]),
            [Action::CopyFromUser {
                address: 0x3000,
                len: 16,
                to: Sink::Kernel
            }]
        );
        assert_eq!(
            step(
                &mut state,
                Event::CopiedIn {
                    bytes: timespec(0, 50_000_000)
                }
            ),
            [Action::CopyFromUser {
                address: 0x2000,
                len: 8,
                to: Sink::Kernel
            }]
        );
        assert_eq!(
            step(
                &mut state,
                Event::CopiedIn {
                    bytes: pollfds(&[(0, POLLIN, 0)])
                }
            ),
            [Action::ReadClock]
        );
        let at = |monotonic| Event::Time {
            monotonic,
            realtime: 0,
        };
        assert_eq!(step(&mut state, at(100)), [Action::SleepUntil(50_000_100)]);
        assert_eq!(
            step(
                &mut state,
                Event::Input {
                    bytes: b"a".to_vec()
                }
            ),
            [
                Action::Console(b"a".to_vec()),
                Action::SleepUntil(50_000_100)
            ]
        );
        assert_eq!(step(&mut state, at(400)), [Action::SleepUntil(50_000_100)]);
        assert_eq!(step(&mut state, at(50_000_100)), [revents_out(0, 0)]);
        assert_eq!(
            step(&mut state, Event::Copied { len: 2 }),
            [Action::Return(0)]
        );
        // A timeout of 0 does not wait.
        syscall(&mut state, SYS_PPOLL, [0x2000, 1, 0x3000, 0, 0, 0]);
        step(
            &mut state,
            Event::CopiedIn {
                bytes: timespec(0, 0),
            },
        );
        assert_eq!(
            step(
                &mut state,
                Event::CopiedIn {
                    bytes: pollfds(&[(0, POLLIN, 0)])
                }
            ),
            [revents_out(0, 0)]
        );
        step(&mut state, Event::Copied { len: 2 });
        // No entries make it a sleep.
        syscall(&mut state, SYS_PPOLL, [0, 0, 0x3000, 0, 0, 0]);
        assert_eq!(
            step(
                &mut state,
                Event::CopiedIn {
                    bytes: timespec(1, 0)
                }
            ),
            [Action::ReadClock]
        );
        assert_eq!(step(&mut state, at(0)), [Action::SleepUntil(NSEC_PER_SEC)]);
        assert_eq!(step(&mut state, at(NSEC_PER_SEC)), [Action::Return(0)]);
    }

    #[test]
    fn ppoll_checks_its_arguments_in_linuxs_order() {
        let mut state = state();
        // A timeout, or entries, outside user space.
        assert_eq!(
            syscall(&mut state, SYS_PPOLL, [0x2000, 1, USER_LIMIT - 8, 0, 0, 0]),
            [Action::Return(-EFAULT)]
        );
        assert_eq!(
            syscall(&mut state, SYS_PPOLL, [USER_LIMIT - 8, 2, 0, 0, 0, 0]),
            [Action::Return(-EFAULT)]
        );
        // A signal mask of the wrong size, or more entries than descriptors;
        // a null mask's size does not matter, nor the high half of the count.
        assert_eq!(
            syscall(&mut state, SYS_PPOLL, [0x2000, 1, 0, 0x4000, 16, 0]),
            [Action::Return(-EINVAL)]
        );
        assert_eq!(
            syscall(&mut state, SYS_PPOLL, [0x2000, 1025, 0, 0, 0, 0]),
            [Action::Return(-EINVAL)]
        );
        assert_eq!(
            syscall(
                &mut state,
                SYS_PPOLL,
                [0x2000, 1 << 32 | 1, 0, 0x4000, 8, 0]
            ),
            [Action::CopyFromUser {
                address: 0x2000,
                len: 8,
                to: Sink::Kernel
            }]
        );
        // Entries not all copied.
        assert_eq!(
            step(&mut state, Event::CopiedIn { bytes: vec![0; 7] }),
            [Action::Return(-EFAULT)]
        );
        // A timeout comes first: one not all copied, or invalid; then the
        // mask.
        syscall(&mut state, SYS_PPOLL, [0x2000, 1, 0x3000, 0x4000, 16, 0]);
        assert_eq!(
            step(&mut state, Event::CopiedIn { bytes: vec![0; 15] }),
            [Action::Return(-EFAULT)]
        );
        syscall(&mut state, SYS_PPOLL, [0x2000, 1, 0x3000, 0, 0, 0]);
        assert_eq!(
            step(
                &mut state,
                Event::CopiedIn {
                    bytes: timespec(0, NSEC_PER_SEC)
                }
            ),
            [Action::Return(-EINVAL)]
        );
        syscall(&mut state, SYS_PPOLL, [0x2000, 1, 0x3000, 0x4000, 16, 0]);
        assert_eq!(
            step(
                &mut state,
                Event::CopiedIn {
                    bytes: timespec(1, 0)
                }
            ),
            [Action::Return(-EINVAL)]
        );
    }

    #[test]
    fn getpgid_and_getsid_report_a_process_group_and_session() {
        let mut state = state();
        // Init starts in process group 0 and session 0, as Linux starts it.
        for number in [SYS_GETPGID, SYS_GETSID] {
            assert_eq!(
                syscall(&mut state, number, [0, 0, 0, 0, 0, 0]),
                [Action::Return(0)]
            );
            assert_eq!(
                syscall(&mut state, number, [1, 0, 0, 0, 0, 0]),
                [Action::Return(0)]
            );
        }
        state.job = Job {
            pgid: 7,
            sid: 5,
            execed: false,
        };
        // A child has its parent's; no process, or a negative ID, ESRCH.
        let child = fork(&mut state) as u64;
        assert_eq!(
            syscall(&mut state, SYS_GETPGID, [child, 0, 0, 0, 0, 0]),
            [Action::Return(7)]
        );
        assert_eq!(
            syscall(&mut state, SYS_GETSID, [child, 0, 0, 0, 0, 0]),
            [Action::Return(5)]
        );
        for pid in [child + 1, 0xffff_ffff, 0x1_0000_0000 | child] {
            let r = if pid == 0x1_0000_0000 | child {
                // The high half of the `pid_t` is ignored.
                7
            } else {
                -ESRCH
            };
            assert_eq!(
                syscall(&mut state, SYS_GETPGID, [pid, 0, 0, 0, 0, 0]),
                [Action::Return(r)]
            );
        }
    }

    #[test]
    fn setpgid_and_setsid_check_as_linux_does() {
        let mut state = state();
        let child = fork(&mut state) as u64;
        let call = |state: &mut KernelState, number, a0, a1| match syscall(
            state,
            number,
            [a0, a1, 0, 0, 0, 0],
        )
        .as_slice()
        {
            [Action::Return(r)] => *r,
            other => panic!("{other:?}"),
        };
        // A negative process group; no such process, a negative one, or one
        // not a child; a process group with no process in the session.
        assert_eq!(call(&mut state, SYS_SETPGID, 0, 0x8000_0000), -EINVAL);
        assert_eq!(call(&mut state, SYS_SETPGID, child + 1, 0), -ESRCH);
        assert_eq!(call(&mut state, SYS_SETPGID, 0xffff_ffff, 5), -ESRCH);
        assert_eq!(call(&mut state, SYS_SETPGID, child, 99), -EPERM);
        // The child leads a process group of its own, which init joins.
        assert_eq!(call(&mut state, SYS_SETPGID, child, 0), 0);
        assert_eq!(call(&mut state, SYS_GETPGID, child, 0), child as i64);
        assert_eq!(call(&mut state, SYS_SETPGID, 0, child), 0);
        assert_eq!(call(&mut state, SYS_GETPGID, 0, 0), child as i64);
        // No process group has init's ID: it leads a new session, and a
        // process group, of its ID.
        assert_eq!(call(&mut state, SYS_SETSID, 0, 0), 1);
        assert_eq!(call(&mut state, SYS_GETSID, 0, 0), 1);
        assert_eq!(call(&mut state, SYS_GETPGID, 0, 0), 1);
        // A session leader may do neither again; the child is now in
        // another session.
        assert_eq!(call(&mut state, SYS_SETSID, 0, 0), -EPERM);
        assert_eq!(call(&mut state, SYS_SETPGID, 0, child), -EPERM);
        assert_eq!(call(&mut state, SYS_SETPGID, child, child), -EPERM);
    }

    #[test]
    fn setpgid_refuses_a_child_that_ran_execve_and_setsid_a_group_leader() {
        let mut state = state();
        let child = fork(&mut state) as u64;
        state.procs[0].job.execed = true;
        assert_eq!(
            syscall(&mut state, SYS_SETPGID, [child, 0, 0, 0, 0, 0]),
            [Action::Return(-EACCES)]
        );
        // Init leads process group 1, so it may not lead a session of that
        // ID.
        assert_eq!(
            syscall(&mut state, SYS_SETPGID, [0, 0, 0, 0, 0, 0]),
            [Action::Return(0)]
        );
        assert_eq!(
            syscall(&mut state, SYS_SETSID, [0, 0, 0, 0, 0, 0]),
            [Action::Return(-EPERM)]
        );
    }

    /// The result of an `ioctl` of the console that returns at once.
    fn ioctl(state: &mut KernelState, fd: u64, request: u64, arg: u64) -> i64 {
        match syscall(state, SYS_IOCTL, [fd, request, arg, 0, 0, 0]).as_slice() {
            [Action::Return(r)] => *r,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_session_leader_takes_the_console_and_sets_its_foreground_group() {
        let mut state = state();
        // Init has no controlling terminal, as on Linux, and does not lead a
        // session.
        assert_eq!(ioctl(&mut state, 0, TIOCGPGRP, 0x1000), -ENOTTY);
        assert_eq!(ioctl(&mut state, 0, TIOCSCTTY, 0), -EPERM);
        assert_eq!(ioctl(&mut state, 9, TIOCSCTTY, 0), -EBADF);
        assert_eq!(open(&mut state, b"/etc/passwd", 0), 3);
        assert_eq!(ioctl(&mut state, 3, TIOCSCTTY, 0), -ENOTTY);
        syscall(&mut state, SYS_SETSID, [0; 6]);
        assert_eq!(ioctl(&mut state, 0, TIOCSCTTY, 0), 0);
        assert_eq!(state.ctty, Some(Ctty { sid: 1, pgrp: 1 }));
        // Again, it changes nothing.
        assert_eq!(ioctl(&mut state, 0, TIOCSCTTY, 0), 0);
        // The foreground process group and the session, as `int`s.
        for request in [TIOCGPGRP, TIOCGSID] {
            assert_eq!(
                syscall(&mut state, SYS_IOCTL, [1, request, 0x1000, 0, 0, 0]),
                [Action::CopyToUser {
                    address: 0x1000,
                    bytes: vec![1, 0, 0, 0]
                }]
            );
            assert_eq!(
                step(&mut state, Event::Copied { len: 4 }),
                [Action::Return(0)]
            );
        }
        assert_eq!(ioctl(&mut state, 0, TIOCGPGRP, USER_LIMIT - 2), -EFAULT);
        // A child leads a process group of its own, which becomes the
        // foreground one.
        let child = fork(&mut state);
        syscall(&mut state, SYS_SETPGID, [child as u64, 0, 0, 0, 0, 0]);
        let set = |state: &mut KernelState, bytes: Vec<u8>| {
            assert_eq!(
                syscall(state, SYS_IOCTL, [0, TIOCSPGRP, 0x1000, 0, 0, 0]),
                [Action::CopyFromUser {
                    address: 0x1000,
                    len: 4,
                    to: Sink::Kernel
                }]
            );
            step(state, Event::CopiedIn { bytes })
        };
        assert_eq!(
            set(&mut state, child.to_le_bytes().to_vec()),
            [Action::Return(0)]
        );
        assert_eq!(
            state.ctty,
            Some(Ctty {
                sid: 1,
                pgrp: child
            })
        );
        // Init is in the background now, in an orphaned group: ENOTTY,
        // unless it ignores SIGTTOU, as a shell running jobs does.
        assert_eq!(ioctl(&mut state, 0, TIOCSPGRP, 0x1000), -ENOTTY);
        state.sigactions[(SIGTTOU - 1) as usize].handler = SIG_IGN;
        // No process with the ID; a negative one; one not all copied.
        assert_eq!(
            set(&mut state, 99u32.to_le_bytes().to_vec()),
            [Action::Return(-ESRCH)]
        );
        assert_eq!(
            set(&mut state, vec![0, 0, 0, 0x80]),
            [Action::Return(-EINVAL)]
        );
        assert_eq!(set(&mut state, vec![1, 0, 0]), [Action::Return(-EFAULT)]);
        assert_eq!(
            state.ctty,
            Some(Ctty {
                sid: 1,
                pgrp: child
            })
        );
    }

    #[test]
    fn only_root_takes_the_console_from_another_session() {
        let mut state = state();
        syscall(&mut state, SYS_SETSID, [0; 6]);
        state.ctty = Some(Ctty { sid: 77, pgrp: 78 });
        assert_eq!(ioctl(&mut state, 0, TIOCSCTTY, 0), -EPERM);
        // Another session's terminal is not this process's.
        assert_eq!(ioctl(&mut state, 0, TIOCGSID, 0x1000), -ENOTTY);
        state.euid = 1000;
        assert_eq!(ioctl(&mut state, 0, TIOCSCTTY, 1), -EPERM);
        state.euid = 0;
        assert_eq!(ioctl(&mut state, 0, TIOCSCTTY, 1), 0);
        assert_eq!(state.ctty, Some(Ctty { sid: 1, pgrp: 1 }));
    }

    #[test]
    fn the_console_is_released_when_its_session_leader_exits() {
        let mut state = state();
        let child = fork(&mut state);
        assert_eq!(
            syscall(&mut state, SYS_WAIT4, [child as u64, 0, 0, 0, 0, 0]),
            [Action::Switch {
                pid: child,
                save: true
            }]
        );
        assert_eq!(
            syscall(&mut state, SYS_SETSID, [0; 6]),
            [Action::Return(child as i64)]
        );
        assert_eq!(ioctl(&mut state, 0, TIOCSCTTY, 0), 0);
        assert_eq!(
            state.ctty,
            Some(Ctty {
                sid: child,
                pgrp: child
            })
        );
        syscall(&mut state, SYS_EXIT, [0; 6]);
        assert_eq!(state.pid, 1);
        assert_eq!(state.ctty, None);
    }

    #[test]
    fn wait4_waits_for_the_children_of_a_process_group() {
        let mut state = state();
        let child = fork(&mut state);
        let wait = |state: &mut KernelState, target: u64, options: u64| {
            syscall(state, SYS_WAIT4, [target, 0, options, 0, 0, 0])
        };
        // In the caller's process group, 0 waits for the child; once the
        // child leads a group of its own, only that group and -1 do.
        assert_eq!(wait(&mut state, 0, WNOHANG), [Action::Return(0)]);
        syscall(&mut state, SYS_SETPGID, [child as u64, 0, 0, 0, 0, 0]);
        assert_eq!(wait(&mut state, 0, WNOHANG), [Action::Return(-ECHILD)]);
        let group = (-(child as i64)) as u64 & 0xffff_ffff;
        assert_eq!(wait(&mut state, group, WNOHANG), [Action::Return(0)]);
        assert_eq!(wait(&mut state, WAIT_ANY, WNOHANG), [Action::Return(0)]);
        // The most negative `int` has no opposite: no child.
        assert_eq!(
            wait(&mut state, 0x8000_0000, WNOHANG),
            [Action::Return(-ECHILD)]
        );
        // Blocked on the group, the parent collects the child once it exits.
        assert_eq!(
            wait(&mut state, group, 0),
            [Action::Switch {
                pid: child,
                save: true
            }]
        );
        assert_eq!(
            syscall(&mut state, SYS_EXIT, [3, 0, 0, 0, 0, 0]),
            [
                Action::Switch {
                    pid: 1,
                    save: false
                },
                Action::Return(child as i64)
            ]
        );
    }

    const SIGUSR1: u64 = 10;

    #[test]
    fn kill_sends_to_a_process_or_a_group_as_linux_does() {
        let mut state = state();
        let child = fork(&mut state);
        let c = child as u64;
        let call = |state: &mut KernelState, number, args: [u64; 3]| match syscall(
            state,
            number,
            [args[0], args[1], args[2], 0, 0, 0],
        )
        .as_slice()
        {
            [Action::Return(r)] => *r,
            other => panic!("{other:?}"),
        };
        let bit = 1u64 << (SIGUSR1 - 1);
        // The child blocks SIGUSR1, which would end it: it stays pending.
        state.procs[0].blocked = bit;
        // No such process, the most negative `int`, a signal above 64.
        assert_eq!(call(&mut state, SYS_KILL, [99, SIGUSR1, 0]), -ESRCH);
        assert_eq!(
            call(&mut state, SYS_KILL, [0x8000_0000, SIGUSR1, 0]),
            -ESRCH
        );
        assert_eq!(call(&mut state, SYS_KILL, [c, 65, 0]), -EINVAL);
        // Signal 0 only checks; a signal is pending once sent.
        assert_eq!(call(&mut state, SYS_KILL, [c, 0, 0]), 0);
        assert_eq!(state.procs[0].signals, 0);
        assert_eq!(call(&mut state, SYS_KILL, [c, SIGUSR1, 0]), 0);
        assert_eq!(state.procs[0].signals, bit);
        // Init discards a signal with the default action, even SIGKILL, but
        // not one it blocks; group 0 reaches both.
        state.procs[0].signals = 0;
        assert_eq!(call(&mut state, SYS_KILL, [1, SIGKILL, 0]), 0);
        assert_eq!(state.signals, 0);
        state.blocked = bit;
        assert_eq!(call(&mut state, SYS_KILL, [0, SIGUSR1, 0]), 0);
        assert_eq!((state.signals, state.procs[0].signals), (bit, bit));
        // A signal the child ignores, or whose default action ignores it,
        // is discarded, unless blocked.
        state.procs[0].signals = 0;
        state.procs[0].blocked = 0;
        state.procs[0].sigactions[(SIGUSR1 - 1) as usize].handler = SIG_IGN;
        assert_eq!(call(&mut state, SYS_KILL, [c, SIGUSR1, 0]), 0);
        assert_eq!(call(&mut state, SYS_KILL, [c, SIGCHLD, 0]), 0);
        assert_eq!(state.procs[0].signals, 0);
        state.procs[0].blocked = bit;
        assert_eq!(call(&mut state, SYS_KILL, [c, SIGUSR1, 0]), 0);
        assert_eq!(state.procs[0].signals, bit);
        // -1 reaches every process but init and the caller.
        state.procs[0].signals = 0;
        state.procs[0].sigactions[(SIGUSR1 - 1) as usize].handler = 0;
        state.signals = 0;
        assert_eq!(call(&mut state, SYS_KILL, [0xffff_ffff, SIGUSR1, 0]), 0);
        assert_eq!((state.signals, state.procs[0].signals), (0, bit));
        // A process of another user may not be signalled, but -1 still
        // returns 0.
        state.procs[0].signals = 0;
        (state.uid, state.euid) = (1000, 1000);
        assert_eq!(call(&mut state, SYS_KILL, [c, SIGUSR1, 0]), -EPERM);
        assert_eq!(call(&mut state, SYS_KILL, [0xffff_ffff, SIGUSR1, 0]), 0);
        assert_eq!(state.procs[0].signals, 0);
        // tkill and tgkill: an ID not above 0, or a thread of another group.
        (state.uid, state.euid) = (0, 0);
        assert_eq!(call(&mut state, SYS_TKILL, [0, SIGUSR1, 0]), -EINVAL);
        assert_eq!(call(&mut state, SYS_TGKILL, [1, 0, SIGUSR1]), -EINVAL);
        assert_eq!(call(&mut state, SYS_TGKILL, [1, c, SIGUSR1]), -ESRCH);
        assert_eq!(call(&mut state, SYS_TGKILL, [c, c, SIGUSR1]), 0);
        assert_eq!(call(&mut state, SYS_TKILL, [c, SIGUSR1, 0]), 0);
        assert_eq!(state.procs[0].signals, bit);
    }

    const SIGTERM: u64 = 15;

    /// Forks a child, and runs it while its parent waits for it, writing
    /// the status to 0x7f00; returns the child's ID.
    fn run_child(state: &mut KernelState) -> u32 {
        let child = fork(state);
        assert_eq!(
            syscall(state, SYS_WAIT4, [child as u64, 0x7f00, 0, 0, 0, 0]),
            [Action::Switch {
                pid: child,
                save: true
            }]
        );
        child
    }

    /// The actions of the parent, waiting with [`run_child`], collecting
    /// its child with `status`.
    fn collected(status: u16) -> [Action; 2] {
        [
            Action::Switch {
                pid: 1,
                save: false,
            },
            Action::CopyToUser {
                address: 0x7f00,
                bytes: vec![(status & 0xff) as u8, (status >> 8) as u8, 0, 0],
            },
        ]
    }

    #[test]
    fn a_stopped_process_never_runs() {
        let mut state = state();
        let child = fork(&mut state);
        state.procs[0].stopped = Some(procs::Stop {
            sig: SIGSTOP,
            waited: false,
            held: 0,
        });
        // Its parent waits for it: no process can run.
        assert_eq!(
            syscall(&mut state, SYS_WAIT4, [child as u64, 0, 0, 0, 0, 0]),
            [Action::Halt]
        );
    }

    #[test]
    fn a_stop_signal_stops_a_process_and_sigcont_continues_it() {
        let mut state = state();
        let child = fork(&mut state);
        let c = child as u64;
        let kill = |state: &mut KernelState, sig| syscall(state, SYS_KILL, [c, sig, 0, 0, 0, 0]);
        let stop = |sig| {
            Some(procs::Stop {
                sig,
                waited: false,
                held: 0,
            })
        };
        let bit = |sig: u64| 1u64 << (sig - 1);
        // The caller catches SIGCHLD, which a stop and a continue send it;
        // the handler's frame is written at once.
        set_action(&mut state, SIGCHLD, 0x40_1234, SA_NODEFER, 0);
        let told = [
            Action::Return(0),
            Action::Deliver {
                sig: SIGCHLD,
                handler: 0x40_1234,
                restorer: 0x40_5678,
                mask: 0,
                info: false,
            },
        ];
        let told_by = |state: &mut KernelState, sig| {
            assert_eq!(kill(state, sig), told);
            step(state, Event::Copied { len: SIGFRAME_SIZE });
        };
        // The child, of init, is in an orphaned group: the terminal's stop
        // signals are discarded; SIGSTOP stops it.
        assert_eq!(kill(&mut state, SIGTSTP), [Action::Return(0)]);
        assert_eq!((state.procs[0].stopped, state.procs[0].signals), (None, 0));
        told_by(&mut state, SIGSTOP);
        assert_eq!(
            (state.procs[0].stopped, state.procs[0].signals),
            (stop(SIGSTOP), 0)
        );
        // Another stop signal is held while it is stopped.
        assert_eq!(kill(&mut state, SIGSTOP), [Action::Return(0)]);
        assert_eq!(state.procs[0].stopped.unwrap().held, bit(SIGSTOP));
        // SIGCONT continues it, flushing the stop signal, though it ignores
        // SIGCONT by default.
        told_by(&mut state, SIGCONT);
        assert_eq!((state.procs[0].stopped, state.procs[0].signals), (None, 0));
        // SIGCONT to a process not stopped tells nobody.
        assert_eq!(kill(&mut state, SIGCONT), [Action::Return(0)]);
        // A blocked stop signal stays pending, until SIGCONT flushes it; a
        // caught one is pending for its handler.
        state.procs[0].blocked = bit(SIGTSTP);
        kill(&mut state, SIGTSTP);
        assert_eq!(
            (state.procs[0].stopped, state.procs[0].signals),
            (None, bit(SIGTSTP))
        );
        kill(&mut state, SIGCONT);
        assert_eq!(state.procs[0].signals, 0);
        state.procs[0].blocked = 0;
        state.procs[0].sigactions[(SIGTTIN - 1) as usize].handler = 0x40_2000;
        kill(&mut state, SIGTTIN);
        assert_eq!(
            (state.procs[0].stopped, state.procs[0].signals),
            (None, bit(SIGTTIN))
        );
        state.procs[0].signals = 0;
        // A blocked SIGCONT is pending, until a stop signal flushes it.
        state.procs[0].blocked = bit(SIGCONT);
        kill(&mut state, SIGCONT);
        assert_eq!(state.procs[0].signals, bit(SIGCONT));
        kill(&mut state, SIGTTOU);
        assert_eq!((state.procs[0].stopped, state.procs[0].signals), (None, 0));
        state.procs[0].blocked = bit(SIGCONT);
        kill(&mut state, SIGCONT);
        kill(&mut state, SIGSTOP);
        assert_eq!(
            (state.procs[0].stopped, state.procs[0].signals),
            (stop(SIGSTOP), 0)
        );
        // With SA_NOCLDSTOP, the caller hears of neither.
        set_action(&mut state, SIGCHLD, 0x40_1234, SA_NODEFER | SA_NOCLDSTOP, 0);
        assert_eq!(kill(&mut state, SIGCONT), [Action::Return(0)]);
        assert_eq!(kill(&mut state, SIGSTOP), [Action::Return(0)]);
        assert_eq!(state.procs[0].stopped, stop(SIGSTOP));
        // SIGKILL ends a stopped process.
        assert_eq!(
            kill(&mut state, SIGKILL),
            [Action::Reap(child), Action::Return(0), told[1].clone()]
        );
        assert!(state.procs.is_empty());
    }

    #[test]
    fn a_stopped_process_holds_a_fatal_signal_until_it_continues() {
        let mut state = state();
        let child = fork(&mut state);
        let kill = |state: &mut KernelState, sig| {
            syscall(state, SYS_KILL, [child as u64, sig, 0, 0, 0, 0])
        };
        kill(&mut state, SIGSTOP);
        // SIGTERM waits for it to continue.
        assert_eq!(kill(&mut state, SIGTERM), [Action::Return(0)]);
        assert_eq!(state.procs.len(), 1);
        let stop = state.procs[0].stopped.unwrap();
        assert_eq!(
            (stop.sig, stop.held, state.procs[0].signals),
            (SIGSTOP, 1 << (SIGTERM - 1), 0)
        );
        // SIGCONT gives it back: it ends by it.
        assert_eq!(
            kill(&mut state, SIGCONT),
            [Action::Reap(child), Action::Return(0)]
        );
        assert!(
            state
                .zombies
                .iter()
                .any(|z| z.pid == child && z.status == SIGTERM as u16)
        );
    }

    #[test]
    fn wait4_with_wuntraced_reports_a_stopped_child_once() {
        let mut state = state();
        let child = fork(&mut state);
        let c = child as u64;
        syscall(&mut state, SYS_KILL, [c, SIGSTOP, 0, 0, 0, 0]);
        let wait = |state: &mut KernelState, options| {
            syscall(state, SYS_WAIT4, [c, 0x7f00, options, 0, 0, 0])
        };
        // Without WUNTRACED, it is not reported.
        assert_eq!(wait(&mut state, WNOHANG), [Action::Return(0)]);
        // With it, its status is the signal, then 0x7f; then its ID.
        assert_eq!(
            wait(&mut state, WUNTRACED),
            [Action::CopyToUser {
                address: 0x7f00,
                bytes: vec![0x7f, SIGSTOP as u8, 0, 0]
            }]
        );
        assert_eq!(
            step(&mut state, Event::Copied { len: 4 }),
            [Action::Return(child as i64)]
        );
        // Once only, while it stays stopped.
        assert_eq!(wait(&mut state, WUNTRACED | WNOHANG), [Action::Return(0)]);
        // Continued, then stopped again, it is reported again.
        syscall(&mut state, SYS_KILL, [c, SIGCONT, 0, 0, 0, 0]);
        syscall(&mut state, SYS_KILL, [c, SIGSTOP, 0, 0, 0, 0]);
        assert_eq!(
            syscall(&mut state, SYS_WAIT4, [WAIT_ANY, 0, WUNTRACED, 0, 0, 0]),
            [Action::Return(child as i64)]
        );
    }

    /// Forks a child, and runs it while its parent, which catches SIGCHLD
    /// with SA_RESTART, waits for it with WUNTRACED; returns its ID.
    fn run_stoppable_child(state: &mut KernelState) -> u32 {
        set_action(state, SIGCHLD, 0x40_1234, SA_RESTART, 0);
        let child = fork(state);
        assert_eq!(
            syscall(state, SYS_WAIT4, [child as u64, 0x7f00, WUNTRACED, 0, 0, 0]),
            [Action::Switch {
                pid: child,
                save: true
            }]
        );
        child
    }

    /// What the parent of [`run_stoppable_child`] does once its child stops:
    /// it runs, its wait4 runs again after its SIGCHLD handler.
    fn parent_told() -> [Action; 3] {
        [
            Action::Switch { pid: 1, save: true },
            Action::Restart,
            Action::Deliver {
                sig: SIGCHLD,
                handler: 0x40_1234,
                restorer: 0x40_5678,
                mask: 0,
                info: false,
            },
        ]
    }

    /// Runs a job as a shell does: a child of init forks a grandchild, in a
    /// process group of its own, so that its parent, in another group of
    /// the session, keeps the group from being orphaned; then waits for it
    /// with WUNTRACED, catching SIGCHLD with SA_RESTART if `told`. Returns
    /// the IDs of the child and the grandchild, which runs.
    fn run_job(state: &mut KernelState, told: bool) -> (u32, u32) {
        let child = run_child(state);
        if told {
            set_action(state, SIGCHLD, 0x40_1234, SA_RESTART, 0);
        }
        let job = fork(state);
        syscall(state, SYS_SETPGID, [job as u64, 0, 0, 0, 0, 0]);
        assert_eq!(
            syscall(state, SYS_WAIT4, [job as u64, 0x7f00, WUNTRACED, 0, 0, 0]),
            [Action::Switch {
                pid: job,
                save: true
            }]
        );
        (child, job)
    }

    #[test]
    fn a_process_that_signals_itself_to_stop_stops_once_its_call_returns() {
        let mut state = state();
        let (parent, child) = run_job(&mut state, true);
        let mut stops = vec![Action::Return(0)];
        stops.extend(parent_told());
        stops[1] = Action::Switch {
            pid: parent,
            save: true,
        };
        assert_eq!(
            syscall(&mut state, SYS_KILL, [child as u64, SIGTSTP, 0, 0, 0, 0]),
            stops
        );
        assert_eq!(state.pid, parent);
        let k = state.procs.iter().position(|p| p.pid == child).unwrap();
        assert_eq!(
            (
                state.procs[k].pid,
                state.procs[k].stopped,
                state.procs[k].signals
            ),
            (
                child,
                Some(procs::Stop {
                    sig: SIGTSTP,
                    waited: false,
                    held: 0
                }),
                0
            )
        );
        // The wait, run again, reports it.
        step(&mut state, Event::Copied { len: SIGFRAME_SIZE });
        assert_eq!(
            syscall(&mut state, SYS_WAIT4, [child as u64, 0, WUNTRACED, 0, 0, 0]),
            [Action::Return(child as i64)]
        );
    }

    #[test]
    fn a_typed_suspend_stops_the_running_process_its_wait_run_again_later() {
        let mut state = state();
        let (parent, child) = run_job(&mut state, true);
        state.ctty = Some(Ctty {
            sid: 1,
            pgrp: state.job.pgid,
        });
        // The child sleeps.
        syscall(&mut state, SYS_NANOSLEEP, [0x9000, 0, 0, 0, 0, 0]);
        step(
            &mut state,
            Event::CopiedIn {
                bytes: timespec(100, 0),
            },
        );
        let now = Event::Time {
            monotonic: 0,
            realtime: 0,
        };
        assert_eq!(
            step(&mut state, now),
            [Action::SleepUntil(100 * NSEC_PER_SEC)]
        );
        // Ctrl-Z stops it, its sleep run again once it continues; init
        // discards SIGTSTP.
        let mut stops = vec![Action::Console(b"^Z".to_vec()), Action::Restart];
        stops.extend(parent_told());
        stops[2] = Action::Switch {
            pid: parent,
            save: true,
        };
        assert_eq!(type_in(&mut state, &[0x1a]), stops);
        assert_eq!(state.pid, parent);
        let k = state.procs.iter().position(|p| p.pid == child).unwrap();
        assert_eq!(state.procs[k].pid, child);
        assert_eq!(state.signals, 0);
        assert_eq!(
            state.procs[k].stopped,
            Some(procs::Stop {
                sig: SIGTSTP,
                waited: false,
                held: 0
            })
        );
    }

    #[test]
    fn a_typed_suspend_stops_nothing_in_an_orphaned_group() {
        // A child of init, in the foreground: its group is orphaned, as its
        // parent is init, so Ctrl-Z stops nothing.
        let mut state = state();
        let child = run_child(&mut state);
        state.ctty = Some(Ctty {
            sid: state.job.sid,
            pgrp: state.job.pgid,
        });
        assert_eq!(
            type_in(&mut state, &[0x1a]),
            [Action::Console(b"^Z".to_vec())]
        );
        assert_eq!((state.pid, state.signals), (child, 0));
    }

    #[test]
    fn a_process_alone_in_rt_sigsuspend_keeps_a_typed_stop_signal_pending() {
        let mut state = state();
        run_job(&mut state, false);
        state.ctty = Some(Ctty {
            sid: 1,
            pgrp: state.job.pgid,
        });
        assert_eq!(sigsuspend(&mut state, 0), [Action::Block]);
        assert_eq!(
            type_in(&mut state, &[0x1a]),
            [Action::Console(b"^Z".to_vec()), Action::Block]
        );
        assert_eq!(state.signals, 1 << (SIGTSTP - 1));
    }

    #[test]
    fn a_background_read_of_the_console_raises_sigttin() {
        let read = [0, 0x2000, 16, 0, 0, 0];
        // Init alone: in the foreground, or with the console another
        // session's, it waits for a line.
        let mut state = state();
        state.ctty = Some(Ctty {
            sid: state.job.sid,
            pgrp: state.job.pgid,
        });
        assert_eq!(syscall(&mut state, SYS_READ, read), [Action::Block]);
        let mut state = super::tests::state();
        state.ctty = Some(Ctty { sid: 99, pgrp: 99 });
        assert_eq!(syscall(&mut state, SYS_READ, read), [Action::Block]);
        // In the background, init's orphaned group: EIO.
        let mut state = super::tests::state();
        state.ctty = Some(Ctty {
            sid: state.job.sid,
            pgrp: 99,
        });
        assert_eq!(syscall(&mut state, SYS_READ, read), [Action::Return(-EIO)]);
        // A child of init in the background: its group is orphaned, as its
        // parent is init: EIO.
        let mut state = super::tests::state();
        run_child(&mut state);
        state.ctty = Some(Ctty {
            sid: state.job.sid,
            pgrp: 99,
        });
        assert_eq!(syscall(&mut state, SYS_READ, read), [Action::Return(-EIO)]);
        // So is one in a group of its own, as a job of a shell that is
        // init: a child of init never keeps its group from being orphaned.
        let mut state = super::tests::state();
        let child = fork(&mut state);
        syscall(&mut state, SYS_SETPGID, [child as u64, 0, 0, 0, 0, 0]);
        syscall(&mut state, SYS_WAIT4, [child as u64, 0, 0, 0, 0, 0]);
        assert_eq!(state.job.pgid, child);
        state.ctty = Some(Ctty {
            sid: state.job.sid,
            pgrp: 99,
        });
        assert_eq!(syscall(&mut state, SYS_READ, read), [Action::Return(-EIO)]);
        // A job that leads a session of its own: its parent is outside it,
        // so its group is orphaned: EIO.
        let mut state = super::tests::state();
        run_child(&mut state);
        let job = fork(&mut state);
        syscall(&mut state, SYS_WAIT4, [job as u64, 0, 0, 0, 0, 0]);
        assert_eq!(
            syscall(&mut state, SYS_SETSID, [0; 6]),
            [Action::Return(job as i64)]
        );
        state.ctty = Some(Ctty { sid: job, pgrp: 99 });
        assert_eq!(syscall(&mut state, SYS_READ, read), [Action::Return(-EIO)]);
        // A job in the background, blocking SIGTTIN: EIO.
        let mut state = super::tests::state();
        run_job(&mut state, false);
        state.ctty = Some(Ctty {
            sid: state.job.sid,
            pgrp: 99,
        });
        state.blocked = 1 << (SIGTTIN - 1);
        assert_eq!(syscall(&mut state, SYS_READ, read), [Action::Return(-EIO)]);
        // Catching it: the read runs again after the handler with
        // SA_RESTART, and returns EINTR without.
        let deliver = Action::Deliver {
            sig: SIGTTIN,
            handler: 0x40_1000,
            restorer: 0x40_5678,
            mask: 0,
            info: false,
        };
        for (flags, then) in [(SA_RESTART, Action::Restart), (0, Action::Return(-EINTR))] {
            let mut state = super::tests::state();
            run_job(&mut state, false);
            state.ctty = Some(Ctty {
                sid: state.job.sid,
                pgrp: 99,
            });
            set_action(&mut state, SIGTTIN, 0x40_1000, flags, 0);
            assert_eq!(syscall(&mut state, SYS_READ, read), [then, deliver.clone()]);
        }
        // With the default action, it stops the reader, whose read runs
        // again once it continues; its parent, in its group, is init, which
        // discards it.
        let mut state = super::tests::state();
        let (parent, child) = run_job(&mut state, true);
        state.ctty = Some(Ctty {
            sid: state.job.sid,
            pgrp: 99,
        });
        let mut stops = vec![Action::Restart];
        stops.extend(parent_told());
        stops[1] = Action::Switch {
            pid: parent,
            save: true,
        };
        assert_eq!(syscall(&mut state, SYS_READ, read), stops);
        let stopped = state.procs.iter().find(|p| p.pid == child).unwrap();
        assert_eq!(stopped.stopped.unwrap().sig, SIGTTIN);
        assert_eq!(state.signals, 0);
    }

    #[test]
    fn a_background_change_of_the_console_raises_sigttou() {
        // Init, in an orphaned group, gets EIO, and ENOTTY for TIOCSPGRP.
        let mut state = state();
        state.ctty = Some(Ctty {
            sid: state.job.sid,
            pgrp: 99,
        });
        assert_eq!(ioctl(&mut state, 1, TCSETS, 0x2000), -EIO);
        assert_eq!(ioctl(&mut state, 2, TIOCSPGRP, 0x2000), -ENOTTY);
        // A job, whose parent is in another group of its session, gets
        // SIGTTOU.
        let mut state = super::tests::state();
        run_job(&mut state, false);
        state.ctty = Some(Ctty {
            sid: state.job.sid,
            pgrp: 99,
        });
        set_action(&mut state, SIGTTOU, 0x40_1000, SA_RESTART | SA_NODEFER, 0);
        let raised = [
            Action::Restart,
            Action::Deliver {
                sig: SIGTTOU,
                handler: 0x40_1000,
                restorer: 0x40_5678,
                mask: 0,
                info: false,
            },
        ];
        let write = [1, 0x1000, 5, 0, 0, 0];
        let copies =
            |actions: Vec<Action>| matches!(actions.as_slice(), [Action::CopyFromUser { .. }]);
        // A write goes on without TOSTOP.
        assert!(copies(syscall(&mut state, SYS_WRITE, write)));
        state.pending = Pending::Nothing;
        // New settings raise it; reading them does not.
        assert_eq!(
            syscall(&mut state, SYS_IOCTL, [1, TCSETS, 0x2000, 0, 0, 0]),
            raised
        );
        step(&mut state, Event::Copied { len: SIGFRAME_SIZE });
        assert!(matches!(
            syscall(&mut state, SYS_IOCTL, [1, TCGETS, 0x2000, 0, 0, 0]).as_slice(),
            [Action::CopyToUser { .. }]
        ));
        state.pending = Pending::Nothing;
        // So does setting the foreground process group.
        assert_eq!(
            syscall(&mut state, SYS_IOCTL, [2, TIOCSPGRP, 0x2000, 0, 0, 0]),
            raised
        );
        step(&mut state, Event::Copied { len: SIGFRAME_SIZE });
        // With TOSTOP, a write and a writev raise it.
        let mut t = state.tty.get_termios();
        t.lflag |= tty::TOSTOP;
        state.tty.set_termios(t);
        assert_eq!(syscall(&mut state, SYS_WRITE, write), raised);
        step(&mut state, Event::Copied { len: SIGFRAME_SIZE });
        assert_eq!(
            syscall(&mut state, SYS_WRITEV, [1, 0x1000, 1, 0, 0, 0]),
            raised
        );
        step(&mut state, Event::Copied { len: SIGFRAME_SIZE });
        // Ignored, it lets each go on, as a shell running jobs ignores it.
        state.blocked = 0;
        state.sigactions[(SIGTTOU - 1) as usize].handler = SIG_IGN;
        assert!(copies(syscall(&mut state, SYS_WRITE, write)));
        state.pending = Pending::Nothing;
        assert!(copies(syscall(
            &mut state,
            SYS_IOCTL,
            [2, TIOCSPGRP, 0x2000, 0, 0, 0]
        )));
        state.pending = Pending::Nothing;
        // In the foreground, nothing raises it.
        state.sigactions[(SIGTTOU - 1) as usize].handler = 0x40_1000;
        state.ctty = Some(Ctty {
            sid: state.job.sid,
            pgrp: state.job.pgid,
        });
        assert!(copies(syscall(&mut state, SYS_WRITE, write)));
    }

    #[test]
    fn a_background_sendfile_with_tostop_raises_sigttou() {
        // Init, in an orphaned group, gets EIO, but for nothing to send.
        let mut state = state();
        let fd = open(&mut state, b"/etc/passwd", file::O_RDONLY) as u64;
        state.ctty = Some(Ctty {
            sid: state.job.sid,
            pgrp: 99,
        });
        let mut t = state.tty.get_termios();
        t.lflag |= tty::TOSTOP;
        state.tty.set_termios(t);
        assert_eq!(
            syscall(&mut state, SYS_SENDFILE, [1, fd, 0, 10, 0, 0]),
            [Action::Return(-EIO)]
        );
        assert_eq!(
            syscall(&mut state, SYS_SENDFILE, [1, fd, 0, 0, 0, 0]),
            [Action::Return(0)]
        );
        // With an offset pointer, once the offset arrives.
        syscall(&mut state, SYS_SENDFILE, [1, fd, 0x3000, 10, 0, 0]);
        assert_eq!(
            copied_in(&mut state, &0u64.to_le_bytes()),
            [Action::Return(-EIO)]
        );
        assert_eq!(offset(&mut state, fd), [Action::Return(0)]);
        // A job, whose parent is in another group of its session, gets
        // SIGTTOU, and its call runs again.
        let mut state = super::tests::state();
        run_job(&mut state, false);
        let fd = open(&mut state, b"/etc/passwd", file::O_RDONLY) as u64;
        state.ctty = Some(Ctty {
            sid: state.job.sid,
            pgrp: 99,
        });
        set_action(&mut state, SIGTTOU, 0x40_1000, SA_RESTART | SA_NODEFER, 0);
        let raised = [
            Action::Restart,
            Action::Deliver {
                sig: SIGTTOU,
                handler: 0x40_1000,
                restorer: 0x40_5678,
                mask: 0,
                info: false,
            },
        ];
        // Without TOSTOP, it sends.
        assert!(matches!(
            syscall(&mut state, SYS_SENDFILE, [1, fd, 0, 10, 0, 0])[..],
            [Action::ReadFile { .. }]
        ));
        state.pending = Pending::Nothing;
        let mut t = state.tty.get_termios();
        t.lflag |= tty::TOSTOP;
        state.tty.set_termios(t);
        assert_eq!(
            syscall(&mut state, SYS_SENDFILE, [1, fd, 0, 10, 0, 0]),
            raised
        );
        assert_eq!(offset(&mut state, fd), [Action::Return(0)]);
    }

    #[test]
    fn the_first_handler_to_run_decides_whether_a_background_call_runs_again() {
        // A child of init, in the background, catches SIGTTOU with
        // SA_RESTART and SIGCHLD without; its own child, in its group,
        // takes SIGTTOU's default action.
        let mut state = state();
        run_job(&mut state, false);
        set_action(&mut state, SIGCHLD, 0x40_2000, 0, 0);
        let grandchild = fork(&mut state);
        set_action(&mut state, SIGTTOU, 0x40_1000, SA_RESTART, 0);
        state.ctty = Some(Ctty {
            sid: state.job.sid,
            pgrp: 99,
        });
        let mut t = state.tty.get_termios();
        t.lflag |= tty::TOSTOP;
        state.tty.set_termios(t);
        // A write raises SIGTTOU, which stops the grandchild, which sends
        // SIGCHLD; its handler runs first, without SA_RESTART: EINTR.
        assert_eq!(
            syscall(&mut state, SYS_WRITE, [1, 0x1000, 5, 0, 0, 0]),
            [
                Action::Return(-EINTR),
                Action::Deliver {
                    sig: SIGCHLD,
                    handler: 0x40_2000,
                    restorer: 0x40_5678,
                    mask: 0,
                    info: false
                }
            ]
        );
        let stopped = state.procs.iter().find(|p| p.pid == grandchild).unwrap();
        assert_eq!(stopped.stopped.unwrap().sig, SIGTTOU);
    }

    #[test]
    fn a_signal_with_the_default_action_ends_the_process() {
        let mut state = state();
        let child = run_child(&mut state) as u64;
        // The parent collects the status: the signal.
        assert_eq!(
            syscall(&mut state, SYS_KILL, [child, SIGTERM, 0, 0, 0, 0]),
            collected(SIGTERM as u16)
        );
        assert_eq!(state.pid, 1);
        // SIGKILL too, and tkill.
        let child = run_child(&mut state) as u64;
        assert_eq!(
            syscall(&mut state, SYS_TKILL, [child, SIGKILL, 0, 0, 0, 0]),
            collected(SIGKILL as u16)
        );
    }

    const SIGINT: u64 = 2;

    fn type_in(state: &mut KernelState, bytes: &[u8]) -> Vec<Action> {
        step(
            state,
            Event::Input {
                bytes: bytes.to_vec(),
            },
        )
    }

    /// The echo of Ctrl-C.
    fn intr_echo() -> Action {
        Action::Console(b"^C".to_vec())
    }

    #[test]
    fn a_typed_interrupt_signals_the_foreground_group() {
        let mut state = state();
        let child = fork(&mut state);
        let bit = 1u64 << (SIGINT - 1);
        // No controlling terminal, or another group in the foreground: only
        // the echo.
        state.ctty = None;
        assert_eq!(type_in(&mut state, &[3]), [intr_echo()]);
        state.ctty = Some(Ctty { sid: 1, pgrp: 99 });
        assert_eq!(type_in(&mut state, &[3]), [intr_echo()]);
        assert_eq!((state.procs.len(), state.procs[0].signals), (1, 0));
        // The group of both: the child blocks SIGINT, which stays pending;
        // init discards it.
        let g = state.job.pgid;
        assert_eq!(state.procs[0].job.pgid, g);
        state.ctty = Some(Ctty { sid: 1, pgrp: g });
        state.procs[0].blocked = bit;
        assert_eq!(type_in(&mut state, &[3]), [intr_echo()]);
        assert_eq!((state.signals, state.procs[0].signals), (0, bit));
        // Without ISIG, Ctrl-C is an ordinary byte.
        state.procs[0].signals = 0;
        let mut t = state.tty.get_termios();
        t.lflag &= !tty::ISIG;
        state.tty.set_termios(t);
        assert_eq!(type_in(&mut state, &[3]), [intr_echo()]);
        assert_eq!(state.procs[0].signals, 0);
        t.lflag |= tty::ISIG;
        state.tty.set_termios(t);
        // Unblocked, it ends the child, which the HAL forgets; its status
        // is the signal.
        state.procs[0].blocked = 0;
        assert_eq!(
            type_in(&mut state, &[3]),
            [Action::Reap(child), intr_echo()]
        );
        assert!(state.procs.is_empty());
        assert!(
            state
                .zombies
                .iter()
                .any(|z| z.pid == child && z.ppid == 1 && z.status == 2)
        );
    }

    #[test]
    fn a_reader_waiting_alone_wakes_once_a_typed_signal_ends_the_last_writer() {
        // Init reads a pipe whose last write end its child holds; the child
        // waits for a line, so init waits in the HAL.
        let mut state = state();
        let (rd, wr) = pipe(&mut state, 0);
        let child = fork(&mut state);
        syscall(&mut state, SYS_CLOSE, [wr, 0, 0, 0, 0, 0]);
        state.procs[0].wait = Some(WaitFor {
            want: procs::Want::Nothing,
            status: 0,
            rusage: 0,
            restart: false,
            saved: None,
            on: procs::On::Console {
                buf: 0x2000,
                count: 16,
                ready: false,
            },
            woke: false,
        });
        assert_eq!(
            syscall(&mut state, SYS_READ, [rd, 0x2000, 10, 0, 0, 0]),
            [Action::Block]
        );
        // Ctrl-C ends the child, which init's default ignores: init's read
        // runs again, and finds the end of the file.
        state.ctty = Some(Ctty {
            sid: 1,
            pgrp: state.job.pgid,
        });
        assert_eq!(
            type_in(&mut state, &[3]),
            [Action::Reap(child), intr_echo(), Action::Restart]
        );
        assert_eq!(read_all(&mut state, rd, 10), Err(vec![Action::Return(0)]));
    }

    #[test]
    fn a_typed_interrupt_ends_the_running_process_in_the_foreground_group() {
        let mut state = state();
        // The child runs; its parent waits for it.
        let child = run_child(&mut state);
        assert_eq!(state.pid, child);
        state.ctty = Some(Ctty {
            sid: 1,
            pgrp: state.job.pgid,
        });
        let mut ends = vec![intr_echo()];
        ends.extend(collected(SIGINT as u16));
        assert_eq!(type_in(&mut state, &[3]), ends);
        assert_eq!(state.pid, 1);
    }

    #[test]
    fn a_typed_interrupt_runs_the_running_process_s_handler() {
        let mut state = state();
        set_handler(&mut state, SIGINT, 0x40_1000);
        state.ctty = Some(Ctty {
            sid: 1,
            pgrp: state.job.pgid,
        });
        // Init gets a signal it has a handler for.
        assert!(matches!(
            type_in(&mut state, &[3]).as_slice(),
            [
                Action::Console(_),
                Action::Deliver {
                    sig: SIGINT,
                    handler: 0x40_1000,
                    ..
                }
            ]
        ));
    }

    #[test]
    fn a_typed_interrupt_interrupts_a_wait_its_handler_catches() {
        // Init, alone, in the foreground group, catches SIGINT with `flags`.
        let fresh = |flags| {
            let mut state = state();
            state.ctty = Some(Ctty {
                sid: 1,
                pgrp: state.job.pgid,
            });
            set_action(&mut state, SIGINT, 0x40_1000, flags, 0);
            state
        };
        let deliver = |mask| Action::Deliver {
            sig: SIGINT,
            handler: 0x40_1000,
            restorer: 0x40_5678,
            mask,
            info: false,
        };
        let read = [0, 0x2000, 16, 0, 0, 0];
        // A read of the console waiting for a line returns EINTR, then the
        // handler runs; with SA_RESTART, the read runs again after it.
        let mut state = fresh(0);
        assert_eq!(syscall(&mut state, SYS_READ, read), [Action::Block]);
        assert_eq!(
            type_in(&mut state, b"ab\x03"),
            [
                Action::Console(b"ab^C".to_vec()),
                Action::Return(-EINTR),
                deliver(0)
            ]
        );
        let mut state = fresh(SA_RESTART);
        assert_eq!(syscall(&mut state, SYS_READ, read), [Action::Block]);
        assert_eq!(
            type_in(&mut state, &[3]),
            [intr_echo(), Action::Restart, deliver(0)]
        );
        // A sleep returns EINTR, even with SA_RESTART.
        let mut state = fresh(SA_RESTART);
        syscall(&mut state, SYS_NANOSLEEP, [0x9000, 0, 0, 0, 0, 0]);
        step(
            &mut state,
            Event::CopiedIn {
                bytes: timespec(1, 0),
            },
        );
        let now = Event::Time {
            monotonic: 0,
            realtime: 0,
        };
        assert_eq!(step(&mut state, now), [Action::SleepUntil(NSEC_PER_SEC)]);
        assert_eq!(
            type_in(&mut state, &[3]),
            [intr_echo(), Action::Return(-EINTR), deliver(0)]
        );
        // rt_sigsuspend returns EINTR; the handler restores the mask it
        // replaced.
        let mut state = fresh(SA_RESTART);
        let usr1 = 1u64 << (SIGUSR1 - 1);
        state.blocked = usr1;
        assert_eq!(sigsuspend(&mut state, 0), [Action::Block]);
        assert_eq!(
            type_in(&mut state, &[3]),
            [intr_echo(), Action::Return(-EINTR), deliver(usr1)]
        );
        // A blocked SIGINT stays pending, and the read goes on.
        let mut state = fresh(0);
        state.blocked = 1 << (SIGINT - 1);
        assert_eq!(syscall(&mut state, SYS_READ, read), [Action::Block]);
        assert_eq!(type_in(&mut state, &[3]), [intr_echo(), Action::Block]);
        assert_eq!(state.signals, 1 << (SIGINT - 1));
    }

    #[test]
    fn a_blocked_signal_waits_until_it_is_unblocked() {
        let mut state = state();
        run_child(&mut state);
        let term = 1u64 << (SIGTERM - 1);
        let chld = 1u64 << (SIGCHLD - 1);
        let stop = 1u64 << (SIGTSTP - 1);
        state.blocked = term | chld | stop;
        for sig in [SIGTERM, SIGCHLD, SIGTSTP] {
            assert_eq!(
                syscall(&mut state, SYS_KILL, [0, sig, 0, 0, 0, 0]),
                [Action::Return(0)]
            );
        }
        assert_eq!(state.signals, term | chld | stop);
        // Unblocking SIGCHLD and SIGTSTP: the first, ignored by default,
        // goes; the second too, as the child of init is in an orphaned
        // group, where the terminal's stop signals stop nothing.
        let unblock = |state: &mut KernelState, set: u64| {
            assert_eq!(
                syscall(state, SYS_RT_SIGPROCMASK, [SIG_UNBLOCK, 0x1000, 0, 8, 0, 0]),
                [Action::CopyFromUser {
                    address: 0x1000,
                    len: 8,
                    to: Sink::Kernel
                }]
            );
            step(
                state,
                Event::CopiedIn {
                    bytes: set.to_le_bytes().to_vec(),
                },
            )
        };
        assert_eq!(unblock(&mut state, chld | stop), [Action::Return(0)]);
        assert_eq!(state.signals, term);
        // Unblocking SIGTERM ends the process.
        assert_eq!(unblock(&mut state, term), collected(SIGTERM as u16));
    }

    #[test]
    fn init_survives_a_signal_with_the_default_action() {
        let mut state = state();
        let term = 1u64 << (SIGTERM - 1);
        state.blocked = term;
        assert_eq!(
            syscall(&mut state, SYS_KILL, [1, SIGTERM, 0, 0, 0, 0]),
            [Action::Return(0)]
        );
        assert_eq!(state.signals, term);
        state.blocked = 0;
        assert_eq!(
            syscall(&mut state, SYS_KILL, [1, 0, 0, 0, 0, 0]),
            [Action::Return(0)]
        );
        assert_eq!((state.pid, state.signals), (1, 0));
    }

    #[test]
    fn a_signal_ends_a_process_that_is_not_running() {
        let mut state = state();
        let child = fork(&mut state);
        // It ends at once: the HAL forgets it, and its parent collects it.
        assert_eq!(
            syscall(&mut state, SYS_KILL, [child as u64, SIGTERM, 0, 0, 0, 0]),
            [Action::Reap(child), Action::Return(0)]
        );
        assert!(state.procs.is_empty());
        assert_eq!(
            syscall(
                &mut state,
                SYS_WAIT4,
                [child as u64, 0x7f00, WNOHANG, 0, 0, 0]
            ),
            [Action::CopyToUser {
                address: 0x7f00,
                bytes: vec![SIGTERM as u8, 0, 0, 0]
            }]
        );
        // -1 from init ends every other process, each in turn.
        let (c1, c2) = (fork(&mut state), fork(&mut state));
        assert_eq!(
            syscall(&mut state, SYS_KILL, [0xffff_ffff, SIGKILL, 0, 0, 0, 0]),
            [Action::Reap(c1), Action::Reap(c2), Action::Return(0)]
        );
        assert!(state.procs.is_empty());
    }

    #[test]
    fn ending_a_parent_gives_its_children_to_init() {
        let mut state = state();
        // Init waits for A; A forks B and waits for it; B runs.
        let a = run_child(&mut state);
        let b = fork(&mut state);
        assert_eq!(
            syscall(&mut state, SYS_WAIT4, [b as u64, 0, 0, 0, 0, 0]),
            [Action::Switch { pid: b, save: true }]
        );
        assert_eq!((state.pid, state.ppid), (b, a));
        // B ends A, which init then may collect; B is init's now.
        assert_eq!(
            syscall(&mut state, SYS_KILL, [a as u64, SIGKILL, 0, 0, 0, 0]),
            [Action::Reap(a), Action::Return(0)]
        );
        assert_eq!(state.ppid, 1);
        assert_eq!(
            state.zombies,
            [Zombie {
                pid: a,
                ppid: 1,
                status: SIGKILL as u16,
                pgid: 0
            }]
        );
        // When B exits, init runs and collects A.
        assert_eq!(
            syscall(&mut state, SYS_EXIT, [0; 6]),
            collected(SIGKILL as u16)
        );
    }

    #[test]
    fn ignoring_a_signal_discards_it_while_pending() {
        let mut state = state();
        run_child(&mut state);
        let term = 1u64 << (SIGTERM - 1);
        let chld = 1u64 << (SIGCHLD - 1);
        state.blocked = term | chld;
        syscall(&mut state, SYS_KILL, [0, SIGTERM, 0, 0, 0, 0]);
        syscall(&mut state, SYS_KILL, [0, SIGCHLD, 0, 0, 0, 0]);
        assert_eq!(state.signals, term | chld);
        // A handler keeps it pending; SIG_IGN discards it, blocked though
        // it is; so does SIGCHLD's default action, which ignores it.
        set_handler(&mut state, SIGTERM, 0x40_1234);
        assert_eq!(state.signals, term | chld);
        set_handler(&mut state, SIGTERM, SIG_IGN);
        set_handler(&mut state, SIGCHLD, 0);
        assert_eq!(state.signals, 0);
        // Back to the default, then unblocked: nothing ends the process.
        set_handler(&mut state, SIGTERM, 0);
        state.blocked = 0;
        assert_eq!(
            syscall(&mut state, SYS_KILL, [0, 0, 0, 0, 0, 0]),
            [Action::Return(0)]
        );
        assert_ne!(state.pid, 1);
    }

    #[test]
    fn restoring_the_default_action_of_a_pending_signal_ends_the_process() {
        let mut state = state();
        run_child(&mut state);
        // A handled signal, pending, not yet delivered.
        state.sigactions[(SIGTERM - 1) as usize].handler = 0x40_1234;
        state.signals = 1 << (SIGTERM - 1);
        syscall(&mut state, SYS_RT_SIGACTION, [SIGTERM, 0x1000, 0, 8, 0, 0]);
        let bytes = action_bytes(0, 0, 0, 0);
        assert_eq!(copied_in(&mut state, &bytes), collected(SIGTERM as u16));
    }

    #[test]
    fn execve_resetting_a_handler_ends_the_process_by_a_pending_signal() {
        let (mut state, _) = exec_state();
        let program = elf();
        let run = |state: &mut KernelState| {
            execve(state, b"/bin/prog", 0, 0);
            copied_in(state, &program[..64]);
            copied_in(state, &program[64..120])
        };
        // A process other than init ends by it, its program loaded.
        run_child(&mut state);
        state.sigactions[(SIGTERM - 1) as usize].handler = 0x40_1234;
        state.signals = 1 << (SIGTERM - 1);
        assert_eq!(run(&mut state), collected(SIGTERM as u16));
        // Init discards the signal, which the reset leaves with the default
        // action, and starts the program.
        state.sigactions[(SIGTERM - 1) as usize].handler = 0x40_1234;
        state.signals = 1 << (SIGTERM - 1);
        let actions = run(&mut state);
        assert!(
            matches!(actions.last(), Some(Action::Exec { .. })),
            "{actions:?}"
        );
        assert_eq!(state.signals, 0);
    }

    const SIGUSR2: u64 = 12;

    /// Sets signal `sig`'s action to `handler` with `flags` and `mask`, and
    /// restorer 0x40_5678.
    fn set_action(state: &mut KernelState, sig: u64, handler: u64, flags: u64, mask: u64) {
        syscall(state, SYS_RT_SIGACTION, [sig, 0x1000, 0, 8, 0, 0]);
        let bytes = action_bytes(handler, flags, 0x40_5678, mask);
        assert_eq!(copied_in(state, &bytes), [Action::Return(0)]);
    }

    #[test]
    fn a_caught_signal_runs_its_handler_on_the_way_back_to_user_code() {
        let mut state = state();
        set_action(&mut state, SIGUSR1, 0x40_1234, 0, 1 << 2);
        // The call returns 0, then the handler runs: the signal is no longer
        // pending, and its mask, with the signal, is blocked.
        assert_eq!(
            syscall(&mut state, SYS_KILL, [1, SIGUSR1, 0, 0, 0, 0]),
            [
                Action::Return(0),
                Action::Deliver {
                    sig: SIGUSR1,
                    handler: 0x40_1234,
                    restorer: 0x40_5678,
                    mask: 0,
                    info: false
                }
            ]
        );
        assert_eq!(state.signals, 0);
        assert_eq!(state.blocked, 1 << 2 | 1 << (SIGUSR1 - 1));
        // The frame is written; the handler runs.
        assert_eq!(step(&mut state, Event::Copied { len: SIGFRAME_SIZE }), []);
        assert_eq!(state.pending, Pending::Nothing);
    }

    #[test]
    fn caught_signals_stack_their_frames_and_obey_their_flags() {
        let mut state = state();
        // SA_NODEFER leaves the signal unblocked; SA_RESETHAND gives it back
        // its default action; SA_SIGINFO asks for the siginfo.
        set_action(&mut state, SIGUSR1, 0x40_1000, SA_NODEFER | SA_RESETHAND, 0);
        set_action(&mut state, SIGUSR2, 0x40_2000, SA_SIGINFO, 0);
        state.blocked = 1 << (SIGUSR1 - 1) | 1 << (SIGUSR2 - 1);
        syscall(&mut state, SYS_KILL, [1, SIGUSR1, 0, 0, 0, 0]);
        syscall(&mut state, SYS_KILL, [1, SIGUSR2, 0, 0, 0, 0]);
        // Unblocking both delivers the lower first, then, once its frame is
        // written, the other.
        let unblock = 1u64 << (SIGUSR1 - 1) | 1 << (SIGUSR2 - 1);
        syscall(
            &mut state,
            SYS_RT_SIGPROCMASK,
            [SIG_UNBLOCK, 0x1000, 0, 8, 0, 0],
        );
        assert_eq!(
            copied_in(&mut state, &unblock.to_le_bytes()),
            [
                Action::Return(0),
                Action::Deliver {
                    sig: SIGUSR1,
                    handler: 0x40_1000,
                    restorer: 0x40_5678,
                    mask: 0,
                    info: false
                }
            ]
        );
        assert_eq!(state.blocked, 0);
        assert_eq!(state.sigactions[(SIGUSR1 - 1) as usize].handler, 0);
        assert_eq!(
            step(&mut state, Event::Copied { len: SIGFRAME_SIZE }),
            [Action::Deliver {
                sig: SIGUSR2,
                handler: 0x40_2000,
                restorer: 0x40_5678,
                mask: 0,
                info: true
            }]
        );
        assert_eq!(state.blocked, 1 << (SIGUSR2 - 1));
    }

    #[test]
    fn a_frame_that_cannot_be_written_ends_the_process_by_sigsegv() {
        let mut state = state();
        run_child(&mut state);
        set_action(&mut state, SIGUSR1, 0x40_1234, 0, 0);
        state.blocked = 1 << (SIGUSR1 - 1);
        syscall(&mut state, SYS_KILL, [0, SIGUSR1, 0, 0, 0, 0]);
        // A blocked caught signal waits; unblocked, it runs.
        let set = 1u64 << (SIGUSR1 - 1);
        syscall(
            &mut state,
            SYS_RT_SIGPROCMASK,
            [SIG_UNBLOCK, 0x1000, 0, 8, 0, 0],
        );
        assert!(matches!(
            copied_in(&mut state, &set.to_le_bytes()).as_slice(),
            [Action::Return(0), Action::Deliver { .. }]
        ));
        assert_eq!(
            step(&mut state, Event::Copied { len: 100 }),
            collected(SIGSEGV as u16)
        );
    }

    #[test]
    fn rt_sigreturn_restores_the_mask_the_frame_saved() {
        let mut state = state();
        run_child(&mut state);
        set_action(&mut state, SIGUSR1, 0x40_1234, 0, 1 << (SIGUSR2 - 1));
        set_action(&mut state, SIGUSR2, 0x40_2000, 0, 0);
        syscall(&mut state, SYS_KILL, [0, SIGUSR1, 0, 0, 0, 0]);
        step(&mut state, Event::Copied { len: SIGFRAME_SIZE });
        // SIGUSR2 arrives while the handler runs, which blocks it.
        assert_eq!(
            syscall(&mut state, SYS_KILL, [0, SIGUSR2, 0, 0, 0, 0]),
            [Action::Return(0)]
        );
        // rt_sigreturn: the registers come back with the frame, then the
        // mask it saved, but SIGKILL; SIGUSR2's handler then runs.
        assert_eq!(
            syscall(&mut state, SYS_RT_SIGRETURN, [0; 6]),
            [Action::SigReturn]
        );
        let saved = 1u64 << (SIGKILL - 1);
        assert_eq!(
            copied_in(&mut state, &saved.to_le_bytes()),
            [Action::Deliver {
                sig: SIGUSR2,
                handler: 0x40_2000,
                restorer: 0x40_5678,
                mask: 0,
                info: false
            }]
        );
        assert_eq!(state.blocked, 1 << (SIGUSR2 - 1));
        step(&mut state, Event::Copied { len: SIGFRAME_SIZE });
        // A frame the HAL cannot read back ends the process by SIGSEGV.
        syscall(&mut state, SYS_RT_SIGRETURN, [0; 6]);
        assert_eq!(copied_in(&mut state, &[]), collected(SIGSEGV as u16));
    }

    #[test]
    fn a_parent_gets_sigchld_when_its_child_ends() {
        let mut state = state();
        let chld = 1u64 << (SIGCHLD - 1);
        // With the default action, SIGCHLD is discarded.
        run_child(&mut state);
        syscall(&mut state, SYS_EXIT, [0; 6]);
        step(&mut state, Event::Copied { len: 4 });
        assert_eq!(state.signals, 0);
        // Blocked, it stays pending.
        state.blocked = chld;
        run_child(&mut state);
        syscall(&mut state, SYS_EXIT, [0; 6]);
        step(&mut state, Event::Copied { len: 4 });
        assert_eq!(state.signals, chld);
        // Caught, its handler runs once the wait returns.
        state.blocked = 0;
        state.signals = 0;
        set_action(&mut state, SIGCHLD, 0x40_1234, 0, 0);
        let child = run_child(&mut state);
        assert_eq!(syscall(&mut state, SYS_EXIT, [0; 6]), collected(0));
        assert_eq!(
            step(&mut state, Event::Copied { len: 4 }),
            [
                Action::Return(child as i64),
                Action::Deliver {
                    sig: SIGCHLD,
                    handler: 0x40_1234,
                    restorer: 0x40_5678,
                    mask: 0,
                    info: false
                }
            ]
        );
    }

    #[test]
    fn ending_a_child_by_a_signal_sends_its_parent_sigchld() {
        let mut state = state();
        set_action(&mut state, SIGCHLD, 0x40_1234, 0, 0);
        let child = fork(&mut state);
        // The caller ends its child: its kill returns, then its handler
        // runs.
        assert_eq!(
            syscall(&mut state, SYS_KILL, [child as u64, SIGTERM, 0, 0, 0, 0]),
            [
                Action::Reap(child),
                Action::Return(0),
                Action::Deliver {
                    sig: SIGCHLD,
                    handler: 0x40_1234,
                    restorer: 0x40_5678,
                    mask: 0,
                    info: false
                }
            ]
        );
    }

    #[test]
    fn a_caught_signal_interrupts_wait4() {
        let mut state = state();
        set_action(&mut state, SIGUSR1, 0x40_1234, 0, 0);
        set_action(&mut state, SIGUSR2, 0x40_2000, SA_RESTART, 0);
        let child = run_child(&mut state);
        // The child signals its parent, which waits for it: the parent may
        // run again. Once the child's time slice ends, the wait returns
        // EINTR, then the handler runs.
        assert_eq!(
            syscall(&mut state, SYS_KILL, [1, SIGUSR1, 0, 0, 0, 0]),
            [Action::Return(0)]
        );
        assert_eq!(
            slice(&mut state),
            [
                Action::Switch { pid: 1, save: true },
                Action::Return(-EINTR),
                Action::Deliver {
                    sig: SIGUSR1,
                    handler: 0x40_1234,
                    restorer: 0x40_5678,
                    mask: 0,
                    info: false
                }
            ]
        );
        step(&mut state, Event::Copied { len: SIGFRAME_SIZE });
        syscall(&mut state, SYS_RT_SIGRETURN, [0; 6]);
        copied_in(&mut state, &0u64.to_le_bytes());
        // Waiting again; with SA_RESTART, the wait runs again after the
        // handler.
        assert_eq!(
            syscall(&mut state, SYS_WAIT4, [child as u64, 0, 0, 0, 0, 0]),
            [Action::Switch {
                pid: child,
                save: true
            }]
        );
        syscall(&mut state, SYS_KILL, [1, SIGUSR2, 0, 0, 0, 0]);
        assert_eq!(
            slice(&mut state),
            [
                Action::Switch { pid: 1, save: true },
                Action::Restart,
                Action::Deliver {
                    sig: SIGUSR2,
                    handler: 0x40_2000,
                    restorer: 0x40_5678,
                    mask: 0,
                    info: false
                }
            ]
        );
    }

    #[test]
    fn a_zombie_comes_before_a_caught_signal() {
        let mut state = state();
        set_action(&mut state, SIGUSR1, 0x40_1234, 0, 0);
        let child = run_child(&mut state);
        // The child signals its parent, then exits: the parent collects it,
        // then its handler runs once the wait returns.
        syscall(&mut state, SYS_KILL, [1, SIGUSR1, 0, 0, 0, 0]);
        assert_eq!(syscall(&mut state, SYS_EXIT, [0; 6]), collected(0));
        assert!(matches!(
            step(&mut state, Event::Copied { len: 4 }).as_slice(),
            [Action::Return(r), Action::Deliver { sig: SIGUSR1, .. }] if *r == child as i64
        ));
    }

    /// Starts `rt_sigsuspend` with mask `mask`, and returns what it does once
    /// it has the mask.
    fn sigsuspend(state: &mut KernelState, mask: u64) -> Vec<Action> {
        assert_eq!(
            syscall(state, SYS_RT_SIGSUSPEND, [0x1000, 8, 0, 0, 0, 0]),
            [Action::CopyFromUser {
                address: 0x1000,
                len: 8,
                to: Sink::Kernel
            }]
        );
        copied_in(state, &mask.to_le_bytes())
    }

    #[test]
    fn rt_sigsuspend_returns_eintr_once_a_caught_signal_arrives() {
        let mut state = state();
        // A set of the wrong size; one not all copied.
        assert_eq!(
            syscall(&mut state, SYS_RT_SIGSUSPEND, [0x1000, 4, 0, 0, 0, 0]),
            [Action::Return(-EINVAL)]
        );
        syscall(&mut state, SYS_RT_SIGSUSPEND, [0x1000, 8, 0, 0, 0, 0]);
        assert_eq!(copied_in(&mut state, &[0; 7]), [Action::Return(-EFAULT)]);
        // A caught signal the mask blocks is pending: a mask that does not
        // block it returns EINTR at once, then its handler runs, to restore
        // the mask it replaced.
        set_action(&mut state, SIGUSR1, 0x40_1234, SA_RESTART, 0);
        let usr1 = 1u64 << (SIGUSR1 - 1);
        state.blocked = usr1;
        syscall(&mut state, SYS_KILL, [1, SIGUSR1, 0, 0, 0, 0]);
        assert_eq!(
            sigsuspend(&mut state, 0),
            [
                Action::Return(-EINTR),
                Action::Deliver {
                    sig: SIGUSR1,
                    handler: 0x40_1234,
                    restorer: 0x40_5678,
                    mask: usr1,
                    info: false
                }
            ]
        );
        assert_eq!(state.blocked, usr1);
        step(&mut state, Event::Copied { len: SIGFRAME_SIZE });
        syscall(&mut state, SYS_RT_SIGRETURN, [0; 6]);
        copied_in(&mut state, &usr1.to_le_bytes());
        // None pending: it waits, and its child runs, which signals it; once
        // the child's time slice ends, it returns EINTR, though the action
        // has SA_RESTART, as Linux's ERESTARTNOHAND.
        let child = fork(&mut state);
        assert_eq!(
            sigsuspend(&mut state, 0),
            [Action::Switch {
                pid: child,
                save: true
            }]
        );
        syscall(&mut state, SYS_KILL, [1, SIGUSR1, 0, 0, 0, 0]);
        assert_eq!(
            slice(&mut state),
            [
                Action::Switch { pid: 1, save: true },
                Action::Return(-EINTR),
                Action::Deliver {
                    sig: SIGUSR1,
                    handler: 0x40_1234,
                    restorer: 0x40_5678,
                    mask: usr1,
                    info: false
                }
            ]
        );
    }

    #[test]
    fn rt_sigsuspend_unblocking_a_fatal_signal_ends_the_process() {
        let mut state = state();
        run_child(&mut state);
        let term = 1u64 << (SIGTERM - 1);
        state.blocked = term;
        syscall(&mut state, SYS_KILL, [0, SIGTERM, 0, 0, 0, 0]);
        assert_eq!(sigsuspend(&mut state, 0), collected(SIGTERM as u16));
    }

    #[test]
    fn rt_sigsuspend_alone_sleeps_rather_than_stop_the_kernel() {
        let mut state = state();
        // No other process to run, and no signal pending: the kernel waits,
        // echoing typed bytes, the process sleeping.
        assert_eq!(sigsuspend(&mut state, 0), [Action::Block]);
        assert_eq!(state.pending, Pending::Suspended { saved: 0 });
        assert_eq!(
            step(
                &mut state,
                Event::Input {
                    bytes: b"a".to_vec()
                }
            ),
            [Action::Console(b"a".to_vec()), Action::Block]
        );
    }
}
