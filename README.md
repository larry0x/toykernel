# toykernel

## Objective

toykernel is a kernel for aarch64 (the 64-bit Arm architecture) that runs unmodified Linux binaries. Its first objective:

- boot in a single-core QEMU (Quick Emulator) virtual machine of the `virt` machine type, with a serial terminal only and no graphics;
- run BusyBox's shell, `ash`, interactively;
- run BusyBox's `whoami`, `pwd`, `ls`, and `cat`, with the same output as on Linux.

What sets toykernel apart is that the logic deciding every syscall's result is written as pure functions and proven correct with [Verus](https://github.com/verus-lang/verus), against a formal model of Linux's behaviour.

The code is structured so that support for other hardware, graphics, audio, and networking can be added later. Those are not part of the first objective.

## Architecture

### The core and the HAL

The kernel has two parts:

- **The core** (module `core`) holds every decision the kernel makes: which process runs, what a syscall returns, which frame backs which page, who may open which file. It is safe Rust (`#![forbid(unsafe_code)]`). It makes no I/O (input/output), holds no global state, and touches no hardware register or raw memory. It is the part proven with Verus, and it is unit-tested on the host.
- **The HAL** (hardware abstraction layer, module `hal`) holds everything that touches the hardware: boot code, the exception vectors, context switching, page-table register writes, TLB (translation lookaside buffer) maintenance, device drivers, and every copy of bytes between memory regions. All `unsafe` code and all assembly live here. It is compiled only for the bare-metal target.

The two parts talk through one function, plus data types:

```rust
fn step(state: &mut KernelState, event: Event) -> Vec<Action>;
```

- An `Event` is something that happened: a syscall with its registers, an interrupt, a page fault, a timer tick, or the result of an earlier `Action` (for example, "the copy stopped after 2,000 bytes because of a fault").
- An `Action` is something for the HAL to do: map a page, flush the TLB, copy bytes into user memory, write bytes to the UART (Universal Asynchronous Receiver-Transmitter), switch to a process, or set a process's return value.

`step` takes the state by exclusive reference (`&mut`). While the call runs, nothing else can read or write the state, so the call is equivalent to taking the state and returning the updated one. Verus reasons about it that way: a postcondition relates the state before the call, `old(state)`, to the state after it. The reference spares moving the state into and out of every call, and handing it back on every early return.

Verus proves the `step` implementation against a pure specification, `spec fn spec_step(state, event) -> (state, actions)`, which is the model of Linux's behaviour.

Three rules follow from this split, and are fixed from the first step:

1. **The HAL moves all bytes.** File contents and process memory live in physical frames. The core tracks only ownership, such as "frame 1234 holds bytes 0 to 4,095 of inode 7", and the HAL performs each copy that the core requests.
2. **A copy is planned, attempted, then committed.** A syscall that copies to or from user memory takes at least two steps: the core requests the copy, and the HAL reports how many bytes it copied before any fault. The core then decides the result, for example `-EFAULT` when no byte was copied.
3. **A syscall never sleeps in the middle.** Each syscall either completes in one `step`, or returns an `Action` that blocks the process on a wait queue, and restarts from a defined state when woken.

**Trusted, not proven:** the HAL, the Rust compiler, Verus and its SMT (satisfiability modulo theories) solver Z3, QEMU, and the hardware.

### Code layout

One Cargo package with one binary target:

```plain
src/
  main.rs       // the bare-metal entry point; declares the two modules; an empty `main` on the host
  core.rs       // pure logic and Verus proofs; compiled for the host and for the target
  core/
  hal.rs        // compiled only when target_os = "none"
  hal/
    arch/
      aarch64/  // boot code, linker script, and every other piece of code specific to aarch64
initramfs/
  initramfs.list  // the initramfs's files, which build.rs writes into a cpio archive the kernel embeds
build.rs        // links with the linker script, and writes the initramfs
tests/
  boot.rs       // boot tests: start QEMU, drive the serial terminal, check the output
```

A module named `core` shadows Rust's `core` crate, but only at the root of the crate, `src/main.rs`, where the module is declared. There, the crate is written `::core`. Everywhere else, `core::` still names the crate. A path that resolves to the wrong one fails to compile, so the clash cannot change behaviour silently.

On the host, `cargo clippy`, `cargo test`, and the shared CI jobs build `core` and run its unit tests. The bare-metal build targets `aarch64-unknown-none-softfloat`. That target generates no floating-point or SIMD (single instruction, multiple data) instructions in kernel code, the same rule Linux follows (`-mgeneral-regs-only`). So the floating-point registers hold only user state, saved and restored at context switches.

### Target platform

| Item | Choice |
|---|---|
| Machine | QEMU `virt`, one CPU (central processing unit), 256 MiB of RAM |
| CPU in CI (continuous integration) | `cortex-a72` under TCG (Tiny Code Generator, QEMU's software emulation) |
| CPU on an Apple Silicon Mac | `host` with `-accel hvf` (Apple's Hypervisor.framework) |
| Boot | QEMU loads the kernel as an ELF (Executable and Linkable Format) file with `-kernel`, 2 MiB into RAM; the kernel starts at EL1 (exception level 1) with the MMU (memory management unit) off |
| Serial terminal | PL011 UART at physical address `0x0900_0000`, interrupt ID 33 |
| Interrupt controller | GICv3 (Generic Interrupt Controller, version 3): distributor at `0x0800_0000`, redistributor at `0x080A_0000` |
| Timer | the Arm generic timer's virtual timer, interrupt ID 27 |
| Power-off | PSCI (Power State Coordination Interface) `SYSTEM_OFF`, which makes QEMU exit |
| Paging | 4 KiB pages, 48-bit virtual addresses; user space in `TTBR0_EL1`, the kernel in the upper half in `TTBR1_EL1` |
| Device tree | QEMU puts it, 1 MiB in size, at the start of RAM, `0x4000_0000`; it loads none when the blob does not fit in front of the kernel |
| Kernel command line | the device tree's `/chosen/bootargs`, set by QEMU's `-append` |

The device addresses above are fixed for QEMU `virt`. A comment marks them as a shortcut, to be replaced by device-tree discovery when the kernel supports a second machine.

### The subset of Linux

| Subsystem | Included | Scope |
|---|---|---|
| Architecture layer | Yes | boot, exception vectors, syscall entry, context switch, timer, GICv3 |
| Memory management | Yes | frame allocator, page tables, kernel heap, `brk`, anonymous `mmap`, `munmap`, `mprotect`; `fork` copies the whole address space (copy-on-write is deferred) |
| Processes and scheduling | Yes | `clone` (the `fork` and `vfork` forms), `execve` of static ELF files, `exit_group`, `wait4`, round-robin scheduling with timer preemption |
| Signals | Yes | `rt_sigaction`, `rt_sigprocmask`, `rt_sigreturn`, `kill`, default actions, signal frames, `^C` sending SIGINT |
| VFS (virtual file system) | Yes | inodes, directory entries, file-descriptor tables, path resolution with symlinks, permission checks |
| Filesystems | tmpfs only | filled at boot from a cpio (copy in, copy out) archive built into the kernel |
| TTY (teletypewriter) | Yes | PL011 driver, line discipline (canonical and raw modes, echo, erase, `^C`, `^D`), termios `ioctl`s, sessions, process groups |
| Pipes | Yes | `pipe2` |
| Credentials | Yes | uid, gid, permission bits; everything runs as root (uid 0) at first |
| Block layer, networking, modules, SMP (symmetric multiprocessing), namespaces, cgroups, graphics, audio | No | |

User space is BusyBox 1.37.0, statically linked against musl, from nixpkgs (`legacyPackages.aarch64-linux.pkgsStatic.busybox`, which the Nix binary cache serves). The initramfs holds `/bin/busybox`, symlinks for the applets in use, `/etc/passwd`, `/etc/group`, `/root`, `/tmp`, and `/dev`.

The syscalls to implement are the ones these programs make on Linux, found by running them under `strace -f`. The expected set is about 50 of Linux's roughly 450 on aarch64. Syscalls not implemented return `-ENOSYS`, and the kernel logs each one's number to the serial terminal.

### How each step is checked

- **Proofs:** `just verify` runs Verus over `core`.
- **Lint of the bare-metal build:** `just kernel-lint` runs clippy for the bare-metal target, the only build that includes the HAL.
- **Unit tests:** `cargo test` runs `core`'s tests on the host.
- **Boot tests:** `just kernel-boot-test` boots the kernel in QEMU, types into the serial terminal, and checks the output. Each test ends with the kernel powering off, so QEMU exits with no timeout needed. A test fails if QEMU has not exited after 30 seconds.
- **Differential tests (from step 8):** the same initramfs and the same typed commands run on a real Linux kernel (nixpkgs' aarch64 kernel), and the two outputs must match, after replacing timestamps.

`just ci` runs all of them, and the pre-commit hook runs `just ci`.

When the first process (`init`) exits, the kernel prints `toykernel: init exited with status N` and powers off. Linux panics in that case instead. This difference exists so that boot tests end cleanly.

## Similar projects

As of 2026-12-04:

| Project | Runs Linux binaries | Formally verified | What is verified | Language |
|---|---|---|---|---|
| [Ferrite](https://github.com/lxe/ferrite) | Yes, broadly | No | none | Rust |
| [Asterinas](https://github.com/asterinas/asterinas) with [vostd](https://github.com/asterinas/vostd) | Yes | Partly, in progress | memory safety of OSTD, its small unsafe base: page tables, TLB, boot parameters | Rust, Verus |
| [gVisor](https://github.com/google/gvisor) | Yes (a reimplementation of the Linux syscall interface in user space) | No | none | Go |
| Starnix (Fuchsia), [Maestro](https://github.com/maestro-os/maestro), [Kerla](https://github.com/nuta/kerla), [StarryOS](https://github.com/Starry-OS/StarryOS) | Yes, to varying degrees | No | none | Rust |
| [seL4](https://sel4.systems/) | No (Linux runs only as a guest on top) | Yes | functional correctness, integrity, information flow | C, Isabelle |
| [Atmosphere](https://mars-research.github.io/projects/atmo/) | No (microkernel) | Yes | refinement of a high-level specification, page tables | Rust, Verus |
| [seLe4n](https://sele4n.org/) | No (seL4-style interface) | Yes | invariants, information-flow non-interference | Lean, with a Rust hardware layer |
| Hyperkernel, CertiKOS | No | Yes | functional correctness | C with Z3; C with Coq |
| FSCQ, Yggdrasil, SibylFS | not kernels | Yes | crash safety of filesystems; SibylFS is a formal model of POSIX (Portable Operating System Interface) and Linux filesystem behaviour | Coq; Z3; HOL4 |

**Asterinas with vostd** is the closest project: Rust, Verus, and Linux binary compatibility. Its verification addresses **memory safety**. Asterinas confines all `unsafe` code to OSTD, so proving OSTD sound makes the whole kernel memory-safe through Rust's type system. It does not prove that syscalls behave as Linux specifies. That property, **functional correctness against Linux's behaviour**, is what toykernel proves.

**seLe4n** also splits its kernel into a pure core (Lean) and a hardware layer (Rust). Its core is Lean code, so running it on hardware requires the Lean runtime to work on bare metal, which the stock runtime does not. Its website lists booting on bare metal as unfinished work. It also does not run Linux binaries. toykernel's core is Rust, which compiles for bare metal directly.

**Ferrite** runs far more Linux software than toykernel aims to, but nothing in it is formally verified. It has no pure core: syscall logic and side effects are mixed in the same functions, over shared state behind locks. So applying Verus to it would require restructuring it first.

## Steps

Each step is one pull request against `main` and passes `just ci`. Each step adds core, HAL, proofs, and tests together, and the steps are ordered so that the largest unknowns are faced first: the toolchain (step 0), the interface between the core and the HAL (step 2), and Linux binary compatibility (step 3).

`just kernel-run ARGS` builds the kernel and boots it in QEMU with the serial terminal attached to the current terminal, passing `ARGS` as the kernel command line. To leave QEMU at any time, press `Ctrl-A`, release, then press `X`.

### Step 0: toolchain, boot, and test harness

- **Delivers:** a `kernel` dev shell with Verus, Z3, and QEMU; the justfile recipes `kernel-build`, `kernel-lint`, `kernel-run`, `kernel-boot-test`, and `verify`, with `ci` redefined to include `kernel-lint`, `verify`, and `kernel-boot-test`; a CI job that runs them; the package skeleton; boot assembly (set the stack pointer, zero the BSS (block starting symbol) section, jump to Rust); PL011 output; a panic handler that prints the panic message and powers off; PSCI power-off.
- **Proofs:** one lemma, to show the Verus pipeline works: for every 64-bit address `a`, `align_down(a)` is a multiple of 4,096, is at most `a`, and `a - align_down(a)` is less than 4,096.
- **Boot test:** the output contains `toykernel: booted`, and QEMU exits with status 0.
- **Manual check:** on a Mac with nix installed, in the repository's root folder, run `just kernel-run`. It prints `toykernel: booted`, then `toykernel: powering off`, and returns to the terminal prompt.
- **Settled:** Verus comes from its release zip, pinned in `flake.nix`, which carries the Z3 version it needs (4.16.0). The Rust toolchain is the release that zip was built with, because `rust_verify` links against that release's compiler library. The normal build takes `vstd` (Verus's standard library) from crates.io, at the version of the same date.

### Step 1: physical memory, page tables, kernel heap

- **Delivers:** a device-tree reader for `/memory` and `/chosen/bootargs`; the frame allocator, a bitmap; the kernel running in the upper half, where every physical address `pa` is mapped at `0xFFFF_0000_0000_0000 + pa`; and a kernel heap, so that `alloc`'s `Vec` and `BTreeMap` work. The boot code turns the MMU on with boot page tables that map the first 2 GiB of physical addresses with 1 GiB blocks. Then `core` computes the kernel's page tables, with 4 KiB pages: code read-only and executable, read-only data read-only, all other RAM writable and never executable, and the UART as device memory. `hal` writes them to their frames, switches TTBR1 to them from identity-mapped code, and then turns off TTBR0, whose boot tables would otherwise keep the RAM writable and executable at its physical addresses.
- **Proofs:**
  - The device-tree reader never reads outside the blob, terminates, and returns a command line that lies inside the blob.
  - The allocator's `alloc` returns a frame that was unallocated, and marks exactly that frame allocated, so it never hands out a frame twice. `free` frees only an allocated frame. The allocated and unallocated frames partition the RAM.
  - After `map(vpn, m)` succeeds, `vpn` translates to `m`, and no other page's translation changes. When `map` fails, no translation changes. Translation is defined as the MMU's four-level walk.
  - Encoding a page descriptor, then decoding it, gives back the original mapping; likewise for table descriptors.
  - The kernel's tables translate every frame of the RAM to itself, with the flags its section calls for, and the UART's frame to itself as device memory.
- **Boot tests:** with no command line, the output is exactly `toykernel: booted`, `toykernel: memory: 256 MiB`, `toykernel: heap ok` (printed after allocating, filling, checking, and freeing 1 MiB and a map of 1,000 entries), `toykernel: kernel page tables on: 133 tables`, and `toykernel: powering off`. With `init=/bin/sh hello world`, the output contains `toykernel: command line: init=/bin/sh hello world`.
- **Manual check:** run `just kernel-run`. It prints the five lines above.
- **Settled:** QEMU passes `-append` to an ELF kernel through the device tree's `/chosen/bootargs`. Its device tree is 1 MiB, and it loads none when the blob does not fit in front of the kernel, so the kernel is loaded 2 MiB into RAM.

### Step 2: user mode and the event/action loop

- **Delivers:** the exception vector table; saving and restoring the trap frame; entering EL0 (exception level 0, user mode), with TTBR0 switched to the process's page tables; the `step` loop, with the events `Syscall` and `Copied` and the actions `CopyFromUser`, `Return`, `Exit`, and `Unimplemented`; `write`, `exit`, and `exit_group`; reading user memory with `ldtrb`, which checks EL0's permissions, so that a byte user code may not read, such as one in the kernel, ends the copy instead of crashing it; logging of unimplemented syscalls; and a handler for kernel faults, which names the fault and powers off. The first user program is built-in assembly, copied into a code page at `0x40_0000`, with a stack page below `0x8000_0000`. It checks six outcomes of `write`, and exits with status 0 only if every one was as expected. The kernel parameter `toykernel.selftest=write-text` makes the kernel write to its own code, to check that the page tables forbid it.
- **Proofs:**
  - `step` is total and never panics, for every event.
  - A syscall the kernel lacks is logged, and returns `-ENOSYS`.
  - `write` checks, in Linux's order, that the file descriptor's low 32 bits name 0, 1, or 2 (`-EBADF` otherwise), and that the whole range lies in user space (`-EFAULT` otherwise, with nothing copied). It then returns 0 for a length of 0, and otherwise asks for a copy of the range, cut to `MAX_RW_COUNT` bytes. After the copy, it returns the bytes copied, never more than it asked for, or `-EFAULT` if it copied none.
  - `exit` and `exit_group` end the process with the low byte of their argument.
  - The first process's page tables map its code page, executable by user code, and its stack page, writable by user code, and nothing else.
- **Boot tests:** with no command line, the output is exactly the four lines of step 1's boot, then `hello from EL0`, `ok` (from a `write` cut short by a fault), `toykernel: unimplemented syscall 999`, `toykernel: init exited with status 0`, and `toykernel: powering off`. With `toykernel.selftest=write-text`, the output contains `toykernel: kernel fault: permission fault at level 3`.
- **Manual check:** run `just kernel-run`. It prints the lines above. Then run `just kernel-run toykernel.selftest=write-text`. It prints `toykernel: writing to the kernel's code`, then the permission fault, then `toykernel: powering off`.

### Step 3: ELF loading and process start: BusyBox `echo`

- **Delivers:**
  - An ELF parser for static aarch64 executables. A loader that maps their segments and a 256 KiB stack below `0xFFFF_FFFF_F000`. The initial stack: argc, argv, envp, and the auxiliary vector (`AT_PHDR`, `AT_PHENT`, `AT_PHNUM`, `AT_PAGESZ`, `AT_BASE`, `AT_FLAGS`, `AT_ENTRY`, `AT_UID`, `AT_EUID`, `AT_GID`, `AT_EGID`, `AT_HWCAP`, `AT_CLKTCK`, `AT_SECURE`, `AT_RANDOM`, `AT_EXECFN`).
  - The command line read by Linux's rules: `init=` names the program; a word without `=` becomes an argument; `NAME=VALUE` becomes an environment variable unless `NAME` holds a `.`; everything after `--` becomes an argument.
  - The syscalls the C library and BusyBox make to start and to write: `brk`, anonymous `mmap`, which takes the lowest free addresses so that freed ones are reused, `munmap`, `set_tid_address`, `getuid`, `geteuid`, `getgid`, `getegid`, `setuid`, `setgid`, `rt_sigprocmask`, `writev`, and `ioctl`'s `TIOCGWINSZ`, which reports no rows and no columns, as Linux's serial console does. New pages are zeroed before user code sees them.
  - User access to the floating-point registers, and to the cache instructions Linux allows (`DC ZVA`, `CTR_EL0`, cleaning by address).
  - BusyBox 1.37.0, statically linked against musl, built into the kernel as `/bin/busybox`, until step 4b brings the initramfs. Without `init=`, the kernel still runs step 2's test program.
- **Proofs:**
  - The ELF parser never reads outside the file. Every segment it accepts lies inside the file and inside user space, and no two share a page.
  - The loader maps each page to its own frame, and no page's copy runs past its frame or past the file.
  - The initial stack's pointer is 16-byte aligned, and the image fits in the stack. Each pointer points to its argument or variable, followed by a zero byte. The auxiliary vector is in place, ending with `AT_NULL`. (Verus caught a word count two short, which would have put the last words over the strings.)
  - A successful `map` maps a page that was unmapped. `unmap` leaves its page unmapped, and no other page's translation changes.
  - `brk`, `mmap`, and `munmap` end with a return. Every page they newly map was unmapped, and its frame is zeroed first. A successful `mmap` returns pages no mapping used.
  - `writev` follows Linux: `EBADF`, then `EINVAL` for more than 1,024 segments, then `EFAULT` for an array outside user space. A negative length gives `EINVAL`. The first segment outside user space gives `EFAULT`, and a later one ends the list. The total is cut to `MAX_RW_COUNT`, and the call stops at the first short copy. Each segment copied lies in user space.
  - `setuid` and `setgid` follow Linux for root and for other users; `rt_sigprocmask` applies `SIG_BLOCK`, `SIG_UNBLOCK`, and `SIG_SETMASK`, never blocks SIGKILL or SIGSTOP, and returns the old mask.
- **Boot tests:** with `init=/bin/busybox echo hello from busybox`, the output contains `hello from busybox`, then `toykernel: init exited with status 0`, and no unimplemented syscall. With `init=/bin/busybox seq 3`, which writes through the C library's buffered output, the output contains `1`, `2`, `3`, then the same exit line.
- **Manual check:** run `just kernel-run init=/bin/busybox echo hello from busybox`. It prints `hello from busybox`, then `toykernel: init exited with status 0`.
- **Moved to step 6:** saving and restoring `TPIDR_EL0` and the floating-point registers, which nothing but the one process uses until then; and `mprotect`, which no program has needed yet.

### Step 3a: frame ownership and isolation

- **Delivers:** a process's memory accounts for every frame. Each allocated frame is the kernel's (its image, its page tables, the device tree), one of the process's page tables', or one user page's. Every mapping and unmapping goes through `Memory`'s two primitives, `map_page` and `unmap_page`, including loading a process. The invariants bound every collection that grows from user input: the reserved ranges, the page tables, and `writev`'s segments.
- **Proofs:**
  - Isolation: a user page maps an allocated frame that is neither the kernel's nor a page table's, and no two pages share a frame.
  - No frame leaks: every allocated frame is the kernel's, a table's, or a page's, after every operation, including a failed one. The frames the kernel held when the process's memory was made stay untouched.
  - The page tables' frames are distinct, and the frames `map` takes are exactly the frames of the tables it adds. A failed `kernel_tables` leaves the frame allocator as it was.
  - The reserved ranges number at most `MAX_RESERVATIONS`, the page tables at most `MAX_TABLES` plus three, and `writev`'s segments at most 1,024.
- **Checks:** the boot tests and the manual checks of steps 0 to 3 still pass. As controls, removing `mmap`'s check on the number of reservations, or the frame `unmap_page` frees, makes Verus reject the code.

### Step 3b: full specifications for the memory syscalls, `writev`, and the device tree

- **Delivers:** stronger specifications, and the code changes they forced.
- **Proofs:**
  - `brk` returns the new break. Refused, it changes nothing. Moved, it maps the pages between the old and the new end of the heap, each to a zeroed frame as heap, or unmaps them, and changes no other page.
  - `mmap` returns Linux's errors in Linux's order, changing nothing. On success, the pages from the returned address, for the length asked, were unmapped, and each now maps a zeroed frame with exactly the flags `prot` asks for, or stays unmapped for no access. No other page changes.
  - `munmap` returns `EINVAL` or `ENOMEM`, changing nothing, or unmaps exactly its range's pages.
  - Reservations: `mmap` never returns a reserved page; for no access, it reserves exactly its range; `munmap` releases exactly its range; every other call, and every failure, leaves every page's reservation as it was.
  - `writev` keeps exactly the segments Linux's rules keep (a segment outside user space ends the list; each is cut so the total stays within `MAX_RW_COUNT`; an empty one is skipped), returns `EINVAL` for a negative length and `EFAULT` for a first segment outside user space, and writes exactly that list.
  - The device-tree reader reads every property value through `read_value`, which never reads past the value's declared length.
- **Checks:** the boot tests and manual checks of steps 0 to 3 still pass. As a control, making `mmap` also unmap an unrelated page makes Verus reject the code.

### Later: page tables against the MMU's walk

Prove that the MMU's four-level walk over the descriptors the HAL writes to the tables' frames equals `translate`. Step 3a's distinct table frames are what this proof needs.

### Step 4a: the file system's core: cpio, the tree, permissions, path resolution

- **Delivers:** a reader for cpio archives in the newc format; the file tree, filled from the archive, with directories, regular files, symlinks, and character devices; Linux's permission check; path resolution.
- **Proofs:**
  - The cpio reader reads at most `MAX_ENTRIES` entries, never reads past the archive's end, and every entry's name and data lie in the archive.
  - The permission check computes the specification of Linux's `generic_permission`: the owner's bits for the owner, the group's for the group, the others' for everyone else; root may do anything but execute a file with no execute bit. Clearing permission bits never grants access.
  - The tree's invariant: at most `MAX_INODES` inodes; every directory entry names an existing inode, with a name that is unique in its directory, not empty, at most `NAME_MAX` bytes, without `/` or a zero byte, and neither `.` nor `..`; every directory's parent is a directory one level shallower, the root being its own parent at depth 0, so following parents always reaches the root. Every regular file's data lies in the archive.
  - Path resolution terminates, giving up with `ELOOP` after 40 symlinks, and returns only `ENOENT`, `EACCES`, `ENOTDIR`, `ENAMETOOLONG`, or `ELOOP` as errors; `ENAMETOOLONG` for a path of `PATH_MAX` bytes or more. The inode it returns exists, and is not a symlink when following. It is reached by a walk from the root (an absolute path) or the current directory (a relative one). Each step of the walk looks up the next pending component of the path in a directory that grants search permission: `.` is the directory itself, `..` its parent (so `..` at `/` stays at `/`), any other name an entry of the directory. Following a symlink puts its target's components in front of the pending ones, and the next step starts at the root (an absolute target) or the symlink's directory (a relative one). No component is left pending at the end.
  - Each step's errors are exactly Linux's, in Linux's order: `ENOTDIR` for a non-directory, then `EACCES` without search permission, then `ENAMETOOLONG` for a name over `NAME_MAX` bytes, then `ENOENT` when no entry has the name.
- **Checks:** unit tests resolve absolute and relative paths, `.` and `..`, symlinks relative and absolute, followed or not, with a trailing `/`, chains of 40 and 41 symlinks, and each error; and build trees from bad archives, including a hard link, which the tree refuses. As controls, removing the search-permission check, continuing a relative symlink from the symlink instead of its directory, adding an entry without checking its name is new, returning the starting directory for every path, or following a symlink without looking up its target's components, makes Verus reject the code.

### Step 4b: the initramfs, and init loaded from it

- **Delivers:** `initramfs/initramfs.list`, a file list in the format of Linux's `gen_init_cpio`, from which `build.rs` writes a newc archive that the kernel embeds in place of BusyBox. It holds `/bin/busybox` with symlinks for the applets in use, `/dev/console`, `/etc/passwd`, `/etc/group`, `/root`, and `/tmp`. At boot, the kernel builds the file tree from it, and looks up `init=` in it as `execve` would, as root.
- **Proofs:** `Fs::open_exec` returns only a regular file that the caller may execute, which the path resolves to, following a final symlink, by a walk of its components (step 4a's `resolved`). Its errors are path resolution's, or `EACCES` for a file that is not regular or not executable.
- **Boot tests:** step 3's tests still pass, with BusyBox now from the initramfs. With `init=/bin/echo hello through a symlink`, the output contains `hello through a symlink`, then the exit line. With `init=/bin/nope`, the kernel panics with `cannot run init /bin/nope: error 2` (`ENOENT`); with `init=/etc/passwd`, with error 13 (`EACCES`).
- **Manual check:** run `just kernel-run init=/bin/echo hi`. It prints `toykernel: initramfs: 16 inodes`, `hi`, then the exit line.

### Step 4c: file descriptors, `open`, `read`: BusyBox `cat`

- **Delivers:** the file tree, the initramfs's length, a file-descriptor table, and a current directory in the core's state; init starts with `/dev/console` open for reading and writing on descriptors 0 to 2, as Linux opens it. `openat`, `close`, `read`, `lseek`, `dup`, `dup3`, and `fcntl` (`F_DUPFD`, `F_DUPFD_CLOEXEC`, `F_GETFD`, `F_SETFD`, `F_GETFL`, `F_SETFL`); `write`, `writev`, and `ioctl` through the descriptor table. A new action copies file data from the initramfs to user memory, so it never passes through the core.
- **Proofs:**
  - The descriptor table: both tables have 1,024 slots; every open descriptor refers to an open file, and every open file has a descriptor referring to it, so closing the last one frees it. Opening takes the lowest closed descriptor, and `F_DUPFD` the lowest from its minimum. After `dup3(a, b)`, `b` refers to the open file `a` does, sharing its offset. Each operation changes no other descriptor, and every failure changes nothing.
  - `openat` copies in the path, up to `PATH_MAX` bytes: `EFAULT` without a zero byte before a fault, `ENAMETOOLONG` without one in `PATH_MAX` bytes, `ENOENT` for an empty path. Then `EMFILE` with every descriptor open; then, for a relative path, `dirfd` must be `AT_FDCWD` (`EBADF`) or a directory (`ENOTDIR`). On success, a walk of the path's components (step 4a's `resolved`) reaches the inode, Linux's checks accept it in Linux's order (`EEXIST`, `EISDIR`, `ENOTDIR`, `ELOOP`, `EROFS`, `EACCES`, `ENXIO`), and it is open on the lowest closed descriptor, at offset 0.
  - `read` returns `EBADF`, `EFAULT`, or `EISDIR` as Linux does; otherwise it copies the file's bytes from the open file's offset: at most the bytes asked, at most `MAX_RW_COUNT`, none past the end. After the copy, it returns the bytes copied and sets the offset past them, from where the read started, as Linux does; `EFAULT` if none were copied.
  - `lseek` sets the offset from the start, the current offset, or the end; `ESPIPE` on the console; `EINVAL` for a negative result or a bad base.
  - Only the console is ever open for writing, so `write` and `writev` reach the console only.
- **Boot tests:** with `init=/bin/cat /etc/passwd /etc/group`, the output contains both files, then `toykernel: init exited with status 0`. With `init=/bin/cat /etc/nope`, it contains `cat: can't open '/etc/nope': No such file or directory`, and the exit status is 1.
- **Checks:** unit tests open, read, seek, and close a file, and check each refusal of `openat`, `dup3`, and `fcntl`. As controls, copying from the file's start instead of its offset, leaving the offset after a read, skipping `openat`'s permission check, or letting `write` use a descriptor open only for reading, makes Verus reject the code.
- **Manual check:** run `just kernel-run init=/bin/cat /etc/passwd`. It prints `root:x:0:0:root:/root:/bin/sh`, then the exit line.

### Step 4d: metadata and directories: BusyBox `ls`

- **Delivers:** `fstat`, `newfstatat`, and `getdents64`; `file::lookup`, which the `*at` syscalls share: `dirfd` for a relative path, `AT_EMPTY_PATH` for `dirfd` itself, and `AT_SYMLINK_NOFOLLOW`. `stat` reports tmpfs's link counts (2 plus the subdirectories, for a directory) and directory sizes (20 bytes per entry, with `.` and `..`), blocks (whole pages for a regular file, a page for a symlink whose target and zero byte exceed 128 bytes, none otherwise), inode numbers from 1 at the root, and times 0, as the archive has them.
- **Proofs:**
  - `stat` produces exactly `stat_bytes`: the 128 bytes of aarch64's `struct stat`, field by field.
  - `getdents64` produces exactly `dents`: from the open file's position, the records of `.`, `..`, then the directory's entries in the order they were added, each whole, each with its inode number, the position after it, its length (a multiple of 8), its type, and its name with a zero byte, until the next would not fit. It returns `EINVAL` when the first does not fit, 0 at the end, and `ENOTDIR` for a file. The offset moves past the records only once their copy completes; a short copy is `EFAULT` and leaves it.
  - `newfstatat` copies in its path as `openat` does; `ENOENT` for an empty one unless `AT_EMPTY_PATH`; `EINVAL` for another flag; then `file::lookup`: `EBADF` or `ENOTDIR` for `dirfd`, or a walk of the path's components (step 4a's `resolved`), following a final symlink unless `AT_SYMLINK_NOFOLLOW`. A short copy of the record is `EFAULT`.
- **Boot tests:** with `init=/bin/ls /`, the output lists `bin   dev   etc   root  tmp`. With `init=/bin/ls -l /etc`, it lists `group` and `passwd`, mode `-rw-r--r--`, owned by `root`, of 10 and 30 bytes. With `init=/bin/ls -la /dev`, it lists `console` as `crw-------`, device `5,   1`, and `..` with 7 links.
- **Checks:** unit tests decode `stat` records and `getdents64` records independently, from Linux's layouts, including a buffer that holds two records at a time, which lists each entry once; and check each error. As controls, writing the group where the owner goes, giving a record the wrong next position, listing the entries of other directories, or moving the offset after a short copy, makes Verus reject the code.
- **Manual check:** run `just kernel-run init=/bin/ls -l /etc`. It lists `group` and `passwd`, then the exit line.

### Step 4e: the current directory and symlinks: BusyBox `pwd`

- **Delivers:** `getcwd`, `chdir`, `readlinkat`, and `faccessat`.
- **Proofs:** `getcwd` returns a path whose components lead from the root to the current directory, entry by entry. `chdir` changes the current directory only to a directory that path resolution reaches. `readlinkat` returns a symlink's target, cut to the buffer's size.
- **Boot tests:** with `init=/bin/pwd`, the output is `/`. With `init=/bin/ls -l /bin`, each applet's symlink shows `-> busybox`.
- **Manual check:** run `just kernel-run init=/bin/ls -l /bin`. It lists `busybox` and its symlinks, then the exit line.

### Step 5: terminal input: interrupts, line discipline, blocking

- **Delivers:** the GICv3 driver; PL011 receive interrupts; the TTY line discipline in canonical mode (echo, erase with `0x7f` and `0x08`, `^U`, `^D`); termios `ioctl`s (`TCGETS`, `TCSETS`, `TCSETSW`, `TCSETSF`, `TIOCGWINSZ`, `TIOCSWINSZ`); blocking `read`, using the block and wake actions; an idle loop that waits with `wfi`.
- **Proofs:** the line delivered equals the typed input with each erase applied, as defined by a reference function. In canonical mode, `read` returns at most one line. No typed byte is lost or duplicated. A blocked process does not run until woken.
- **Boot test:** with `init=/bin/busybox cat`, typing `abc` then Enter shows `abc` twice: once as echo, once from `cat`. Typing `^D` makes `cat` exit, then `toykernel: init exited with status 0`.
- **Manual check:** run `just kernel-run init=/bin/busybox cat`. Type `hello`, press Enter, and check that `hello` appears twice. Press `Ctrl-D`, and check for the exit line.

### Step 6: processes: timer, scheduler, `fork`, `execve`, `wait4`

- **Delivers:** timer interrupts; saving and restoring each process's `TPIDR_EL0` and floating-point registers; `mprotect`; round-robin preemptive scheduling; `clone` in its `fork` and `vfork` forms; `execve` replacing a running process; `wait4`; zombie processes and reaping; reparenting orphans to `init`; `getpid`, `getppid`, `gettid`; `rt_sigaction` and `rt_sigprocmask` recording handlers and masks (delivery comes in step 7); `nanosleep`, `clock_nanosleep`, `clock_gettime`; `uname`; `getuid`, `geteuid`, `getgid`, `getegid`.
- **Proofs:** every process except `init` has a living parent; reparenting on exit keeps this true; after `wait4` reaps a child, the child is gone. `wait4` encodes the exit status as Linux does. With $N$ runnable processes and a time slice of $q$ ticks, every runnable process runs within $N \cdot q$ ticks. Every frame has exactly one owner.
- **Boot tests:** with `init=/bin/sh -c "echo parent; /bin/echo child; exit 3"`, the output contains `parent`, `child`, then `toykernel: init exited with status 3`. With `init=/bin/sh -c "sleep 1; echo done"`, `done` appears no earlier than 1 second after boot.
- **Manual check:** run `just kernel-run init=/bin/sh -c "echo parent; /bin/echo child; exit 3"`. It prints those lines, then `toykernel: init exited with status 3`.

### Step 7: interactive shell: signals and job control

- **Delivers:** signal delivery (the signal frame on the user stack, `SA_RESTORER`, `rt_sigreturn`); default actions; `kill`; sessions and process groups (`setsid`, `setpgid`, `getpgid`, `TIOCSCTTY`, `TIOCSPGRP`, `TIOCGPGRP`); `^C` sending SIGINT to the foreground process group; raw mode (`VMIN`, `VTIME`) for `ash`'s line editing. With no `init=`, the kernel runs `/bin/sh`.
- **Proofs:** a blocked (masked) signal is never delivered. `rt_sigreturn` restores exactly the context saved in the signal frame. A signal sent to a process group reaches exactly that group's members. `^C` signals only the foreground group.
- **Boot test:** at the prompt, typing `echo hi` prints `hi`. Typing `sleep 100`, then `^C`, returns to the prompt within 2 seconds. Typing `exit` prints `toykernel: init exited with status 0`.
- **Manual check:** run `just kernel-run`. A prompt ending in `#` followed by a space appears. Type `echo hi`, press Enter, check for `hi`. Type `sleep 100`, press Enter, press `Ctrl-C`, and check that the prompt returns. Type `exit`, press Enter, and check for the exit line.

### Step 8: target utilities, pipes, and differential testing

- **Delivers:** `pipe2`; whatever syscalls `whoami`, `pwd`, `ls -l`, and `cat` still need, found with `strace -f` on Linux; the differential test harness, which boots nixpkgs' aarch64 Linux kernel with the same initramfs and compares outputs.
- **Proofs:** bytes read from a pipe are a prefix of the bytes written to it, with nothing lost or duplicated.
- **Boot and differential tests:** at the prompt, each of these must match Linux's output: `whoami` (prints `root`), `pwd` (prints `/`), `cd /etc` then `pwd` (prints `/etc`), `ls /`, `ls -l /etc`, `cat /etc/passwd`, `ls / | cat`.
- **Manual check:** run `just kernel-run`. At the prompt, type each command above, pressing Enter after each, and compare with the outputs listed.

## Progress

| Step | Status |
|---|---|
| 0: toolchain, boot, and test harness | done |
| 1: physical memory, page tables, kernel heap | done |
| 2: user mode and the event/action loop | done |
| 3: ELF loading and process start | done |
| 3a: frame ownership and isolation | done |
| 3b: full specifications | done |
| 4a: the file system's core | done |
| 4b: the initramfs | done |
| 4c: file descriptors, `open`, `read` | done |
| 4d: metadata and directories | done |
| 4e: the current directory and symlinks | not started |
| 5: terminal input | not started |
| 6: processes | not started |
| 7: interactive shell | not started |
| 8: target utilities and differential testing | not started |
