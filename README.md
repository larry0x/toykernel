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

## Plan

The steps, each with its deliverables, proofs, and checks, and the progress so far, are in [`PLAN.md`](PLAN.md).

## License

(c) 2026 larry0x, licensed under the [Apache-2.0](LICENSE) license.
