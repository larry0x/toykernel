# toykernel's plan

The steps that build toykernel, in order, each with what it delivers, what Verus proves, and how it is checked. [`README.md`](README.md) describes the objective, the architecture, the target platform, and the checks every step runs.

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
- **Manual check:** run `just kernel-run init=/bin/echo hi`. It prints `toykernel: initramfs: 19 inodes`, `hi`, then the exit line.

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

- **Delivers:** `getcwd`, `chdir`, `readlinkat`, and `faccessat`; `Fs::path_of`, a directory's path, found by walking up through its parents.
- **Proofs:**
  - `getcwd` returns `/`, or `/` and the names that lead from the root to the current directory, separated by `/`; the path's components (step 4a's `components`) are exactly those names, and each is the entry of the directory the one before found (`Fs::leads`). `ENAMETOOLONG` past `PATH_MAX`, `ERANGE` for a smaller buffer, and `EFAULT` for a short copy. The walk up ends because each parent is one level shallower.
  - `chdir` copies in its path, as `openat` does, and changes the current directory only to a directory that path resolution reaches and that grants search permission: `ENOTDIR` and `EACCES` otherwise, leaving it. No other event changes the current directory.
  - `readlinkat` returns `EINVAL` for a size of 0 or a negative one, before its path; then, not following a final symlink, a symlink's target, cut to the size; otherwise `ENOENT` for an empty path and `EINVAL` for another.
  - `faccessat` returns `EINVAL` for a mode bit other than `R_OK`, `W_OK`, and `X_OK`; then checks with the real user and group IDs, as Linux does: 0 for `F_OK`, `EROFS` to write anything but a device, as the tree is read-only, and `EACCES` unless the mode bits allow.
  - A directory entry names every inode but the root (`Fs::named_all`). It is a predicate of its own, beside `Fs::wf`: inside `Fs::wf`, its quantifier made path resolution's proof exceed Verus's resource limit, even at eight times the default.
- **Boot tests:** with `init=/bin/pwd`, the output is `/`. With `init=/bin/ls -l /bin`, each applet's symlink shows `-> busybox`.
- **Checks:** unit tests change directory and read the path back, read a symlink into a buffer too small, check each error, and check `faccessat` after `setuid`. As controls, writing `getcwd`'s names in reverse, skipping `chdir`'s permission check, checking `faccessat` with the effective IDs, or ignoring `readlinkat`'s size, makes Verus reject the code.
- **Manual check:** run `just kernel-run init=/bin/ls -l /bin`. It lists `busybox` and its symlinks, each `-> busybox`, then the exit line.

### Step 5a: the terminal's core: line discipline and termios

- **Delivers:** `Tty`, the line discipline in canonical mode, as Linux's `n_tty`: carriage return read as newline, echo (control characters as `^X`), erase with the erase character (DEL by default; a tab erased back to the column where it began, taking the line to begin at column 0 until step 5b tracks it), kill (`^U`, erased on the screen only with `ECHOK`, `ECHOKE`, and `ECHOE`), end of file (`^D`), newline, and output processing of the echo (newline written as carriage return and newline); within Linux's 4,096-byte buffer. The console's `Tty` in the kernel's state, with the termios `ioctl`s: `TCGETS`, `TCSETS`, `TCSETSW`, `TCSETSF` (which also flushes input), `TIOCGWINSZ`, and `TIOCSWINSZ`. No interrupt delivers input yet: step 5b does.
- **Linux's behaviour, where the earlier plan differed:** only the erase character erases. `0x08` erases only if a program sets it as the erase character; by default it is an ordinary byte, echoed `^H`.
- **Proofs:**
  - `cook` specifies exactly what each typed byte does to the line being edited and the completed lines, and what it echoes; `Tty::input` follows it, and `Tty::read` takes the start of the oldest completed line, up to the bytes asked: at most one line. An empty completed line is an end of file: it gives no byte.
  - A ghost record of every byte that entered a completed line equals the bytes `read` took, or a flush discarded, followed by the bytes still held: no byte is lost or duplicated.
  - `edited`, the reference for editing: the typed bytes with each erase applied. Typing bytes that only edit gives the line `edited` says, and a newline then delivers it, with the newline.
  - The buffer holds at most 4,096 bytes and 4,096 lines; a byte with no room is dropped, and an ordinary byte leaves room for the line's end.
  - `TCGETS` and `TIOCGWINSZ` write aarch64's `struct termios` and `struct winsize`; the setting `ioctl`s decode them, proven to give back the bytes decoded. Any other request, or another file, is `ENOTTY`. Only these `ioctl`s change the terminal.
- **Checks:** unit tests type lines, erase and kill them (a control character's two columns erased as two), end a file, read a line in pieces, fill the buffer, and set the settings and window size through `ioctl`. As controls, a partial read that keeps the whole line, an erase that takes nothing back, a newline that completes the line without itself, decoding `c_lflag` from the wrong offset, or `TCSETSF` not flushing, makes Verus reject the code. The specification also caught a bug before any test ran: `IGNCR` was checked after the carriage return had been mapped to a newline.

### Step 5b: console output through the terminal

- **Delivers:** output processing in `Tty`, as Linux's `do_output_char` does with `OPOST`: `ONLCR`, `OCRNL`, `ONOCR`, `ONLRET`, `OLCUC`, tab stops, backspace, and `IUTF8` continuation bytes; the output column, and the column where the input line began, which a typed byte sets as Linux's `echo_set_canon_col` does. The echo goes through it, and so do programs' writes: `write` and `writev` to the console copy their bytes into the core, up to 4,096 at a time, and a new action, `Console`, hands the processed bytes to the HAL, which sends them as they are. Control characters include 0x80 to 0x9f, as Linux's `iscntrl` has them.
- **Proofs:**
  - `out` specifies what writing each byte sends and how it moves both columns; `Tty::output` and the echo of `Tty::input` follow it.
  - Erasing a tab counts from the column where its line began, which removes step 5a's shortcut of column 0.
  - Each step of a `write` or `writev` sends exactly what the terminal's processing of the bytes copied gives, then copies the next chunk, or returns the bytes written, or `EFAULT` if none were. Only these writes, and the termios `ioctl`s, change the terminal.
- **Boot test:** with `init=/bin/echo hi`, the raw serial bytes hold `hi`, then one carriage return and newline, never two carriage returns: the core's terminal converts the newline, and the HAL sends its bytes as they are. The kernel's own messages, which bypass the terminal as on Linux, still have their newlines converted by the HAL.
- **Checks:** unit tests write a prompt and erase a tab after it, write with each output flag, and write in chunks and in segments, with short copies. As controls, ignoring where the line began when erasing a tab, advancing a tab 8 columns from anywhere, keeping where the line began after `ONLCR`, sending a write's bytes without the terminal, or sending more than was copied, makes Verus reject the code; and the HAL converting newlines again makes the boot test fail.

### Step 5c: terminal input: interrupts and blocking

- **Delivers:** the GICv3 driver: the distributor, the redistributor, and the CPU interface through system registers, with the kernel's page tables mapping the GIC's registers as device memory; PL011 receive interrupts; user code running with IRQs unmasked, and an IRQ path from user space; an input event, `Input`, that feeds typed bytes to the console's `Tty`, which echoes them; blocking `read` on the console, with a new action, `Block`, during which the HAL waits with `wfi`; the boot-test harness typing into QEMU.
- **Proofs:**
  - `Input` does what `tty::type_bytes` says: each byte cooked, its echo processed for output, and the echo sent to the console.
  - A `read` of the console takes up to the bytes asked from the oldest completed line, at most that line; an end of file returns 0. Without a completed line, it returns `Block` and waits: no input returns from it until one completes a line, and then it gets exactly the bytes the terminal gives.
  - The kernel's page tables map every frame of the GIC's registers as device memory, as they map the UART's.
- **Boot tests:** with `init=/bin/cat`, typing `abc`, Enter, and `^D` shows `abc` twice, as echo and from `cat`, then `toykernel: init exited with status 0`. Typing `abx`, DEL, `c`, and Enter echoes the erase as backspace, space, backspace, and `cat` writes `abc`.
- **Checks:** unit tests block a read and complete it with typed bytes, type ahead of a read, read a line in pieces, and end a file. As controls, a blocked read staying blocked though a line is complete, or a read without a line returning end of file instead of blocking, makes Verus reject the code.
- **Manual check:** run `just kernel-run init=/bin/cat`. Type `hello`, press Enter, and check that `hello` appears twice. Press `Ctrl-D`, and check for the exit line.

### Step 6a: time and identity

- **Delivers:** the Arm generic timer, whose counter gives the time since boot and whose virtual timer wakes `wfi` at a deadline; QEMU's PL031 real-time clock, read at boot for the time since 1970, its frame mapped by the kernel's page tables; two new actions, `ReadClock` and `SleepUntil`, and a new event, `Time`; `clock_gettime`, `gettimeofday`, `nanosleep`, and `clock_nanosleep`; `uname`; `getpid`, `getppid`, and `gettid`, for the one process.
- **Proofs:**
  - `clock_gettime` returns `EINVAL` for a clock the kernel does not keep; otherwise it writes the `timespec` of the time since 1970, for the realtime clocks, or since boot, for the monotonic and boot-time ones.
  - `gettimeofday` writes the `timeval` of the time since 1970, then a zero timezone if asked.
  - `nanosleep` and `clock_nanosleep` return `EINVAL` for an invalid request, as Linux's `timespec64_valid` says, or for a clock Linux does not sleep on; otherwise they sleep until the deadline, relative or, with `TIMER_ABSTIME`, absolute, and return only once it is reached. Typed bytes are echoed during the sleep, which goes on.
  - `uname` writes exactly its `struct utsname`: `Linux`, `(none)`, `6.12.0-toykernel`, `#1`, `aarch64`, `(none)`.
  - The kernel's page tables map the real-time clock's frame as device memory.
- **Boot tests:** with `init=/bin/busybox sleep 1`, the boot takes at least a second. `ls -l` shows a file of 1970 with its year, `Jan  1  1970`, as Linux shows it with a real clock.
- **Checks:** unit tests read each clock, sleep with typed input and an early wake, and check invalid requests and absolute times. As controls, the monotonic clock reporting the time since 1970, or a sleep ending before its deadline, makes Verus reject the code. Running the boot tests repeatedly found a lost wake-up in step 5c's UART code, now fixed: the receive interrupts were cleared after draining the FIFO, so a byte arriving in between went unnoticed.

### Step 6b1: a shared frame allocator

- **Delivers:** the frame allocator moves out of `Memory` into the kernel's state, and every operation on a memory borrows it, so that the memories of several processes can share one allocator.
- **Proofs:**
  - A memory's others' frames are those allocated in the allocator that it does not own: the kernel's, and other processes'. Every operation, including a failed one, leaves them as they were, and keeps step 3a's ownership (`Memory::fits`): every allocated frame is one of the others', one of the memory's page tables', or one user page's.
  - Memories sharing one allocator: when an operation on one memory leaves its others' frames as they were, a second memory, which owns none of the first's frames, still fits the allocator, and owns none of the first's frames afterwards (`Memory::lemma_shared`).
- **Checks:** the unit tests and boot tests of steps 0 to 6a still pass. As controls, leaking the frame a failed `map_page` took, or dropping `lemma_shared`'s requirement that the two memories own different frames, makes Verus reject the code.

### Step 6b2: open files shared between descriptor tables

- **Delivers:** a system-wide table of open files, which descriptor tables refer to, so that a forked process shares its parent's open files and their offsets. Each open file counts the descriptors referring to it, in every process, and closing the last frees it. `Files` holds the running process's descriptors beside the open files; `Files::fork` copies the descriptors for a child, and `Files::switch` swaps in another process's.
- **Proofs:**
  - An open file's count is the running process's references to it plus the other processes' (`Files::others`), of which there are at most `MAX_SHARED`; an open file is one whose count is positive, so none is lost.
  - Every descriptor operation, and every file syscall (`openat`, `close`, `dup`, `dup3`, `fcntl`, `lseek`, and the end of `read`), leaves the other processes' references as they were. `close` and `dup3` free an open file exactly when no other descriptor, in any process, refers to it.
  - `fork` returns the running process's descriptors, unchanged, and adds the copy's references to the other processes'. `switch` makes the given descriptors the running process's, and returns the old ones; the other processes' references gain the old ones' and lose the new ones'.
- **Checks:** unit tests fork, seek and close in the child, and find the parent's file open at the child's offset; and close the parent's descriptor while the child holds the file, which stays open until the child's last reference goes. As controls, `close` freeing an open file that other descriptors refer to, or `fork` not counting the copy's references, makes Verus reject the code.

### Step 6b3a: copying and freeing an address space

- **Delivers:** `PageTables::pages`, a walk that lists every page the tables map; `Memory::copy`, which copies an address space for `fork`: each page mapped to a new frame, with the same flags, and the same heap and reservations, with the pairs of frames whose contents the HAL is to copy; and `Memory::release`, which frees every frame an address space owns, for exit, with `PageTables::free_pages`, which frees each page's frame as its walk finds it, so that cleaning up allocates no list.
- **Proofs:**
  - The walk lists only pages the tables map, each with its mapping, and every page they map.
  - The copy maps exactly the pages the original maps, each with the same flags. Each pair it returns is one page's frame in the original and its frame in the copy, and every page of the copy has its pair. Every frame allocated before is among the copy's others, so the copy's frames are new, and owned by no other memory; the original still fits the allocator (`Memory::lemma_grow`). Without frames enough, the frames allocated are as they were.
  - `free_pages` frees exactly the frames of the pages the tables map. Releasing a memory leaves allocated exactly the others' frames: every page's and every table's frame is freed, and no other.
- **Checks:** unit tests copy a memory with code, heap, and stack, and check each page's flags, frames, and pair; run out of frames halfway through a copy, which gives back what it took; and release a memory, which frees every frame it took. As controls, the copy making a page writable, either walk skipping a table's last entry, or `release` keeping the pages' frames, makes Verus reject the code.

### Step 6b3b: processes in the core

- **Delivers:** the processes: the running one's memory, descriptors, IDs, and current directory in the kernel's state, as before, and the others' in a list, in the order they stopped running, with the zombies. `clone` in its `fork` and `vfork` forms: the child gets a copy of the memory (step 6b3a), the descriptors, sharing their open files (step 6b2), the IDs, the signal mask, and the current directory; a new action, `Fork`, tells the HAL to copy the frames' contents and the registers. Exit of a process other than init: it becomes a zombie, its descriptors are closed and its frames freed, its children go to init, and the next process runs, which a new action, `Switch`, tells the HAL. `wait4` for any child or one, with `WNOHANG`, writing the status and zeros for the resource usage; it blocks until a child it waits for exits, and the next process runs. The next process is the first, in the list, that is not blocked in `wait4`, or whose child exited; with none, a new action, `Halt`, stops the kernel. `getpid`, `getppid`, and `gettid` report the running process's IDs. Until step 6b4, the HAL stops at `Fork` and `Switch`.
- **Proofs:**
  - What the processes keep true (`table_ok`): their IDs are distinct, from 1, below the next; init is alive, and every other process has a living parent, zombies too, which exit keeps true by giving the exiting process's children to init.
  - Every allocated frame has exactly one owner: the kernel, the running process, or one waiting process; the running process's others' frames are exactly the kernel's and the waiting processes'. Forking, exiting, and switching keep this, and so do the memory syscalls, through `Memory::lemma_shared`.
  - Every open file's count is the running process's references to it plus the waiting processes', and the waiting processes' descriptors refer to open files.
  - `clone` gives the child the next ID and exactly the copy above, and returns its ID; `EINVAL` for flags it does not take, `EAGAIN` with 64 processes, `ENOMEM` without frames enough, none changing the processes.
  - `wait4` collects the first zombie child its `pid` selects, writes its status as Linux encodes it (`code << 8`), and returns its ID; afterwards no process has that ID. `EINVAL` for an unknown option, `ECHILD` with no such child, 0 with `WNOHANG`; otherwise it blocks, and the first process that may run runs, collecting a zombie if it was blocked in `wait4`.
  - Exit makes the zombie, gives the children to init, frees every frame and closes every descriptor of the exiting process, and runs the first process that may run.
- **Checks:** unit tests fork and check each page's copy; refuse threads' flags and take `vfork`'s; run out of processes, then of frames; block in `wait4` until the child exits, then collect its status; give an orphan to init; and collect a zombie at once, writing the status and the resource usage. As controls, exit not giving its children to init, exit not freeing its frames, or `wait4` writing the status as `code`, makes Verus reject the code.
- **Shortcuts:** one process group, so a `pid` of 0 selects any child and one below -1 none, until step 7; no threads; zeros for the resource usage; `vfork` as `fork`. The parent runs on after `fork`: a child runs only when its parent blocks in `wait4` or exits, until preemption in step 6e3. That some process can always run when another blocks or exits holds by an argument over the tree of processes, which the proofs do not include; `Halt` covers it.

### Step 6b4: context switching

- **Delivers:** the HAL's half of processes. `Fork` copies each frame's contents into the child's frame, and keeps the child's registers: the parent's, from its trap, with x0 0 and, if `clone` gave one, the new stack pointer; with TPIDR_EL0 and the floating-point registers. `Switch` keeps the registers of the process that stops running, unless it exited, restores those of the one that runs, writes its page tables, and switches TTBR0 to them. The registers of the processes that are not running live in the HAL, by process ID; the kernel, built without floating-point code, leaves the floating-point registers to user code. Faults and traps from user code report "user code" rather than init, which the boot tests now count as failures, both.
- **Boot test:** with `init=/bin/sh -c "set -- 1; (set -- 2; echo child $1; exit 3); echo parent $1 status $?; (exit 4); echo again $?"`, BusyBox's shell forks for each subshell: the output holds `child 2`, then `parent 1 status 3`, then `again 4`, then `toykernel: init exited with status 0`. The child changing its copy of `$1` leaves the parent's, and the second child shows the first was collected.
- **Boot test:** the built-in test program, init.s, sets TPIDR_EL0, q0 to q31, FPCR, and FPSR, forks, and waits; its child changes every one of them and exits; the parent checks that its own are as it set them, and exits with status 0.
- **Checks:** the unit tests, and the boot tests of steps 0 to 6b3b, still pass. As controls, a `Switch` that keeps the old page tables, or a `Fork` that does not copy the frames' contents, makes the shell's boot test fail; and a `Switch` that does not restore the floating-point registers, or TPIDR_EL0, makes the built-in program exit with status 7.
- **Shortcut:** `Fork` invalidates the whole instruction cache after each frame it copies; clean only the frames of executable pages when forking grows slow.

### Step 6c: `execve`

- **Delivers:** `execve` replacing a running process's address space with a program from the file tree, with its arguments and environment. The core copies in the path, then each list's pointers and strings, a page at a time, within Linux's limit of 128 KiB per string and the kernel's of 128 KiB in all and 256 strings per list; finds the file as init's is found; reads its ELF header and program headers through a new action, `ReadFile`, since the initramfs stays in the HAL; builds the new memory and its stack; and, with nothing left to fail, replaces the memory, frees the old one's frames, and closes the descriptors marked close-on-exec. New actions tell the HAL to load each page from the file (`LoadPage`), write the stack into its frames (`WriteFrame`), and start the program (`Exec`), with every register 0 but the stack pointer and the program counter, under the new page tables. `elf::parse` splits into `parse_header` and `parse_segments`, which work from the header and the program headers alone.
- **Proofs:**
  - Each event of an `execve` asks for more bytes, or ends it with an error and the process as it was: `EFAULT`, `ENAMETOOLONG`, or `ENOENT` for the path; the errors of finding an executable file (`ENOENT`, `EACCES`, `ENOTDIR`, `ENAMETOOLONG`, `ELOOP`); `EFAULT` or `E2BIG` for the lists; `ENOEXEC` for a file that is not a static aarch64 executable; `ENOMEM` without frames enough.
  - Once it starts the program, every `LoadPage` and `WriteFrame` writes only a frame of the new memory, within the frame, and reads only within the program's file; the stack pointer is in the stack; the descriptors are those close-on-exec leaves; the IDs, the signal mask, the current directory, and the other processes are as they were.
  - Replacing the memory keeps what step 6b3b proves of the processes (`lemma_table_exec`): the new memory's frames were free, the old one's are freed, and every allocated frame still has exactly one owner.
  - `parse_header` and `parse_segments` keep what `parse` proved of each segment.
- **Boot test:** with `init=/bin/sh -c "echo parent; /bin/echo child; exit 3"`, the output contains `parent`, `child`, then `toykernel: init exited with status 3`: the shell forks for `/bin/echo`, which is not its last command, and the child calls `execve`.
- **Checks:** unit tests refuse paths as Linux does, load a program and its stack, closing a descriptor marked close-on-exec, and refuse a file that is not ELF, an argument too long, and a fault inside an argument. As controls, not closing the descriptors marked close-on-exec, or writing the stack through the old memory, makes Verus reject the code, and so does loading a page from one byte past where it should; and the HAL starting the program under the old page tables makes the boot test fail.
- **Limits:** the proofs say that the bytes loaded come from within the program's file, not which ones: a page loaded from the file's start instead of its segment's offset would pass. The order of errors differs from Linux's when several lists are wrong at once: the kernel copies the arguments, then the variables, where Linux counts both lists before copying either.
- **Shortcuts:** no dynamic linking, which gives `ENOEXEC`; fixed bytes for `AT_RANDOM`; and no `#!` scripts.

### Step 6d: the boundary between the HAL and the core

- **Delivers:** a HAL that calls no core function with a precondition it could break: Verus checks preconditions only at calls inside `verus!` blocks, and the HAL has none. Every function the HAL may call either has no precondition, or requires only the invariant of a type whose fields are private and whose every constructor and mutator ensures it, so that no value the HAL can hold breaks it. Starting init moves into the core: `KernelState::boot` makes the state from the frame allocator and the raw initramfs, so the file tree and the initramfs's length match by construction; `start_init` starts init as `execve` starts a program, through its own loading path, with the arguments and environment checked against `execve`'s limits at run time; and `start_builtin` starts the built-in test program the same way. `FrameAllocator::checked` refuses frame numbers that wrap around; `kernel_tables` checks the device tree's layout at run time, refusing overlapping regions with `BadLayout`; and the page tables' accessors for the HAL return `Option` instead of requiring bounds. Every other core function is visible only inside the core (`pub(in crate::core)`), so that the compiler refuses a HAL call to one.
- **Proofs:** `boot`, `start_init`, and `start_builtin` keep the kernel's invariant, which the rest of the core's proofs rely on; `start_builtin` replaces the memory as `execve` does (`lemma_table_exec`). `FrameAllocator::below` tells whether every frame is below a limit, and `kernel_tables` builds the tables only for a layout that meets what step 1 proves them under.
- **Checks:** unit tests refuse frame numbers that wrap around, check a limit on an empty range, refuse a layout whose regions overlap, refuse a bad archive, refuse in `start_init` what `execve` refuses, and load the built-in program. The boot tests of steps 0 to 6c still pass, starting init through the core. As a control, a HAL call to a core-only function, `PageTables::table_frame`, does not compile. The specification of `FrameAllocator::below` caught a bug before any test ran: it answered that an empty range has a frame past the limit.

### Step 6e1: signal actions

- **Delivers:** each process's signal actions, for signals 1 to 64, in the kernel's state for the running process and with each waiting one; `rt_sigaction`, which reads a new action and writes the old one, in aarch64's `struct sigaction` of 32 bytes; `fork` copies the actions, and `execve` resets them as Linux's `flush_signal_handlers` does. No signal is delivered yet: step 7 does that.
- **Proofs:**
  - `rt_sigaction` checks as Linux does, in Linux's order: `EINVAL` for a set size other than 8, `EFAULT` for a new action it cannot read, then `EINVAL` for a signal outside 1 to 64, or for changing `SIGKILL`'s or `SIGSTOP`'s action. The new action is the one read, its mask without `SIGKILL` and `SIGSTOP`; the old one is written as it was, `EFAULT` if it cannot be, the new one kept, as Linux keeps it.
  - `fork` gives the child the parent's actions; a switch keeps each process's own.
  - After `execve`, a signal that was ignored stays ignored, and any other gets the default action; every flag, restorer, and mask is cleared.
- **Boot test:** with `init=/bin/sh -c "echo parent; /bin/echo child; exit 3"`, the output reports no unimplemented syscall: the shell's `rt_sigaction` calls were its last.
- **Checks:** unit tests check `rt_sigaction`'s errors in order, set and read back an action, refuse `SIGKILL`'s, copy the actions on `fork`, and reset them on `execve`. As controls, `execve` keeping the actions, `rt_sigaction` keeping `SIGKILL` and `SIGSTOP` in a mask, or `fork` giving the child the default actions, makes Verus reject the code.

### Step 6e2: `mprotect`

- **Delivers:** `mprotect`, changing the access of mapped pages, and opening pages an `mmap` without access reserved. A mapped page keeps its frame, and its contents; without access, it stays mapped, but user code may not reach it. A reserved page gets a new, zeroed frame, and is reserved no longer, unless without access. A new action, `SyncInstructions`, makes the bytes of each page made executable visible to instruction fetch, as code a program wrote may be stale there otherwise. `PageTables::protect` changes a page's flags in place; `munmap`'s release of reserved ranges becomes `Memory::released`, which `mprotect` shares.
- **Proofs:**
  - `mprotect` returns `EINVAL` for an address not on a page or an unknown bit of `prot`, 0 for no page, and `ENOMEM` past user space or for a page neither mapped nor reserved, changing nothing.
  - Otherwise each page of the range gets the access as `mprotected` says, every new frame is zeroed, every page made executable has its frame synced for instruction fetch, and no other page, nor its reservation, changes; or, without frames or room for the reserved ranges, `ENOMEM`, and nothing changes: a failure unmaps the frames it mapped.
  - `PageTables::protect` keeps a page's frame, changes its flags, and no other page's translation; frame ownership holds as before.
- **Checks:** unit tests check `mprotect`'s errors, make a heap page read-only then inaccessible, keeping its frame, open two reserved pages with zeroed frames, make one executable, syncing its frame, take a range half mapped and half reserved, and check that opening two of three reserved pages leaves the third reserved. As controls, keeping the reservation of an opened page, giving a page without access the heap's flags, not unmapping the frames a failed `mprotect` mapped, or not syncing a page made executable, makes Verus reject the code.
- **Shortcuts:** no `PROT_GROWSDOWN` nor `PROT_GROWSUP`, which give `EINVAL`. A failure changes no page, where Linux may have changed the first ones.

### Step 6e3: preemption

- **Delivers:** timer preemption. The EL1 physical timer interrupts user code every 10 ms with a new event, `Tick`; once the running process has used a time slice of `QUANTUM` (2) ticks, the first process that may run runs, and the running one goes to the end of the processes, as one that may run: `wait4`'s path, which `block` now shares with or without a wait. The kernel's waits re-arm a tick that fired, so that it does not keep waking `wfi`. `/dev/null`, a character device the initramfs now holds, opens to read and gives end of file: a non-interactive shell points a background job's input at it.
- **Proofs:**
  - A tick within the slice counts it; a tick at its end, with another process that may run, runs the first such process, keeping what step 6b3b proves of the processes; with none, the slice restarts. A tick while a syscall waits on the HAL changes nothing.
  - The step is fair (`procs::fair`, `lemma_fair`): every other process that may run still may, with strictly fewer processes before it that may (its rank). So, with $N$ processes that may run and a time slice of $q$ ticks, every one runs within $N \cdot q$ ticks, as long as no other event makes a process before it able to run, as a child's exit can its parent.
  - `openat` opens `/dev/null` to read; to write, it gives `ENXIO`.
- **Boot test:** with `init=/bin/sh -c "/bin/echo child & set -- 0; while [ $1 -lt 50000 ]; do set -- $(($1 + 1)); done; echo parent"`, `child` appears before `parent`: the shell counts without a syscall, and the child runs only if the timer preempts it.
- **Checks:** unit tests tick a process alone, tick while a syscall waits, take three processes round robin, skip one blocked in `wait4`, and open and read `/dev/null`. As controls, a slice that never ends, or a preempted process put back as blocked in `wait4`, makes Verus reject the code; and the HAL ignoring the tick makes the boot test fail.
- **Shortcuts:** a process blocked in a syscall (reading the console, or sleeping) keeps the CPU: the kernel waits in the HAL, and other processes run only once it returns, until step 7d2c2. `/dev/null` cannot be written yet.
- **Not done from the earlier plan:** the boot test `sh -c "sleep 1; echo done"` passes without preemption, as the shell waits in `wait4` while `sleep` runs; the test above needs it.

### Step 7a: non-canonical mode and `ppoll`

- **Delivers:** the terminal's non-canonical mode, which `ash`'s line editing sets: without `ICANON`, each typed byte is ready to read at once, after the line typed before it, and echoes only with `ECHO`, Enter as a newline; changing `ICANON` makes the line being edited readable at once; a console `read` with `VMIN` 0 returns at once, even with nothing to read. `ppoll`, which `poll` is on aarch64: it reads its timeout, then its entries, and writes back each entry's returned events, and nothing else, as Linux does; with none ready, it waits, with no end or until its timeout, and typed bytes may make the console ready. The kernel's state keeps the entries while the call waits, and then with their returned events while it writes them back.
- **Proofs:**
  - Non-canonical input: each typed byte is a line of its own for `read`, as `tty::cook` says; a carriage return that `ICRNL` makes a newline echoes as one, any other control byte with `ECHOCTL` in caret notation, as Linux's two paths for received bytes do.
  - New settings that change `ICANON` complete the line being edited, as Linux's `n_tty_set_termios` makes every unread byte readable (`tty::retuned`); `TCSETSF` flushes first, as Linux does.
  - `ppoll` checks as Linux does, in Linux's order: `EFAULT` for a timeout it cannot read, `EINVAL` for an invalid one, then `EINVAL` for a signal mask whose size is not 8 or for more entries than `RLIMIT_NOFILE` (1024), then `EFAULT` for entries it cannot read, or for returned events it cannot write back, at the first that faults. With no entry, the address is checked only at the end, after the wait, as Linux's `user_write_access_begin` checks it.
  - Each entry's returned events are as `revents` says: none for a negative descriptor; `POLLNVAL` for one not open; otherwise what the file is ready for, masked by the events asked and `POLLERR` and `POLLHUP`. The console has input exactly when the terminal has bytes for a `read`; every other file always has input and room.
  - With an entry ready, or a timeout of 0, `ppoll` returns at once the number of entries with events; otherwise it waits, and returns once typed bytes make an entry ready, or 0 once the time since boot reaches its deadline.
- **Boot test:** with `init=/bin/sh`, typing `echo X$((6*8`, DEL, `7))`, Enter, then `exit 4`, Enter, prints `X42`, then `toykernel: init exited with status 4`, and reports no unimplemented syscall.
- **Checks:** unit tests read each byte at once in non-canonical mode, read with `VMIN` 0 without waiting, report each kind of entry, wait for a line or a byte on the console, time out, return at once with a timeout of 0, and check `ppoll`'s errors in order. As controls, `ppoll` reporting no event for a closed descriptor, waiting with a timeout of 0, not failing a short write back, writing back an entry's other bytes, or checking the address of no entries before the wait; new settings leaving the line being edited; or Enter echoing as `^J`, makes Verus reject the code; the console always having input makes a unit test fail; and `ppoll` unimplemented makes the boot test fail.
- **Shortcuts:** a `VMIN` above 1 counts as 1, and `VTIME` is ignored. With `MAX_LINES` lines already, new settings leave the line being edited until a read makes room. `ppoll`'s signal mask is checked for its size only, neither read nor applied (see [Known divergences from Linux](#known-divergences-from-linux)). `ISIG`'s characters were ordinary bytes until step 7d1.

### Step 7b: process groups, sessions, and the controlling terminal

- **Delivers:** each process's process group and session, and whether it ran `execve` since it was forked (`procs::Job`), which `fork` copies and switches keep; init starts in process group 0 and session 0, with no controlling terminal, as Linux starts it. `getpgid`, `getsid`, `setpgid`, and `setsid`. The console as a controlling terminal: the kernel keeps the session it controls and its foreground process group (`Ctty`); `TIOCSCTTY`, `TIOCGPGRP`, `TIOCSPGRP`, and `TIOCGSID`; a session leader's exit releases it. `wait4` waits for the children of a process group: the caller's for 0, `-pid` below -1 (`procs::Want`); zombies keep their process group for it. `/bin/setsid` in the initramfs: `setsid -c` gives a shell a session, and the console, for job control. The job syscalls, and the time syscalls, are proved apart from `syscall`, under opaque specifications, which keeps `syscall` within the solver's limit.
- **Proofs:**
  - `getpgid` and `getsid` report the running process's, or another's, and `ESRCH` for no such process.
  - `wait4`'s `pid` resolves once, when the call starts, as Linux's `kernel_waitid` resolves it: -1 any child, above 0 that child, 0 the caller's process group, below -1 group `-pid`, and the most negative `int` none (`procs::want`); a blocked wait keeps it, and a child or zombie is selected by its ID or its process group (`procs::selects`).
  - `setpgid` checks as Linux does, in its order (`setpgid_spec`): `EINVAL` for a negative group; `ESRCH` for a process neither the running one nor its child; for a child, `EPERM` in another session and `EACCES` once it ran `execve`; `EPERM` for a session leader, or for a group with no process in the session. Otherwise exactly that process changes group (`lemma_table_job` keeps the process table's invariant).
  - `setsid` gives `EPERM` to a session leader, or if a process group has the caller's ID; otherwise the caller leads a new session and process group of its ID.
  - The terminal's requests do as Linux's `tiocsctty`, `tiocgpgrp`, `tiocspgrp`, and `tiocgsid` say (`ctty_spec`, `pgrp_in_spec`): only a session leader takes the console, and from another session only root with an argument of 1; the others give `ENOTTY` unless the console is the caller's controlling terminal; a new foreground process group must have a process in the caller's session. A session leader's exit leaves the console controlling no session (`released`).
- **Boot test:** with `init=/bin/setsid -c /bin/sh`, typing `/bin/echo X$((6*7))`, Enter, then `exit 5`, Enter, prints `X42` and the exit line, with no "job control turned off" nor unimplemented syscall. With `init=/bin/sh`, the shell reports job control off, as on Linux.
- **Checks:** unit tests read init's group and session, a child's, an unknown or negative ID's; check `setpgid`'s and `setsid`'s errors in order, make a child lead a group that init joins, refuse a child that ran `execve`; take the console as a session leader, read and set its foreground group, refuse another session's console but to root, and release it when the leader exits; and make `wait4` with 0 give `ECHILD` once the only child leads its own group, wait on that group, and collect the child from it. As controls, each of these makes Verus reject the code: a child keeping its parent's `execve` mark, `execve` not setting it, a switch not restoring the process group, `setpgid` skipping the `execve` check, `setsid` allowing a group leader, joining a group of another session, `TIOCSCTTY` skipping the leader check, `TIOCGPGRP` skipping the controlling-terminal check, `TIOCSPGRP` skipping the session check, the leader's exit keeping the console, `wait4` ignoring a child's process group, taking 0 for any child, or a zombie keeping the wrong process group. `TIOCGPGRP` always failing makes the boot test fail.
- **Shortcuts:** a zombie keeps only its process group, for `wait4`; for `setpgid`, `setsid`, and `TIOCSPGRP`, it leaves its group and session when it exits, where Linux keeps them until it is collected, and `getpgid` and `getsid` do not find zombies. No `SIGTTOU` or `SIGTTIN` for a background process, until step 7d2b, and no `SIGHUP` when a session leader exits, until step 7d2c3. Root has every capability, as no capability is modelled. No `/dev/tty`: the shell finds the terminal on descriptor 2.

### Step 7c1: sending signals, and their default actions

- **Delivers:** each process's pending signals, none for a child of `fork`; `kill`, `tkill`, and `tgkill`. Zombies keep their wait status, so that a process a signal ends reports the signal. The running process's unblocked pending signals are delivered at the end of `kill`, and once `rt_sigprocmask` sets a new mask; another process a signal ends ends at once, at the end of `kill`: the core switches to it and retires it (`switch_to`, `retire`, split from `block` and `exit_process`), and a new action, `Reap`, tells the HAL to forget its registers.
- **Proofs:**
  - `kill` sends as Linux's `kill_something_info` does (`kill_spec`): to a process, the caller's process group, every process but init and the caller, or another process group; `ESRCH` for none, or for the most negative `int`; `EINVAL` for a signal above 64; `EPERM` unless the caller may signal one of them, as `kill_ok_by_cred` says, but for -1, which returns 0 regardless. `tkill` and `tgkill` give `EINVAL` for an ID not above 0, and `tgkill` `ESRCH` for a thread of another group.
  - A process discards a signal sent to it, as `sig_ignored` says (`discards`): never one it blocks; init one with the default action, `SIGKILL` and `SIGSTOP` included; any, one it ignores or whose default action ignores it (`SIGCHLD`, `SIGCONT`, `SIGURG`, `SIGWINCH`). Otherwise the signal is pending. `rt_sigaction` setting an action that ignores a signal discards it while pending, blocked or not, as POSIX says and `do_sigaction` does.
  - Delivery takes the unblocked pending signals lowest first, as `get_signal` does (`delivery`): an ignored one, one ignored by default, or init's with the default action, goes; the first other one with the default action ends the process, with the signal as its status. A blocked signal is never delivered, and init never ends by a signal (`lemma_delivery_init`).
  - Each other process a signal ends ends as `reaped` says, in order (`reap_from`): it becomes a zombie, its children go to init, the running process among them, its memory and descriptors go, and the console no longer controls its session if it led it; the process table's invariant holds throughout, from the switch and exit lemmas, generic in the process they pick.
- **Boot test:** with `init=/bin/sh -c "/bin/sh -c 'kill -TERM $$'; echo A$?; /bin/sh -c '(kill -TERM $$; echo C); echo never'; echo B$?"`, the output has `A143` and `B143`, and no line `never`: the middle shell ends while it waits for its subshell. The subshell echoes `C`, unless init, which collects the middle shell, ends the kernel first.
- **Checks:** unit tests send to a process and to groups, check `kill`'s errors and permission, the discards, `kill(-1)`, `tkill`'s and `tgkill`'s arguments; end a process by `SIGTERM` and `SIGKILL`, hold a blocked signal until `rt_sigprocmask` unblocks it, drop one ignored by default, spare init; end a process that is not running, every other one with -1, and a waiting parent, whose children go to init. As controls, each of these makes Verus reject the code: discarding a blocked signal, skipping the permission check, `kill(-1)` reaching init, a child of `fork` keeping pending signals, delivery not sparing init, `kill` or `rt_sigprocmask` not delivering, delivery ignoring the mask, `rt_sigaction` keeping a signal it ignores pending, a `Reap` of the wrong process, or not ending a process a signal ends. Not ending a process that is not running makes the boot test fail.
- **Shortcuts:** a signal with a handler stays pending, until step 7c2a runs handlers; a signal whose default action stops the process too, until step 7d2a. No `SIGCHLD` to a parent yet: ignored by default, it matters only to BusyBox's `wait`, which step 7c2b brings. A real-time signal sent again while pending is not queued again. No saved user ID is kept: the effective one stands for it in `kill`'s permission. Zombies are not found by `kill`, where Linux finds them, to no effect.
- **Not done from the earlier plan:** `wait` in a script loops: BusyBox's `wait` blocks every signal, then waits in `rt_sigsuspend` for its `SIGCHLD` handler, which step 7c2b brings.

### Step 7c2a: signal handlers

- **Delivers:** an invariant that no signal delivery would end a process by, or discard, stays pending unblocked (`settled`, `signals_ok`, opaque); delivery wherever that could change: `kill`, as one fold over the processes (`kill_from`), `rt_sigprocmask`, `rt_sigaction`, `execve` once its program is loaded, and `rt_sigreturn`. On the way back to user code, after any event that leaves no copy pending and neither waits nor stops the kernel, the handler of the lowest caught pending signal runs: a new action, `Deliver`, has the HAL write Linux's arm64 signal frame (`struct rt_sigframe`, with the registers, an `fpsimd_context` record, the mask to restore, and the siginfo, then a frame record; its bytes in `core::sigframe`, plain Rust the host tests) below the stack pointer and point the registers at the handler, which returns to its restorer; `rt_sigreturn`, with a new action, `SigReturn`, has the HAL restore the registers from the frame and report the mask. `step`'s specification is the event's (`event_spec`), then the delivery (`caught_spec`).
- **Proofs:**
  - Every state the kernel reaches keeps each process's signals settled: a pending signal it does not block has a handler, or stops it by default, and it is not init. Delivery that ends no process leaves the signals settled (`lemma_delivery_settles`, from a bit-level fact, `lemma_bit_clear`); a process a change would end ends in the state it had before the change.
  - A caught signal is delivered as Linux's `handle_signal` sets it up (`caught_spec`): the lowest the process does not block and has a handler for (`next_caught`); it is no longer pending; the mask grows by the action's and, unless `SA_NODEFER`, the signal (`handler_mask`); `SA_RESETHAND` gives it back its default action; a blocked signal is never delivered. Delivery keeps the signals settled (`lemma_settled_caught`).
  - A frame the HAL cannot write ends the process by `SIGSEGV`, as `force_sigsegv` does; one it cannot read back for `rt_sigreturn`, or one that is misaligned, not AArch64 EL0's, or without its `fpsimd_context`, too, as `badframe` does. `rt_sigreturn` restores the saved mask but `SIGKILL` and `SIGSTOP`, returns no value, and delivers what the mask unblocks.
  - `rt_sigaction` restoring the default action of a pending signal, or `execve` resetting a handler, ends the process by it, if fatal; init discards it.
- **Boot tests:** `init=/bin/sh -c "trap 'echo caught' USR1; kill -USR1 $$; echo after"` prints `caught` before `after`. A child signalling its waiting shell's trap: the trap runs once the wait ends, before the shell goes on.
- **Checks:** unit tests check the frame's bytes at Linux's offsets, every register coming back, and a misaligned, short, non-EL0, or recordless frame refused; deliver a caught signal, with its mask; write its frame, or end the process by `SIGSEGV`; stack two frames, with `SA_NODEFER`, `SA_RESETHAND`, and `SA_SIGINFO`; restore a mask with `rt_sigreturn`, `SIGKILL` stripped, delivering the signal it unblocks; end a process for an unreadable frame; end one whose pending signal `rt_sigaction` or `execve` makes fatal, and spare init. As controls, each of these makes Verus reject the code: `execve`, `rt_sigaction`, or `kill` leaving a fatal signal pending; delivery leaving the signal pending, not growing the mask, or running while the kernel waits; `rt_sigreturn` keeping `SIGKILL` blocked. The HAL not restoring the program counter makes the trap's boot test fail; the program counter's offset off by 8 bytes makes the layout test fail.
- **Shortcuts:** the siginfo holds the signal alone, not who sent it. A handler without `SA_RESTORER` returns to address 0, as there is no vDSO trampoline. No alternate signal stack. A process waiting in `wait4` kept a caught signal pending until the wait ended, until step 7c2b, which interrupts the wait.

### Step 7c2b: waiting for signals

- **Delivers:** `SIGCHLD` to the parent of a process that ends, by exit or by a signal while it was not running (`notify_parent`, before the next process is chosen; `retire` gives way to it, then `teardown`). A caught signal interrupts `wait4`: a waiting process may run again once it has one to deliver (`procs::runnable`, `procs::caught`), and then collects a zombie if one is there, or else returns `EINTR`, or, with `SA_RESTART`, runs the call again, which a new action, `Restart`, has the HAL do by moving the program counter back to the `svc`. `rt_sigsuspend`. BusyBox's `wait` then works. `exit_spec`, `wait4_spec`, and `procs::caught` are opaque, which keeps `syscall` within the solver's limit.
- **Proofs:**
  - The parent, running or not, gets `SIGCHLD` as Linux's `do_notify_parent` sends it (`told`, `notify`, `chld`): discarded with the default action unless blocked; caught, it is delivered on the way back to user code. Sending it keeps the signals settled (`lemma_settled_chld`). `kill`'s fold carries the caller's signals, as it may end the caller's children.
  - A waiting process resumed for a caught signal, with no zombie for it, returns `EINTR`, or runs its call again if the wait allows it and the signal's action has `SA_RESTART` (`resumed`); a zombie comes first, as `do_wait` looks first. The scheduler's fairness still holds (`tick`'s proof, both ways a waiting process may run).
  - `rt_sigsuspend` gives `EINVAL` for a set of a size not 8, `EFAULT` for one it cannot read; its mask, but `SIGKILL` and `SIGSTOP`, applies, a fatal signal it unblocks ends the process, and with a caught one pending it returns `EINTR` at once, otherwise waits, as a wait for no child, until one arrives, or, with no other process to run, sleeps while the kernel waits for typed bytes, rather than stop the kernel; never running again, as `ERESTARTNOHAND`. The handler's frame saves the mask it replaced (`saved`, as Linux's `saved_sigmask`).
- **Boot tests:** `init=/bin/sh -c "/bin/sh -c 'while true; do :; done' & kill $!; wait $!; echo B$?"` prints `B143`. `init=/bin/sh -c "trap 'echo reaped' CHLD; /bin/echo x; echo done"` prints `x`, `reaped`, then `done`.
- **Checks:** unit tests send `SIGCHLD` to a parent with the default action, blocked, and caught, and to a caller that ends its child; interrupt `wait4` with `EINTR`, and with `SA_RESTART`, `Restart`; collect a zombie before a caught signal; and run `rt_sigsuspend` through its errors, an immediate `EINTR` restoring the mask it replaced, a wait other processes run during, a sole process's sleep, and a fatal signal it unblocks. As controls, each of these makes Verus reject the code: `retire` not notifying the parent, a running parent not notified, `resume` ignoring `SA_RESTART`, `first_runnable` ignoring caught signals, the frame saving the mask `rt_sigsuspend` set, `rt_sigsuspend` restarting, forgetting the mask it replaced, or never sleeping alone. `rt_sigsuspend` unimplemented makes the `wait` boot test fail.
- **Shortcuts:** a parent that ignores `SIGCHLD`, or asks `SA_NOCLDWAIT`, still gets zombies, which Linux would reap at once. A process waiting on the console, sleeping, or alone in `rt_sigsuspend`, keeps the CPU, so only typed input can signal it: step 7d1 interrupts those waits. No program here uses `SA_RESTART`, so only unit tests check `Restart`.

### Step 7d1: Ctrl-C

- **Delivers:** with `ISIG`, the terminal's interrupt, quit, and suspend characters (`VINTR`, `VQUIT`, `VSUSP`; `^C`, `^\`, `^Z` by default) raise `SIGINT`, `SIGQUIT`, and `SIGTSTP`, as Linux's `n_tty_receive_char_special` checks before anything else: echoed, after discarding every byte typed but not read, unless `NOFLSH` (`tty::signal_of`, `type_signals`, `type_discards`). Each goes to the console's foreground process group, if it is a session's controlling terminal, as Linux's `isig` sends it: `kill`'s fold now takes whom it signals (`Who`: `kill`'s argument, with its permission check, or a process group, which the kernel may signal without one), and its loop is `send_to`, which `kill` and typed input share. `reap` keeps the running process's pending state, so other processes may end while it waits. A caught signal interrupts the running process's wait on the console, a sleep, `ppoll`, or `rt_sigsuspend`. Without `init=`, the kernel runs `/bin/setsid -c /bin/sh`, as a shell without a session of its own has no job control; the built-in test program runs with `toykernel.selftest=builtin`. The initramfs gains `/bin/sleep`. The boot tests gain a dialogue (`boot_dialogue`), which waits for each expected text before it types.
- **Proofs:**
  - Typed bytes raise exactly the signals of the special characters among them, in order, and discard exactly the completed lines before each one, unless `NOFLSH` (`Tty::feed`).
  - A signal sent to a process group reaches exactly that group's members, the running process too, and only with a controlling terminal does a typed signal reach anyone (`input_spec`, `raised_spec`, `group_from`, `sent_each`): a process it ends ends, before the echo; if it ends the running process, only the echo stays before the switch.
  - A caught signal interrupts the wait on the console, as Linux's `ERESTARTSYS`, which runs the read again once the handler returns if its action has `SA_RESTART`; the others return `EINTR`, and `rt_sigsuspend`'s handler restores the mask it replaced (`raised_spec`, `interruptible`).
- **Boot tests:** without `init=`, at the prompt, `sleep 100`, then `^C`: the prompt returns within 2 seconds; `echo hi` prints `hi`, and `exit` prints `toykernel: init exited with status 0`. (Right after `^C`, `exit` would give 130, the status of the `sleep` `SIGINT` ended, as on Linux.) `init=/bin/sh -c "/bin/setsid -c /bin/sh -c 'while :; do :; done'; echo B$?"`, then `^C` while the busy child runs, prints `B130`: the HAL gives the parent's `wait4` its value after typed input, as after a tick.
- **Checks:** unit tests raise and discard with a signal character, and keep the line with `NOFLSH`; send `^C` with no controlling terminal and to another group (only the echo), to a group whose stored member blocks it, without `ISIG`, and to one it ends, reaped; end the running process, collected by its waiting parent; run the running process's handler; and interrupt a console read with `EINTR`, and with `SA_RESTART`, `Restart`, a sleep, and `rt_sigsuspend`, restoring its mask. As controls, the group's selection inverted, or the running process not signalled, makes Verus reject the code and the unit tests fail; a console read ignoring `SA_RESTART` too; typed signals dropped makes the boot test fail.
- **Shortcuts:** with the running process writing a result to user memory, or waiting on anything but the console, a sleep, `ppoll`, or `rt_sigsuspend`, typed signals are lost; the HAL takes input only while a process runs or waits. An interrupted sleep does not write the time left to `nanosleep`'s `rem`. `SIGTSTP` stays pending, as no process stops yet, until step 7d2a.
- **Manual check:** run `just kernel-run`. A prompt ending in `#` followed by a space appears. Type `sleep 100`, press Enter, press `Ctrl-C`, and check that the prompt returns. Type `echo hi`, press Enter, check for `hi`. Type `exit`, press Enter, and check for `toykernel: init exited with status 0`.

### Step 7d2a: stopped processes

- **Delivers:** stopped processes (`Proc.stopped`, `procs::Stop`), which never run (`procs::runnable`). A signal sent to a process that is not running stops or continues it, as Linux's `prepare_signal` and `do_signal_stop` do (`stop_cont`, in `kill`'s fold): `SIGCONT` flushes the pending stop signals and continues a stopped process, even one that ignores or blocks it; a stop signal flushes a pending `SIGCONT` (`flushed`, in `sent`); once delivered, the lowest stop signal pending, not blocked, with the default action, stops a process that is not init and not stopped (`stop_of`); a stopped process holds every other signal but `SIGKILL` until `SIGCONT` gives it back, as Linux's `wants_signal` leaves it pending (`Stop.held`), so a fatal one ends it once it continues. The running process stops too, by `kill` once its call returns, or by a typed `^Z` (`stop_running`, `stop_spec`): the first process that may run runs in its place, and a wait on the console, a sleep, or `ppoll` runs again once it continues (`Restart`). Each stop and continue sends the parent `SIGCHLD`, unless its action has `SA_NOCLDSTOP` (`cld`; `notify_parent` takes whether it is a stop). `wait4` with `WUNTRACED` reports a stopped child once, with status `(sig << 8) | 0x7f` (`stop_report`, `procs::find_stop`); its copies are `collect`'s, shared through `report_status`. The HAL writes a syscall's value to `x0` before a switch saves the context. BusyBox's `^Z` and `fg` then work.
- **Proofs:**
  - A stopped process is never chosen to run (`first_runnable`).
  - A signal to a process that is not running stops it, continues it, or neither, exactly as `stop_cont` says, and its parent gets `SIGCHLD` as `cld` says; clearing the stop signal keeps the signals settled (`lemma_settled_clear`).
  - The running process stops as `stop_spec` says: the parent is told before the next process is chosen, as exit tells it.
  - `wait4` with `WUNTRACED` reports the first stopped child it selects that no `wait4` reported, after the zombies, and only once.
- **Boot tests:** without `init=`, at the prompt, `sleep 100`, then `^Z`: the shell prints `[1]+  Stopped` and its prompt within 2 seconds; `fg`, then `^C`: the prompt returns within 2 seconds; `exit` prints `toykernel: init exited with status 130`, the status of the `sleep` `SIGINT` ended.
- **Checks:** unit tests stop a process with `SIGTSTP`, keep another stop signal pending while it is stopped, continue it with `SIGCONT` (flushing that signal), keep a blocked stop signal pending until `SIGCONT` flushes it, keep a caught one pending, flush a blocked `SIGCONT` with a stop signal, silence the parent with `SA_NOCLDSTOP`, end a stopped process with `SIGKILL`, and hold `SIGTERM` until `SIGCONT`, which then ends it; report a stopped child with `WUNTRACED` once, and again after it continues and stops; stop a process that signals itself, once its call returns, and a sleeping one by `^Z`, its sleep run again later, its parent's wait run again after its `SIGCHLD` handler; keep a typed stop signal pending for a process alone in `rt_sigsuspend`; and never run a stopped process. As controls, each of these makes Verus reject the code and a unit test fail: `first_runnable` choosing a stopped process; `SIGCONT` not continuing; `SIGCONT` not flushing the stop signals; `SIGCONT` not giving back what a stopped process held; a report not marked as waited; a typed stop not running the sleep again; the running process not marked stopped. Typed stops disabled makes the boot test fail.
- **Shortcuts:** a process in an orphaned process group stops too, where Linux discards `SIGTSTP`, `SIGTTIN`, and `SIGTTOU` for it, until step 7d2c1. A stopped sleep starts over once it continues, where Linux's goes on for the time left. A process alone in `rt_sigsuspend` does not stop, its stop signal pending. A stop signal that arrives with a caught one, while the running process waits, stays pending after the handler's interruption. A blocked stop signal stops nobody once unblocked, until step 7d2c3. Zombies come before stopped children in `wait4`, where Linux looks at each child in turn; a blocked `wait4` does not wake for a child that stops, until step 7d2c3: the `SIGCHLD` of the stop interrupts it, if caught, and it finds the child once it runs again. `WCONTINUED` reports nothing, until step 7d2c3.
- **Manual check:** run `just kernel-run`. Type `sleep 100`, press Enter, press `Ctrl-Z`, and check for `[1]+  Stopped` and the prompt. Type `fg`, press Enter, press `Ctrl-C`, and check that the prompt returns.

### Step 7d2b: background use of the terminal

- **Delivers:** a process in the background of the console (`background`: in the session the console controls, outside its foreground process group) that reads it gets `SIGTTIN`, as Linux's `job_control` sends it, or `EIO` if it blocks or ignores the signal; one that changes it gets `SIGTTOU`, as `tty_check_change` sends it, unless it blocks or ignores the signal, when the change goes on: new settings (`TCSETS`, `TCSETSW`, `TCSETSF`), a new foreground process group (`TIOCSPGRP`), and, with `TOSTOP`, a write or `writev`. The signal goes to the caller's process group, the caller too, and the call runs again, as `ERESTARTSYS` (`bg_spec`, `bg_signal`): once the caller continues, if it stops; once the first handler to run returns, if its action has `SA_RESTART` (the lowest caught signal's, which may be another's, such as `SIGCHLD`'s for a member the signal stopped), or at once with none; otherwise it returns `EINTR`. Init's group counts as orphaned (`orphaned`), as init's parent is outside its session: it gets `EIO`, and `ENOTTY` for `TIOCSPGRP`. `step`'s contract lets `read`, `write`, `writev`, and `ioctl` from the background switch processes (`switches` takes the state).
- **Proofs:** a background read raises `SIGTTIN` or fails with `EIO` before it reads anything; a background change, with `SIGTTOU` neither blocked nor ignored, raises it before it changes anything; the signal reaches exactly the caller's group (`bg_spec`, through `kill_from`).
- **Boot test:** without `init=`, at the prompt, `cat & sleep 1`: `cat` runs while the shell waits for `sleep`, reads the console, and stops; the shell prints `[1]+  Stopped (tty input)`; `exit` gives `You have stopped jobs.`, and a second `exit` ends it.
- **Checks:** unit tests read the console in the foreground, with another session's console, from init in the background (`EIO`), blocking `SIGTTIN` (`EIO`), catching it with and without `SA_RESTART`, and with the default action, which stops the reader, its read run again later; change the settings, the foreground group, and, with `TOSTOP`, write and `writev` from the background, raising `SIGTTOU`; read the settings, and write without `TOSTOP`, without it; ignore it, letting each go on; give init `EIO` and `ENOTTY`; and return `EINTR` when the first handler to run, `SIGCHLD`'s for a member the signal stopped, lacks `SA_RESTART`, though `SIGTTOU`'s has it. As controls, the background check ignoring the process group, `TIOCSPGRP` skipping the check, a write ignoring `TOSTOP`, or the restart following the raised signal's action rather than the first handler's, makes Verus reject the code and a unit test fail; background reads never raising `SIGTTIN` makes the boot test fail.
- **Shortcuts:** only init's process group counts as orphaned, until step 7d2c1, which counts any group whose members, but init's children, have their parents in it or outside its session.
- **Manual check:** run `just kernel-run`. Type `cat & sleep 1`, press Enter, and check for `[1]+  Stopped (tty input)` and the prompt. Type `exit`, press Enter, and check for `You have stopped jobs.`.

### Step 7d2c1: orphaned process groups

- **Delivers:**
  - Orphaned process groups as Linux's `will_become_orphaned_pgrp` defines them (`anchored`, `orphan_group`, `orphaned`): a group is orphaned unless one of its members, whose parent is not init, has its parent in another group of the same session. A background use of the console from an orphaned group gets `EIO`, and `ENOTTY` for `TIOCSPGRP`, replacing step 7d2b's rule that only init's group counts.
  - `SIGTSTP`, `SIGTTIN`, and `SIGTTOU` that would stop a process in an orphaned group are discarded, as Linux's `get_signal` discards them, whether the process runs or not (`unstopped`, in `stop_cont` and for the running process in `kill_spec`, `raised_spec`, and `bg_spec`); `SIGSTOP` still stops it.
  - Without `init=`, the kernel runs `/bin/sh -c "/bin/setsid -c /bin/sh; exit"`, so that the interactive shell is init's child: on Linux, the jobs of a shell that is init are in orphaned groups, their parent being init. The `exit` keeps the first shell from running `setsid` in its own place, as ash runs the last command of `-c`, and passes on the second shell's status.
- **Proofs:** a group is orphaned exactly as `orphan_group` says, which the computed `orphan_group_of` matches; discarding the terminal's stop signals keeps the signals settled (`lemma_settled_mask`, `lemma_settled_unstopped`); a terminal stop signal never stops a member of an orphaned group.
- **Boot tests:** step 7d2a's and 7d2b's still pass, with the shell as init's child. With `init=/bin/setsid -c /bin/sh`, the shell as init: `sleep 100`, then Ctrl-Z, which stops nothing, then Ctrl-C, which ends it; `cat & sleep 1`: `cat: read error: I/O error`.
- **Checks:** unit tests read the console from the background as init, as a child of init in its group and in a group of its own, and as a job leading a session of its own (each `EIO`), and as a job whose parent is in another group of its session (`SIGTTIN`); discard `SIGTSTP` and `SIGTTOU` for a child of init, which `SIGSTOP` still stops; and type Ctrl-Z at a running child of init, which stops nothing. The tests that stopped a child of init by a terminal stop signal now use `SIGSTOP`, or a job (`run_job`), as a shell runs one. As controls, `anchored` ignoring the session, or not skipping init's children, makes Verus reject the code and a unit test fail; nothing discarded for an orphaned group makes Verus reject the code, a unit test fail, and the shell-as-init boot test fail.
- **Manual check:** run `just kernel-run init=/bin/setsid -c /bin/sh`. Type `sleep 100`, press Enter, press `Ctrl-Z`, and check that nothing happens; press `Ctrl-C`, and check that the prompt returns.

### Step 7d2c2: waits that give way

- **Delivers:** a process waiting on the console, sleeping, or in `ppoll` gives way to the other processes that may run, so a background job runs while the shell waits at its prompt (today it keeps the CPU, as step 7c2b left it).
- **Proofs:** a process waiting on the console runs again once input completes its read, a signal interrupts it, or the scheduler picks it; no runnable process waits while another holds the CPU in a wait.
- **Boot test:** without `init=`, at the prompt, `cat &`, then Enter: the shell reports the job stopped by `SIGTTIN`, with no foreground command to wait for.
- **Manual check:** run `just kernel-run`. Type `cat &`, press Enter, press Enter again, and check for `[1]+  Stopped (tty input)`.

### Step 7d2c3: hang-ups, and the rest of job control

- **Delivers:** a group that becomes orphaned while one of its members is stopped gets `SIGHUP`, then `SIGCONT`, as Linux's `kill_orphaned_pgrp` sends them; what Linux does to the console's session when its leader exits (its `disassociate_ctty`, which hangs the console up), checked against Linux's source first; `wait4`'s `WCONTINUED`; a blocked `wait4` with `WUNTRACED` woken by a child that stops; a stop signal that stops its process once unblocked.
- **Proofs:** a group that becomes orphaned with a stopped member gets exactly `SIGHUP` and `SIGCONT`; a child that stops wakes a parent waiting for it with `WUNTRACED`.
- **Boot test:** at the prompt, a second interactive shell, in which `sleep 100`, then Ctrl-Z, then `exit` twice: the stopped `sleep` gets `SIGHUP` and ends, as its group is orphaned once that shell exits, and the first shell's prompt returns.
- **Manual check:** run `just kernel-run`. Type `setsid -c sh`, press Enter, type `sleep 100`, press Enter, press `Ctrl-Z`, type `exit`, press Enter, type `exit` again, press Enter, and check that the first shell's prompt returns.

### Step 8: target utilities, pipes, and differential testing

- **Delivers:** `pipe2`; whatever syscalls `whoami`, `pwd`, `ls -l`, and `cat` still need, found with `strace -f` on Linux; the differential test harness, which boots nixpkgs' aarch64 Linux kernel with the same initramfs and compares outputs.
- **Proofs:** bytes read from a pipe are a prefix of the bytes written to it, with nothing lost or duplicated.
- **Boot and differential tests:** at the prompt, each of these must match Linux's output: `whoami` (prints `root`), `pwd` (prints `/`), `cd /etc` then `pwd` (prints `/etc`), `ls /`, `ls -l /etc`, `cat /etc/passwd`, `ls / | cat`.
- **Manual check:** run `just kernel-run`. At the prompt, type each command above, pressing Enter after each, and compare with the outputs listed.

## Known divergences from Linux

Where the kernel knowingly behaves otherwise than Linux, and no step above brings it in line. Each has a `shortcut:` comment where the code makes it. Shortcuts with no effect a program can see, such as a linear scan, stay as code comments only.

- **Processes:**
  - No threads: `clone` forks a process, and `vfork` is `fork`.
  - No resource accounting: `wait4` writes a `struct rusage` of zeros, the CPU-time clocks count the time since boot, and no sleep waits on `CLOCK_PROCESS_CPUTIME_ID`.
  - `execve` runs static programs only: no dynamic linking, which gives `ENOEXEC`, and no `#!` scripts; `AT_RANDOM` points at fixed bytes.
  - A zombie keeps only its process group: `kill`, `getpgid`, and `getsid` do not find it, and it leaves its group and session at once.
  - A parent that ignores `SIGCHLD`, or asks `SA_NOCLDWAIT`, still gets zombies, which Linux reaps at once.
  - `wait4` looks at zombies before stopped children, where Linux looks at each child in turn.
- **Credentials:** root has every capability, as none is modelled; no supplementary groups; no saved user ID, the effective one standing for it in `kill`'s permission.
- **Signals:**
  - A real-time signal sent again while pending is not queued again.
  - The siginfo holds the signal alone, not who sent it.
  - No alternate signal stack; a handler without `SA_RESTORER` returns to address 0, as there is no vDSO.
  - `ppoll`'s signal mask is checked for its size, then neither read nor applied.
  - Typed signals are lost while the running process writes a result to user memory, or waits on anything but the console, a sleep, `ppoll`, or `rt_sigsuspend`.
  - An interrupted sleep does not write the time left to `nanosleep`'s `rem`, and a stopped one starts over once it continues.
  - A process alone in `rt_sigsuspend` does not stop, its stop signal pending; a stop signal that arrives with a caught one, while the running process waits, stays pending after the handler's interruption.
- **Memory:** no `MAP_FIXED`; a shared anonymous mapping is private, so a forked child gets a copy; `mprotect` has no `PROT_GROWSDOWN` nor `PROT_GROWSUP`, which give `EINVAL`, and a failure changes no page, where Linux may have changed the first ones.
- **Files:**
  - The file tree is read-only: opening a regular file to write gives `EROFS`, and `O_CREAT` on a missing file too; `/dev/null` opens only to read, opening it to write giving `ENXIO`; hard links in the initramfs are refused.
  - The archive's `.` entry does not set the root's mode and owner; every file is on device 0.
  - No `SEEK_DATA` nor `SEEK_HOLE`; as many open files system-wide as one process's descriptors.
  - No `/dev/tty`: the shell finds the terminal on descriptor 2.
- **Terminal:** a `VMIN` above 1 counts as 1, and `VTIME` is ignored; with `MAX_LINES` lines already, new settings leave the line being edited until a read makes room; no tab expansion (`XTABS`); a tab's backspaces are not capped at the output column, which agrees with Linux unless output interleaves with typing.
- **Hardware:** the UART, the real-time clock, and the GIC are at the fixed addresses of QEMU's `virt` machine, not read from the device tree.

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
| 4e: the current directory and symlinks | done |
| 5a: the terminal's core | done |
| 5b: console output through the terminal | done |
| 5c: terminal input | done |
| 6a: time and identity | done |
| 6b1: a shared frame allocator | done |
| 6b2: shared open files | done |
| 6b3a: copying and freeing an address space | done |
| 6b3b: processes in the core | done |
| 6b4: context switching | done |
| 6c: `execve` | done |
| 6d: the boundary between the HAL and the core | done |
| 6e1: signal actions | done |
| 6e2: `mprotect` | done |
| 6e3: preemption | done |
| 7a: non-canonical mode and `ppoll` | done |
| 7b: process groups, sessions, and the controlling terminal | done |
| 7c1: sending signals, and their default actions | done |
| 7c2a: signal handlers | done |
| 7c2b: waiting for signals | done |
| 7d1: Ctrl-C | done |
| 7d2a: stopped processes | done |
| 7d2b: background use of the terminal | done |
| 7d2c1: orphaned process groups | done |
| 7d2c2: waits that give way | not started |
| 7d2c3: hang-ups, and the rest of job control | not started |
| 8: target utilities and differential testing | not started |
