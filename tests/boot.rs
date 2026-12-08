//! Boot tests: boot the kernel in QEMU, and check what it prints on the serial
//! terminal. They need the kernel image, so a plain `cargo test` skips them;
//! `just kernel-boot-test` builds the image and runs them. The differential
//! tests among them boot nixpkgs' Linux too, with the same initramfs, and
//! compare what the programs print on each.

#[path = "../initramfs/archive.rs"]
#[allow(dead_code, reason = "build.rs uses what the tests do not")]
mod archive;

use std::{
    env,
    io::{BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::{self, Command, Stdio},
    sync::{OnceLock, mpsc},
    thread,
    time::{Duration, Instant},
};

/// How long a boot may take, from starting QEMU to the kernel powering off.
const TIMEOUT: Duration = Duration::from_secs(30);

/// What the kernel prints when something went wrong that it cannot carry on
/// from. Each ends in a power-off as clean as a normal end, so only the
/// output tells them apart.
const FAILURES: [&str; 5] = [
    "toykernel: panic",
    "toykernel: kernel fault",
    "toykernel: unexpected exception",
    "toykernel: user code faulted",
    "toykernel: user code trapped",
];

/// Boots the kernel with `cmdline` as its command line, and returns what it
/// printed. Panics if QEMU does not exit within [`TIMEOUT`], exits with a
/// failure status, or the kernel printed one of [`FAILURES`].
fn boot(cmdline: &str) -> String {
    let output = boot_raw(cmdline);
    for failure in FAILURES {
        assert!(!output.contains(failure), "the kernel failed:\n{output}");
    }
    output
}

/// Boots the kernel with `cmdline` as its command line, and returns what it
/// printed, with each "\r\n" turned into "\n". Panics if QEMU does not exit
/// within [`TIMEOUT`], or exits with a failure status.
fn boot_raw(cmdline: &str) -> String {
    boot_bytes(cmdline).replace("\r\n", "\n")
}

/// Boots the kernel with `cmdline` as its command line, and returns exactly
/// what it printed. Panics if QEMU does not exit within [`TIMEOUT`], or
/// exits with a failure status.
fn boot_bytes(cmdline: &str) -> String {
    boot_typing(cmdline, b"")
}

/// Boots the kernel with `cmdline` as its command line, types `input` on
/// its serial terminal, and returns what it printed, with each "\r\n"
/// turned into "\n", after checking it for [`FAILURES`]. QEMU takes the
/// input only as fast as the UART does, so it can all be written at once.
fn boot_typed(cmdline: &str, input: &[u8]) -> String {
    let output = boot_typing(cmdline, input).replace("\r\n", "\n");
    for failure in FAILURES {
        assert!(!output.contains(failure), "the kernel failed:\n{output}");
    }
    output
}

/// Boots the kernel with `cmdline` as its command line, types `input`, and
/// returns exactly what it printed. Panics if QEMU does not exit within
/// [`TIMEOUT`], or exits with a failure status.
fn boot_typing(cmdline: &str, input: &[u8]) -> String {
    run_typing(qemu(cmdline), input)
}

/// Runs QEMU as `qemu` says, types `input`, and returns exactly what the
/// guest printed. Panics as [`boot_typing`] does.
fn run_typing(mut qemu: Command, input: &[u8]) -> String {
    let mut child = qemu
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("QEMU starts");
    let mut stdin = child.stdin.take().expect("QEMU's stdin is piped");
    stdin.write_all(input).expect("QEMU takes the input");
    let mut stdout = child.stdout.take().expect("QEMU's stdout is piped");
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let mut output = String::new();
        let result = stdout.read_to_string(&mut output).map(|_| output);
        sender.send(result).ok();
    });

    let Ok(output) = receiver.recv_timeout(TIMEOUT) else {
        child.kill().ok();
        panic!("QEMU did not exit within {TIMEOUT:?}");
    };
    drop(stdin);
    let output = output.expect("QEMU's output is UTF-8");
    let status = child.wait().expect("QEMU exits");
    assert!(
        status.success(),
        "QEMU exited with {status}; the kernel printed:\n{output}"
    );
    output
}

/// How long [`boot_dialogue`] waits before it types, once the text it
/// waits for arrives: long enough for a command the line before started to
/// be running.
const SETTLE: Duration = Duration::from_millis(300);

/// Boots the kernel with `cmdline` as its command line, and holds a dialogue
/// with it: for each `(expect, send)` of `steps`, waits until the kernel
/// prints `expect`, each "\n" of it as "\r\n", after what it printed for
/// the steps before; then, after [`SETTLE`], types `send`. Returns what it
/// printed, with each "\r\n" turned into "\n", after checking it for
/// [`FAILURES`], and when each `expect` arrived. Panics if an `expect` or
/// QEMU's exit does not come within [`TIMEOUT`] of the boot, or QEMU exits
/// with a failure status.
fn boot_dialogue(cmdline: &str, steps: &[(&str, &[u8])]) -> (String, Vec<Instant>) {
    boot_paced(cmdline, steps, SETTLE)
}

/// [`boot_dialogue`], waiting `pause` rather than [`SETTLE`] before it
/// types.
fn boot_paced(cmdline: &str, steps: &[(&str, &[u8])], pause: Duration) -> (String, Vec<Instant>) {
    run_paced(qemu(cmdline), steps, pause)
}

/// [`boot_paced`], running QEMU as `qemu` says.
fn run_paced(
    mut qemu: Command,
    steps: &[(&str, &[u8])],
    pause: Duration,
) -> (String, Vec<Instant>) {
    let mut child = qemu
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("QEMU starts");
    let mut stdin = child.stdin.take().expect("QEMU's stdin is piped");
    let mut stdout = child.stdout.take().expect("QEMU's stdout is piped");
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let mut chunk = [0u8; 4096];
        while let Ok(n @ 1..) = stdout.read(&mut chunk) {
            if sender.send(chunk[..n].to_vec()).is_err() {
                break;
            }
        }
    });
    let deadline = Instant::now() + TIMEOUT;
    // Takes the next bytes QEMU prints; false once it exits, or at the
    // deadline.
    let receive = |output: &mut Vec<u8>| match receiver
        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
    {
        Ok(chunk) => {
            output.extend(chunk);
            true
        },
        Err(_) => false,
    };
    let mut output = Vec::new();
    let mut from = 0;
    let mut times = Vec::new();
    for (expect, send) in steps {
        let expect = expect.replace('\n', "\r\n");
        let expect = expect.as_bytes();
        loop {
            if let Some(at) = output[from..]
                .windows(expect.len())
                .position(|w| w == expect)
            {
                from += at + expect.len();
                times.push(Instant::now());
                break;
            }
            if !receive(&mut output) {
                child.kill().ok();
                panic!(
                    "the kernel did not print {:?}; it printed:\n{}",
                    String::from_utf8_lossy(expect),
                    String::from_utf8_lossy(&output)
                );
            }
        }
        thread::sleep(pause);
        stdin.write_all(send).expect("QEMU takes the input");
    }
    while receive(&mut output) {}
    if Instant::now() >= deadline {
        child.kill().ok();
        panic!("QEMU did not exit within {TIMEOUT:?}");
    }
    drop(stdin);
    let output = String::from_utf8(output)
        .expect("QEMU's output is UTF-8")
        .replace("\r\n", "\n");
    let status = child.wait().expect("QEMU exits");
    assert!(
        status.success(),
        "QEMU exited with {status}; the kernel printed:\n{output}"
    );
    for failure in FAILURES {
        assert!(!output.contains(failure), "the kernel failed:\n{output}");
    }
    (output, times)
}

/// Boots the kernel with `cmdline` as its command line, and returns each
/// line it printed, without its line ending, with when it arrived. Panics
/// if QEMU does not exit within [`TIMEOUT`].
fn boot_lines(cmdline: &str) -> Vec<(Instant, String)> {
    let mut child = qemu(cmdline)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .expect("QEMU starts");
    let stdout = child.stdout.take().expect("QEMU's stdout is piped");
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else {
                break;
            };
            sender
                .send((Instant::now(), line.trim_end_matches('\r').to_string()))
                .ok();
        }
    });
    let deadline = Instant::now() + TIMEOUT;
    let mut lines = Vec::new();
    while let Ok(line) = receiver.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        lines.push(line);
    }
    if Instant::now() >= deadline {
        child.kill().ok();
        panic!("QEMU did not exit within {TIMEOUT:?}");
    }
    child.wait().expect("QEMU exits");
    lines
}

/// The QEMU command that boots the kernel image with `cmdline`.
fn qemu(cmdline: &str) -> Command {
    let kernel = env::var("TOYKERNEL_KERNEL").expect(
        "TOYKERNEL_KERNEL names the kernel image; run the tests with `just kernel-boot-test`",
    );
    machine(&kernel, cmdline)
}

/// The QEMU command that boots nixpkgs' Linux with the kernel's initramfs,
/// and `cmdline` as the kernel's would read it: `init=` becomes `rdinit=`,
/// as the program is in the initramfs, the console is the serial port, and
/// Linux prints nothing of its own, and powers off once init exits.
fn linux(cmdline: &str) -> Command {
    let kernel = env::var("TOYKERNEL_LINUX")
        .expect("TOYKERNEL_LINUX names Linux's image; run the tests with `just kernel-boot-test`");
    let cmdline = cmdline.replacen("init=", "rdinit=", 1);
    let mut qemu = machine(
        &kernel,
        &format!("console=ttyAMA0 loglevel=0 panic=-1 {cmdline}"),
    );
    qemu.arg("-initrd").arg(initramfs());
    qemu
}

/// The initramfs, written once for the tests that boot Linux, as build.rs
/// writes it for the kernel: in Cargo's directory for the tests' files,
/// under the target directory, rather than a shared one; under a name of
/// its own first, then renamed, so that another run never reads half of it.
fn initramfs() -> &'static Path {
    static PATH: OnceLock<PathBuf> = OnceLock::new();
    PATH.get_or_init(|| {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let archive = archive::initramfs(&root.join("initramfs/initramfs.list"), &mut |_| {});
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR"));
        let partial = dir.join(format!("initramfs.cpio.{}", process::id()));
        let path = dir.join("initramfs.cpio");
        std::fs::write(&partial, archive).expect("the target directory is writable");
        std::fs::rename(&partial, &path).expect("the target directory is writable");
        path
    })
}

/// The QEMU command that boots `kernel` with `cmdline`.
fn machine(kernel: &str, cmdline: &str) -> Command {
    let mut qemu = Command::new("qemu-system-aarch64");
    qemu.args(["-machine", "virt,gic-version=3", "-m", "256M", "-smp", "1"]);
    qemu.args([
        "-display",
        "none",
        "-serial",
        "stdio",
        "-monitor",
        "none",
        "-no-reboot",
    ]);
    qemu.args(["-kernel", kernel]);
    // On an Apple Silicon Mac, Apple's hypervisor runs the guest natively;
    // elsewhere, QEMU emulates a Cortex-A72.
    if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        qemu.args(["-accel", "hvf", "-cpu", "host"]);
    } else {
        qemu.args(["-cpu", "cortex-a72"]);
    }
    if !cmdline.is_empty() {
        qemu.args(["-append", cmdline]);
    }
    qemu
}

/// What the programs printed in `output`, a guest's: each "\r\n" turned
/// into "\n", and the kernel's own lines, which start with `toykernel: `,
/// left out.
fn programs(output: &str) -> String {
    output
        .replace("\r\n", "\n")
        .lines()
        .filter(|line| !line.starts_with("toykernel: "))
        .map(|line| format!("{line}\n"))
        .collect()
}

/// Boots the kernel and Linux with `cmdline`, holds the same dialogue with
/// each, as [`boot_dialogue`] says, and checks that the programs print the
/// same on each, as [`programs`] says. Returns what they print.
fn differ_dialogue(cmdline: &str, steps: &[(&str, &[u8])]) -> String {
    let ours = programs(&boot_dialogue(cmdline, steps).0);
    let theirs = programs(&run_paced(linux(cmdline), steps, SETTLE).0);
    assert_eq!(ours, theirs, "the kernel's, then Linux's");
    ours
}

/// Boots the kernel and Linux with `cmdline`, types `input` on each, and
/// checks that the programs print the same on each, as [`programs`] says.
/// Returns what they print.
fn differ(cmdline: &str, input: &[u8]) -> String {
    let ours = programs(&boot_typed(cmdline, input));
    let theirs = programs(&run_typing(linux(cmdline), input));
    assert_eq!(ours, theirs, "the kernel's, then Linux's");
    ours
}

#[test]
#[ignore = "needs the kernel image; run `just kernel-boot-test`"]
fn runs_init_in_user_mode() {
    // init.s checks each outcome of `write`, and that a forked child's
    // registers, TPIDR_EL0 and the floating-point ones included, leave the
    // parent's; it exits with status 0 only if every one was as expected.
    // Its output comes from its two writes that succeed, the second cut
    // short by a fault.
    let output = boot("toykernel.selftest=builtin");
    assert_eq!(
        output,
        "toykernel: booted\n\
         toykernel: memory: 256 MiB\n\
         toykernel: command line: toykernel.selftest=builtin\n\
         toykernel: heap ok\n\
         toykernel: kernel page tables on: 134 tables\n\
         toykernel: initramfs: 406 inodes\n\
         hello from EL0\n\
         ok\n\
         toykernel: unimplemented syscall 999\n\
         toykernel: init exited with status 0\n\
         toykernel: powering off\n"
    );
}

#[test]
#[ignore = "needs the kernel image; run `just kernel-boot-test`"]
fn the_kernels_code_is_read_only() {
    let output = boot_raw("toykernel.selftest=write-text");
    assert!(
        output.contains("toykernel: writing to the kernel's code\ntoykernel: kernel fault: permission fault at level 3"),
        "the kernel printed:\n{output}"
    );
    assert!(
        !output.contains("toykernel: the kernel's code is writable"),
        "the kernel printed:\n{output}"
    );
}

#[test]
#[ignore = "needs the kernel image; run `just kernel-boot-test`"]
fn reads_the_command_line() {
    let output = boot("toykernel.test=1 toykernel.selftest=builtin hello world");
    assert!(
        output.contains(
            "toykernel: command line: toykernel.test=1 toykernel.selftest=builtin hello world\n"
        ),
        "the kernel printed:\n{output}"
    );
    assert!(
        output.ends_with("toykernel: powering off\n"),
        "the kernel printed:\n{output}"
    );
}

#[test]
#[ignore = "needs the kernel image; run `just kernel-boot-test`"]
fn runs_busybox_echo() {
    // BusyBox's echo writes with `write`; its start-up exercises the C
    // library's: the auxiliary vector, `brk`, `mmap`, the IDs, the mask.
    let output = boot("init=/bin/busybox echo hello from busybox");
    assert!(
        output.contains("hello from busybox\ntoykernel: init exited with status 0\n"),
        "the kernel printed:\n{output}"
    );
    assert!(
        !output.contains("unimplemented syscall"),
        "the kernel printed:\n{output}"
    );
}

#[test]
#[ignore = "needs the kernel image; run `just kernel-boot-test`"]
fn runs_busybox_seq_through_stdio() {
    // seq writes through the C library's buffered output, with `writev`,
    // after asking `ioctl` for the terminal's window size.
    let output = boot("init=/bin/busybox seq 3");
    assert!(
        output.contains("1\n2\n3\ntoykernel: init exited with status 0\n"),
        "the kernel printed:\n{output}"
    );
    assert!(
        !output.contains("unimplemented syscall"),
        "the kernel printed:\n{output}"
    );
}

#[test]
#[ignore = "needs the kernel image; run `just kernel-boot-test`"]
fn runs_init_through_a_symlink() {
    // `/bin/echo` is a symlink to `busybox`, which runs the applet its first
    // argument names.
    let output = boot("init=/bin/echo hello through a symlink");
    assert!(
        output.contains("hello through a symlink\ntoykernel: init exited with status 0\n"),
        "the kernel printed:\n{output}"
    );
}

#[test]
#[ignore = "needs the kernel image; run `just kernel-boot-test`"]
fn refuses_an_init_it_cannot_run() {
    // ENOENT is 2; EACCES, for a file without an execute bit, 13.
    for (init, error) in [("/bin/nope", 2), ("/etc/passwd", 13)] {
        let output = boot_raw(&format!("init={init}"));
        assert!(
            output.contains("toykernel: panic")
                && output.contains(&format!("cannot run init {init}: error {error}\n")),
            "the kernel printed:\n{output}"
        );
    }
}

#[test]
#[ignore = "needs the kernel image; run `just kernel-boot-test`"]
fn runs_busybox_cat() {
    // cat opens each file, reads it to its end, and closes it; it tries
    // `sendfile` first, which the kernel does not have yet.
    let output = boot("init=/bin/cat /etc/passwd /etc/group");
    assert!(
        output.contains("root:x:0:0:root:/root:/bin/sh\n"),
        "the kernel printed:\n{output}"
    );
    assert!(
        output.contains("root:x:0:\ntoykernel: init exited with status 0\n"),
        "the kernel printed:\n{output}"
    );
}

#[test]
#[ignore = "needs the kernel image; run `just kernel-boot-test`"]
fn cat_reports_a_missing_file() {
    // `openat` fails with ENOENT, which BusyBox reports, then exits with 1.
    let output = boot("init=/bin/cat /etc/nope");
    assert!(
        output.contains("cat: can't open '/etc/nope': No such file or directory\n"),
        "the kernel printed:\n{output}"
    );
    assert!(
        output.contains("toykernel: init exited with status 1\n"),
        "the kernel printed:\n{output}"
    );
}

/// `output` without ANSI color sequences, which BusyBox's `ls` writes on a
/// terminal: an escape, `[`, digits and semicolons, then `m`.
fn without_colors(output: &str) -> String {
    let mut plain = String::new();
    let mut chars = output.chars();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            for c in chars.by_ref() {
                if c == 'm' {
                    break;
                }
            }
        } else {
            plain.push(c);
        }
    }
    plain
}

#[test]
#[ignore = "needs the kernel image; run `just kernel-boot-test`"]
fn runs_busybox_ls() {
    // ls stats its argument, then reads the directory with `getdents64`.
    let output = without_colors(&boot("init=/bin/ls /"));
    assert!(
        output.contains("bin   dev   etc   root  tmp\ntoykernel: init exited with status 0\n"),
        "the kernel printed:\n{output}"
    );
}

#[test]
#[ignore = "needs the kernel image; run `just kernel-boot-test`"]
fn runs_busybox_ls_long() {
    // ls -l also stats each entry, and reads /etc/passwd and /etc/group to
    // name the owners.
    let output = without_colors(&boot("init=/bin/ls -l /etc"));
    assert!(
        output.contains(
            "total 8\n\
             -rw-r--r--    1 root     root            10 Jan  1  1970 group\n\
             -rw-r--r--    1 root     root            30 Jan  1  1970 passwd\n"
        ),
        "the kernel printed:\n{output}"
    );
    let output = without_colors(&boot("init=/bin/ls -la /dev"));
    assert!(
        output.contains("crw-------    1 root     root        5,   1 Jan  1  1970 console\n"),
        "the kernel printed:\n{output}"
    );
    assert!(
        output.contains("drwxr-xr-x    7 root     root           140 Jan  1  1970 ..\n"),
        "the kernel printed:\n{output}"
    );
}

#[test]
#[ignore = "needs the kernel image; run `just kernel-boot-test`"]
fn runs_busybox_pwd() {
    let output = boot("init=/bin/pwd");
    assert!(
        output.contains("\n/\ntoykernel: init exited with status 0\n"),
        "the kernel printed:\n{output}"
    );
}

#[test]
#[ignore = "needs the kernel image; run `just kernel-boot-test`"]
fn ls_long_shows_symlink_targets() {
    // ls -l reads each symlink's target with `readlinkat`.
    let output = without_colors(&boot("init=/bin/ls -l /bin"));
    for applet in ["cat", "echo", "ls", "pwd", "sh", "whoami"] {
        assert!(
            output.contains(&format!(" 7 Jan  1  1970 {applet} -> busybox\n")),
            "the kernel printed:\n{output}"
        );
    }
    assert!(
        !output.contains("cannot read link"),
        "the kernel printed:\n{output}"
    );
}

#[test]
#[ignore = "needs the kernel image; run `just kernel-boot-test`"]
fn the_terminal_sends_each_newline_as_a_carriage_return_and_a_newline() {
    // ONLCR, applied once: by the core's terminal, not again by the HAL.
    let output = boot_bytes("init=/bin/echo hi");
    assert!(
        output.contains("\nhi\r\ntoykernel: init exited"),
        "the kernel printed:\n{output:?}"
    );
    assert!(!output.contains("\r\r"), "the kernel printed:\n{output:?}");
}

#[test]
#[ignore = "needs the kernel image; run `just kernel-boot-test`"]
fn cat_echoes_typed_lines_and_ends_at_end_of_file() {
    // The terminal echoes `abc` and Enter; cat's read blocks until the line
    // is complete, then cat writes it back; `^D` gives cat end of file.
    let output = boot_typed("init=/bin/cat", b"abc\r\x04");
    assert!(
        output.contains("abc\nabc\ntoykernel: init exited with status 0\n"),
        "the kernel printed:\n{output}"
    );
}

#[test]
#[ignore = "needs the kernel image; run `just kernel-boot-test`"]
fn typed_erase_takes_back_a_byte() {
    // DEL erases `x`, on the screen as backspace, space, backspace.
    let output = boot_typed("init=/bin/cat", b"abx\x7fc\r\x04");
    assert!(
        output.contains("abx\x08 \x08c\n"),
        "the kernel printed:\n{output:?}"
    );
    assert!(
        output.contains("\nabc\ntoykernel: init exited with status 0\n"),
        "the kernel printed:\n{output:?}"
    );
}

#[test]
#[ignore = "needs the kernel image; run `just kernel-boot-test`"]
fn sleep_takes_its_time() {
    // `nanosleep` waits on the timer: from the line the kernel prints just
    // before starting init to the line it prints when init exits, at least
    // the second, and not much more. The boot before does not count.
    let lines = boot_lines("init=/bin/busybox sleep 1");
    let when = |start: &str| {
        lines
            .iter()
            .find(|(_, line)| line.starts_with(start))
            .unwrap_or_else(|| panic!("no line starts with {start:?} in {lines:?}"))
            .0
    };
    let slept = when("toykernel: init exited with status 0") - when("toykernel: initramfs:");
    assert!(
        Duration::from_secs(1) <= slept && slept < Duration::from_secs(3),
        "init took {slept:?}"
    );
}

#[test]
#[ignore = "needs the kernel image; run `just kernel-boot-test`"]
fn the_shell_forks_and_waits() {
    // A subshell is a forked child: it changes its copy of the positional
    // parameter, and exits with 3, which the parent's `wait4` reports. A
    // second child shows the first was collected. No `=` in the script:
    // the command line would make the word an environment variable.
    let output = boot(
        r#"init=/bin/sh -c "set -- 1; (set -- 2; echo child $1; exit 3); echo parent $1 status $?; (exit 4); echo again $?""#,
    );
    let child = output.find("child 2\n").expect(&output);
    let parent = output.find("parent 1 status 3\n").expect(&output);
    let again = output.find("again 4\n").expect(&output);
    let exit = output
        .find("toykernel: init exited with status 0")
        .expect(&output);
    assert!(child < parent && parent < again && again < exit, "{output}");
}

#[test]
#[ignore = "needs the kernel image; run `just kernel-boot-test`"]
fn the_shell_runs_a_program_in_a_child() {
    // The shell forks for `/bin/echo`, which is not its last command, and
    // the child calls `execve`, which loads BusyBox afresh.
    let output = boot(r#"init=/bin/sh -c "echo parent; /bin/echo child; exit 3""#);
    let parent = output.find("parent\n").expect(&output);
    let child = output.find("child\n").expect(&output);
    let exit = output
        .find("toykernel: init exited with status 3")
        .expect(&output);
    assert!(parent < child && child < exit, "{output}");
    // The shell, and the program it runs, call only syscalls the kernel
    // implements.
    assert!(!output.contains("unimplemented syscall"), "{output}");
}

#[test]
#[ignore = "needs the kernel image; run `just kernel-boot-test`"]
fn the_timer_preempts_a_busy_process() {
    // The shell starts `/bin/echo` in the background, then counts in a loop
    // without a syscall: the child prints only if the timer preempts the
    // shell. Without preemption, the shell would end, and with it the
    // kernel, first. No `=` in the script: the command line would make the
    // word an environment variable.
    let output = boot(
        r#"init=/bin/sh -c "/bin/echo child & set -- 0; while [ $1 -lt 50000 ]; do set -- $(($1 + 1)); done; echo parent""#,
    );
    let child = output.find("child\n").expect(&output);
    let parent = output.find("parent\n").expect(&output);
    assert!(child < parent, "{output}");
}

#[test]
#[ignore = "needs the kernel image; run `just kernel-boot-test`"]
fn the_interactive_shell_edits_its_lines() {
    // An interactive shell edits each line itself: it puts the terminal in
    // non-canonical mode, and waits for each key with `ppoll`. DEL takes
    // back the `8`; `X42`, the shell's result, is not in the echo. The
    // terminal may echo the next line's first bytes anywhere around it, as
    // they arrive, but not within it: `echo` writes it at once.
    let output = boot_typed("init=/bin/sh", b"echo X$((6*8\x7f7))\rexit 4\r");
    assert!(output.contains("X42\n"), "{output:?}");
    assert!(
        output.contains("toykernel: init exited with status 4"),
        "{output:?}"
    );
    assert!(!output.contains("unimplemented syscall"), "{output:?}");
}

#[test]
#[ignore = "needs the kernel image; run `just kernel-boot-test`"]
fn a_shell_in_its_own_session_has_job_control() {
    // `setsid -c` leads a new session and takes the console as its
    // controlling terminal, then runs the shell, which turns job control on
    // and runs `/bin/echo` as a foreground job, in a process group of its
    // own. `X42` is the program's, not the echo's.
    let output = boot_typed(
        "init=/bin/setsid -c /bin/sh",
        b"/bin/echo X$((6*7))\rexit 5\r",
    );
    assert!(!output.contains("job control turned off"), "{output:?}");
    assert!(output.contains("X42\n"), "{output:?}");
    assert!(
        output.contains("toykernel: init exited with status 5"),
        "{output:?}"
    );
    assert!(!output.contains("unimplemented syscall"), "{output:?}");
    // Without a session of its own, the shell has no controlling terminal,
    // as init on Linux has none.
    let output = boot_typed("init=/bin/sh", b"exit 6\r");
    assert!(output.contains("job control turned off"), "{output:?}");
}

#[test]
#[ignore = "needs the kernel image; run `just kernel-boot-test`"]
fn a_signal_ends_a_process() {
    // A shell that sends itself SIGTERM ends by it: its parent reports 143,
    // 128 and the signal. Then a middle shell's subshell, in which `$$` is
    // still the middle shell's ID, sends SIGTERM to the middle shell, which
    // waits for it, so is not running: it ends at once, without echoing
    // `never`. The subshell goes on, but init, which collects the middle
    // shell, may end before it echoes `C`, and with init the kernel. No `=`
    // in the script: the command line would make the word a variable.
    let output = boot(
        r#"init=/bin/sh -c "/bin/sh -c 'kill -TERM $$'; echo A$?; /bin/sh -c '(kill -TERM $$; echo C); echo never'; echo B$?""#,
    );
    assert!(output.contains("A143\n"), "{output}");
    assert!(output.contains("B143\n"), "{output}");
    // The kernel prints the command line, which has the word.
    assert!(!output.contains("\nnever\n"), "{output}");
    assert!(!output.contains("unimplemented syscall"), "{output}");
}

#[test]
#[ignore = "needs the kernel image; run `just kernel-boot-test`"]
fn a_trap_runs_when_its_signal_arrives() {
    // The shell's handler for SIGUSR1 runs from the signal frame the HAL
    // writes, and returns through rt_sigreturn, which restores the
    // registers; the shell then runs the trap, and goes on.
    let output = boot(r#"init=/bin/sh -c "trap 'echo caught' USR1; kill -USR1 $$; echo after""#);
    let caught = output.find("\ncaught\n").expect(&output);
    let after = output.find("\nafter\n").expect(&output);
    assert!(caught < after, "{output}");
    assert!(!output.contains("unimplemented syscall"), "{output}");
}

#[test]
#[ignore = "needs the kernel image; run `just kernel-boot-test`"]
fn a_caught_signal_reaches_a_waiting_shell() {
    // The child signals the shell, which waits for it, so is not running:
    // the signal interrupts the wait, the shell's handler runs, and the
    // shell waits again; it runs the trap once the child ends.
    let output = boot(
        r#"init=/bin/sh -c "trap 'echo got' USR1; /bin/sh -c 'kill -USR1 $PPID; echo sent'; echo done""#,
    );
    let sent = output.find("\nsent\n").expect(&output);
    let got = output.find("\ngot\n").expect(&output);
    let done = output.find("\ndone\n").expect(&output);
    assert!(sent < got && got < done, "{output}");
}

#[test]
#[ignore = "needs the kernel image; run `just kernel-boot-test`"]
fn wait_collects_a_background_job_a_signal_ended() {
    // `wait` blocks every signal, then waits in rt_sigsuspend for its
    // SIGCHLD handler: the busy child the shell sends SIGTERM ends, its
    // parent gets SIGCHLD, and `wait` reports 143.
    let output = boot(
        r#"init=/bin/sh -c "/bin/sh -c 'while true; do :; done' & kill $!; wait $!; echo B$?""#,
    );
    assert!(output.contains("\nB143\n"), "{output}");
    assert!(!output.contains("unimplemented syscall"), "{output}");
}

#[test]
#[ignore = "needs the kernel image; run `just kernel-boot-test`"]
fn a_sigchld_trap_runs_when_a_child_ends() {
    let output = boot(r#"init=/bin/sh -c "trap 'echo reaped' CHLD; /bin/echo x; echo done""#);
    let x = output.find("\nx\n").expect(&output);
    let reaped = output.find("\nreaped\n").expect(&output);
    let done = output.find("\ndone\n").expect(&output);
    assert!(x < reaped && reaped < done, "{output}");
}

#[test]
#[ignore = "needs the kernel image; run `just kernel-boot-test`"]
fn ctrl_c_ends_the_foreground_job() {
    // Without `init=`, the kernel runs a shell with job control. `sleep 100`
    // runs as the foreground job; Ctrl-C ends it, and the prompt comes back
    // at once. `exit` then ends the shell with the status of `echo`.
    let (output, times) = boot_dialogue(
        "",
        &[
            ("# ", b"sleep 100\r"),
            ("sleep 100\n", b"\x03"),
            ("# ", b"echo hi\r"),
            ("\nhi\n", b"exit\r"),
        ],
    );
    let back = times[2] - times[1];
    assert!(back < Duration::from_secs(2), "{back:?}: {output:?}");
    assert!(output.contains("sleep 100\n^C"), "{output:?}");
    assert!(!output.contains("job control turned off"), "{output:?}");
    assert!(
        output.contains("toykernel: init exited with status 0"),
        "{output:?}"
    );
    assert!(!output.contains("unimplemented syscall"), "{output:?}");
}

#[test]
#[ignore = "needs the kernel image; run `just kernel-boot-test`"]
fn ctrl_c_ends_a_busy_foreground_job() {
    // Init, a shell without job control, waits in wait4 for a child that
    // took the console for a session of its own, so only the child is in
    // the foreground. Ctrl-C arrives while the child runs: its parent's
    // wait4, which the child's end completes, returns it, and the shell
    // reports 130, 128 and SIGINT.
    let (output, _) = boot_dialogue(
        "init=/bin/sh -c \"/bin/setsid -c /bin/sh -c 'while :; do :; done'; echo B$?\"",
        &[("inodes\n", b"\x03")],
    );
    assert!(output.contains("^CB130\n"), "{output:?}");
    assert!(
        output.contains("toykernel: init exited with status 0"),
        "{output:?}"
    );
}

#[test]
#[ignore = "needs the kernel image; run `just kernel-boot-test`"]
fn ctrl_z_stops_the_foreground_job_and_fg_continues_it() {
    // Ctrl-Z stops `sleep 100`, and the shell, whose wait4 reports it,
    // prints the job stopped and its prompt. `fg` continues it in the
    // foreground, where Ctrl-C ends it.
    let (output, times) = boot_dialogue(
        "",
        &[
            ("# ", b"sleep 100\r"),
            ("sleep 100\n", b"\x1a"),
            ("# ", b"fg\r"),
            ("fg\nsleep 100\n", b"\x03"),
            ("# ", b"exit\r"),
        ],
    );
    let back = times[2] - times[1];
    assert!(back < Duration::from_secs(2), "{back:?}: {output:?}");
    let back = times[4] - times[3];
    assert!(back < Duration::from_secs(2), "{back:?}: {output:?}");
    assert!(output.contains("^Z[1]+  Stopped"), "{output:?}");
    assert!(
        output.contains("toykernel: init exited with status 130"),
        "{output:?}"
    );
    assert!(!output.contains("unimplemented syscall"), "{output:?}");
}

#[test]
#[ignore = "needs the kernel image; run `just kernel-boot-test`"]
fn a_background_job_that_reads_the_console_stops() {
    // `cat`, in the background, runs while the shell waits for `sleep`: it
    // reads the console, which SIGTTIN stops it for, and the shell reports
    // it stopped. The shell refuses to exit once with a stopped job.
    let (output, _) = boot_dialogue(
        "",
        &[
            ("# ", b"cat & sleep 1\r"),
            ("[1]+  Stopped (tty input)", b"exit\r"),
            ("You have stopped jobs.\n", b"exit\r"),
        ],
    );
    assert!(
        output.contains("toykernel: init exited with status"),
        "{output:?}"
    );
}

#[test]
#[ignore = "needs the kernel image; run `just kernel-boot-test`"]
fn the_jobs_of_a_shell_that_is_init_are_orphaned() {
    // With the shell as init, its jobs' parent is init, so their process
    // groups are orphaned, as on Linux: Ctrl-Z stops nothing, and Ctrl-C
    // still ends the job; a background read of the console gets EIO.
    let (output, _) = boot_dialogue(
        "init=/bin/setsid -c /bin/sh",
        &[
            ("# ", b"sleep 100\r"),
            ("sleep 100\n", b"\x1a"),
            ("^Z", b"\x03"),
            ("# ", b"cat & sleep 1\r"),
            ("read error: I/O error\n", b"exit\r"),
        ],
    );
    assert!(!output.contains("Stopped"), "{output:?}");
    assert!(
        output.contains("toykernel: init exited with status 0"),
        "{output:?}"
    );
}

#[test]
#[ignore = "needs the kernel image; run `just kernel-boot-test`"]
fn a_background_sleep_ends_while_the_shell_waits_at_its_prompt() {
    // `sleep 2` in the background. A line typed while it sleeps has the
    // shell run, then wait for input at its prompt, the sleep stored: ticks
    // reach the core as the HAL waits, so the sleep ends on time, and at the
    // next line the shell reports it done.
    let (output, _) = boot_paced(
        "",
        &[
            ("# ", b"sleep 2 &\r"),
            ("sleep 2 &\n", b"\r"),
            // The echo of that line, whatever the shell prints next.
            ("\n", b"\r"),
            ("Done", b"exit\r"),
        ],
        Duration::from_millis(1500),
    );
    assert!(output.contains("[1]+  Done"), "{output:?}");
    assert!(
        output.contains("toykernel: init exited with status 0"),
        "{output:?}"
    );
}

#[test]
#[ignore = "needs the kernel image; run `just kernel-boot-test`"]
fn a_background_job_runs_while_the_shell_waits_at_its_prompt() {
    // `cat`, in the background, runs while the shell waits for input at its
    // prompt, as the shell gives way: it reads the console, which SIGTTIN
    // stops it for, and at the next line the shell reports it stopped.
    let (output, _) = boot_dialogue(
        "",
        &[
            // The shell reports the job stopped at its next prompt, which
            // may come before or after the line typed next.
            ("# ", b"cat &\r"),
            ("cat &\n", b"\r"),
            ("[1]+  Stopped (tty input)", b"exit\r"),
            ("You have stopped jobs.\n", b"exit\r"),
        ],
    );
    assert!(
        output.contains("toykernel: init exited with status"),
        "{output:?}"
    );
}

#[test]
#[ignore = "needs the kernel image; run `just kernel-boot-test`"]
fn a_stopped_job_hangs_up_when_its_shell_exits() {
    // A second shell runs a job that traps SIGHUP, stopped by Ctrl-Z. The
    // second shell's exit leaves the job's group orphaned, with a stopped
    // member: it gets SIGHUP, then SIGCONT, and its trap runs.
    let (output, _) = boot_dialogue(
        "",
        &[
            ("# ", b"sh\r"),
            ("# ", b"sh -c 'trap \"echo HUP; exit\" HUP; sleep 100'\r"),
            ("sleep 100'\n", b"\x1a"),
            ("Stopped", b"exit\r"),
            ("You have stopped jobs.\n", b"exit\r"),
            ("HUP\n", b"exit\r"),
        ],
    );
    assert!(
        output.contains("toykernel: init exited with status 0"),
        "{output:?}"
    );
}

#[test]
#[ignore = "needs the kernel image; run `just kernel-boot-test`"]
fn bg_continues_a_stopped_job_in_the_background() {
    // Ctrl-Z stops `sleep 100`; `bg` continues it in the background, which
    // `jobs` shows running; `kill %1` ends it.
    let (output, _) = boot_dialogue(
        "",
        &[
            ("# ", b"sleep 100\r"),
            ("sleep 100\n", b"\x1a"),
            ("Stopped", b"bg\r"),
            ("bg\n", b"jobs\r"),
            ("Running", b"kill %1\r"),
            ("Terminated", b"exit\r"),
        ],
    );
    assert!(output.contains("[1]+  Running"), "{output:?}");
    assert!(
        output.contains("toykernel: init exited with status 0"),
        "{output:?}"
    );
}

#[test]
#[ignore = "needs the kernel image; run `just kernel-boot-test`"]
fn the_target_programs_print_what_they_print_on_linux() {
    // Step 8's programs, but the pipe, as on Linux.
    let output = differ(
        "init=/bin/sh -c \"whoami; pwd; cd /etc; pwd; ls /; ls -l /etc; cat /etc/passwd\"",
        b"",
    );
    assert!(output.starts_with("root\n/\n/etc\n"), "{output:?}");
    assert!(
        output.contains("root:x:0:0:root:/root:/bin/sh\n"),
        "{output:?}"
    );
}

#[test]
#[ignore = "needs the kernel image; run `just kernel-boot-test`"]
fn cat_sends_files_as_on_linux() {
    // BusyBox's cat sends each file with `sendfile`, which the kernel has.
    let cmdline = "init=/bin/sh -c \"cat /etc/passwd; cat /etc/group\"";
    let ours = boot_typed(cmdline, b"");
    assert!(!ours.contains("unimplemented syscall"), "{ours}");
    assert_eq!(
        programs(&ours),
        programs(&run_typing(linux(cmdline), b"")),
        "the kernel's, then Linux's"
    );
}

#[test]
#[ignore = "needs the kernel image; run `just kernel-boot-test`"]
fn pipelines_print_as_on_linux() {
    // `ls / | cat`, step 8's last program; a builtin's output through a
    // pipe; and `cat`'s sendfile into one.
    let cmdline = "init=/bin/sh -c \"ls / | cat; echo hi | cat; cat /etc/passwd | cat\"";
    let ours = boot_typed(cmdline, b"");
    assert!(!ours.contains("unimplemented syscall"), "{ours}");
    let output = programs(&ours);
    assert_eq!(
        output,
        programs(&run_typing(linux(cmdline), b"")),
        "the kernel's, then Linux's"
    );
    assert!(output.contains("bin\n"), "{output:?}");
    assert!(output.contains("\nhi\nroot:x:0:0:"), "{output:?}");
}

#[test]
#[ignore = "needs the kernel image; run `just kernel-boot-test`"]
fn an_interactive_session_looks_as_on_linux() {
    // The default shell, at its prompt, as a person types each line.
    let output = differ_dialogue(
        "init=/bin/sh -c \"/bin/setsid -c /bin/sh; exit\"",
        &[
            ("# ", b"whoami\r"),
            ("# ", b"cd /etc\r"),
            ("# ", b"pwd\r"),
            ("# ", b"ls -l\r"),
            ("# ", b"ls / | cat\r"),
            ("# ", b"exit\r"),
        ],
    );
    assert!(output.contains("/etc # pwd\n/etc\n"), "{output:?}");
}
