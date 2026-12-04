//! Boot tests: boot the kernel in QEMU, and check what it prints on the serial
//! terminal. They need the kernel image, so a plain `cargo test` skips them;
//! `just kernel-boot-test` builds the image and runs them.

use std::{
    env,
    io::Read,
    process::{Command, Stdio},
    sync::mpsc,
    thread,
    time::Duration,
};

/// How long a boot may take, from starting QEMU to the kernel powering off.
const TIMEOUT: Duration = Duration::from_secs(30);

/// Boots the kernel with `cmdline` as its command line, and returns what it
/// printed, with each "\r\n" turned into "\n". Panics if QEMU does not exit
/// within [`TIMEOUT`], exits with a failure status, or the kernel panicked.
fn boot(cmdline: &str) -> String {
    let kernel = env::var("TOYKERNEL_KERNEL").expect(
        "TOYKERNEL_KERNEL names the kernel image; run the tests with `just kernel-boot-test`",
    );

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
    qemu.args(["-kernel", &kernel]);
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

    let mut child = qemu
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .expect("QEMU starts");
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
    let output = output
        .expect("QEMU's output is UTF-8")
        .replace("\r\n", "\n");
    let status = child.wait().expect("QEMU exits");
    assert!(
        status.success(),
        "QEMU exited with {status}; the kernel printed:\n{output}"
    );
    // A panic powers off as cleanly as a normal end does, so only the
    // output tells them apart.
    assert!(
        !output.contains("toykernel: panic"),
        "the kernel panicked:\n{output}"
    );
    output
}

#[test]
#[ignore = "needs the kernel image; run `just kernel-boot-test`"]
fn boots_and_powers_off() {
    let output = boot("");
    assert_eq!(
        output,
        "toykernel: booted\n\
         toykernel: memory: 256 MiB\n\
         toykernel: heap ok\n\
         toykernel: kernel page tables on: 133 tables\n\
         toykernel: powering off\n"
    );
}

#[test]
#[ignore = "needs the kernel image; run `just kernel-boot-test`"]
fn reads_the_command_line() {
    let output = boot("init=/bin/sh hello world");
    assert!(
        output.contains("toykernel: command line: init=/bin/sh hello world\n"),
        "the kernel printed:\n{output}"
    );
    assert!(
        output.ends_with("toykernel: powering off\n"),
        "the kernel printed:\n{output}"
    );
}
