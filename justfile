# The shared recipes: format, lint, test, and bump, for every language. They
# come from the monorepo repository, https://github.com/larry0x/monorepo, and
# `just sync-tools` copies them into base.just. This file holds the recipes of
# this repository alone, and replaces a shared recipe by defining one of the
# same name.
import 'base.just'

# ----------------------------------- Kernel -----------------------------------

# The bare-metal target, and the kernel image built for it.
kernel_target := "aarch64-unknown-none-softfloat"
kernel_image := "target/" + kernel_target + "/release/toykernel"

# Like `enter` in base.just, but for the `kernel` dev shell, which adds Verus
# and QEMU. The base recipes' check of IN_NIX_SHELL cannot tell the two shells
# apart, so this checks the variable only the `kernel` shell sets. Like
# `enter`, it defines `step`.
enter_kernel := step + '[ -n "${TOYKERNEL_SHELL:-}" ] || exec nix develop .#kernel --command bash -euo pipefail "$0" "$@"'

# The sources verusfmt formats: every Rust file.
rust := "$(" + ls-files + " '*.rs' | " + on-disk + ")"

# Every check CI runs: the shared ones, then the kernel's.
#
# Run every check: formatting, linters, tests, proofs, and boot tests
[group('all')]
ci: install-js-deps fmt-check lint test kernel-lint verify kernel-boot-test

# Build the kernel image
[group('kernel')]
[script]
kernel-build:
  {{ enter_kernel }}
  step 'cargo build' cargo build --release --target {{ kernel_target }}

# `lint-rust` checks the crate as built for the host, which leaves out the HAL;
# this checks it as built for the bare-metal target.
#
# Lint the kernel as built for the bare-metal target
[group('kernel')]
[script]
kernel-lint:
  {{ enter_kernel }}
  step 'cargo clippy' cargo clippy --release --target {{ kernel_target }} -- -D warnings

# The arguments become the kernel's command line. On an Apple Silicon Mac,
# Apple's hypervisor runs the guest natively; elsewhere, QEMU emulates a
# Cortex-A72. The boot tests in tests/boot.rs start QEMU the same way.
#
# Boot the kernel in QEMU, with the arguments as its command line; quit with Ctrl-A, then X
[group('kernel')]
[script]
[positional-arguments]
kernel-run *args: kernel-build
  {{ enter_kernel }}
  if [ "$(uname -s)-$(uname -m)" = Darwin-arm64 ]; then
    cpu=(-accel hvf -cpu host)
  else
    cpu=(-cpu cortex-a72)
  fi
  cmdline=()
  if [ $# -gt 0 ]; then
    cmdline=(-append "$*")
  fi
  step qemu-system-aarch64 qemu-system-aarch64 -machine virt,gic-version=3 -m 256M -smp 1 -nographic -no-reboot \
    "${cpu[@]}" -kernel {{ kernel_image }} "${cmdline[@]}"

# Run the boot tests: boot the kernel in QEMU, and check its output
[group('kernel')]
[script]
kernel-boot-test: kernel-build
  {{ enter_kernel }}
  step 'cargo test --test boot' env TOYKERNEL_KERNEL={{ kernel_image }} RUST_BACKTRACE=1 cargo test --test boot -- --ignored

# Prove the core with Verus
[group('kernel')]
[script]
verify:
  {{ enter_kernel }}
  step 'cargo verus verify' cargo verus verify

# rustfmt leaves the inside of verus! blocks alone, and verusfmt, with
# --verus-only, formats only their inside, so the two run one after the
# other. Without the flag, verusfmt reformats the outside too, unlike
# rustfmt: it deletes the blank lines around a verus! block.
#
# Format the Rust sources, verus! blocks included
[group('rust')]
[script]
fmt-rust:
  [ -f Cargo.toml ] || exit 0
  {{ enter }}
  step 'cargo fmt' cargo fmt --all
  step verusfmt verusfmt --verus-only {{ rust }}

# Report Rust formatting drift, verus! blocks included, changing nothing
[group('rust')]
[script]
fmt-check-rust:
  [ -f Cargo.toml ] || exit 0
  {{ enter }}
  step 'cargo fmt --check' cargo fmt --all --check
  step 'verusfmt --check' verusfmt --verus-only --check {{ rust }}
