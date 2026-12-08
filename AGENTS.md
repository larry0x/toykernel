# Working on toykernel

Read `README.md` first, for the objective and the architecture, then `PLAN.md`: the plan, step by step, with each step's proofs and checks. This file is how to work on it.

## The architecture, in one paragraph

The kernel has two parts. The core (`src/core.rs`, `src/core/`) makes every decision, as safe Rust with no I/O, no global state, and no hardware access, and Verus proves it. The HAL (`src/hal.rs`, `src/hal/`) touches the hardware: boot code, exception vectors, page-table registers, devices, and every copy of bytes. All `unsafe` code and all assembly live in the HAL, which is trusted, not proven. The two talk through `core::kernel::step`, which takes an `Event` and returns `Action`s.

## Commands

Every recipe enters the right Nix dev shell by itself.

- `just ci`: everything CI runs: formatting, linters, unit tests, Verus, and the boot tests. The pre-commit hook runs it.
- `just verify`: Verus over the core.
- `just kernel-run [command line]`: boots the kernel in QEMU; quit with `Ctrl-A`, then `X`. For example, `just kernel-run init=/bin/busybox echo hi`.
- `just kernel-boot-test`: boots the kernel in QEMU and checks its serial output (`tests/boot.rs`).
- `just kernel-lint`: clippy for the bare-metal target, the only build that includes the HAL.

## Workflow

- One pull request per step of `PLAN.md`, against `main`. Keep pull requests small: split a large step.
- Put independent changes in separate commits. Changes that only verify together, such as an invariant and the code that maintains it, go in one commit.
- To update a pull request, add commits and push normally. Never amend pushed commits, and never force-push.
- Start each pull request's description with the specifications it claims, in plain words, before how it works. Reviewers check the claims as well as the code.
- Each pull request updates `PLAN.md`: the step's deliverables, proofs, checks, and the progress table.
- A pull request is merged only after the automated review rates it 5/5. Fix or answer every finding, then ask for a new review.

## Specifications: what to prove

Verus proves exactly what the specifications state, and nothing more. Most review findings so far were properties nobody had specified. Before writing code, write its specification, and check it against these rules.

1. **Bound every collection that grows from user input**, in the well-formedness invariant: a maximum count, with running out turned into an error return. A runtime check alone is not enough: put the bound in the invariant, so a change that breaks it fails to verify.
2. **Say what does not change.** A postcondition fixes what an operation changes and also what it leaves alone: every other page, frame, reservation, or field. "The result maps a fresh zeroed frame" allows an operation that also drops another page; "and no other page changes" does not.
3. **Failures change nothing**, or exactly what is stated: translations, reservations, and the frame allocator. A failed operation that leaves a frame allocated with no owner is a leak.
4. **Specify against the input's own structure**, not only the buffer it sits in: a read stays inside the field it parses, not merely inside the whole blob.
5. **Keep frame ownership whole.** `Memory`'s invariant states that every allocated frame is the kernel's, a page table's, or one user page's, and only one of these. Map and unmap user pages only through `Memory::map_page` and `Memory::unmap_page`.
6. **Run a control.** After a proof goes through, break the code on purpose (remove a check, drop a `free`, skip a push) and confirm Verus rejects it. Revert the break. Mention the control in the pull request.

What Verus cannot check, check otherwise: the HAL with boot tests and self-tests (as `toykernel.selftest=write-text` checks the kernel's code is read-only), and running time with bounds on collection sizes.

## Verus: traps in this version

This repository pins Verus `0.2026.11.29`, which differs from much of its documentation and from older examples.

- `Set` holds finite sets only, and `Set::new` returns an `Option`. Use `ISet` for a set defined by a predicate.
- A postcondition of a function taking `&mut` names the state after the call `final(x)`, and the state before it `old(x)`; a bare `x` is an error. Write `final(self)` on one line: a line break inside it, with a trailing comma, does not parse.
- A loop sees only its invariant. Restate there every fact the loop body needs, including the function's preconditions and facts about variables the loop does not change. Prefer field-level facts to `x == old(x)`, which is not carried through to a vector's view.
- Quantifiers match on terms. If one postcondition talks about `self.translate(v)` and another about `self.tables.translate(v)`, Verus does not connect them inside a `forall`: use one form throughout a function. After assigning a field, assert that the facts about the other fields still hold (`assert forall|v| self.translate(v) == before.translate(v) by {}`).
- A vector changed in only one branch of an `if` (a push, say) defeats quantifier matching after the branch. Move the conditional change into a helper function that returns early.
- Equality of sequences needs the extensional form: `assert(actions@ =~= seq![...])`.
- Verus does not know a vector's length fits a `usize` until the code asks for it: `let _ = v.len();` before indexing arithmetic.
- In specifications, arithmetic is on mathematical integers: cast with `as int`, and write `(-EFAULT) as i64` for a negative constant.
- `real` is a reserved type name.
- Verus has no specification for `vec!`, `?` on `Option`, `Option::map`, `is_multiple_of`, `div_ceil`, `is_empty`, `RangeInclusive::contains`, or `mem::replace`. Write the long form. If clippy flags it, add the lint to the list of `#![allow(...)]` at the top of `src/core.rs`, with the reason, rather than on the function: there it covers all of the core, which Verus checks, and nothing else.
- Verus does not parse `let` chains (`if let Some(x) = y && x > 0`): nest the `if`s instead.
- `assume_specification` expands to `unsafe` code, which the core forbids. Restructure instead, as `KernelState` keeps `writev`'s segments in a field rather than in `Pending`.
- The normal build erases specifications. A specification function cannot be imported: name it by path (`super::memory::heap_end`). A constant only specifications use is an unused import: allow it, with that reason.
- `--expand-errors` (`nix develop .#kernel --command cargo verus verify -- --expand-errors`) shows which part of a failing postcondition fails.

## The toolchain

- The Rust toolchain is the release the pinned Verus release was built with (`verusRelease.rust` in `flake.nix`), from `rust-overlay`. Verus's `rust_verify` loads that release's compiler library by a hashed file name, so the two must match exactly.
- To bump Verus, change `verusRelease` in `flake.nix` (its version, the Rust release named in the zip's `version.json`, and the zips' hashes) together with the `vstd` version in `Cargo.toml`, to the crates.io release of the same date.
- BusyBox comes from nixpkgs (`legacyPackages.aarch64-linux.pkgsStatic.busybox`), which the binary cache serves for every system.
- QEMU's device tree for `virt` is 1 MiB, and QEMU loads none when it does not fit in front of an ELF kernel: the kernel is linked 2 MiB into RAM for that reason.
