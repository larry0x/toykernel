//! The kernel's state machine: the core's side of its interface with the HAL.
//!
//! The HAL turns what happens on the machine into an [`Event`], hands it to
//! [`step`], and carries out the [`Action`]s it returns. A syscall that needs
//! bytes from user memory takes two steps: the core asks for the copy, the
//! HAL attempts it and reports how far it got, and the core decides the
//! result.

use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

/// Syscall numbers, from Linux's generic table, which aarch64 uses.
pub const SYS_WRITE: u64 = 64;
pub const SYS_EXIT: u64 = 93;
pub const SYS_EXIT_GROUP: u64 = 94;

/// Error numbers, from Linux. A failing syscall returns one, negated.
pub const EBADF: i64 = 9;
pub const EFAULT: i64 = 14;
pub const ENOSYS: i64 = 38;

/// One more than the highest user address: TTBR0 translates the addresses
/// whose bits 63 to 48 are zero.
pub const USER_LIMIT: u64 = 0x1_0000_0000_0000;

/// The most bytes one `read` or `write` moves: Linux's `MAX_RW_COUNT`, the
/// largest `int` rounded down to a page.
pub const MAX_RW_COUNT: u64 = 0x7fff_f000;

/// Something that happened, for the core to act on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// The running process made a syscall: its number, from register x8,
    /// and its arguments, from registers x0 to x5.
    Syscall { number: u64, args: [u64; 6] },
    /// The HAL carried out the last [`Action::CopyFromUser`], and copied
    /// `len` bytes before it finished or hit a fault.
    Copied { len: u64 },
}

/// Where the bytes of an [`Action::CopyFromUser`] go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sink {
    /// The serial terminal.
    Console,
}

/// Something for the HAL to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Copy the `len` bytes of user memory from `address` to `to`, stopping
    /// at the first byte user code could not read, then report how many
    /// were copied with [`Event::Copied`].
    CopyFromUser { address: u64, len: u64, to: Sink },
    /// Return from the syscall with this value in register x0.
    Return(i64),
    /// The process ended with this exit status.
    Exit(u8),
    /// The process called a syscall the kernel does not implement; log its
    /// number.
    Unimplemented(u64),
}

/// What the core remembers between events.
pub struct KernelState {
    /// The `write` waiting for its copy's result, and the number of bytes it
    /// asked for.
    pending_write: Option<u64>,
}

/// Whether the `len` bytes from `address` all lie in user space: Linux's
/// `access_ok`.
pub open spec fn user_range(address: u64, len: u64) -> bool {
    address as int + len as int <= USER_LIMIT as int
}

/// What a `write` returns after its copy: the bytes copied, at most the
/// bytes asked for; or `EFAULT` if it copied none.
pub open spec fn write_result(asked: u64, copied: u64) -> i64 {
    if copied == 0 {
        (-EFAULT) as i64
    } else if copied <= asked {
        copied as i64
    } else {
        asked as i64
    }
}

impl KernelState {
    /// The `write` waiting for its copy's result, if any.
    pub closed spec fn pending_write(&self) -> Option<u64> {
        self.pending_write
    }

    /// A state with nothing in progress.
    pub fn new() -> (r: Self)
        ensures
            r.pending_write() is None,
    {
        KernelState { pending_write: None }
    }
}

/// Carries out `event`. Every event leads somewhere: the function is total
/// and never panics, which Verus checks, along with the outcome of each
/// syscall, as Linux defines it.
pub fn step(state: &mut KernelState, event: Event) -> (actions: Vec<Action>)
    requires
        old(state).pending_write() matches Some(asked) ==> asked <= MAX_RW_COUNT,
    ensures
        final(state).pending_write() matches Some(asked) ==> asked <= MAX_RW_COUNT,
        match event {
            Event::Syscall { number, args } => if number == SYS_WRITE {
                // A file descriptor is an `int`: its low 32 bits.
                let fd = args[0] & 0xffff_ffff;
                let (address, len) = (args[1], args[2]);
                if fd > 2 {
                    // Only file descriptors 0, 1, and 2, the terminal, are open.
                    actions@ == seq![Action::Return((-EBADF) as i64)] && final(state).pending_write() == old(state).pending_write()
                } else if !user_range(address, len) {
                    actions@ == seq![Action::Return((-EFAULT) as i64)] && final(state).pending_write() == old(state).pending_write()
                } else if len == 0 {
                    actions@ == seq![Action::Return(0)] && final(state).pending_write() == old(state).pending_write()
                } else {
                    let asked = if len <= MAX_RW_COUNT {
                        len
                    } else {
                        MAX_RW_COUNT
                    };
                    &&& actions@ == seq![
                        Action::CopyFromUser { address, len: asked, to: Sink::Console },
                    ]
                    &&& final(state).pending_write() == Some(asked)
                }
            } else if number == SYS_EXIT || number == SYS_EXIT_GROUP {
                // The status is the low byte of the `int` argument.
                actions@ == seq![Action::Exit((args[0] & 0xff) as u8)] && final(state)
                    .pending_write() == old(state).pending_write()
            } else {
                &&& actions@ == seq![Action::Unimplemented(number), Action::Return((-ENOSYS) as i64)]
                &&& final(state).pending_write() == old(state).pending_write()
            },
            Event::Copied { len } => match old(state).pending_write() {
                Some(asked) => {
                    &&& actions@ == seq![Action::Return(write_result(asked, len))]
                    &&& final(state).pending_write() is None
                },
                // A copy nobody asked for changes nothing.
                None => actions@ == Seq::<Action>::empty() && final(state).pending_write() is None,
            },
        },
{
    let mut actions = Vec::new();
    match event {
        Event::Syscall { number, args } => {
            if number == SYS_WRITE {
                let fd = args[0] & 0xffff_ffff;
                let address = args[1];
                let len = args[2];
                if fd > 2 {
                    actions.push(Action::Return(-EBADF));
                    assert(actions@ =~= seq![Action::Return((-EBADF) as i64)]);
                } else if address > USER_LIMIT || len > USER_LIMIT - address {
                    actions.push(Action::Return(-EFAULT));
                    assert(actions@ =~= seq![Action::Return((-EFAULT) as i64)]);
                } else if len == 0 {
                    actions.push(Action::Return(0));
                    assert(actions@ =~= seq![Action::Return(0)]);
                } else {
                    let asked = if len <= MAX_RW_COUNT {
                        len
                    } else {
                        MAX_RW_COUNT
                    };
                    state.pending_write = Some(asked);
                    actions.push(Action::CopyFromUser { address, len: asked, to: Sink::Console });
                    assert(actions@ =~= seq![Action::CopyFromUser { address, len: asked, to: Sink::Console }]);
                }
            } else if number == SYS_EXIT || number == SYS_EXIT_GROUP {
                proof {
                    let status = args[0];
                    assert(status & 0xff <= 0xff) by (bit_vector);
                }
                actions.push(Action::Exit((args[0] & 0xff) as u8));
                assert(actions@ =~= seq![Action::Exit((args[0] & 0xff) as u8)]);
            } else {
                actions.push(Action::Unimplemented(number));
                actions.push(Action::Return(-ENOSYS));
                assert(actions@ =~= seq![Action::Unimplemented(number), Action::Return((-ENOSYS) as i64)]);
            }
        },
        Event::Copied { len } => {
            if let Some(asked) = state.pending_write {
                state.pending_write = None;
                let result = if len == 0 {
                    -EFAULT
                } else if len <= asked {
                    len as i64
                } else {
                    asked as i64
                };
                actions.push(Action::Return(result));
                assert(actions@ =~= seq![Action::Return(result)]);
            }
        },
    }
    actions
}

} // verus!

#[cfg(test)]
mod tests {
    use super::*;

    fn syscall(state: &mut KernelState, number: u64, args: [u64; 6]) -> Vec<Action> {
        step(state, Event::Syscall { number, args })
    }

    #[test]
    fn write_copies_then_returns_what_was_copied() {
        let mut state = KernelState::new();
        let actions = syscall(&mut state, SYS_WRITE, [1, 0x1000, 15, 0, 0, 0]);
        assert_eq!(
            actions,
            [Action::CopyFromUser {
                address: 0x1000,
                len: 15,
                to: Sink::Console
            }]
        );
        assert_eq!(
            step(&mut state, Event::Copied { len: 15 }),
            [Action::Return(15)]
        );
    }

    #[test]
    fn write_returns_a_partial_count_or_efault() {
        let mut state = KernelState::new();
        syscall(&mut state, SYS_WRITE, [1, 0x1000, 8, 0, 0, 0]);
        assert_eq!(
            step(&mut state, Event::Copied { len: 3 }),
            [Action::Return(3)]
        );
        syscall(&mut state, SYS_WRITE, [1, 0x1000, 8, 0, 0, 0]);
        assert_eq!(
            step(&mut state, Event::Copied { len: 0 }),
            [Action::Return(-EFAULT)]
        );
    }

    #[test]
    fn write_checks_the_descriptor_then_the_range() {
        let mut state = KernelState::new();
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
    fn write_moves_at_most_max_rw_count() {
        let mut state = KernelState::new();
        assert_eq!(
            syscall(&mut state, SYS_WRITE, [1, 0, 1 << 40, 0, 0, 0]),
            [Action::CopyFromUser {
                address: 0,
                len: MAX_RW_COUNT,
                to: Sink::Console
            }]
        );
    }

    #[test]
    fn exit_takes_the_low_byte_of_the_status() {
        let mut state = KernelState::new();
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
        let mut state = KernelState::new();
        assert_eq!(
            syscall(&mut state, 999, [0; 6]),
            [Action::Unimplemented(999), Action::Return(-ENOSYS)]
        );
    }

    #[test]
    fn a_copy_nobody_asked_for_changes_nothing() {
        let mut state = KernelState::new();
        assert_eq!(step(&mut state, Event::Copied { len: 4 }), []);
    }
}
