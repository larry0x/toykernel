//! The processes that are not running: each one's memory, descriptors, and
//! IDs, waiting for its turn; and the zombies, processes that exited, whose
//! exit status waits for their parents' `wait4`.

#[allow(
    unused_imports,
    reason = "the specifications use them, and the normal build erases those"
)]
use super::{
    files::{Fds, MAX_FDS},
    memory::Memory,
};
use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

/// The most processes at once, zombies included.
pub const MAX_PROCS: usize = 64;

/// The process `init`, which adopts orphans.
pub const INIT: u32 = 1;

/// The children a `wait4` waits for, from its `pid` argument: any (-1),
/// that one (above 0), or those of a process group: the caller's, as it is
/// when the call starts, for 0, as Linux's `kernel_waitid` takes it, and
/// `-pid` below -1; none for the most negative `int`, which has no
/// opposite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Want {
    Any,
    Child(u32),
    Group(u32),
    Nothing,
}

/// [`Want`] from `wait4`'s `pid` argument `target`, for a caller in process
/// group `pgid`.
pub open spec fn want(target: i32, pgid: u32) -> Want {
    if target == -1 {
        Want::Any
    } else if target == 0 {
        Want::Group(pgid)
    } else if target > 0 {
        Want::Child(target as u32)
    } else if target == i32::MIN {
        Want::Nothing
    } else {
        Want::Group((-target) as u32)
    }
}

/// [`want`], computed.
pub(in crate::core) fn want_of(target: i32, pgid: u32) -> (r: Want)
    ensures
        r == want(target, pgid),
{
    if target == -1 {
        Want::Any
    } else if target == 0 {
        Want::Group(pgid)
    } else if target > 0 {
        Want::Child(target as u32)
    } else if target == i32::MIN {
        Want::Nothing
    } else {
        Want::Group((-target) as u32)
    }
}

/// What a process that is not running waits on, besides a caught signal:
/// children, in `wait4`, or nothing, in `rt_sigsuspend`; a line, for a
/// `read` of the console of up to `count` bytes into `buf`, which input
/// makes `ready`; the time since boot to reach `deadline`, in a sleep,
/// which the time makes `expired`; or one of the `nfds` entries at `fds` of
/// a `ppoll` to return events, until `end`, which input may make `ready`
/// and the time `expired`; or a pipe, to give bytes or take them, in a
/// `read`, `write`, `writev`, or `sendfile`, which bytes moving through a
/// pipe, or an end closing, makes `ready`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum On {
    Children,
    Console { buf: u64, count: u64, ready: bool },
    Sleep { deadline: u64, expired: bool },
    Poll { fds: u64, nfds: u64, end: Option<u64>, ready: bool, expired: bool },
    Pipe { ready: bool },
}

/// Whether input or the time woke a wait on `on`, or, for children, `woke`.
pub open spec fn woken(on: On, woke: bool) -> bool {
    match on {
        On::Children => woke,
        On::Console { ready, .. } => ready,
        On::Sleep { expired, .. } => expired,
        On::Poll { ready, expired, .. } => ready || expired,
        On::Pipe { ready } => ready,
    }
}

/// [`woken`], computed.
pub(in crate::core) fn woken_of(on: On, woke: bool) -> (r: bool)
    ensures
        r == woken(on, woke),
{
    match on {
        On::Children => woke,
        On::Console { ready, .. } => ready,
        On::Sleep { expired, .. } => expired,
        On::Poll { ready, expired, .. } => ready || expired,
        On::Pipe { ready } => ready,
    }
}

/// Process `p`, once bytes moved through a pipe, or a pipe's end closed: a
/// wait on a pipe, or on a `ppoll`'s entries, is ready, as Linux's
/// `pipe_read`, `pipe_write`, and `pipe_release` wake a pipe's waiters,
/// which look at it again.
pub open spec fn stirred(p: Proc) -> Proc {
    match p.wait {
        Some(w) => match w.on {
            On::Pipe { .. } => Proc {
                wait: Some(WaitFor { on: On::Pipe { ready: true }, ..w }),
                ..p
            },
            On::Poll { fds, nfds, end, expired, .. } => if nfds > 0 {
                Proc {
                    wait: Some(
                        WaitFor { on: On::Poll { fds, nfds, end, ready: true, expired }, ..w },
                    ),
                    ..p
                }
            } else {
                p
            },
            _ => p,
        },
        None => p,
    }
}

/// `procs`, once bytes moved through a pipe, or a pipe's end closed, as
/// [`stirred`] says.
pub open spec fn stir(procs: Seq<Proc>) -> Seq<Proc> {
    procs.map_values(|p: Proc| stirred(p))
}

/// [`stirred`], computed.
pub(in crate::core) fn stirred_of(p: Proc) -> (r: Proc)
    ensures
        r == stirred(p),
{
    let mut q = p;
    if let Some(w) = q.wait {
        match w.on {
            On::Pipe { .. } => {
                q.wait = Some(WaitFor { on: On::Pipe { ready: true }, ..w });
            },
            On::Poll { fds, nfds, end, expired, .. } if nfds > 0 => {
                q.wait = Some(
                    WaitFor { on: On::Poll { fds, nfds, end, ready: true, expired }, ..w },
                );
            },
            _ => {},
        }
    }
    q
}

/// Process `p`, once input left the console with a line if `line`: a wait
/// for a line, or for a `ppoll`'s entries, is ready, as Linux wakes the
/// tty's readers.
pub open spec fn heard(p: Proc, line: bool) -> Proc {
    match p.wait {
        Some(w) => if !line {
            p
        } else {
            match w.on {
                On::Console { buf, count, .. } => Proc {
                    wait: Some(WaitFor { on: On::Console { buf, count, ready: true }, ..w }),
                    ..p
                },
                On::Poll { fds, nfds, end, expired, .. } => if nfds > 0 {
                    Proc {
                        wait: Some(
                            WaitFor { on: On::Poll { fds, nfds, end, ready: true, expired }, ..w },
                        ),
                        ..p
                    }
                } else {
                    p
                },
                _ => p,
            }
        },
        None => p,
    }
}

/// `procs`, once input left the console with a line if `line`, as
/// [`heard`] says.
pub open spec fn hear(procs: Seq<Proc>, line: bool) -> Seq<Proc> {
    procs.map_values(|p: Proc| heard(p, line))
}

/// Process `p`, once the time since boot is `now`: a sleep, or a `ppoll`,
/// whose end passed has expired.
pub open spec fn timed(p: Proc, now: u64) -> Proc {
    match p.wait {
        Some(w) => match w.on {
            On::Sleep { deadline, .. } => if deadline <= now {
                Proc { wait: Some(WaitFor { on: On::Sleep { deadline, expired: true }, ..w }), ..p }
            } else {
                p
            },
            On::Poll { fds, nfds, end, ready, .. } => if end matches Some(d) && d <= now {
                Proc {
                    wait: Some(
                        WaitFor { on: On::Poll { fds, nfds, end, ready, expired: true }, ..w },
                    ),
                    ..p
                }
            } else {
                p
            },
            _ => p,
        },
        None => p,
    }
}

/// `procs`, once the time since boot is `now`, as [`timed`] says.
pub open spec fn time_all(procs: Seq<Proc>, now: u64) -> Seq<Proc> {
    procs.map_values(|p: Proc| timed(p, now))
}

/// What a process that is not running waits on, as [`On`] says. For
/// children: which a `wait4` that blocked waits for, and where it writes
/// the status and the resource usage, unless null; whether a caught signal
/// that interrupts it lets it run again, with `SA_RESTART`, as `wait4`'s
/// does; and the mask to restore once the handler returns, which
/// `rt_sigsuspend`'s wait, for no child, saves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WaitFor {
    pub want: Want,
    pub status: u64,
    pub rusage: u64,
    pub restart: bool,
    pub saved: Option<u64>,
    pub on: On,
    /// For children: a child stopped or continued, which Linux wakes the
    /// waiting parent for, to look at its children again.
    pub woke: bool,
}

/// A signal's action, as `rt_sigaction` reads and writes it: the handler,
/// `SIG_DFL` (0), `SIG_IGN` (1), or an address; the flags; the address
/// the handler returns through; and the signals blocked while it runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SigAction {
    pub handler: u64,
    pub flags: u64,
    pub restorer: u64,
    pub mask: u64,
}

/// A process's actions, one for each of signals 1 to 64.
pub type SigActions = [SigAction; 64];

/// The default action, `SIG_DFL`, which every signal starts with.
pub const SIG_DFL: SigAction = SigAction { handler: 0, flags: 0, restorer: 0, mask: 0 };

/// The handler that ignores a signal.
pub const SIG_IGN: u64 = 1;

/// A process's process group and session, and whether it ran `execve`
/// since it was forked, which `setpgid` checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Job {
    pub pgid: u32,
    pub sid: u32,
    pub execed: bool,
}

/// How a process that is not running stopped: by signal `sig`; `waited`
/// once a `wait4` with `WUNTRACED` reported it; with the signals sent to it
/// since, but `SIGKILL` and `SIGCONT`, `held` until it continues, as
/// Linux's `wants_signal` leaves them pending for a stopped process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stop {
    pub sig: u64,
    pub waited: bool,
    pub held: u64,
}

/// A process that is not running: ready to run, or blocked in `wait4` if
/// `wait` says so, or stopped if `stopped` says so, which it never runs
/// while.
pub struct Proc {
    pub pid: u32,
    pub ppid: u32,
    pub wait: Option<WaitFor>,
    pub uid: u32,
    pub euid: u32,
    pub gid: u32,
    pub egid: u32,
    pub blocked: u64,
    pub memory: Memory,
    pub fds: Fds,
    pub cwd: usize,
    pub sigactions: SigActions,
    pub job: Job,
    /// The pending signals: bit `n - 1` for signal `n`.
    pub signals: u64,
    pub stopped: Option<Stop>,
    /// Whether it continued since it last stopped, which a `wait4` with
    /// `WCONTINUED` reports once.
    pub continued: bool,
}

/// A process that exited with status `code`, which its parent has not
/// collected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Zombie {
    pub pid: u32,
    pub ppid: u32,
    /// Its status for `wait4`: `code << 8` for an exit with `code`, or
    /// the signal that ended it.
    pub status: u16,
    /// Its process group, which a `wait4` may wait for.
    pub pgid: u32,
}

/// Whether a `wait4` that wants `want` waits for a child with ID `child`, in
/// process group `pgid`.
pub open spec fn selects(want: Want, child: u32, pgid: u32) -> bool {
    match want {
        Want::Any => true,
        Want::Child(c) => c == child,
        Want::Group(g) => g == pgid,
        Want::Nothing => false,
    }
}

fn selects_of(want: Want, child: u32, pgid: u32) -> (r: bool)
    ensures
        r == selects(want, child, pgid),
{
    match want {
        Want::Any => true,
        Want::Child(c) => c == child,
        Want::Group(g) => g == pgid,
        Want::Nothing => false,
    }
}

/// Whether process `p` is alive: running, as `pid`, or waiting among
/// `procs`.
pub open spec fn alive(pid: u32, procs: Seq<Proc>, p: u32) -> bool {
    p == pid || exists|k: int| 0 <= k < procs.len() && #[trigger] procs[k].pid == p
}

/// Whether one of `procs` is in process group `pgid`, and in session `sid`
/// unless `None`.
pub open spec fn in_group(procs: Seq<Proc>, pgid: u32, sid: Option<u32>) -> bool {
    exists|k: int|
        0 <= k < procs.len() && #[trigger] procs[k].job.pgid == pgid && (sid matches Some(s)
            ==> procs[k].job.sid == s)
}

/// Whether one of `zombies` is a child of `parent` that `target` selects.
pub open spec fn zombie_for(zombies: Seq<Zombie>, parent: u32, want: Want) -> bool {
    exists|k: int|
        0 <= k < zombies.len() && #[trigger] zombies[k].ppid == parent && selects(
            want,
            zombies[k].pid,
            zombies[k].pgid,
        )
}

/// Whether one of `procs` is a child of `parent` that `target` selects.
pub open spec fn proc_for(procs: Seq<Proc>, parent: u32, want: Want) -> bool {
    exists|k: int|
        0 <= k < procs.len() && #[trigger] procs[k].ppid == parent && selects(
            want,
            procs[k].pid,
            procs[k].job.pgid,
        )
}

/// Whether process `p` may run: it is not stopped, and does not wait, or a
/// child it waits for exited, or input or the time woke its wait, as
/// [`woken`] says, or a signal it catches interrupts the wait.
pub open spec fn runnable(p: Proc, zombies: Seq<Zombie>) -> bool {
    p.stopped is None && match p.wait {
        None => true,
        Some(w) => (w.on is Children && zombie_for(zombies, p.pid, w.want)) || woken(w.on, w.woke)
            || caught(p),
    }
}

/// Whether process `p` has a pending signal it does not block and has a
/// handler for, which interrupts its wait.
#[verifier::opaque]
pub open spec fn caught(p: Proc) -> bool {
    super::kernel::next_caught(p.signals, p.blocked, p.sigactions@, 1) is Some
}

/// Whether zombie `j` is the first of `zombies` that is a child of
/// `parent` and that `target` selects.
pub open spec fn first_zombie(zombies: Seq<Zombie>, parent: u32, want: Want, j: int) -> bool {
    &&& 0 <= j < zombies.len()
    &&& zombies[j].ppid == parent && selects(want, zombies[j].pid, zombies[j].pgid)
    &&& forall|i: int|
        0 <= i < j ==> !(#[trigger] zombies[i].ppid == parent && selects(
            want,
            zombies[i].pid,
            zombies[i].pgid,
        ))
}

/// Whether process `k` is the first of `procs` that may run.
pub open spec fn chosen(procs: Seq<Proc>, zombies: Seq<Zombie>, k: int) -> bool {
    &&& 0 <= k < procs.len()
    &&& runnable(procs[k], zombies)
    &&& forall|j: int| 0 <= j < k ==> !runnable(#[trigger] procs[j], zombies)
}

/// Whether process `p`, not stopped, waits on the console, a sleep, or a
/// `ppoll`: when no process may run, one such runs, to wait in the HAL.
pub open spec fn idle(p: Proc) -> bool {
    &&& p.stopped is None
    &&& p.wait matches Some(w) && !(w.on is Children)
}

/// Whether process `k` of `procs` runs next, with `zombies`: the first that
/// may run, as [`chosen`] says; or, with none, the first [`idle`] one.
pub open spec fn picked(procs: Seq<Proc>, zombies: Seq<Zombie>, k: int) -> bool {
    ||| chosen(procs, zombies, k)
    ||| {
        &&& forall|j: int| 0 <= j < procs.len() ==> !runnable(#[trigger] procs[j], zombies)
        &&& 0 <= k < procs.len() && idle(procs[k])
        &&& forall|j: int| 0 <= j < k ==> !idle(#[trigger] procs[j])
    }
}

/// Whether no process of `procs` runs next, with `zombies`: none may run,
/// and none is [`idle`].
pub open spec fn none_picked(procs: Seq<Proc>, zombies: Seq<Zombie>) -> bool {
    forall|j: int|
        0 <= j < procs.len() ==> !runnable(#[trigger] procs[j], zombies) && !idle(procs[j])
}

/// The process of `procs` that runs next, with `zombies`, as [`picked`]
/// says.
pub(in crate::core) fn pick(procs: &[Proc], zombies: &[Zombie]) -> (r: Option<usize>)
    ensures
        match r {
            Some(k) => picked(procs@, zombies@, k as int),
            None => none_picked(procs@, zombies@),
        },
{
    if let Some(k) = first_runnable(procs, zombies) {
        return Some(k);
    }
    let mut k = 0;
    while k < procs.len()
        invariant
            k <= procs@.len(),
            forall|j: int| 0 <= j < procs@.len() ==> !runnable(#[trigger] procs@[j], zombies@),
            forall|j: int| 0 <= j < k ==> !idle(#[trigger] procs@[j]),
        decreases procs@.len() - k,
    {
        let p = &procs[k];
        let waits = match p.wait {
            Some(w) => !matches!(w.on, On::Children),
            None => false,
        };
        if p.stopped.is_none() && waits {
            return Some(k);
        }
        k += 1;
    }
    None
}

/// Zombie `z`, given to init if its parent is `pid`.
pub open spec fn adopted_zombie(z: Zombie, pid: u32) -> Zombie {
    if z.ppid == pid {
        Zombie { pid: z.pid, ppid: INIT, status: z.status, pgid: z.pgid }
    } else {
        z
    }
}

/// Process `p`, given to init if its parent is `pid`.
pub open spec fn adopted(p: Proc, pid: u32) -> Proc {
    if p.ppid == pid {
        Proc {
            pid: p.pid,
            ppid: INIT,
            wait: p.wait,
            uid: p.uid,
            euid: p.euid,
            gid: p.gid,
            egid: p.egid,
            blocked: p.blocked,
            memory: p.memory,
            fds: p.fds,
            cwd: p.cwd,
            sigactions: p.sigactions,
            job: p.job,
            signals: p.signals,
            stopped: p.stopped,
            continued: p.continued,
        }
    } else {
        p
    }
}

/// `zombies`, and `procs`, with the children of `pid` given to init, as
/// when `pid` exits.
pub open spec fn adopt_zombies(zombies: Seq<Zombie>, pid: u32) -> Seq<Zombie> {
    Seq::new(zombies.len(), |i: int| adopted_zombie(zombies[i], pid))
}

pub open spec fn adopt_procs(procs: Seq<Proc>, pid: u32) -> Seq<Proc> {
    Seq::new(procs.len(), |i: int| adopted(procs[i], pid))
}

/// How many of `procs` may run.
pub open spec fn ready_count(procs: Seq<Proc>, zombies: Seq<Zombie>) -> nat
    decreases procs.len(),
{
    if procs.len() == 0 {
        0
    } else {
        ready_count(procs.drop_last(), zombies) + if runnable(procs.last(), zombies) {
            1nat
        } else {
            0nat
        }
    }
}

/// The rank of process `i` of `procs`: how many before it may run.
pub open spec fn rank(procs: Seq<Proc>, zombies: Seq<Zombie>, i: int) -> nat {
    ready_count(procs.take(i), zombies)
}

/// Whether, after process `k` of `a` runs and the process that ran goes to
/// the end, giving `b`, every other process of `a` that may run still may,
/// with fewer before it that may.
pub open spec fn fair(
    a: Seq<Proc>,
    za: Seq<Zombie>,
    k: int,
    b: Seq<Proc>,
    zb: Seq<Zombie>,
) -> bool {
    forall|i: int|
        0 <= i < a.len() && i != k && #[trigger] runnable(a[i], za) ==> k < i && runnable(
            b[i - 1],
            zb,
        ) && rank(b, zb, i - 1) < rank(a, za, i)
}

proof fn lemma_ready_concat(s: Seq<Proc>, t: Seq<Proc>, zs: Seq<Zombie>)
    ensures
        ready_count(s + t, zs) == ready_count(s, zs) + ready_count(t, zs),
    decreases t.len(),
{
    if t.len() == 0 {
        assert(s + t =~= s);
    } else {
        assert((s + t).drop_last() =~= s + t.drop_last());
        assert((s + t).last() == t.last());
        lemma_ready_concat(s, t.drop_last(), zs);
    }
}

proof fn lemma_ready_mono(s: Seq<Proc>, t: Seq<Proc>, z1: Seq<Zombie>, z2: Seq<Zombie>)
    requires
        s.len() == t.len(),
        forall|j: int| 0 <= j < s.len() && #[trigger] runnable(t[j], z2) ==> runnable(s[j], z1),
    ensures
        ready_count(t, z2) <= ready_count(s, z1),
    decreases s.len(),
{
    if s.len() > 0 {
        assert forall|j: int|
            0 <= j < s.len() - 1 && #[trigger] runnable(t.drop_last()[j], z2) implies runnable(
            s.drop_last()[j],
            z1,
        ) by {
            assert(t.drop_last()[j] == t[j] && s.drop_last()[j] == s[j]);
        }
        lemma_ready_mono(s.drop_last(), t.drop_last(), z1, z2);
        if runnable(t.last(), z2) {
            assert(runnable(t[t.len() - 1], z2));
        }
    }
}

proof fn lemma_ready_none(s: Seq<Proc>, zs: Seq<Zombie>)
    requires
        forall|j: int| 0 <= j < s.len() ==> !runnable(#[trigger] s[j], zs),
    ensures
        ready_count(s, zs) == 0,
    decreases s.len(),
{
    if s.len() > 0 {
        assert forall|j: int| 0 <= j < s.len() - 1 implies !runnable(
            #[trigger] s.drop_last()[j],
            zs,
        ) by {
            assert(s.drop_last()[j] == s[j]);
        }
        lemma_ready_none(s.drop_last(), zs);
        assert(!runnable(s[s.len() - 1], zs));
    }
}

/// When process `k`, the first of `a` that may run, runs, and the process
/// that ran goes to the end as `out`, giving `b`, with zombies `zb` that let
/// no process run that `za` did not, and that keep every other process of
/// `a` that could run able to: the step is [`fair`].
pub proof fn lemma_fair(a: Seq<Proc>, za: Seq<Zombie>, k: int, out: Proc, zb: Seq<Zombie>)
    requires
        chosen(a, za, k),
        forall|p: Proc| #[trigger] runnable(p, zb) ==> runnable(p, za),
        forall|i: int|
            0 <= i < a.len() && i != k && #[trigger] runnable(a[i], za) ==> runnable(a[i], zb),
    ensures
        fair(a, za, k, a.remove(k).push(out), zb),
{
    let b = a.remove(k).push(out);
    assert forall|i: int| 0 <= i < a.len() && i != k && #[trigger] runnable(a[i], za) implies k < i
        && runnable(b[i - 1], zb) && rank(b, zb, i - 1) < rank(a, za, i) by {
        assert(k < i);
        assert(b[i - 1] == a[i]);
        let front = a.take(k);
        let middle = a.subrange(k + 1, i);
        assert(b.take(i - 1) =~= front + middle);
        assert(a.take(i) =~= front + seq![a[k]] + middle);
        lemma_ready_none(front, za);
        assert forall|j: int|
            0 <= j < front.len() && #[trigger] runnable(front[j], zb) implies runnable(
            front[j],
            za,
        ) by {}
        lemma_ready_mono(front, front, za, zb);
        assert forall|j: int|
            0 <= j < middle.len() && #[trigger] runnable(middle[j], zb) implies runnable(
            middle[j],
            za,
        ) by {}
        lemma_ready_mono(middle, middle, za, zb);
        lemma_ready_concat(front, middle, zb);
        lemma_ready_concat(front + seq![a[k]], middle, za);
        lemma_ready_concat(front, seq![a[k]], za);
        let one = seq![a[k]];
        assert(one.drop_last() =~= Seq::<Proc>::empty());
        assert(ready_count(Seq::<Proc>::empty(), za) == 0);
        assert(one.last() == a[k] && runnable(a[k], za));
        assert(ready_count(one, za) == 1);
    }
}

/// Whether one of `procs` owns frame `f`.
pub open spec fn owned_by(procs: Seq<Proc>, f: u64) -> bool {
    exists|k: int| 0 <= k < procs.len() && #[trigger] procs[k].memory.owns(f)
}

/// How many descriptors of `procs` refer to open file `i`.
pub open spec fn shared(procs: Seq<Proc>, i: int) -> int
    decreases procs.len(),
{
    if procs.len() == 0 {
        0
    } else {
        shared(procs.drop_last(), i) + procs.last().fds.held(i)
    }
}

pub proof fn lemma_shared_push(s: Seq<Proc>, p: Proc, i: int)
    ensures
        shared(s.push(p), i) == shared(s, i) + p.fds.held(i),
{
    assert(s.push(p).drop_last() =~= s);
}

pub proof fn lemma_shared_remove(s: Seq<Proc>, k: int, i: int)
    requires
        0 <= k < s.len(),
    ensures
        shared(s.remove(k), i) == shared(s, i) - s[k].fds.held(i),
    decreases s.len(),
{
    if k < s.len() - 1 {
        assert(s.remove(k).drop_last() =~= s.drop_last().remove(k));
        lemma_shared_remove(s.drop_last(), k, i);
    } else {
        assert(s.remove(k) =~= s.drop_last());
    }
}

pub proof fn lemma_shared_update(s: Seq<Proc>, k: int, p: Proc, i: int)
    requires
        0 <= k < s.len(),
    ensures
        shared(s.update(k, p), i) == shared(s, i) - s[k].fds.held(i) + p.fds.held(i),
    decreases s.len(),
{
    if k < s.len() - 1 {
        assert(s.update(k, p).drop_last() =~= s.drop_last().update(k, p));
        lemma_shared_update(s.drop_last(), k, p, i);
    } else {
        assert(s.update(k, p).drop_last() =~= s.drop_last());
    }
}

/// The sum depends only on the processes' descriptors.
pub proof fn lemma_shared_same(s: Seq<Proc>, t: Seq<Proc>, i: int)
    requires
        s.len() == t.len(),
        forall|k: int| 0 <= k < s.len() ==> (#[trigger] s[k]).fds == t[k].fds,
    ensures
        shared(s, i) == shared(t, i),
    decreases s.len(),
{
    if s.len() > 0 {
        assert forall|k: int| 0 <= k < s.len() - 1 implies (#[trigger] s.drop_last()[k]).fds
            == t.drop_last()[k].fds by {
            assert(s.drop_last()[k] == s[k] && t.drop_last()[k] == t[k]);
        }
        lemma_shared_same(s.drop_last(), t.drop_last(), i);
    }
}

/// Each process's references are among the sum, which is at most
/// [`MAX_FDS`] for each process.
pub proof fn lemma_shared_bound(s: Seq<Proc>, i: int)
    requires
        forall|k: int| 0 <= k < s.len() ==> (#[trigger] s[k]).fds.wf(),
    ensures
        0 <= shared(s, i) <= s.len() * MAX_FDS,
        forall|k: int| 0 <= k < s.len() ==> (#[trigger] s[k]).fds.held(i) <= shared(s, i),
    decreases s.len(),
{
    if s.len() > 0 {
        let t = s.drop_last();
        assert forall|k: int| 0 <= k < t.len() implies (#[trigger] t[k]).fds.wf() by {
            assert(t[k] == s[k]);
        }
        lemma_shared_bound(t, i);
        s.last().fds.lemma_bound(i);
        assert forall|k: int| 0 <= k < s.len() implies (#[trigger] s[k]).fds.held(i) <= shared(
            s,
            i,
        ) by {
            if k < s.len() - 1 {
                assert(t[k] == s[k]);
            }
        }
        assert((s.len() - 1) * MAX_FDS + MAX_FDS == s.len() * MAX_FDS) by (nonlinear_arith);
    }
}

/// Whether process `p` is a child of `parent` that `want` selects, stopped,
/// which no `wait4` reported yet.
pub open spec fn reportable(p: Proc, parent: u32, want: Want) -> bool {
    &&& p.ppid == parent && selects(want, p.pid, p.job.pgid)
    &&& p.stopped matches Some(st) && !st.waited
}

/// Whether some process of `procs` is [`reportable`].
pub open spec fn stop_for(procs: Seq<Proc>, parent: u32, want: Want) -> bool {
    exists|k: int| 0 <= k < procs.len() && #[trigger] reportable(procs[k], parent, want)
}

/// Whether process `k` of `procs` is the first [`reportable`] one.
pub open spec fn first_stop(procs: Seq<Proc>, parent: u32, want: Want, k: int) -> bool {
    &&& 0 <= k < procs.len()
    &&& reportable(procs[k], parent, want)
    &&& forall|i: int| 0 <= i < k ==> !reportable(#[trigger] procs[i], parent, want)
}

/// Whether process `p` is a child of `parent` that `want` selects, which
/// continued since it last stopped, and no `wait4` reported yet.
pub open spec fn cont_reportable(p: Proc, parent: u32, want: Want) -> bool {
    p.ppid == parent && selects(want, p.pid, p.job.pgid) && p.continued
}

/// Whether some process of `procs` is [`cont_reportable`].
pub open spec fn cont_for(procs: Seq<Proc>, parent: u32, want: Want) -> bool {
    exists|k: int| 0 <= k < procs.len() && #[trigger] cont_reportable(procs[k], parent, want)
}

/// Whether process `k` of `procs` is the first [`cont_reportable`] one.
pub open spec fn first_cont(procs: Seq<Proc>, parent: u32, want: Want, k: int) -> bool {
    &&& 0 <= k < procs.len()
    &&& cont_reportable(procs[k], parent, want)
    &&& forall|i: int| 0 <= i < k ==> !cont_reportable(#[trigger] procs[i], parent, want)
}

/// The first [`cont_reportable`] process of `procs`.
pub(in crate::core) fn find_cont(procs: &[Proc], parent: u32, want: Want) -> (r: Option<usize>)
    ensures
        match r {
            Some(k) => first_cont(procs@, parent, want, k as int),
            None => !cont_for(procs@, parent, want),
        },
{
    let mut k = 0;
    while k < procs.len()
        invariant
            k <= procs@.len(),
            forall|j: int| 0 <= j < k ==> !cont_reportable(#[trigger] procs@[j], parent, want),
        decreases procs@.len() - k,
    {
        let p = &procs[k];
        if p.ppid == parent && selects_of(want, p.pid, p.job.pgid) && p.continued {
            return Some(k);
        }
        k += 1;
    }
    None
}

/// Process `p`, stopped, once a `wait4` reported it.
pub open spec fn reported(p: Proc) -> Proc {
    Proc { stopped: Some(Stop { waited: true, ..p.stopped.unwrap() }), ..p }
}

/// The first [`reportable`] process of `procs`.
pub(in crate::core) fn find_stop(procs: &[Proc], parent: u32, want: Want) -> (r: Option<usize>)
    ensures
        match r {
            Some(k) => first_stop(procs@, parent, want, k as int),
            None => !stop_for(procs@, parent, want),
        },
{
    let mut k = 0;
    while k < procs.len()
        invariant
            k <= procs@.len(),
            forall|j: int| 0 <= j < k ==> !reportable(#[trigger] procs@[j], parent, want),
        decreases procs@.len() - k,
    {
        let p = &procs[k];
        let unwaited = match p.stopped {
            Some(st) => !st.waited,
            None => false,
        };
        if p.ppid == parent && selects_of(want, p.pid, p.job.pgid) && unwaited {
            return Some(k);
        }
        k += 1;
    }
    None
}

/// The first of `zombies` that is a child of `parent` and that `target`
/// selects.
pub(in crate::core) fn find_zombie(zombies: &[Zombie], parent: u32, want: Want) -> (r: Option<
    usize,
>)
    ensures
        match r {
            Some(k) => first_zombie(zombies@, parent, want, k as int),
            None => !zombie_for(zombies@, parent, want),
        },
{
    let mut k = 0;
    while k < zombies.len()
        invariant
            k <= zombies@.len(),
            forall|j: int|
                0 <= j < k ==> !(#[trigger] zombies@[j].ppid == parent && selects(
                    want,
                    zombies@[j].pid,
                    zombies@[j].pgid,
                )),
        decreases zombies@.len() - k,
    {
        if zombies[k].ppid == parent && selects_of(want, zombies[k].pid, zombies[k].pgid) {
            return Some(k);
        }
        k += 1;
    }
    None
}

/// Whether one of `procs` is a child of `parent` that `target` selects.
pub(in crate::core) fn has_proc(procs: &[Proc], parent: u32, want: Want) -> (r: bool)
    ensures
        r == proc_for(procs@, parent, want),
{
    let mut k = 0;
    while k < procs.len()
        invariant
            k <= procs@.len(),
            forall|j: int|
                0 <= j < k ==> !(#[trigger] procs@[j].ppid == parent && selects(
                    want,
                    procs@[j].pid,
                    procs@[j].job.pgid,
                )),
        decreases procs@.len() - k,
    {
        if procs[k].ppid == parent && selects_of(want, procs[k].pid, procs[k].job.pgid) {
            return true;
        }
        k += 1;
    }
    false
}

/// The first of `procs` that may run.
pub(in crate::core) fn first_runnable(procs: &[Proc], zombies: &[Zombie]) -> (r: Option<usize>)
    ensures
        match r {
            Some(k) => chosen(procs@, zombies@, k as int),
            None => forall|j: int|
                0 <= j < procs@.len() ==> !runnable(#[trigger] procs@[j], zombies@),
        },
{
    reveal(caught);
    let mut k = 0;
    while k < procs.len()
        invariant
            k <= procs@.len(),
            forall|j: int| 0 <= j < k ==> !runnable(#[trigger] procs@[j], zombies@),
        decreases procs@.len() - k,
    {
        proof {
            reveal(caught);
        }
        let ready = procs[k].stopped.is_none() && match procs[k].wait {
            None => true,
            Some(w) => (matches!(w.on, On::Children) && find_zombie(
                zombies,
                procs[k].pid,
                w.want,
            ).is_some()) || woken_of(w.on, w.woke) || super::kernel::next_caught_of(
                procs[k].signals,
                procs[k].blocked,
                &procs[k].sigactions,
            ).is_some(),
        };
        if ready {
            return Some(k);
        }
        k += 1;
    }
    None
}

/// [`in_group`], computed.
pub(in crate::core) fn has_group(procs: &[Proc], pgid: u32, sid: Option<u32>) -> (r: bool)
    ensures
        r == in_group(procs@, pgid, sid),
{
    let mut k = 0;
    while k < procs.len()
        invariant
            k <= procs@.len(),
            forall|j: int|
                0 <= j < k ==> !(#[trigger] procs@[j].job.pgid == pgid && (sid matches Some(s)
                    ==> procs@[j].job.sid == s)),
        decreases procs@.len() - k,
    {
        let j = procs[k].job;
        if j.pgid == pgid && match sid {
            Some(s) => j.sid == s,
            None => true,
        } {
            return true;
        }
        k += 1;
    }
    false
}

/// The index of the process with ID `pid` among `procs`, if one has it.
pub(in crate::core) fn index_of(procs: &[Proc], pid: u32) -> (r: Option<usize>)
    ensures
        r matches Some(k) ==> k < procs@.len() && procs@[k as int].pid == pid,
        r is None ==> forall|k: int| 0 <= k < procs@.len() ==> #[trigger] procs@[k].pid != pid,
{
    let mut k = 0;
    while k < procs.len()
        invariant
            k <= procs@.len(),
            forall|j: int| 0 <= j < k ==> #[trigger] procs@[j].pid != pid,
        decreases procs@.len() - k,
    {
        if procs[k].pid == pid {
            return Some(k);
        }
        k += 1;
    }
    None
}

/// `zombies` with the children of `pid` given to init.
pub(in crate::core) fn adopt_zombies_of(zombies: &[Zombie], pid: u32) -> (r: Vec<Zombie>)
    ensures
        r@ == adopt_zombies(zombies@, pid),
{
    let mut r: Vec<Zombie> = Vec::new();
    let mut k = 0;
    while k < zombies.len()
        invariant
            k <= zombies@.len(),
            r@ =~= adopt_zombies(zombies@.take(k as int), pid),
        decreases zombies@.len() - k,
    {
        let z = zombies[k];
        r.push(
            if z.ppid == pid {
                Zombie { pid: z.pid, ppid: INIT, status: z.status, pgid: z.pgid }
            } else {
                z
            },
        );
        k += 1;
        proof {
            assert(r@ =~= adopt_zombies(zombies@.take(k as int), pid));
        }
    }
    proof {
        assert(zombies@.take(zombies@.len() as int) =~= zombies@);
    }
    r
}

/// Gives the children of `pid` among `procs` to init.
pub(in crate::core) fn adopt(procs: &mut Vec<Proc>, pid: u32)
    ensures
        final(procs)@ == adopt_procs(old(procs)@, pid),
{
    let ghost a = procs@;
    let mut k = 0;
    while k < procs.len()
        invariant
            k <= procs@.len(),
            procs@.len() == a.len(),
            forall|i: int| 0 <= i < k ==> #[trigger] procs@[i] == adopted(a[i], pid),
            forall|i: int| k <= i < a.len() ==> #[trigger] procs@[i] == a[i],
        decreases a.len() - k,
    {
        if procs[k].ppid == pid {
            let p = procs.remove(k);
            let q = Proc {
                pid: p.pid,
                ppid: INIT,
                wait: p.wait,
                uid: p.uid,
                euid: p.euid,
                gid: p.gid,
                egid: p.egid,
                blocked: p.blocked,
                memory: p.memory,
                fds: p.fds,
                cwd: p.cwd,
                sigactions: p.sigactions,
                job: p.job,
                signals: p.signals,
                stopped: p.stopped,
                continued: p.continued,
            };
            procs.insert(k, q);
        }
        k += 1;
    }
    proof {
        assert(procs@ =~= adopt_procs(a, pid));
    }
}

} // verus!
