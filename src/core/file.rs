//! The file syscalls' decisions, over the file tree and a process's
//! descriptor table, as Linux makes them: `openat`, `close`, `read`,
//! `lseek`, `dup`, `dup3`, and `fcntl`. The kernel's state machine turns
//! them into actions.

#[allow(
    unused_imports,
    reason = "the specifications use them, and the normal build erases those"
)]
use super::{
    files::{self, EMFILE, ENFILE, Fd, Files, MAX_FDS, OpenFile},
    fs::{EACCES, ELOOP, ENAMETOOLONG, ENOENT, ENOTDIR, Fs, Kind, ROOT, SLASH},
    kernel::{EBADF, EFAULT, EINVAL, MAX_RW_COUNT, USER_LIMIT},
    perm::{Creds, MAY_READ, MAY_WRITE, permission},
    pipe::MAX_PIPES,
};
use vstd::prelude::*;

verus! {

/// Error numbers, from Linux.
pub const ENXIO: i64 = 6;

pub const EEXIST: i64 = 17;

pub const EISDIR: i64 = 21;

pub const ESPIPE: i64 = 29;

pub const EROFS: i64 = 30;

/// `openat`'s flags, as aarch64 numbers them.
pub const O_ACCMODE: u64 = 3;

pub const O_RDONLY: u64 = 0;

pub const O_WRONLY: u64 = 1;

pub const O_RDWR: u64 = 2;

pub const O_CREAT: u64 = 0o100;

pub const O_EXCL: u64 = 0o200;

pub const O_NOCTTY: u64 = 0o400;

pub const O_TRUNC: u64 = 0o1000;

pub const O_APPEND: u64 = 0o2000;

pub const O_NONBLOCK: u64 = 0o4000;

pub const O_DIRECTORY: u64 = 0o40000;

pub const O_NOFOLLOW: u64 = 0o100000;

pub const O_LARGEFILE: u64 = 0o400000;

pub const O_CLOEXEC: u64 = 0o2000000;

/// The flags `openat` does not keep in the open file: `O_CREAT`, `O_EXCL`,
/// `O_NOCTTY`, `O_TRUNC`, and `O_CLOEXEC`. A literal, so that bit-vector
/// proofs see its value.
pub const OPEN_ONLY: u64 = 0o2001700;

/// The flags `F_SETFL` changes: `O_APPEND` and `O_NONBLOCK`.
pub const SETFL_MASK: u64 = 0o6000;

/// `openat`'s directory descriptor for the current directory: -100, as an
/// `int`.
pub const AT_FDCWD: u64 = 0xffff_ff9c;

/// `fcntl`'s commands, and its descriptor flag.
pub const F_DUPFD: u64 = 0;

pub const F_GETFD: u64 = 1;

pub const F_SETFD: u64 = 2;

pub const F_GETFL: u64 = 3;

pub const F_SETFL: u64 = 4;

pub const F_DUPFD_CLOEXEC: u64 = 1030;

pub const FD_CLOEXEC: u64 = 1;

/// `lseek`'s bases.
pub const SEEK_SET: u64 = 0;

pub const SEEK_CUR: u64 = 1;

pub const SEEK_END: u64 = 2;

/// The console's device numbers: `/dev/console` is character device 5, 1.
pub const CONSOLE_MAJOR: u32 = 5;

pub const CONSOLE_MINOR: u32 = 1;

/// `/dev/null`'s device numbers: character device 1, 3.
pub const NULL_MAJOR: u32 = 1;

pub const NULL_MINOR: u32 = 3;

/// Whether inode `ino` is `/dev/null`.
pub open spec fn null(fs: Fs, ino: int) -> bool {
    let n = fs.inode(ino);
    n.kind == Kind::CharDevice && n.rdev_major == NULL_MAJOR && n.rdev_minor == NULL_MINOR
}

/// Whether inode `ino` is the console.
pub open spec fn console(fs: Fs, ino: int) -> bool {
    let n = fs.inode(ino);
    n.kind == Kind::CharDevice && n.rdev_major == CONSOLE_MAJOR && n.rdev_minor == CONSOLE_MINOR
}

/// Whether an open file with `flags` may be read, and written.
pub open spec fn readable(flags: u64) -> bool {
    flags & 3 == 0 || flags & 3 == 2
}

pub open spec fn writable(flags: u64) -> bool {
    flags & 3 == 1 || flags & 3 == 2
}

/// What every open file keeps true: its inode exists, and only the console
/// and pipes are open for writing, as the tree is read-only; a pipe's end
/// is one of the kernel's pipes, open for reading or for writing.
pub open spec fn files_ok(fs: Fs, files: Files) -> bool {
    forall|i: int|
        0 <= i < MAX_FDS && #[trigger] files.file(i) is Some ==> {
            let f = files.file(i).unwrap();
            &&& f.ino < fs.len()
            &&& writable(f.flags) ==> console(fs, f.ino as int) || f.pipe is Some
            &&& f.flags <= 0xffff_ffff
            &&& f.pipe matches Some(p) ==> p < MAX_PIPES && f.flags & 3 <= 1
        }
}

/// Fewer open files, each as it was, keep [`files_ok`].
pub proof fn lemma_files_ok_fewer(fs: Fs, a: Files, b: Files)
    requires
        files_ok(fs, a),
        forall|i: int| 0 <= i < MAX_FDS && #[trigger] b.file(i) is Some ==> b.file(i) == a.file(i),
    ensures
        files_ok(fs, b),
{
    assert forall|i: int| 0 <= i < MAX_FDS && #[trigger] b.file(i) is Some implies {
        let f = b.file(i).unwrap();
        &&& f.ino < fs.len()
        &&& writable(f.flags) ==> console(fs, f.ino as int) || f.pipe is Some
        &&& f.flags <= 0xffff_ffff
        &&& f.pipe matches Some(p) ==> p < MAX_PIPES && f.flags & 3 <= 1
    } by {
        assert(a.file(i) is Some);
    }
}

/// Changing open file `slot` alone, to one that keeps [`files_ok`]'s
/// conditions, keeps them.
pub proof fn lemma_files_ok_set(fs: Fs, a: Files, b: Files, slot: int)
    requires
        files_ok(fs, a),
        forall|i: int| 0 <= i < MAX_FDS && i != slot ==> #[trigger] b.file(i) == a.file(i),
        b.file(slot) matches Some(f) ==> f.ino < fs.len() && (writable(f.flags) ==> console(
            fs,
            f.ino as int,
        ) || f.pipe is Some) && f.flags <= 0xffff_ffff && (f.pipe matches Some(p) ==> p < MAX_PIPES
            && f.flags & 3 <= 1),
    ensures
        files_ok(fs, b),
{
    assert forall|i: int| 0 <= i < MAX_FDS && #[trigger] b.file(i) is Some implies {
        let f = b.file(i).unwrap();
        &&& f.ino < fs.len()
        &&& writable(f.flags) ==> console(fs, f.ino as int) || f.pipe is Some
        &&& f.flags <= 0xffff_ffff
        &&& f.pipe matches Some(p) ==> p < MAX_PIPES && f.flags & 3 <= 1
    } by {
        if i != slot {
            assert(a.file(i) is Some);
        }
    }
}

/// Opening two files, each keeping [`files_ok`]'s conditions, as
/// [`files::opened_pair`] says, keeps them.
pub proof fn lemma_files_ok_pair(
    fs: Fs,
    a: Files,
    b: Files,
    d0: int,
    d1: int,
    f0: OpenFile,
    f1: OpenFile,
    cloexec: bool,
)
    requires
        files_ok(fs, a),
        b.wf(),
        files::opened_pair(a, b, d0, d1, f0, f1, cloexec),
        f0.ino < fs.len() && (writable(f0.flags) ==> console(fs, f0.ino as int) || f0.pipe is Some)
            && f0.flags <= 0xffff_ffff && (f0.pipe matches Some(p) ==> p < MAX_PIPES && f0.flags & 3
            <= 1),
        f1.ino < fs.len() && (writable(f1.flags) ==> console(fs, f1.ino as int) || f1.pipe is Some)
            && f1.flags <= 0xffff_ffff && (f1.pipe matches Some(p) ==> p < MAX_PIPES && f1.flags & 3
            <= 1),
    ensures
        files_ok(fs, b),
{
    let (i0, i1) = (b.fd(d0).unwrap().file as int, b.fd(d1).unwrap().file as int);
    assert forall|i: int| 0 <= i < MAX_FDS && #[trigger] b.file(i) is Some implies {
        let f = b.file(i).unwrap();
        &&& f.ino < fs.len()
        &&& writable(f.flags) ==> console(fs, f.ino as int) || f.pipe is Some
        &&& f.flags <= 0xffff_ffff
        &&& f.pipe matches Some(p) ==> p < MAX_PIPES && f.flags & 3 <= 1
    } by {
        if i != i0 && i != i1 {
            assert(a.file(i) is Some);
        }
    }
}

/// Whether descriptor `fd` is open.
pub open spec fn is_open(files: Files, fd: u64) -> bool {
    fd < MAX_FDS && files.is_open(fd as int)
}

/// The open file open descriptor `fd` refers to.
pub open spec fn open_file(files: Files, fd: u64) -> OpenFile {
    files.open(fd as int).unwrap()
}

/// `close(fd)`.
pub open spec fn close_spec(a: Files, b: Files, fd: u64, r: i64) -> bool {
    if is_open(a, fd) {
        r == 0 && files::closed(a, b, fd as int)
    } else {
        r == -EBADF && b == a
    }
}

#[allow(unused_variables, reason = "the specifications use it, and the normal build erases those")]
pub(in crate::core) fn close(fs: &Fs, files: &mut Files, fd: u64) -> (r: i64)
    requires
        old(files).wf(),
        files_ok(*fs, *old(files)),
    ensures
        final(files).wf(),
        files::same_others(*old(files), *final(files)),
        files_ok(*fs, *final(files)),
        close_spec(*old(files), *final(files), fd, r),
{
    let ghost before = *files;
    if files.close(fd) {
        proof {
            lemma_files_ok_fewer(*fs, before, *files);
        }
        0
    } else {
        -EBADF
    }
}

/// Closes every descriptor, as exit does.
pub(in crate::core) fn close_all(fs: &Fs, files: &mut Files)
    requires
        old(files).wf(),
        files_ok(*fs, *old(files)),
    ensures
        final(files).wf(),
        files::same_others(*old(files), *final(files)),
        files_ok(*fs, *final(files)),
        final(files).none_open(),
{
    let mut d: u64 = 0;
    while d < MAX_FDS as u64
        invariant
            files.wf(),
            files::same_others(*old(files), *files),
            files_ok(*fs, *files),
            d <= MAX_FDS,
            forall|e: int| 0 <= e < d ==> !#[trigger] files.is_open(e),
        decreases MAX_FDS - d,
    {
        let ghost before = *files;
        close(fs, files, d);
        proof {
            assert forall|e: int| 0 <= e < d + 1 implies !#[trigger] files.is_open(e) by {
                if e < d {
                    assert(!before.is_open(e));
                }
            }
        }
        d += 1;
    }
}

/// Descriptor `d` of `a` after `execve`: closed if close-on-exec was set.
pub open spec fn exec_fd(a: Files, d: int) -> Option<Fd> {
    if a.fd(d) matches Some(f) && f.cloexec {
        None
    } else {
        a.fd(d)
    }
}

/// Closes every descriptor with close-on-exec set, as `execve` does.
pub(in crate::core) fn close_cloexec(fs: &Fs, files: &mut Files)
    requires
        old(files).wf(),
        files_ok(*fs, *old(files)),
    ensures
        final(files).wf(),
        files::same_others(*old(files), *final(files)),
        files_ok(*fs, *final(files)),
        forall|d: int|
            0 <= d < MAX_FDS ==> #[trigger] final(files).fd(d) == exec_fd(*old(files), d),
{
    let ghost a = *files;
    let mut d: u64 = 0;
    while d < MAX_FDS as u64
        invariant
            files.wf(),
            files::same_others(a, *files),
            files_ok(*fs, *files),
            a == *old(files),
            d <= MAX_FDS,
            forall|e: int| 0 <= e < d ==> #[trigger] files.fd(e) == exec_fd(a, e),
            forall|e: int| d <= e < MAX_FDS ==> #[trigger] files.fd(e) == a.fd(e),
        decreases MAX_FDS - d,
    {
        let ghost before = *files;
        if let Some(f) = files.fd_of(d) {
            if f.cloexec {
                close(fs, files, d);
            }
        }
        proof {
            assert forall|e: int| 0 <= e < MAX_FDS && e != d implies #[trigger] files.fd(e)
                == before.fd(e) by {}
        }
        d += 1;
    }
}

/// `dup(fd)`.
pub open spec fn dup_spec(a: Files, b: Files, fd: u64, r: i64) -> bool {
    if !is_open(a, fd) {
        r == -EBADF && b == a
    } else if forall|d: int| 0 <= d < MAX_FDS ==> #[trigger] a.is_open(d) {
        r == -EMFILE && b == a
    } else {
        r >= 0 && files::duped(a, b, fd as int, 0, r as int, false)
    }
}

#[allow(unused_variables, reason = "the specifications use it, and the normal build erases those")]
pub(in crate::core) fn dup(fs: &Fs, files: &mut Files, fd: u64) -> (r: i64)
    requires
        old(files).wf(),
        files_ok(*fs, *old(files)),
    ensures
        final(files).wf(),
        files::same_others(*old(files), *final(files)),
        files_ok(*fs, *final(files)),
        dup_spec(*old(files), *final(files), fd, r),
{
    match files.dup(fd, 0, false) {
        Ok(n) => n as i64,
        Err(e) => -e,
    }
}

/// `dup3(old, new, flags)`.
pub open spec fn dup3_spec(a: Files, b: Files, fd: u64, new: u64, flags: u64, r: i64) -> bool {
    if flags & !O_CLOEXEC != 0 || fd == new {
        r == -EINVAL && b == a
    } else if new >= MAX_FDS || !is_open(a, fd) {
        r == -EBADF && b == a
    } else {
        r == new && files::duped_to(a, b, fd as int, new as int, flags & O_CLOEXEC != 0)
    }
}

#[allow(unused_variables, reason = "the specifications use it, and the normal build erases those")]
pub(in crate::core) fn dup3(fs: &Fs, files: &mut Files, fd: u64, new: u64, flags: u64) -> (r: i64)
    requires
        old(files).wf(),
        files_ok(*fs, *old(files)),
    ensures
        final(files).wf(),
        files::same_others(*old(files), *final(files)),
        files_ok(*fs, *final(files)),
        dup3_spec(*old(files), *final(files), fd, new, flags, r),
{
    if flags & !O_CLOEXEC != 0 || fd == new {
        return -EINVAL;
    }
    if new >= MAX_FDS as u64 {
        return -EBADF;
    }
    let ghost before = *files;
    match files.dup_to(fd, new as usize, flags & O_CLOEXEC != 0) {
        Ok(()) => {
            proof {
                lemma_files_ok_fewer(*fs, before, *files);
            }
            new as i64
        },
        Err(e) => -e,
    }
}

/// The flags `F_SETFL` with `arg` leaves an open file with `flags`.
pub open spec fn setfl(flags: u64, arg: u64) -> u64 {
    (flags & !SETFL_MASK) | (arg & SETFL_MASK)
}

/// `fcntl(fd, cmd, arg)`, for the commands on descriptors and flags.
pub open spec fn fcntl_spec(a: Files, b: Files, fd: u64, cmd: u64, arg: u64, r: i64) -> bool {
    if !is_open(a, fd) {
        r == -EBADF && b == a
    } else if cmd == F_DUPFD || cmd == F_DUPFD_CLOEXEC {
        if arg >= MAX_FDS {
            r == -EINVAL && b == a
        } else if forall|d: int| arg <= d < MAX_FDS ==> #[trigger] a.is_open(d) {
            r == -EMFILE && b == a
        } else {
            r >= 0 && files::duped(a, b, fd as int, arg as int, r as int, cmd == F_DUPFD_CLOEXEC)
        }
    } else if cmd == F_GETFD {
        r == (if a.fd(fd as int).unwrap().cloexec {
            FD_CLOEXEC as i64
        } else {
            0
        }) && b == a
    } else if cmd == F_SETFD {
        r == 0 && files::cloexec_set(a, b, fd as int, arg & FD_CLOEXEC != 0)
    } else if cmd == F_GETFL {
        r == open_file(a, fd).flags as i64 && b == a
    } else if cmd == F_SETFL {
        let f = open_file(a, fd);
        r == 0 && files::file_set(a, b, fd as int, OpenFile { flags: setfl(f.flags, arg), ..f })
    } else {
        r == -EINVAL && b == a
    }
}

#[allow(unused_variables, reason = "the specifications use it, and the normal build erases those")]
pub(in crate::core) fn fcntl(fs: &Fs, files: &mut Files, fd: u64, cmd: u64, arg: u64) -> (r: i64)
    requires
        old(files).wf(),
        files_ok(*fs, *old(files)),
    ensures
        final(files).wf(),
        files::same_others(*old(files), *final(files)),
        files_ok(*fs, *final(files)),
        fcntl_spec(*old(files), *final(files), fd, cmd, arg, r),
{
    let d = match files.fd_of(fd) {
        Some(d) => d,
        None => return -EBADF,
    };
    let ghost before = *files;
    if cmd == F_DUPFD || cmd == F_DUPFD_CLOEXEC {
        if arg >= MAX_FDS as u64 {
            return -EINVAL;
        }
        match files.dup(fd, arg as usize, cmd == F_DUPFD_CLOEXEC) {
            Ok(n) => n as i64,
            Err(e) => -e,
        }
    } else if cmd == F_GETFD {
        if d.cloexec {
            FD_CLOEXEC as i64
        } else {
            0
        }
    } else if cmd == F_SETFD {
        files.set_cloexec(fd as usize, arg & FD_CLOEXEC != 0);
        0
    } else if cmd == F_GETFL {
        match files.get(fd) {
            Some(f) => f.flags as i64,
            None => -EBADF,
        }
    } else if cmd == F_SETFL {
        let f = match files.get(fd) {
            Some(f) => f,
            None => return -EBADF,
        };
        let flags = (f.flags & !SETFL_MASK) | (arg & SETFL_MASK);
        proof {
            let x = f.flags;
            // Only O_APPEND and O_NONBLOCK change: the access mode stays.
            assert(((x & !0o6000u64) | (arg & 0o6000u64)) & 3 == x & 3) by (bit_vector);
            assert(x <= 0xffff_ffff ==> (x & !0o6000u64) | (arg & 0o6000u64) <= 0xffff_ffff)
                by (bit_vector);
        }
        files.set_file(fd as usize, OpenFile { flags, ..f });
        proof {
            assert(before.file(before.fd(fd as int).unwrap().file as int) is Some);
            lemma_files_ok_set(*fs, before, *files, before.fd(fd as int).unwrap().file as int);
        }
        0
    } else {
        -EINVAL
    }
}

/// `lseek(fd, offset, whence)`. The console cannot seek; a directory has
/// no end to seek from.
/// shortcut: no SEEK_DATA or SEEK_HOLE; add them for a program that asks.
pub open spec fn lseek_spec(
    fs: Fs,
    a: Files,
    b: Files,
    fd: u64,
    offset: i64,
    whence: u64,
    r: i64,
) -> bool {
    if !is_open(a, fd) {
        r == -EBADF && b == a
    } else {
        let f = open_file(a, fd);
        let n = fs.inode(f.ino as int);
        let base: int = if whence == SEEK_SET {
            0
        } else if whence == SEEK_CUR {
            f.offset as int
        } else {
            n.data_len as int
        };
        if whence > SEEK_END {
            r == -EINVAL && b == a
        } else if console(fs, f.ino as int) || f.pipe is Some {
            r == -ESPIPE && b == a
        } else if n.kind == Kind::Directory && whence == SEEK_END {
            r == -EINVAL && b == a
        } else if base + offset < 0 || base + offset > i64::MAX {
            r == -EINVAL && b == a
        } else {
            r == base + offset && files::file_set(
                a,
                b,
                fd as int,
                OpenFile { offset: (base + offset) as u64, ..f },
            )
        }
    }
}

pub(in crate::core) fn lseek(fs: &Fs, files: &mut Files, fd: u64, offset: i64, whence: u64) -> (r:
    i64)
    requires
        old(files).wf(),
        fs.wf(),
        files_ok(*fs, *old(files)),
    ensures
        final(files).wf(),
        files::same_others(*old(files), *final(files)),
        files_ok(*fs, *final(files)),
        lseek_spec(*fs, *old(files), *final(files), fd, offset, whence, r),
{
    let f = match files.get(fd) {
        Some(f) => f,
        None => return -EBADF,
    };
    let ghost before = *files;
    proof {
        assert(before.file(before.fd(fd as int).unwrap().file as int) is Some);
    }
    let n = fs.get(f.ino);
    if whence > SEEK_END {
        return -EINVAL;
    }
    if is_console(n) || f.pipe.is_some() {
        return -ESPIPE;
    }
    let is_dir = matches!(n.kind, Kind::Directory);
    if is_dir && whence == SEEK_END {
        return -EINVAL;
    }
    let base: i128 = if whence == SEEK_SET {
        0
    } else if whence == SEEK_CUR {
        f.offset as i128
    } else {
        n.data_len as i128
    };
    let new = base + offset as i128;
    if new < 0 || new > i64::MAX as i128 {
        return -EINVAL;
    }
    files.set_file(fd as usize, OpenFile { offset: new as u64, ..f });
    proof {
        lemma_files_ok_set(*fs, before, *files, before.fd(fd as int).unwrap().file as int);
    }
    new as i64
}

/// Whether inode `n` is the console.
fn is_console(n: &super::fs::Inode) -> (r: bool)
    ensures
        r == (n.kind == Kind::CharDevice && n.rdev_major == CONSOLE_MAJOR && n.rdev_minor
            == CONSOLE_MINOR),
{
    matches!(n.kind, Kind::CharDevice) && n.rdev_major == CONSOLE_MAJOR && n.rdev_minor
        == CONSOLE_MINOR
}

/// How a `read` starts: it returns at once, or copies `len` bytes of the
/// initramfs from `at` to user memory, for open descriptor `fd`, whose
/// file was at offset `offset`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadStart {
    Return(i64),
    Copy { fd: usize, offset: u64, at: usize, len: u64 },
    /// A read of the console: the terminal decides; without waiting if
    /// `nonblock`.
    Console { nonblock: bool },
    /// A read of pipe `pipe`'s read end: its bytes decide; without waiting
    /// if `nonblock`.
    Pipe { pipe: usize, nonblock: bool },
}

/// `read(fd, buf, count)`: a regular file's bytes from the open file's
/// offset, at most `count`, at most `MAX_RW_COUNT`, and none past its end;
/// for the console, what the terminal gives; for a pipe, what it holds.
pub open spec fn read_spec(
    fs: Fs,
    files: Files,
    fd: u64,
    buf: u64,
    count: u64,
    r: ReadStart,
) -> bool {
    if !is_open(files, fd) || !readable(open_file(files, fd).flags) {
        r == ReadStart::Return((-EBADF) as i64)
    } else if !super::kernel::user_range(buf, count) {
        r == ReadStart::Return((-EFAULT) as i64)
    } else {
        let f = open_file(files, fd);
        let n = fs.inode(f.ino as int);
        let left: int = if f.offset < n.data_len {
            n.data_len - f.offset
        } else {
            0
        };
        let len: int = if count <= MAX_RW_COUNT {
            count as int
        } else {
            MAX_RW_COUNT as int
        };
        let len: int = if len <= left {
            len
        } else {
            left
        };
        if f.pipe is Some {
            r == ReadStart::Pipe { pipe: f.pipe.unwrap(), nonblock: f.flags & O_NONBLOCK != 0 }
        } else if n.kind == Kind::Directory {
            r == ReadStart::Return((-EISDIR) as i64)
        } else if console(fs, f.ino as int) {
            r == ReadStart::Console { nonblock: f.flags & O_NONBLOCK != 0 }
        } else if n.kind != Kind::Regular || len == 0 {
            r == ReadStart::Return(0)
        } else {
            r == ReadStart::Copy {
                fd: fd as usize,
                offset: f.offset,
                at: (n.data_at + f.offset) as usize,
                len: len as u64,
            }
        }
    }
}

#[allow(unused_variables, reason = "the specifications use it, and the normal build erases those")]
pub(in crate::core) fn read(
    fs: &Fs,
    files: &Files,
    fd: u64,
    buf: u64,
    count: u64,
    initramfs_len: usize,
) -> (r: ReadStart)
    requires
        files.wf(),
        fs.wf(),
        fs.files_in(initramfs_len as int),
        files_ok(*fs, *files),
    ensures
        read_spec(*fs, *files, fd, buf, count, r),
        r matches ReadStart::Copy { offset, at, len, .. } ==> at + len <= initramfs_len && offset
            + len <= usize::MAX && len <= MAX_RW_COUNT,
        r matches ReadStart::Pipe { pipe, .. } ==> pipe < MAX_PIPES,
{
    let f = match files.get(fd) {
        Some(f) => f,
        None => return ReadStart::Return(-EBADF),
    };
    proof {
        assert(files.file(files.fd(fd as int).unwrap().file as int) is Some);
    }
    let access = f.flags & 3;
    if access != 0 && access != 2 {
        return ReadStart::Return(-EBADF);
    }
    if buf > USER_LIMIT || count > USER_LIMIT - buf {
        return ReadStart::Return(-EFAULT);
    }
    if let Some(p) = f.pipe {
        return ReadStart::Pipe { pipe: p, nonblock: f.flags & O_NONBLOCK != 0 };
    }
    let n = fs.get(f.ino);
    let left = (n.data_len as u64).saturating_sub(f.offset);
    let len = if count <= MAX_RW_COUNT {
        count
    } else {
        MAX_RW_COUNT
    };
    let len = if len <= left {
        len
    } else {
        left
    };
    match n.kind {
        Kind::Directory => ReadStart::Return(-EISDIR),
        Kind::Regular => if len == 0 {
            ReadStart::Return(0)
        } else {
            proof {
                fs.lemma_file_in(initramfs_len as int, f.ino as int);
            }
            ReadStart::Copy {
                fd: fd as usize,
                offset: f.offset,
                at: n.data_at + f.offset as usize,
                len,
            }
        },
        _ => if is_console(n) {
            ReadStart::Console { nonblock: f.flags & O_NONBLOCK != 0 }
        } else {
            ReadStart::Return(0)
        },
    }
}

/// A `read` of `asked` bytes from offset `offset` on descriptor `fd`, after
/// the copy of `len`: the bytes copied, with the offset set past them, as
/// Linux sets it from where the read started; or `EFAULT`, changing nothing,
/// if none were.
pub open spec fn read_done_spec(
    a: Files,
    b: Files,
    fd: usize,
    offset: u64,
    asked: u64,
    len: u64,
    r: i64,
) -> bool {
    let copied = if len <= asked {
        len
    } else {
        asked
    };
    let f = a.open(fd as int).unwrap();
    if copied == 0 {
        r == -EFAULT && b == a
    } else if !a.is_open(fd as int) {
        // Closed while the copy was pending, which the HAL never lets happen.
        r == -EBADF && b == a
    } else {
        r == copied && files::file_set(
            a,
            b,
            fd as int,
            OpenFile { offset: (offset + copied) as u64, ..f },
        )
    }
}

#[allow(unused_variables, reason = "the specifications use it, and the normal build erases those")]
pub(in crate::core) fn read_done(
    fs: &Fs,
    files: &mut Files,
    fd: usize,
    offset: u64,
    asked: u64,
    len: u64,
) -> (r: i64)
    requires
        old(files).wf(),
        files_ok(*fs, *old(files)),
        offset + asked <= u64::MAX,
        asked <= MAX_RW_COUNT,
    ensures
        final(files).wf(),
        files::same_others(*old(files), *final(files)),
        files_ok(*fs, *final(files)),
        read_done_spec(*old(files), *final(files), fd, offset, asked, len, r),
{
    let copied = if len <= asked {
        len
    } else {
        asked
    };
    if copied == 0 {
        return -EFAULT;
    }
    let ghost before = *files;
    let f = match files.get(fd as u64) {
        Some(f) => f,
        None => return -EBADF,
    };
    files.set_file(fd, OpenFile { offset: offset + copied, ..f });
    proof {
        lemma_files_ok_set(*fs, before, *files, before.fd(fd as int).unwrap().file as int);
    }
    copied as i64
}

/// Whether `openat` follows a final symlink: unless `O_NOFOLLOW`, or
/// `O_CREAT` with `O_EXCL`.
pub open spec fn follows(flags: u64) -> bool {
    flags & O_NOFOLLOW == 0 && !(flags & O_CREAT != 0 && flags & O_EXCL != 0)
}

/// Whether `openat` with `flags` may write: write access, or `O_TRUNC`.
pub open spec fn wants_write(flags: u64) -> bool {
    flags & O_ACCMODE == O_WRONLY || flags & O_ACCMODE == O_RDWR || flags & O_TRUNC != 0
}

/// The permission `openat` with `flags` needs.
pub open spec fn may_mask(flags: u64) -> u32 {
    let read = if flags & O_ACCMODE != O_WRONLY {
        MAY_READ
    } else {
        0
    };
    let write = if wants_write(flags) {
        MAY_WRITE
    } else {
        0
    };
    read | write
}

/// Why `openat` with `flags` refuses inode `ino`, found by path resolution,
/// for `creds`, in Linux's order; or `None`.
/// shortcut: the tree is read-only: opening a regular file to write gives
/// EROFS; make it writable when a program writes files. `/dev/null` opens
/// only to read, which gives end of file: opening it to write gives ENXIO,
/// until writes reach devices other than the console.
pub open spec fn open_check(fs: Fs, ino: int, flags: u64, creds: Creds) -> Option<i64> {
    let n = fs.inode(ino);
    if flags & O_CREAT != 0 && flags & O_EXCL != 0 {
        Some(EEXIST)
    } else if flags & O_CREAT != 0 && n.kind == Kind::Directory {
        Some(EISDIR)
    } else if flags & O_DIRECTORY != 0 && n.kind != Kind::Directory {
        Some(ENOTDIR)
    } else if n.kind == Kind::Symlink {
        Some(ELOOP)
    } else if n.kind == Kind::Directory && wants_write(flags) {
        Some(EISDIR)
    } else if n.kind == Kind::Regular && wants_write(flags) {
        Some(EROFS)
    } else if !super::perm::permitted(n.mode, n.uid, n.gid, creds, may_mask(flags)) {
        Some(EACCES)
    } else if n.kind == Kind::CharDevice && !console(fs, ino) && !(null(fs, ino) && !wants_write(
        flags,
    )) {
        Some(ENXIO)
    } else {
        None
    }
}

/// The flags an open file keeps from `openat`'s.
pub open spec fn kept(flags: u64) -> u64 {
    (flags | O_LARGEFILE) & !OPEN_ONLY & 0xffff_ffff
}

/// `openat(dirfd, path, flags)`, given the path's bytes, without its
/// terminating zero. With every descriptor open, `EMFILE`; then, for a
/// relative path, `dirfd` must be `AT_FDCWD` or an open directory; then the
/// path must resolve to an inode `open_check` accepts, opened on the lowest
/// closed descriptor at offset 0. Every failure changes nothing.
/// shortcut: nothing can be created: `O_CREAT` on a missing file gives
/// EROFS.
/// Whether `path`, from directory `start`, resolves to inode `ino`, which
/// `openat` with `flags` accepts, and which `b` has opened on descriptor
/// `d`, the lowest closed one in `a`, at offset 0.
pub open spec fn opened_at(
    fs: Fs,
    a: Files,
    b: Files,
    start: int,
    path: Seq<u8>,
    flags: u64,
    creds: Creds,
    d: int,
    ino: int,
) -> bool {
    &&& fs.resolved(start, path, follows(flags), creds, ino)
    &&& open_check(fs, ino, flags, creds) is None
    &&& files::opened(
        a,
        b,
        d,
        OpenFile { ino: ino as usize, offset: 0, flags: kept(flags), pipe: None },
        flags & O_CLOEXEC != 0,
    )
}

pub open spec fn open_spec(
    fs: Fs,
    a: Files,
    b: Files,
    cwd: int,
    dirfd: u64,
    path: Seq<u8>,
    flags: u64,
    creds: Creds,
    r: i64,
) -> bool {
    let relative = !(path.len() > 0 && path[0] == SLASH);
    let at_dir = relative && dirfd != AT_FDCWD;
    if forall|d: int| 0 <= d < MAX_FDS ==> #[trigger] a.is_open(d) {
        r == -EMFILE && b == a
    } else if at_dir && !is_open(a, dirfd) {
        r == -EBADF && b == a
    } else if at_dir && (open_file(a, dirfd).pipe is Some || !fs.is_dir(
        open_file(a, dirfd).ino as int,
    )) {
        r == -ENOTDIR && b == a
    } else {
        let start = if at_dir {
            open_file(a, dirfd).ino as int
        } else {
            cwd
        };
        open_from_spec(fs, a, b, start, path, flags, creds, r)
    }
}

/// [`open_check`], computed.
fn check(fs: &Fs, ino: usize, flags: u64, creds: Creds) -> (r: Option<i64>)
    requires
        fs.wf(),
        ino < fs.len(),
    ensures
        r == open_check(*fs, ino as int, flags, creds),
{
    let n = fs.get(ino);
    let write = (flags & O_ACCMODE) == O_WRONLY || (flags & O_ACCMODE) == O_RDWR || flags & O_TRUNC
        != 0;
    let mask = (if flags & O_ACCMODE != O_WRONLY {
        MAY_READ
    } else {
        0
    }) | (if write {
        MAY_WRITE
    } else {
        0
    });
    let is_dir = matches!(n.kind, Kind::Directory);
    if flags & O_CREAT != 0 && flags & O_EXCL != 0 {
        Some(EEXIST)
    } else if flags & O_CREAT != 0 && is_dir {
        Some(EISDIR)
    } else if flags & O_DIRECTORY != 0 && !is_dir {
        Some(ENOTDIR)
    } else if matches!(n.kind, Kind::Symlink) {
        Some(ELOOP)
    } else if is_dir && write {
        Some(EISDIR)
    } else if matches!(n.kind, Kind::Regular) && write {
        Some(EROFS)
    } else if !permission(n.mode, n.uid, n.gid, creds, mask) {
        Some(EACCES)
    } else if matches!(n.kind, Kind::CharDevice) && !is_console(n) && !(n.rdev_major == NULL_MAJOR
        && n.rdev_minor == NULL_MINOR && !write) {
        Some(ENXIO)
    } else {
        None
    }
}

/// `openat`'s outcome once its descriptors are checked and its path starts
/// at directory `start`.
pub open spec fn open_from_spec(
    fs: Fs,
    a: Files,
    b: Files,
    start: int,
    path: Seq<u8>,
    flags: u64,
    creds: Creds,
    r: i64,
) -> bool {
    if r >= 0 {
        exists|ino: int| #[trigger] opened_at(fs, a, b, start, path, flags, creds, r as int, ino)
    } else {
        &&& b == a
        &&& {
            ||| r == -ENOENT || r == -EACCES || r == -ENOTDIR || r == -ENAMETOOLONG || r == -ELOOP
            ||| r == -EROFS || r == -EEXIST || r == -EISDIR || r == -ENXIO || r == -ENFILE
        }
    }
}

fn open_from(fs: &Fs, files: &mut Files, start: usize, path: &[u8], flags: u64, creds: Creds) -> (r:
    i64)
    requires
        old(files).wf(),
        fs.wf(),
        fs.is_dir(start as int),
        files_ok(*fs, *old(files)),
        !(forall|d: int| 0 <= d < MAX_FDS ==> #[trigger] old(files).is_open(d)),
    ensures
        final(files).wf(),
        files::same_others(*old(files), *final(files)),
        files_ok(*fs, *final(files)),
        open_from_spec(*fs, *old(files), *final(files), start as int, path@, flags, creds, r),
{
    let follow = flags & O_NOFOLLOW == 0 && !(flags & O_CREAT != 0 && flags & O_EXCL != 0);
    let ino = match fs.resolve(start, path, follow, creds) {
        Ok(ino) => ino,
        Err(e) => return if e == ENOENT && flags & O_CREAT != 0 {
            -EROFS
        } else {
            -e
        },
    };
    if let Some(e) = check(fs, ino, flags, creds) {
        return -e;
    }
    let keep = (flags | O_LARGEFILE) & !OPEN_ONLY & 0xffff_ffff;
    let file = OpenFile { ino, offset: 0, flags: keep, pipe: None };
    let ghost before = *files;
    proof {
        // Write access is left only for the console.
        assert(keep & 3 == flags & 3 && keep <= 0xffff_ffff) by (bit_vector)
            requires
                keep == (flags | 0o400000u64) & !0o2001700u64 & 0xffff_ffffu64,
        ;
        if writable(keep) {
            assert(wants_write(flags));
            assert(fs.inode(ino as int).kind == Kind::CharDevice);
        }
    }
    match files.open_file(file, flags & O_CLOEXEC != 0) {
        Ok(d) => {
            proof {
                lemma_files_ok_set(*fs, before, *files, files.fd(d as int).unwrap().file as int);
                assert(follow == follows(flags));
                assert(opened_at(
                    *fs,
                    before,
                    *files,
                    start as int,
                    path@,
                    flags,
                    creds,
                    (d as i64) as int,
                    ino as int,
                ));
            }
            d as i64
        },
        Err(e) => -e,
    }
}

pub(in crate::core) fn open(
    fs: &Fs,
    files: &mut Files,
    cwd: usize,
    dirfd: u64,
    path: &[u8],
    flags: u64,
    creds: Creds,
) -> (r: i64)
    requires
        old(files).wf(),
        fs.wf(),
        fs.is_dir(cwd as int),
        files_ok(*fs, *old(files)),
    ensures
        final(files).wf(),
        files::same_others(*old(files), *final(files)),
        files_ok(*fs, *final(files)),
        open_spec(*fs, *old(files), *final(files), cwd as int, dirfd, path@, flags, creds, r),
{
    if files.full() {
        return -EMFILE;
    }
    let relative = !(path.len() > 0 && path[0] == SLASH);
    let mut start = cwd;
    if relative && dirfd != AT_FDCWD {
        let f = match files.get(dirfd) {
            Some(f) => f,
            None => return -EBADF,
        };
        proof {
            assert(files.file(files.fd(dirfd as int).unwrap().file as int) is Some);
        }
        if f.pipe.is_some() || !matches!(fs.get(f.ino).kind, Kind::Directory) {
            return -ENOTDIR;
        }
        start = f.ino;
    }
    open_from(fs, files, start, path, flags, creds)
}

/// `*at` syscalls' flags: no final symlink followed, no automount, and an
/// empty path naming `dirfd` itself.
pub const AT_SYMLINK_NOFOLLOW: u64 = 0x100;

pub const AT_NO_AUTOMOUNT: u64 = 0x800;

pub const AT_EMPTY_PATH: u64 = 0x1000;

/// The inode an `*at` syscall's `path` names from `dirfd`: for a relative
/// path, `dirfd` must be `AT_FDCWD`, for the current directory `cwd`, or
/// an open descriptor; an empty path names that directory or descriptor
/// itself; and otherwise `dirfd` must be a directory, from which the path
/// resolves.
pub open spec fn lookup_spec(
    fs: Fs,
    files: Files,
    cwd: int,
    dirfd: u64,
    path: Seq<u8>,
    follow: bool,
    creds: Creds,
    r: Result<usize, i64>,
) -> bool {
    let relative = !(path.len() > 0 && path[0] == SLASH);
    let at_dir = relative && dirfd != AT_FDCWD;
    if at_dir && !is_open(files, dirfd) {
        r == Err::<usize, i64>(EBADF)
    } else if path.len() == 0 {
        r == Ok::<usize, i64>(
            if at_dir {
                open_file(files, dirfd).ino
            } else {
                cwd as usize
            },
        )
    } else if at_dir && (open_file(files, dirfd).pipe is Some || !fs.is_dir(
        open_file(files, dirfd).ino as int,
    )) {
        r == Err::<usize, i64>(ENOTDIR)
    } else {
        let start = if at_dir {
            open_file(files, dirfd).ino as int
        } else {
            cwd
        };
        match r {
            Ok(ino) => fs.resolved(start, path, follow, creds, ino as int),
            Err(e) => e == ENOENT || e == EACCES || e == ENOTDIR || e == ENAMETOOLONG || e == ELOOP,
        }
    }
}

pub(in crate::core) fn lookup(
    fs: &Fs,
    files: &Files,
    cwd: usize,
    dirfd: u64,
    path: &[u8],
    follow: bool,
    creds: Creds,
) -> (r: Result<usize, i64>)
    requires
        fs.wf(),
        files.wf(),
        fs.is_dir(cwd as int),
        files_ok(*fs, *files),
    ensures
        lookup_spec(*fs, *files, cwd as int, dirfd, path@, follow, creds, r),
        r matches Ok(ino) ==> ino < fs.len(),
{
    let relative = !(path.len() > 0 && path[0] == SLASH);
    let mut start = cwd;
    if relative && dirfd != AT_FDCWD {
        let f = match files.get(dirfd) {
            Some(f) => f,
            None => return Err(EBADF),
        };
        proof {
            assert(files.file(files.fd(dirfd as int).unwrap().file as int) is Some);
        }
        if path.len() == 0 {
            return Ok(f.ino);
        }
        if f.pipe.is_some() || !matches!(fs.get(f.ino).kind, Kind::Directory) {
            return Err(ENOTDIR);
        }
        start = f.ino;
    } else if path.len() == 0 {
        return Ok(cwd);
    }
    fs.resolve(start, path, follow, creds)
}

} // verus!
