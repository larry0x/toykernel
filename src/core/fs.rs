//! The file system: a tree of directories, regular files, symlinks, and
//! device files, filled from the initramfs, and path resolution over it.
//!
//! The tree is two flat vectors: the inodes, and the directory entries, each
//! a directory, a name, and an inode. A regular file's data stays in the
//! initramfs, which the kernel keeps; a symlink's target is copied.

use super::{
    cpio::{self, Entry},
    perm::{Creds, MAY_EXEC, S_IFCHR, S_IFDIR, S_IFLNK, S_IFMT, S_IFREG, permission},
};
use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

/// Error numbers path resolution returns, from Linux.
pub const ENOENT: i64 = 2;

pub const EACCES: i64 = 13;

pub const ENOTDIR: i64 = 20;

pub const ENAMETOOLONG: i64 = 36;

pub const ELOOP: i64 = 40;

/// The longest path, counting its terminating zero byte, and the longest
/// name, as Linux allows them.
pub const PATH_MAX: usize = 4096;

pub const NAME_MAX: usize = 255;

/// The most symlinks one resolution follows, as Linux allows.
pub const MAX_SYMLINKS: usize = 40;

/// The most inodes: the root and one per archive entry.
pub const MAX_INODES: usize = cpio::MAX_ENTRIES + 1;

/// The inode number of the root.
pub const ROOT: usize = 0;

/// The bytes `/` and `.`.
pub const SLASH: u8 = 0x2f;

pub const DOT: u8 = 0x2e;

/// What an inode is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Directory,
    Regular,
    Symlink,
    CharDevice,
}

/// An inode: what it is, its mode and owner, and its contents.
#[derive(Debug)]
pub struct Inode {
    pub kind: Kind,
    /// The type and permission bits, as `st_mode`.
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    /// A regular file's data: `data_len` bytes from `data_at` in the
    /// initramfs.
    pub data_at: usize,
    pub data_len: usize,
    /// A symlink's target.
    pub target: Vec<u8>,
    /// A device file's numbers.
    pub rdev_major: u32,
    pub rdev_minor: u32,
    /// A directory's parent, the root being its own, and its depth, the
    /// root's being 0.
    pub parent: usize,
    pub depth: usize,
}

/// A directory entry: the name of inode `ino` in directory `dir`.
#[derive(Debug)]
pub struct Dirent {
    pub dir: usize,
    pub name: Vec<u8>,
    pub ino: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The archive is not a valid cpio archive.
    Archive(cpio::Error),
    /// An entry's parent directory is missing, or not a directory.
    NoParent,
    /// An entry's name is empty, `.`, `..`, longer than [`NAME_MAX`], or
    /// holds a zero byte; or names an existing entry.
    BadName,
    /// A symlink's target is empty, or as long as [`PATH_MAX`] or longer.
    BadSymlink,
    /// An entry's type is not a directory, a regular file, a symlink, or a
    /// character device; or it is not a directory and has more than one
    /// name, a hard link, whose data the archive stores in one entry only.
    Unsupported,
    /// More inodes than [`MAX_INODES`].
    TooLarge,
}

/// The file system.
pub struct Fs {
    inodes: Vec<Inode>,
    dirents: Vec<Dirent>,
}

/// The `len` bytes of `s` from `at`.
pub open spec fn sub(s: Seq<u8>, at: usize, len: usize) -> Seq<u8> {
    s.subrange(at as int, at + len)
}

/// Where a path's resolution starts: the root if the path is absolute,
/// directory `cwd` otherwise.
pub open spec fn start_of(cwd: int, path: Seq<u8>) -> int {
    if path.len() > 0 && path[0] == SLASH {
        ROOT as int
    } else {
        cwd
    }
}

/// What makes a name valid in a directory: not empty, at most
/// [`NAME_MAX`] bytes, without `/` or a zero byte, and neither `.` nor `..`.
pub open spec fn name_ok(name: Seq<u8>) -> bool {
    &&& 1 <= name.len() <= NAME_MAX
    &&& forall|i: int| 0 <= i < name.len() ==> #[trigger] name[i] != SLASH && name[i] != 0
    &&& name != seq![DOT]
    &&& name != seq![DOT, DOT]
}

/// The type bits a kind has.
pub open spec fn kind_bits(kind: Kind) -> u32 {
    match kind {
        Kind::Directory => S_IFDIR,
        Kind::Regular => S_IFREG,
        Kind::Symlink => S_IFLNK,
        Kind::CharDevice => S_IFCHR,
    }
}

/// A step of a resolution: a directory, a name looked up in it, the inode
/// found, and whether the resolution followed it, a symlink.
pub type Step = (int, Seq<u8>, int, bool);

/// The length of the name path `s` starts with: its bytes before the first
/// `/`.
pub open spec fn component_len(s: Seq<u8>) -> nat
    decreases s.len(),
{
    if s.len() == 0 || s[0] == SLASH {
        0
    } else {
        1 + component_len(s.drop_first())
    }
}

/// The components of path `s`: the names between its `/`s, without the
/// empty ones.
pub open spec fn components(s: Seq<u8>) -> Seq<Seq<u8>>
    decreases s.len(),
    via components_decreases
{
    if s.len() == 0 {
        Seq::empty()
    } else if s[0] == SLASH {
        components(s.drop_first())
    } else {
        let n = component_len(s) as int;
        seq![s.take(n)] + components(s.skip(n))
    }
}

#[verifier::decreases_by]
proof fn components_decreases(s: Seq<u8>) {
    if s.len() > 0 && s[0] != SLASH {
        lemma_component_len(s);
    }
}

/// The name `s` starts with lies in `s`, has no `/`, and is followed by one,
/// or by the end; and it is not empty when `s` starts with a byte other
/// than `/`.
proof fn lemma_component_len(s: Seq<u8>)
    ensures
        component_len(s) <= s.len(),
        forall|i: int| 0 <= i < component_len(s) ==> s[i] != SLASH,
        component_len(s) < s.len() ==> s[component_len(s) as int] == SLASH,
        s.len() > 0 && s[0] != SLASH ==> component_len(s) >= 1,
    decreases s.len(),
{
    if s.len() > 0 && s[0] != SLASH {
        let rest = s.drop_first();
        lemma_component_len(rest);
        assert forall|i: int| 0 <= i < component_len(s) implies s[i] != SLASH by {
            if i > 0 {
                assert(s[i] == rest[i - 1]);
            }
        }
    }
}

/// A name of `n` bytes without `/`, followed by a `/` or the end, is `n`
/// bytes long.
proof fn lemma_component_len_is(s: Seq<u8>, n: int)
    requires
        0 <= n <= s.len(),
        forall|i: int| 0 <= i < n ==> s[i] != SLASH,
        n == s.len() || s[n] == SLASH,
    ensures
        component_len(s) == n,
    decreases n,
{
    if n > 0 {
        let rest = s.drop_first();
        assert forall|i: int| 0 <= i < n - 1 implies rest[i] != SLASH by {
            assert(rest[i] == s[i + 1]);
        }
        lemma_component_len_is(rest, n - 1);
    }
}

/// Slashes before a path add no components.
proof fn lemma_components_skip(buf: Seq<u8>, from: int, to: int)
    requires
        0 <= from <= to <= buf.len(),
        forall|k: int| from <= k < to ==> buf[k] == SLASH,
    ensures
        components(buf.skip(from)) == components(buf.skip(to)),
    decreases to - from,
{
    if from < to {
        assert(buf.skip(from).drop_first() =~= buf.skip(from + 1));
        lemma_components_skip(buf, from + 1, to);
    }
}

/// The bytes from `from` to `end`, without `/`, and followed by a `/` or
/// the end, are the first component of the path from `from`.
proof fn lemma_components_split(buf: Seq<u8>, from: int, end: int)
    requires
        0 <= from < end <= buf.len(),
        forall|k: int| from <= k < end ==> buf[k] != SLASH,
        end == buf.len() || buf[end] == SLASH,
    ensures
        components(buf.skip(from)) == seq![buf.subrange(from, end)] + components(buf.skip(end)),
{
    let s = buf.skip(from);
    lemma_component_len_is(s, end - from);
    assert(s.take(end - from) =~= buf.subrange(from, end));
    assert(s.skip(end - from) =~= buf.skip(end));
}

/// `/` and each of `names`, one after another.
pub open spec fn path_bytes(names: Seq<Seq<u8>>) -> Seq<u8>
    decreases names.len(),
{
    if names.len() == 0 {
        Seq::empty()
    } else {
        path_bytes(names.drop_last()) + seq![SLASH] + names.last()
    }
}

/// The path `getcwd` reports for the directory `names` lead to from the
/// root: `/` for the root itself.
pub open spec fn cwd_path(names: Seq<Seq<u8>>) -> Seq<u8> {
    if names.len() == 0 {
        seq![SLASH]
    } else {
        path_bytes(names)
    }
}

/// Valid names, each after a `/`, are the components of the path they
/// make.
proof fn lemma_components_path(names: Seq<Seq<u8>>)
    requires
        forall|j: int| 0 <= j < names.len() ==> name_ok(#[trigger] names[j]),
    ensures
        components(path_bytes(names)) == names,
    decreases names.len(),
{
    if names.len() > 0 {
        let init = names.drop_last();
        let last = names.last();
        assert forall|j: int| 0 <= j < init.len() implies name_ok(#[trigger] init[j]) by {
            assert(init[j] == names[j]);
        }
        lemma_components_path(init);
        assert(name_ok(names[names.len() - 1]));
        let tail = seq![SLASH] + last;
        assert(path_bytes(names) =~= path_bytes(init) + tail);
        lemma_components_concat(path_bytes(init), tail);
        assert(tail.drop_first() =~= last);
        lemma_component_len_is(last, last.len() as int);
        assert(last.take(last.len() as int) =~= last);
        assert(last.skip(last.len() as int) =~= Seq::<u8>::empty());
        assert(last.len() > 0 && last[0] != SLASH);
        assert(component_len(last) == last.len());
        assert(components(Seq::<u8>::empty()) == Seq::<Seq<u8>>::empty());
        assert(components(last) == seq![last.take(last.len() as int)] + components(
            last.skip(last.len() as int),
        ));
        assert(components(last) =~= seq![last]);
        assert(init + seq![last] =~= names);
    }
}

/// A path followed by a path that is empty or starts with `/` has the
/// components of the first, then those of the second.
proof fn lemma_components_concat(a: Seq<u8>, b: Seq<u8>)
    requires
        b.len() == 0 || b[0] == SLASH,
    ensures
        components(a + b) == components(a) + components(b),
    decreases a.len(),
{
    let ab = a + b;
    if a.len() == 0 {
        assert(ab =~= b);
        assert(components(a) + components(b) =~= components(b));
    } else if a[0] == SLASH {
        assert(ab.drop_first() =~= a.drop_first() + b);
        lemma_components_concat(a.drop_first(), b);
    } else {
        lemma_component_len(a);
        let n = component_len(a) as int;
        lemma_component_len_is(ab, n);
        assert(ab.take(n) =~= a.take(n));
        assert(ab.skip(n) =~= a.skip(n) + b);
        lemma_components_concat(a.skip(n), b);
        assert(seq![a.take(n)] + (components(a.skip(n)) + components(b)) =~= (seq![a.take(n)]
            + components(a.skip(n))) + components(b));
    }
}

impl Fs {
    /// Inode `i`.
    pub closed spec fn inode(&self, i: int) -> Inode {
        self.inodes@[i]
    }

    /// The number of inodes.
    pub closed spec fn len(&self) -> int {
        self.inodes@.len() as int
    }

    /// Whether `i` is a directory.
    pub open spec fn is_dir(&self, i: int) -> bool {
        0 <= i < self.len() && self.inode(i).kind == Kind::Directory
    }

    /// Whether directory `dir` has an entry named `name` for inode `ino`.
    pub closed spec fn has_entry(&self, dir: int, name: Seq<u8>, ino: int) -> bool {
        exists|d: int|
            0 <= d < self.dirents@.len() && self.dirents@[d].dir == dir
                && #[trigger] self.dirents@[d].name@ == name && self.dirents@[d].ino == ino
    }

    /// Whether every regular file's data lies in an initramfs of `len` bytes.
    pub closed spec fn files_in(&self, len: int) -> bool {
        forall|i: int|
            0 <= i < self.inodes@.len() && (#[trigger] self.inodes@[i]).kind == Kind::Regular
                ==> self.inodes@[i].data_at + self.inodes@[i].data_len <= len
    }

    spec fn inode_ok(&self, i: int) -> bool {
        let n = self.inodes@[i];
        &&& n.mode & S_IFMT == kind_bits(n.kind)
        &&& n.kind == Kind::Directory ==> {
            &&& n.parent < self.inodes@.len()
            &&& self.inodes@[n.parent as int].kind == Kind::Directory
            &&& n.depth < self.inodes@.len()
            &&& i == ROOT ==> n.parent == ROOT && n.depth == 0
            &&& i != ROOT ==> n.depth == self.inodes@[n.parent as int].depth + 1
        }
        &&& n.kind == Kind::Symlink ==> 1 <= n.target@.len() < PATH_MAX
    }

    spec fn dirent_ok(&self, d: int) -> bool {
        let e = self.dirents@[d];
        &&& e.dir < self.inodes@.len()
        &&& self.inodes@[e.dir as int].kind == Kind::Directory
        &&& 0 < e.ino < self.inodes@.len()
        &&& name_ok(e.name@)
        &&& self.inodes@[e.ino as int].kind == Kind::Directory ==> self.inodes@[e.ino as int].parent
            == e.dir
    }

    /// Whether a directory entry names inode `i`.
    spec fn named(&self, i: int) -> bool {
        exists|d: int| 0 <= d < self.dirents@.len() && #[trigger] self.dirents@[d].ino == i
    }

    /// Whether a directory entry names every inode but the root, so that
    /// each directory's path can be found. Apart from [`Fs::wf`], whose
    /// every use it would slow down.
    pub closed spec fn named_all(&self) -> bool {
        forall|i: int| 0 < i < self.inodes@.len() ==> #[trigger] self.named(i)
    }

    pub closed spec fn wf(&self) -> bool {
        &&& 1 <= self.inodes@.len() <= MAX_INODES
        &&& self.dirents@.len() < MAX_INODES
        &&& self.inodes@[ROOT as int].kind == Kind::Directory
        &&& forall|i: int| 0 <= i < self.inodes@.len() ==> #[trigger] self.inode_ok(i)
        &&& forall|d: int|
            0 <= d < self.dirents@.len() ==> #[trigger] self.dirent_ok(
                d,
            )
        // Names are unique within a directory.
        &&& forall|d1: int, d2: int|
            0 <= d1 < self.dirents@.len() && 0 <= d2 < self.dirents@.len() && d1 != d2
                && self.dirents@[d1].dir == self.dirents@[d2].dir
                ==> #[trigger] self.dirents@[d1].name@ != #[trigger] self.dirents@[d2].name@
    }

    /// Whether looking up `s.1` in directory `s.0` may give `s.2` to
    /// `creds`: the directory grants them search permission, and `.` is the
    /// directory itself, `..` its parent, and any other name an entry of it.
    /// Only a symlink is followed.
    pub open spec fn step_ok(&self, s: Step, creds: Creds) -> bool {
        let n = self.inode(s.0);
        &&& self.is_dir(s.0)
        &&& super::perm::permitted(n.mode, n.uid, n.gid, creds, MAY_EXEC)
        &&& if s.1 == seq![DOT] {
            s.2 == s.0
        } else if s.1 == seq![DOT, DOT] {
            s.2 == n.parent
        } else {
            self.has_entry(s.0, s.1, s.2)
        }
        &&& s.3 ==> self.inode(s.2).kind == Kind::Symlink
    }

    /// Where the step after `s` starts: where `s` ended; or, if `s` followed
    /// a symlink, the root for an absolute target and the symlink's
    /// directory for a relative one.
    pub open spec fn after(&self, s: Step) -> int {
        let target = self.inode(s.2).target@;
        if !s.3 {
            s.2
        } else if target.len() > 0 && target[0] == SLASH {
            ROOT as int
        } else {
            s.0
        }
    }

    /// The components left to look up before step `k` of steps `t`, from
    /// components `path`: each step takes the first; following a symlink
    /// puts its target's components in front of the rest.
    pub open spec fn pending(&self, path: Seq<Seq<u8>>, t: Seq<Step>, k: int) -> Seq<Seq<u8>>
        decreases k,
    {
        if k <= 0 || k > t.len() {
            path
        } else {
            let rest = self.pending(path, t, k - 1).drop_first();
            let s = t[k - 1];
            if s.3 {
                components(self.inode(s.2).target@) + rest
            } else {
                rest
            }
        }
    }

    /// Whether steps `t` resolve components `path` from directory `start`
    /// to inode `end`, for `creds`: the first step starts at `start`, each
    /// other where the one before leads, and `end` is where the last leads;
    /// each step is permitted and looks up the first component pending; and
    /// none is pending after the last.
    pub open spec fn walk(
        &self,
        start: int,
        creds: Creds,
        path: Seq<Seq<u8>>,
        t: Seq<Step>,
        end: int,
    ) -> bool {
        &&& forall|k: int| 0 <= k < t.len() ==> self.step_ok(#[trigger] t[k], creds)
        &&& forall|k: int|
            0 <= k < t.len() ==> #[trigger] self.pending(path, t, k).len() > 0 && t[k].1
                == self.pending(path, t, k)[0]
        &&& self.pending(path, t, t.len() as int).len() == 0
        &&& t.len() == 0 ==> end == start
        &&& t.len() > 0 ==> t[0].0 == start && end == self.after(t.last())
        &&& forall|k: int| 0 < k < t.len() ==> (#[trigger] t[k]).0 == self.after(t[k - 1])
    }

    /// Whether `path`, looked up from directory `cwd` if it is relative,
    /// may name inode `ino` for `creds`: some walk resolves the path's
    /// components to `ino`, which is not a symlink if `follow_last`.
    pub open spec fn resolved(
        &self,
        cwd: int,
        path: Seq<u8>,
        follow_last: bool,
        creds: Creds,
        ino: int,
    ) -> bool {
        &&& 0 <= ino < self.len()
        &&& follow_last ==> self.inode(ino).kind != Kind::Symlink
        &&& exists|t: Seq<Step>| self.walk(start_of(cwd, path), creds, components(path), t, ino)
    }

    /// Adding a step leaves the components pending before the earlier ones
    /// as they were.
    proof fn lemma_pending_push(&self, path: Seq<Seq<u8>>, t: Seq<Step>, s: Step, k: int)
        requires
            0 <= k <= t.len(),
        ensures
            self.pending(path, t.push(s), k) == self.pending(path, t, k),
        decreases k,
    {
        if k > 0 {
            self.lemma_pending_push(path, t, s, k - 1);
            assert(t.push(s)[k - 1] == t[k - 1]);
        }
    }

    /// A regular file's data lies in the initramfs.
    pub proof fn lemma_file_in(&self, len: int, ino: int)
        requires
            self.files_in(len),
            0 <= ino < self.len(),
            self.inode(ino).kind == Kind::Regular,
        ensures
            self.inode(ino).data_at + self.inode(ino).data_len <= len,
    {
        assert(self.inodes@[ino].kind == Kind::Regular);
    }

    /// The entries of directory `dir` among the first `n` directory
    /// entries, in the order they were added: each an inode and a name.
    spec fn children_upto(&self, n: int, dir: int) -> Seq<(int, Seq<u8>)>
        decreases n,
    {
        if n <= 0 || n > self.dirents@.len() {
            Seq::empty()
        } else {
            let rest = self.children_upto(n - 1, dir);
            let e = self.dirents@[n - 1];
            if e.dir == dir {
                rest.push((e.ino as int, e.name@))
            } else {
                rest
            }
        }
    }

    /// The entries of directory `dir`, in the order they were added: each
    /// an inode and a name.
    pub closed spec fn children(&self, dir: int) -> Seq<(int, Seq<u8>)> {
        self.children_upto(self.dirents@.len() as int, dir)
    }

    /// Every entry of a directory names an inode that exists.
    pub proof fn lemma_children(&self, dir: int)
        requires
            self.wf(),
        ensures
            self.children(dir).len() < MAX_INODES,
            forall|k: int|
                0 <= k < self.children(dir).len() ==> 0 < #[trigger] self.children(dir)[k].0
                    < self.len() && self.children(dir)[k].1.len() <= NAME_MAX,
    {
        self.lemma_children_upto(self.dirents@.len() as int, dir);
    }

    proof fn lemma_children_upto(&self, n: int, dir: int)
        requires
            self.wf(),
            0 <= n <= self.dirents@.len(),
        ensures
            self.children_upto(n, dir).len() <= n,
            forall|k: int|
                0 <= k < self.children_upto(n, dir).len() ==> 0 < #[trigger] self.children_upto(
                    n,
                    dir,
                )[k].0 < self.len() && self.children_upto(n, dir)[k].1.len() <= NAME_MAX,
        decreases n,
    {
        if n > 0 {
            self.lemma_children_upto(n - 1, dir);
            assert(self.dirent_ok(n - 1));
        }
    }

    /// [`Fs::children`], computed.
    pub(in crate::core) fn list(&self, dir: usize) -> (r: Vec<(usize, Vec<u8>)>)
        requires
            self.wf(),
        ensures
            r@.len() == self.children(dir as int).len(),
            forall|k: int|
                0 <= k < r@.len() ==> (#[trigger] r@[k]).0 == self.children(dir as int)[k].0
                    && r@[k].1@ == self.children(dir as int)[k].1,
    {
        let mut r: Vec<(usize, Vec<u8>)> = Vec::new();
        let mut d: usize = 0;
        while d < self.dirents.len()
            invariant
                self.wf(),
                d <= self.dirents@.len(),
                r@.len() == self.children_upto(d as int, dir as int).len(),
                forall|k: int|
                    0 <= k < r@.len() ==> (#[trigger] r@[k]).0 == self.children_upto(
                        d as int,
                        dir as int,
                    )[k].0 && r@[k].1@ == self.children_upto(d as int, dir as int)[k].1,
            decreases self.dirents@.len() - d,
        {
            let e = &self.dirents[d];
            if e.dir == dir {
                let name = append(Vec::new(), e.name.as_slice(), 0, e.name.len());
                proof {
                    assert(e.name@.subrange(0, e.name@.len() as int) =~= e.name@);
                }
                r.push((e.ino, name));
            }
            d += 1;
        }
        r
    }

    /// There are at most `MAX_INODES` inodes.
    pub proof fn lemma_len(&self)
        requires
            self.wf(),
        ensures
            self.len() <= MAX_INODES,
    {
    }

    /// A directory's parent is a directory.
    pub proof fn lemma_parent(&self, dir: int)
        requires
            self.wf(),
            self.is_dir(dir),
        ensures
            self.is_dir(self.inode(dir).parent as int),
    {
        assert(self.inode_ok(dir));
    }

    /// Whether `names`, looked up one after another from directory `from`,
    /// each in the directory the one before found, lead to inode `to`.
    pub open spec fn leads(&self, from: int, names: Seq<Seq<u8>>, to: int) -> bool
        decreases names.len(),
    {
        if names.len() == 0 {
            from == to
        } else {
            exists|mid: int|
                self.is_dir(mid) && #[trigger] self.has_entry(mid, names.last(), to) && self.leads(
                    from,
                    names.drop_last(),
                    mid,
                )
        }
    }

    /// A name that leads from `from` to `mid`, followed by names that lead
    /// from `mid` to `to`, lead from `from` to `to`.
    proof fn lemma_leads_prepend(
        &self,
        from: int,
        name: Seq<u8>,
        mid: int,
        names: Seq<Seq<u8>>,
        to: int,
    )
        requires
            self.is_dir(from),
            self.has_entry(from, name, mid),
            self.leads(mid, names, to),
        ensures
            self.leads(from, seq![name] + names, to),
        decreases names.len(),
    {
        let all = seq![name] + names;
        if names.len() == 0 {
            assert(all.drop_last() =~= Seq::<Seq<u8>>::empty());
            assert(all.last() == name);
            assert(self.leads(from, all.drop_last(), from));
        } else {
            let m = choose|m: int|
                self.is_dir(m) && #[trigger] self.has_entry(m, names.last(), to) && self.leads(
                    mid,
                    names.drop_last(),
                    m,
                );
            self.lemma_leads_prepend(from, name, mid, names.drop_last(), m);
            assert(all.drop_last() =~= seq![name] + names.drop_last());
            assert(all.last() == names.last());
        }
    }

    /// The directory entry naming inode `ino`, which is not the root.
    fn entry_of(&self, ino: usize) -> (r: usize)
        requires
            self.wf(),
            self.named_all(),
            0 < ino < self.len(),
        ensures
            r < self.dirents@.len() && self.dirents@[r as int].ino == ino,
    {
        let mut d: usize = 0;
        while d < self.dirents.len()
            invariant
                self.wf(),
                self.named_all(),
                0 < ino < self.len(),
                d <= self.dirents@.len(),
                forall|k: int| 0 <= k < d ==> #[trigger] self.dirents@[k].ino != ino,
            decreases self.dirents@.len() - d,
        {
            if self.dirents[d].ino == ino {
                return d;
            }
            d += 1;
        }
        proof {
            assert(self.named(ino as int));
        }
        0
    }

    /// The path of directory `dir`, as `getcwd` reports it: `/`, then the
    /// names that lead from the root to it, separated by `/`. Its
    /// components are those names.
    pub(in crate::core) fn path_of(&self, dir: usize) -> (r: Vec<u8>)
        requires
            self.wf(),
            self.named_all(),
            self.is_dir(dir as int),
        ensures
            exists|names: Seq<Seq<u8>>|
                {
                    &&& #[trigger] self.leads(ROOT as int, names, dir as int)
                    &&& r@ == cwd_path(names)
                    &&& components(r@) == names
                },
    {
        let mut rev: Vec<usize> = Vec::new();
        let mut cur = dir;
        let ghost mut names: Seq<Seq<u8>> = Seq::empty();
        while cur != ROOT
            invariant
                self.wf(),
                self.named_all(),
                self.is_dir(cur as int),
                self.is_dir(dir as int),
                self.leads(cur as int, names, dir as int),
                rev@.len() == names.len(),
                forall|k: int|
                    0 <= k < rev@.len() ==> #[trigger] rev@[k] < self.dirents@.len()
                        && self.dirents@[rev@[k] as int].name@ == names[names.len() - 1 - k],
                forall|j: int| 0 <= j < names.len() ==> name_ok(#[trigger] names[j]),
            decreases self.inode(cur as int).depth,
        {
            let d = self.entry_of(cur);
            let e = &self.dirents[d];
            proof {
                assert(self.dirent_ok(d as int));
                assert(self.inode_ok(cur as int));
                assert(self.has_entry(e.dir as int, e.name@, cur as int));
                self.lemma_leads_prepend(e.dir as int, e.name@, cur as int, names, dir as int);
                let next = seq![e.name@] + names;
                names = next;
            }
            rev.push(d);
            cur = e.dir;
        }
        let mut out: Vec<u8> = Vec::new();
        let mut k = rev.len();
        while k > 0
            invariant
                self.wf(),
                k <= rev@.len() == names.len(),
                forall|i: int|
                    0 <= i < rev@.len() ==> #[trigger] rev@[i] < self.dirents@.len()
                        && self.dirents@[rev@[i] as int].name@ == names[names.len() - 1 - i],
                out@ == path_bytes(names.take(names.len() - k)),
            decreases k,
        {
            k -= 1;
            let e = &self.dirents[rev[k]];
            let ghost m = names.len() - 1 - k;
            out.push(SLASH);
            out = append(out, e.name.as_slice(), 0, e.name.len());
            proof {
                assert(e.name@.subrange(0, e.name@.len() as int) =~= e.name@);
                assert(names.take(m + 1).drop_last() =~= names.take(m));
                assert(names.take(m + 1).last() == names[m]);
            }
        }
        proof {
            assert(names.take(names.len() as int) =~= names);
            lemma_components_path(names);
        }
        if out.len() == 0 {
            out.push(SLASH);
            proof {
                assert(out@ =~= seq![SLASH]);
                assert(components(out@) == components(out@.drop_first()));
                assert(out@.drop_first() =~= Seq::<u8>::empty());
            }
        }
        out
    }

    /// `..` at the root is the root.
    pub proof fn lemma_root_is_its_own_parent(&self)
        requires
            self.wf(),
        ensures
            self.inode(ROOT as int).parent == ROOT,
            self.is_dir(ROOT as int),
    {
        assert(self.inode_ok(ROOT as int));
    }

    /// A file system with only the root, a directory of mode 0755 owned by
    /// root.
    /// shortcut: the archive's `.` entry does not set the root's mode and
    /// owner; read it when an initramfs needs another.
    pub(in crate::core) fn new() -> (r: Fs)
        ensures
            r.wf(),
            r.named_all(),
            r.files_in(0),
    {
        let root = Inode {
            kind: Kind::Directory,
            mode: S_IFDIR | 0o755,
            uid: 0,
            gid: 0,
            data_at: 0,
            data_len: 0,
            target: Vec::new(),
            rdev_major: 0,
            rdev_minor: 0,
            parent: ROOT,
            depth: 0,
        };
        assert((0o040000u32 | 0o755u32) & 0o170000u32 == 0o040000u32) by (bit_vector);
        let mut inodes = Vec::new();
        inodes.push(root);
        let fs = Fs { inodes, dirents: Vec::new() };
        assert(fs.inode_ok(0));
        fs
    }

    /// Inode `ino`.
    pub(in crate::core) fn get(&self, ino: usize) -> (r: &Inode)
        requires
            self.wf(),
            ino < self.len(),
        ensures
            *r == self.inode(ino as int),
    {
        &self.inodes[ino]
    }

    /// The number of inodes.
    pub(in crate::core) fn count(&self) -> (r: usize)
        requires
            self.wf(),
        ensures
            r == self.len(),
    {
        self.inodes.len()
    }

    /// The inode of the entry named by the `len` bytes of `buf` at `at` in
    /// directory `dir`, if it has one.
    pub(in crate::core) fn lookup(&self, dir: usize, buf: &[u8], at: usize, len: usize) -> (r:
        Option<usize>)
        requires
            self.wf(),
            at + len <= buf@.len(),
        ensures
            match r {
                Some(ino) => 0 < ino < self.len() && self.has_entry(
                    dir as int,
                    sub(buf@, at, len),
                    ino as int,
                ),
                None => forall|ino: int| !self.has_entry(dir as int, sub(buf@, at, len), ino),
            },
    {
        let mut d: usize = 0;
        while d < self.dirents.len()
            invariant
                self.wf(),
                at + len <= buf@.len(),
                d <= self.dirents@.len(),
                forall|k: int|
                    0 <= k < d ==> !(self.dirents@[k].dir == dir
                        && #[trigger] self.dirents@[k].name@ == sub(buf@, at, len)),
            decreases self.dirents@.len() - d,
        {
            let e = &self.dirents[d];
            proof {
                assert(self.dirent_ok(d as int));
            }
            if e.dir == dir && bytes_eq(e.name.as_slice(), buf, at, len) {
                return Some(e.ino);
            }
            d += 1;
        }
        None
    }

    /// Looks up the `len` bytes of `buf` at `at` in directory `from`, for
    /// `creds`.
    fn step(&self, from: usize, buf: &[u8], at: usize, len: usize, creds: Creds) -> (r: Result<
        usize,
        i64,
    >)
        requires
            self.wf(),
            from < self.len(),
            at + len <= buf@.len(),
        ensures
            ({
                let n = self.inode(from as int);
                let may = super::perm::permitted(n.mode, n.uid, n.gid, creds, MAY_EXEC);
                let name = sub(buf@, at, len);
                match r {
                    Ok(to) => to < self.len() && self.step_ok(
                        (from as int, name, to as int, false),
                        creds,
                    ),
                    Err(e) => {
                        ||| e == ENOTDIR && !self.is_dir(from as int)
                        ||| e == EACCES && self.is_dir(from as int) && !may
                        ||| e == ENAMETOOLONG && self.is_dir(from as int) && may && len > NAME_MAX
                        ||| e == ENOENT && self.is_dir(from as int) && may && name != seq![DOT]
                            && name != seq![DOT, DOT] && forall|ino: int|
                            !self.has_entry(from as int, name, ino)
                    },
                }
            }),
    {
        let ghost name = sub(buf@, at, len);
        let n = &self.inodes[from];
        proof {
            assert(self.inode_ok(from as int));
        }
        match n.kind {
            Kind::Directory => {},
            _ => return Err(ENOTDIR),
        }
        if !permission(n.mode, n.uid, n.gid, creds, MAY_EXEC) {
            return Err(EACCES);
        }
        if len == 1 && buf[at] == DOT {
            assert(name =~= seq![DOT]);
            return Ok(from);
        }
        if len == 2 && buf[at] == DOT && buf[at + 1] == DOT {
            assert(name =~= seq![DOT, DOT]);
            return Ok(n.parent);
        }
        proof {
            assert(seq![DOT].len() == 1 && seq![DOT, DOT].len() == 2);
            if len == 1 {
                assert(name[0] != seq![DOT][0]);
            }
            if len == 2 {
                if buf@[at as int] != DOT {
                    assert(name[0] != seq![DOT, DOT][0]);
                } else {
                    assert(name[1] != seq![DOT, DOT][1]);
                }
            }
        }
        if len > NAME_MAX {
            return Err(ENAMETOOLONG);
        }
        match self.lookup(from, buf, at, len) {
            Some(to) => Ok(to),
            None => Err(ENOENT),
        }
    }

    /// The inode `path` names, looked up from directory `cwd` if it is
    /// relative, for `creds`; following a symlink it ends in if
    /// `follow_last`, or if a `/` follows it.
    pub(in crate::core) fn resolve(
        &self,
        cwd: usize,
        path: &[u8],
        follow_last: bool,
        creds: Creds,
    ) -> (r: Result<usize, i64>)
        requires
            self.wf(),
            self.is_dir(cwd as int),
        ensures
            path@.len() >= PATH_MAX ==> r == Err::<usize, i64>(ENAMETOOLONG),
            r matches Ok(ino) ==> self.resolved(cwd as int, path@, follow_last, creds, ino as int),
            r matches Err(e) ==> e == ENOENT || e == EACCES || e == ENOTDIR || e == ENAMETOOLONG
                || e == ELOOP,
    {
        if path.len() >= PATH_MAX {
            return Err(ENAMETOOLONG);
        }
        if path.len() == 0 {
            return Err(ENOENT);
        }
        let ghost start = start_of(cwd as int, path@);
        let ghost names = components(path@);
        let mut cur: usize = if path[0] == SLASH {
            ROOT
        } else {
            cwd
        };
        let mut buf = append(Vec::new(), path, 0, path.len());
        let mut pos: usize = 0;
        let mut left: usize = MAX_SYMLINKS;
        let ghost mut t: Seq<Step> = Seq::empty();
        assert(buf@.skip(0) =~= path@);
        loop
            invariant
                self.wf(),
                self.is_dir(start),
                cur < self.len(),
                left <= MAX_SYMLINKS,
                pos <= buf@.len(),
                buf@.len() <= PATH_MAX * (MAX_SYMLINKS + 1 - left),
                // The steps so far, ending at `cur`, but for the components
                // still in the buffer.
                forall|k: int| 0 <= k < t.len() ==> self.step_ok(#[trigger] t[k], creds),
                forall|k: int|
                    0 <= k < t.len() ==> #[trigger] self.pending(names, t, k).len() > 0 && t[k].1
                        == self.pending(names, t, k)[0],
                self.pending(names, t, t.len() as int) == components(buf@.skip(pos as int)),
                t.len() == 0 ==> cur == start,
                t.len() > 0 ==> t[0].0 == start && cur == self.after(t.last()),
                forall|k: int| 0 < k < t.len() ==> (#[trigger] t[k]).0 == self.after(t[k - 1]),
                self.inode(cur as int).kind == Kind::Symlink ==> !follow_last && pos == buf@.len(),
                path@.len() < PATH_MAX,
                start == start_of(cwd as int, path@),
                names == components(path@),
            decreases left, buf@.len() - pos,
        {
            let first = skip_slashes(buf.as_slice(), pos, buf.len());
            proof {
                lemma_components_skip(buf@, pos as int, first as int);
            }
            if first == buf.len() {
                proof {
                    assert(buf@.skip(first as int) =~= Seq::<u8>::empty());
                    assert(self.walk(start, creds, names, t, cur as int));
                    assert(self.resolved(cwd as int, path@, follow_last, creds, cur as int));
                }
                return Ok(cur);
            }
            let end = component_end(buf.as_slice(), first, buf.len());
            let next = self.step(cur, buf.as_slice(), first, end - first, creds)?;
            let ghost name = sub(buf@, first, (end - first) as usize);
            proof {
                lemma_components_split(buf@, first as int, end as int);
                assert(name == buf@.subrange(first as int, end as int));
            }
            let after = skip_slashes(buf.as_slice(), end, buf.len());
            let is_last = after == buf.len();
            let trailing = is_last && end < buf.len();
            let n = &self.inodes[next];
            let is_link = matches!(n.kind, Kind::Symlink);
            let follow = is_link && (!is_last || follow_last || trailing);
            let ghost s: Step = (cur as int, name, next as int, follow);
            let ghost before = t;
            proof {
                t = t.push(s);
                self.lemma_pending_push(names, before, s, before.len() as int);
                assert(self.step_ok(s, creds));
                assert forall|k: int| 0 <= k < t.len() implies self.step_ok(
                    #[trigger] t[k],
                    creds,
                ) by {
                    if k < before.len() {
                        assert(t[k] == before[k]);
                    }
                }
                assert forall|k: int| 0 <= k < t.len() implies #[trigger] self.pending(
                    names,
                    t,
                    k,
                ).len() > 0 && t[k].1 == self.pending(names, t, k)[0] by {
                    if k < before.len() {
                        self.lemma_pending_push(names, before, s, k);
                    }
                }
                assert forall|k: int| 0 < k < t.len() implies (#[trigger] t[k]).0 == self.after(
                    t[k - 1],
                ) by {
                    if k < before.len() {
                        assert(t[k] == before[k] && t[k - 1] == before[k - 1]);
                    }
                }
            }
            if follow {
                if left == 0 {
                    return Err(ELOOP);
                }
                proof {
                    assert(self.inode_ok(next as int));
                }
                let target = n.target.as_slice();
                let head = append(Vec::new(), target, 0, target.len());
                // The rest of the path is empty or starts with a `/`.
                let joined = append(head, buf.as_slice(), end, buf.len());
                proof {
                    let rest = buf@.subrange(end as int, buf@.len() as int);
                    assert(rest =~= buf@.skip(end as int));
                    assert(target@.subrange(0, target@.len() as int) =~= target@);
                    lemma_components_concat(target@, rest);
                    assert(joined@.skip(0) =~= joined@);
                }
                if target[0] == SLASH {
                    cur = ROOT;
                }
                buf = joined;
                pos = 0;
                left -= 1;
            } else {
                if trailing {
                    match n.kind {
                        Kind::Directory => {},
                        _ => return Err(ENOTDIR),
                    }
                }
                cur = next;
                pos = end;
            }
        }
    }

    /// The regular file `path` names, which `creds` may execute: the file
    /// `execve` would run, looked up as Linux's `do_open_execat` does. A
    /// file that is not regular, or that `creds` may not execute, gives
    /// `EACCES`.
    pub(in crate::core) fn open_exec(&self, cwd: usize, path: &[u8], creds: Creds) -> (r: Result<
        usize,
        i64,
    >)
        requires
            self.wf(),
            self.is_dir(cwd as int),
        ensures
            r matches Ok(ino) ==> {
                let n = self.inode(ino as int);
                &&& self.resolved(cwd as int, path@, true, creds, ino as int)
                &&& n.kind == Kind::Regular
                &&& super::perm::permitted(n.mode, n.uid, n.gid, creds, MAY_EXEC)
            },
            r matches Err(e) ==> e == ENOENT || e == EACCES || e == ENOTDIR || e == ENAMETOOLONG
                || e == ELOOP,
    {
        let ino = self.resolve(cwd, path, true, creds)?;
        let n = &self.inodes[ino];
        if !matches!(n.kind, Kind::Regular) || !permission(n.mode, n.uid, n.gid, creds, MAY_EXEC) {
            return Err(EACCES);
        }
        Ok(ino)
    }

    /// The directory the `to - from` bytes of `buf` at `from` name, from the
    /// root, without following symlinks.
    fn find_dir(&self, buf: &[u8], from: usize, to: usize) -> (r: Option<usize>)
        requires
            self.wf(),
            from <= to <= buf@.len(),
        ensures
            r matches Some(d) ==> self.is_dir(d as int),
    {
        let mut cur = ROOT;
        let mut pos = from;
        loop
            invariant
                self.wf(),
                self.is_dir(cur as int),
                from <= pos <= to,
                to <= buf@.len(),
            decreases to - pos,
        {
            let first = skip_slashes(buf, pos, to);
            if first == to {
                return Some(cur);
            }
            let end = component_end(buf, first, to);
            match self.lookup(cur, buf, first, end - first) {
                Some(ino) => match self.inodes[ino].kind {
                    Kind::Directory => cur = ino,
                    _ => return None,
                },
                None => return None,
            }
            pos = end;
        }
    }

    /// Adds inode `inode` to directory `dir`, under the name `name`.
    fn insert(&mut self, dir: usize, name: Vec<u8>, inode: Inode)
        requires
            old(self).wf(),
            old(self).is_dir(dir as int),
            name_ok(name@),
            forall|ino: int| !old(self).has_entry(dir as int, name@, ino),
            old(self).inodes@.len() < MAX_INODES,
            old(self).dirents@.len() + 1 < MAX_INODES,
            inode.mode & S_IFMT == kind_bits(inode.kind),
            inode.kind == Kind::Directory ==> inode.parent == dir && inode.depth == old(
                self,
            ).inodes@[dir as int].depth + 1,
            inode.kind == Kind::Symlink ==> 1 <= inode.target@.len() < PATH_MAX,
            old(self).named_all(),
        ensures
            final(self).wf(),
            final(self).named_all(),
            final(self).inodes@ == old(self).inodes@.push(inode),
    {
        let ino = self.inodes.len();
        let ghost dirents = self.dirents@;
        self.inodes.push(inode);
        self.dirents.push(Dirent { dir, name, ino });
        proof {
            assert(old(self).inode_ok(dir as int));
            assert forall|i: int| 0 <= i < self.inodes@.len() implies #[trigger] self.inode_ok(
                i,
            ) by {
                if i < ino {
                    assert(old(self).inode_ok(i));
                }
            }
            assert forall|d: int| 0 <= d < self.dirents@.len() implies #[trigger] self.dirent_ok(
                d,
            ) by {
                if d < dirents.len() {
                    assert(old(self).dirent_ok(d));
                }
            }
            assert forall|i: int| 0 < i < self.inodes@.len() implies #[trigger] self.named(i) by {
                if i < ino {
                    assert(old(self).named(i));
                    let d = choose|d: int| 0 <= d < dirents.len() && #[trigger] dirents[d].ino == i;
                    assert(self.dirents@[d].ino == i);
                } else {
                    assert(self.dirents@[dirents.len() as int].ino == i);
                }
            }
            assert forall|d1: int, d2: int|
                0 <= d1 < self.dirents@.len() && 0 <= d2 < self.dirents@.len() && d1 != d2
                    && self.dirents@[d1].dir
                    == self.dirents@[d2].dir implies #[trigger] self.dirents@[d1].name@
                != #[trigger] self.dirents@[d2].name@ by {
                if d1 == dirents.len() {
                    assert(!old(self).has_entry(
                        dir as int,
                        self.dirents@[d1].name@,
                        dirents[d2].ino as int,
                    ));
                } else if d2 == dirents.len() {
                    assert(!old(self).has_entry(
                        dir as int,
                        self.dirents@[d2].name@,
                        dirents[d1].ino as int,
                    ));
                } else {
                    assert(dirents[d1].name@ != dirents[d2].name@);
                }
            }
        }
    }

    /// Adds archive entry `e` to the tree.
    fn add(&mut self, archive: &[u8], e: Entry) -> (r: Result<(), Error>)
        requires
            old(self).wf(),
            old(self).named_all(),
            old(self).files_in(archive@.len() as int),
            cpio::entry_ok(e, archive@.len() as int),
        ensures
            final(self).wf(),
            final(self).named_all(),
            final(self).files_in(archive@.len() as int),
    {
        let _ = archive.len();
        let end = e.name_at + e.name_len;
        // Strip a leading `/` or `./`, as often as they repeat.
        let mut at = e.name_at;
        loop
            invariant
                at <= end <= archive@.len(),
            decreases end - at,
        {
            if at < end && archive[at] == SLASH {
                at += 1;
            } else if end - at >= 2 && archive[at] == DOT && archive[at + 1] == SLASH {
                at += 2;
            } else {
                break;
            }
        }
        // The root.
        if at == end || (end - at == 1 && archive[at] == DOT) {
            return Ok(());
        }
        // The name: the bytes after the last `/`.

        let mut base = end;
        while base > at && archive[base - 1] != SLASH
            invariant
                at <= base <= end <= archive@.len(),
            decreases base,
        {
            base -= 1;
        }
        if !check_name(archive, base, end - base) {
            return Err(Error::BadName);
        }
        let dir = match self.find_dir(archive, at, base) {
            Some(dir) => dir,
            None => return Err(Error::NoParent),
        };
        if self.lookup(dir, archive, base, end - base).is_some() {
            return Err(Error::BadName);
        }
        if self.inodes.len() >= MAX_INODES || self.dirents.len() + 1 >= MAX_INODES {
            return Err(Error::TooLarge);
        }
        let ty = e.mode & S_IFMT;
        let kind = if ty == S_IFDIR {
            Kind::Directory
        } else if ty == S_IFREG {
            Kind::Regular
        } else if ty == S_IFLNK {
            Kind::Symlink
        } else if ty == S_IFCHR {
            Kind::CharDevice
        } else {
            return Err(Error::Unsupported);
        };
        // shortcut: hard links are refused; share the inode when an
        // initramfs needs them.
        if e.nlink > 1 && !matches!(kind, Kind::Directory) {
            return Err(Error::Unsupported);
        }
        let target = match kind {
            Kind::Symlink => {
                if e.data_len == 0 || e.data_len >= PATH_MAX {
                    return Err(Error::BadSymlink);
                }
                append(Vec::new(), archive, e.data_at, e.data_at + e.data_len)
            },
            _ => Vec::new(),
        };
        proof {
            assert(self.inode_ok(dir as int));
        }
        let inode = Inode {
            kind,
            mode: e.mode,
            uid: e.uid,
            gid: e.gid,
            data_at: e.data_at,
            data_len: e.data_len,
            target,
            rdev_major: e.rdev_major,
            rdev_minor: e.rdev_minor,
            parent: dir,
            depth: self.inodes[dir].depth + 1,
        };
        let name = append(Vec::new(), archive, base, end);
        let ghost before = self.inodes@;
        self.insert(dir, name, inode);
        proof {
            assert forall|i: int|
                0 <= i < self.inodes@.len() && (#[trigger] self.inodes@[i]).kind
                    == Kind::Regular implies self.inodes@[i].data_at + self.inodes@[i].data_len
                <= archive@.len() by {
                if i < before.len() {
                    assert(before[i] == self.inodes@[i]);
                }
            }
        }
        Ok(())
    }

    /// The tree the archive holds. Every regular file's data lies in it.
    pub(in crate::core) fn from_archive(archive: &[u8]) -> (r: Result<Fs, Error>)
        ensures
            r matches Ok(fs) ==> fs.wf() && fs.named_all() && fs.files_in(archive@.len() as int),
    {
        let entries = match cpio::parse(archive) {
            Ok(entries) => entries,
            Err(e) => return Err(Error::Archive(e)),
        };
        let mut fs = Fs::new();
        let mut k: usize = 0;
        while k < entries.len()
            invariant
                fs.wf(),
                fs.named_all(),
                fs.files_in(archive@.len() as int),
                forall|i: int|
                    0 <= i < entries@.len() ==> cpio::entry_ok(
                        #[trigger] entries@[i],
                        archive@.len() as int,
                    ),
            decreases entries@.len() - k,
        {
            match fs.add(archive, entries[k]) {
                Ok(()) => {},
                Err(e) => return Err(e),
            }
            k += 1;
        }
        Ok(fs)
    }
}

/// Whether `a` equals the `len` bytes of `b` at `at`.
fn bytes_eq(a: &[u8], b: &[u8], at: usize, len: usize) -> (r: bool)
    requires
        at + len <= b@.len(),
    ensures
        r == (a@ == sub(b@, at, len)),
{
    let _ = b.len();
    if a.len() != len {
        return false;
    }
    let mut i: usize = 0;
    while i < len
        invariant
            i <= len,
            a@.len() == len,
            at + len <= b@.len() <= usize::MAX,
            forall|k: int| 0 <= k < i ==> #[trigger] a@[k] == b@[at + k],
        decreases len - i,
    {
        if a[i] != b[at + i] {
            assert(a@[i as int] != sub(b@, at, len)[i as int]);
            return false;
        }
        i += 1;
    }
    assert(a@ =~= sub(b@, at, len));
    true
}

/// Whether the `len` bytes of `buf` at `at` are a valid name.
fn check_name(buf: &[u8], at: usize, len: usize) -> (r: bool)
    requires
        at + len <= buf@.len(),
    ensures
        r == name_ok(sub(buf@, at, len)),
{
    let _ = buf.len();
    let ghost name = sub(buf@, at, len);
    if len == 0 || len > NAME_MAX {
        return false;
    }
    if len == 1 && buf[at] == DOT {
        assert(name =~= seq![DOT]);
        return false;
    }
    if len == 2 && buf[at] == DOT && buf[at + 1] == DOT {
        assert(name =~= seq![DOT, DOT]);
        return false;
    }
    let mut i: usize = 0;
    while i < len
        invariant
            i <= len,
            at + len <= buf@.len() <= usize::MAX,
            name == sub(buf@, at, len),
            forall|k: int| 0 <= k < i ==> #[trigger] name[k] != SLASH && name[k] != 0,
        decreases len - i,
    {
        let b = buf[at + i];
        if b == SLASH || b == 0 {
            assert(name[i as int] == b);
            return false;
        }
        i += 1;
    }
    proof {
        assert(seq![DOT].len() == 1 && seq![DOT, DOT].len() == 2);
        if len == 1 {
            assert(name[0] != seq![DOT][0]);
        }
        if len == 2 {
            if buf@[at as int] != DOT {
                assert(name[0] != seq![DOT, DOT][0]);
            } else {
                assert(name[1] != seq![DOT, DOT][1]);
            }
        }
    }
    true
}

/// The first position from `pos` that is not a `/`, or `limit`.
fn skip_slashes(buf: &[u8], pos: usize, limit: usize) -> (r: usize)
    requires
        pos <= limit <= buf@.len(),
    ensures
        pos <= r <= limit,
        r < limit ==> buf@[r as int] != SLASH,
        pos < limit && buf@[pos as int] != SLASH ==> r == pos,
        forall|k: int| pos <= k < r ==> buf@[k] == SLASH,
{
    let mut i = pos;
    while i < limit && buf[i] == SLASH
        invariant
            pos <= i <= limit <= buf@.len(),
            pos < limit && buf@[pos as int] != SLASH ==> i == pos,
            forall|k: int| pos <= k < i ==> buf@[k] == SLASH,
        decreases limit - i,
    {
        i += 1;
    }
    i
}

/// The first position from `pos` that is a `/`, or `limit`.
fn component_end(buf: &[u8], pos: usize, limit: usize) -> (r: usize)
    requires
        pos <= limit <= buf@.len(),
    ensures
        pos <= r <= limit,
        r < limit ==> buf@[r as int] == SLASH,
        pos < limit && buf@[pos as int] != SLASH ==> r > pos,
        forall|k: int| pos <= k < r ==> buf@[k] != SLASH,
{
    let mut i = pos;
    while i < limit && buf[i] != SLASH
        invariant
            pos <= i <= limit <= buf@.len(),
            forall|k: int| pos <= k < i ==> buf@[k] != SLASH,
        decreases limit - i,
    {
        i += 1;
    }
    i
}

/// `out`, followed by the bytes of `src` from `from` to `to`.
fn append(out: Vec<u8>, src: &[u8], from: usize, to: usize) -> (r: Vec<u8>)
    requires
        from <= to <= src@.len(),
    ensures
        r@ == out@ + src@.subrange(from as int, to as int),
{
    let ghost head = out@;
    let mut out = out;
    let mut i = from;
    while i < to
        invariant
            from <= i <= to <= src@.len(),
            out@ == head + src@.subrange(from as int, i as int),
        decreases to - i,
    {
        out.push(src[i]);
        i += 1;
        assert(out@ =~= head + src@.subrange(from as int, i as int));
    }
    out
}

} // verus!

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::cpio::tests::archive;
    use alloc::{format, vec};

    const ROOT_USER: Creds = Creds { uid: 0, gid: 0 };
    const ALICE: Creds = Creds {
        uid: 1000,
        gid: 1000,
    };

    fn tree() -> Fs {
        Fs::from_archive(&archive(&[
            ("bin", 0o040755, b""),
            ("bin/busybox", 0o100755, b"\x7fELF"),
            ("bin/sh", 0o120777, b"busybox"),
            ("./etc", 0o040755, b""),
            ("etc/passwd", 0o100644, b"root:x:0:0::/root:/bin/sh\n"),
            ("root", 0o040700, b""),
            ("usr", 0o040755, b""),
            ("usr/lib", 0o040755, b""),
            ("lib", 0o120777, b"/usr/lib"),
            ("loop", 0o120777, b"loop"),
            ("dev", 0o040755, b""),
            ("dev/console", 0o020600, b""),
        ]))
        .unwrap()
    }

    fn resolve(fs: &Fs, path: &str, follow: bool, creds: Creds) -> Result<usize, i64> {
        fs.resolve(ROOT, path.as_bytes(), follow, creds)
    }

    fn at(fs: &Fs, path: &str) -> usize {
        resolve(fs, path, true, ROOT_USER).unwrap()
    }

    #[test]
    fn resolves_absolute_relative_dot_and_dotdot() {
        let fs = tree();
        let passwd = at(&fs, "/etc/passwd");
        assert_eq!(fs.get(passwd).kind, Kind::Regular);
        assert_eq!(fs.get(passwd).data_len, 26);
        assert_eq!(at(&fs, "etc/passwd"), passwd);
        assert_eq!(at(&fs, "//bin/../etc/./passwd"), passwd);
        let etc = at(&fs, "/etc");
        assert_eq!(fs.resolve(etc, b"passwd", true, ROOT_USER), Ok(passwd));
        assert_eq!(fs.resolve(etc, b"/etc/passwd", true, ROOT_USER), Ok(passwd));
        assert_eq!(at(&fs, "/etc//"), etc);
        assert_eq!(at(&fs, "/"), ROOT);
        assert_eq!(at(&fs, "/.."), ROOT);
        assert_eq!(at(&fs, "/../.."), ROOT);
        assert_eq!(fs.get(at(&fs, "/dev/console")).kind, Kind::CharDevice);
    }

    #[test]
    fn follows_symlinks_where_linux_does() {
        let fs = tree();
        let busybox = at(&fs, "/bin/busybox");
        let usr_lib = at(&fs, "/usr/lib");
        // Relative to the link's directory; absolute from the root.
        assert_eq!(at(&fs, "/bin/sh"), busybox);
        assert_eq!(at(&fs, "/lib"), usr_lib);
        assert_eq!(at(&fs, "/lib/.."), at(&fs, "/usr"));
        // Not followed last, unless asked or a `/` follows.
        let sh = resolve(&fs, "/bin/sh", false, ROOT_USER).unwrap();
        assert_eq!(fs.get(sh).kind, Kind::Symlink);
        assert_eq!(fs.get(sh).target, b"busybox");
        assert_eq!(resolve(&fs, "/lib/", false, ROOT_USER), Ok(usr_lib));
        assert_eq!(resolve(&fs, "/bin/sh/", true, ROOT_USER), Err(ENOTDIR));
    }

    #[test]
    fn gives_up_after_40_symlinks() {
        assert_eq!(resolve(&tree(), "/loop", true, ROOT_USER), Err(ELOOP));
        assert!(resolve(&tree(), "/loop", false, ROOT_USER).is_ok());
        // A chain of `n` links, each to the next, the last to a file.
        let chain = |n: usize| {
            let names: Vec<_> = (0..=n).map(|i| format!("l{i}")).collect();
            let mut entries: Vec<(&str, u32, &[u8])> = Vec::new();
            for i in 0..n {
                entries.push((&names[i], 0o120777, names[i + 1].as_bytes()));
            }
            entries.push((&names[n], 0o100644, b""));
            let fs = Fs::from_archive(&archive(&entries)).unwrap();
            fs.resolve(ROOT, b"l0", true, ROOT_USER)
                .map(|ino| fs.get(ino).kind)
        };
        assert_eq!(chain(MAX_SYMLINKS), Ok(Kind::Regular));
        assert_eq!(chain(MAX_SYMLINKS + 1), Err(ELOOP));
    }

    #[test]
    fn reports_errors_as_linux_does() {
        let fs = tree();
        assert_eq!(resolve(&fs, "", true, ROOT_USER), Err(ENOENT));
        assert_eq!(resolve(&fs, "/nope", true, ROOT_USER), Err(ENOENT));
        assert_eq!(resolve(&fs, "/etc/passwd/x", true, ROOT_USER), Err(ENOTDIR));
        assert_eq!(resolve(&fs, "/etc/passwd/", true, ROOT_USER), Err(ENOTDIR));
        // `/root` is mode 0700, owned by root.
        assert_eq!(resolve(&fs, "/root/x", true, ALICE), Err(EACCES));
        assert_eq!(resolve(&fs, "/root/.", true, ALICE), Err(EACCES));
        assert_eq!(resolve(&fs, "/root", true, ALICE), Ok(at(&fs, "/root")));
        assert_eq!(resolve(&fs, "/root/x", true, ROOT_USER), Err(ENOENT));
        let long = format!("/{}", "a".repeat(NAME_MAX + 1));
        assert_eq!(resolve(&fs, &long, true, ROOT_USER), Err(ENAMETOOLONG));
        let deep = "/.".repeat(PATH_MAX / 2);
        assert_eq!(resolve(&fs, &deep, true, ROOT_USER), Err(ENAMETOOLONG));
        assert_eq!(resolve(&fs, &deep[1..], true, ROOT_USER), Ok(ROOT));
    }

    #[test]
    fn finds_executables_as_execve_does() {
        let fs = Fs::from_archive(&archive(&[
            ("bin", 0o040755, b""),
            ("bin/busybox", 0o100755, b"\x7fELF"),
            ("bin/sh", 0o120777, b"busybox"),
            ("bin/data", 0o100644, b""),
            ("bin/mine", 0o100700, b""),
        ]))
        .unwrap();
        let busybox = at(&fs, "/bin/busybox");
        assert_eq!(fs.open_exec(ROOT, b"/bin/sh", ROOT_USER), Ok(busybox));
        assert_eq!(fs.open_exec(ROOT, b"bin/busybox", ALICE), Ok(busybox));
        // Not regular, or no execute bit for root or for the others.
        assert_eq!(fs.open_exec(ROOT, b"/bin", ROOT_USER), Err(EACCES));
        assert_eq!(fs.open_exec(ROOT, b"/bin/data", ROOT_USER), Err(EACCES));
        assert!(fs.open_exec(ROOT, b"/bin/mine", ROOT_USER).is_ok());
        assert_eq!(fs.open_exec(ROOT, b"/bin/mine", ALICE), Err(EACCES));
        assert_eq!(fs.open_exec(ROOT, b"/bin/nope", ROOT_USER), Err(ENOENT));
    }

    #[test]
    fn finds_each_directorys_path() {
        let fs = tree();
        assert_eq!(fs.path_of(ROOT), b"/");
        assert_eq!(fs.path_of(at(&fs, "/etc")), b"/etc");
        assert_eq!(fs.path_of(at(&fs, "/usr/lib")), b"/usr/lib");
        // Through a symlink, the path is the directory's own.
        assert_eq!(fs.path_of(at(&fs, "/lib")), b"/usr/lib");
    }

    #[test]
    fn rejects_bad_archives() {
        let build = |entries: &[(&str, u32, &[u8])]| Fs::from_archive(&archive(entries)).err();
        assert_eq!(build(&[("a/b", 0o100644, b"")]), Some(Error::NoParent));
        assert_eq!(
            build(&[("a", 0o100644, b""), ("a/b", 0o100644, b"")]),
            Some(Error::NoParent)
        );
        assert_eq!(
            build(&[("a", 0o040755, b""), ("./a", 0o040755, b"")]),
            Some(Error::BadName)
        );
        assert_eq!(build(&[("a/..", 0o040755, b"")]), Some(Error::BadName));
        assert_eq!(build(&[("p", 0o010644, b"")]), Some(Error::Unsupported));
        // A file with two names, by its link count, bytes 38 to 45; a
        // directory's count is its subdirectories plus 2.
        let mut linked = archive(&[("f", 0o100644, b"data")]);
        linked[45] = b'2';
        assert_eq!(Fs::from_archive(&linked).err(), Some(Error::Unsupported));
        let mut dir = archive(&[("d", 0o040755, b"")]);
        dir[45] = b'2';
        assert!(Fs::from_archive(&dir).is_ok());
        assert_eq!(build(&[("l", 0o120777, b"")]), Some(Error::BadSymlink));
        let long = vec![b'a'; PATH_MAX];
        assert_eq!(build(&[("l", 0o120777, &long)]), Some(Error::BadSymlink));
        let mut bad = archive(&[]);
        bad[0] = b'1';
        assert_eq!(
            Fs::from_archive(&bad).err(),
            Some(Error::Archive(cpio::Error::BadHeader))
        );
        // `.` and `./` name the root, which exists already.
        assert!(build(&[(".", 0o040755, b""), ("./", 0o040755, b"")]).is_none());
    }
}
