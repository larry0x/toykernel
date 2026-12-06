//! Page tables: the four levels of tables through which the MMU translates
//! virtual addresses to physical ones, with 4 KiB pages and 48-bit virtual
//! addresses.
//!
//! A virtual address's bits 47 to 12 are its virtual page number (VPN). Bits
//! 47 to 39 index the level-0 table, bits 38 to 30 the level-1 table that
//! entry points to, bits 29 to 21 the level-2 table, and bits 20 to 12 the
//! level-3 table, whose entry maps the page to a frame.
//!
//! The core keeps the tables as [`Entry`] values, and encodes them into the
//! hardware's descriptors only when the HAL writes them to memory.

use super::frames::FrameAllocator;
use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

/// The number of entries in a table.
pub const ENTRIES: usize = 512;

/// One more than the largest virtual page number: 48-bit virtual addresses
/// with 4 KiB pages leave 36 bits.
pub const VPN_LIMIT: u64 = 0x10_0000_0000;

/// One more than the largest frame number a descriptor holds: descriptors
/// hold 48-bit physical addresses.
pub const FRAME_LIMIT: u64 = 0x10_0000_0000;

/// What a page may be used for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Flags {
    /// Writable, as well as readable.
    pub writable: bool,
    /// Executable: by user code if `user`, by the kernel otherwise. The kernel
    /// never executes user pages.
    pub executable: bool,
    /// Accessible to user code (EL0), as well as to the kernel.
    pub user: bool,
    /// Device memory, for memory-mapped I/O registers, instead of normal,
    /// cacheable memory.
    pub device: bool,
}

/// A page's translation: the frame it maps to, and its flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mapping {
    pub frame: u64,
    pub flags: Flags,
}

// ---------------------------------------------------------------------------
// Descriptors: the hardware's encoding of an entry.
// ---------------------------------------------------------------------------
/// Bits 1 and 0 of a valid table descriptor, and of a valid page descriptor.
pub const VALID: u64 = 0b11;

/// AttrIndx = 1: the MAIR attribute for normal memory. 0 is device memory.
pub const ATTR_NORMAL: u64 = 1 << 2;

/// AP[1]: accessible at EL0.
pub const AP_USER: u64 = 1 << 6;

/// AP[2]: read-only.
pub const AP_READ_ONLY: u64 = 1 << 7;

/// SH = 0b11: inner shareable.
pub const SH_INNER: u64 = 0b11 << 8;

/// AF: the access flag; without it, the first access faults.
pub const AF: u64 = 1 << 10;

/// nG: not global; user pages are tagged with an address space.
pub const NOT_GLOBAL: u64 = 1 << 11;

/// PXN and UXN: not executable at EL1, and at EL0.
pub const PXN: u64 = 1 << 53;

pub const UXN: u64 = 1 << 54;

/// Bits 47 to 12: the physical address of a frame or of a table.
pub const ADDRESS_MASK: u64 = 0x0000_ffff_ffff_f000;

/// The mapping a page descriptor encodes.
pub open spec fn decode_page(d: u64) -> Mapping {
    let user = d & AP_USER != 0;
    Mapping {
        frame: (d & ADDRESS_MASK) >> 12u64,
        flags: Flags {
            writable: d & AP_READ_ONLY == 0,
            executable: if user {
                d & UXN == 0
            } else {
                d & PXN == 0
            },
            user,
            device: d & ATTR_NORMAL == 0,
        },
    }
}

/// The frame of the table a table descriptor points to.
pub open spec fn decode_table(d: u64) -> u64 {
    (d & ADDRESS_MASK) >> 12u64
}

/// The bits a page descriptor is made of, and what each decodes to.
proof fn lemma_page_bits(frame: u64, attr: u64, ro: u64, user: u64, pxn: u64, uxn: u64, d: u64)
    requires
        frame < FRAME_LIMIT,
        attr == 0 || attr == ATTR_NORMAL,
        ro == 0 || ro == AP_READ_ONLY,
        user == 0 || user == AP_USER | NOT_GLOBAL,
        pxn == 0 || pxn == PXN,
        uxn == 0 || uxn == UXN,
        d == (frame << 12u64) | VALID | SH_INNER | AF | attr | ro | user | pxn | uxn,
    ensures
        d & VALID == VALID,
        (d & ADDRESS_MASK) >> 12u64 == frame,
        (d & ATTR_NORMAL == 0) == (attr == 0),
        (d & AP_READ_ONLY == 0) == (ro == 0),
        (d & AP_USER != 0) == (user != 0),
        (d & PXN == 0) == (pxn == 0),
        (d & UXN == 0) == (uxn == 0),
{
    assert(d & VALID == VALID) by (bit_vector)
        requires
            d == (frame << 12u64) | VALID | SH_INNER | AF | attr | ro | user | pxn | uxn,
    ;
    assert((d & ADDRESS_MASK) >> 12u64 == frame) by (bit_vector)
        requires
            frame < FRAME_LIMIT,
            attr == 0 || attr == ATTR_NORMAL,
            ro == 0 || ro == AP_READ_ONLY,
            user == 0 || user == AP_USER | NOT_GLOBAL,
            pxn == 0 || pxn == PXN,
            uxn == 0 || uxn == UXN,
            d == (frame << 12u64) | VALID | SH_INNER | AF | attr | ro | user | pxn | uxn,
    ;
    assert((d & ATTR_NORMAL == 0) == (attr == 0) && (d & AP_READ_ONLY == 0) == (ro == 0) && (d
        & AP_USER != 0) == (user != 0) && (d & PXN == 0) == (pxn == 0) && (d & UXN == 0) == (uxn
        == 0)) by (bit_vector)
        requires
            frame < FRAME_LIMIT,
            attr == 0 || attr == ATTR_NORMAL,
            ro == 0 || ro == AP_READ_ONLY,
            user == 0 || user == AP_USER | NOT_GLOBAL,
            pxn == 0 || pxn == PXN,
            uxn == 0 || uxn == UXN,
            d == (frame << 12u64) | VALID | SH_INNER | AF | attr | ro | user | pxn | uxn,
    ;
}

/// The page descriptor for `m`. Decoding it gives back `m`.
pub(in crate::core) fn encode_page(m: Mapping) -> (d: u64)
    requires
        m.frame < FRAME_LIMIT,
    ensures
        d & VALID == VALID,
        decode_page(d) == m,
{
    let attr: u64 = if m.flags.device {
        0
    } else {
        ATTR_NORMAL
    };
    let ro: u64 = if m.flags.writable {
        0
    } else {
        AP_READ_ONLY
    };
    let user: u64 = if m.flags.user {
        AP_USER | NOT_GLOBAL
    } else {
        0
    };
    let pxn: u64 = if m.flags.executable && !m.flags.user {
        0
    } else {
        PXN
    };
    let uxn: u64 = if m.flags.executable && m.flags.user {
        0
    } else {
        UXN
    };
    let d = (m.frame << 12u64) | VALID | SH_INNER | AF | attr | ro | user | pxn | uxn;
    proof {
        lemma_page_bits(m.frame, attr, ro, user, pxn, uxn, d);
        assert(AP_USER | NOT_GLOBAL != 0 && PXN != 0 && UXN != 0 && ATTR_NORMAL != 0 && AP_READ_ONLY
            != 0) by (bit_vector);
        let decoded = decode_page(d);
        assert(decoded.flags.writable == m.flags.writable);
        assert(decoded.flags.user == m.flags.user);
        assert(decoded.flags.device == m.flags.device);
        assert(decoded.flags.executable == m.flags.executable);
        assert(decoded.flags == m.flags);
    }
    d
}

/// The table descriptor pointing to the table in frame `frame`. Decoding it
/// gives back `frame`.
pub(in crate::core) fn encode_table(frame: u64) -> (d: u64)
    requires
        frame < FRAME_LIMIT,
    ensures
        d & VALID == VALID,
        decode_table(d) == frame,
{
    let d = (frame << 12u64) | VALID;
    assert(d & VALID == VALID && (d & ADDRESS_MASK) >> 12u64 == frame) by (bit_vector)
        requires
            frame < FRAME_LIMIT,
            d == (frame << 12u64) | VALID,
    ;
    d
}

// ---------------------------------------------------------------------------
// Indices: which entry of which table translates a virtual page.
// ---------------------------------------------------------------------------
/// The index, in the table at `level`, of the entry on the way to `vpn`'s
/// page.
pub open spec fn index(vpn: u64, level: int) -> u64 {
    if level == 0 {
        (vpn >> 27u64) & 511u64
    } else if level == 1 {
        (vpn >> 18u64) & 511u64
    } else if level == 2 {
        (vpn >> 9u64) & 511u64
    } else {
        vpn & 511u64
    }
}

/// The bits of `vpn` that the indices above `level` use: they name the table
/// at `level` on the way to `vpn`'s page.
pub open spec fn prefix(vpn: u64, level: int) -> u64 {
    if level == 0 {
        0
    } else if level == 1 {
        vpn >> 27u64
    } else if level == 2 {
        vpn >> 18u64
    } else {
        vpn >> 9u64
    }
}

fn index_of(vpn: u64, level: usize) -> (r: usize)
    requires
        level <= 3,
    ensures
        r as u64 == index(vpn, level as int),
        r < ENTRIES,
{
    proof {
        lemma_index_bound(vpn, level as int);
    }
    let shift: u64 = 27 - 9 * level as u64;
    let r = ((vpn >> shift) & 511) as usize;
    assert(r as u64 == index(vpn, level as int)) by {
        if level == 0 {
            assert(shift == 27);
        } else if level == 1 {
            assert(shift == 18);
        } else if level == 2 {
            assert(shift == 9);
        } else {
            assert(shift == 0);
            assert(vpn >> 0u64 == vpn) by (bit_vector);
        }
    }
    r
}

proof fn lemma_index_bound(vpn: u64, level: int)
    ensures
        index(vpn, level) < 512,
{
    assert((vpn >> 27u64) & 511u64 < 512 && (vpn >> 18u64) & 511u64 < 512 && (vpn >> 9u64) & 511u64
        < 512 && vpn & 511u64 < 512) by (bit_vector);
}

/// Each table's prefix extends its parent's by the parent's index.
proof fn lemma_prefix_step(vpn: u64, level: int)
    requires
        0 <= level < 3,
        vpn < VPN_LIMIT,
    ensures
        prefix(vpn, level + 1) == (prefix(vpn, level) << 9u64) | index(vpn, level),
{
    assert(vpn >> 27u64 == (0u64 << 9u64) | ((vpn >> 27u64) & 511u64)) by (bit_vector)
        requires
            vpn < VPN_LIMIT,
    ;
    assert(vpn >> 18u64 == ((vpn >> 27u64) << 9u64) | ((vpn >> 18u64) & 511u64)) by (bit_vector);
    assert(vpn >> 9u64 == ((vpn >> 18u64) << 9u64) | ((vpn >> 9u64) & 511u64)) by (bit_vector);
}

/// Two pages with the same level-3 table and index are the same page.
proof fn lemma_same_page(v: u64, w: u64)
    requires
        prefix(v, 3) == prefix(w, 3),
        index(v, 3) == index(w, 3),
    ensures
        v == w,
{
    assert(v == w) by (bit_vector)
        requires
            v >> 9u64 == w >> 9u64,
            v & 511u64 == w & 511u64,
    ;
}

/// Entry `k` of table `t` lies inside the entries of `n` tables.
proof fn lemma_slot(t: int, k: int, n: int)
    requires
        0 <= t < n,
        0 <= k < 512,
    ensures
        0 <= t * 512 + k < n * 512,
{
    assert(0 <= t * 512 + k < n * 512) by (nonlinear_arith)
        requires
            0 <= t < n,
            0 <= k < 512,
    ;
}

/// No two entries share a position.
proof fn lemma_slot_unique(u: int, i: int, t: int, k: int)
    requires
        0 <= i < 512,
        0 <= k < 512,
        u * 512 + i == t * 512 + k,
    ensures
        u == t && i == k,
{
    assert(u == t) by (nonlinear_arith)
        requires
            0 <= i < 512,
            0 <= k < 512,
            u * 512 + i == t * 512 + k,
    ;
}

// ---------------------------------------------------------------------------
// The tables.
// ---------------------------------------------------------------------------
/// An entry of a table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Entry {
    /// Translates nothing.
    Empty,
    /// Points to the table with this number, one level down.
    Table(usize),
    /// Maps a page; only in level-3 tables.
    Page(Mapping),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MapError {
    /// No frame was left for a new table.
    OutOfFrames,
    /// The tables number [`MAX_TABLES`] already.
    TooManyTables,
    /// The page is mapped already.
    AlreadyMapped,
    /// The kernel's layout has regions that overlap, or that lie past what
    /// the tables translate, or frames that do.
    BadLayout,
}

/// The most tables a tree may have: 4 GiB of tables, far more than RAM can
/// hold. The bound keeps the entries' positions within a `usize`.
pub const MAX_TABLES: usize = 0x10_0000;

/// A tree of page tables. Tables are numbered from 0, the level-0 table; each
/// lives in its own frame, and all their entries sit in one vector, table
/// `t`'s at positions `512 * t` to `512 * t + 511`.
pub struct PageTables {
    entries: Vec<Entry>,
    /// Each table's level, from 0 to 3.
    levels: Vec<usize>,
    /// Each table's prefix: the bits of the virtual page numbers it
    /// translates that the levels above it use. See [`prefix`].
    prefixes: Vec<u64>,
    /// Each table's frame.
    frames: Vec<u64>,
}

/// What [`PageTables::link`] changes: `b` is `a` with an empty table `n`
/// added, as entry `k` of table `t`, which was empty.
spec fn linked(a: PageTables, b: PageTables, t: int, k: int, n: int) -> bool {
    &&& n == a.len()
    &&& n as usize as int == n
    &&& b.len() == a.len() + 1
    &&& 0 <= t < a.len()
    &&& 0 <= k < 512
    &&& a.levels@[t] < 3
    &&& a.entry(t, k) == Entry::Empty
    &&& b.entry(t, k) == Entry::Table(n as usize)
    &&& forall|u: int, i: int|
        0 <= u < a.len() && 0 <= i < 512 && !(u == t && i == k) ==> #[trigger] b.entry(u, i)
            == a.entry(u, i)
    &&& forall|i: int| 0 <= i < 512 ==> #[trigger] b.entry(n, i) == Entry::Empty
}

/// After [`PageTables::link`], every walk that reached a table still does,
/// and a walk reaches no other table but the new one.
proof fn lemma_link_reach(
    a: PageTables,
    b: PageTables,
    t: int,
    k: int,
    n: int,
    vpn: u64,
    level: int,
)
    requires
        a.wf(),
        linked(a, b, t, k, n),
        vpn < VPN_LIMIT,
        0 <= level <= 3,
    ensures
        a.reach(vpn, level) matches Some(u) ==> b.reach(vpn, level) == Some(u),
        b.reach(vpn, level) matches Some(u) ==> u == n || a.reach(vpn, level) == Some(u),
    decreases level,
{
    if level > 0 {
        lemma_link_reach(a, b, t, k, n, vpn, level - 1);
        a.lemma_reach(vpn, level - 1);
        lemma_index_bound(vpn, level - 1);
        let i = index(vpn, level - 1) as int;
        match b.reach(vpn, level - 1) {
            Some(u) => {
                if u == n {
                    assert(b.entry(n, i) == Entry::Empty);
                } else if !(u == t && i == k) {
                    assert(b.entry(u, i) == a.entry(u, i));
                }
            },
            None => {},
        }
    }
}

/// [`PageTables::link`] changes no translation.
proof fn lemma_link_translate(a: PageTables, b: PageTables, t: int, k: int, n: int, vpn: u64)
    requires
        a.wf(),
        linked(a, b, t, k, n),
        vpn < VPN_LIMIT,
    ensures
        b.translate(vpn) == a.translate(vpn),
{
    lemma_link_reach(a, b, t, k, n, vpn, 3);
    a.lemma_reach(vpn, 3);
    lemma_index_bound(vpn, 3);
    let i = index(vpn, 3) as int;
    if let Some(u) = b.reach(vpn, 3) {
        if u != n {
            // u is a level-3 table, and t is not.
            assert(b.entry(u, i) == a.entry(u, i));
        } else {
            assert(b.entry(n, i) == Entry::Empty);
        }
    }
}

/// What [`PageTables::set_page`] changes: `b` is `a` with entry `k` of the
/// level-3 table `t`, which was empty, mapping `m`.
spec fn page_set(a: PageTables, b: PageTables, t: int, k: int, m: Mapping) -> bool {
    &&& b.len() == a.len()
    &&& b.levels@ == a.levels@
    &&& b.prefixes@ == a.prefixes@
    &&& 0 <= t < a.len()
    &&& 0 <= k < 512
    &&& a.levels@[t] == 3
    &&& (a.entry(t, k) is Empty || a.entry(t, k) is Page)
    &&& b.entry(t, k) == Entry::Page(m)
    &&& forall|u: int, i: int|
        0 <= u < a.len() && 0 <= i < 512 && !(u == t && i == k) ==> #[trigger] b.entry(u, i)
            == a.entry(u, i)
}

/// After [`PageTables::set_page`], every walk reaches the same tables: walks
/// use only the entries of levels 0 to 2.
proof fn lemma_set_reach(
    a: PageTables,
    b: PageTables,
    t: int,
    k: int,
    m: Mapping,
    vpn: u64,
    level: int,
)
    requires
        a.wf(),
        page_set(a, b, t, k, m),
        vpn < VPN_LIMIT,
        0 <= level <= 3,
    ensures
        b.reach(vpn, level) == a.reach(vpn, level),
    decreases level,
{
    if level > 0 {
        lemma_set_reach(a, b, t, k, m, vpn, level - 1);
        a.lemma_reach(vpn, level - 1);
        lemma_index_bound(vpn, level - 1);
        if let Some(u) = a.reach(vpn, level - 1) {
            // u is a table of level 0 to 2, and t one of level 3.
            assert(b.entry(u, index(vpn, level - 1) as int) == a.entry(
                u,
                index(vpn, level - 1) as int,
            ));
        }
    }
}

/// [`PageTables::set_page`] maps `vpn`, the page whose entry it sets, to `m`,
/// and changes no other page's translation.
proof fn lemma_set_translate(
    a: PageTables,
    b: PageTables,
    t: int,
    k: int,
    m: Mapping,
    vpn: u64,
    v: u64,
)
    requires
        a.wf(),
        page_set(a, b, t, k, m),
        vpn < VPN_LIMIT,
        v < VPN_LIMIT,
        a.reach(vpn, 3) == Some(t),
        index(vpn, 3) == k,
    ensures
        b.translate(v) == if v == vpn {
            Some(m)
        } else {
            a.translate(v)
        },
{
    lemma_set_reach(a, b, t, k, m, v, 3);
    a.lemma_reach(v, 3);
    a.lemma_reach(vpn, 3);
    lemma_index_bound(v, 3);
    let i = index(v, 3) as int;
    if let Some(u) = a.reach(v, 3) {
        if u == t && i == k {
            lemma_same_page(v, vpn);
        } else {
            assert(b.entry(u, i) == a.entry(u, i));
        }
    }
}

/// What [`PageTables::unmap`] changes: `b` is `a` with entry `k` of the
/// level-3 table `t`, which mapped a page, empty.
spec fn page_cleared(a: PageTables, b: PageTables, t: int, k: int) -> bool {
    &&& b.len() == a.len()
    &&& b.levels@ == a.levels@
    &&& b.prefixes@ == a.prefixes@
    &&& 0 <= t < a.len()
    &&& 0 <= k < 512
    &&& a.levels@[t] == 3
    &&& a.entry(t, k) is Page
    &&& b.entry(t, k) == Entry::Empty
    &&& forall|u: int, i: int|
        0 <= u < a.len() && 0 <= i < 512 && !(u == t && i == k) ==> #[trigger] b.entry(u, i)
            == a.entry(u, i)
}

/// After [`PageTables::unmap`], every walk reaches the same tables, and only
/// the page whose entry was cleared changes: it translates to nothing.
proof fn lemma_clear_translate(a: PageTables, b: PageTables, t: int, k: int, vpn: u64, v: u64)
    requires
        a.wf(),
        page_cleared(a, b, t, k),
        vpn < VPN_LIMIT,
        v < VPN_LIMIT,
        a.reach(vpn, 3) == Some(t),
        index(vpn, 3) == k,
    ensures
        b.translate(v) == if v == vpn {
            None
        } else {
            a.translate(v)
        },
{
    lemma_clear_reach(a, b, t, k, v, 3);
    a.lemma_reach(v, 3);
    a.lemma_reach(vpn, 3);
    lemma_index_bound(v, 3);
    let i = index(v, 3) as int;
    if let Some(u) = a.reach(v, 3) {
        if u == t && i == k {
            lemma_same_page(v, vpn);
        } else {
            assert(b.entry(u, i) == a.entry(u, i));
        }
    }
}

proof fn lemma_clear_reach(a: PageTables, b: PageTables, t: int, k: int, vpn: u64, level: int)
    requires
        a.wf(),
        page_cleared(a, b, t, k),
        vpn < VPN_LIMIT,
        0 <= level <= 3,
    ensures
        b.reach(vpn, level) == a.reach(vpn, level),
    decreases level,
{
    if level > 0 {
        lemma_clear_reach(a, b, t, k, vpn, level - 1);
        a.lemma_reach(vpn, level - 1);
        lemma_index_bound(vpn, level - 1);
        if let Some(u) = a.reach(vpn, level - 1) {
            assert(b.entry(u, index(vpn, level - 1) as int) == a.entry(
                u,
                index(vpn, level - 1) as int,
            ));
        }
    }
}

/// Whether the tables map some page to frame `f`.
pub open spec fn maps_frame(tables: PageTables, f: u64) -> bool {
    exists|v: u64|
        v < VPN_LIMIT && #[trigger] tables.translate(v) is Some && tables.translate(
            v,
        ).unwrap().frame == f
}

/// Whether the tables map one of the pages `done` to frame `f`.
pub open spec fn freed_by(tables: PageTables, done: Set<u64>, f: u64) -> bool {
    exists|v: u64|
        done.contains(v) && #[trigger] tables.translate(v) is Some && tables.translate(
            v,
        ).unwrap().frame == f
}

/// Whether virtual page `v` is among `pages`.
pub open spec fn listed(pages: Seq<(u64, Mapping)>, v: u64) -> bool {
    exists|j: int| 0 <= j < pages.len() && #[trigger] pages[j].0 == v
}

impl PageTables {
    /// The number of tables.
    pub closed spec fn len(&self) -> int {
        self.frames@.len() as int
    }

    /// Entry `k` of table `t`.
    pub closed spec fn entry(&self, t: int, k: int) -> Entry {
        self.entries@[t * 512 + k]
    }

    /// The frame of table `t`.
    pub closed spec fn frame(&self, t: int) -> u64 {
        self.frames@[t]
    }

    /// Whether frame `f` holds one of the tables.
    pub closed spec fn holds_frame(&self, f: u64) -> bool {
        self.frames@.contains(f)
    }

    /// What entry `k` of table `t` may hold: a page only at level 3, and a
    /// pointer only to a table one level down whose prefix extends this
    /// table's by `k`.
    spec fn entry_ok(&self, t: int, k: int) -> bool {
        match self.entry(t, k) {
            Entry::Empty => true,
            Entry::Table(j) => {
                &&& 0 < j < self.len()
                &&& self.levels@[t] < 3
                &&& self.levels@[j as int] == self.levels@[t] + 1
                &&& self.prefixes@[j as int] == (self.prefixes@[t] << 9u64) | (k as u64)
            },
            Entry::Page(m) => self.levels@[t] == 3 && m.frame < FRAME_LIMIT,
        }
    }

    pub closed spec fn wf(&self) -> bool {
        &&& 1 <= self.len() <= MAX_TABLES + 3
        &&& self.levels@.len() == self.len()
        &&& self.prefixes@.len() == self.len()
        &&& self.entries@.len() == self.len() * 512
        &&& self.levels@[0] == 0
        &&& self.prefixes@[0] == 0
        &&& forall|t: int| 0 <= t < self.len() ==> #[trigger] self.levels@[t] <= 3
        &&& forall|t: int| 0 <= t < self.len() ==> #[trigger] self.frames@[t] < FRAME_LIMIT
        &&& self.frames@.no_duplicates()
        &&& forall|t: int, k: int|
            0 <= t < self.len() && 0 <= k < 512 ==> #[trigger] self.entry_ok(t, k)
    }

    /// The table at `level` on the way to `vpn`'s page, if the levels above
    /// point to one.
    spec fn reach(&self, vpn: u64, level: int) -> Option<int>
        decreases level,
    {
        if level <= 0 {
            Some(0)
        } else {
            match self.reach(vpn, level - 1) {
                Some(u) => match self.entry(u, index(vpn, level - 1) as int) {
                    Entry::Table(j) => Some(j as int),
                    _ => None,
                },
                None => None,
            }
        }
    }

    /// What the tables map virtual page `vpn` to: what the MMU's walk finds.
    pub closed spec fn translate(&self, vpn: u64) -> Option<Mapping> {
        match self.reach(vpn, 3) {
            Some(u) => match self.entry(u, index(vpn, 3) as int) {
                Entry::Page(m) => Some(m),
                _ => None,
            },
            None => None,
        }
    }

    /// The table a walk reaches at `level` is a table of that level, whose
    /// prefix is the page's.
    proof fn lemma_reach(&self, vpn: u64, level: int)
        requires
            self.wf(),
            0 <= level <= 3,
            vpn < VPN_LIMIT,
        ensures
            self.reach(vpn, level) matches Some(u) ==> {
                &&& 0 <= u < self.len()
                &&& self.levels@[u] == level
                &&& self.prefixes@[u] == prefix(vpn, level)
            },
        decreases level,
    {
        if level > 0 {
            self.lemma_reach(vpn, level - 1);
            if let Some(u) = self.reach(vpn, level - 1) {
                let k = index(vpn, level - 1) as int;
                lemma_index_bound(vpn, level - 1);
                assert(self.entry_ok(u, k));
                lemma_prefix_step(vpn, level - 1);
            }
        }
    }

    /// A walk that stops at one level stops at every level below it.
    proof fn lemma_reach_stops(&self, vpn: u64, level: int, below: int)
        requires
            self.reach(vpn, level) is None,
            level <= below,
        ensures
            self.reach(vpn, below) is None,
        decreases below - level,
    {
        if below > level {
            self.lemma_reach_stops(vpn, level, below - 1);
        }
    }

    /// Tables with one level-0 table, in `frame`, which maps nothing.
    pub(in crate::core) fn new(frame: u64) -> (r: Self)
        requires
            frame < FRAME_LIMIT,
        ensures
            r.wf(),
            r.len() == 1,
            r.frame(0) == frame,
            forall|f: u64| r.holds_frame(f) <==> f == frame,
            forall|vpn: u64| r.translate(vpn) == None::<Mapping>,
    {
        let mut entries: Vec<Entry> = Vec::new();
        while entries.len() < ENTRIES
            invariant
                entries@.len() <= 512,
                forall|i: int| 0 <= i < entries@.len() ==> entries@[i] == Entry::Empty,
            decreases 512 - entries@.len(),
        {
            entries.push(Entry::Empty);
        }
        let mut levels = Vec::new();
        levels.push(0);
        let mut prefixes = Vec::new();
        prefixes.push(0);
        let mut frames = Vec::new();
        frames.push(frame);
        let r = PageTables { entries, levels, prefixes, frames };
        assert(r.frames@ =~= seq![frame]);
        assert forall|f: u64| r.holds_frame(f) <==> f == frame by {
            if f == frame {
                assert(r.frames@[0] == frame);
            }
        }
        assert forall|t: int, k: int|
            0 <= t < r.len() && 0 <= k < 512 implies #[trigger] r.entry_ok(t, k) by {
            assert(t == 0);
            assert(r.entry(t, k) == Entry::Empty);
        }
        assert forall|vpn: u64| r.translate(vpn) == None::<Mapping> by {
            reveal_with_fuel(PageTables::reach, 4);
            lemma_index_bound(vpn, 0);
            assert(r.entry(0, index(vpn, 0) as int) == Entry::Empty);
        }
        r
    }

    /// The number of tables.
    pub fn table_count(&self) -> (r: usize)
        requires
            self.wf(),
        ensures
            r == self.len(),
    {
        self.frames.len()
    }

    /// The frame of the level-0 table, which TTBR0 or TTBR1 points to.
    pub fn root(&self) -> (r: u64)
        requires
            self.wf(),
        ensures
            r == self.frame(0),
    {
        self.frames[0]
    }

    /// The frame of table `t`, if there is one.
    pub fn frame_of(&self, t: usize) -> (r: Option<u64>)
        requires
            self.wf(),
        ensures
            r == if t < self.len() {
                Some(self.frame(t as int))
            } else {
                None
            },
    {
        if t < self.frames.len() {
            Some(self.frames[t])
        } else {
            None
        }
    }

    /// The frame of table `t`.
    pub(in crate::core) fn table_frame(&self, t: usize) -> (r: u64)
        requires
            self.wf(),
            t < self.len(),
        ensures
            r == self.frame(t as int),
    {
        self.frames[t]
    }

    /// Gives page `vpn`, if it is mapped, the flags `flags`, keeping its
    /// frame; returns whether it was mapped.
    pub(in crate::core) fn protect(&mut self, vpn: u64, flags: Flags) -> (r: bool)
        requires
            old(self).wf(),
            vpn < VPN_LIMIT,
        ensures
            final(self).wf(),
            forall|f: u64| final(self).holds_frame(f) == old(self).holds_frame(f),
            r == old(self).translate(vpn) is Some,
            final(self).translate(vpn) == match old(self).translate(vpn) {
                Some(m) => Some(Mapping { frame: m.frame, flags }),
                None => None,
            },
            forall|v: u64|
                v < VPN_LIMIT && v != vpn ==> #[trigger] final(self).translate(v) == old(
                    self,
                ).translate(v),
    {
        let mut t: usize = 0;
        let mut level: usize = 0;
        while level < 3
            invariant
                self.wf(),
                self == old(self),
                vpn < VPN_LIMIT,
                level <= 3,
                self.reach(vpn, level as int) == Some(t as int),
            decreases 3 - level,
        {
            let k = index_of(vpn, level);
            proof {
                self.lemma_reach(vpn, level as int);
                lemma_slot(t as int, k as int, self.len());
            }
            let _ = self.entries.len();
            match self.entries[t * ENTRIES + k] {
                Entry::Table(j) => t = j,
                _ => {
                    proof {
                        self.lemma_reach_stops(vpn, level as int + 1, 3);
                    }
                    return false;
                },
            }
            level += 1;
        }
        let k = index_of(vpn, 3);
        proof {
            self.lemma_reach(vpn, 3);
            lemma_slot(t as int, k as int, self.len());
        }
        let _ = self.entries.len();
        let m = match self.entries[t * ENTRIES + k] {
            Entry::Page(m) => m,
            _ => return false,
        };
        let ghost a = *self;
        let new = Mapping { frame: m.frame, flags };
        self.entries.set(t * ENTRIES + k, Entry::Page(new));
        proof {
            let b = *self;
            assert forall|u: int, j: int|
                0 <= u < a.len() && 0 <= j < 512 && !(u == t && j == k) implies #[trigger] b.entry(
                u,
                j,
            ) == a.entry(u, j) by {
                lemma_slot(u, j, a.len());
                if u * 512 + j == t * 512 + k {
                    lemma_slot_unique(u, j, t as int, k as int);
                }
            }
            assert(a.entry_ok(t as int, k as int));
            assert forall|u: int, j: int|
                0 <= u < b.len() && 0 <= j < 512 implies #[trigger] b.entry_ok(u, j) by {
                if !(u == t && j == k) {
                    assert(a.entry_ok(u, j));
                }
            }
            lemma_set_translate(a, b, t as int, k as int, new, vpn, vpn);
            assert forall|v: u64| v < VPN_LIMIT && v != vpn implies #[trigger] b.translate(v)
                == a.translate(v) by {
                lemma_set_translate(a, b, t as int, k as int, new, vpn, v);
            }
        }
        true
    }

    /// Unmaps virtual page `vpn`, and returns what it mapped to, if
    /// anything. Afterwards `vpn` translates to nothing, and no other page's
    /// translation changes.
    pub(in crate::core) fn unmap(&mut self, vpn: u64) -> (r: Option<Mapping>)
        requires
            old(self).wf(),
            vpn < VPN_LIMIT,
        ensures
            final(self).wf(),
            forall|f: u64| final(self).holds_frame(f) == old(self).holds_frame(f),
            r == old(self).translate(vpn),
            final(self).translate(vpn) is None,
            forall|v: u64|
                v < VPN_LIMIT && v != vpn ==> #[trigger] final(self).translate(v) == old(
                    self,
                ).translate(v),
    {
        let mut t: usize = 0;
        let mut level: usize = 0;
        while level < 3
            invariant
                self.wf(),
                self == old(self),
                vpn < VPN_LIMIT,
                level <= 3,
                self.reach(vpn, level as int) == Some(t as int),
            decreases 3 - level,
        {
            let k = index_of(vpn, level);
            proof {
                self.lemma_reach(vpn, level as int);
                lemma_slot(t as int, k as int, self.len());
            }
            let _ = self.entries.len();
            match self.entries[t * ENTRIES + k] {
                Entry::Table(j) => t = j,
                _ => {
                    proof {
                        self.lemma_reach_stops(vpn, level as int + 1, 3);
                    }
                    return None;
                },
            }
            level += 1;
        }
        let k = index_of(vpn, 3);
        proof {
            self.lemma_reach(vpn, 3);
            lemma_slot(t as int, k as int, self.len());
        }
        let _ = self.entries.len();
        let m = match self.entries[t * ENTRIES + k] {
            Entry::Page(m) => m,
            _ => return None,
        };
        let ghost a = *self;
        self.entries.set(t * ENTRIES + k, Entry::Empty);
        proof {
            let b = *self;
            assert forall|u: int, j: int|
                0 <= u < a.len() && 0 <= j < 512 && !(u == t && j == k) implies #[trigger] b.entry(
                u,
                j,
            ) == a.entry(u, j) by {
                lemma_slot(u, j, a.len());
                if u * 512 + j == t * 512 + k {
                    lemma_slot_unique(u, j, t as int, k as int);
                }
            }
            assert forall|u: int, j: int|
                0 <= u < b.len() && 0 <= j < 512 implies #[trigger] b.entry_ok(u, j) by {
                if !(u == t && j == k) {
                    assert(a.entry_ok(u, j));
                }
            }
            lemma_clear_translate(a, b, t as int, k as int, vpn, vpn);
            assert forall|v: u64| v < VPN_LIMIT && v != vpn implies #[trigger] b.translate(v)
                == a.translate(v) by {
                lemma_clear_translate(a, b, t as int, k as int, vpn, v);
            }
        }
        Some(m)
    }

    /// Frees every table's frame, giving `frames` back what the tables took.
    pub(in crate::core) fn release(&self, frames: &mut FrameAllocator)
        requires
            self.wf(),
            old(frames).wf(),
        ensures
            final(frames).wf(),
            final(frames).frames() == old(frames).frames(),
            forall|f: u64| #[trigger]
                final(frames).allocated().contains(f) <==> old(frames).allocated().contains(f)
                    && !self.holds_frame(f),
    {
        let mut t: usize = 0;
        while t < self.frames.len()
            invariant
                self.wf(),
                frames.wf(),
                frames.frames() == old(frames).frames(),
                t <= self.frames@.len(),
                forall|f: u64| #[trigger]
                    frames.allocated().contains(f) <==> old(frames).allocated().contains(f)
                        && !self.frames@.subrange(0, t as int).contains(f),
            decreases self.frames@.len() - t,
        {
            let ghost before = frames.allocated();
            proof {
                assert forall|f: u64| #[trigger]
                    self.frames@.subrange(0, t as int + 1).contains(f) <==> self.frames@.subrange(
                        0,
                        t as int,
                    ).contains(f) || f == self.frames@[t as int] by {
                    if self.frames@.subrange(0, t as int + 1).contains(f) {
                        let i = choose|i: int|
                            0 <= i < t + 1 && #[trigger] self.frames@.subrange(0, t as int + 1)[i]
                                == f;
                        if i < t {
                            assert(self.frames@.subrange(0, t as int)[i] == f);
                        }
                    }
                    if self.frames@.subrange(0, t as int).contains(f) {
                        let i = choose|i: int|
                            0 <= i < t && #[trigger] self.frames@.subrange(0, t as int)[i] == f;
                        assert(self.frames@.subrange(0, t as int + 1)[i] == f);
                    }
                    if f == self.frames@[t as int] {
                        assert(self.frames@.subrange(0, t as int + 1)[t as int] == f);
                    }
                }
            }
            // A frame the allocator does not count allocated stays as it is.
            let _ = frames.free(self.frames[t]);
            t += 1;
        }
        proof {
            assert(self.frames@.subrange(0, self.frames@.len() as int) =~= self.frames@);
        }
    }

    /// What virtual page `vpn` translates to: [`PageTables::translate`], computed.
    pub(in crate::core) fn lookup(&self, vpn: u64) -> (r: Option<Mapping>)
        requires
            self.wf(),
            vpn < VPN_LIMIT,
        ensures
            r == self.translate(vpn),
    {
        let mut t: usize = 0;
        let mut level: usize = 0;
        while level < 3
            invariant
                self.wf(),
                vpn < VPN_LIMIT,
                level <= 3,
                self.reach(vpn, level as int) == Some(t as int),
            decreases 3 - level,
        {
            let k = index_of(vpn, level);
            proof {
                self.lemma_reach(vpn, level as int);
                lemma_slot(t as int, k as int, self.len());
            }
            let _ = self.entries.len();
            match self.entries[t * ENTRIES + k] {
                Entry::Table(j) => t = j,
                _ => {
                    proof {
                        self.lemma_reach_stops(vpn, level as int + 1, 3);
                    }
                    return None;
                },
            }
            level += 1;
        }
        let k = index_of(vpn, 3);
        proof {
            self.lemma_reach(vpn, 3);
            lemma_slot(t as int, k as int, self.len());
        }
        let _ = self.entries.len();
        match self.entries[t * ENTRIES + k] {
            Entry::Page(m) => Some(m),
            _ => None,
        }
    }

    /// Frees the frame of every page the tables map, and no other frame.
    pub(in crate::core) fn free_pages(&self, frames: &mut FrameAllocator)
        requires
            self.wf(),
            old(frames).wf(),
        ensures
            final(frames).wf(),
            final(frames).frames() == old(frames).frames(),
            forall|f: u64| #[trigger]
                final(frames).allocated().contains(f) <==> old(frames).allocated().contains(f)
                    && !maps_frame(*self, f),
    {
        let ghost fa = *frames;
        // The pages whose frames are freed so far.
        let ghost mut done: Set<u64> = Set::empty();
        let mut t: usize = 0;
        while t < self.frames.len()
            invariant
                self.wf(),
                t <= self.len(),
                frames.wf(),
                frames.frames() == fa.frames(),
                fa == *old(frames),
                forall|v: u64| #[trigger]
                    done.contains(v) ==> v < VPN_LIMIT && self.translate(v) is Some,
                forall|v: u64|
                    v < VPN_LIMIT && #[trigger] self.translate(v) is Some && self.reach(
                        v,
                        3,
                    ).unwrap() < t ==> done.contains(v),
                forall|f: u64| #[trigger]
                    frames.allocated().contains(f) <==> fa.allocated().contains(f) && !freed_by(
                        *self,
                        done,
                        f,
                    ),
            decreases self.len() - t,
        {
            if self.levels[t] == 3 && self.prefixes[t] < 0x800_0000 {
                let mut k: usize = 0;
                while k < ENTRIES
                    invariant
                        self.wf(),
                        t < self.len(),
                        self.levels@[t as int] == 3,
                        self.prefixes@[t as int] < 0x800_0000,
                        k <= ENTRIES,
                        frames.wf(),
                        frames.frames() == fa.frames(),
                        fa == *old(frames),
                        forall|v: u64| #[trigger]
                            done.contains(v) ==> v < VPN_LIMIT && self.translate(v) is Some,
                        forall|v: u64|
                            v < VPN_LIMIT && #[trigger] self.translate(v) is Some && (self.reach(
                                v,
                                3,
                            ).unwrap() < t || self.reach(v, 3).unwrap() == t && index(v, 3) < k)
                                ==> done.contains(v),
                        forall|f: u64| #[trigger]
                            frames.allocated().contains(f) <==> fa.allocated().contains(f)
                                && !freed_by(*self, done, f),
                    decreases ENTRIES - k,
                {
                    proof {
                        lemma_slot(t as int, k as int, self.len());
                    }
                    let _ = self.entries.len();
                    let prefix = self.prefixes[t];
                    let vpn = (prefix << 9u64) | k as u64;
                    proof {
                        assert(vpn < VPN_LIMIT) by (bit_vector)
                            requires
                                prefix < 0x800_0000,
                                k < 512,
                                vpn == (prefix << 9u64) | k as u64,
                        ;
                    }
                    if let Entry::Page(_) = self.entries[t * ENTRIES + k] {
                        if let Some(m) = self.lookup(vpn) {
                            let ghost before = done;
                            let ghost held = frames.allocated();
                            let _ = frames.free(m.frame);
                            proof {
                                done = done.insert(vpn);
                                assert forall|f: u64| #[trigger]
                                    frames.allocated().contains(f) <==> fa.allocated().contains(f)
                                        && !freed_by(*self, done, f) by {
                                    if freed_by(*self, done, f) && !freed_by(*self, before, f) {
                                        let v = choose|v: u64|
                                            done.contains(v) && #[trigger] self.translate(v) is Some
                                                && self.translate(v).unwrap().frame == f;
                                        assert(v == vpn);
                                    }
                                    if freed_by(*self, before, f) {
                                        let v = choose|v: u64|
                                            before.contains(v) && #[trigger] self.translate(
                                                v,
                                            ) is Some && self.translate(v).unwrap().frame == f;
                                        assert(done.contains(v));
                                    }
                                    if f == m.frame {
                                        assert(self.translate(vpn) == Some(m));
                                        assert(done.contains(vpn));
                                    }
                                }
                            }
                        }
                    }
                    proof {
                        // The page this entry translates is `vpn`.
                        assert forall|v: u64|
                            v < VPN_LIMIT && #[trigger] self.translate(v) is Some && self.reach(
                                v,
                                3,
                            ).unwrap() == t && index(v, 3) == k implies done.contains(v) by {
                            self.lemma_reach(v, 3);
                            assert(v == (prefix << 9u64) | (v & 511u64)) by (bit_vector)
                                requires
                                    prefix == v >> 9u64,
                            ;
                            assert(self.entry(t as int, k as int) is Page);
                        }
                    }
                    k += 1;
                }
            }
            proof {
                // A walk only reaches a level-3 table whose prefix fits.
                assert forall|v: u64|
                    v < VPN_LIMIT && #[trigger] self.translate(v) is Some && self.reach(
                        v,
                        3,
                    ).unwrap() == t implies done.contains(v) by {
                    self.lemma_reach(v, 3);
                    lemma_index_bound(v, 3);
                    assert(v >> 9u64 < 0x800_0000) by (bit_vector)
                        requires
                            v < 0x10_0000_0000u64,
                    ;
                }
            }
            t += 1;
        }
        proof {
            assert forall|f: u64| freed_by(*self, done, f) == #[trigger] maps_frame(*self, f) by {
                if maps_frame(*self, f) {
                    let v = choose|v: u64|
                        v < VPN_LIMIT && #[trigger] self.translate(v) is Some && self.translate(
                            v,
                        ).unwrap().frame == f;
                    self.lemma_reach(v, 3);
                    assert(done.contains(v));
                }
            }
        }
    }

    /// Every page the tables map, with its mapping; a page may be listed
    /// more than once.
    pub(in crate::core) fn pages(&self) -> (r: Vec<(u64, Mapping)>)
        requires
            self.wf(),
        ensures
            forall|j: int|
                0 <= j < r@.len() ==> #[trigger] r@[j].0 < VPN_LIMIT && self.translate(r@[j].0)
                    == Some(r@[j].1),
            forall|v: u64| v < VPN_LIMIT && #[trigger] self.translate(v) is Some ==> listed(r@, v),
    {
        let mut r: Vec<(u64, Mapping)> = Vec::new();
        let mut t: usize = 0;
        while t < self.frames.len()
            invariant
                self.wf(),
                t <= self.len(),
                forall|j: int|
                    0 <= j < r@.len() ==> #[trigger] r@[j].0 < VPN_LIMIT && self.translate(r@[j].0)
                        == Some(r@[j].1),
                forall|v: u64|
                    v < VPN_LIMIT && #[trigger] self.translate(v) is Some && self.reach(
                        v,
                        3,
                    ).unwrap() < t ==> listed(r@, v),
            decreases self.len() - t,
        {
            if self.levels[t] == 3 && self.prefixes[t] < 0x800_0000 {
                let mut k: usize = 0;
                while k < ENTRIES
                    invariant
                        self.wf(),
                        t < self.len(),
                        self.levels@[t as int] == 3,
                        self.prefixes@[t as int] < 0x800_0000,
                        k <= ENTRIES,
                        forall|j: int|
                            0 <= j < r@.len() ==> #[trigger] r@[j].0 < VPN_LIMIT && self.translate(
                                r@[j].0,
                            ) == Some(r@[j].1),
                        forall|v: u64|
                            v < VPN_LIMIT && #[trigger] self.translate(v) is Some && (self.reach(
                                v,
                                3,
                            ).unwrap() < t || self.reach(v, 3).unwrap() == t && index(v, 3) < k)
                                ==> listed(r@, v),
                    decreases ENTRIES - k,
                {
                    proof {
                        lemma_slot(t as int, k as int, self.len());
                    }
                    let _ = self.entries.len();
                    let ghost before = r@;
                    let prefix = self.prefixes[t];
                    let vpn = (prefix << 9u64) | k as u64;
                    proof {
                        assert(vpn < VPN_LIMIT) by (bit_vector)
                            requires
                                prefix < 0x800_0000,
                                k < 512,
                                vpn == (prefix << 9u64) | k as u64,
                        ;
                    }
                    if let Entry::Page(_) = self.entries[t * ENTRIES + k] {
                        if let Some(m) = self.lookup(vpn) {
                            r.push((vpn, m));
                        }
                    }
                    proof {
                        assert forall|v: u64| #[trigger] listed(before, v) implies listed(
                            r@,
                            v,
                        ) by {
                            let j = choose|j: int|
                                0 <= j < before.len() && #[trigger] before[j].0 == v;
                            assert(r@[j] == before[j]);
                        }
                        // The page this entry translates is `vpn`.
                        assert forall|v: u64|
                            v < VPN_LIMIT && #[trigger] self.translate(v) is Some && self.reach(
                                v,
                                3,
                            ).unwrap() == t && index(v, 3) == k implies listed(r@, v) by {
                            self.lemma_reach(v, 3);
                            assert(v == (prefix << 9u64) | (v & 511u64)) by (bit_vector)
                                requires
                                    prefix == v >> 9u64,
                            ;
                            assert(self.entry(t as int, k as int) is Page);
                            assert(r@[r@.len() - 1].0 == v);
                        }
                    }
                    k += 1;
                }
            }
            proof {
                // A walk only reaches a level-3 table whose prefix fits.
                assert forall|v: u64|
                    v < VPN_LIMIT && #[trigger] self.translate(v) is Some && self.reach(
                        v,
                        3,
                    ).unwrap() == t implies listed(r@, v) by {
                    self.lemma_reach(v, 3);
                    lemma_index_bound(v, 3);
                    assert(v >> 9u64 < 0x800_0000) by (bit_vector)
                        requires
                            v < 0x10_0000_0000u64,
                    ;
                }
            }
            t += 1;
        }
        proof {
            assert forall|v: u64|
                v < VPN_LIMIT && #[trigger] self.translate(v) is Some implies listed(r@, v) by {
                self.lemma_reach(v, 3);
            }
        }
        r
    }

    /// The hardware descriptor for entry `k` of table `t`: what the HAL
    /// writes at offset `8 * k` of table `t`'s frame.
    /// The hardware descriptor for entry `k` of table `t`, if there is one.
    pub fn descriptor_of(&self, t: usize, k: usize) -> (d: Option<u64>)
        requires
            self.wf(),
        ensures
            d is Some <==> t < self.len() && k < ENTRIES,
    {
        if t < self.frames.len() && k < ENTRIES {
            Some(self.descriptor(t, k))
        } else {
            None
        }
    }

    pub(in crate::core) fn descriptor(&self, t: usize, k: usize) -> (d: u64)
        requires
            self.wf(),
            t < self.len(),
            k < ENTRIES,
        ensures
            match self.entry(t as int, k as int) {
                Entry::Empty => d == 0,
                Entry::Table(j) => d & VALID == VALID && decode_table(d) == self.frame(j as int),
                Entry::Page(m) => d & VALID == VALID && decode_page(d) == m,
            },
    {
        assert(self.entry_ok(t as int, k as int));
        proof {
            lemma_slot(t as int, k as int, self.len());
        }
        // The vector's length is a usize, which bounds the position.
        let _ = self.entries.len();
        match self.entries[t * ENTRIES + k] {
            Entry::Empty => 0,
            Entry::Table(j) => encode_table(self.frames[j]),
            Entry::Page(m) => encode_page(m),
        }
    }

    /// Adds a table, in `frame`, as entry `k` of table `t`, which is empty,
    /// and returns its number. The new table is empty, so no translation
    /// changes.
    fn link(&mut self, t: usize, k: usize, frame: u64) -> (n: usize)
        requires
            old(self).wf(),
            t < old(self).len(),
            k < ENTRIES,
            old(self).levels@[t as int] < 3,
            old(self).entry(t as int, k as int) == Entry::Empty,
            frame < FRAME_LIMIT,
            !old(self).holds_frame(frame),
            old(self).len() <= MAX_TABLES + 2,
        ensures
            final(self).wf(),
            linked(*old(self), *final(self), t as int, k as int, n as int),
            final(self).frame(n as int) == frame,
            forall|f: u64| final(self).holds_frame(f) <==> old(self).holds_frame(f) || f == frame,
    {
        let ghost a = *self;
        let n = self.frames.len();
        proof {
            lemma_slot(t as int, k as int, a.len());
        }
        let mut i: usize = 0;
        while i < ENTRIES
            invariant
                self.entries@ == a.entries@ + Seq::new(i as nat, |_j: int| Entry::Empty),
                self.levels@ == a.levels@,
                self.prefixes@ == a.prefixes@,
                self.frames@ == a.frames@,
                i <= 512,
            decreases 512 - i,
        {
            self.entries.push(Entry::Empty);
            i += 1;
            assert(self.entries@ =~= a.entries@ + Seq::new(i as nat, |_j: int| Entry::Empty));
        }
        let level = self.levels[t] + 1;
        let prefix = (self.prefixes[t] << 9u64) | k as u64;
        self.levels.push(level);
        self.prefixes.push(prefix);
        self.frames.push(frame);
        let _ = self.entries.len();
        self.entries.set(t * ENTRIES + k, Entry::Table(n));
        proof {
            let b = *self;
            assert(b.frames@ =~= a.frames@.push(frame));
            assert forall|f: u64| b.holds_frame(f) <==> a.holds_frame(f) || f == frame by {
                if a.holds_frame(f) {
                    let i = choose|i: int| 0 <= i < a.frames@.len() && a.frames@[i] == f;
                    assert(b.frames@[i] == f);
                }
                if f == frame {
                    assert(b.frames@[a.frames@.len() as int] == frame);
                }
            }
            assert forall|u: int, j: int|
                0 <= u < a.len() && 0 <= j < 512 && !(u == t && j == k) implies #[trigger] b.entry(
                u,
                j,
            ) == a.entry(u, j) by {
                lemma_slot(u, j, a.len());
                if u * 512 + j == t * 512 + k {
                    lemma_slot_unique(u, j, t as int, k as int);
                }
            }
            assert forall|j: int| 0 <= j < 512 implies #[trigger] b.entry(n as int, j)
                == Entry::Empty by {
                lemma_slot(n as int, j, b.len());
            }
            assert forall|u: int, j: int|
                0 <= u < b.len() && 0 <= j < 512 implies #[trigger] b.entry_ok(u, j) by {
                if u < a.len() && !(u == t && j == k) {
                    assert(a.entry_ok(u, j));
                }
            }
        }
        n
    }

    /// Maps the page whose entry is entry `k` of the level-3 table `t`, which
    /// is empty, to `m`.
    fn set_page(&mut self, t: usize, k: usize, m: Mapping)
        requires
            old(self).wf(),
            t < old(self).len(),
            k < ENTRIES,
            old(self).levels@[t as int] == 3,
            old(self).entry(t as int, k as int) == Entry::Empty,
            m.frame < FRAME_LIMIT,
        ensures
            final(self).wf(),
            page_set(*old(self), *final(self), t as int, k as int, m),
            final(self).frames@ == old(self).frames@,
    {
        let ghost a = *self;
        proof {
            lemma_slot(t as int, k as int, a.len());
        }
        let _ = self.entries.len();
        self.entries.set(t * ENTRIES + k, Entry::Page(m));
        proof {
            let b = *self;
            assert forall|u: int, j: int|
                0 <= u < a.len() && 0 <= j < 512 && !(u == t && j == k) implies #[trigger] b.entry(
                u,
                j,
            ) == a.entry(u, j) by {
                lemma_slot(u, j, a.len());
                if u * 512 + j == t * 512 + k {
                    lemma_slot_unique(u, j, t as int, k as int);
                }
            }
            assert forall|u: int, j: int|
                0 <= u < b.len() && 0 <= j < 512 implies #[trigger] b.entry_ok(u, j) by {
                if !(u == t && j == k) {
                    assert(a.entry_ok(u, j));
                }
            }
        }
    }

    /// Maps virtual page `vpn` to `m`, taking frames for new tables from
    /// `frames`. On success, `vpn` translates to `m`, and no other page's
    /// translation changes. On failure, no translation changes.
    pub(in crate::core) fn map(&mut self, frames: &mut FrameAllocator, vpn: u64, m: Mapping) -> (r:
        Result<(), MapError>)
        requires
            old(self).wf(),
            old(frames).wf(),
            vpn < VPN_LIMIT,
            m.frame < FRAME_LIMIT,
            forall|f: u64| old(frames).frames().contains(f) ==> f < FRAME_LIMIT,
            forall|f: u64| #[trigger]
                old(self).holds_frame(f) ==> old(frames).allocated().contains(f),
        ensures
            final(self).wf(),
            final(frames).wf(),
            final(frames).frames() == old(frames).frames(),
            // Every table frame is allocated, the old tables keep theirs, and
            // the frames map takes are exactly its new tables' frames.
            forall|f: u64| #[trigger]
                final(self).holds_frame(f) ==> final(frames).allocated().contains(f),
            forall|f: u64| old(self).holds_frame(f) ==> final(self).holds_frame(f),
            forall|f: u64| #[trigger]
                final(self).holds_frame(f) && !old(self).holds_frame(f) ==> !old(
                    frames,
                ).allocated().contains(f),
            forall|f: u64| #[trigger]
                final(frames).allocated().contains(f) <==> old(frames).allocated().contains(f) || (
                final(self).holds_frame(f) && !old(self).holds_frame(f)),
            match r {
                Ok(()) => {
                    &&& old(self).translate(vpn) is None
                    &&& final(self).translate(vpn) == Some(m)
                    &&& forall|v: u64|
                        v < VPN_LIMIT && v != vpn ==> #[trigger] final(self).translate(v) == old(
                            self,
                        ).translate(v)
                },
                Err(_) => forall|v: u64|
                    v < VPN_LIMIT ==> #[trigger] final(self).translate(v) == old(self).translate(v),
            },
    {
        if self.frames.len() > MAX_TABLES {
            return Err(MapError::TooManyTables);
        }
        let ghost a = *self;
        let mut t: usize = 0;
        let mut level: usize = 0;
        while level < 3
            invariant
                self.wf(),
                frames.wf(),
                frames.frames() == old(frames).frames(),
                forall|f: u64| frames.frames().contains(f) ==> f < FRAME_LIMIT,
                a == *old(self),
                a.wf(),
                a.len() <= MAX_TABLES,
                forall|f: u64| #[trigger] self.holds_frame(f) ==> frames.allocated().contains(f),
                forall|f: u64| #[trigger] a.holds_frame(f) ==> self.holds_frame(f),
                forall|f: u64| #[trigger]
                    self.holds_frame(f) && !a.holds_frame(f) ==> !old(frames).allocated().contains(
                        f,
                    ),
                forall|f: u64| #[trigger]
                    frames.allocated().contains(f) <==> old(frames).allocated().contains(f) || (
                    self.holds_frame(f) && !a.holds_frame(f)),
                vpn < VPN_LIMIT,
                m.frame < FRAME_LIMIT,
                level <= 3,
                self.len() <= a.len() + level,
                self.reach(vpn, level as int) == Some(t as int),
                forall|v: u64| v < VPN_LIMIT ==> #[trigger] self.translate(v) == a.translate(v),
            decreases 3 - level,
        {
            let k = index_of(vpn, level);
            proof {
                self.lemma_reach(vpn, level as int);
                lemma_slot(t as int, k as int, self.len());
                assert(self.entry_ok(t as int, k as int));
            }
            let _ = self.entries.len();
            match self.entries[t * ENTRIES + k] {
                Entry::Table(j) => {
                    t = j;
                },
                Entry::Empty => {
                    let frame = match frames.alloc() {
                        Some(frame) => frame,
                        None => return Err(MapError::OutOfFrames),
                    };
                    let ghost before = *self;
                    let n = self.link(t, k, frame);
                    proof {
                        assert forall|v: u64| v < VPN_LIMIT implies #[trigger] self.translate(v)
                            == a.translate(v) by {
                            lemma_link_translate(before, *self, t as int, k as int, n as int, v);
                        }
                        lemma_link_reach(
                            before,
                            *self,
                            t as int,
                            k as int,
                            n as int,
                            vpn,
                            level as int,
                        );
                    }
                    t = n;
                },
                Entry::Page(_) => {
                    // Unreachable: pages are only in level-3 tables.
                    return Err(MapError::AlreadyMapped);
                },
            }
            level += 1;
        }
        let k = index_of(vpn, 3);
        proof {
            self.lemma_reach(vpn, 3);
            lemma_slot(t as int, k as int, self.len());
        }
        let _ = self.entries.len();
        match self.entries[t * ENTRIES + k] {
            Entry::Empty => {
                let ghost before = *self;
                // The page was unmapped: its level-3 entry is empty, and the
                // links added on the way changed no translation.
                assert(self.translate(vpn) is None);
                self.set_page(t, k, m);
                proof {
                    assert forall|f: u64| #[trigger]
                        self.holds_frame(f) == before.holds_frame(f) by {}
                    lemma_set_translate(before, *self, t as int, k as int, m, vpn, vpn);
                    assert forall|v: u64|
                        v < VPN_LIMIT && v != vpn implies #[trigger] self.translate(v)
                        == a.translate(v) by {
                        lemma_set_translate(before, *self, t as int, k as int, m, vpn, v);
                    }
                }
                Ok(())
            },
            _ => Err(MapError::AlreadyMapped),
        }
    }
}

// ---------------------------------------------------------------------------
// The kernel's tables.
// ---------------------------------------------------------------------------
/// What the kernel's page tables map, in frame numbers. The kernel reaches
/// every physical address `pa` at `KERNEL_OFFSET + pa`, whose bits 47 to 12
/// are `pa`'s: so each frame's virtual page number, in the tables TTBR1
/// points to, is the frame's own number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelLayout {
    /// The RAM: frames `ram_start` to `ram_end - 1`.
    pub ram_start: u64,
    pub ram_end: u64,
    /// The kernel's code, from `text_start` to `text_end - 1`, then its
    /// read-only data, to `rodata_end - 1`. All other RAM is writable data.
    pub text_start: u64,
    pub text_end: u64,
    pub rodata_end: u64,
    /// The frame of the UART's registers, and of the real-time clock's.
    pub uart: u64,
    pub rtc: u64,
    /// The frames of the interrupt controller's registers: `gic_start` to
    /// `gic_end - 1`.
    pub gic_start: u64,
    pub gic_end: u64,
}

/// The kernel's code: read-only and executable by the kernel.
pub const KERNEL_TEXT: Flags = Flags {
    writable: false,
    executable: true,
    user: false,
    device: false,
};

/// The kernel's read-only data.
pub const KERNEL_RODATA: Flags = Flags {
    writable: false,
    executable: false,
    user: false,
    device: false,
};

/// All other RAM: writable, never executable.
pub const KERNEL_DATA: Flags = Flags {
    writable: true,
    executable: false,
    user: false,
    device: false,
};

/// Device registers.
pub const KERNEL_DEVICE: Flags = Flags {
    writable: true,
    executable: false,
    user: false,
    device: true,
};

/// The flags the kernel's tables give frame `f` of the RAM.
pub open spec fn kernel_flags(layout: KernelLayout, f: u64) -> Flags {
    if layout.text_start <= f < layout.text_end {
        KERNEL_TEXT
    } else if layout.text_end <= f < layout.rodata_end {
        KERNEL_RODATA
    } else {
        KERNEL_DATA
    }
}

fn kernel_flags_of(layout: &KernelLayout, f: u64) -> (r: Flags)
    ensures
        r == kernel_flags(*layout, f),
{
    if layout.text_start <= f && f < layout.text_end {
        KERNEL_TEXT
    } else if layout.text_end <= f && f < layout.rodata_end {
        KERNEL_RODATA
    } else {
        KERNEL_DATA
    }
}

/// The kernel's page tables, as [`build_kernel_tables`] makes them, after
/// checking `layout` and the frames: `BadLayout` if a region overlaps
/// another, or lies past what the tables translate, or a frame does, which
/// changes nothing.
pub fn kernel_tables(frames: &mut FrameAllocator, layout: KernelLayout) -> (r: Result<
    PageTables,
    MapError,
>)
    requires
        old(frames).wf(),
    ensures
        final(frames).wf(),
        final(frames).frames() == old(frames).frames(),
        r is Err ==> forall|f: u64| #[trigger]
            final(frames).allocated().contains(f) <==> old(frames).allocated().contains(f),
        r matches Ok(tables) ==> tables.wf(),
{
    let ok = frames.below(FRAME_LIMIT) && layout.ram_start <= layout.ram_end && layout.ram_end
        <= VPN_LIMIT && layout.uart < VPN_LIMIT && !(layout.ram_start <= layout.uart && layout.uart
        < layout.ram_end) && layout.gic_start <= layout.gic_end && layout.gic_end <= VPN_LIMIT && (
    layout.gic_end <= layout.ram_start || layout.ram_end <= layout.gic_start) && !(layout.gic_start
        <= layout.uart && layout.uart < layout.gic_end) && layout.rtc < VPN_LIMIT && !(
    layout.ram_start <= layout.rtc && layout.rtc < layout.ram_end) && !(layout.gic_start
        <= layout.rtc && layout.rtc < layout.gic_end) && layout.rtc != layout.uart;
    if !ok {
        return Err(MapError::BadLayout);
    }
    build_kernel_tables(frames, layout)
}

/// The kernel's page tables, with frames from `frames`: every frame of the
/// RAM mapped to itself with [`kernel_flags`], and the frames of the UART,
/// the real-time clock, and the interrupt controller mapped to themselves
/// as device memory. On
/// failure, the frames the tables took are freed.
fn build_kernel_tables(frames: &mut FrameAllocator, layout: KernelLayout) -> (r: Result<
    PageTables,
    MapError,
>)
    requires
        old(frames).wf(),
        forall|f: u64| old(frames).frames().contains(f) ==> f < FRAME_LIMIT,
        layout.ram_start <= layout.ram_end <= VPN_LIMIT,
        layout.uart < VPN_LIMIT,
        !(layout.ram_start <= layout.uart < layout.ram_end),
        layout.gic_start <= layout.gic_end <= VPN_LIMIT,
        layout.gic_end <= layout.ram_start || layout.ram_end <= layout.gic_start,
        !(layout.gic_start <= layout.uart < layout.gic_end),
        layout.rtc < VPN_LIMIT,
        !(layout.ram_start <= layout.rtc < layout.ram_end),
        !(layout.gic_start <= layout.rtc < layout.gic_end),
        layout.rtc != layout.uart,
    ensures
        final(frames).wf(),
        final(frames).frames() == old(frames).frames(),
        // On failure, the allocator is as it was.
        r is Err ==> forall|f: u64| #[trigger]
            final(frames).allocated().contains(f) <==> old(frames).allocated().contains(f),
        r matches Ok(tables) ==> {
            &&& tables.wf()
            &&& forall|f: u64| #[trigger]
                final(frames).allocated().contains(f) <==> old(frames).allocated().contains(f)
                    || tables.holds_frame(f)
            &&& forall|f: u64|
                layout.ram_start <= f < layout.ram_end ==> #[trigger] tables.translate(f) == Some(
                    Mapping { frame: f, flags: kernel_flags(layout, f) },
                )
            &&& tables.translate(layout.uart) == Some(
                Mapping { frame: layout.uart, flags: KERNEL_DEVICE },
            )
            &&& tables.translate(layout.rtc) == Some(
                Mapping { frame: layout.rtc, flags: KERNEL_DEVICE },
            )
            &&& forall|f: u64|
                layout.gic_start <= f < layout.gic_end ==> #[trigger] tables.translate(f) == Some(
                    Mapping { frame: f, flags: KERNEL_DEVICE },
                )
        },
{
    let root = match frames.alloc() {
        Some(root) => root,
        None => return Err(MapError::OutOfFrames),
    };
    let mut tables = PageTables::new(root);
    let mut f = layout.ram_start;
    while f < layout.ram_end
        invariant
            tables.wf(),
            frames.wf(),
            frames.frames() == old(frames).frames(),
            forall|g: u64| #[trigger] tables.holds_frame(g) ==> frames.allocated().contains(g),
            forall|g: u64| #[trigger]
                tables.holds_frame(g) ==> !old(frames).allocated().contains(g),
            forall|g: u64| #[trigger]
                frames.allocated().contains(g) <==> old(frames).allocated().contains(g)
                    || tables.holds_frame(g),
            forall|g: u64| frames.frames().contains(g) ==> g < FRAME_LIMIT,
            layout.ram_start <= f <= layout.ram_end <= VPN_LIMIT,
            forall|g: u64|
                layout.ram_start <= g < f ==> #[trigger] tables.translate(g) == Some(
                    Mapping { frame: g, flags: kernel_flags(layout, g) },
                ),
        decreases layout.ram_end - f,
    {
        let mapping = Mapping { frame: f, flags: kernel_flags_of(&layout, f) };
        if let Err(error) = tables.map(frames, f, mapping) {
            tables.release(frames);
            return Err(error);
        }
        f += 1;
    }
    let mut f = layout.gic_start;
    while f < layout.gic_end
        invariant
            tables.wf(),
            frames.wf(),
            frames.frames() == old(frames).frames(),
            forall|g: u64| #[trigger] tables.holds_frame(g) ==> frames.allocated().contains(g),
            forall|g: u64| #[trigger]
                tables.holds_frame(g) ==> !old(frames).allocated().contains(g),
            forall|g: u64| #[trigger]
                frames.allocated().contains(g) <==> old(frames).allocated().contains(g)
                    || tables.holds_frame(g),
            forall|g: u64| frames.frames().contains(g) ==> g < FRAME_LIMIT,
            layout.ram_start <= layout.ram_end <= VPN_LIMIT,
            layout.gic_start <= f <= layout.gic_end <= VPN_LIMIT,
            layout.gic_end <= layout.ram_start || layout.ram_end <= layout.gic_start,
            forall|g: u64|
                layout.ram_start <= g < layout.ram_end ==> #[trigger] tables.translate(g) == Some(
                    Mapping { frame: g, flags: kernel_flags(layout, g) },
                ),
            forall|g: u64|
                layout.gic_start <= g < f ==> #[trigger] tables.translate(g) == Some(
                    Mapping { frame: g, flags: KERNEL_DEVICE },
                ),
        decreases layout.gic_end - f,
    {
        let mapping = Mapping { frame: f, flags: KERNEL_DEVICE };
        if let Err(error) = tables.map(frames, f, mapping) {
            tables.release(frames);
            return Err(error);
        }
        f += 1;
    }
    let uart = Mapping { frame: layout.uart, flags: KERNEL_DEVICE };
    if let Err(error) = tables.map(frames, layout.uart, uart) {
        tables.release(frames);
        return Err(error);
    }
    let rtc = Mapping { frame: layout.rtc, flags: KERNEL_DEVICE };
    match tables.map(frames, layout.rtc, rtc) {
        Ok(()) => Ok(tables),
        Err(error) => {
            tables.release(frames);
            Err(error)
        },
    }
}

} // verus!

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::frames::FrameAllocator;

    const KERNEL_CODE: Flags = Flags {
        writable: false,
        executable: true,
        user: false,
        device: false,
    };
    const USER_DATA: Flags = Flags {
        writable: true,
        executable: false,
        user: true,
        device: false,
    };
    const DEVICE: Flags = Flags {
        writable: true,
        executable: false,
        user: false,
        device: true,
    };

    #[test]
    fn encodes_page_descriptors_as_the_architecture_specifies() {
        // Normal memory, read-only, executable at EL1 only: AttrIndx 1, AP 0b10,
        // inner shareable, AF, UXN.
        let code = encode_page(Mapping {
            frame: 0x40200,
            flags: KERNEL_CODE,
        });
        assert_eq!(code, 0x0040_0000_4020_0787);
        // Device memory, writable, executable nowhere: AttrIndx 0, AF, PXN, UXN.
        let device = encode_page(Mapping {
            frame: 0x9000,
            flags: DEVICE,
        });
        assert_eq!(device, 0x0060_0000_0900_0703);
        // User data: AP 0b01, nG, PXN, UXN.
        let user = encode_page(Mapping {
            frame: 1,
            flags: USER_DATA,
        });
        assert_eq!(user, 0x0060_0000_0000_1f47);
    }

    #[test]
    fn encodes_table_descriptors() {
        assert_eq!(encode_table(0x40300), 0x4030_0003);
    }

    fn mapping(frame: u64, flags: Flags) -> Mapping {
        Mapping { frame, flags }
    }

    #[test]
    fn maps_a_page_and_nothing_else() {
        let mut frames = FrameAllocator::new(1000, 10);
        let mut tables = PageTables::new(frames.alloc().unwrap());
        let vpn = 0x1_2345_6789;
        tables.map(&mut frames, vpn, mapping(7, USER_DATA)).unwrap();
        assert_eq!(tables.lookup(vpn), Some(mapping(7, USER_DATA)));
        for other in [
            vpn - 1,
            vpn + 1,
            vpn ^ (1 << 9),
            vpn ^ (1 << 18),
            vpn ^ (1 << 27),
            0,
        ] {
            assert_eq!(tables.lookup(other), None, "page {other:#x}");
        }
        // One table per level: the root and three new ones.
        assert_eq!(tables.table_count(), 4);
    }

    #[test]
    fn refuses_to_map_a_page_twice() {
        let mut frames = FrameAllocator::new(1000, 10);
        let mut tables = PageTables::new(frames.alloc().unwrap());
        tables.map(&mut frames, 5, mapping(7, USER_DATA)).unwrap();
        assert_eq!(
            tables.map(&mut frames, 5, mapping(8, USER_DATA)),
            Err(MapError::AlreadyMapped)
        );
        assert_eq!(tables.lookup(5), Some(mapping(7, USER_DATA)));
    }

    #[test]
    fn running_out_of_frames_changes_no_translation() {
        // A root and two more tables: one short of a level-3 table.
        let mut frames = FrameAllocator::new(1000, 3);
        let mut tables = PageTables::new(frames.alloc().unwrap());
        assert_eq!(
            tables.map(&mut frames, 5, mapping(7, USER_DATA)),
            Err(MapError::OutOfFrames)
        );
        assert_eq!(tables.lookup(5), None);
    }

    #[test]
    fn writes_descriptors_that_point_to_the_tables_frames() {
        let mut frames = FrameAllocator::new(1000, 10);
        let root = frames.alloc().unwrap();
        let mut tables = PageTables::new(root);
        tables.map(&mut frames, 0, mapping(7, DEVICE)).unwrap();
        assert_eq!(tables.table_frame(0), root);
        // Entry 0 of each table points to the next table's frame; the last
        // maps the page.
        for t in 0..3 {
            assert_eq!(
                tables.descriptor(t, 0),
                encode_table(tables.table_frame(t + 1))
            );
            assert_eq!(tables.descriptor(t, 1), 0);
        }
        assert_eq!(tables.descriptor(3, 0), encode_page(mapping(7, DEVICE)));
    }

    #[test]
    fn a_failed_kernel_map_frees_the_frames_it_took() {
        // 600 frames of RAM need 4 tables for themselves and 3 for the UART;
        // give it 6, and it fails. Those 6 frames must be free again.
        let layout = KernelLayout {
            ram_start: 0x40000,
            ram_end: 0x40000 + 600,
            text_start: 0x40000,
            text_end: 0x40000,
            rodata_end: 0x40000,
            uart: 0x9000,
            rtc: 0x9010,
            gic_start: 0x8000,
            gic_end: 0x8002,
        };
        let mut frames = FrameAllocator::new(0x80000, 6);
        assert_eq!(
            kernel_tables(&mut frames, layout).err(),
            Some(MapError::OutOfFrames)
        );
        for _ in 0..6 {
            assert!(frames.alloc().is_some());
        }
        assert_eq!(frames.alloc(), None);
    }

    #[test]
    fn maps_the_kernel_with_its_layout() {
        // 64 frames of RAM from frame 0x40000, with code at 0x40008 to
        // 0x4000f and read-only data at 0x40010 to 0x40011.
        let layout = KernelLayout {
            ram_start: 0x40000,
            ram_end: 0x40040,
            text_start: 0x40008,
            text_end: 0x40010,
            rodata_end: 0x40012,
            uart: 0x9000,
            rtc: 0x9010,
            gic_start: 0x8000,
            gic_end: 0x8002,
        };
        let mut frames = FrameAllocator::new(layout.ram_start, 64);
        let tables = kernel_tables(&mut frames, layout).unwrap();
        for f in layout.ram_start..layout.ram_end {
            let flags = match f {
                0x40008..0x40010 => KERNEL_TEXT,
                0x40010..0x40012 => KERNEL_RODATA,
                _ => KERNEL_DATA,
            };
            assert_eq!(tables.lookup(f), Some(mapping(f, flags)), "frame {f:#x}");
        }
        assert_eq!(
            tables.lookup(layout.uart),
            Some(mapping(layout.uart, KERNEL_DEVICE))
        );
        assert_eq!(tables.lookup(layout.ram_end), None);
    }

    #[test]
    fn lists_every_mapped_page() {
        let mut frames = FrameAllocator::new(100, 40);
        let mut tables = PageTables::new(frames.alloc().unwrap());
        let pages = [0x400, 0x401, 0x7_ffff, 0xf_ffff_ffff];
        for (i, vpn) in pages.into_iter().enumerate() {
            let m = Mapping {
                frame: 1000 + i as u64,
                flags: USER_DATA,
            };
            tables.map(&mut frames, vpn, m).unwrap();
        }
        tables.unmap(0x401).unwrap();
        let mut listed = tables.pages();
        listed.sort_by_key(|&(vpn, _)| vpn);
        listed.dedup();
        let expected: Vec<_> = [0x400, 0x7_ffff, 0xf_ffff_ffff]
            .into_iter()
            .map(|vpn| (vpn, tables.lookup(vpn).unwrap()))
            .collect();
        assert_eq!(listed, expected);
    }

    #[test]
    fn refuses_a_layout_whose_regions_overlap() {
        let mut frames = FrameAllocator::new(0x40000, 600);
        let layout = KernelLayout {
            ram_start: 0x40000,
            ram_end: 0x40000 + 600,
            text_start: 0x40000,
            text_end: 0x40000,
            rodata_end: 0x40000,
            // The UART inside the RAM.
            uart: 0x40010,
            rtc: 0x9010,
            gic_start: 0x8000,
            gic_end: 0x8002,
        };
        assert_eq!(
            kernel_tables(&mut frames, layout).err(),
            Some(MapError::BadLayout)
        );
        assert_eq!(frames.alloc(), Some(0x40000));
    }
}
