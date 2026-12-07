//! The terminal's line discipline, as Linux's `n_tty` works in canonical
//! mode: typed bytes are edited into lines, echoed, and handed to `read` a
//! line at a time.
//!
//! [`cook`] specifies exactly what each typed byte does. A ghost record of
//! every byte that enters a completed line equals the bytes `read` has
//! taken followed by the bytes still held, so no byte is lost or
//! duplicated.

use super::meta::push_le;
use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

/// The bytes the line discipline holds, in the line being edited and the
/// completed lines together: Linux's `N_TTY_BUF_SIZE`.
pub const N_TTY_BUF_SIZE: usize = 4096;

/// The most completed lines it holds. An empty one marks an end of file,
/// which takes no byte, so the bytes alone do not bound them.
pub const MAX_LINES: usize = 4096;

/// Bytes the line discipline treats specially.
pub const TAB: u8 = 0x09;

pub const NL: u8 = 0x0a;

pub const CR: u8 = 0x0d;

pub const BS: u8 = 0x08;

pub const SPACE: u8 = 0x20;

pub const CARET: u8 = 0x5e;

pub const DEL: u8 = 0x7f;

/// `c_iflag` bits.
pub const INLCR: u32 = 0o100;

pub const IGNCR: u32 = 0o200;

pub const ICRNL: u32 = 0o400;

pub const IXON: u32 = 0o2000;

pub const IUTF8: u32 = 0o40000;

/// `c_oflag` bits.
pub const OPOST: u32 = 0o1;

pub const OLCUC: u32 = 0o2;

pub const ONLCR: u32 = 0o4;

pub const OCRNL: u32 = 0o10;

pub const ONOCR: u32 = 0o20;

pub const ONLRET: u32 = 0o40;

/// `c_cflag` bits.
pub const B115200: u32 = 0o10002;

pub const CS8: u32 = 0o60;

pub const CREAD: u32 = 0o200;

pub const HUPCL: u32 = 0o2000;

pub const CLOCAL: u32 = 0o4000;

/// `c_lflag` bits.
pub const ISIG: u32 = 0o1;

pub const ICANON: u32 = 0o2;

pub const ECHO: u32 = 0o10;

pub const ECHOE: u32 = 0o20;

pub const ECHOK: u32 = 0o40;

pub const ECHONL: u32 = 0o100;

pub const NOFLSH: u32 = 0o200;

/// `c_lflag`'s flag that has a background process's writes raise `SIGTTOU`.
pub const TOSTOP: u32 = 0o400;

pub const ECHOCTL: u32 = 0o1000;

pub const ECHOKE: u32 = 0o4000;

pub const IEXTEN: u32 = 0o100000;

/// The control characters, and the positions of those the line discipline
/// uses.
pub const NCCS: usize = 19;

pub const VINTR: usize = 0;

pub const VQUIT: usize = 1;

pub const VERASE: usize = 2;

pub const VKILL: usize = 3;

pub const VEOF: usize = 4;

/// The least bytes a non-canonical read waits for, and how long, in
/// tenths of a second.
/// shortcut: a read waits for one byte at most, and never for a time: a
/// `VMIN` above 1 counts as 1, and `VTIME` is ignored; heed them when a
/// program needs them.
pub const VTIME: usize = 5;

pub const VMIN: usize = 6;

pub const VSUSP: usize = 10;

pub const VEOL: usize = 11;

pub const VEOL2: usize = 16;

/// A terminal's settings, as aarch64 Linux's `struct termios` holds them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Termios {
    pub iflag: u32,
    pub oflag: u32,
    pub cflag: u32,
    pub lflag: u32,
    pub line: u8,
    pub cc: [u8; NCCS],
}

impl Termios {
    /// A serial console's settings, as Linux sets them at 115200 baud:
    /// carriage return read as newline, newline written as carriage return
    /// and newline, canonical mode with echo, and Linux's default control
    /// characters (`^C`, `^\`, DEL to erase, `^U` to kill, `^D` for end of
    /// file, and the rest).
    pub(in crate::core) fn console() -> (r: Termios)
        ensures
            r == console_termios(),
    {
        Termios {
            iflag: ICRNL | IXON,
            oflag: OPOST | ONLCR,
            cflag: B115200 | CS8 | CREAD | HUPCL | CLOCAL,
            lflag: ISIG | ICANON | ECHO | ECHOE | ECHOK | ECHOCTL | ECHOKE | IEXTEN,
            line: 0,
            cc: [
                3,
                0x1c,
                DEL,
                0x15,
                4,
                0,
                1,
                0,
                0x11,
                0x13,
                0x1a,
                0,
                0x12,
                0x0f,
                0x17,
                0x16,
                0,
                0,
                0,
            ],
        }
    }
}

/// [`Termios::console`]'s settings.
pub open spec fn console_termios() -> Termios {
    Termios {
        iflag: ICRNL | IXON,
        oflag: OPOST | ONLCR,
        cflag: B115200 | CS8 | CREAD | HUPCL | CLOCAL,
        lflag: ISIG | ICANON | ECHO | ECHOE | ECHOK | ECHOCTL | ECHOKE | IEXTEN,
        line: 0,
        cc: [3, 0x1c, DEL, 0x15, 4, 0, 1, 0, 0x11, 0x13, 0x1a, 0, 0x12, 0x0f, 0x17, 0x16, 0, 0, 0],
    }
}

/// Whether `c` is `t`'s control character `i`, which a zero disables.
pub open spec fn is_cc(t: Termios, i: int, c: u8) -> bool {
    t.cc@[i] != 0 && t.cc@[i] == c
}

/// How byte `c` is echoed: with `ECHOCTL`, a control character other than
/// tab as `^` and the character with bit 6 flipped (`^A` for 1, `^?` for
/// DEL), as Linux's `echo_char` does; otherwise as itself.
pub open spec fn echo_char(t: Termios, c: u8) -> Seq<u8> {
    if t.lflag & ECHOCTL != 0 && cntrl(c) && c != TAB {
        seq![CARET, c ^ 0x40]
    } else {
        seq![c]
    }
}

/// Whether `c` is a control character, as Linux's `iscntrl` says: below
/// space, DEL, and 0x80 to 0x9f.
pub open spec fn cntrl(c: u8) -> bool {
    c < SPACE || c == DEL || (0x80 <= c && c <= 0x9f)
}

/// The columns byte `c`'s echo takes, other than a tab's: two for a
/// control character with `ECHOCTL`, none without; none for a UTF-8
/// continuation byte with `IUTF8`; one for any other.
pub open spec fn width(t: Termios, c: u8) -> nat {
    if cntrl(c) {
        if t.lflag & ECHOCTL != 0 {
            2
        } else {
            0
        }
    } else if continuation(t, c) {
        0
    } else {
        1
    }
}

/// Whether `c` continues a UTF-8 character, which counts only with `IUTF8`.
pub open spec fn continuation(t: Termios, c: u8) -> bool {
    t.iflag & IUTF8 != 0 && c & 0xc0 == 0x80
}

/// How many continuation bytes `line` ends with.
pub open spec fn trailing(t: Termios, line: Seq<u8>) -> nat
    decreases line.len(),
{
    if line.len() == 0 || !continuation(t, line.last()) {
        0
    } else {
        1 + trailing(t, line.drop_last())
    }
}

/// How many bytes one erase takes back from `line`, as Linux's `eraser`
/// does: its last character, which with `IUTF8` is a lead byte and its
/// continuation bytes; none if the line holds only continuation bytes, or
/// nothing.
pub open spec fn erased(t: Termios, line: Seq<u8>) -> nat {
    let k = trailing(t, line);
    if k >= line.len() {
        0
    } else {
        k + 1
    }
}

/// The columns the echo of `s` takes after its last tab, or from its start.
pub open spec fn cols_since_tab(t: Termios, s: Seq<u8>) -> nat
    decreases s.len(),
{
    if s.len() == 0 {
        0
    } else if s.last() == TAB {
        0
    } else {
        cols_since_tab(t, s.drop_last()) + width(t, s.last())
    }
}

/// Whether `s` holds a tab.
pub open spec fn has_tab(s: Seq<u8>) -> bool
    decreases s.len(),
{
    if s.len() == 0 {
        false
    } else if s.last() == TAB {
        true
    } else {
        has_tab(s.drop_last())
    }
}

/// What erasing the last byte of `line` from the screen writes, as Linux's
/// `eraser` does, for a line that began at column `canon`: for a tab, a
/// backspace for each column back to where it began, which is 8 minus the
/// columns since the previous tab, or since column 0 counting `canon`,
/// modulo 8; for any other byte, a backspace, a space, and a backspace for
/// each column its echo took.
/// shortcut: Linux also caps a tab's backspaces at the output column; the
/// two agree unless output interleaves with typing.
pub open spec fn rubout(t: Termios, canon: u32, line: Seq<u8>) -> Seq<u8> {
    let c = line.last();
    let before = line.drop_last();
    let cols = cols_since_tab(t, before) + if has_tab(before) {
        0
    } else {
        canon as nat
    };
    if c == TAB {
        Seq::new((8 - cols % 8) as nat, |i: int| BS)
    } else if width(t, c) == 2 {
        seq![BS, SPACE, BS, BS, SPACE, BS]
    } else if width(t, c) == 1 {
        seq![BS, SPACE, BS]
    } else {
        Seq::empty()
    }
}

/// What erasing the bytes of `line` from its end down to position `k`
/// writes, last byte first.
pub open spec fn rubout_down(t: Termios, canon: u32, line: Seq<u8>, k: int) -> Seq<u8>
    decreases line.len(),
{
    if line.len() == 0 || line.len() <= k {
        Seq::empty()
    } else {
        rubout(t, canon, line) + rubout_down(t, canon, line.drop_last(), k)
    }
}

/// What erasing all of `line` writes, last byte first.
pub open spec fn rubout_all(t: Termios, canon: u32, line: Seq<u8>) -> Seq<u8> {
    rubout_down(t, canon, line, 0)
}

/// Erasing down to `k - 1` is erasing down to `k`, then byte `k - 1`.
proof fn lemma_rubout_down(t: Termios, canon: u32, line: Seq<u8>, k: int)
    requires
        1 <= k <= line.len(),
    ensures
        rubout_down(t, canon, line, k - 1) == rubout_down(t, canon, line, k) + rubout(
            t,
            canon,
            line.take(k),
        ),
    decreases line.len() - k,
{
    if line.len() == k {
        assert(line.take(k) =~= line);
        assert(rubout_down(t, canon, line.drop_last(), k - 1) =~= Seq::<u8>::empty());
        assert(rubout_down(t, canon, line, k - 1) =~= rubout(t, canon, line));
    } else {
        lemma_rubout_down(t, canon, line.drop_last(), k);
        assert(line.drop_last().take(k) =~= line.take(k));
        assert(rubout_down(t, canon, line, k - 1) =~= rubout_down(t, canon, line, k) + rubout(
            t,
            canon,
            line.take(k),
        ));
    }
}

/// `col` plus `n`, held at `u32::MAX`.
pub open spec fn add_col(col: u32, n: nat) -> u32 {
    if col as nat + n > u32::MAX as nat {
        u32::MAX
    } else {
        (col as nat + n) as u32
    }
}

/// What writing byte `c` to the terminal sends, and the output column and
/// the column where the input line began after it, from `col` and `canon`;
/// as Linux's `do_output_char` decides, with `OPOST`:
/// - newline: with `ONLCR`, carriage return and newline, both columns 0;
///   otherwise itself, at column 0 with `ONLRET`, the line beginning there;
/// - carriage return: nothing at column 0 with `ONOCR`; a newline with
///   `OCRNL`, both columns 0 with `ONLRET`; otherwise itself, both columns
///   0;
/// - tab: to the next multiple of 8; backspace: one column back;
/// - another control character: no column; another byte: one column, unless
///   `IUTF8` makes it a UTF-8 continuation byte; with `OLCUC`, a lowercase
///   letter in uppercase.
///
/// Without `OPOST`, the byte is sent as it is, and the columns stay.
/// shortcut: no tab expansion (`XTABS`); add it for a terminal that needs
/// it.
pub open spec fn out_char(t: Termios, col: u32, canon: u32, c: u8) -> (Seq<u8>, u32, u32) {
    let o = t.oflag;
    if o & OPOST == 0 {
        (seq![c], col, canon)
    } else if c == NL {
        let col1 = if o & ONLRET != 0 {
            0
        } else {
            col
        };
        if o & ONLCR != 0 {
            (seq![CR, NL], 0, 0)
        } else {
            (seq![NL], col1, col1)
        }
    } else if c == CR {
        if o & ONOCR != 0 && col == 0 {
            (Seq::empty(), col, canon)
        } else if o & OCRNL != 0 {
            if o & ONLRET != 0 {
                (seq![NL], 0, 0)
            } else {
                (seq![NL], col, canon)
            }
        } else {
            (seq![CR], 0, 0)
        }
    } else if c == TAB {
        (seq![TAB], add_col(col, (8 - col % 8) as nat), canon)
    } else if c == BS {
        (
            seq![BS],
            if col > 0 {
                (col - 1) as u32
            } else {
                0
            },
            canon,
        )
    } else if cntrl(c) {
        (seq![c], col, canon)
    } else {
        let sent = if o & OLCUC != 0 && 0x61 <= c && c <= 0x7a {
            (c - 0x20) as u8
        } else {
            c
        };
        let continuation = t.iflag & IUTF8 != 0 && c & 0xc0 == 0x80;
        (
            seq![sent],
            if continuation {
                col
            } else {
                add_col(col, 1)
            },
            canon,
        )
    }
}

/// What writing `s` sends, and the two columns after it, byte by byte.
pub open spec fn out(t: Termios, col: u32, canon: u32, s: Seq<u8>) -> (Seq<u8>, u32, u32)
    decreases s.len(),
{
    if s.len() == 0 {
        (Seq::empty(), col, canon)
    } else {
        let (sent, c1, k1) = out(t, col, canon, s.drop_last());
        let (more, c2, k2) = out_char(t, c1, k1, s.last());
        (sent + more, c2, k2)
    }
}

/// The bytes of `lines`, one after another.
pub open spec fn flat(lines: Seq<Seq<u8>>) -> Seq<u8>
    decreases lines.len(),
{
    if lines.len() == 0 {
        Seq::empty()
    } else {
        lines[0] + flat(lines.drop_first())
    }
}

/// A line added after `lines` adds its bytes after theirs.
proof fn lemma_flat_push(lines: Seq<Seq<u8>>, line: Seq<u8>)
    ensures
        flat(lines.push(line)) == flat(lines) + line,
    decreases lines.len(),
{
    if lines.len() == 0 {
        assert(lines.push(line).drop_first() =~= Seq::<Seq<u8>>::empty());
        assert(flat(Seq::<Seq<u8>>::empty()) == Seq::<u8>::empty());
        assert(lines.push(line)[0] == line);
        assert(flat(lines.push(line)) =~= line);
    } else {
        lemma_flat_push(lines.drop_first(), line);
        assert(lines.push(line).drop_first() =~= lines.drop_first().push(line));
        assert(flat(lines.push(line)) =~= flat(lines) + line);
    }
}

/// Whether terminal `u` is `t` with new settings: if they turn `ICANON` on
/// or off, the line being edited, unless empty, joins the completed lines,
/// as Linux's `n_tty_set_termios` makes every unread byte readable;
/// shortcut: with `MAX_LINES` lines already, it stays being edited, until a
/// read makes room. Nothing else changes.
pub open spec fn retuned(t: Tty, u: Tty) -> bool {
    &&& u.window() == t.window() && u.taken() == t.taken()
    &&& if (t.settings().lflag ^ u.settings().lflag) & ICANON != 0 && t.line().len() > 0
        && t.lines().len() < MAX_LINES {
        &&& u.line().len() == 0
        &&& u.lines() == t.lines().push(t.line())
        &&& u.cooked() == t.cooked() + t.line()
    } else {
        u.line() == t.line() && u.lines() == t.lines() && u.cooked() == t.cooked()
    }
}

/// What typed byte `c0` does, in canonical mode, to the line being edited,
/// `line`, which began at column `canon`, and the completed lines,
/// `lines`: the new line, the new lines, the echo before output
/// processing, and whether the echo starts the line, so that the line
/// begins at the output column, as Linux's `echo_set_canon_col` records.
/// With the input mapping applied first (`IGNCR`, `ICRNL`, `INLCR`):
/// - The erase character takes the line's last character back ([`erased`]).
/// - The kill character empties the line.
/// - The end-of-file character completes the line as it is, without
///   itself, and echoes nothing.
/// - Newline, and the end-of-line characters, complete the line with
///   themselves.
/// - Any other byte joins the line.
///
/// A byte with no room left is dropped: a line ends only within
/// `N_TTY_BUF_SIZE` bytes and `MAX_LINES` lines, and an ordinary byte
/// leaves room for the line's end.
/// - Without `ICANON`, in non-canonical mode, no byte edits: each one,
///   after the line before it, is ready to read at once, as a line of its
///   own.
///
/// `ISIG`'s characters come before any of this: [`signal_of`].
pub open spec fn cook(t: Termios, canon: u32, line: Seq<u8>, lines: Seq<Seq<u8>>, c0: u8) -> (
    Seq<u8>,
    Seq<Seq<u8>>,
    Seq<u8>,
    bool,
) {
    let c = if c0 == CR && t.iflag & ICRNL != 0 {
        NL
    } else if c0 == NL && t.iflag & INLCR != 0 {
        CR
    } else {
        c0
    };
    let echo = t.lflag & ECHO != 0;
    let used = flat(lines).len() + line.len();
    let full = used + 1 > N_TTY_BUF_SIZE || lines.len() >= MAX_LINES;
    if c0 == CR && t.iflag & IGNCR != 0 {
        (line, lines, Seq::empty(), false)
    } else if t.lflag & ICANON == 0 {
        // Non-canonical: the byte, after the line before it, is ready to
        // read at once; no byte edits. A carriage return made a newline
        // echoes as one, as Linux's n_tty_receive_char_special does; any
        // other byte, a typed newline too, as echo_char says.
        if full {
            (line, lines, Seq::empty(), false)
        } else {
            (
                Seq::empty(),
                lines.push(line.push(c)),
                if !echo {
                    Seq::empty()
                } else if c0 == CR && t.iflag & ICRNL != 0 {
                    seq![NL]
                } else {
                    echo_char(t, c)
                },
                false,
            )
        }
    } else if is_cc(t, VERASE as int, c) {
        let n = erased(t, line);
        if n == 0 {
            (line, lines, Seq::empty(), false)
        } else {
            let e = if !echo {
                Seq::empty()
            } else if t.lflag & ECHOE != 0 {
                rubout_down(t, canon, line, line.len() - n)
            } else {
                echo_char(t, c)
            };
            (line.take(line.len() - n), lines, e, false)
        }
    } else if is_cc(t, VKILL as int, c) {
        // Linux erases the line on the screen only with all of ECHOK,
        // ECHOKE, and ECHOE; otherwise it echoes the kill character, and a
        // newline with ECHOK. An empty line echoes nothing.
        let e = if line.len() == 0 || !echo {
            Seq::empty()
        } else if t.lflag & ECHOK != 0 && t.lflag & ECHOKE != 0 && t.lflag & ECHOE != 0 {
            rubout_all(t, canon, line)
        } else if t.lflag & ECHOK != 0 {
            echo_char(t, c) + seq![NL]
        } else {
            echo_char(t, c)
        };
        (Seq::empty(), lines, e, false)
    } else if is_cc(t, VEOF as int, c) {
        if full {
            (line, lines, Seq::empty(), false)
        } else {
            (Seq::empty(), lines.push(line), Seq::empty(), false)
        }
    } else if c == NL || is_cc(t, VEOL as int, c) || (is_cc(t, VEOL2 as int, c) && t.lflag & IEXTEN
        != 0) {
        if full {
            (line, lines, Seq::empty(), false)
        } else if c == NL {
            (
                Seq::empty(),
                lines.push(line.push(c)),
                if echo || t.lflag & ECHONL != 0 {
                    seq![NL]
                } else {
                    Seq::empty()
                },
                false,
            )
        } else {
            let e = if echo {
                echo_char(t, c)
            } else {
                Seq::empty()
            };
            (Seq::empty(), lines.push(line.push(c)), e, echo && line.len() == 0)
        }
    } else if used + 2 > N_TTY_BUF_SIZE {
        (line, lines, Seq::empty(), false)
    } else {
        (
            line.push(c),
            lines,
            if echo {
                echo_char(t, c)
            } else {
                Seq::empty()
            },
            echo && line.len() == 0,
        )
    }
}

/// The reference for editing: `bytes` with each erase character applied,
/// taking back the byte before it, if there is one.
pub open spec fn edited(t: Termios, bytes: Seq<u8>) -> Seq<u8>
    decreases bytes.len(),
{
    if bytes.len() == 0 {
        Seq::empty()
    } else {
        let line = edited(t, bytes.drop_last());
        if is_cc(t, VERASE as int, bytes.last()) {
            if line.len() == 0 {
                line
            } else {
                line.drop_last()
            }
        } else {
            line.push(bytes.last())
        }
    }
}

/// Whether byte `c` only edits the line: it is no carriage return or
/// newline, and none of the kill, end-of-file, and end-of-line characters.
pub open spec fn edits(t: Termios, c: u8) -> bool {
    c != CR && c != NL && !is_cc(t, VKILL as int, c) && !is_cc(t, VEOF as int, c) && !is_cc(
        t,
        VEOL as int,
        c,
    ) && !is_cc(t, VEOL2 as int, c)
}

/// The line being edited and the completed lines after `bytes` are typed,
/// one after another, from `line` and `lines`.
pub open spec fn typed(t: Termios, line: Seq<u8>, lines: Seq<Seq<u8>>, bytes: Seq<u8>) -> (
    Seq<u8>,
    Seq<Seq<u8>>,
)
    decreases bytes.len(),
{
    if bytes.len() == 0 {
        (line, lines)
    } else {
        let (l, ls) = typed(t, line, lines, bytes.drop_last());
        let (l2, ls2, _, _) = cook(t, 0, l, ls, bytes.last());
        (l2, ls2)
    }
}

/// Typing bytes that only edit, from an empty line and with room for them
/// all, gives the line [`edited`] says, and completes no line; in canonical
/// mode, and without `IUTF8`, where an erase takes back one byte.
pub proof fn lemma_typed_is_edited(t: Termios, lines: Seq<Seq<u8>>, bytes: Seq<u8>)
    requires
        forall|i: int| 0 <= i < bytes.len() ==> edits(t, #[trigger] bytes[i]),
        flat(lines).len() + bytes.len() + 1 <= N_TTY_BUF_SIZE,
        t.iflag & IUTF8 == 0,
        t.lflag & ICANON != 0,
    ensures
        typed(t, Seq::empty(), lines, bytes) == (edited(t, bytes), lines),
        edited(t, bytes).len() <= bytes.len(),
    decreases bytes.len(),
{
    if bytes.len() > 0 {
        let init = bytes.drop_last();
        assert forall|i: int| 0 <= i < init.len() implies edits(t, #[trigger] init[i]) by {
            assert(init[i] == bytes[i]);
        }
        lemma_typed_is_edited(t, lines, init);
        assert(edits(t, bytes[bytes.len() - 1]));
        let line = edited(t, init);
        if line.len() > 0 {
            assert(trailing(t, line) == 0);
            assert(line.take(line.len() - 1) =~= line.drop_last());
        }
    }
}

/// Then a newline delivers that line, with the newline; unless `INLCR`
/// turns it into a carriage return, or the newline is also the erase,
/// kill, or end-of-file character, which the console's settings never
/// make it.
pub proof fn lemma_newline_delivers(t: Termios, lines: Seq<Seq<u8>>, bytes: Seq<u8>)
    requires
        forall|i: int| 0 <= i < bytes.len() ==> edits(t, #[trigger] bytes[i]),
        flat(lines).len() + bytes.len() + 1 <= N_TTY_BUF_SIZE,
        lines.len() < MAX_LINES,
        t.iflag & INLCR == 0,
        t.iflag & IUTF8 == 0,
        t.lflag & ICANON != 0,
        !is_cc(t, VERASE as int, NL) && !is_cc(t, VKILL as int, NL) && !is_cc(t, VEOF as int, NL),
    ensures
        typed(t, Seq::empty(), lines, bytes.push(NL)) == (
            Seq::<u8>::empty(),
            lines.push(edited(t, bytes).push(NL)),
        ),
{
    lemma_typed_is_edited(t, lines, bytes);
    assert(bytes.push(NL).drop_last() =~= bytes);
}

/// The size of aarch64's `struct termios`, and of `struct winsize`.
pub const TERMIOS_SIZE: usize = 36;

pub const WINSIZE_SIZE: usize = 8;

/// The bytes of settings `t`, as aarch64 Linux's `struct termios` lays them
/// out: the four flag words, the line discipline, and the 19 control
/// characters.
pub open spec fn termios_bytes(t: Termios) -> Seq<u8> {
    super::meta::le(t.iflag as u64, 4) + super::meta::le(t.oflag as u64, 4) + super::meta::le(
        t.cflag as u64,
        4,
    ) + super::meta::le(t.lflag as u64, 4) + seq![t.line] + t.cc@
}

/// The bytes of window size `w`, as `struct winsize` lays them out: rows,
/// columns, width, and height.
pub open spec fn winsize_bytes(w: (u16, u16, u16, u16)) -> Seq<u8> {
    super::meta::le(w.0 as u64, 2) + super::meta::le(w.1 as u64, 2) + super::meta::le(w.2 as u64, 2)
        + super::meta::le(w.3 as u64, 2)
}

/// [`termios_bytes`], computed.
pub(in crate::core) fn termios_to_bytes(t: Termios) -> (r: Vec<u8>)
    ensures
        r@ == termios_bytes(t),
{
    let mut r = Vec::new();
    push_le(&mut r, t.iflag as u64, 4);
    push_le(&mut r, t.oflag as u64, 4);
    push_le(&mut r, t.cflag as u64, 4);
    push_le(&mut r, t.lflag as u64, 4);
    r.push(t.line);
    let ghost head = r@;
    let mut i: usize = 0;
    while i < NCCS
        invariant
            i <= NCCS,
            r@ == head + t.cc@.take(i as int),
        decreases NCCS - i,
    {
        r.push(t.cc[i]);
        i += 1;
        assert(r@ =~= head + t.cc@.take(i as int));
    }
    assert(t.cc@.take(NCCS as int) =~= t.cc@);
    r
}

/// [`winsize_bytes`], computed.
pub(in crate::core) fn winsize_to_bytes(w: (u16, u16, u16, u16)) -> (r: Vec<u8>)
    ensures
        r@ == winsize_bytes(w),
{
    let mut r = Vec::new();
    push_le(&mut r, w.0 as u64, 2);
    push_le(&mut r, w.1 as u64, 2);
    push_le(&mut r, w.2 as u64, 2);
    push_le(&mut r, w.3 as u64, 2);
    r
}

/// The 4 bytes of `b` at `at`, least significant first, as a value.
fn u32_at(b: &[u8], at: usize) -> (r: u32)
    requires
        at + 4 <= b@.len(),
    ensures
        super::meta::le(r as u64, 4) == b@.subrange(at as int, at + 4),
{
    let (x0, x1, x2, x3) = (b[at] as u64, b[at + 1] as u64, b[at + 2] as u64, b[at + 3] as u64);
    let v: u64 = x0 | (x1 << 8u64) | (x2 << 16u64) | (x3 << 24u64);
    proof {
        assert(v < 0x1_0000_0000 && v >> 0u64 & 0xff == x0 && v >> 8u64 & 0xff == x1 && v >> 16u64
            & 0xff == x2 && v >> 24u64 & 0xff == x3) by (bit_vector)
            requires
                x0 < 256 && x1 < 256 && x2 < 256 && x3 < 256,
                v == x0 | (x1 << 8u64) | (x2 << 16u64) | (x3 << 24u64),
        ;
        assert(super::meta::le(v, 4) =~= b@.subrange(at as int, at + 4));
    }
    v as u32
}

/// The 2 bytes of `b` at `at`, least significant first, as a value.
fn u16_at(b: &[u8], at: usize) -> (r: u16)
    requires
        at + 2 <= b@.len(),
    ensures
        super::meta::le(r as u64, 2) == b@.subrange(at as int, at + 2),
{
    let (x0, x1) = (b[at] as u64, b[at + 1] as u64);
    let v: u64 = x0 | (x1 << 8u64);
    proof {
        assert(v < 0x1_0000 && v >> 0u64 & 0xff == x0 && v >> 8u64 & 0xff == x1) by (bit_vector)
            requires
                x0 < 256 && x1 < 256,
                v == x0 | (x1 << 8u64),
        ;
        assert(super::meta::le(v, 2) =~= b@.subrange(at as int, at + 2));
    }
    v as u16
}

/// The settings whose bytes are the first 36 of `b`.
pub(in crate::core) fn termios_from_bytes(b: &[u8]) -> (r: Termios)
    requires
        b@.len() >= TERMIOS_SIZE,
    ensures
        termios_bytes(r) == b@.take(TERMIOS_SIZE as int),
{
    let mut cc = [0u8;NCCS];
    let mut i: usize = 0;
    while i < NCCS
        invariant
            i <= NCCS,
            b@.len() >= TERMIOS_SIZE,
            cc@.len() == NCCS,
            forall|k: int| 0 <= k < i ==> cc@[k] == b@[17 + k],
        decreases NCCS - i,
    {
        cc[i] = b[17 + i];
        i += 1;
    }
    let r = Termios {
        iflag: u32_at(b, 0),
        oflag: u32_at(b, 4),
        cflag: u32_at(b, 8),
        lflag: u32_at(b, 12),
        line: b[16],
        cc,
    };
    proof {
        assert(termios_bytes(r) =~= b@.take(TERMIOS_SIZE as int));
    }
    r
}

/// The window size whose bytes are the first 8 of `b`.
pub(in crate::core) fn winsize_from_bytes(b: &[u8]) -> (r: (u16, u16, u16, u16))
    requires
        b@.len() >= WINSIZE_SIZE,
    ensures
        winsize_bytes(r) == b@.take(WINSIZE_SIZE as int),
{
    let r = (u16_at(b, 0), u16_at(b, 2), u16_at(b, 4), u16_at(b, 6));
    proof {
        assert(winsize_bytes(r) =~= b@.take(WINSIZE_SIZE as int));
    }
    r
}

/// A terminal's state, as typing changes it: the output column, the column
/// where the input line began, the line being edited, and the completed
/// lines.
pub type Typing = (u32, u32, Seq<u8>, Seq<Seq<u8>>);

/// The signal typed byte `c` raises with settings `t`, as Linux's
/// `n_tty_receive_char_special` checks before anything else: with `ISIG`,
/// `SIGINT` for the interrupt character, `SIGQUIT` for the quit one,
/// `SIGTSTP` for the suspend one; a character set to 0 is none.
pub open spec fn signal_of(t: Termios, c: u8) -> Option<u64> {
    if t.lflag & ISIG == 0 {
        None
    } else if is_cc(t, VINTR as int, c) {
        Some(2)
    } else if is_cc(t, VQUIT as int, c) {
        Some(3)
    } else if is_cc(t, VSUSP as int, c) {
        Some(20)
    } else {
        None
    }
}

/// What typing byte `c` does to `s`, with settings `t`, and the bytes it
/// echoes: a signal character, as [`signal_of`] says, is echoed, after
/// discarding every byte typed but not read, unless `NOFLSH`, as Linux's
/// `isig` does; any other byte, as [`cook`] says; then [`out`] of the
/// echo.
pub open spec fn type_byte(t: Termios, s: Typing, c: u8) -> (Typing, Seq<u8>) {
    let (col, canon, line, lines) = s;
    if signal_of(t, c) is Some {
        let (line2, lines2) = if t.lflag & NOFLSH != 0 {
            (line, lines)
        } else {
            (Seq::empty(), Seq::<Seq<u8>>::empty())
        };
        let e = if t.lflag & ECHO != 0 {
            echo_char(t, c)
        } else {
            Seq::empty()
        };
        let (sent, col2, canon2) = out(t, col, canon, e);
        ((col2, canon2, line2, lines2), sent)
    } else {
        cooked_byte(t, s, c)
    }
}

/// What typing byte `c`, not a signal character, does, as [`cook`] says.
pub open spec fn cooked_byte(t: Termios, s: Typing, c: u8) -> (Typing, Seq<u8>) {
    let (col, canon, line, lines) = s;
    let (line2, lines2, e, start) = cook(t, canon, line, lines, c);
    let canon1 = if start {
        col
    } else {
        canon
    };
    let (sent, col2, canon2) = out(t, col, canon1, e);
    ((col2, canon2, line2, lines2), sent)
}

/// The signals typing `bytes` raises, in order.
pub open spec fn type_signals(t: Termios, bytes: Seq<u8>) -> Seq<u64>
    decreases bytes.len(),
{
    if bytes.len() == 0 {
        Seq::empty()
    } else {
        type_signals(t, bytes.drop_last()) + match signal_of(t, bytes.last()) {
            Some(sig) => seq![sig],
            None => Seq::empty(),
        }
    }
}

/// The completed lines' bytes typing `bytes` from `s` discards.
pub open spec fn type_discards(t: Termios, s: Typing, bytes: Seq<u8>) -> Seq<u8>
    decreases bytes.len(),
{
    if bytes.len() == 0 {
        Seq::empty()
    } else {
        let before = type_bytes(t, s, bytes.drop_last()).0;
        type_discards(t, s, bytes.drop_last()) + if signal_of(t, bytes.last()) is Some && t.lflag
            & NOFLSH == 0 {
            flat(before.3)
        } else {
            Seq::empty()
        }
    }
}

/// What typing `bytes`, one after another, does to `s`, and everything it
/// echoes.
pub open spec fn type_bytes(t: Termios, s: Typing, bytes: Seq<u8>) -> (Typing, Seq<u8>)
    decreases bytes.len(),
{
    if bytes.len() == 0 {
        (s, Seq::empty())
    } else {
        let (s1, e1) = type_bytes(t, s, bytes.drop_last());
        let (s2, e2) = type_byte(t, s1, bytes.last());
        (s2, e1 + e2)
    }
}

/// A terminal: its settings and window size, the line being edited, and
/// the completed lines, oldest first.
pub struct Tty {
    termios: Termios,
    /// Rows, columns, and the width and height in pixels.
    winsize: (u16, u16, u16, u16),
    /// The output column, and the column where the input line began.
    column: u32,
    canon_column: u32,
    line: Vec<u8>,
    lines: Vec<Vec<u8>>,
    /// The bytes of `lines`.
    held: usize,
    /// Every byte that entered a completed line, in order.
    cooked: Ghost<Seq<u8>>,
    /// Every byte `read` took, or a flush discarded, in order.
    taken: Ghost<Seq<u8>>,
}

impl Tty {
    /// The settings.
    pub closed spec fn settings(&self) -> Termios {
        self.termios
    }

    /// The window size: rows, columns, and the width and height in pixels.
    pub closed spec fn window(&self) -> (u16, u16, u16, u16) {
        self.winsize
    }

    /// The output column.
    pub closed spec fn column(&self) -> u32 {
        self.column
    }

    /// The column where the input line began.
    pub closed spec fn canon(&self) -> u32 {
        self.canon_column
    }

    /// The state typing changes.
    pub open spec fn typing(&self) -> Typing {
        (self.column(), self.canon(), self.line(), self.lines())
    }

    /// The line being edited.
    pub closed spec fn line(&self) -> Seq<u8> {
        self.line@
    }

    /// The completed lines, oldest first.
    pub closed spec fn lines(&self) -> Seq<Seq<u8>> {
        self.lines@.map_values(|l: Vec<u8>| l@)
    }

    /// Every byte that entered a completed line, in order.
    pub closed spec fn cooked(&self) -> Seq<u8> {
        self.cooked@
    }

    /// Every byte `read` took, or a flush discarded, in order.
    pub closed spec fn taken(&self) -> Seq<u8> {
        self.taken@
    }

    /// The bytes are bounded, and those that entered completed lines are
    /// those taken, then those still held: none lost, none duplicated.
    pub closed spec fn wf(&self) -> bool {
        &&& self.held == flat(self.lines()).len()
        &&& self.held + self.line@.len() <= N_TTY_BUF_SIZE
        &&& self.lines@.len() <= MAX_LINES
        &&& self.cooked@ == self.taken@ + flat(self.lines())
    }

    /// The settings.
    pub(in crate::core) fn get_termios(&self) -> (r: Termios)
        ensures
            r == self.settings(),
    {
        self.termios
    }

    /// The window size.
    pub(in crate::core) fn get_winsize(&self) -> (r: (u16, u16, u16, u16))
        ensures
            r == self.window(),
    {
        self.winsize
    }

    /// Changes the settings to `t`, as [`retuned`] says.
    pub(in crate::core) fn set_termios(&mut self, t: Termios)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).settings() == t,
            retuned(*old(self), *final(self)),
    {
        let toggled = (self.termios.lflag ^ t.lflag) & ICANON != 0;
        self.termios = t;
        if toggled && self.line.len() > 0 && self.lines.len() < MAX_LINES {
            self.complete();
        }
    }

    /// Changes the window size, and nothing else.
    pub(in crate::core) fn set_winsize(&mut self, w: (u16, u16, u16, u16))
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).window() == w,
            final(self).settings() == old(self).settings(),
            final(self).line() == old(self).line(),
            final(self).lines() == old(self).lines(),
            final(self).cooked() == old(self).cooked(),
            final(self).taken() == old(self).taken(),
    {
        self.winsize = w;
    }

    /// A console with its default settings, an empty window size, and no
    /// input.
    pub(in crate::core) fn new() -> (r: Tty)
        ensures
            r.wf(),
            r.settings() == console_termios(),
            r.window() == (0u16, 0u16, 0u16, 0u16),
            r.line().len() == 0,
            r.lines().len() == 0,
            r.cooked().len() == 0,
            r.taken().len() == 0,
    {
        let r = Tty {
            termios: Termios::console(),
            winsize: (0, 0, 0, 0),
            column: 0,
            canon_column: 0,
            line: Vec::new(),
            lines: Vec::new(),
            held: 0,
            cooked: Ghost(Seq::empty()),
            taken: Ghost(Seq::empty()),
        };
        assert(r.lines() =~= Seq::<Seq<u8>>::empty());
        assert(r.cooked@ =~= r.taken@ + flat(r.lines()));
        r
    }

    /// Takes typed byte `c`, as [`cook`] says, and returns the bytes to
    /// echo, after output processing ([`out`]), which moves the columns. A
    /// line it completes joins the record of cooked bytes.
    pub(in crate::core) fn input(&mut self, c: u8) -> (echo: Vec<u8>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            ({
                let t = old(self).settings();
                let (line, lines, e, start) = cook(
                    t,
                    old(self).canon(),
                    old(self).line(),
                    old(self).lines(),
                    c,
                );
                let canon = if start {
                    old(self).column()
                } else {
                    old(self).canon()
                };
                let (sent, col, canon2) = out(t, old(self).column(), canon, e);
                &&& final(self).line() == line
                &&& final(self).lines() == lines
                &&& echo@ == sent
                &&& final(self).column() == col
                &&& final(self).canon() == canon2
            }),
            final(self).settings() == old(self).settings(),
            final(self).window() == old(self).window(),
            final(self).taken() == old(self).taken(),
    {
        let ghost (line2, lines2, e, start) = cook(
            self.termios,
            self.canon_column,
            self.line(),
            self.lines(),
            c,
        );
        let t = self.termios;
        let typed = c;
        let c = if c == CR && t.iflag & ICRNL != 0 {
            NL
        } else if c == NL && t.iflag & INLCR != 0 {
            CR
        } else {
            c
        };
        let echo = t.lflag & ECHO != 0;
        let used = self.held + self.line.len();
        let full = used + 1 > N_TTY_BUF_SIZE || self.lines.len() >= MAX_LINES;
        let mut out: Vec<u8> = Vec::new();
        proof {
            assert(self.lines().len() == self.lines@.len());
        }
        if typed == CR && t.iflag & IGNCR != 0 {
            // Ignored, before any mapping.
        } else if t.lflag & ICANON == 0 {
            if !full {
                if echo && typed == CR && t.iflag & ICRNL != 0 {
                    out.push(NL);
                } else if echo {
                    push_echo(&mut out, t, c);
                }
                self.line.push(c);
                self.complete();
            }
        } else if t.cc[VERASE] != 0 && t.cc[VERASE] == c {
            let n = erase_count(t, self.line.as_slice());
            if n > 0 {
                let len = self.line.len();
                if echo && t.lflag & ECHOE != 0 {
                    let mut k = len;
                    while k > len - n
                        invariant
                            n <= len,
                            len - n <= k <= len == self.line@.len() <= N_TTY_BUF_SIZE,
                            out@ == rubout_down(t, self.canon_column, self.line@, k as int),
                        decreases k,
                    {
                        push_rubout(&mut out, t, self.canon_column, self.line.as_slice(), k);
                        proof {
                            lemma_rubout_down(t, self.canon_column, self.line@, k as int);
                        }
                        k -= 1;
                    }
                    proof {
                        assert(rubout_down(t, self.canon_column, self.line@, len as int) =~= Seq::<
                            u8,
                        >::empty());
                    }
                } else if echo {
                    push_echo(&mut out, t, c);
                }
                let ghost before = self.line@;
                let mut m: usize = 0;
                while m < n
                    invariant
                        m <= n <= before.len(),
                        self.line@ == before.take(before.len() - m),
                    decreases n - m,
                {
                    self.line.pop();
                    m += 1;
                    assert(self.line@ =~= before.take(before.len() - m));
                }
            }
        } else if t.cc[VKILL] != 0 && t.cc[VKILL] == c {
            if self.line.len() == 0 || !echo {
            } else if t.lflag & ECHOK != 0 && t.lflag & ECHOKE != 0 && t.lflag & ECHOE != 0 {
                let mut k = self.line.len();
                while k > 0
                    invariant
                        k <= self.line@.len() <= N_TTY_BUF_SIZE,
                        out@ == rubout_down(t, self.canon_column, self.line@, k as int),
                    decreases k,
                {
                    push_rubout(&mut out, t, self.canon_column, self.line.as_slice(), k);
                    proof {
                        lemma_rubout_down(t, self.canon_column, self.line@, k as int);
                    }
                    k -= 1;
                }
            } else if t.lflag & ECHOK != 0 {
                push_echo(&mut out, t, c);
                out.push(NL);
            } else {
                push_echo(&mut out, t, c);
            }
            self.line = Vec::new();
        } else if t.cc[VEOF] != 0 && t.cc[VEOF] == c {
            if !full {
                self.complete();
            }
        } else if c == NL || (t.cc[VEOL] != 0 && t.cc[VEOL] == c) || (t.cc[VEOL2] != 0
            && t.cc[VEOL2] == c && t.lflag & IEXTEN != 0) {
            if !full {
                if c == NL {
                    if echo || t.lflag & ECHONL != 0 {
                        out.push(NL);
                    }
                } else if echo {
                    if self.line.len() == 0 {
                        self.canon_column = self.column;
                    }
                    push_echo(&mut out, t, c);
                }
                self.line.push(c);
                self.complete();
            }
        } else if used + 2 <= N_TTY_BUF_SIZE {
            if echo && self.line.len() == 0 {
                self.canon_column = self.column;
            }
            self.line.push(c);
            if echo {
                push_echo(&mut out, t, c);
            }
        }
        proof {
            assert(self.line() =~= line2);
            assert(self.lines() =~= lines2);
            assert(out@ =~= e);
        }
        let (sent, col, canon) = process(t, self.column, self.canon_column, out.as_slice());
        self.column = col;
        self.canon_column = canon;
        sent
    }

    /// Takes typed byte `c`, as [`type_byte`] says; returns the bytes to
    /// echo, and the signal it raises, as [`signal_of`] says.
    pub(in crate::core) fn type_one(&mut self, c: u8) -> (r: (Vec<u8>, Option<u64>))
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            (final(self).typing(), r.0@) == type_byte(old(self).settings(), old(self).typing(), c),
            r.1 == signal_of(old(self).settings(), c),
            final(self).settings() == old(self).settings(),
            final(self).window() == old(self).window(),
            final(self).taken() == old(self).taken() + if r.1 is Some && old(self).settings().lflag
                & NOFLSH == 0 {
                flat(old(self).lines())
            } else {
                Seq::empty()
            },
    {
        let t = self.termios;
        let sig = if t.lflag & ISIG == 0 {
            None
        } else if t.cc[VINTR] != 0 && t.cc[VINTR] == c {
            Some(2)
        } else if t.cc[VQUIT] != 0 && t.cc[VQUIT] == c {
            Some(3)
        } else if t.cc[VSUSP] != 0 && t.cc[VSUSP] == c {
            Some(20)
        } else {
            None
        };
        match sig {
            None => {
                let echo = self.input(c);
                proof {
                    assert(old(self).taken() + Seq::<u8>::empty() =~= old(self).taken());
                }
                (echo, None)
            },
            Some(_) => {
                let ghost before = *self;
                if t.lflag & NOFLSH == 0 {
                    self.flush();
                    proof {
                        assert(self.line() =~= Seq::<u8>::empty());
                        assert(self.lines() =~= Seq::<Seq<u8>>::empty());
                    }
                } else {
                    proof {
                        assert(before.taken() + Seq::<u8>::empty() =~= before.taken());
                    }
                }
                let mut out: Vec<u8> = Vec::new();
                if t.lflag & ECHO != 0 {
                    push_echo(&mut out, t, c);
                }
                proof {
                    assert(out@ =~= if t.lflag & ECHO != 0 {
                        echo_char(t, c)
                    } else {
                        Seq::empty()
                    });
                }
                let (sent, col, canon) = process(t, self.column, self.canon_column, out.as_slice());
                self.column = col;
                self.canon_column = canon;
                (sent, sig)
            },
        }
    }

    /// Takes typed `bytes`, one after another, as [`type_bytes`] says; returns
    /// everything they echo, and the signals they raise, as
    /// [`type_signals`] says. A signal character discards the completed
    /// lines' bytes, unless `NOFLSH`, as [`type_discards`] says.
    pub(in crate::core) fn feed(&mut self, bytes: &[u8]) -> (r: (Vec<u8>, Vec<u64>))
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            (final(self).typing(), r.0@) == type_bytes(
                old(self).settings(),
                old(self).typing(),
                bytes@,
            ),
            r.1@ == type_signals(old(self).settings(), bytes@),
            forall|i: int| 0 <= i < r.1@.len() ==> r.1@[i] == 2 || r.1@[i] == 3 || r.1@[i] == 20,
            final(self).settings() == old(self).settings(),
            final(self).window() == old(self).window(),
            final(self).taken() == old(self).taken() + type_discards(
                old(self).settings(),
                old(self).typing(),
                bytes@,
            ),
    {
        let mut echo = Vec::new();
        let mut raised: Vec<u64> = Vec::new();
        let mut i: usize = 0;
        proof {
            assert(old(self).taken() + Seq::<u8>::empty() =~= old(self).taken());
        }
        while i < bytes.len()
            invariant
                self.wf(),
                i <= bytes@.len(),
                (self.typing(), echo@) == type_bytes(
                    old(self).settings(),
                    old(self).typing(),
                    bytes@.take(i as int),
                ),
                raised@ == type_signals(old(self).settings(), bytes@.take(i as int)),
                forall|j: int|
                    0 <= j < raised@.len() ==> raised@[j] == 2 || raised@[j] == 3 || raised@[j]
                        == 20,
                self.settings() == old(self).settings(),
                self.window() == old(self).window(),
                self.taken() == old(self).taken() + type_discards(
                    old(self).settings(),
                    old(self).typing(),
                    bytes@.take(i as int),
                ),
            decreases bytes@.len() - i,
        {
            proof {
                assert(bytes@.take(i + 1).drop_last() =~= bytes@.take(i as int));
                assert(bytes@.take(i + 1).last() == bytes@[i as int]);
            }
            let ghost before = *self;
            let (mut more, sig) = self.type_one(bytes[i]);
            echo.append(&mut more);
            if let Some(x) = sig {
                raised.push(x);
            }
            proof {
                let t = old(self).settings();
                let taken = bytes@.take(i + 1);
                assert(raised@ =~= type_signals(t, taken));
                assert(before.lines() == type_bytes(t, old(self).typing(), taken.drop_last()).0.3);
                assert(self.taken() =~= old(self).taken() + type_discards(
                    t,
                    old(self).typing(),
                    taken,
                ));
            }
            i += 1;
        }
        proof {
            assert(bytes@.take(i as int) =~= bytes@);
        }
        (echo, raised)
    }

    /// The start of the oldest completed line, up to `count` bytes, which
    /// [`Tty::read`] would take, without taking it; `None` without a line.
    pub(in crate::core) fn peek(&self, count: usize) -> (r: Option<Vec<u8>>)
        requires
            self.wf(),
        ensures
            match r {
                None => self.lines().len() == 0,
                Some(bytes) => {
                    let first = self.lines()[0];
                    &&& self.lines().len() > 0
                    &&& bytes@ == if count >= first.len() {
                        first
                    } else {
                        first.take(count as int)
                    }
                },
            },
    {
        if self.lines.len() == 0 {
            return None;
        }
        let first = &self.lines[0];
        let n = if count >= first.len() {
            first.len()
        } else {
            count
        };
        let mut out = Vec::new();
        let mut i: usize = 0;
        while i < n
            invariant
                i <= n <= first@.len(),
                out@ == first@.take(i as int),
            decreases n - i,
        {
            out.push(first[i]);
            i += 1;
            assert(out@ =~= first@.take(i as int));
        }
        proof {
            assert(self.lines()[0] == first@);
            if count >= first@.len() {
                assert(first@.take(n as int) =~= first@);
            }
        }
        Some(out)
    }

    /// Whether a completed line waits for `read`.
    pub(in crate::core) fn has_line(&self) -> (r: bool)
        requires
            self.wf(),
        ensures
            r == (self.lines().len() > 0),
    {
        self.lines.len() > 0
    }

    /// Writes `bytes` to the terminal, as a program's `write` does: returns
    /// what [`out`] sends, and moves the columns as it says. Nothing else
    /// changes.
    pub(in crate::core) fn output(&mut self, bytes: &[u8]) -> (sent: Vec<u8>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            ({
                let (s, col, canon) = out(
                    old(self).settings(),
                    old(self).column(),
                    old(self).canon(),
                    bytes@,
                );
                &&& sent@ == s
                &&& final(self).column() == col
                &&& final(self).canon() == canon
            }),
            final(self).settings() == old(self).settings(),
            final(self).window() == old(self).window(),
            final(self).line() == old(self).line(),
            final(self).lines() == old(self).lines(),
            final(self).cooked() == old(self).cooked(),
            final(self).taken() == old(self).taken(),
    {
        let (sent, col, canon) = process(self.termios, self.column, self.canon_column, bytes);
        self.column = col;
        self.canon_column = canon;
        sent
    }

    /// Completes the line being edited: it joins the completed lines, and
    /// the record of cooked bytes.
    fn complete(&mut self)
        requires
            old(self).held == flat(old(self).lines()).len(),
            old(self).held + old(self).line@.len() <= N_TTY_BUF_SIZE,
            old(self).lines@.len() < MAX_LINES,
            old(self).cooked@ == old(self).taken@ + flat(old(self).lines()),
        ensures
            final(self).wf(),
            final(self).line().len() == 0,
            final(self).lines() == old(self).lines().push(old(self).line()),
            final(self).settings() == old(self).settings(),
            final(self).window() == old(self).window(),
            final(self).taken() == old(self).taken(),
            final(self).cooked() == old(self).cooked() + old(self).line(),
            final(self).column() == old(self).column(),
            final(self).canon() == old(self).canon(),
    {
        let mut line = Vec::new();
        core::mem::swap(&mut line, &mut self.line);
        let ghost done = line@;
        self.held += line.len();
        self.lines.push(line);
        proof {
            assert(self.lines() =~= old(self).lines().push(done));
            lemma_flat_push(old(self).lines(), done);
            self.cooked = Ghost(self.cooked@ + done);
            assert(self.cooked@ =~= self.taken@ + flat(self.lines()));
        }
    }

    /// Takes the start of the oldest completed line, up to `count` bytes,
    /// for a `read` in canonical mode: at most one line. `None` when there
    /// is no completed line, which changes nothing. An empty line, an end
    /// of file, gives no byte and is taken.
    pub(in crate::core) fn read(&mut self, count: usize) -> (r: Option<Vec<u8>>)
        requires
            old(self).wf(),
            count > 0,
        ensures
            final(self).wf(),
            final(self).settings() == old(self).settings(),
            final(self).window() == old(self).window(),
            final(self).line() == old(self).line(),
            final(self).cooked() == old(self).cooked(),
            final(self).column() == old(self).column(),
            final(self).canon() == old(self).canon(),
            match r {
                None => old(self).lines().len() == 0 && final(self).lines() == old(self).lines()
                    && final(self).taken() == old(self).taken(),
                Some(bytes) => {
                    let first = old(self).lines()[0];
                    &&& old(self).lines().len() > 0
                    &&& bytes@ == if count >= first.len() {
                        first
                    } else {
                        first.take(count as int)
                    }
                    &&& final(self).lines() == if count >= first.len() {
                        old(self).lines().drop_first()
                    } else {
                        old(self).lines().update(0, first.skip(count as int))
                    }
                    &&& final(self).taken() == old(self).taken() + bytes@
                },
            },
    {
        if self.lines.len() == 0 {
            return None;
        }
        let ghost before = self.lines();
        let first = self.lines.remove(0);
        let ghost first_view = first@;
        proof {
            assert(first_view == before[0]);
            assert(flat(before) == before[0] + flat(before.drop_first()));
            assert(self.lines() =~= before.drop_first());
        }
        if count >= first.len() {
            self.held -= first.len();
            proof {
                self.taken = Ghost(self.taken@ + first_view);
                assert(self.cooked@ =~= self.taken@ + flat(self.lines()));
            }
            return Some(first);
        }
        let mut taken = Vec::new();
        let mut rest = Vec::new();
        let mut i: usize = 0;
        while i < first.len()
            invariant
                i <= first@.len(),
                count < first@.len(),
                taken@ == first@.take(
                    if i <= count {
                        i as int
                    } else {
                        count as int
                    },
                ),
                rest@ == if i <= count {
                    Seq::empty()
                } else {
                    first@.subrange(count as int, i as int)
                },
            decreases first@.len() - i,
        {
            if i < count {
                taken.push(first[i]);
            } else {
                rest.push(first[i]);
            }
            i += 1;
            proof {
                if i <= count {
                    assert(taken@ =~= first@.take(i as int));
                } else {
                    assert(rest@ =~= first@.subrange(count as int, i as int));
                }
            }
        }
        let ghost rest_view = rest@;
        self.held -= count;
        self.lines.insert(0, rest);
        proof {
            assert(rest_view =~= first_view.skip(count as int));
            assert(self.lines() =~= before.update(0, rest_view));
            assert(flat(self.lines()) == rest_view + flat(before.drop_first())) by {
                assert(self.lines().drop_first() =~= before.drop_first());
            }
            self.taken = Ghost(self.taken@ + taken@);
            assert(first_view =~= taken@ + rest_view);
            assert(self.cooked@ =~= self.taken@ + flat(self.lines()));
        }
        Some(taken)
    }

    /// Discards the line being edited and every completed line, which
    /// count as taken.
    pub(in crate::core) fn flush(&mut self)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).line().len() == 0,
            final(self).lines().len() == 0,
            final(self).settings() == old(self).settings(),
            final(self).window() == old(self).window(),
            final(self).cooked() == old(self).cooked(),
            final(self).taken() == old(self).taken() + flat(old(self).lines()),
            final(self).column() == old(self).column(),
            final(self).canon() == old(self).canon(),
    {
        let ghost discarded = flat(self.lines());
        self.line = Vec::new();
        self.lines = Vec::new();
        self.held = 0;
        proof {
            self.taken = Ghost(self.taken@ + discarded);
            assert(self.lines() =~= Seq::<Seq<u8>>::empty());
            assert(self.cooked@ =~= self.taken@ + flat(self.lines()));
        }
    }
}

/// [`erased`] of `line`, computed.
fn erase_count(t: Termios, line: &[u8]) -> (r: usize)
    ensures
        r == erased(t, line@),
        r <= line@.len(),
{
    let len = line.len();
    let utf8 = t.iflag & IUTF8 != 0;
    let mut k: usize = 0;
    assert(line@.take(len as int) =~= line@);
    while k < len && utf8 && line[len - 1 - k] & 0xc0 == 0x80
        invariant
            k <= len == line@.len(),
            utf8 == (t.iflag & IUTF8 != 0),
            trailing(t, line@) == k + trailing(t, line@.take(len - k)),
        decreases len - k,
    {
        proof {
            let p = line@.take(len - k);
            assert(p.last() == line@[len - 1 - k]);
            assert(p.drop_last() =~= line@.take(len - k - 1));
        }
        k += 1;
    }
    proof {
        let p = line@.take(len - k);
        if k < len {
            assert(p.last() == line@[len - 1 - k]);
        } else {
            assert(p =~= Seq::<u8>::empty());
        }
        assert(line@.take(len as int) =~= line@);
    }
    if k >= len {
        0
    } else {
        k + 1
    }
}

/// Appends [`echo_char`] of `c` to `out`.
fn push_echo(out: &mut Vec<u8>, t: Termios, c: u8)
    ensures
        final(out)@ == old(out)@ + echo_char(t, c),
{
    if t.lflag & ECHOCTL != 0 && (c < SPACE || c == DEL || (0x80 <= c && c <= 0x9f)) && c != TAB {
        out.push(CARET);
        out.push(c ^ 0x40);
    } else {
        out.push(c);
    }
    proof {
        assert(final(out)@ =~= old(out)@ + echo_char(t, c));
    }
}

/// Appends [`rubout`] of the first `n` bytes of `line` to `out`: what
/// erasing byte `n - 1` writes.
fn push_rubout(out: &mut Vec<u8>, t: Termios, canon: u32, line: &[u8], n: usize)
    requires
        1 <= n <= line@.len(),
        n <= N_TTY_BUF_SIZE,
    ensures
        final(out)@ == old(out)@ + rubout(t, canon, line@.take(n as int)),
{
    let ghost start = out@;
    let c = line[n - 1];
    proof {
        assert(line@.take(n as int).last() == c);
        assert(line@.take(n as int).drop_last() =~= line@.take(n - 1));
    }
    let ctl = c < SPACE || c == DEL || (0x80 <= c && c <= 0x9f);
    if c == TAB {
        // The columns since the previous tab, or the line's start.
        let mut cols: usize = 0;
        let mut after_tab = false;
        let mut i = n - 1;
        loop
            invariant_except_break
                !after_tab,
            invariant
                i <= n - 1,
                n <= line@.len(),
                n <= N_TTY_BUF_SIZE,
                cols <= 2 * (n - 1 - i),
                cols + cols_since_tab(t, line@.take(i as int)) == cols_since_tab(
                    t,
                    line@.take(n - 1),
                ),
                has_tab(line@.take(n - 1)) == has_tab(line@.take(i as int)),
            ensures
                cols == cols_since_tab(t, line@.take(n - 1)),
                cols <= 2 * N_TTY_BUF_SIZE,
                after_tab == has_tab(line@.take(n - 1)),
            decreases i,
        {
            if i == 0 {
                proof {
                    assert(line@.take(0) =~= Seq::<u8>::empty());
                }
                break;
            }
            let b = line[i - 1];
            proof {
                assert(line@.take(i as int).drop_last() =~= line@.take(i - 1));
                assert(line@.take(i as int).last() == b);
            }
            if b == TAB {
                proof {
                    assert(cols_since_tab(t, line@.take(i as int)) == 0);
                    assert(has_tab(line@.take(i as int)));
                }
                after_tab = true;
                break;
            }
            if b < SPACE || b == DEL || (0x80 <= b && b <= 0x9f) {
                if t.lflag & ECHOCTL != 0 {
                    cols += 2;
                }
            } else if !(t.iflag & IUTF8 != 0 && b & 0xc0 == 0x80) {
                cols += 1;
            }
            i -= 1;
        }
        let cols: u64 = if after_tab {
            cols as u64
        } else {
            cols as u64 + canon as u64
        };
        let back = (8 - cols % 8) as usize;
        let mut k: usize = 0;
        while k < back
            invariant
                k <= back,
                out@ == start + Seq::new(k as nat, |j: int| BS),
            decreases back - k,
        {
            out.push(BS);
            k += 1;
            assert(out@ =~= start + Seq::new(k as nat, |j: int| BS));
        }
    } else if (ctl && t.lflag & ECHOCTL == 0) || (!ctl && t.iflag & IUTF8 != 0 && c & 0xc0
        == 0x80) {
    } else {
        out.push(BS);
        out.push(SPACE);
        out.push(BS);
        if ctl {
            out.push(BS);
            out.push(SPACE);
            out.push(BS);
        }
    }
    proof {
        assert(out@ =~= start + rubout(t, canon, line@.take(n as int)));
    }
}

/// [`out_char`] of `c`, computed.
fn process_char(t: Termios, col: u32, canon: u32, c: u8, sent: &mut Vec<u8>) -> (r: (u32, u32))
    ensures
        ({
            let (more, c2, k2) = out_char(t, col, canon, c);
            &&& final(sent)@ == old(sent)@ + more
            &&& r == (c2, k2)
        }),
{
    let o = t.oflag;
    let add = |n: u32| -> (r: u32)
        ensures
            r == add_col(col, n as nat),
        {
            if col > u32::MAX - n {
                u32::MAX
            } else {
                col + n
            }
        };
    let r = if o & OPOST == 0 {
        sent.push(c);
        (col, canon)
    } else if c == NL {
        let col1 = if o & ONLRET != 0 {
            0
        } else {
            col
        };
        if o & ONLCR != 0 {
            sent.push(CR);
            sent.push(NL);
            (0, 0)
        } else {
            sent.push(NL);
            (col1, col1)
        }
    } else if c == CR {
        if o & ONOCR != 0 && col == 0 {
            (col, canon)
        } else if o & OCRNL != 0 {
            sent.push(NL);
            if o & ONLRET != 0 {
                (0, 0)
            } else {
                (col, canon)
            }
        } else {
            sent.push(CR);
            (0, 0)
        }
    } else if c == TAB {
        sent.push(TAB);
        (add(8 - col % 8), canon)
    } else if c == BS {
        sent.push(BS);
        (
            if col > 0 {
                col - 1
            } else {
                0
            },
            canon,
        )
    } else if c < SPACE || c == DEL || (0x80 <= c && c <= 0x9f) {
        sent.push(c);
        (col, canon)
    } else {
        sent.push(
            if o & OLCUC != 0 && 0x61 <= c && c <= 0x7a {
                c - 0x20
            } else {
                c
            },
        );
        (
            if t.iflag & IUTF8 != 0 && c & 0xc0 == 0x80 {
                col
            } else {
                add(1)
            },
            canon,
        )
    };
    proof {
        let (more, _, _) = out_char(t, col, canon, c);
        assert(final(sent)@ =~= old(sent)@ + more);
    }
    r
}

/// [`out`] of `s`, computed.
fn process(t: Termios, col: u32, canon: u32, s: &[u8]) -> (r: (Vec<u8>, u32, u32))
    ensures
        (r.0@, r.1, r.2) == out(t, col, canon, s@),
{
    let mut sent = Vec::new();
    let (mut c, mut k) = (col, canon);
    let mut i: usize = 0;
    while i < s.len()
        invariant
            i <= s@.len(),
            (sent@, c, k) == out(t, col, canon, s@.take(i as int)),
        decreases s@.len() - i,
    {
        proof {
            assert(s@.take(i + 1).drop_last() =~= s@.take(i as int));
            assert(s@.take(i + 1).last() == s@[i as int]);
        }
        let (c2, k2) = process_char(t, c, k, s[i], &mut sent);
        c = c2;
        k = k2;
        i += 1;
    }
    proof {
        assert(s@.take(i as int) =~= s@);
    }
    (sent, c, k)
}

} // verus!

#[cfg(test)]
mod tests {
    use super::*;

    /// Types `bytes`, and returns everything echoed.
    fn type_in(tty: &mut Tty, bytes: &[u8]) -> Vec<u8> {
        bytes.iter().flat_map(|&c| tty.input(c)).collect()
    }

    #[test]
    fn enter_completes_a_line_echoed_with_a_carriage_return() {
        let mut tty = Tty::new();
        assert_eq!(type_in(&mut tty, b"abc"), b"abc");
        assert_eq!(tty.read(100), None);
        // Enter sends a carriage return, read as a newline.
        assert_eq!(type_in(&mut tty, b"\r"), b"\r\n");
        assert_eq!(tty.read(100), Some(b"abc\n".to_vec()));
        assert_eq!(tty.read(100), None);
    }

    #[test]
    fn erase_and_kill_edit_the_line() {
        let mut tty = Tty::new();
        assert_eq!(type_in(&mut tty, b"ab\x7fc"), b"ab\x08 \x08c");
        // A control character takes two columns, `^A`, and two to erase.
        assert_eq!(type_in(&mut tty, b"\x01\x7f"), b"^A\x08 \x08\x08 \x08");
        // Erasing an empty line does nothing; 0x08 is no erase character.
        assert_eq!(type_in(&mut tty, b"\x08"), b"^H");
        assert_eq!(
            type_in(&mut tty, b"\x15"),
            b"\x08 \x08\x08 \x08\x08 \x08\x08 \x08"
        );
        assert_eq!(type_in(&mut tty, b"\x7fd\r"), b"d\r\n");
        assert_eq!(tty.read(100), Some(b"d\n".to_vec()));
    }

    #[test]
    fn erasing_a_tab_backs_up_to_where_it_began() {
        let mut tty = Tty::new();
        // `a` takes column 0, so the tab takes columns 1 to 7: seven
        // backspaces.
        assert_eq!(
            type_in(&mut tty, b"a\t\x7f"),
            b"a\t\x08\x08\x08\x08\x08\x08\x08"
        );
        assert_eq!(type_in(&mut tty, b"b\r"), b"b\r\n");
        assert_eq!(tty.read(100), Some(b"ab\n".to_vec()));
        // A tab right after a tab takes all 8 columns; `^A` counts as two.
        assert_eq!(
            type_in(&mut tty, b"\t\t\x7f"),
            b"\t\t\x08\x08\x08\x08\x08\x08\x08\x08"
        );
        assert_eq!(
            type_in(&mut tty, b"\x15\x01\t\x7f"),
            b"\x08\x08\x08\x08\x08\x08\x08\x08^A\t\x08\x08\x08\x08\x08\x08"
        );
    }

    #[test]
    fn a_tab_after_a_prompt_erases_from_where_the_line_began() {
        let mut tty = Tty::new();
        // A prompt leaves the output at column 2, where the line begins:
        // the tab takes columns 2 to 7, six of them.
        assert_eq!(tty.output(b"$ "), b"$ ");
        assert_eq!(type_in(&mut tty, b"\t\x7f"), b"\t\x08\x08\x08\x08\x08\x08");
        // After a newline the next line begins at column 0 again.
        assert_eq!(type_in(&mut tty, b"x\r"), b"x\r\n");
        assert_eq!(
            type_in(&mut tty, b"\t\x7f"),
            b"\t\x08\x08\x08\x08\x08\x08\x08\x08"
        );
    }

    #[test]
    fn with_iutf8_an_erase_takes_back_a_whole_character() {
        let mut tty = Tty::new();
        let mut t = tty.get_termios();
        t.iflag |= IUTF8;
        tty.set_termios(t);
        tty.output(b"$ ");
        // `é`, two bytes, takes one column: the tab starts at column 3 and
        // takes five.
        assert_eq!(
            type_in(&mut tty, b"\xc3\xa9\t\x7f"),
            b"\xc3\xa9\t\x08\x08\x08\x08\x08"
        );
        // One erase takes back both bytes of `é`, as one column.
        assert_eq!(type_in(&mut tty, b"\x7fx\r"), b"\x08 \x08x\r\n");
        assert_eq!(tty.read(100), Some(b"x\n".to_vec()));
        // A line of only a continuation byte: nothing to erase.
        assert_eq!(type_in(&mut tty, b"\xa9\x7f\r"), b"\xa9\r\n");
        assert_eq!(tty.read(100), Some(b"\xa9\n".to_vec()));
    }

    #[test]
    fn output_is_processed_as_linux_does() {
        let mut tty = Tty::new();
        assert_eq!(tty.output(b"a\nb\n"), b"a\r\nb\r\n");
        // 0x80 to 0x9f are control characters, echoed with `^`.
        assert_eq!(type_in(&mut tty, &[0x85]), [CARET, 0xc5]);
        // A fresh terminal, at column 0.
        let mut tty = Tty::new();
        let mut t = tty.get_termios();
        t.oflag |= OCRNL | ONOCR | OLCUC;
        tty.set_termios(t);
        // At column 0, ONOCR drops a carriage return; elsewhere OCRNL makes
        // it a newline. OLCUC sends lowercase as uppercase.
        assert_eq!(tty.output(b"\r"), b"");
        assert_eq!(tty.output(b"ab\r"), b"AB\n");
        t.oflag &= !OPOST;
        tty.set_termios(t);
        assert_eq!(tty.output(b"ab\n"), b"ab\n");
    }

    #[test]
    fn kill_echoes_as_its_flags_say() {
        let mut tty = Tty::new();
        let mut t = tty.get_termios();
        // An empty line: nothing to kill, nothing echoed.
        assert_eq!(type_in(&mut tty, b"\x15"), b"");
        // Without ECHOK: the kill character, and no newline.
        t.lflag &= !ECHOK;
        tty.set_termios(t);
        assert_eq!(type_in(&mut tty, b"ab\x15"), b"ab^U");
        // With ECHOK, without ECHOKE: then a newline.
        t.lflag |= ECHOK;
        t.lflag &= !ECHOKE;
        tty.set_termios(t);
        assert_eq!(type_in(&mut tty, b"ab\x15"), b"ab^U\r\n");
        // Without ECHOCTL, a control character takes no column to erase.
        t.lflag &= !ECHOCTL;
        tty.set_termios(t);
        assert_eq!(type_in(&mut tty, b"\x01\x7f"), b"\x01");
    }

    #[test]
    fn end_of_file_completes_a_line_without_itself() {
        let mut tty = Tty::new();
        assert_eq!(type_in(&mut tty, b"abc\x04\x04"), b"abc");
        assert_eq!(tty.read(100), Some(b"abc".to_vec()));
        // An empty line: the end of file, read as no byte.
        assert_eq!(tty.read(100), Some(vec![]));
        assert_eq!(tty.read(100), None);
    }

    #[test]
    fn a_read_takes_at_most_one_line_and_the_rest_waits() {
        let mut tty = Tty::new();
        type_in(&mut tty, b"hello\rworld\r");
        assert_eq!(tty.read(3), Some(b"hel".to_vec()));
        assert_eq!(tty.read(100), Some(b"lo\n".to_vec()));
        assert_eq!(tty.read(100), Some(b"world\n".to_vec()));
        type_in(&mut tty, b"x\r");
        tty.flush();
        assert_eq!(tty.read(100), None);
    }

    #[test]
    fn a_full_buffer_drops_bytes_but_keeps_room_for_the_line_s_end() {
        let mut tty = Tty::new();
        let echoed = type_in(&mut tty, &[b'a'; N_TTY_BUF_SIZE]);
        assert_eq!(echoed.len(), N_TTY_BUF_SIZE - 1);
        assert_eq!(type_in(&mut tty, b"\r"), b"\r\n");
        assert_eq!(tty.read(N_TTY_BUF_SIZE).unwrap().len(), N_TTY_BUF_SIZE);
    }

    #[test]
    fn non_canonical_mode_gives_each_byte_at_once() {
        let mut tty = Tty::new();
        let mut t = tty.get_termios();
        t.lflag &= !(ICANON | ECHO);
        tty.set_termios(t);
        // Erase and end of file are data; nothing is echoed; a carriage
        // return still becomes a newline.
        assert_eq!(type_in(&mut tty, b"a\x7f\x04\r"), b"");
        for byte in [b'a', 0x7f, 0x04, b'\n'] {
            assert_eq!(tty.read(10), Some(vec![byte]));
        }
        assert_eq!(tty.read(10), None);
        // With echo, each byte echoes as it would in canonical mode.
        t.lflag |= ECHO;
        tty.set_termios(t);
        assert_eq!(type_in(&mut tty, b"x\x01"), b"x^A");
    }

    #[test]
    fn leaving_canonical_mode_makes_the_line_being_edited_readable() {
        let mut tty = Tty::new();
        type_in(&mut tty, b"ab");
        assert!(!tty.has_line());
        let mut t = tty.get_termios();
        t.lflag &= !ICANON;
        tty.set_termios(t);
        // It is readable at once, before another byte.
        assert_eq!(tty.read(10), Some(b"ab".to_vec()));
        type_in(&mut tty, b"c");
        assert_eq!(tty.read(10), Some(b"c".to_vec()));
        // Going back to canonical mode leaves nothing being edited behind.
        t.lflag |= ICANON;
        tty.set_termios(t);
        assert!(!tty.has_line());
    }

    #[test]
    fn non_canonical_enter_echoes_a_newline_and_ctrl_j_a_caret() {
        let mut tty = Tty::new();
        let mut t = tty.get_termios();
        t.lflag &= !ICANON;
        tty.set_termios(t);
        // Enter is a carriage return, which ICRNL makes a newline; ONLCR
        // sends it as a carriage return and a newline.
        assert_eq!(tty.feed(b"\r").0, b"\r\n");
        assert_eq!(tty.feed(b"\n").0, b"^J");
        assert_eq!(tty.read(10), Some(b"\n".to_vec()));
        assert_eq!(tty.read(10), Some(b"\n".to_vec()));
    }

    #[test]
    fn a_signal_character_raises_its_signal_and_discards_what_was_typed() {
        let mut tty = Tty::new();
        // A completed line and one being edited, then Ctrl-C: echoed as ^C,
        // SIGINT raised, and both discarded.
        assert_eq!(
            tty.feed(b"ab\rcd\x03ef"),
            (b"ab\r\ncd^Cef".to_vec(), vec![2])
        );
        assert_eq!(tty.line, b"ef");
        assert!(!tty.has_line());
        // Ctrl-\ and Ctrl-Z raise SIGQUIT and SIGTSTP.
        assert_eq!(tty.feed(b"\x1c\x1a").1, vec![3, 20]);
        // With NOFLSH, nothing is discarded.
        let mut t = tty.get_termios();
        t.lflag |= NOFLSH;
        tty.set_termios(t);
        tty.feed(b"gh\r\x03");
        assert_eq!(tty.read(10), Some(b"gh\n".to_vec()));
        // Without ISIG, or with the character set to 0, the byte is
        // ordinary; non-canonical mode keeps ISIG.
        t.lflag &= !ISIG;
        tty.set_termios(t);
        assert_eq!(tty.feed(b"\x03"), (b"^C".to_vec(), vec![]));
        t.lflag |= ISIG;
        t.cc[VINTR] = 0;
        tty.set_termios(t);
        assert_eq!(tty.feed(b"\x03").1, vec![]);
        t.cc[VINTR] = 3;
        t.lflag &= !ICANON;
        tty.set_termios(t);
        assert_eq!(tty.feed(b"\x03").1, vec![2]);
    }
}
