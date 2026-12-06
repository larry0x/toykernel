//! The initial stack of a new process, as Linux lays it out and the C
//! library's start code reads it.
//!
//! From the stack pointer up: the argument count; a pointer to each argument
//! string, then a null pointer; a pointer to each environment string, then a
//! null pointer; the auxiliary vector, pairs of a type and a value, ending
//! with the type `AT_NULL`; then, at the top, the bytes those pointers point
//! to.

use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

/// Auxiliary vector types, from Linux.
pub const AT_NULL: u64 = 0;

pub const AT_PHDR: u64 = 3;

pub const AT_PHENT: u64 = 4;

pub const AT_PHNUM: u64 = 5;

pub const AT_PAGESZ: u64 = 6;

pub const AT_BASE: u64 = 7;

pub const AT_FLAGS: u64 = 8;

pub const AT_ENTRY: u64 = 9;

pub const AT_UID: u64 = 11;

pub const AT_EUID: u64 = 12;

pub const AT_GID: u64 = 13;

pub const AT_EGID: u64 = 14;

pub const AT_HWCAP: u64 = 16;

pub const AT_CLKTCK: u64 = 17;

pub const AT_SECURE: u64 = 23;

pub const AT_RANDOM: u64 = 25;

pub const AT_EXECFN: u64 = 31;

/// The top of a new process's stack, laid out.
pub struct StackImage {
    /// The stack pointer: the address of `words[0]`.
    pub sp: u64,
    /// The words from `sp` up: counts, pointers, and the auxiliary vector.
    pub words: Vec<u64>,
    /// Where `bytes` go: above the words, below the stack's top.
    pub bytes_at: u64,
    /// The random bytes `AT_RANDOM` points to, then the strings.
    pub bytes: Vec<u8>,
}

/// Whether `bytes`, from `start`, hold `s` followed by a zero byte.
pub open spec fn string_at(bytes: Seq<u8>, start: int, s: Seq<u8>) -> bool {
    &&& 0 <= start
    &&& start + s.len() < bytes.len()
    &&& bytes.subrange(start, start + s.len()) == s
    &&& bytes[start + s.len()] == 0
}

/// Appends `s` and a zero byte to `bytes`, and returns where `s` starts.
fn push_string(bytes: &mut Vec<u8>, s: &[u8]) -> (start: usize)
    requires
        old(bytes)@.len() + s@.len() + 1 <= usize::MAX,
    ensures
        start == old(bytes)@.len(),
        final(bytes)@ == old(bytes)@ + s@ + seq![0u8],
        string_at(final(bytes)@, start as int, s@),
{
    let start = bytes.len();
    let mut i: usize = 0;
    while i < s.len()
        invariant
            i <= s@.len(),
            start == old(bytes)@.len(),
            bytes@ == old(bytes)@ + s@.subrange(0, i as int),
        decreases s@.len() - i,
    {
        bytes.push(s[i]);
        i += 1;
        assert(bytes@ =~= old(bytes)@ + s@.subrange(0, i as int));
    }
    bytes.push(0);
    assert(s@.subrange(0, s@.len() as int) =~= s@);
    assert(bytes@ =~= old(bytes)@ + s@ + seq![0u8]);
    assert(bytes@.subrange(start as int, start + s@.len()) =~= s@);
    start
}

/// Appending to `bytes` keeps every string it held.
proof fn lemma_string_kept(bytes: Seq<u8>, more: Seq<u8>, start: int, s: Seq<u8>)
    requires
        string_at(bytes, start, s),
    ensures
        string_at(bytes + more, start, s),
{
    assert((bytes + more).subrange(start, start + s.len()) =~= bytes.subrange(
        start,
        start + s.len(),
    ));
}

/// Each argument and each environment string sits, zero-terminated, in
/// `bytes` where its start says.
pub open spec fn strings_placed(
    bytes: Seq<u8>,
    arg_starts: Seq<usize>,
    args: Seq<Vec<u8>>,
    env_starts: Seq<usize>,
    env: Seq<Vec<u8>>,
) -> bool {
    &&& arg_starts.len() == args.len()
    &&& env_starts.len() == env.len()
    &&& forall|j: int|
        0 <= j < args.len() ==> string_at(bytes, #[trigger] arg_starts[j] as int, args[j]@)
    &&& forall|j: int|
        0 <= j < env.len() ==> string_at(bytes, #[trigger] env_starts[j] as int, env[j]@)
}

/// The most bytes and words a stack image may hold: far more than the 32
/// arguments and 32 variables of 4 KiB each that the kernel allows.
pub const MAX_BYTES: usize = 0x10_0000;

pub const MAX_STRINGS: usize = 256;

/// Lays out the initial stack, below `top` and no lower than `bottom`, for
/// the arguments `args`, the environment `env`, and the auxiliary vector
/// `aux`, to which it adds `AT_RANDOM`, pointing to `random`, and
/// `AT_EXECFN`, pointing to the first argument. Returns `None` if it does not
/// fit.
pub(in crate::core) fn initial_stack(
    top: u64,
    bottom: u64,
    args: &[Vec<u8>],
    env: &[Vec<u8>],
    execfn: &[u8],
    aux: &[(u64, u64)],
    random: [u8; 16],
) -> (r: Option<StackImage>)
    requires
        bottom <= top,
        args@.len() >= 1,
    ensures
        r matches Some(image) ==> {
            let argc = args@.len() as int;
            let envc = env@.len() as int;
            let base = image.bytes_at as int;
            &&& image.sp % 16 == 0
            &&& bottom <= image.sp
            &&& image.sp + 8 * image.words@.len() <= image.bytes_at
            &&& image.words@.len() >= 2
            &&& image.bytes_at + image.bytes@.len() <= top
            &&& image.words@[0] == argc
            &&& forall|i: int|
                0 <= i < argc ==> string_at(
                    image.bytes@,
                    #[trigger] image.words@[1 + i] - base,
                    args@[i]@,
                )
            &&& image.words@[1 + argc] == 0
            &&& forall|i: int|
                0 <= i < envc ==> string_at(
                    image.bytes@,
                    #[trigger] image.words@[2 + argc + i] - base,
                    env@[i]@,
                )
            &&& image.words@[2 + argc + envc] == 0
            &&& forall|i: int|
                0 <= i < aux@.len() ==> image.words@[3 + argc + envc + 2 * i]
                    == #[trigger] aux@[i].0 && image.words@[4 + argc + envc + 2 * i] == aux@[i].1
            &&& image.words@[image.words@.len() - 2] == AT_NULL
            &&& image.words@[image.words@.len() - 4] == AT_EXECFN
            &&& string_at(image.bytes@, image.words@[image.words@.len() - 3] - base, execfn@)
        },
{
    if args.len() > MAX_STRINGS || env.len() > MAX_STRINGS || aux.len() > MAX_STRINGS {
        return None;
    }
    // The bytes: the random ones first, then each string, recording where
    // each starts.

    let mut bytes: Vec<u8> = Vec::new();
    let mut k: usize = 0;
    while k < 16
        invariant
            k <= 16,
            bytes@.len() == k,
        decreases 16 - k,
    {
        bytes.push(random[k]);
        k += 1;
    }
    let mut arg_starts: Vec<usize> = Vec::new();
    let mut i: usize = 0;
    while i < args.len()
        invariant
            i <= args@.len(),
            arg_starts@.len() == i,
            bytes@.len() <= MAX_BYTES,
            forall|j: int|
                0 <= j < i ==> string_at(bytes@, #[trigger] arg_starts@[j] as int, args@[j]@),
        decreases args@.len() - i,
    {
        if args[i].len() >= MAX_BYTES - bytes.len() {
            return None;
        }
        let ghost before = bytes@;
        let start = push_string(&mut bytes, args[i].as_slice());
        proof {
            assert forall|j: int| 0 <= j < i implies string_at(
                bytes@,
                #[trigger] arg_starts@[j] as int,
                args@[j]@,
            ) by {
                lemma_string_kept(
                    before,
                    args@[i as int]@ + seq![0u8],
                    arg_starts@[j] as int,
                    args@[j]@,
                );
                assert(before + args@[i as int]@ + seq![0u8] =~= before + (args@[i as int]@ + seq![
                    0u8,
                ]));
            }
        }
        arg_starts.push(start);
        i += 1;
    }
    let mut env_starts: Vec<usize> = Vec::new();
    let mut i: usize = 0;
    while i < env.len()
        invariant
            i <= env@.len(),
            env_starts@.len() == i,
            arg_starts@.len() == args@.len(),
            bytes@.len() <= MAX_BYTES,
            forall|j: int|
                0 <= j < args@.len() ==> string_at(
                    bytes@,
                    #[trigger] arg_starts@[j] as int,
                    args@[j]@,
                ),
            forall|j: int|
                0 <= j < i ==> string_at(bytes@, #[trigger] env_starts@[j] as int, env@[j]@),
        decreases env@.len() - i,
    {
        if env[i].len() >= MAX_BYTES - bytes.len() {
            return None;
        }
        let ghost before = bytes@;
        let start = push_string(&mut bytes, env[i].as_slice());
        proof {
            let more = env@[i as int]@ + seq![0u8];
            assert(before + env@[i as int]@ + seq![0u8] =~= before + more);
            assert forall|j: int| 0 <= j < args@.len() implies string_at(
                bytes@,
                #[trigger] arg_starts@[j] as int,
                args@[j]@,
            ) by {
                lemma_string_kept(before, more, arg_starts@[j] as int, args@[j]@);
            }
            assert forall|j: int| 0 <= j < i implies string_at(
                bytes@,
                #[trigger] env_starts@[j] as int,
                env@[j]@,
            ) by {
                lemma_string_kept(before, more, env_starts@[j] as int, env@[j]@);
            }
        }
        env_starts.push(start);
        i += 1;
    }
    // The program's file name, for AT_EXECFN.
    if execfn.len() >= MAX_BYTES - bytes.len() {
        return None;
    }
    let ghost before = bytes@;
    let execfn_start = push_string(&mut bytes, execfn);
    proof {
        let more = execfn@ + seq![0u8];
        assert(before + execfn@ + seq![0u8] =~= before + more);
        assert forall|j: int| 0 <= j < args@.len() implies string_at(
            bytes@,
            #[trigger] arg_starts@[j] as int,
            args@[j]@,
        ) by {
            lemma_string_kept(before, more, arg_starts@[j] as int, args@[j]@);
        }
        assert forall|j: int| 0 <= j < env@.len() implies string_at(
            bytes@,
            #[trigger] env_starts@[j] as int,
            env@[j]@,
        ) by {
            lemma_string_kept(before, more, env_starts@[j] as int, env@[j]@);
        }
    }

    // The bytes go at the top, their start aligned to 16; the words below,
    // with the stack pointer aligned to 16.
    let byte_count = bytes.len() as u64;
    // argc, the argument pointers and a null, the environment pointers and a
    // null, the auxiliary pairs, then the pairs AT_RANDOM, AT_EXECFN, and
    // AT_NULL.
    let word_count = (args.len() + env.len() + 2 * aux.len() + 9) as u64;
    if byte_count + 16 > top - bottom || 8 * word_count + 16 > top - bottom - byte_count - 16 {
        return None;
    }
    let bytes_at = (top - byte_count) & !15u64;
    proof {
        let unaligned = (top - byte_count) as u64;
        assert(bytes_at <= unaligned && unaligned - bytes_at < 16) by (bit_vector)
            requires
                bytes_at == unaligned & !15u64,
        ;
    }
    let sp = (bytes_at - 8 * word_count) & !15u64;
    proof {
        let unaligned = (bytes_at - 8 * word_count) as u64;
        assert(sp <= unaligned && unaligned - sp < 16 && sp % 16 == 0) by (bit_vector)
            requires
                sp == unaligned & !15u64,
        ;
    }

    let mut words: Vec<u64> = Vec::new();
    words.push(args.len() as u64);
    let mut i: usize = 0;
    while i < args.len()
        invariant
            i <= args@.len(),
            strings_placed(bytes@, arg_starts@, args@, env_starts@, env@),
            arg_starts@.len() == args@.len(),
            words@.len() == 1 + i,
            words@[0] == args@.len(),
            forall|j: int| 0 <= j < i ==> #[trigger] words@[1 + j] == bytes_at + arg_starts@[j],
            forall|j: int| 0 <= j < args@.len() ==> arg_starts@[j] < bytes@.len(),
            bytes_at + bytes@.len() <= top,
        decreases args@.len() - i,
    {
        words.push(bytes_at + arg_starts[i] as u64);
        i += 1;
    }
    words.push(0);
    let mut i: usize = 0;
    while i < env.len()
        invariant
            i <= env@.len(),
            strings_placed(bytes@, arg_starts@, args@, env_starts@, env@),
            env_starts@.len() == env@.len(),
            words@.len() == 2 + args@.len() + i,
            words@[0] == args@.len(),
            forall|j: int|
                0 <= j < args@.len() ==> #[trigger] words@[1 + j] == bytes_at + arg_starts@[j],
            words@[1 + args@.len() as int] == 0,
            forall|j: int|
                0 <= j < i ==> #[trigger] words@[2 + args@.len() as int + j] == bytes_at
                    + env_starts@[j],
            forall|j: int| 0 <= j < env@.len() ==> env_starts@[j] < bytes@.len(),
            bytes_at + bytes@.len() <= top,
        decreases env@.len() - i,
    {
        words.push(bytes_at + env_starts[i] as u64);
        i += 1;
    }
    words.push(0);
    let mut i: usize = 0;
    while i < aux.len()
        invariant
            i <= aux@.len(),
            strings_placed(bytes@, arg_starts@, args@, env_starts@, env@),
            words@.len() == 3 + args@.len() + env@.len() + 2 * i,
            words@[0] == args@.len(),
            forall|j: int|
                0 <= j < args@.len() ==> #[trigger] words@[1 + j] == bytes_at + arg_starts@[j],
            words@[1 + args@.len() as int] == 0,
            forall|j: int|
                0 <= j < env@.len() ==> #[trigger] words@[2 + args@.len() as int + j] == bytes_at
                    + env_starts@[j],
            words@[2 + args@.len() as int + env@.len() as int] == 0,
            forall|j: int|
                0 <= j < i ==> words@[3 + args@.len() as int + env@.len() as int + 2 * j]
                    == #[trigger] aux@[j].0 && words@[4 + args@.len() as int + env@.len() as int + 2
                    * j] == aux@[j].1,
        decreases aux@.len() - i,
    {
        let ghost before = words@;
        words.push(aux[i].0);
        words.push(aux[i].1);
        proof {
            let a = args@.len() as int;
            let e = env@.len() as int;
            assert forall|j: int| 0 <= j < i + 1 implies words@[3 + a + e + 2 * j]
                == #[trigger] aux@[j].0 && words@[4 + a + e + 2 * j] == aux@[j].1 by {
                if j < i {
                    assert(words@[3 + a + e + 2 * j] == before[3 + a + e + 2 * j]);
                    assert(words@[4 + a + e + 2 * j] == before[4 + a + e + 2 * j]);
                }
            }
        }
        i += 1;
    }
    let ghost w = words@;
    words.push(AT_RANDOM);
    words.push(bytes_at);
    words.push(AT_EXECFN);
    words.push(bytes_at + execfn_start as u64);
    words.push(AT_NULL);
    words.push(0);
    proof {
        // The last pushes leave every earlier word as it was.
        let a = args@.len() as int;
        let e = env@.len() as int;
        let base = bytes_at as int;
        assert forall|k: int| 0 <= k < w.len() implies #[trigger] words@[k] == w[k] by {}
        assert forall|j: int| 0 <= j < a implies string_at(
            bytes@,
            #[trigger] words@[1 + j] - base,
            args@[j]@,
        ) by {
            assert(words@[1 + j] == w[1 + j]);
        }
        assert forall|j: int| 0 <= j < e implies string_at(
            bytes@,
            #[trigger] words@[2 + a + j] - base,
            env@[j]@,
        ) by {
            assert(words@[2 + a + j] == w[2 + a + j]);
        }
        assert forall|j: int| 0 <= j < aux@.len() implies words@[3 + a + e + 2 * j]
            == #[trigger] aux@[j].0 && words@[4 + a + e + 2 * j] == aux@[j].1 by {
            assert(w[3 + a + e + 2 * j] == aux@[j].0 && w[4 + a + e + 2 * j] == aux@[j].1);
            assert(3 + a + e + 2 * j < w.len() && 4 + a + e + 2 * j < w.len());
            assert(words@[3 + a + e + 2 * j] == w[3 + a + e + 2 * j]);
            assert(words@[4 + a + e + 2 * j] == w[4 + a + e + 2 * j]);
        }
    }
    Some(StackImage { sp, words, bytes_at, bytes })
}

} // verus!

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(list: &[&str]) -> Vec<Vec<u8>> {
        list.iter().map(|s| s.as_bytes().to_vec()).collect()
    }

    /// The zero-terminated string at address `at` of the image.
    fn string(image: &StackImage, at: u64) -> &[u8] {
        let start = (at - image.bytes_at) as usize;
        let len = image.bytes[start..].iter().position(|&b| b == 0).unwrap();
        &image.bytes[start..start + len]
    }

    #[test]
    fn lays_out_the_stack_as_linux_does() {
        // The program's file name, for AT_EXECFN, need not be its first
        // argument.
        let args = strings(&["busybox", "echo", "hi"]);
        let env = strings(&["HOME=/"]);
        let aux = vec![(AT_PAGESZ, 4096)];
        let random = [7u8; 16];
        let image =
            initial_stack(0x1_0000, 0x8000, &args, &env, b"/bin/busybox", &aux, random).unwrap();
        assert_eq!(image.sp % 16, 0);
        assert!(image.sp + 8 * image.words.len() as u64 <= image.bytes_at);
        let w = &image.words;
        assert_eq!(w[0], 3);
        assert_eq!(string(&image, w[1]), b"busybox");
        assert_eq!(string(&image, w[2]), b"echo");
        assert_eq!(string(&image, w[3]), b"hi");
        assert_eq!(w[4], 0);
        assert_eq!(string(&image, w[5]), b"HOME=/");
        assert_eq!(w[6], 0);
        assert_eq!(&w[7..9], &[AT_PAGESZ, 4096]);
        assert_eq!(w[9], AT_RANDOM);
        assert_eq!(
            &image.bytes[(w[10] - image.bytes_at) as usize..][..16],
            &random
        );
        assert_eq!(
            (w[11], string(&image, w[12])),
            (AT_EXECFN, &b"/bin/busybox"[..])
        );
        assert_eq!(&w[13..], &[AT_NULL, 0]);
    }

    #[test]
    fn refuses_a_stack_too_small() {
        let args = strings(&["/bin/busybox"]);
        // 16 random bytes and 13 of string fit in 64 bytes; their 10 words
        // do not.
        assert!(initial_stack(0x1_0000, 0xffc0, &args, &[], b"", &[], [0; 16]).is_none());
    }
}
