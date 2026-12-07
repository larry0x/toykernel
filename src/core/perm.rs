//! File permissions: whether a process may read, write, or execute a file,
//! by its mode bits and owner, as Linux's `generic_permission` decides.

use vstd::prelude::*;

verus! {

/// The file type bits of a mode, and the types.
pub const S_IFMT: u32 = 0o170000;

pub const S_IFDIR: u32 = 0o040000;

pub const S_IFREG: u32 = 0o100000;

pub const S_IFLNK: u32 = 0o120000;

pub const S_IFCHR: u32 = 0o020000;

pub const S_IFIFO: u32 = 0o010000;

/// What an access asks for, as Linux numbers it.
pub const MAY_EXEC: u32 = 1;

pub const MAY_WRITE: u32 = 2;

pub const MAY_READ: u32 = 4;

/// The IDs a permission check uses: the effective user and group IDs.
/// shortcut: no supplementary groups; add them when a syscall sets them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Creds {
    pub uid: u32,
    pub gid: u32,
}

/// The three permission bits that apply to `creds`: the owner's if it owns
/// the file, otherwise the group's if it is in the file's group, otherwise
/// the others'. The owner's bits apply to the owner even when the group's or
/// the others' would allow more.
pub open spec fn class_bits(mode: u32, owner: u32, group: u32, creds: Creds) -> u32 {
    if creds.uid == owner {
        (mode >> 6u32) & 7
    } else if creds.gid == group {
        (mode >> 3u32) & 7
    } else {
        mode & 7
    }
}

/// Whether `creds` may access a file of mode `mode`, owned by `owner` and
/// `group`, as `mask` asks (`MAY_READ`, `MAY_WRITE`, `MAY_EXEC`, combined).
/// The bits that apply must allow everything asked; or the user is root,
/// who may do anything to a directory, and anything to another file but
/// execute it when no execute bit is set.
pub open spec fn permitted(mode: u32, owner: u32, group: u32, creds: Creds, mask: u32) -> bool {
    let is_dir = mode & S_IFMT == S_IFDIR;
    ||| mask & !class_bits(mode, owner, group, creds) & 7 == 0
    ||| creds.uid == 0 && (is_dir || mask & MAY_EXEC == 0 || mode & 0o111 != 0)
}

/// [`permitted`], computed.
pub(in crate::core) fn permission(mode: u32, owner: u32, group: u32, creds: Creds, mask: u32) -> (r:
    bool)
    ensures
        r == permitted(mode, owner, group, creds, mask),
{
    let bits = if creds.uid == owner {
        (mode >> 6u32) & 7
    } else if creds.gid == group {
        (mode >> 3u32) & 7
    } else {
        mode & 7
    };
    if mask & !bits & 7 == 0 {
        return true;
    }
    let is_dir = mode & S_IFMT == S_IFDIR;
    creds.uid == 0 && (is_dir || mask & MAY_EXEC == 0 || mode & 0o111 != 0)
}

/// Clearing permission bits never grants access: a mode `fewer`, of the same
/// type as `mode` and with no bit `mode` lacks, permits nothing `mode` does
/// not.
pub proof fn lemma_fewer_bits_permit_less(
    mode: u32,
    fewer: u32,
    owner: u32,
    group: u32,
    creds: Creds,
    mask: u32,
)
    requires
        fewer & S_IFMT == mode & S_IFMT,
        fewer & !mode == 0,
        permitted(fewer, owner, group, creds, mask),
    ensures
        permitted(mode, owner, group, creds, mask),
{
    let shift: u32 = if creds.uid == owner {
        6
    } else if creds.gid == group {
        3
    } else {
        0
    };
    assert(class_bits(fewer, owner, group, creds) == (fewer >> shift) & 7 && class_bits(
        mode,
        owner,
        group,
        creds,
    ) == (mode >> shift) & 7) by {
        if shift == 0 {
            assert(fewer >> 0u32 == fewer && mode >> 0u32 == mode) by (bit_vector);
        }
    }
    assert(((mask & !((fewer >> shift) & 7) & 7) == 0 ==> (mask & !((mode >> shift) & 7) & 7) == 0)
        && (fewer & 0o111 != 0 ==> mode & 0o111 != 0)) by (bit_vector)
        requires
            fewer & !mode == 0,
    ;
}

} // verus!

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: Creds = Creds { uid: 0, gid: 0 };
    const ALICE: Creds = Creds {
        uid: 1000,
        gid: 1000,
    };
    const BOB: Creds = Creds {
        uid: 1001,
        gid: 1000,
    };
    const EVE: Creds = Creds {
        uid: 1002,
        gid: 1002,
    };

    #[test]
    fn owner_group_and_others_each_get_their_bits() {
        // rw-r----- alice:alice
        let mode = S_IFREG | 0o640;
        assert!(permission(mode, 1000, 1000, ALICE, MAY_READ | MAY_WRITE));
        assert!(permission(mode, 1000, 1000, BOB, MAY_READ));
        assert!(!permission(mode, 1000, 1000, BOB, MAY_WRITE));
        assert!(!permission(mode, 1000, 1000, EVE, MAY_READ));
    }

    #[test]
    fn the_owners_bits_bind_the_owner() {
        // ---rwxrwx: everyone but the owner may read.
        let mode = S_IFREG | 0o077;
        assert!(!permission(mode, 1000, 1000, ALICE, MAY_READ));
        assert!(permission(mode, 1000, 1000, BOB, MAY_READ));
    }

    #[test]
    fn root_needs_an_execute_bit_to_execute() {
        assert!(permission(S_IFREG, 1000, 1000, ROOT, MAY_READ | MAY_WRITE));
        assert!(!permission(S_IFREG | 0o644, 1000, 1000, ROOT, MAY_EXEC));
        assert!(permission(S_IFREG | 0o001, 1000, 1000, ROOT, MAY_EXEC));
        // A directory: root may search it, bits or none.
        assert!(permission(S_IFDIR, 1000, 1000, ROOT, MAY_EXEC));
    }
}
