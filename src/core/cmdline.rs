//! The kernel command line: what the first process runs, with which
//! arguments and environment, by Linux's rules (`init/main.c`).
//!
//! - `init=PATH` names the program.
//! - A word without `=` becomes an argument; `NAME=VALUE` becomes an
//!   environment variable, unless `NAME` holds a `.`: that marks a parameter
//!   for a kernel module, such as `toykernel.selftest`, which init never sees.
//! - Every word after `--` becomes an argument, whatever it holds.
//! - Double quotes keep spaces inside a word, and are dropped.
//!
//! This is tested, not proven: Verus has no specification for the iterator
//! and slice methods it uses.

use alloc::{vec, vec::Vec};

/// The most arguments, and the most environment variables, init gets, as in
/// Linux.
const MAX_INIT_ARGS: usize = 32;
const MAX_INIT_ENVS: usize = 32;

/// The first process, as the command line describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitCommand {
    /// The program, from the last `init=` before any `--`.
    pub path: Option<Vec<u8>>,
    /// The arguments after the program's name, which is the first argument
    /// the program sees.
    pub args: Vec<Vec<u8>>,
    /// The environment: Linux's defaults, then the command line's variables.
    pub env: Vec<Vec<u8>>,
}

/// Splits `cmdline` into words, at spaces outside double quotes, and drops
/// the quotes.
fn words(cmdline: &[u8]) -> Vec<Vec<u8>> {
    let mut words = Vec::new();
    let mut word = Vec::new();
    let mut in_word = false;
    let mut quoted = false;
    for &byte in cmdline {
        match byte {
            b'"' => {
                quoted = !quoted;
                in_word = true;
            },
            b' ' | b'\t' | b'\n' if !quoted => {
                if in_word {
                    words.push(core::mem::take(&mut word));
                    in_word = false;
                }
            },
            _ => {
                word.push(byte);
                in_word = true;
            },
        }
    }
    if in_word {
        words.push(word);
    }
    words
}

/// Reads the first process's program, arguments, and environment from the
/// kernel command line.
pub fn parse(cmdline: &[u8]) -> InitCommand {
    let mut path = None;
    let mut args: Vec<Vec<u8>> = Vec::new();
    let mut env: Vec<Vec<u8>> = vec![b"HOME=/".to_vec(), b"TERM=linux".to_vec()];
    let mut after_dashes = false;
    for word in words(cmdline) {
        if after_dashes {
            if args.len() < MAX_INIT_ARGS {
                args.push(word);
            }
            continue;
        }
        if word == b"--" {
            after_dashes = true;
            continue;
        }
        if let Some(value) = word.strip_prefix(b"init=") {
            if !value.is_empty() {
                path = Some(value.to_vec());
            }
            continue;
        }
        match word.iter().position(|&b| b == b'=') {
            Some(eq) => {
                if word[..eq].contains(&b'.') {
                    continue;
                }
                // A variable replaces an earlier one of the same name.
                let name = &word[..=eq];
                if let Some(existing) = env.iter_mut().find(|e| e.starts_with(name)) {
                    *existing = word;
                } else if env.len() < MAX_INIT_ENVS {
                    env.push(word);
                }
            },
            None => {
                if !word.contains(&b'.') && args.len() < MAX_INIT_ARGS {
                    args.push(word);
                }
            },
        }
    }
    InitCommand { path, args, env }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(list: &[&str]) -> Vec<Vec<u8>> {
        list.iter().map(|s| s.as_bytes().to_vec()).collect()
    }

    #[test]
    fn splits_the_program_its_arguments_and_its_environment() {
        let init = parse(b"init=/bin/busybox echo hello LANG=C toykernel.selftest=write-text");
        assert_eq!(init.path.as_deref(), Some(&b"/bin/busybox"[..]));
        assert_eq!(init.args, strings(&["echo", "hello"]));
        assert_eq!(init.env, strings(&["HOME=/", "TERM=linux", "LANG=C"]));
    }

    #[test]
    fn passes_everything_after_dashes_as_arguments() {
        let init = parse(b"init=/bin/sh -- -c echo A=B x.y");
        assert_eq!(init.args, strings(&["-c", "echo", "A=B", "x.y"]));
    }

    #[test]
    fn init_after_dashes_is_an_argument() {
        let init = parse(b"init=/bin/busybox echo -- init=/missing");
        assert_eq!(init.path.as_deref(), Some(&b"/bin/busybox"[..]));
        assert_eq!(init.args, strings(&["echo", "init=/missing"]));
    }

    #[test]
    fn a_quoted_init_loses_its_quotes() {
        assert_eq!(
            parse(b"init=\"/bin/busybox\" echo").path.as_deref(),
            Some(&b"/bin/busybox"[..])
        );
    }

    #[test]
    fn the_last_init_wins() {
        assert_eq!(parse(b"init=/a init=/b").path.as_deref(), Some(&b"/b"[..]));
    }

    #[test]
    fn keeps_quoted_spaces_and_drops_the_quotes() {
        let init = parse(b"init=/bin/sh MSG=\"hello world\" \"two words\"");
        assert_eq!(init.args, strings(&["two words"]));
        assert_eq!(
            init.env,
            strings(&["HOME=/", "TERM=linux", "MSG=hello world"])
        );
    }

    #[test]
    fn a_variable_replaces_an_earlier_one_of_the_same_name() {
        assert_eq!(parse(b"TERM=vt100").env, strings(&["HOME=/", "TERM=vt100"]));
    }

    #[test]
    fn without_init_there_is_no_program() {
        let init = parse(b"");
        assert_eq!(init.path, None);
        assert!(init.args.is_empty());
    }
}
