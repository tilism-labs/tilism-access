//! What the runners of the corpus families share: a run that reports each case that it could not run or that came out
//! wrong, the decoder's own fixtures keyed by case id, and hex. It is written apart from the decoder on purpose: a change
//! that makes both wrong in the same way is not a thing that a shared helper could catch.
// Each test crate that includes this module uses some of it.
#![allow(dead_code)]

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use tlmaccess_decode::canonical::{Object, Value};

/// Runs `run` on each case of `cases` and gives back 1 line for each case that has no id or that `run` could not run or
/// found wrong, so that no case is skipped silently and 1 run reports every case that fails.
pub fn failures(cases: &[Value], run: impl Fn(&str, &Object) -> Result<(), String>) -> Vec<String> {
    cases
        .iter()
        .enumerate()
        .filter_map(|(index, case)| {
            let case = match case.as_object() {
                Ok(case) => case,
                Err(err) => return Some(format!("case {index}: {err}")),
            };
            match case.string("id") {
                Ok(id) => run(id, case).err().map(|why| format!("{id}: {why}")),
                Err(err) => Some(format!("case {index}: {err}")),
            }
        })
        .collect()
}

/// The directory of the decoder's own fixtures of `family`, 1 file `<id>.txt` for each case.
fn fixtures(family: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(family)
}

/// The fixture of the case `id` of `family`.
///
/// # Errors
///
/// A line that names the file, when there is none or it is not text.
pub fn fixture(family: &str, id: &str) -> Result<String, String> {
    let path = fixtures(family).join(format!("{id}.txt"));
    fs::read_to_string(&path).map_err(|err| format!("no fixture {}: {err}", path.display()))
}

/// 1 line for each fixture of `family` that no case of `cases` has the id of, so that a case that leaves the corpus
/// takes its fixture with it.
pub fn fixtures_without_a_case(family: &str, cases: &[Value]) -> Vec<String> {
    let ids: Vec<&str> = cases
        .iter()
        .filter_map(|case| case.as_object().ok()?.string("id").ok())
        .collect();
    let dir = fixtures(family);
    let entries = fs::read_dir(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    let mut stale: Vec<String> = entries
        .map(|entry| entry.expect("a directory entry").file_name())
        .filter_map(|name| {
            let name = name.to_string_lossy();
            let id = name.strip_suffix(".txt").unwrap_or(&name);
            (!ids.contains(&id))
                .then(|| format!("the fixture {name} is of no case of the {family} family"))
        })
        .collect();
    stale.sort();
    stale
}

/// The bytes that lower-case hex digits spell.
///
/// # Errors
///
/// A line that says why `text` is not an even count of lower-case hex digits.
pub fn unhex(text: &str) -> Result<Vec<u8>, String> {
    let digit = |byte: u8| match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(format!("{text:?} is not lower-case hex")),
    };
    if !text.len().is_multiple_of(2) {
        return Err(format!("{text:?} has an odd count of hex digits"));
    }
    text.as_bytes()
        .chunks(2)
        .map(|pair| Ok(digit(pair[0])? << 4 | digit(pair[1])?))
        .collect()
}

/// `bytes` as lower-case hex, 2 digits for each byte.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, byte| {
        write!(out, "{byte:02x}").expect("a write to a string");
        out
    })
}
