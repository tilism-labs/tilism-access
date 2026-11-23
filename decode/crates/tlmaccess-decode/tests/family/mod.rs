//! What the runners of the corpus families share: a run that reports each case that it could not run or that came out
//! wrong, and the decoder's own fixtures keyed by case id. It is written apart from the decoder on purpose: a change
//! that makes both wrong in the same way is not a thing that a shared helper could catch.
// Each test crate that includes this module uses some of it.
#![allow(dead_code)]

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
