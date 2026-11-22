//! The readers that type what the canonical reader has read: they copy a field into the document's own types and parse
//! its key lines, and they leave every rule to the module of the document.

use super::{Entries, Fault};
use crate::KeyLine;
use crate::canonical::{Object, Value};

pub(crate) type Typed<T> = Result<T, Fault>;

/// A field that a writer leaves out when it is empty, so that the empty string is the absent one.
pub(crate) fn optional(text: &str) -> Option<String> {
    (!text.is_empty()).then(|| text.to_owned())
}

/// The same for a number, since 0 is never written for an optional field.
pub(crate) fn non_zero(number: u64) -> Option<u64> {
    (number != 0).then_some(number)
}

pub(crate) fn strings(values: &[Value]) -> Typed<Vec<String>> {
    values
        .iter()
        .map(|value| Ok(value.as_str()?.to_owned()))
        .collect()
}

/// The key line in `line`, a text that `what` names in a refusal.
pub(crate) fn key_line(line: &str, what: &str) -> Typed<KeyLine> {
    KeyLine::parse(line).map_err(|fault| Fault::key(what, fault))
}

pub(crate) fn optional_key(line: &str, what: &str) -> Typed<Option<KeyLine>> {
    (!line.is_empty()).then(|| key_line(line, what)).transpose()
}

pub(crate) fn key_lines(values: &[Value], what: &str) -> Typed<Vec<KeyLine>> {
    values
        .iter()
        .map(|value| key_line(value.as_str()?, what))
        .collect()
}

/// Types each element of an array of objects.
pub(crate) fn objects<T>(values: &[Value], read: fn(&Object) -> Typed<T>) -> Typed<Vec<T>> {
    values
        .iter()
        .map(|value| read(value.as_object()?))
        .collect()
}

/// Types each value of an object of objects, keeping the order of the document.
pub(crate) fn entries<T>(
    members: &[(String, Value)],
    read: fn(&Object) -> Typed<T>,
) -> Typed<Entries<T>> {
    members
        .iter()
        .map(|(name, value)| Ok((name.clone(), read(value.as_object()?)?)))
        .collect::<Typed<_>>()
        .map(Entries)
}

/// Types each value of an object of arrays of strings, keeping the order of the document.
pub(crate) fn string_lists(members: &[(String, Value)]) -> Typed<Entries<Vec<String>>> {
    members
        .iter()
        .map(|(name, list)| Ok((name.clone(), strings(list.as_list()?)?)))
        .collect::<Typed<_>>()
        .map(Entries)
}
