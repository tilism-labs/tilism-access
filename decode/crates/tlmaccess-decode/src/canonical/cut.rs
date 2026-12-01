//! A canonical document with 1 member of its outer object left out or added, in place of decoding it and encoding it
//! again: canonical form has 1 spelling, so the bytes are the canonical form of the object without that member, or with
//! it. signer.md allows the cut ("The checks", step 3), and the follow-on of `sign-host-certs` adds a `host_cert`
//! ("`sign-host-certs`", step 8).
//!
//! Both read the structure of the document and no more, so they are for bytes that [`super::read`] has accepted. They
//! give `None` for any byte that a canonical document would not have where the scan expects it, which a caller treats
//! as a document it cannot vouch for. Only a member of the outer object counts, and a key of a nested object does not.

use std::borrow::Cow;

use super::{scan, write};

/// `doc`, which is canonical, without its member `name` and the comma that joins it to the rest, or `doc` as it is when
/// it has no such member.
pub(crate) fn without_member<'d>(doc: &'d [u8], name: &str) -> Option<Cow<'d, [u8]>> {
    let members = members(doc)?;
    let Some((at, member)) = members
        .iter()
        .enumerate()
        .find(|(_, member)| member.key == name)
    else {
        return Some(Cow::Borrowed(doc));
    };
    // A member that is last takes the comma before it, and any other the comma after it.
    let (from, to) = if at + 1 < members.len() {
        (member.start, member.end + 1)
    } else if at > 0 {
        (member.start - 1, member.end)
    } else {
        (member.start, member.end)
    };
    Some(Cow::Owned([doc.get(..from)?, doc.get(to..)?].concat()))
}

/// `doc`, which is canonical, with the member `name` of the JSON value `value`, at the place that canonical-form.md's
/// order of keys gives it, or `None` when `doc` already has a member `name`. `value` is written as it is, so the caller
/// gives it in canonical form.
pub(crate) fn with_member(doc: &[u8], name: &str, value: &[u8]) -> Option<Vec<u8>> {
    let members = members(doc)?;
    if members.iter().any(|member| member.key == name) {
        return None;
    }
    let mut key = String::new();
    write::push_string(&mut key, name);
    let member = [key.as_bytes(), b":", value].concat();
    let after = |member: &&Member<'_>| member.key.encode_utf16().gt(name.encode_utf16());
    let (at, added) = match (members.iter().find(after), members.last()) {
        (Some(next), _) => (next.start, [&member[..], b","].concat()),
        (None, Some(last)) => (last.end, [b",", &member[..]].concat()),
        (None, None) => (1, member),
    };
    Some([doc.get(..at)?, &added, doc.get(at..)?].concat())
}

/// A member of the outer object: its key, the offset of the quote that opens the key, and the offset of the comma or
/// the closing brace after its value.
struct Member<'d> {
    key: Cow<'d, str>,
    start: usize,
    end: usize,
}

/// The members of the outer object of `doc`, in order, or `None` for bytes that are no object as the scan reads one.
fn members(doc: &[u8]) -> Option<Vec<Member<'_>>> {
    if doc == b"{}" {
        return Some(Vec::new());
    }
    if doc.first() != Some(&b'{') {
        return None;
    }
    let mut members = Vec::new();
    let mut start = 1;
    loop {
        if doc.get(start) != Some(&b'"') {
            return None;
        }
        let (key, after_key) = scan::string(doc, start, doc.len()).ok()?;
        if doc.get(after_key) != Some(&b':') {
            return None;
        }
        let end = value_end(doc, after_key + 1)?;
        members.push(Member { key, start, end });
        match doc.get(end)? {
            b',' => start = end + 1,
            b'}' => return Some(members),
            _ => return None,
        }
    }
}

/// The offset of the comma or the closing brace that ends the value that starts at `from`.
fn value_end(doc: &[u8], from: usize) -> Option<usize> {
    let mut depth = 0_usize;
    let mut at = from;
    loop {
        match *doc.get(at)? {
            b'"' => {
                at = scan::string(doc, at, doc.len()).ok()?.1;
                continue;
            }
            b'{' | b'[' => depth += 1,
            b'}' | b']' | b',' if depth == 0 => return Some(at),
            b'}' | b']' => depth -= 1,
            _ => {}
        }
        at += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_member_is_cut_with_one_comma_whatever_its_place_and_a_nested_key_of_its_name_stays() {
        let rows = [
            ("the first member", r#"{"a":"x","b":1}"#, "a", r#"{"b":1}"#),
            (
                "a middle member",
                r#"{"a":1,"b":"y","c":2}"#,
                "b",
                r#"{"a":1,"c":2}"#,
            ),
            ("the last member", r#"{"a":1,"b":"y"}"#, "b", r#"{"a":1}"#),
            ("the only member", r#"{"a":"x"}"#, "a", "{}"),
            (
                "a member that holds brackets and escaped quotes",
                r#"{"a":{"b":["]\"}",{}]},"c":1}"#,
                "a",
                r#"{"c":1}"#,
            ),
            (
                "a nested key of the same name",
                r#"{"a":{"b":"x"},"c":1}"#,
                "b",
                r#"{"a":{"b":"x"},"c":1}"#,
            ),
            ("no such member", r#"{"a":1}"#, "z", r#"{"a":1}"#),
            ("an empty object", "{}", "a", "{}"),
        ];
        for (name, doc, member, want) in rows {
            let got = without_member(doc.as_bytes(), member);
            assert_eq!(got.as_deref(), Some(want.as_bytes()), "{name}");
        }
    }

    #[test]
    fn bytes_that_are_no_object_are_not_cut() {
        for doc in ["", "[]", r#"{"a":1"#, r#"{"a" 1}"#] {
            assert_eq!(without_member(doc.as_bytes(), "a"), None, "{doc}");
        }
    }

    #[test]
    fn a_member_is_added_at_the_place_of_its_key_and_cutting_it_gives_the_document_back() {
        let rows = [
            (
                "before every key",
                r#"{"b":1,"c":2}"#,
                "a",
                r#"{"a":"v","b":1,"c":2}"#,
            ),
            (
                "between 2 keys",
                r#"{"a":1,"c":2}"#,
                "b",
                r#"{"a":1,"b":"v","c":2}"#,
            ),
            (
                "after every key",
                r#"{"a":1,"b":2}"#,
                "c",
                r#"{"a":1,"b":2,"c":"v"}"#,
            ),
            ("into an empty object", "{}", "a", r#"{"a":"v"}"#),
            (
                "by the order of UTF-16, where a key above U+FFFF comes before U+FFFD",
                "{\"\u{fffd}\":1}",
                "\u{1f600}",
                "{\"\u{1f600}\":\"v\",\"\u{fffd}\":1}",
            ),
            (
                "past a nested key that sorts after it",
                r#"{"a":{"z":1},"c":2}"#,
                "b",
                r#"{"a":{"z":1},"b":"v","c":2}"#,
            ),
        ];
        for (name, doc, member, want) in rows {
            let got = with_member(doc.as_bytes(), member, br#""v""#);
            assert_eq!(got.as_deref(), Some(want.as_bytes()), "{name}");
            let cut = without_member(want.as_bytes(), member);
            assert_eq!(cut.as_deref(), Some(doc.as_bytes()), "{name}: cut again");
        }
    }

    #[test]
    fn a_member_that_the_document_has_or_bytes_that_are_no_object_get_no_member_added() {
        for (doc, member) in [
            (r#"{"a":1}"#, "a"),
            ("", "a"),
            ("[]", "a"),
            (r#"{"a":1"#, "b"),
        ] {
            assert_eq!(
                with_member(doc.as_bytes(), member, b"1"),
                None,
                "{doc} {member}"
            );
        }
    }
}
