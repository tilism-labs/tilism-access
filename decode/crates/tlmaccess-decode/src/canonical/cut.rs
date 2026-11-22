//! A canonical document with 1 of its members left out, which signer.md allows in place of encoding the document again
//! ("The checks", step 3): canonical form has 1 spelling, so the bytes that remain are the canonical form of the object
//! without that member.

use std::borrow::Cow;

use super::scan;

/// `doc`, which is canonical, without its member `name` and the comma that joins it to the rest, or `doc` as it is when
/// it has no such member. Only a member of the outer object counts, and a key of a nested object with that name does not.
///
/// It reads the structure of the document and no more, so it is for bytes that [`super::read`] has accepted. It gives
/// `None` for any byte that a canonical document would not have where the scan expects it, which a caller treats as a
/// document it cannot vouch for.
pub(crate) fn without_member<'d>(doc: &'d [u8], name: &str) -> Option<Cow<'d, [u8]>> {
    if doc.first() != Some(&b'{') {
        return None;
    }
    let mut start = 1;
    while doc.get(start) == Some(&b'"') {
        let (key, after_key) = scan::string(doc, start, doc.len()).ok()?;
        if doc.get(after_key) != Some(&b':') {
            return None;
        }
        let end = value_end(doc, after_key + 1)?;
        let last = match doc.get(end)? {
            b',' => false,
            b'}' => true,
            _ => return None,
        };
        if key == name {
            // A member that is last takes the comma before it, and any other the comma after it.
            let (from, to) = if last && start > 1 {
                (start - 1, end)
            } else if last {
                (start, end)
            } else {
                (start, end + 1)
            };
            return Some(Cow::Owned([doc.get(..from)?, doc.get(to..)?].concat()));
        }
        if last {
            return Some(Cow::Borrowed(doc));
        }
        start = end + 1;
    }
    // An object with no member, or a byte where a key belongs.
    (doc == b"{}").then_some(Cow::Borrowed(doc))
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
}
