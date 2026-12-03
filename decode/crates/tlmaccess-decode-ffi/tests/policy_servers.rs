//! The servers that the library reads from a stored policy's bytes, so that the app parses no policy (`policy_servers`).
//! The documents are the corpus's accepting policy, that policy with no server in it, and a corpus policy that the reader
//! refuses.

// The corpus reader of the core's tests, so that this file reads the corpus with the decoder's own reader and not a
// second one.
#[path = "../../tlmaccess-decode/tests/common/mod.rs"]
mod common;

use std::fs;

use common::corpus;
use tlmaccess_decode_ffi::{DecodeError, policy_servers};

fn corpus_policy(name: &str) -> Vec<u8> {
    let path = corpus().join(format!("policydoc/msg/{name}.json"));
    fs::read(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

/// `text` with the member `member` and its comma replaced by `replacement`, so that it is still a canonical policy. The
/// member ends where the key `next` opens, which is the member that follows `member` in the canonical order of the keys.
/// The comma that precedes `next` is searched with it, because a member's own value can hold a key of that name.
fn with_member_replaced(text: &str, member: &str, next: &str, replacement: &str) -> String {
    let start = text
        .find(&format!("\"{member}\":"))
        .unwrap_or_else(|| panic!("the base policy has {member}"));
    let end = start
        + text[start..]
            .find(&format!(",\"{next}\":"))
            .unwrap_or_else(|| panic!("{member} is followed by {next}"))
        + 1;
    format!("{}{replacement}{}", &text[..start], &text[end..])
}

/// The corpus's accepting policy with no server, and no grant or delegation that could name one. Both are optional
/// members, which the reader accepts only when they are not empty, so they are left out.
fn without_servers() -> Vec<u8> {
    let text =
        String::from_utf8(corpus_policy("policy-accept-base")).expect("the corpus policy is UTF-8");
    let text = with_member_replaced(&text, "delegations", "expires", "");
    let text = with_member_replaced(&text, "grants", "hosts", "");
    with_member_replaced(&text, "hosts", "narrowing_key", "\"hosts\":{},").into_bytes()
}

#[test]
fn a_policy_gives_its_servers_and_a_document_that_does_not_open_is_refused() {
    // An error row holds the text that the refusal must contain.
    let rows = [
        (
            "a policy with 2 servers",
            corpus_policy("policy-accept-base"),
            Ok(vec!["s1".to_owned(), "s2".to_owned()]),
        ),
        ("a policy with no server", without_servers(), Ok(Vec::new())),
        (
            "a policy that the reader refuses",
            corpus_policy("policy-refuse-bad-tenant"),
            Err("the policy document is refused as"),
        ),
    ];
    let mut wrong = Vec::new();
    for (name, document, want) in rows {
        let got = policy_servers(document);
        let right = match (&got, &want) {
            (Ok(got), Ok(want)) => got == want,
            (Err(DecodeError::Refused { message }), Err(text)) => message.contains(text),
            _ => false,
        };
        if !right {
            wrong.push(format!("{name}: got {got:?}, want {want:?}"));
        }
    }
    assert!(
        wrong.is_empty(),
        "rows that are wrong:\n{}",
        wrong.join("\n")
    );
}
