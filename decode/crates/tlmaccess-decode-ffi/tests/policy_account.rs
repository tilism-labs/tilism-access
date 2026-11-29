//! The account that the library reads from a stored policy's bytes, so that the app parses no policy (`policy_account`).
//! The documents are the corpus's accepting policy, and that policy with its services object left out.

// The corpus reader of the core's tests, so that this file reads the corpus with the decoder's own reader and not a
// second one.
#[path = "../../tlmaccess-decode/tests/common/mod.rs"]
mod common;

use std::fs;

use common::corpus;
use tlmaccess_decode_ffi::{DecodeError, PolicyAccount, policy_account};

/// The corpus's accepting policy, whose services object has a coordinator.
fn base() -> Vec<u8> {
    let path = corpus().join("policydoc/msg/policy-accept-base.json");
    fs::read(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

/// `base` without its `services` member, so that it is still a canonical policy. The member sits between
/// `routine_sync_hours` and `sync_keys`, in the canonical order of the keys.
fn without_services() -> Vec<u8> {
    let text = String::from_utf8(base()).expect("the corpus policy is UTF-8");
    let start = text
        .find("\"services\":{")
        .expect("the base policy has services");
    let end = start
        + text[start..]
            .find("},")
            .expect("the services object closes")
        + 2;
    format!("{}{}", &text[..start], &text[end..]).into_bytes()
}

#[test]
fn a_policy_gives_its_account_and_a_document_without_a_coordinator_is_refused() {
    let account = PolicyAccount {
        tenant: "0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74".to_owned(),
        coordinator_url: "https://coordinator.example.test".to_owned(),
        coordinator_pin: format!("sha256:{}", "a".repeat(64)),
    };
    // An error row holds the text that the refusal must contain.
    let rows = [
        ("a policy with a coordinator", base(), Ok(account)),
        (
            "bytes that are no policy",
            b"not a policy".to_vec(),
            Err("the policy document is refused as"),
        ),
        (
            "a policy with no services object",
            without_services(),
            Err("the policy document writes no coordinator"),
        ),
    ];
    let mut wrong = Vec::new();
    for (name, document, want) in rows {
        let got = policy_account(document);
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
