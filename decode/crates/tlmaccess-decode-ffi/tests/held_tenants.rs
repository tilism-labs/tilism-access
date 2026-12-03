//! The held tenants through the library's public entry point (signer.md, "Notation" and "`sign-first-publish`", step 2),
//! and the tenant that the library reads from a policy so that the app parses none. The request is the corpus's
//! accepting `sign-first-publish`, at the clock of its context file.

// The corpus reader of the core's tests, so that this file reads the corpus with the decoder's own reader and not a
// second one.
#[path = "../../tlmaccess-decode/tests/common/mod.rs"]
mod common;

use std::fs;
use std::sync::Arc;

use common::{corpus, corpus_key};
use tlmaccess_decode::{PublishFault, Quoted, Refusal, StoredFault};
use tlmaccess_decode_ffi::{
    DecodeError, Decoded, KeyRole, PolicyHead, Subcommand, decode, policy_tenant,
};

/// The tenant of the corpus's first publish.
const TENANT: &str = "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77";
const FIRST: &str = "refusing to sign the first publish";
const ACCEPT: &str = "signer/stdin/sign-first-publish-accept-pair.bin";
/// The clock of the accepting request's context file, in Unix seconds.
const CORPUS_CLOCK: i64 = 1_700_000_000;

/// The accepting first publish with `held` as the held tenants.
fn decode_first(held: &[&str]) -> Result<Arc<Decoded>, DecodeError> {
    let path = corpus().join(ACCEPT);
    let stdin = fs::read(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    decode(
        Subcommand::SignFirstPublish,
        KeyRole::Admin,
        corpus_key("ecdsa-p256"),
        None,
        None,
        None,
        None,
        held.iter().map(|id| (*id).to_owned()).collect(),
        None,
        None,
        None,
        Vec::new(),
        CORPUS_CLOCK,
        stdin,
    )
}

#[test]
fn a_held_tenant_refuses_a_first_publish_and_the_answer_names_its_tenant() {
    let held = DecodeError::from(&Refusal::Batch {
        answer: FIRST,
        cause: Box::new(Refusal::Publish(PublishFault::HeldTenant {
            tenant: Quoted::new("0b9c7a0e"),
        })),
    });
    let rows = [
        ("the policy's tenant", vec![TENANT], Err(held)),
        (
            "an entry that is no UUID",
            vec!["x"],
            Err(DecodeError::from(&Refusal::HeldTenantId)),
        ),
        ("no held tenant", vec![], Ok(Some(TENANT.to_owned()))),
    ];
    let mut wrong = Vec::new();
    for (name, tenants, want) in rows {
        let got = decode_first(&tenants).map(|decoded| decoded.policy_tenant());
        if got != want {
            wrong.push(format!("{name}: got {got:?}, want {want:?}"));
        }
    }
    assert!(
        wrong.is_empty(),
        "rows that are wrong:\n{}",
        wrong.join("\n")
    );
}

#[test]
fn the_tenant_of_a_head_that_does_not_open_is_refused() {
    let path = corpus().join("policydoc/msg/policy-accept-base.json");
    let head = PolicyHead {
        version: 1,
        hash: vec![0; 32],
        document: fs::read(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display())),
    };
    let want = Refusal::StoredPolicy(StoredFault::HashMismatch);
    assert_eq!(policy_tenant(head), Err(DecodeError::from(&want)));
}
