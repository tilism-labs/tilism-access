//! `follow` from an anchor (signer.md, "`follow`", step 2): a helper that holds the tenant, version and hash of a device
//! token and no baseline takes the first policy entry as its baseline when it is the policy that the anchor names, and
//! then walks the chain from it as `tests/follow.rs` walks it from a baseline.

mod common;
mod signing;
mod stdin;

use common::hash_text;
use sha2::{Digest, Sha256};
use signing::{GRANTS, POLICY, Signer, accepting, entry, policy, signed, unsigned};
use tlmaccess_decode::follow::{
    Anchor, AnchorFault, Crossed, FollowRefusal, Origin, follow_anchor,
};

const TENANT: &str = "0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74";
const OTHER_TENANT: &str = "1c2f5d0f-8b4e-4f63-8d97-4e3b2a1f6c85";

/// An edit of the corpus policy's sync hours, which no rule of the chain treats as a change that can take over a server.
const SYNC_12: (&str, &str) = (r#""routine_sync_hours":24"#, r#""routine_sync_hours":12"#);
const SYNC_6: (&str, &str) = (r#""routine_sync_hours":24"#, r#""routine_sync_hours":6"#);

/// Versions 2 to 4 of a chain: version 2 has the admin keys `old` at a threshold of 2, version 3 replaces them by `new`,
/// which 2 of the old keys and 1 of the new sign, and version 4 changes the sync hours, which 1 new key signs.
struct Chain {
    old: [Signer; 3],
    new: [Signer; 2],
    v2: String,
    v3: String,
    v4: String,
}

impl Chain {
    fn new() -> Self {
        let old = [1, 2, 3].map(Signer::new);
        let new = [4, 5].map(Signer::new);
        let olds: Vec<&Signer> = old.iter().collect();
        let news: Vec<&Signer> = new.iter().collect();
        let v1 = policy(1, None, &olds, 2, &[]);
        let v2 = policy(2, Some(&v1), &olds, 2, &[SYNC_12]);
        let v3 = policy(3, Some(&v2), &news, 1, &[SYNC_12]);
        let v4 = policy(4, Some(&v3), &news, 1, &[SYNC_6]);
        Self {
            old,
            new,
            v2,
            v3,
            v4,
        }
    }
}

fn anchor(tenant: &str, version: u64, document: &[u8]) -> Anchor {
    Anchor::new(tenant, version, &Sha256::digest(document)).expect("a hash of 32 bytes")
}

/// The entry of `document` with a signature that no key made, which the anchor's entry needs no more than.
fn unverified(document: &str) -> Vec<u8> {
    entry(document.as_bytes(), &[unsigned(POLICY)])
}

#[test]
fn an_anchor_is_refused_unless_its_tenant_is_a_tenant_id_and_its_hash_is_32_bytes() {
    let rows = [
        (
            "a tenant in upper case",
            Anchor::new(&TENANT.to_uppercase(), 2, &[0; 32]),
            AnchorFault::Tenant,
        ),
        (
            "a hash of 31 bytes",
            Anchor::new(TENANT, 2, &[0; 31]),
            AnchorFault::HashLength,
        ),
    ];
    let wrong: Vec<String> = rows
        .into_iter()
        .filter(|(_, got, want)| *got != Err(*want))
        .map(|(name, got, _)| format!("{name}: {got:?}"))
        .collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn with_an_anchor_an_empty_request_answers_the_anchor_and_takes_no_baseline() {
    let chain = Chain::new();
    let held = anchor(TENANT, 2, chain.v2.as_bytes());
    let followed = follow_anchor(&held, &[], &accepting);
    assert_eq!(
        followed.answer(),
        Some(format!("anchor 2 {}", hash_text(chain.v2.as_bytes())))
    );
    assert!(followed.baseline().is_none() && followed.from_anchor().is_none());
    assert!(!followed.moved() && followed.refusal().is_none());
}

#[test]
fn a_first_policy_entry_that_is_not_the_anchors_policy_is_refused_naming_the_anchors_version() {
    let chain = Chain::new();
    let v2 = chain.v2.as_bytes();
    let rows = [
        (
            "no policy entry",
            anchor(TENANT, 2, v2),
            entry(b"x", &[unsigned(GRANTS)]),
            "is not in the request",
        ),
        (
            "bytes that hash elsewhere",
            anchor(TENANT, 2, chain.v3.as_bytes()),
            unverified(&chain.v2),
            "is not the first policy entry, whose bytes hash to another hash",
        ),
        (
            "bytes that are no policy",
            anchor(TENANT, 2, b"x"),
            entry(b"x", &[unsigned(POLICY)]),
            "which is not a policy document that the reader accepts",
        ),
        (
            "a first entry at another version",
            anchor(TENANT, 3, v2),
            unverified(&chain.v2),
            "which is a policy at another version",
        ),
        (
            "another tenant",
            anchor(OTHER_TENANT, 2, v2),
            unverified(&chain.v2),
            "which is a policy for another tenant than the anchor's",
        ),
    ];
    for (name, held, request, words) in rows {
        let followed = follow_anchor(&held, &request, &accepting);
        let text = followed.refusal().map(ToString::to_string);
        assert!(
            text.as_deref()
                .is_some_and(|text| text.starts_with(&format!(
                    "refusing to follow: the anchor's policy version {} ",
                    held.version()
                )) && text.contains(words)),
            "{name}: {text:?}"
        );
        assert!(
            matches!(followed.refusal(), Some(FollowRefusal::Anchor { version, .. }) if *version == held.version()),
            "{name}"
        );
        assert!(
            followed.baseline().is_none() && followed.answer().is_none() && !followed.moved(),
            "{name}"
        );
    }
}

#[test]
fn a_refusal_after_the_anchors_entry_was_taken_keeps_that_baseline_from_the_anchor() {
    let chain = Chain::new();
    let held = anchor(TENANT, 2, chain.v2.as_bytes());
    let request = [unverified(&chain.v2), unverified(&chain.v3)].concat();
    let followed = follow_anchor(&held, &request, &accepting);

    assert!(followed.refusal().is_some() && followed.answer().is_none());
    assert_eq!(
        followed.baseline().map(|baseline| baseline.head.version()),
        Some(2)
    );
    assert_eq!(followed.from_anchor(), Some(&held));
    assert!(followed.moved());
}

#[test]
fn the_anchors_policy_becomes_the_baseline_unverified_and_the_walk_follows_the_entries_after_it() {
    let chain = Chain::new();
    let held = anchor(TENANT, 2, chain.v2.as_bytes());
    let request = [
        unverified(&chain.v2),
        signed(
            POLICY,
            &chain.v3,
            &[&chain.old[0], &chain.old[2], &chain.new[0]],
        ),
        signed(POLICY, &chain.v4, &[&chain.new[0]]),
    ]
    .concat();
    let followed = follow_anchor(&held, &request, &accepting);

    assert_eq!(followed.refusal(), None);
    assert_eq!(
        followed.answer(),
        Some(format!("policy 4 {}", hash_text(chain.v4.as_bytes())))
    );
    assert_eq!(followed.from_anchor(), Some(&held));
    assert_eq!(
        followed.baseline().map(|baseline| &baseline.origin),
        Some(&Origin::Followed)
    );
    assert!(followed.moved());
    // The anchor's own version is taken, not crossed, so only the 2 versions after it carry a change to approve.
    let crossed: Vec<u64> = followed.crossed().iter().map(Crossed::version).collect();
    assert_eq!(crossed, [3, 4]);
}
