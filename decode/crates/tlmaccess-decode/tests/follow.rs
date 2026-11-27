//! `follow` of the policy chain (signer.md, "`follow`", steps 1 to 5, 7 and 8), through its public entry point with real
//! signed bytes: the framing, the walk from the baseline, the second check, the replacement of this Mac's own version,
//! and what a refusal leaves behind. The grants entries of step 6 are `tests/follow_bases.rs`.
//!
//! The policies are made from the corpus's accepting document `policy-accept-base`, with its admin keys replaced by keys
//! whose secrets the test holds and with the edits of 1 rule at a time, so that a row goes red for the guard it is
//! about and for no other.
// A table is 1 list of documents, which rustfmt spreads over several lines for each row.
#![allow(clippy::too_many_lines)]

mod common;
mod signing;
mod stdin;

use std::cell::RefCell;

use common::hash_text;
use sha2::{Digest, Sha256};
use signing::{POLICY, Signer, accepting, edit, entry, policy, signed, unsigned};
use stdin::string;
use tlmaccess_decode::follow::{
    Baseline, ChainStop, Crossed, FOLLOW_LIMIT, FollowRefusal, Followed, FramingFault, Origin,
    SecondVerifier, SignatureFault, Verdict, follow,
};
use tlmaccess_decode::sshsig::Reason;
use tlmaccess_decode::{KeyLine, PolicyHead, Refusal, StoredFault};

const TENANT: &str = "0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74";
const OTHER_TENANT: &str = "1c2f5d0f-8b4e-4f63-8d97-4e3b2a1f6c85";

/// Edits of the corpus policy's sync hours, which no rule of the chain treats as a change that can take over a server.
const SYNC_12: (&str, &str) = (r#""routine_sync_hours":24"#, r#""routine_sync_hours":12"#);
const SYNC_8: (&str, &str) = (r#""routine_sync_hours":24"#, r#""routine_sync_hours":8"#);
const SYNC_6: (&str, &str) = (r#""routine_sync_hours":24"#, r#""routine_sync_hours":6"#);

/// An edit that adds a console URL, which takes the admin threshold to follow though the other services do not.
const CONSOLE: (&str, &str) = (
    r#","coordinator_pin""#,
    r#","console_url":"https://console.example.test","coordinator_pin""#,
);

/// Edits that make an admin key a recovery key, by the label that `policy` gives its third, first and second signer.
const RECOVERY_C: (&str, &str) = (
    r#""kind":"software","label":"backup-1""#,
    r#""kind":"recovery","label":"backup-1""#,
);
const RECOVERY_LAPTOP: (&str, &str) = (
    r#""kind":"software","label":"laptop""#,
    r#""kind":"recovery","label":"laptop""#,
);
const RECOVERY_PHONE: (&str, &str) = (
    r#""kind":"software","label":"phone""#,
    r#""kind":"recovery","label":"phone""#,
);

fn head(version: u64, text: &str) -> PolicyHead {
    PolicyHead::new(
        version,
        &Sha256::digest(text.as_bytes()),
        text.as_bytes().to_vec(),
    )
    .expect("a hash of 32 bytes")
}

/// The baseline that is `text` at `version`, which `follow` verified.
fn followed_at(version: u64, text: &str) -> Baseline {
    Baseline {
        head: head(version, text),
        origin: Origin::Followed,
    }
}

/// The baseline that is `text` at `version`, which this Mac signed after `before`, that no entry has matched yet.
fn signed_here(version: u64, text: &str, before: Option<&str>) -> Baseline {
    Baseline {
        head: head(version, text),
        origin: Origin::Signed {
            before: before.map(|before| head(version - 1, before)),
            matched: false,
        },
    }
}

/// The baseline that is `text` at `version`, which this Mac signed by `sign-recovery-publish`, that no entry has matched
/// yet.
fn recovered_here(version: u64, text: &str) -> Baseline {
    Baseline {
        head: head(version, text),
        origin: Origin::Recovery { matched: false },
    }
}

/// The baseline that is `text` at `version`, which this Mac signed by `sign-move-publish`, that no entry has matched yet.
fn moved_here(version: u64, text: &str) -> Baseline {
    Baseline {
        head: head(version, text),
        origin: Origin::Move { matched: false },
    }
}

/// 5 signers and 4 policy versions: version 1 is signed by `a`, `b` or `c` (2 of 3), version 2 changes only the sync
/// hours so that 1 of them signs it, version 3 replaces the admin keys by `d` and `e`, which 2 of `a`, `b` and `c` and 1
/// of `d` and `e` sign, and version 4 changes the sync hours again, which `d` signs.
struct Chain {
    a: Signer,
    b: Signer,
    c: Signer,
    d: Signer,
    e: Signer,
    v1: String,
    v2: String,
    v3: String,
    v4: String,
}

impl Chain {
    fn new() -> Self {
        let mut chain = Self {
            a: Signer::new(1),
            b: Signer::new(2),
            c: Signer::new(3),
            d: Signer::new(4),
            e: Signer::new(5),
            v1: String::new(),
            v2: String::new(),
            v3: String::new(),
            v4: String::new(),
        };
        let old = [&chain.a, &chain.b, &chain.c];
        let new = [&chain.d, &chain.e];
        chain.v1 = policy(1, None, &old, 2, &[]);
        chain.v2 = policy(2, Some(&chain.v1), &old, 2, &[SYNC_12]);
        chain.v3 = policy(3, Some(&chain.v2), &new, 1, &[SYNC_12]);
        chain.v4 = policy(4, Some(&chain.v3), &new, 1, &[SYNC_6]);
        chain
    }
}

/// A request that the walk refuses, and what it refuses it as.
struct Row {
    name: &'static str,
    baseline: Baseline,
    request: Vec<u8>,
    verifier: Box<dyn SecondVerifier>,
    want: FollowRefusal,
}

fn reached(followed: &Followed) -> u64 {
    followed.baseline().expect("a baseline").head.version()
}

fn chain_refusal(version: u64, stop: ChainStop) -> FollowRefusal {
    FollowRefusal::Chain { version, stop }
}

/// A signature by a key that nobody trusts.
fn quorum_untrusted() -> ChainStop {
    ChainStop::Signature(SignatureFault::Sshsig(Reason::Quorum {
        untrusted_key: true,
    }))
}

#[test]
fn the_framing_of_a_request_is_refused_before_anything_is_decoded() {
    let chain = Chain::new();
    let baseline = followed_at(1, &chain.v1);
    let doc = b"{}".as_slice();
    let sig = |namespace| unsigned(namespace);
    let chunk_of = |signatures: &[Vec<u8>]| {
        let mut chunk = Vec::new();
        for signature in signatures {
            string(&mut chunk, signature);
        }
        chunk
    };
    let with_chunk = |chunk: &[u8]| {
        let mut out = Vec::new();
        string(&mut out, doc);
        string(&mut out, chunk);
        out
    };
    let one = |namespace| entry(doc, &[sig(namespace)]);
    let many = |count: usize, namespace| one(namespace).repeat(count);
    let tail = |bytes: &[u8]| [string_of(doc), bytes.to_vec()].concat();

    let rows: Vec<(&str, Vec<u8>, FramingFault)> = vec![
        (
            "a request over 16,777,216 bytes",
            vec![0; FOLLOW_LIMIT + 1],
            FramingFault::TooLarge,
        ),
        (
            "a document length cut short",
            vec![0, 0, 0],
            FramingFault::CutShort,
        ),
        (
            "a document length that runs past the end",
            vec![0, 0, 0, 9, 1, 2],
            FramingFault::CutShort,
        ),
        (
            "a last entry with no chunk of signatures",
            string_of(doc),
            FramingFault::NoSignatures,
        ),
        (
            "a chunk of signatures that runs past the end",
            tail(&[0, 0, 0, 9, 1]),
            FramingFault::CutShort,
        ),
        (
            "a signature that is cut short inside its chunk",
            with_chunk(&[0, 0, 0, 5, 1]),
            FramingFault::CutShort,
        ),
        (
            "a chunk of no signatures",
            with_chunk(&[]),
            FramingFault::SignatureCount,
        ),
        (
            "a chunk of 17 signatures",
            entry(doc, &vec![sig(POLICY); 17]),
            FramingFault::SignatureCount,
        ),
        (
            "a chunk of 17 signatures after an entry that would move the baseline",
            [
                signed(POLICY, &chain.v2, &[&chain.a]),
                entry(doc, &vec![sig(POLICY); 17]),
            ]
            .concat(),
            FramingFault::SignatureCount,
        ),
        (
            "an empty signature",
            with_chunk(&chunk_of(&[Vec::new()])),
            FramingFault::SignatureSize,
        ),
        (
            "a signature of 16,385 bytes",
            with_chunk(&chunk_of(&[vec![1; 16_385]])),
            FramingFault::SignatureSize,
        ),
        (
            "a signature whose armor names no namespace",
            with_chunk(&chunk_of(&[b"not an armor".to_vec()])),
            FramingFault::Namespace,
        ),
        (
            "a namespace that is not one of the 3",
            one("tlmaccess-sync"),
            FramingFault::Namespace,
        ),
        (
            "signatures that name 2 namespaces",
            entry(doc, &[sig(POLICY), sig("tlmaccess-grants")]),
            FramingFault::MixedNamespaces,
        ),
        (
            "a policy entry after a grants entry",
            [one("tlmaccess-grants"), one(POLICY)].concat(),
            FramingFault::PolicyAfterGrants,
        ),
        (
            "a delegated entry as the first grants entry",
            [one(POLICY), one("tlmaccess-grants-delegated")].concat(),
            FramingFault::DelegatedFirst,
        ),
        (
            "65 policy entries",
            many(65, POLICY),
            FramingFault::TooManyPolicies,
        ),
        (
            "1,025 grants entries",
            many(1_025, "tlmaccess-grants"),
            FramingFault::TooManyGrants,
        ),
    ];
    let mut wrong = Vec::new();
    for (name, request, want) in rows {
        let followed = follow(Some(&baseline), &request, &accepting);
        let kept = followed.baseline() == Some(&baseline) && !followed.moved();
        let refusal = followed.refusal();
        if refusal != Some(&FollowRefusal::Framing(want))
            || !kept
            || followed.answer().is_some()
            || refusal.map(ToString::to_string).as_deref() != Some("bad follow framing")
        {
            wrong.push(format!("{name}: wanted {want:?}, got {refusal:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// 4 bytes of `bytes`' length, then `bytes`.
fn string_of(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    string(&mut out, bytes);
    out
}

#[test]
fn a_request_of_16_777_216_bytes_is_accepted_and_is_refused_as_what_its_entry_is() {
    let chain = Chain::new();
    let baseline = followed_at(1, &chain.v1);
    let signature = unsigned(POLICY);
    let overhead = entry(&[], std::slice::from_ref(&signature)).len();
    let document = vec![b'x'; FOLLOW_LIMIT - overhead];
    let request = entry(&document, &[signature]);
    assert_eq!(request.len(), FOLLOW_LIMIT);
    let followed = follow(Some(&baseline), &request, &accepting);
    assert_eq!(
        followed.refusal(),
        Some(&chain_refusal(2, quorum_untrusted()))
    );
}

#[test]
fn a_request_at_each_cap_of_the_framing_is_not_refused_as_framing_for_that_cap() {
    let chain = Chain::new();
    let baseline = followed_at(1, &chain.v1);
    let doc = b"{}".as_slice();
    let entry_of = |namespace| entry(doc, &[unsigned(namespace)]);
    let mut big_signature = Vec::new();
    string(&mut big_signature, &[1; 16_384]);
    let rows = [
        (
            "16 signatures",
            entry(doc, &vec![unsigned(POLICY); 16]),
            FramingFault::SignatureCount,
        ),
        (
            "a signature of 16,384 bytes",
            [string_of(doc), string_of(&big_signature)].concat(),
            FramingFault::SignatureSize,
        ),
        (
            "64 policy entries",
            entry_of(POLICY).repeat(64),
            FramingFault::TooManyPolicies,
        ),
        (
            "1,024 grants entries",
            entry_of("tlmaccess-grants").repeat(1_024),
            FramingFault::TooManyGrants,
        ),
    ];
    for (name, request, cap) in rows {
        let followed = follow(Some(&baseline), &request, &accepting);
        assert_ne!(
            followed.refusal(),
            Some(&FollowRefusal::Framing(cap)),
            "{name}"
        );
    }
}

#[test]
fn with_no_baseline_an_empty_request_answers_none_and_any_other_is_refused() {
    let none = follow(None, &[], &accepting);
    assert_eq!(none.answer().as_deref(), Some("policy none"));
    assert!(none.baseline().is_none() && !none.moved() && none.refusal().is_none());

    let chain = Chain::new();
    let followed = follow(
        None,
        &signed(POLICY, &chain.v1, &[&chain.a, &chain.b]),
        &accepting,
    );
    assert_eq!(followed.refusal(), Some(&FollowRefusal::NoBaseline));
    assert!(followed.baseline().is_none() && followed.answer().is_none());
    assert!(
        followed
            .refusal()
            .is_some_and(|refusal| refusal.to_string().starts_with("refusing to follow: "))
    );
}

#[test]
fn a_chain_stop_counts_1_signature_in_the_singular() {
    let rows = [
        (
            "the admin keys of the version before it",
            ChainStop::Quorum {
                signed: 1,
                needed: 2,
            },
            "has 1 signature of the admin keys of the version before it",
        ),
        (
            "its own admin keys",
            ChainStop::OwnQuorum {
                signed: 1,
                needed: 2,
            },
            "has 1 signature of its own admin keys",
        ),
    ];
    for (name, stop, words) in rows {
        let text = chain_refusal(2, stop).to_string();
        assert!(text.contains(words), "{name}: {text}");
    }
}

#[test]
fn a_baseline_that_is_not_what_its_head_says_is_refused_and_given_back() {
    let chain = Chain::new();
    let other = head(1, &chain.v2);
    let lying = Baseline {
        head: PolicyHead::new(1, other.hash(), chain.v1.as_bytes().to_vec()).expect("a hash"),
        origin: Origin::Followed,
    };
    let followed = follow(Some(&lying), &[], &accepting);
    assert_eq!(
        followed.refusal(),
        Some(&FollowRefusal::Baseline(Refusal::StoredPolicy(
            StoredFault::HashMismatch
        )))
    );
    assert_eq!(followed.baseline(), Some(&lying));
    assert!(followed.answer().is_none() && !followed.moved());
}

#[test]
fn an_empty_request_answers_the_baseline_and_moves_nothing() {
    let chain = Chain::new();
    let baseline = followed_at(1, &chain.v1);
    let followed = follow(Some(&baseline), &[], &accepting);
    assert_eq!(
        followed.answer(),
        Some(format!("policy 1 {}", hash_text(chain.v1.as_bytes())))
    );
    assert_eq!(followed.baseline(), Some(&baseline));
    assert!(!followed.moved() && followed.crossed().is_empty() && followed.bases().is_empty());
}

#[test]
fn a_walk_of_several_versions_crosses_each_with_its_change_under_the_keys_of_the_version_before_it()
{
    let chain = Chain::new();
    // Version 2 expired long ago, which a crossed version may have (PR 700).
    let expired_v2 = edit(&chain.v2, r#""expires":2000000000"#, r#""expires":1000"#);
    let v3 = policy(3, Some(&expired_v2), &[&chain.d, &chain.e], 1, &[SYNC_12]);
    let v4 = policy(4, Some(&v3), &[&chain.d, &chain.e], 1, &[SYNC_6]);
    let request = [
        signed(POLICY, &expired_v2, &[&chain.a]),
        signed(POLICY, &v3, &[&chain.a, &chain.c, &chain.d]),
        signed(POLICY, &v4, &[&chain.d]),
    ]
    .concat();
    let followed = follow(Some(&followed_at(1, &chain.v1)), &request, &accepting);

    assert_eq!(followed.refusal(), None);
    assert!(followed.moved());
    assert_eq!(
        followed.answer(),
        Some(format!("policy 4 {}", hash_text(v4.as_bytes())))
    );
    assert_eq!(
        followed.baseline().map(|baseline| &baseline.origin),
        Some(&Origin::Followed)
    );
    let crossed: Vec<(u64, &str)> = followed
        .crossed()
        .iter()
        .map(|crossed| (crossed.version(), crossed.hash()))
        .collect();
    let (h2, h3, h4) = (
        hash_text(expired_v2.as_bytes()),
        hash_text(v3.as_bytes()),
        hash_text(v4.as_bytes()),
    );
    assert_eq!(
        crossed,
        [(2, h2.as_str()), (3, h3.as_str()), (4, h4.as_str())]
    );
    // Each version is described against the one before it, and not against the baseline.
    let changes: Vec<&str> = followed.crossed().iter().map(Crossed::change).collect();
    assert!(
        changes[0].starts_with("Compared with version 1, this changes "),
        "{}",
        changes[0]
    );
    assert!(changes[1].starts_with("Compared with version 2, this changes the admin keys"));
    assert!(changes[2].starts_with("Compared with version 3, "));
    assert_ne!(followed.crossed()[1].details(), []);
}

#[test]
fn a_recovery_key_alone_signs_a_document_that_replaces_every_other_admin_key_and_adds_a_recovery_key()
 {
    let chain = Chain::new();
    let (c, d) = (&chain.c, &chain.d);
    let head = policy(1, None, &[&chain.a, &chain.b, c], 1, &[RECOVERY_C]);
    let next = policy(
        2,
        Some(&head),
        &[c, d],
        1,
        &[RECOVERY_LAPTOP, RECOVERY_PHONE],
    );
    let followed = follow(
        Some(&followed_at(1, &head)),
        &signed(POLICY, &next, &[c]),
        &accepting,
    );
    assert_eq!(followed.refusal(), None);
    assert_eq!(reached(&followed), 2);
}

/// A console that moves is against the recovery keys, so a head with a recovery key needs 1 among the signers, and a
/// head with none needs its threshold alone (policydoc.md, "Recovery keys"). The refusal is in the table below.
#[test]
fn a_console_move_follows_with_a_recovery_signer_under_a_recovery_key_and_with_the_threshold_alone_under_none()
 {
    let chain = Chain::new();
    let (a, b, c) = (&chain.a, &chain.b, &chain.c);
    let with_recovery = policy(1, None, &[a, b, c], 1, &[RECOVERY_C]);
    let at_1 = policy(1, None, &[a, b, c], 1, &[]);
    let cases = [
        (
            "a console added under a recovery key, which that key signed",
            &with_recovery,
            policy(
                2,
                Some(&with_recovery),
                &[a, b, c],
                1,
                &[RECOVERY_C, CONSOLE],
            ),
            c,
        ),
        (
            "a console added under a head with no recovery key, which 1 of its 3 keys signed",
            &at_1,
            policy(2, Some(&at_1), &[a, b, c], 1, &[CONSOLE]),
            a,
        ),
    ];
    for (name, head, next, signer) in cases {
        let followed = follow(
            Some(&followed_at(1, head)),
            &signed(POLICY, &next, &[signer]),
            &accepting,
        );
        assert_eq!(followed.refusal(), None, "{name}");
        assert_eq!(reached(&followed), 2, "{name}");
    }
}

#[test]
fn an_entry_that_is_the_baseline_or_below_its_version_is_skipped_and_the_walk_goes_on() {
    let chain = Chain::new();
    // The baseline is version 3, which `a` and `c` no longer sign for, so a version below it that they signed would
    // refuse if it were read.
    let request = [
        signed(POLICY, &chain.v1, &[&chain.a, &chain.b]),
        signed(POLICY, &chain.v3, &[&chain.a, &chain.b]),
        signed(POLICY, &chain.v4, &[&chain.d]),
    ]
    .concat();
    let followed = follow(Some(&followed_at(3, &chain.v3)), &request, &accepting);
    assert_eq!(followed.refusal(), None);
    assert_eq!(reached(&followed), 4);
    assert_eq!(followed.crossed().len(), 1);
}

#[test]
fn an_entry_that_the_walk_refuses_leaves_the_baseline_where_it_was() {
    let chain = Chain::new();
    let (a, b, c, d) = (&chain.a, &chain.b, &chain.c, &chain.d);
    let other_tenant = policy(2, Some(&chain.v1), &[a, b, c], 2, &[(TENANT, OTHER_TENANT)]);
    let wrong_previous = policy(2, Some(&chain.v4), &[a, b, c], 2, &[]);
    let fork = policy(1, None, &[a, b, c], 2, &[SYNC_12]);
    // A change of the admin keys needs the threshold of 2, which 1 signature does not meet.
    let rotation = policy(2, Some(&chain.v1), &[d, &chain.e], 1, &[]);
    // `a` rewritten as its FIDO twin, which takes `a`'s vote away, so it is a change of the admin keys.
    let to_twin = |head: &str, threshold| {
        edit(
            &policy(2, Some(head), &[a, b, c], threshold, &[]),
            &a.line(),
            &a.twin_line(),
        )
    };
    let console_added = policy(2, Some(&chain.v1), &[a, b, c], 2, &[CONSOLE]);
    let at_1 = policy(1, None, &[a, b, c], 1, &[]);
    // `c` is the recovery key of the head and no longer 1 of the document that follows it.
    let with_recovery = policy(1, None, &[a, b, c], 1, &[RECOVERY_C]);
    let without_recovery = policy(2, Some(&with_recovery), &[a, b, c], 1, &[]);
    // A raised threshold outvotes the recovery key, so it is against the recovery keys though they stay.
    let raised = policy(2, Some(&with_recovery), &[a, b, c], 2, &[RECOVERY_C]);
    // A console that moves is against the recovery keys, so the head's threshold of 1 is not enough alone.
    let console_moved = policy(
        2,
        Some(&with_recovery),
        &[a, b, c],
        1,
        &[RECOVERY_C, CONSOLE],
    );
    // A head with no recovery key has none to sign, so a version after the first can't designate one.
    let designated_late = policy(2, Some(&at_1), &[a, b, c], 1, &[RECOVERY_C]);
    let garbage = "{}";
    let v2_signed_by_a = a.sign(POLICY, chain.v2.as_bytes());
    let not_the_signed_bytes = entry(chain.v2.as_bytes(), &[a.sign(POLICY, chain.v3.as_bytes())]);
    // A second check that gives `a`'s signature of version 2 the verdict `first`, `b`'s the verdict `second`, and any
    // other signature `Good`.
    let (sig_a, sig_b) = (v2_signed_by_a.clone(), b.sign(POLICY, chain.v2.as_bytes()));
    let verdicts_of_a_and_b = |first, second| -> Box<dyn SecondVerifier> {
        let (sig_a, sig_b) = (sig_a.clone(), sig_b.clone());
        Box::new(move |_: &str, _: &[u8], signature: &[u8], _: &KeyLine| {
            if signature == sig_a {
                first
            } else if signature == sig_b {
                second
            } else {
                Verdict::Good
            }
        })
    };

    let row = |name, baseline, request, want| Row {
        name,
        baseline,
        request,
        verifier: Box::new(accepting),
        want,
    };
    let rows = vec![
        row(
            "a version that skips 1",
            followed_at(1, &chain.v1),
            signed(POLICY, &chain.v3, &[a, b]),
            chain_refusal(2, ChainStop::Missing),
        ),
        row(
            "a document at the baseline's version that is not the baseline",
            followed_at(1, &chain.v1),
            signed(POLICY, &fork, &[a, b]),
            FollowRefusal::Fork { version: 1 },
        ),
        row(
            "a document of another tenant",
            followed_at(1, &chain.v1),
            signed(POLICY, &other_tenant, &[a, b]),
            chain_refusal(2, ChainStop::Tenant),
        ),
        row(
            "a document that names another document as its previous",
            followed_at(1, &chain.v1),
            signed(POLICY, &wrong_previous, &[a, b]),
            chain_refusal(2, ChainStop::Previous),
        ),
        row(
            "a version signed by the keys of the version before the one that it follows",
            followed_at(3, &chain.v3),
            signed(POLICY, &chain.v4, &[a, b]),
            chain_refusal(4, quorum_untrusted()),
        ),
        row(
            "a change of the admin keys that 1 of 3 admin keys and 1 of its own new keys signed",
            followed_at(1, &chain.v1),
            signed(POLICY, &rotation, &[a, d]),
            chain_refusal(
                2,
                ChainStop::Quorum {
                    signed: 1,
                    needed: 2,
                },
            ),
        ),
        row(
            "an admin key rewritten as its FIDO twin that 1 of 3 admin keys signed",
            followed_at(1, &chain.v1),
            signed(POLICY, &to_twin(&chain.v1, 2), &[a]),
            chain_refusal(
                2,
                ChainStop::Quorum {
                    signed: 1,
                    needed: 2,
                },
            ),
        ),
        row(
            "a console URL added that 1 of 3 admin keys signed",
            followed_at(1, &chain.v1),
            signed(POLICY, &console_added, &[a]),
            chain_refusal(
                2,
                ChainStop::Quorum {
                    signed: 1,
                    needed: 2,
                },
            ),
        ),
        row(
            "a change against the recovery keys that no recovery key signed",
            followed_at(1, &with_recovery),
            signed(POLICY, &without_recovery, &[a]),
            chain_refusal(2, ChainStop::Recovery),
        ),
        row(
            "a raised threshold that its own 2 keys and no recovery key signed",
            followed_at(1, &with_recovery),
            signed(POLICY, &raised, &[a, b]),
            chain_refusal(2, ChainStop::Recovery),
        ),
        row(
            "a console added under a recovery key that no recovery key signed",
            followed_at(1, &with_recovery),
            signed(POLICY, &console_moved, &[a]),
            chain_refusal(2, ChainStop::Recovery),
        ),
        row(
            "a first recovery key designated after version 1 that every admin key signed",
            followed_at(1, &at_1),
            signed(POLICY, &designated_late, &[a, b, c]),
            chain_refusal(2, ChainStop::Recovery),
        ),
        row(
            "an admin key rewritten as its FIDO twin that only the old encoding signed",
            followed_at(1, &at_1),
            signed(POLICY, &to_twin(&at_1, 1), &[a]),
            chain_refusal(
                2,
                ChainStop::OwnQuorum {
                    signed: 0,
                    needed: 1,
                },
            ),
        ),
        row(
            "a document that is no policy and that only a key the baseline does not trust signed",
            followed_at(1, &chain.v1),
            signed(POLICY, garbage, &[d]),
            chain_refusal(2, quorum_untrusted()),
        ),
        row(
            "a signature over other bytes than the document",
            followed_at(1, &chain.v1),
            not_the_signed_bytes,
            chain_refusal(
                2,
                ChainStop::Signature(SignatureFault::Sshsig(Reason::BadSignature)),
            ),
        ),
        row(
            "a signed document that is not a policy",
            followed_at(1, &chain.v1),
            signed(POLICY, garbage, &[a, b]),
            chain_refusal(
                2,
                ChainStop::Document(
                    tlmaccess_decode::policy::Policy::parse(POLICY, garbage.as_bytes())
                        .expect_err("a document with no fields is no policy"),
                ),
            ),
        ),
        Row {
            verifier: Box::new(signing::Listed {
                listed: vec![v2_signed_by_a.clone()],
                verdict: Verdict::Refused,
            }),
            ..row(
                "a signature that the second check refuses",
                followed_at(1, &chain.v1),
                entry(chain.v2.as_bytes(), std::slice::from_ref(&v2_signed_by_a)),
                chain_refusal(2, ChainStop::Signature(SignatureFault::OpenSshRefused)),
            )
        },
        Row {
            verifier: Box::new(signing::Listed {
                listed: vec![v2_signed_by_a.clone()],
                verdict: Verdict::NoVerdict,
            }),
            ..row(
                "a signature that the second check gives no verdict on",
                followed_at(1, &chain.v1),
                entry(chain.v2.as_bytes(), &[v2_signed_by_a]),
                chain_refusal(2, ChainStop::Signature(SignatureFault::CannotVerify)),
            )
        },
        Row {
            verifier: verdicts_of_a_and_b(Verdict::Good, Verdict::Refused),
            ..row(
                "a list whose first signature the second check accepts and whose second it refuses",
                followed_at(1, &chain.v1),
                entry(chain.v2.as_bytes(), &[sig_a.clone(), sig_b.clone()]),
                chain_refusal(2, ChainStop::Signature(SignatureFault::OpenSshRefused)),
            )
        },
        Row {
            verifier: verdicts_of_a_and_b(Verdict::NoVerdict, Verdict::Refused),
            ..row(
                "a list whose first signature gets no verdict and whose second the second check refuses",
                followed_at(1, &chain.v1),
                entry(chain.v2.as_bytes(), &[sig_a.clone(), sig_b.clone()]),
                chain_refusal(2, ChainStop::Signature(SignatureFault::CannotVerify)),
            )
        },
    ];

    let mut wrong = Vec::new();
    for row in rows {
        let followed = follow(Some(&row.baseline), &row.request, row.verifier.as_ref());
        let unmoved = followed.baseline() == Some(&row.baseline)
            && !followed.moved()
            && followed.crossed().is_empty()
            && followed.answer().is_none();
        if followed.refusal() != Some(&row.want) || !unmoved {
            wrong.push(format!(
                "{}: wanted {:?}, got {:?}, moved {}",
                row.name,
                row.want,
                followed.refusal(),
                followed.moved()
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn a_refusal_names_the_version_in_signer_mds_words() {
    let chain = Chain::new();
    let followed = follow(
        Some(&followed_at(1, &chain.v1)),
        &signed(POLICY, &chain.v3, &[&chain.a, &chain.b]),
        &accepting,
    );
    assert_eq!(
        followed.refusal().map(ToString::to_string).as_deref(),
        Some("refusing to follow: policy version 2 is missing")
    );
}

#[test]
fn a_refusal_keeps_what_the_entries_before_it_moved() {
    let chain = Chain::new();
    // Version 2 passes, and version 3 is signed by `d`, which version 2 does not trust.
    let request = [
        signed(POLICY, &chain.v2, &[&chain.a]),
        signed(POLICY, &chain.v3, &[&chain.d]),
    ]
    .concat();
    let followed = follow(Some(&followed_at(1, &chain.v1)), &request, &accepting);
    assert_eq!(
        followed.refusal(),
        Some(&chain_refusal(3, quorum_untrusted()))
    );
    assert_eq!(reached(&followed), 2);
    assert!(followed.moved() && followed.answer().is_none());
    assert_eq!(followed.crossed().len(), 1);
    assert_eq!(followed.crossed()[0].version(), 2);

    // The second check refuses version 3, which passed the first, and version 2 stays crossed.
    let third = signed(POLICY, &chain.v3, &[&chain.a, &chain.b]);
    let refused = signing::Listed {
        listed: vec![chain.a.sign(POLICY, chain.v3.as_bytes())],
        verdict: Verdict::Refused,
    };
    let request = [signed(POLICY, &chain.v2, &[&chain.a]), third].concat();
    let followed = follow(Some(&followed_at(1, &chain.v1)), &request, &refused);
    assert_eq!(
        followed.refusal(),
        Some(&chain_refusal(
            3,
            ChainStop::Signature(SignatureFault::OpenSshRefused)
        ))
    );
    assert_eq!(reached(&followed), 2);
}

/// A verifier that records each call and accepts it.
#[derive(Default)]
struct Recording(RefCell<Vec<(String, Vec<u8>, String)>>);

impl SecondVerifier for Recording {
    fn verify(&self, namespace: &str, message: &[u8], signature: &[u8], key: &KeyLine) -> Verdict {
        self.0.borrow_mut().push((
            namespace.to_owned(),
            [message, signature].concat(),
            key.key_text(),
        ));
        Verdict::Good
    }
}

#[test]
fn the_second_check_runs_for_each_signature_that_was_accepted_and_for_no_other() {
    let chain = Chain::new();
    // `d` signs version 2 as well, though version 1 does not trust it, so its signature is nobody's to check.
    let request = entry(
        chain.v2.as_bytes(),
        &[
            chain.a.sign(POLICY, chain.v2.as_bytes()),
            chain.d.sign(POLICY, chain.v2.as_bytes()),
            chain.b.sign(POLICY, chain.v2.as_bytes()),
        ],
    );
    let recording = Recording::default();
    let followed = follow(Some(&followed_at(1, &chain.v1)), &request, &recording);
    assert_eq!(followed.refusal(), None);
    let calls = recording.0.borrow();
    let expected: Vec<(String, Vec<u8>, String)> = [&chain.a, &chain.b]
        .iter()
        .map(|signer| {
            (
                POLICY.to_owned(),
                [
                    chain.v2.as_bytes(),
                    signer.sign(POLICY, chain.v2.as_bytes()).as_slice(),
                ]
                .concat(),
                signer.key_line().key_text(),
            )
        })
        .collect();
    assert_eq!(*calls, expected);
}

#[test]
fn an_entry_at_the_version_of_a_baseline_this_mac_signed_replaces_it_when_it_follows_the_version_before()
 {
    let chain = Chain::new();
    // This Mac signed version 2, which the coordinator never held. Another device's version 2 took its place.
    let own = policy(
        2,
        Some(&chain.v1),
        &[&chain.a, &chain.b, &chain.c],
        2,
        &[SYNC_8],
    );
    let baseline = signed_here(2, &own, Some(&chain.v1));
    let request = signed(POLICY, &chain.v2, &[&chain.a]);
    let followed = follow(Some(&baseline), &request, &accepting);

    assert_eq!(followed.refusal(), None);
    assert!(followed.moved());
    assert_eq!(
        followed.answer(),
        Some(format!("policy 2 {}", hash_text(chain.v2.as_bytes())))
    );
    let replaced = followed.replaced().expect("a replaced version");
    assert_eq!(
        (replaced.version(), replaced.hash()),
        (2, hash_text(own.as_bytes()).as_str())
    );
    assert_eq!(
        followed.baseline().map(|baseline| &baseline.origin),
        Some(&Origin::Followed)
    );
    // The version that took its place is described against the version before the replaced one.
    assert_eq!(followed.crossed().len(), 1);
    assert!(
        followed.crossed()[0]
            .change()
            .starts_with("Compared with version 1, ")
    );
}

#[test]
fn follow_answers_the_tenant_of_the_baseline_that_it_opened_and_none_for_one_it_never_opened() {
    let chain = Chain::new();
    let baseline = followed_at(1, &chain.v1);
    let rows = [
        (
            "a walk from the baseline",
            signed(POLICY, &chain.v2, &[&chain.a]),
            (Some(TENANT), 2),
        ),
        (
            "a request that fails framing, which leaves the baseline as given",
            vec![0; FOLLOW_LIMIT + 1],
            (None, 1),
        ),
    ];
    let mut wrong = Vec::new();
    for (name, request, want) in rows {
        let followed = follow(Some(&baseline), &request, &accepting);
        let got = (followed.baseline_tenant(), reached(&followed));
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
fn an_entry_at_the_baselines_version_is_a_fork_unless_every_condition_of_the_replacement_holds() {
    let chain = Chain::new();
    let own = policy(
        2,
        Some(&chain.v1),
        &[&chain.a, &chain.b, &chain.c],
        2,
        &[SYNC_8],
    );
    let own_first = policy(1, None, &[&chain.a, &chain.b, &chain.c], 2, &[SYNC_8]);
    let matched = Baseline {
        origin: Origin::Signed {
            before: Some(head(1, &chain.v1)),
            matched: true,
        },
        ..signed_here(2, &own, Some(&chain.v1))
    };
    let not_after_before = policy(2, Some(&chain.v4), &[&chain.a, &chain.b, &chain.c], 2, &[]);
    let (a, d) = (&chain.a, &chain.d);
    let rows = vec![
        (
            "a baseline that this Mac did not sign",
            followed_at(2, &own),
            signed(POLICY, &chain.v2, &[a]),
            FollowRefusal::Fork { version: 2 },
        ),
        (
            "a baseline that an entry has matched since",
            matched,
            signed(POLICY, &chain.v2, &[a]),
            FollowRefusal::Fork { version: 2 },
        ),
        (
            "a baseline at version 1, even with a version held before it",
            Baseline {
                head: head(1, &own_first),
                origin: Origin::Signed {
                    before: Some(head(1, &chain.v1)),
                    matched: false,
                },
            },
            signed(POLICY, &chain.v1, &[a]),
            FollowRefusal::Fork { version: 1 },
        ),
        (
            "a baseline whose version before it is not held",
            signed_here(2, &own, None),
            signed(POLICY, &chain.v2, &[a]),
            FollowRefusal::Fork { version: 2 },
        ),
        (
            "an entry that the version before the baseline's keys did not sign",
            signed_here(2, &own, Some(&chain.v1)),
            signed(POLICY, &chain.v2, &[d]),
            chain_refusal(2, quorum_untrusted()),
        ),
        (
            "an entry that does not name the version before the baseline",
            signed_here(2, &own, Some(&chain.v1)),
            signed(POLICY, &not_after_before, &[a]),
            chain_refusal(2, ChainStop::Previous),
        ),
    ];
    let mut wrong = Vec::new();
    for (name, baseline, request, want) in rows {
        let followed = follow(Some(&baseline), &request, &accepting);
        let unmoved = followed.baseline() == Some(&baseline)
            && !followed.moved()
            && followed.replaced().is_none();
        if followed.refusal() != Some(&want) || !unmoved {
            wrong.push(format!(
                "{name}: wanted {want:?}, got {:?}",
                followed.refusal()
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn an_entry_with_the_hash_of_a_baseline_this_mac_signed_matches_it_so_that_a_later_fork_does_not_replace_it()
 {
    let chain = Chain::new();
    let own = policy(
        2,
        Some(&chain.v1),
        &[&chain.a, &chain.b, &chain.c],
        2,
        &[SYNC_8],
    );
    let baseline = signed_here(2, &own, Some(&chain.v1));
    let request = [
        signed(POLICY, &own, &[&chain.a]),
        signed(POLICY, &chain.v2, &[&chain.a]),
    ]
    .concat();
    let followed = follow(Some(&baseline), &request, &accepting);
    let refusal = followed.refusal().expect("a refusal");
    assert_eq!(refusal, &FollowRefusal::Fork { version: 2 });
    assert_eq!(refusal.to_string(), "refusing to follow: fork at 2");
    assert_eq!(
        followed.baseline().map(|baseline| &baseline.origin),
        Some(&Origin::Signed {
            before: Some(head(1, &chain.v1)),
            matched: true
        })
    );
    assert!(!followed.moved());
}

/// A row of the recovery table: its name, the baseline, the request, the refusal line, the answer line, and the baseline
/// that the app stores after the call.
type RecoveryRow<'a> = (
    &'a str,
    &'a Baseline,
    Vec<u8>,
    Option<String>,
    Option<String>,
    Baseline,
);

/// signer.md, "`follow`", steps 3, 4 and 8, for a baseline that `sign-recovery-publish` stored, and for a move baseline,
/// which is a recovery baseline for every rule ("Notation"): while it is unmatched, only an entry with its own bytes
/// moves anything, and every entry at its version with another hash or above it refuses with no fork named, even 1 that
/// its own recovery key, or the key that the move brought in, signed. Each row asserts the refusal line, the answer line
/// and the baseline that the app stores.
#[test]
fn an_unmatched_recovery_baseline_answers_recovery_and_moves_only_once_an_entry_with_its_bytes_matches_it()
 {
    let chain = Chain::new();
    let (a, b, c, d) = (&chain.a, &chain.b, &chain.c, &chain.d);
    // The recovery publish at version 2, whose recovery key `c` alone meets its threshold of 1.
    let own = policy(2, Some(&chain.v1), &[a, b, c], 1, &[RECOVERY_C]);
    let fork = policy(2, Some(&chain.v1), &[a, b, c], 1, &[RECOVERY_C, SYNC_8]);
    let ahead = policy(3, Some(&own), &[a, b, c], 1, &[RECOVERY_C, SYNC_12]);
    let unmatched = recovered_here(2, &own);
    let matched = Baseline {
        origin: Origin::Recovery { matched: true },
        ..recovered_here(2, &own)
    };
    let held = signed(POLICY, &own, &[c]);
    let by_recovery_key = signed(POLICY, &ahead, &[c]);
    let (own_hash, ahead_hash) = (hash_text(own.as_bytes()), hash_text(ahead.as_bytes()));
    // The move publish at version 2, whose admin key `c`, the key that it moved here, alone meets its threshold of 1.
    let moved = policy(2, Some(&chain.v1), &[a, b, c], 1, &[SYNC_6]);
    let moved_fork = policy(2, Some(&chain.v1), &[a, b, c], 1, &[SYNC_8]);
    let moved_ahead = policy(3, Some(&moved), &[a, b, c], 1, &[SYNC_12]);
    let unmatched_move = moved_here(2, &moved);
    let matched_move = Baseline {
        origin: Origin::Move { matched: true },
        ..moved_here(2, &moved)
    };
    let by_moved_key = signed(POLICY, &moved_ahead, &[c]);
    let (moved_hash, moved_ahead_hash) = (
        hash_text(moved.as_bytes()),
        hash_text(moved_ahead.as_bytes()),
    );
    let unconfirmed = "refusing to follow: unconfirmed recovery at 2".to_owned();
    let rows: Vec<RecoveryRow<'_>> = vec![
        (
            "no entry",
            &unmatched,
            Vec::new(),
            None,
            Some(format!("recovery 2 {own_hash}")),
            unmatched.clone(),
        ),
        (
            "an entry with its bytes",
            &unmatched,
            held.clone(),
            None,
            Some(format!("policy 2 {own_hash}")),
            matched.clone(),
        ),
        (
            "an entry at its version with another hash",
            &unmatched,
            signed(POLICY, &fork, &[c]),
            Some(unconfirmed.clone()),
            None,
            unmatched.clone(),
        ),
        (
            "the version after it, signed by its own recovery key",
            &unmatched,
            by_recovery_key.clone(),
            Some(unconfirmed.clone()),
            None,
            unmatched.clone(),
        ),
        (
            "a move baseline, and no entry",
            &unmatched_move,
            Vec::new(),
            None,
            Some(format!("recovery 2 {moved_hash}")),
            unmatched_move.clone(),
        ),
        (
            "a move baseline, and an entry with its bytes",
            &unmatched_move,
            signed(POLICY, &moved, &[c]),
            None,
            Some(format!("policy 2 {moved_hash}")),
            matched_move.clone(),
        ),
        (
            "a move baseline, and an entry at its version with another hash",
            &unmatched_move,
            signed(POLICY, &moved_fork, &[c]),
            Some(unconfirmed.clone()),
            None,
            unmatched_move.clone(),
        ),
        (
            "a move baseline, and the version after it, signed by the key that it moved here",
            &unmatched_move,
            by_moved_key.clone(),
            Some(unconfirmed),
            None,
            unmatched_move.clone(),
        ),
        (
            "a matched move baseline, and the version after it",
            &matched_move,
            by_moved_key,
            None,
            Some(format!("policy 3 {moved_ahead_hash}")),
            followed_at(3, &moved_ahead),
        ),
        (
            "an entry below its version",
            &unmatched,
            signed(POLICY, &chain.v1, &[a, b]),
            None,
            Some(format!("recovery 2 {own_hash}")),
            unmatched.clone(),
        ),
        (
            "an entry with its bytes, then the version after it",
            &unmatched,
            [held.clone(), by_recovery_key.clone()].concat(),
            None,
            Some(format!("policy 3 {ahead_hash}")),
            followed_at(3, &ahead),
        ),
        (
            "an entry with its bytes, then the version after it signed by a key that it does not trust",
            &unmatched,
            [held, signed(POLICY, &ahead, &[d])].concat(),
            Some(chain_refusal(3, quorum_untrusted()).to_string()),
            None,
            matched.clone(),
        ),
        (
            "a matched one, and no entry",
            &matched,
            Vec::new(),
            None,
            Some(format!("policy 2 {own_hash}")),
            matched.clone(),
        ),
        (
            "a matched one, and an entry at its version with another hash",
            &matched,
            signed(POLICY, &fork, &[c]),
            Some("refusing to follow: fork at 2".to_owned()),
            None,
            matched.clone(),
        ),
        (
            "a matched one, and the version after it",
            &matched,
            by_recovery_key,
            None,
            Some(format!("policy 3 {ahead_hash}")),
            followed_at(3, &ahead),
        ),
    ];
    // The baseline after the call is compared by its version and origin, so that a failure prints no document.
    let stored = |baseline: &Baseline| (baseline.head.version(), baseline.origin.clone());
    let mut wrong = Vec::new();
    for (name, baseline, request, refusal, answer, after) in rows {
        let followed = follow(Some(baseline), &request, &accepting);
        let got = (
            followed.refusal().map(ToString::to_string),
            followed.answer(),
            followed.baseline().map(stored),
        );
        let want = (refusal, answer, Some(stored(&after)));
        if got != want {
            wrong.push(format!("{name}: wanted {want:?}, got {got:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
