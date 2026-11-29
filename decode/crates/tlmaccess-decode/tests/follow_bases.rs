//! The grants entries of `follow` (signer.md, "`follow`", step 6), through its public entry point with real signed bytes:
//! the runs that the armor's namespace groups, the first entry of a run that the baseline's admin keys sign, each later
//! entry that is held to the one before it as bundle.md holds a walk over documents that were applied in the past, and
//! the base that each run that passes gives its server.
//!
//! The owner document is the corpus's accepting grants document with its accounts and delegations replaced, so that each
//! rule of a delegated step has an account or a delegation of its own, and each row edits 1 rule at a time so that it
//! goes red for the guard it is about and for no other.

// A table is 1 list of documents, which rustfmt spreads over several lines for each row.
#![allow(clippy::too_many_lines)]

mod common;
mod signing;
mod stdin;

use std::fs;

use common::{corpus, hash_text};
use sha2::{Digest, Sha256};
use signing::{DELEGATED, GRANTS, Listed, POLICY, Signer, accepting, edit, edits, policy, signed};
use tlmaccess_decode::follow::{
    Baseline, FollowRefusal, Followed, Origin, SecondVerifier, Verdict, follow,
};
use tlmaccess_decode::{PolicyHead, Refusal, StoredFault};

const TENANT: &str = "0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74";
const OTHER_TENANT: &str = "1c2f5d0f-8b4e-4f63-8d97-4e3b2a1f6c85";
const ZERO_PREVIOUS: &str =
    r#""previous":"sha256:0000000000000000000000000000000000000000000000000000000000000000""#;

// The seeds of the keys of the world. `A`, `B` and `C` are the admin keys of the baseline and `D` and `E` replace them.
// `C1` and `C2` are the 2 keys of the delegation `ci`, whose quorum is 2. `X1` is the key of `cert1`, which signs
// certificates only, `F1` the key of `far`, whose hosts lack the server, and `O1` the key of `ops2`.
const A: u8 = 1;
const B: u8 = 2;
const C: u8 = 3;
const D: u8 = 4;
const E: u8 = 5;
const C1: u8 = 11;
const C2: u8 = 12;
const X1: u8 = 13;
const F1: u8 = 14;
const O1: u8 = 15;

/// The accounts of the owner document. `deploy` is the account that the delegation `ci` changes in the passing steps,
/// and the others each hold 1 thing that a delegate may not touch: `adm1` an admin principal, `ln1` a bounded line of the
/// routine CA, `dl1` the principals of the delegation `ops2`, and `logs` and `ops` accounts that `ci` does not name.
const ACCOUNTS: &str = concat!(
    r#"{"adm1":{"admin_principals":["adm1@s2"]},"#,
    r#""deploy":{"bounded":[{"ca":"ci","command":"/usr/local/bin/deploy","from":"192.0.2.0/24","principal":"deploy@s2"}],"#,
    r#""delegated":{"ci":["ci-job@s2"],"ops2":["ops-job@s2"]},"routine_principals":["deploy@s2"]},"#,
    r#""dl1":{"delegated":{"ops2":["dl-job@s2"]}},"#,
    r#""ln1":{"bounded":[{"ca":"routine","principal":"ln1@s2"}],"routine_principals":["ln1@s2"]},"#,
    r#""logs":{"routine_principals":["logs@s2"]},"ops":{"admin_principals":["ops@s2"]},"#,
    r#""root":{"admin_principals":["root@s2"]}}"#,
);

/// What the delegation `ci` changes in the passing steps: the owner's routine principal of `deploy` goes, and then its own
/// delegated principals go.
const REMOVE_ROUTINE: (&str, &str) = (
    r#""delegated":{"ci":["ci-job@s2"],"ops2":["ops-job@s2"]},"routine_principals":["deploy@s2"]}"#,
    r#""delegated":{"ci":["ci-job@s2"],"ops2":["ops-job@s2"]}}"#,
);
const REMOVE_OWN: (&str, &str) = (
    r#""delegated":{"ci":["ci-job@s2"],"ops2":["ops-job@s2"]}}"#,
    r#""delegated":{"ops2":["ops-job@s2"]}}"#,
);

/// The keys of the world, made from the seeds above.
struct World {
    a: Signer,
    b: Signer,
    c: Signer,
    d: Signer,
    e: Signer,
    c1: Signer,
    c2: Signer,
    x1: Signer,
    f1: Signer,
    o1: Signer,
}

impl World {
    fn new() -> Self {
        let seed = Signer::new;
        Self {
            a: seed(A),
            b: seed(B),
            c: seed(C),
            d: seed(D),
            e: seed(E),
            c1: seed(C1),
            c2: seed(C2),
            x1: seed(X1),
            f1: seed(F1),
            o1: seed(O1),
        }
    }

    /// The policy at version 1 with `a`, `b` and `c` as its admin keys and a threshold of 2, which is the baseline.
    fn baseline(&self) -> Baseline {
        let text = policy(1, None, &[&self.a, &self.b, &self.c], 2, &[]);
        Baseline {
            head: PolicyHead::new(
                1,
                &Sha256::digest(text.as_bytes()),
                text.as_bytes().to_vec(),
            )
            .expect("a hash of 32 bytes"),
            origin: Origin::Followed,
        }
    }

    /// The delegations of the owner document, in the order of their IDs.
    fn delegations(&self) -> String {
        let delegation = |keys: &[&Signer],
                          quorum: u64,
                          accounts: &str,
                          hosts: &str,
                          kinds: &str| {
            let keys: Vec<String> = keys
                .iter()
                .map(|key| format!(r#""{}""#, key.line()))
                .collect();
            format!(
                r#"{{"expires":4000000000,"keys":[{}],"quorum":{quorum},"scope":{{"accounts":{accounts},"hosts":{hosts},"kinds":{kinds}}}}}"#,
                keys.join(",")
            )
        };
        let cert1 = delegation(&[&self.x1], 1, r#"["deploy"]"#, r#"["s2"]"#, r#"["cert"]"#);
        let ci = delegation(
            &[&self.c1, &self.c2],
            2,
            r#"["adm1","deploy","dl1","ln1"]"#,
            r#"["s2","s3"]"#,
            r#"["cert","policy"]"#,
        );
        let far = delegation(
            &[&self.f1],
            1,
            r#"["deploy"]"#,
            r#"["s9"]"#,
            r#"["policy"]"#,
        );
        let ops2 = delegation(
            &[&self.o1],
            1,
            r#"["deploy","dl1","logs"]"#,
            r#"["s2","s3"]"#,
            r#"["policy"]"#,
        );
        format!(r#"{{"cert1":{cert1},"ci":{ci},"far":{far},"ops2":{ops2}}}"#)
    }

    /// The owner document: the corpus's accepting grants document at version 2, with the accounts and the delegations
    /// above, and then each of `changes` applied.
    fn owner(&self, changes: &[(&str, &str)]) -> String {
        let path = corpus().join("bundle/msg/grants-accept-base.json");
        let base =
            fs::read_to_string(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
        let (_, rest) = base
            .split_once(r#","admin_keys":["#)
            .expect("the corpus document has admin keys after its accounts");
        let (middle, tail) = rest
            .split_once(r#""delegations":"#)
            .expect("the corpus document has delegations");
        let (_, after) = tail
            .split_once(r#","expires":2000000000,"narrowing_key""#)
            .expect("the delegations end before the expiry");
        let text = format!(
            r#"{{"accounts":{ACCOUNTS},"admin_keys":[{middle}"delegations":{},"expires":2000000000,"narrowing_key"{after}"#,
            self.delegations()
        );
        edits(&text, changes)
    }

    /// The delegated document at `version` that names `previous` as the document before it. It is the owner document with
    /// `changes`, so a document that follows it names the same `changes` again, and only what a row means to change
    /// differs.
    fn delegated(&self, previous: &str, version: u64, changes: &[(&str, &str)]) -> String {
        let named = format!(r#""previous":"{}""#, hash_text(previous.as_bytes()));
        let text = edit(&self.owner(changes), ZERO_PREVIOUS, &named);
        edit(
            &text,
            r#""version":2}"#,
            &format!(r#""version":{version}}}"#),
        )
    }
}

/// A request of 1 owner entry that gives no base, and the second check that it runs under.
struct OwnerRow {
    name: &'static str,
    request: Vec<u8>,
    verifier: Box<dyn SecondVerifier>,
}

/// What a request gave: the server, version and delegated mark of each base.
fn bases(followed: &Followed) -> Vec<(String, u64, bool)> {
    followed
        .bases()
        .iter()
        .map(|base| {
            (
                base.server().to_owned(),
                base.head().version(),
                base.head().delegated(),
            )
        })
        .collect()
}

#[test]
fn an_owner_run_gives_its_server_the_last_document_of_the_run_as_a_base() {
    let world = World::new();
    let baseline = world.baseline();
    let g1 = world.owner(&[]);
    let d2 = world.delegated(&g1, 3, &[REMOVE_ROUTINE]);
    let d3 = world.delegated(&d2, 4, &[REMOVE_ROUTINE, REMOVE_OWN]);
    let (c1, c2) = (&world.c1, &world.c2);

    let owner_only = follow(
        Some(&baseline),
        &signed(GRANTS, &g1, &[&world.a, &world.b]),
        &accepting,
    );
    assert_eq!(owner_only.refusal(), None);
    assert_eq!(bases(&owner_only), [("s2".to_owned(), 2, false)]);
    assert_eq!(owner_only.bases()[0].head().document(), g1.as_bytes());
    assert!(!owner_only.moved());

    let request = [
        signed(GRANTS, &g1, &[&world.a, &world.b]),
        signed(DELEGATED, &d2, &[c1, c2]),
        signed(DELEGATED, &d3, &[c1, c2]),
    ]
    .concat();
    let followed = follow(Some(&baseline), &request, &accepting);
    assert_eq!(followed.refusal(), None);
    assert_eq!(bases(&followed), [("s2".to_owned(), 4, true)]);
    assert_eq!(followed.bases()[0].head().document(), d3.as_bytes());
    assert_eq!(
        followed.bases()[0].head().hash(),
        Sha256::digest(d3.as_bytes()).as_slice()
    );
    assert_eq!(
        followed.answer(),
        Some(format!("policy 1 {}", hash_text(baseline.head.document())))
    );
}

#[test]
fn a_run_that_fails_gives_no_base_and_the_request_goes_on() {
    let world = World::new();
    let baseline = world.baseline();
    let to_s3 = [(r#""server":"s2""#, r#""server":"s3""#)];
    let (g1, g1_s3) = (world.owner(&[]), world.owner(&to_s3));
    let d_s3 = world.delegated(&g1_s3, 3, &to_s3);
    // The first run is under the quorum, so it gives no base, and the delegated entry after the second owner entry
    // belongs to the second run and not to the first.
    let request = [
        signed(GRANTS, &g1, &[&world.a]),
        signed(GRANTS, &g1_s3, &[&world.a, &world.b]),
        signed(DELEGATED, &d_s3, &[&world.c1, &world.c2]),
    ]
    .concat();
    let followed = follow(Some(&baseline), &request, &accepting);
    assert_eq!(followed.refusal(), None);
    assert_eq!(bases(&followed), [("s3".to_owned(), 3, true)]);

    // A later run of a server takes the place of an earlier one.
    let later = world.owner(&[(r#""routine_sync_hours":24"#, r#""routine_sync_hours":12"#)]);
    let request = [
        signed(GRANTS, &g1, &[&world.a, &world.b]),
        signed(GRANTS, &later, &[&world.a, &world.b]),
    ]
    .concat();
    let followed = follow(Some(&baseline), &request, &accepting);
    assert_eq!(followed.bases().len(), 1);
    assert_eq!(followed.bases()[0].head().document(), later.as_bytes());
}

#[test]
fn the_first_entry_of_a_run_must_be_an_owner_document_of_the_baselines_tenant_that_its_admin_keys_signed()
 {
    let world = World::new();
    let baseline = world.baseline();
    let (a, b, d, e) = (&world.a, &world.b, &world.d, &world.e);
    let g1 = world.owner(&[]);
    let other_tenant = world.owner(&[(TENANT, OTHER_TENANT)]);
    let signature = a.sign(GRANTS, g1.as_bytes());

    let row = |name, request| OwnerRow {
        name,
        request,
        verifier: Box::new(accepting),
    };
    let listed = |verdict| {
        Box::new(Listed {
            listed: vec![signature.clone()],
            verdict,
        })
    };
    let rows = vec![
        row(
            "1 of the 2 admin keys that the threshold needs",
            signed(GRANTS, &g1, &[a]),
        ),
        row(
            "keys that are no admin keys of the baseline",
            signed(GRANTS, &g1, &[d, e]),
        ),
        row(
            "a document of another tenant",
            signed(GRANTS, &other_tenant, &[a, b]),
        ),
        row(
            "a signed message that is no grants document",
            signed(GRANTS, "{}", &[a, b]),
        ),
        OwnerRow {
            verifier: listed(Verdict::Refused),
            ..row(
                "a signature that the second check refuses",
                signed(GRANTS, &g1, &[a, b]),
            )
        },
        OwnerRow {
            verifier: listed(Verdict::NoVerdict),
            ..row(
                "a signature that the second check gives no verdict on",
                signed(GRANTS, &g1, &[a, b]),
            )
        },
    ];
    let mut wrong = Vec::new();
    for row in rows {
        let followed = follow(Some(&baseline), &row.request, row.verifier.as_ref());
        if !followed.bases().is_empty() || followed.refusal().is_some() {
            wrong.push(format!(
                "{}: wanted no base and no refusal, got {:?} and {:?}",
                row.name,
                bases(&followed),
                followed.refusal()
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn the_grants_entries_are_held_to_the_baseline_that_the_walk_reached() {
    let world = World::new();
    let baseline = world.baseline();
    let v1 = std::str::from_utf8(baseline.head.document()).expect("a policy is text");
    // Version 2 replaces the admin keys by `d` and `e` with a threshold of 1, and `a`, `b` and `d` sign it.
    let v2 = policy(2, Some(v1), &[&world.d, &world.e], 1, &[]);
    let g1 = world.owner(&[]);
    let walk = signed(POLICY, &v2, &[&world.a, &world.b, &world.d]);

    let new_keys = follow(
        Some(&baseline),
        &[walk.clone(), signed(GRANTS, &g1, &[&world.d])].concat(),
        &accepting,
    );
    assert_eq!(new_keys.refusal(), None);
    assert!(new_keys.moved());
    assert_eq!(bases(&new_keys), [("s2".to_owned(), 2, false)]);

    let old_keys = follow(
        Some(&baseline),
        &[walk, signed(GRANTS, &g1, &[&world.a, &world.b])].concat(),
        &accepting,
    );
    assert_eq!(old_keys.refusal(), None);
    assert!(old_keys.moved() && old_keys.bases().is_empty());
}

/// signer.md, "`follow`", step 6: under an unmatched recovery baseline, a move baseline included, nothing has shown that the chain holds it, so its
/// admin keys verify no run. The policy entries come first, so 1 with the baseline's bytes matches it, and the grants
/// entries of the same call are then read.
#[test]
fn grants_entries_give_no_base_under_an_unmatched_recovery_baseline_until_an_entry_matches_it() {
    let world = World::new();
    let unmatched = |origin| Baseline {
        origin,
        ..world.baseline()
    };
    let (recovery, moved) = (
        unmatched(Origin::Recovery { matched: false }),
        unmatched(Origin::Move { matched: false }),
    );
    let v1 = std::str::from_utf8(recovery.head.document()).expect("a policy is text");
    let grants = signed(GRANTS, &world.owner(&[]), &[&world.a, &world.b]);
    let matching = signed(POLICY, v1, &[&world.a, &world.b]);
    let rows = [
        ("no policy entry", &recovery, grants.clone(), Vec::new()),
        (
            "a move baseline, and no policy entry",
            &moved,
            grants.clone(),
            Vec::new(),
        ),
        (
            "a policy entry with the baseline's bytes first",
            &recovery,
            [matching, grants].concat(),
            vec![("s2".to_owned(), 2, false)],
        ),
    ];
    for (name, baseline, request, want) in rows {
        let followed = follow(Some(baseline), &request, &accepting);
        assert_eq!(followed.refusal(), None, "{name}");
        assert_eq!(bases(&followed), want, "{name}");
    }
}

#[test]
fn a_delegated_entry_is_held_to_the_document_before_it_and_to_its_delegation() {
    /// A delegated document that follows the owner document, and the seeds of the keys that signed it.
    struct Row {
        name: &'static str,
        document: String,
        signers: &'static [u8],
        /// Whether the run gives a base.
        passes: bool,
    }

    const BOTH: &[u8] = &[C1, C2];
    let world = World::new();
    let baseline = world.baseline();
    let g1 = world.owner(&[]);
    // A document that follows `g1` with `changes`, signed by `signers`.
    let row = |name, changes: &[(&str, &str)], signers, passes| Row {
        name,
        document: world.delegated(&g1, 3, changes),
        signers,
        passes,
    };
    let sync = (r#""routine_sync_hours":24"#, r#""routine_sync_hours":12"#);
    let own_list = (
        r#""ci":["ci-job@s2"],"ops2""#,
        r#""ci":["ci-job@s2","deploy@s2"],"ops2""#,
    );
    let rows = vec![
        // What the delegation may do.
        row("no change at all", &[], BOTH, true),
        row(
            "its own list gains deploy@s2, the 1 principal it may add",
            &[own_list],
            BOTH,
            true,
        ),
        // Who signed.
        row("1 of the 2 keys of its quorum", &[], &[C1], false),
        row("keys of 2 delegations", &[], &[C1, O1], false),
        row("admin keys, which are no delegate's", &[], &[A, B], false),
        row("a delegation that signs no documents", &[], &[X1], false),
        row(
            "a delegation that does not cover the server",
            &[],
            &[F1],
            false,
        ),
        // The chain.
        Row {
            document: world.delegated(&g1, 4, &[]),
            ..row("a version 2 above", &[], BOTH, false)
        },
        Row {
            document: edit(
                &world.delegated(&g1, 3, &[]),
                &format!(r#""previous":"{}""#, hash_text(g1.as_bytes())),
                &format!(r#""previous":"{}""#, hash_text(b"another")),
            ),
            ..row("a previous that names another document", &[], BOTH, false)
        },
        row("another tenant", &[(TENANT, OTHER_TENANT)], BOTH, false),
        row(
            "another server",
            &[(r#""server":"s2""#, r#""server":"s3""#)],
            BOTH,
            false,
        ),
        row("a field other than the accounts", &[sync], BOTH, false),
        row(
            "the delegations, with its own quorum lowered",
            &[(r#""quorum":2,"#, r#""quorum":1,"#)],
            BOTH,
            false,
        ),
        // The accounts.
        row(
            "the admin principals of an account",
            &[(
                r#""ops":{"admin_principals":["ops@s2"]}"#,
                r#""ops":{"admin_principals":["ops@s2","ops@s3"]}"#,
            )],
            BOTH,
            false,
        ),
        row(
            "an account that its scope does not name, changed",
            &[(
                r#""logs":{"routine_principals":["logs@s2"]}"#,
                r#""logs":{}"#,
            )],
            BOTH,
            false,
        ),
        row(
            "an account that its scope does not name, removed",
            &[(r#","logs":{"routine_principals":["logs@s2"]}"#, "")],
            BOTH,
            false,
        ),
        row(
            "a bounded line added",
            &[(
                r#""principal":"deploy@s2"}],"#,
                r#""principal":"deploy@s2"},{"ca":"ci","command":"/usr/local/bin/deploy","from":"192.0.2.0/24","principal":"deploy@s3"}],"#,
            )],
            BOTH,
            false,
        ),
        row(
            "a bounded line with another command",
            &[(
                r#""command":"/usr/local/bin/deploy""#,
                r#""command":"/usr/local/bin/other""#,
            )],
            BOTH,
            false,
        ),
        row(
            "a bounded line with another source address",
            &[(r#""from":"192.0.2.0/24""#, r#""from":"192.0.2.0/25""#)],
            BOTH,
            false,
        ),
        row(
            "a bounded line with another CA",
            &[(r#"{"ca":"ci","command""#, r#"{"ca":"routine","command""#)],
            BOTH,
            false,
        ),
        row(
            "a bounded line of another CA removed",
            &[(
                r#""ln1":{"bounded":[{"ca":"routine","principal":"ln1@s2"}],"#,
                r#""ln1":{"#,
            )],
            BOTH,
            false,
        ),
        row(
            "a principal added to the routine principals",
            &[(
                r#""routine_principals":["deploy@s2"]"#,
                r#""routine_principals":["deploy@s2","deploy@s3"]"#,
            )],
            BOTH,
            false,
        ),
        row(
            "the principals of another delegation changed",
            &[(
                r#""ops2":["ops-job@s2"]},"routine"#,
                r#""ops2":["ops-job@s2","x@s2"]},"routine"#,
            )],
            BOTH,
            false,
        ),
        row(
            "the principals of another delegation removed from an account",
            &[(
                r#""delegated":{"ci":["ci-job@s2"],"ops2":["ops-job@s2"]}"#,
                r#""delegated":{"ci":["ci-job@s2"]}"#,
            )],
            BOTH,
            false,
        ),
        row(
            "its own list gains a principal that is not deploy@s2",
            &[(
                r#""ci":["ci-job@s2"],"ops2""#,
                r#""ci":["ci-job@s2","other@s2"],"ops2""#,
            )],
            BOTH,
            false,
        ),
        row(
            "an account with admin principals removed",
            &[(r#""adm1":{"admin_principals":["adm1@s2"]},"#, "")],
            BOTH,
            false,
        ),
        row(
            "an account with a bounded line of another CA removed",
            &[(
                r#""ln1":{"bounded":[{"ca":"routine","principal":"ln1@s2"}],"routine_principals":["ln1@s2"]},"#,
                "",
            )],
            BOTH,
            false,
        ),
        row(
            "an account with the principals of another delegation removed",
            &[(r#""dl1":{"delegated":{"ops2":["dl-job@s2"]}},"#, "")],
            BOTH,
            false,
        ),
    ];
    let mut wrong = Vec::new();
    for row in rows {
        let signers: Vec<Signer> = row.signers.iter().map(|seed| Signer::new(*seed)).collect();
        let request = [
            signed(GRANTS, &g1, &[&world.a, &world.b]),
            signed(
                DELEGATED,
                &row.document,
                &signers.iter().collect::<Vec<_>>(),
            ),
        ]
        .concat();
        let followed = follow(Some(&baseline), &request, &accepting);
        let want = if row.passes {
            vec![("s2".to_owned(), 3, true)]
        } else {
            Vec::new()
        };
        if bases(&followed) != want || followed.refusal().is_some() {
            wrong.push(format!(
                "{}: wanted {want:?}, got {:?} and {:?}",
                row.name,
                bases(&followed),
                followed.refusal()
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// An edit that gives a document the owner's `confirm_by`, which the owner document before the delegated one has.
const CONFIRM_BY: (&str, &str) = (
    r#""delegations":"#,
    r#""confirm_by":1900000000,"delegations":"#,
);

#[test]
fn a_delegated_entry_may_lack_the_confirm_by_of_the_owner_document_but_not_have_one() {
    let world = World::new();
    let baseline = world.baseline();
    let g1 = world.owner(&[CONFIRM_BY]);
    for (name, changes, passes) in [
        ("a document with none", &[][..], true),
        ("a document with the owner's own", &[CONFIRM_BY][..], false),
    ] {
        let d2 = world.delegated(&g1, 3, changes);
        let request = [
            signed(GRANTS, &g1, &[&world.a, &world.b]),
            signed(DELEGATED, &d2, &[&world.c1, &world.c2]),
        ]
        .concat();
        let followed = follow(Some(&baseline), &request, &accepting);
        let want = if passes {
            vec![("s2".to_owned(), 3, true)]
        } else {
            Vec::new()
        };
        assert_eq!(bases(&followed), want, "{name}");
    }
}

#[test]
fn a_delegated_signature_that_ssh_keygen_refuses_or_cannot_judge_gives_no_base() {
    let world = World::new();
    let baseline = world.baseline();
    let g1 = world.owner(&[]);
    let d2 = world.delegated(&g1, 3, &[]);
    let request = [
        signed(GRANTS, &g1, &[&world.a, &world.b]),
        signed(DELEGATED, &d2, &[&world.c1, &world.c2]),
    ]
    .concat();
    for verdict in [Verdict::Refused, Verdict::NoVerdict] {
        let verifier = Listed {
            listed: vec![world.c2.sign(DELEGATED, d2.as_bytes())],
            verdict,
        };
        let followed = follow(Some(&baseline), &request, &verifier);
        assert_eq!(followed.bases(), [], "{verdict:?}");
    }
}

#[test]
fn a_baseline_that_cannot_be_trusted_gives_no_base() {
    let world = World::new();
    let good = world.baseline();
    let lying = Baseline {
        head: PolicyHead::new(1, &[0; 32], good.head.document().to_vec()).expect("a hash"),
        origin: Origin::Followed,
    };
    let g1 = world.owner(&[]);
    let followed = follow(
        Some(&lying),
        &signed(GRANTS, &g1, &[&world.a, &world.b]),
        &accepting,
    );
    assert_eq!(followed.bases(), []);
    assert_eq!(
        followed.refusal(),
        Some(&FollowRefusal::Baseline(Refusal::StoredPolicy(
            StoredFault::HashMismatch
        )))
    );
}
