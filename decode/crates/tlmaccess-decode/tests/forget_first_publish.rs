//! `decode` of `forget-first-publish`, through the public entry point (signer.md, "`forget-first-publish`"). The
//! baseline is the kit's version 1, which `sign_publish.rs` and `sign_host_certs.rs` build their pairs on, and the call's
//! key is its admin key. The builders are written apart from the code under test on purpose.

// A table of approvals is 1 list of rows, which rustfmt spreads over several lines each.
#![allow(clippy::too_many_lines)]

mod common;
mod publish_kit;
mod stdin;

use common::hash_text;
use publish_kit::{Admin, NOW, Rows, World, head};
use tlmaccess_decode::follow::Origin;
use tlmaccess_decode::{
    Context, Decoded, ForgetFault, KeyRole, OwnKeyFault, PolicyHead, PublishFault, Refusal,
    StoredFault, Subcommand, decode,
};

const FORGET: &str = "refusing to forget the first policy";

/// The context of the kit's admin key holding version 1, which this Mac signed and no `follow` has matched.
fn unpublished(world: &World) -> Context {
    world.context().with_baseline_origin(Origin::Signed {
        before: None,
        matched: false,
    })
}

#[test]
fn forget_first_publish_is_described_for_the_stored_first_policy_and_signs_nothing() {
    let world = World::new();
    let hash = hash_text(world.v1.as_bytes());
    let subcommand = Subcommand::ForgetFirstPublish { hash: hash.clone() };
    let decoded = decode(subcommand, &unpublished(&world), b"").expect("version 1 with this hash");
    assert_eq!(decoded.to_sign(), []);
    assert_eq!(
        decoded.description().headlines()[0],
        format!(
            "Forget the first policy you signed (version 1, {hash})? The coordinator refused it, and you will sign a new one"
        )
    );
}

#[test]
fn forget_first_publish_is_refused_before_any_prompt_unless_the_admin_key_holds_version_1_with_that_hash()
 {
    let world = World::new();
    let key = world.admin.key();
    let v1_hash = hash_text(world.v1.as_bytes());
    let (v2, _) = world.pair(&[]);
    let v2_hash = hash_text(v2.as_bytes());
    let upper = v1_hash.to_uppercase().replace("SHA256", "sha256");
    let cases = [
        (
            "no baseline",
            Context::new(KeyRole::Admin, &key, NOW),
            v1_hash.clone(),
            Refusal::Publish(PublishFault::NoBaseline),
        ),
        (
            "the read key",
            Context::new(KeyRole::Read, &key, NOW).with_policy(head(&world.v1, 1)),
            v1_hash.clone(),
            Refusal::NotSignedByKey {
                namespace: "tlmaccess-policy",
                role: KeyRole::Read,
            },
        ),
        (
            "an admin key that the baseline does not list",
            Context::new(KeyRole::Admin, &Admin::new(8).key(), NOW).with_policy(head(&world.v1, 1)),
            v1_hash.clone(),
            Refusal::OwnKeyNotAdmin(OwnKeyFault::Stored),
        ),
        (
            "a baseline of version 2",
            Context::new(KeyRole::Admin, &key, NOW).with_policy(head(&v2, 2)),
            v2_hash.clone(),
            Refusal::Forget(ForgetFault::NotFirst { version: 2 }),
        ),
        (
            "another hash",
            world.context(),
            v2_hash,
            Refusal::Forget(ForgetFault::OtherHash),
        ),
        (
            "the digits in upper case",
            world.context(),
            upper,
            Refusal::Forget(ForgetFault::OtherHash),
        ),
        (
            "a version 1 that a follow matched as published",
            world.context().with_baseline_origin(Origin::Signed {
                before: None,
                matched: true,
            }),
            v1_hash.clone(),
            Refusal::Forget(ForgetFault::Published),
        ),
        (
            "a version 1 that a follow took from the coordinator",
            world.context().with_baseline_origin(Origin::Followed),
            v1_hash.clone(),
            Refusal::Forget(ForgetFault::Published),
        ),
        (
            "a version 1 held with a baseline before it, whose tenant is held",
            world.context().with_baseline_origin(Origin::Signed {
                before: Some(head(&world.v1, 1)),
                matched: false,
            }),
            v1_hash.clone(),
            Refusal::Forget(ForgetFault::NotFirstPublish),
        ),
        (
            "a baseline that does not open",
            Context::new(KeyRole::Admin, &key, NOW).with_policy(
                PolicyHead::new(1, &[0; 32], world.v1.as_bytes().to_vec())
                    .expect("a hash of 32 bytes"),
            ),
            v1_hash.clone(),
            Refusal::StoredPolicy(StoredFault::HashMismatch),
        ),
        (
            "a version 1 whose origin the app does not give",
            world.context(),
            v1_hash.clone(),
            Refusal::Forget(ForgetFault::NoOrigin),
        ),
    ];
    let mut rows = Rows::default();
    for (name, context, hash, cause) in cases {
        let got = decode(Subcommand::ForgetFirstPublish { hash }, &context, b"").err();
        let want = Refusal::Batch {
            answer: FORGET,
            cause: Box::new(cause),
        };
        rows.is(name, &got, &Some(want));
    }
    let hash = v1_hash;
    rows.is(
        "a version 1 that this Mac signed and no follow has matched",
        &decode(
            Subcommand::ForgetFirstPublish { hash },
            &unpublished(&world),
            b"",
        )
        .is_ok(),
        &true,
    );
    rows.end();
}

/// The kit's admin key holding the kit's version 2 as a baseline of `origin`.
fn at_version_2(world: &World, origin: Origin) -> (Context, String) {
    let (v2, _) = world.pair(&[]);
    let context = Context::new(KeyRole::Admin, &world.admin.key(), NOW)
        .with_policy(head(&v2, 2))
        .with_baseline_origin(origin);
    (context, hash_text(v2.as_bytes()))
}

/// signer.md, "`forget-first-publish`", steps 1 and 2: a recovery baseline at any version, a move baseline included,
/// matched or not, is forgotten with the approval of its kind and only by its own hash, and a baseline that `follow` or
/// `sign-publish` stored in its place keeps today's refusal of a version after 1 (Conformance rows 459 and 460).
#[test]
fn forget_first_publish_forgets_a_recovery_baseline_by_its_hash_with_the_approval_of_its_kind() {
    let world = World::new();
    let approval = |decoded: Result<_, Refusal>| {
        decoded.map(|decoded: Decoded| {
            let description = decoded.description();
            (
                description.reason().to_owned(),
                description.kind().to_owned(),
                description.headlines()[0].to_owned(),
                decoded.to_sign().is_empty(),
            )
        })
    };
    let refused = |fault| {
        Err(Refusal::Batch {
            answer: FORGET,
            cause: Box::new(Refusal::Forget(fault)),
        })
    };
    let recovery = |seen: &str, hash: &str| {
        Ok((
            "forget the recovery policy you signed".to_owned(),
            "Forget recovery policy".to_owned(),
            format!(
                "Forget the recovery policy you signed (version 2, {hash})? {seen}, and it will take the account's policy from a new recovery or a device invite"
            ),
            true,
        ))
    };
    let moved = |seen: &str, from: &str, hash: &str| {
        Ok((
            "forget the policy that moved your key here".to_owned(),
            "Forget move policy".to_owned(),
            format!(
                "Forget the policy that moved your key here (version 2, {hash})? {seen}, and it will take the account's policy from {from}"
            ),
            true,
        ))
    };
    let (unmatched, hash) = at_version_2(&world, Origin::Recovery { matched: false });
    let (matched, _) = at_version_2(&world, Origin::Recovery { matched: true });
    let (unmatched_move, _) = at_version_2(&world, Origin::Move { matched: false });
    let (matched_move, _) = at_version_2(&world, Origin::Move { matched: true });
    let (followed, _) = at_version_2(&world, Origin::Followed);
    let (signed, _) = at_version_2(
        &world,
        Origin::Signed {
            before: Some(head(&world.v1, 1)),
            matched: false,
        },
    );
    let v1_hash = hash_text(world.v1.as_bytes());
    let cases = [
        (
            "an unmatched recovery baseline with its hash",
            &unmatched,
            hash.clone(),
            recovery("This device has not seen the coordinator accept it", &hash),
        ),
        (
            "a matched recovery baseline with its hash",
            &matched,
            hash.clone(),
            recovery(
                "This device was told that the coordinator accepted it",
                &hash,
            ),
        ),
        (
            "a recovery baseline with the hash of another version",
            &unmatched,
            v1_hash.clone(),
            refused(ForgetFault::OtherHash),
        ),
        (
            "an unmatched move baseline with its hash",
            &unmatched_move,
            hash.clone(),
            moved(
                "This device has not seen the coordinator accept it",
                "a new move, a recovery or a device invite",
                &hash,
            ),
        ),
        (
            "a matched move baseline with its hash",
            &matched_move,
            hash.clone(),
            moved(
                "This device was told that the coordinator accepted it",
                "a recovery or a device invite",
                &hash,
            ),
        ),
        (
            "a move baseline with the hash of another version",
            &matched_move,
            v1_hash,
            refused(ForgetFault::OtherHash),
        ),
        (
            "a version 2 that follow stored in place of a recovery baseline",
            &followed,
            hash.clone(),
            refused(ForgetFault::NotFirst { version: 2 }),
        ),
        (
            "a version 2 that sign-publish stored in place of a recovery baseline",
            &signed,
            hash.clone(),
            refused(ForgetFault::NotFirst { version: 2 }),
        ),
    ];
    let mut rows = Rows::default();
    for (name, context, hash, want) in cases {
        let got = approval(decode(
            Subcommand::ForgetFirstPublish { hash },
            context,
            b"",
        ));
        rows.is(name, &got, &want);
    }
    rows.end();
}
