//! `decode` of `forget-first-publish`, through the public entry point (signer.md, "`forget-first-publish`"). The
//! baseline is the kit's version 1, which `sign_publish.rs` and `sign_host_certs.rs` build their pairs on, and the call's
//! key is its admin key. The builders are written apart from the code under test on purpose.

mod common;
mod publish_kit;
mod stdin;

use common::hash_text;
use publish_kit::{Admin, NOW, Rows, World, head};
use tlmaccess_decode::follow::Origin;
use tlmaccess_decode::{
    Context, ForgetFault, KeyRole, OwnKeyFault, PublishFault, Refusal, Subcommand, decode,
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
        decoded.description().headline(),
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
