//! `decode` of a `sign-recovery-publish` request, through its public entry point with real signed bytes: the framing of
//! the pair and the chunk of the policy's signatures, the state that the call may replace, the documents of the pair,
//! both checks of the signatures by a recovery key, the seal key, and the approval (signer.md,
//! "`sign-recovery-publish`").
//!
//! The policy is the corpus's accepting policy with this test's own P-256 key as its admin key `phone`, which is the key
//! of the call, and with its admin key `backup-1` replaced by an Ed25519 key of the test as a recovery key, at a
//! threshold of 1. The 6 cases of the signer family (`tests/signer_family.rs`) hold the rest of step 3, and no row here
//! repeats them. The builders are written apart from the code under test on purpose: a change that makes both wrong in
//! the same way is not a thing a shared helper could catch.

#![allow(clippy::too_many_lines)]

mod common;
mod publish_kit;
mod signing;
mod stdin;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::{fingerprint, seal_key_of};
use publish_kit::{
    ACCOUNT_NAME, ADMIN_1, ADMIN_3, Admin, KEY_LIST, NOW, POLICY, Request, Rows, TENANT, World,
    head, next, part, sealed_pair,
};
use sha2::{Digest, Sha256};
use signing::{Signer, accepting};
use stdin::string;
use tlmaccess_decode::follow::{Anchor, Origin, SecondVerifier, SignatureFault, Verdict};
use tlmaccess_decode::sshsig::Reason;
use tlmaccess_decode::{
    ChainFault, Context, Decoded, FramingFault, KeyLine, KeyRole, OwnKeyFault, PublishFault,
    Quoted, RECOVERY_LIMIT, RecoveryCall, Refusal, SealKey, Subcommand, decode,
};

const REFUSAL: &str = "refusing to sign the recovery publish";
const CALL: RecoveryCall = RecoveryCall::Recovery;
const OTHER_TENANT: &str = "1c2f5d0f-8b4e-4f63-8d97-4e3b2a1f6c85";

/// The edit that takes the corpus policy to a threshold of 1, which a recovery publish must have.
const THRESHOLD_1: (&str, &str) = (r#""admin_threshold":2"#, r#""admin_threshold":1"#);
/// The admin keys `backup-1` and `laptop` as the corpus policy and its key list write them, and as recovery keys.
const SK_BACKUP: &str = r#""kind":"sk","label":"backup-1""#;
const RECOVERY_BACKUP: &str = r#""kind":"recovery","label":"backup-1""#;
const SE_LAPTOP: &str = r#""kind":"se","label":"laptop""#;
const RECOVERY_LAPTOP: &str = r#""kind":"recovery","label":"laptop""#;
/// This device's admin key `phone` as both documents write it, and as a recovery key.
const SOFTWARE_PHONE: &str = r#""kind":"software","label":"phone""#;
const RECOVERY_PHONE: &str = r#""kind":"recovery","label":"phone""#;

/// The keys of a recovery: this device's key, the recovery key `backup-1` that signs the policy, and 2 keys that the
/// rows sign with in its place.
struct Kit {
    world: World,
    recovery: Signer,
    spare: Signer,
    outsider: Signer,
}

impl Kit {
    fn new() -> Self {
        Self {
            world: World::new(),
            recovery: Signer::new(40),
            spare: Signer::new(41),
            outsider: Signer::new(42),
        }
    }

    fn admin(&self) -> &Admin {
        &self.world.admin
    }

    /// The recovery publish at `version`, after the corpus policy with `policy_changes`, which the policy alone spells,
    /// and `changes`, which both documents spell alike.
    fn pair(
        &self,
        version: u64,
        policy_changes: &[(&str, &str)],
        changes: &[(&str, &str)],
    ) -> Request {
        let policy_changes: Vec<(&str, &str)> = [THRESHOLD_1]
            .into_iter()
            .chain(policy_changes.iter().copied())
            .collect();
        let policy = next(&self.world.v1, &self.world.v1, version, &policy_changes);
        let recovery = self.recovery.line();
        let changes: Vec<(&str, &str)> =
            [(ADMIN_3, recovery.as_str()), (SK_BACKUP, RECOVERY_BACKUP)]
                .into_iter()
                .chain(changes.iter().copied())
                .collect();
        sealed_pair(&policy, version, self.admin(), None, &changes)
    }

    /// The recovery publish at version 2.
    fn v2(&self) -> Request {
        self.pair(2, &[], &[])
    }

    /// The call of this device with no stored policy and a second check that accepts every signature.
    fn context(&self) -> Context {
        Context::new(KeyRole::Admin, &self.admin().key(), NOW)
            .with_second_verifier(Arc::new(accepting))
    }

    /// The stdin of `request` with the recovery key's signature.
    fn signed(&self, request: &Request) -> Vec<u8> {
        signed_by(request, &[&self.recovery])
    }
}

/// The stdin of `request` with the policy's signatures by `signers`, in their order.
fn signed_by(request: &Request, signers: &[&Signer]) -> Vec<u8> {
    let signatures: Vec<Vec<u8>> = signers
        .iter()
        .map(|signer| signer.sign(POLICY, request.policy.message.as_bytes()))
        .collect();
    request.recovery_bytes(&signatures)
}

fn run(context: &Context, stdin: &[u8]) -> Result<Decoded, Refusal> {
    decode(Subcommand::SignRecoveryPublish, context, stdin)
}

/// The refusal of a request for `cause`, with the words of `sign-recovery-publish` in front.
fn refused(cause: Refusal) -> Refusal {
    Refusal::Batch {
        answer: REFUSAL,
        cause: Box::new(cause),
    }
}

fn publish(fault: PublishFault) -> Refusal {
    refused(Refusal::Publish(fault))
}

fn signature(fault: SignatureFault) -> Refusal {
    publish(PublishFault::RecoverySignature(fault))
}

fn framing(fault: FramingFault) -> Refusal {
    Refusal::Framing {
        batch: "sign-recovery-publish",
        fault,
    }
}

/// A second check that answers `verdict` and counts how often it ran.
struct Counted {
    verdict: Verdict,
    calls: AtomicUsize,
}

impl Counted {
    fn new(verdict: Verdict) -> Arc<Self> {
        Arc::new(Self {
            verdict,
            calls: AtomicUsize::new(0),
        })
    }
}

impl SecondVerifier for Counted {
    fn verify(&self, _: &str, _: &[u8], _: &[u8], _: &KeyLine) -> Verdict {
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.verdict
    }
}

#[test]
fn a_recovery_publish_is_described_once_and_signs_the_pair_alone() {
    let kit = Kit::new();
    let request = kit.v2();
    let counted = Counted::new(Verdict::Good);
    // The policy's tenant is held, because a recovery publish of a held tenant is the remedy for it and still signs.
    let context = Context::new(KeyRole::Admin, &kit.admin().key(), NOW)
        .with_second_verifier(counted.clone())
        .with_held_tenants([TENANT])
        .expect("held tenants");
    // A signature by a key that the policy does not trust is ignored, and costs no second check.
    let stdin = signed_by(&request, &[&kit.outsider, &kit.recovery]);

    let decoded = run(&context, &stdin).expect("a recovery publish that a recovery key signed");

    let mut rows = Rows::default();
    let signed: Vec<(Option<&str>, &[u8])> = decoded
        .to_sign()
        .iter()
        .map(|item| (item.namespace(), item.bytes()))
        .collect();
    rows.is(
        "the pair is signed, and nothing of the chunk of signatures",
        &signed,
        &vec![
            (Some(POLICY), request.policy.preimage.as_slice()),
            (Some(KEY_LIST), request.key_list.preimage.as_slice()),
        ],
    );
    rows.is(
        "the head that the app stores",
        &decoded.policy_head(),
        &Some(&head(&request.policy.message, 2)),
    );
    rows.is(
        "the second checks",
        &counted.calls.load(Ordering::Relaxed),
        &1,
    );
    let description = decoded.description();
    rows.is(
        "the reason",
        &description.reason(),
        &"recover the account onto this device with policy version 2",
    );
    rows.is("the kind", &description.kind(), &"Recovery");
    rows.is(
        "what it applies",
        &description
            .details()
            .iter()
            .find(|detail| detail.label() == "what this applies")
            .map(|detail| detail.value().to_owned()),
        &Some("This recovers your account onto this device under the label phone of this device's key, with version 2 of the policy."
            .to_owned()),
    );
    let read = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOd9kMuRnmyQb1xZx+5oIm58d+oQrtI5kHgM+Uy/vkLP";
    let keys = format!(
        concat!(
            "The key list names the admin keys laptop ({laptop}) and phone ({phone}) and the read keys of the devices ",
            "phone ({read}, no seal key). It also names the recovery keys backup-1 ({recovery}, signed this policy). Check that ",
            "{tenant} is the account that you are recovering, because a recovery policy of another account can name ",
            "your labels. This device can't tell whether this policy changes the account's recovery keys, so check ",
            "them against your own record of them, such as each recovery key file's .pub."
        ),
        laptop = fingerprint(ADMIN_1),
        phone = fingerprint(&kit.admin().line),
        read = fingerprint(read),
        recovery = fingerprint(&kit.recovery.line()),
        tenant = ACCOUNT_NAME,
    );
    let change = description.change().unwrap_or_default();
    rows.is(
        &format!("the open values are the keys and the checks, and read {change}"),
        &change,
        &keys.as_str(),
    );
    rows.end();
}

#[test]
fn a_request_that_is_not_the_pair_and_a_chunk_of_up_to_15_signatures_is_bad_framing() {
    let kit = Kit::new();
    let request = kit.v2();
    let good = kit.recovery.sign(POLICY, request.policy.message.as_bytes());
    let with = |signatures: Vec<Vec<u8>>| request.recovery_bytes(&signatures);
    let mut cut = kit.signed(&request);
    cut.truncate(cut.len() - 1);
    let mut after = kit.signed(&request);
    for chunk in [
        part("tlmaccess-revoke-owner", "{}").preimage,
        b"{}".to_vec(),
    ] {
        string(&mut after, &chunk);
    }
    let cases: Vec<(&str, Vec<u8>, FramingFault)> = vec![
        (
            "the pair alone",
            request.bytes(),
            FramingFault::PolicySignatures,
        ),
        (
            "a chunk of no signature",
            with(Vec::new()),
            FramingFault::PolicySignatures,
        ),
        (
            "16 signatures",
            with(vec![good.clone(); 16]),
            FramingFault::PolicySignatures,
        ),
        (
            "an empty signature",
            with(vec![Vec::new()]),
            FramingFault::PolicySignatures,
        ),
        (
            "a signature of 16,385 bytes",
            with(vec![vec![b'-'; 16_385]]),
            FramingFault::PolicySignatures,
        ),
        (
            "a tlmaccess-revoke-owner pair after the chunk of signatures",
            after,
            FramingFault::AfterSignatures,
        ),
        (
            "a last chunk that is cut short",
            cut,
            FramingFault::CutShort,
        ),
        (
            "a request over the limit",
            vec![0; RECOVERY_LIMIT + 1],
            FramingFault::TooLarge { limit: 4_514_089 },
        ),
        // 5 empty chunks and then more bytes, which is no fault of the limit.
        (
            "a request of exactly the limit",
            vec![0; RECOVERY_LIMIT],
            FramingFault::AfterSignatures,
        ),
    ];
    let mut rows = Rows::default();
    for (name, stdin, fault) in cases {
        rows.is(
            name,
            &run(&kit.context(), &stdin).err(),
            &Some(framing(fault)),
        );
    }
    // The largest chunk of signatures frames, so it is refused for what its signatures are.
    let largest = run(&kit.context(), &with(vec![vec![b'-'; 16_384]; 15])).err();
    rows.is(
        "15 signatures of 16,384 bytes",
        &matches!(&largest, Some(Refusal::Batch { cause, .. }) if matches!(**cause, Refusal::Publish(PublishFault::RecoverySignature(_)))),
        &true,
    );
    rows.is(
        "the limit is the pair and the chunk of signatures, written with digit grouping",
        &FramingFault::TooLarge {
            limit: RECOVERY_LIMIT,
        }
        .to_string(),
        &"the request is longer than 4,514,089 bytes".to_owned(),
    );
    rows.end();
}

#[test]
fn every_state_but_no_baseline_or_an_unmatched_recovery_baseline_is_refused_before_any_document_is_read()
 {
    let kit = Kit::new();
    // The policy is no policy, so a row that read it would be refused for that and not for the state.
    let unread = Request {
        policy: part(POLICY, "{}"),
        ..kit.v2()
    };
    let stdin = kit.signed(&unread);
    let holding = |origin: Option<Origin>| {
        let context = kit.context().with_policy(head(&kit.world.v1, 1));
        match origin {
            Some(origin) => context.with_baseline_origin(origin),
            None => context,
        }
    };
    let anchor =
        Anchor::new(TENANT, 1, &Sha256::digest(kit.world.v1.as_bytes())).expect("an anchor");
    let cases: Vec<(&str, Context, Refusal)> = vec![
        (
            "the read key",
            Context::new(KeyRole::Read, &kit.admin().key(), NOW),
            refused(Refusal::NotSignedByKey {
                namespace: POLICY,
                role: KeyRole::Read,
            }),
        ),
        (
            "an anchor",
            kit.context().with_anchor(anchor),
            publish(PublishFault::RecoveryAnchorHeld { call: CALL }),
        ),
        (
            "a baseline that follow verified",
            holding(Some(Origin::Followed)),
            publish(PublishFault::RecoveryBaselineHeld { call: CALL }),
        ),
        (
            "the first policy that this device signed, as a binary before recovery stores it",
            holding(Some(Origin::Signed {
                before: None,
                matched: false,
            })),
            publish(PublishFault::RecoveryBaselineHeld { call: CALL }),
        ),
        (
            "a recovery baseline that a follow matched",
            holding(Some(Origin::Recovery { matched: true })),
            publish(PublishFault::RecoveryBaselineHeld { call: CALL }),
        ),
        (
            "a move baseline that a follow matched",
            holding(Some(Origin::Move { matched: true })),
            publish(PublishFault::RecoveryBaselineHeld { call: CALL }),
        ),
        (
            "a policy with no origin",
            holding(None),
            publish(PublishFault::RecoveryNoOrigin { call: CALL }),
        ),
    ];
    let mut rows = Rows::default();
    for (name, context, want) in cases {
        rows.is(name, &run(&context, &stdin).err(), &Some(want));
    }
    rows.end();
}

#[test]
fn an_unmatched_recovery_or_move_baseline_at_any_version_is_replaced_by_a_new_recovery_publish() {
    let kit = Kit::new();
    let request = kit.pair(3, &[], &[]);
    let stdin = kit.signed(&request);
    let mut rows = Rows::default();
    rows.is("no baseline", &run(&kit.context(), &stdin).err(), &None);
    // The baseline is never opened, so its bytes need not be a policy at its version.
    for (kind, origin) in [
        ("recovery", Origin::Recovery { matched: false }),
        ("move", Origin::Move { matched: false }),
    ] {
        for version in [2, 3, 5] {
            let context = kit
                .context()
                .with_policy(head(&kit.world.v1, version))
                .with_baseline_origin(origin.clone());
            rows.is(
                &format!("an unmatched {kind} baseline at version {version}"),
                &run(&context, &stdin).err(),
                &None,
            );
        }
    }
    rows.end();
}

#[test]
fn the_policys_signatures_count_only_by_a_recovery_key_of_the_policy_that_both_checks_accept() {
    let kit = Kit::new();
    let request = kit.v2();
    let stdin = kit.signed(&request);
    let under = |verdict| kit.context().with_second_verifier(Counted::new(verdict));
    let other_namespace = request.recovery_bytes(&[kit
        .recovery
        .sign(KEY_LIST, request.policy.message.as_bytes())]);
    let cases: Vec<(&str, Context, Vec<u8>, Refusal)> = vec![
        (
            "a second check that gives no verdict",
            under(Verdict::NoVerdict),
            stdin.clone(),
            signature(SignatureFault::CannotVerify),
        ),
        (
            "a second check that refuses",
            under(Verdict::Refused),
            stdin.clone(),
            signature(SignatureFault::OpenSshRefused),
        ),
        (
            "no second check",
            Context::new(KeyRole::Admin, &kit.admin().key(), NOW),
            stdin,
            signature(SignatureFault::CannotVerify),
        ),
        (
            "the recovery key's signature of the policy's bytes in the namespace of a key list",
            kit.context(),
            other_namespace,
            signature(SignatureFault::Sshsig(Reason::Namespace)),
        ),
    ];
    let mut rows = Rows::default();
    for (name, context, stdin, want) in cases {
        rows.is(name, &run(&context, &stdin).err(), &Some(want));
    }
    rows.is(
        "a check that did not run never reads as a bad signature",
        &signature(SignatureFault::CannotVerify).to_string(),
        &format!(
            "{REFUSAL}: the policy's chunk of signatures holds no signature of its recovery keys that both checks accept, CannotVerify: the second check gave no verdict, so the signature is not accepted"
        ),
    );
    rows.end();
}

#[test]
fn the_policy_is_held_to_this_devices_key_by_encoding_and_not_as_a_recovery_key_its_tenant_expiry_and_seal_key()
 {
    let kit = Kit::new();
    let twin = kit.admin().twin_line();
    let as_twin = kit.pair(2, &[], &[(kit.admin().line.as_str(), twin.as_str())]);
    // The twin is this device's key by identity, so a check by encoding would miss it.
    let twin_as_recovery = kit.pair(
        2,
        &[],
        &[
            (kit.admin().line.as_str(), twin.as_str()),
            (SOFTWARE_PHONE, RECOVERY_PHONE),
        ],
    );
    let expired = kit.pair(
        2,
        &[(r#""expires":2000000000"#, r#""expires":1600000000"#)],
        &[],
    );
    let seal = SealKey::parse(&seal_key_of(&Admin::new(20).line)).expect("a seal key");
    let cases: Vec<(&str, Context, Request, Refusal)> = vec![
        (
            "a policy that lists this device's key only as its FIDO twin",
            kit.context(),
            as_twin,
            refused(Refusal::OwnKeyNotAdmin(OwnKeyFault::Recovery(CALL))),
        ),
        (
            "a policy that lists this device's key as its FIDO twin of kind recovery",
            kit.context(),
            twin_as_recovery,
            publish(PublishFault::HelperKeyRecovery {
                label: Quoted::new("phone"),
            }),
        ),
        (
            "a policy of another tenant than the enrolled one",
            kit.context()
                .with_tenant(OTHER_TENANT)
                .expect("a tenant ID"),
            kit.v2(),
            refused(Refusal::Chain(ChainFault::EnrolledTenant)),
        ),
        (
            "a policy that has expired",
            kit.context(),
            expired,
            refused(Refusal::Chain(ChainFault::Expired)),
        ),
        (
            "a policy that gives this device's read key no seal key, to a helper that answers seal-pub",
            kit.context().with_seal_pub(seal),
            kit.v2(),
            publish(PublishFault::SealKeyNotAnswered),
        ),
    ];
    let mut rows = Rows::default();
    for (name, context, request, want) in cases {
        rows.is(
            name,
            &run(&context, &kit.signed(&request)).err(),
            &Some(want),
        );
    }
    rows.end();
}

#[test]
fn the_approval_marks_each_recovery_key_by_whether_its_signature_was_accepted() {
    let kit = Kit::new();
    let spare = kit.spare.line();
    let request = kit.pair(
        2,
        &[],
        &[(ADMIN_1, spare.as_str()), (SE_LAPTOP, RECOVERY_LAPTOP)],
    );
    let decoded = run(&kit.context(), &kit.signed(&request))
        .expect("a recovery publish that 1 of its 2 recovery keys signed");
    let change = decoded.description().change().unwrap_or_default();
    let marks = format!(
        "It also names the recovery keys laptop ({}, did not sign it) and backup-1 ({}, signed this policy).",
        fingerprint(&spare),
        fingerprint(&kit.recovery.line())
    );
    assert!(change.contains(&marks), "the change reads {change}");
    assert!(
        change.contains(&format!(
            "The key list names the admin keys phone ({}) and",
            fingerprint(&kit.admin().line)
        )),
        "the change names the recovery keys apart from the other admin keys: {change}"
    );
}
