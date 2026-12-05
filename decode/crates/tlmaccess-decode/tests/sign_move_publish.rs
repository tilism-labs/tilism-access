//! `decode` of a `sign-move-publish` request, through its public entry point with real signed bytes: the framing of the
//! pair, the chunk of the head and the chunk of the policy's signatures, the state that the call may replace, the tie
//! to the head, the move's change, both checks of OLD's signature, the seal key, and the approval (signer.md,
//! "`sign-move-publish`").
//!
//! The head is the corpus's accepting policy at a threshold of 1 with the admin keys `laptop`, `phone` and `backup-1`
//! and the read keys of `phone` and `laptop`, where `phone` is OLD, an Ed25519 key of the test. The move publish adds
//! this test's own P-256 key, the key of the call, as `mac`, and moves `phone`'s read key to `mac`. The 11 cases of the
//! signer family (`tests/signer_family.rs`) hold the rest of step 3, and no row here repeats them. The builders are
//! written apart from the code under test on purpose: a change that makes both wrong in the same way is not a thing a
//! shared helper could catch.

#![allow(clippy::too_many_lines)]

mod common;
mod publish_kit;
mod signing;
mod stdin;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::{fingerprint, generated_key, hash_text, quoted, seal_key_of};
use publish_kit::{
    ACCOUNT_NAME, ADMIN_1, ADMIN_3, Admin, KEY_LIST, NOW, POLICY, READ_KEY, Request, Rows, TENANT,
    mismatched, part,
};
use sha2::{Digest, Sha256};
use signing::{Signer, accepting, corpus_policy};
use stdin::string;
use tlmaccess_decode::follow::{Anchor, Origin, SecondVerifier, SignatureFault, Verdict};
use tlmaccess_decode::sshsig::Reason;
use tlmaccess_decode::{
    BATCH_LIMIT, ChainFault, Context, Decoded, FramingFault, KeyLine, KeyRole, MOVE_LIMIT,
    MoveFault, OwnKeyFault, PublishFault, Quoted, RecoveryCall, Refusal, SealKey, Subcommand,
    decode,
};

const REFUSAL: &str = "refusing to sign the move publish";
const CALL: RecoveryCall = RecoveryCall::Move;
const OTHER_TENANT: &str = "1c2f5d0f-8b4e-4f63-8d97-4e3b2a1f6c85";

/// An admin key of a document of the kit.
#[derive(Clone)]
struct AdminRow {
    key: String,
    kind: &'static str,
    label: &'static str,
}

/// A read key of a document of the kit.
#[derive(Clone)]
struct ReadRow {
    device: &'static str,
    key: String,
    seal: Option<String>,
}

/// A policy of the kit: the corpus policy at a threshold of 1 with these keys, at `version` after `previous`, the bytes
/// of the document before it, and then `edits`, which only the policy spells.
#[derive(Clone)]
struct Doc {
    version: u64,
    previous: Option<String>,
    admins: Vec<AdminRow>,
    reads: Vec<ReadRow>,
    edits: Vec<(&'static str, &'static str)>,
}

impl Doc {
    fn admins_json(&self) -> String {
        let entries: Vec<String> = self
            .admins
            .iter()
            .map(|admin| {
                format!(
                    r#"{{"key":{},"kind":"{}","label":"{}"}}"#,
                    quoted(&admin.key),
                    admin.kind,
                    admin.label
                )
            })
            .collect();
        entries.join(",")
    }

    fn reads_json(&self) -> String {
        let entries: Vec<String> = self
            .reads
            .iter()
            .map(|read| {
                let seal = read
                    .seal
                    .as_ref()
                    .map_or_else(String::new, |seal| format!(r#","seal_key":"{seal}""#));
                format!(
                    r#"{{"device":"{}","key":{}{seal}}}"#,
                    read.device,
                    quoted(&read.key)
                )
            })
            .collect();
        entries.join(",")
    }

    fn text(&self) -> String {
        let corpus = corpus_policy();
        let (_, rest) = corpus
            .split_once(r#"],"admin_threshold":2,"#)
            .expect("the corpus policy's admin keys and threshold");
        let (middle, reads) = rest
            .split_once(r#""read_keys":["#)
            .expect("the corpus policy's read keys");
        let (_, after) = reads
            .split_once(r#"],"roles":"#)
            .expect("the corpus policy's roles");
        let previous = self.previous.as_ref().map_or_else(String::new, |previous| {
            format!(r#""previous":"{}","#, hash_text(previous.as_bytes()))
        });
        let text = format!(
            r#"{{"admin_keys":[{}],"admin_threshold":1,{middle}{previous}"read_keys":[{}],"roles":{after}"#,
            self.admins_json(),
            self.reads_json(),
        );
        let text = text.replacen(
            r#""version":1}"#,
            &format!(r#""version":{}}}"#, self.version),
            1,
        );
        self.edits.iter().fold(text, |text, (from, to)| {
            publish_kit::edited(&text, from, to)
        })
    }

    /// The key list of the policy `text`, which this is.
    fn key_list(&self, text: &str) -> String {
        format!(
            r#"{{"admin_keys":[{}],"policy":"{}","read_keys":[{}],"tenant":"{TENANT}","version":{}}}"#,
            self.admins_json(),
            hash_text(text.as_bytes()),
            self.reads_json(),
            self.version,
        )
    }

    fn admin(&mut self, label: &str) -> &mut AdminRow {
        self.admins
            .iter_mut()
            .find(|admin| admin.label == label)
            .expect("an admin key of the kit")
    }

    fn read(&mut self, device: &str) -> &mut ReadRow {
        self.reads
            .iter_mut()
            .find(|read| read.device == device)
            .expect("a read key of the kit")
    }
}

/// The keys of a move: this device's key, OLD, which signs, and a key that the head does not hold.
struct Kit {
    helper: Admin,
    old: Signer,
    outsider: Signer,
}

impl Kit {
    fn new() -> Self {
        Self {
            helper: Admin::new(7),
            old: Signer::new(50),
            outsider: Signer::new(51),
        }
    }

    /// The head at version 1.
    fn head(&self) -> Doc {
        Doc {
            version: 1,
            previous: None,
            admins: vec![
                AdminRow {
                    key: ADMIN_1.to_owned(),
                    kind: "se",
                    label: "laptop",
                },
                AdminRow {
                    key: self.old.line(),
                    kind: "software",
                    label: "phone",
                },
                AdminRow {
                    key: ADMIN_3.to_owned(),
                    kind: "sk",
                    label: "backup-1",
                },
            ],
            reads: vec![
                ReadRow {
                    device: "phone",
                    key: READ_KEY.to_owned(),
                    seal: None,
                },
                ReadRow {
                    device: "laptop",
                    key: generated_key(60),
                    seal: None,
                },
            ],
            edits: Vec::new(),
        }
    }

    /// The move publish of `head`: the next version, which adds this device's key as `mac` and moves the read key of
    /// `phone` to it.
    fn moved(&self, head: &Doc) -> Doc {
        self.moving(head, "phone")
    }

    /// [`Kit::moved`] with the read key of `device` moved to `mac`.
    fn moving(&self, head: &Doc, device: &'static str) -> Doc {
        let mut policy = Doc {
            version: head.version + 1,
            previous: Some(head.text()),
            edits: Vec::new(),
            ..head.clone()
        };
        policy.admins.push(AdminRow {
            key: self.helper.line.clone(),
            kind: "se",
            label: "mac",
        });
        policy.read(device).device = "mac";
        policy
    }

    fn request(policy: &Doc) -> Request {
        let text = policy.text();
        Request {
            policy: part(POLICY, &text),
            key_list: part(KEY_LIST, &policy.key_list(&text)),
            documents: Vec::new(),
            login: None,
        }
    }

    /// The stdin of the move of `head` to `policy` that OLD signed.
    fn stdin(&self, head: &Doc, policy: &Doc) -> Vec<u8> {
        signed_by(head, &Self::request(policy), &[&self.old])
    }

    /// The call of this device with no stored policy and a second check that accepts every signature.
    fn context(&self) -> Context {
        Context::new(KeyRole::Admin, &self.helper.key(), NOW)
            .with_second_verifier(Arc::new(accepting))
    }
}

/// The stdin of `request` after `head` with the policy's signatures by `signers`, in their order.
fn signed_by(head: &Doc, request: &Request, signers: &[&Signer]) -> Vec<u8> {
    let signatures: Vec<Vec<u8>> = signers
        .iter()
        .map(|signer| signer.sign(POLICY, request.policy.message.as_bytes()))
        .collect();
    request.move_bytes(&head.text(), &signatures)
}

fn run(context: &Context, stdin: &[u8]) -> Result<Decoded, Refusal> {
    decode(Subcommand::SignMovePublish, context, stdin)
}

/// The refusal of a request for `cause`, with the words of `sign-move-publish` in front.
fn refused(cause: Refusal) -> Refusal {
    Refusal::Batch {
        answer: REFUSAL,
        cause: Box::new(cause),
    }
}

fn publish(fault: PublishFault) -> Refusal {
    refused(Refusal::Publish(fault))
}

fn moving(fault: MoveFault) -> Refusal {
    publish(PublishFault::Move(fault))
}

fn framing(fault: FramingFault) -> Refusal {
    Refusal::Framing {
        batch: "sign-move-publish",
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
fn a_move_publish_is_described_once_as_the_move_onto_this_key_and_signs_the_pair_alone() {
    let kit = Kit::new();
    let head = kit.head();
    let policy = kit.moved(&head);
    let request = Kit::request(&policy);
    let counted = Counted::new(Verdict::Good);
    // The policy's tenant is held, because a move publish of a held tenant is the remedy for it and still signs.
    let context = Context::new(KeyRole::Admin, &kit.helper.key(), NOW)
        .with_second_verifier(counted.clone())
        .with_held_tenants([TENANT])
        .expect("held tenants");
    // A signature by a key that the move does not trust is ignored, and costs no second check.
    let stdin = signed_by(&head, &request, &[&kit.outsider, &kit.old]);

    let decoded = run(&context, &stdin).expect("a move publish that OLD signed");

    let mut rows = Rows::default();
    let signed: Vec<(Option<&str>, &[u8])> = decoded
        .to_sign()
        .iter()
        .map(|item| (item.namespace(), item.bytes()))
        .collect();
    rows.is(
        "the pair is signed, and nothing of the head or the chunk of signatures",
        &signed,
        &vec![
            (Some(POLICY), request.policy.preimage.as_slice()),
            (Some(KEY_LIST), request.key_list.preimage.as_slice()),
        ],
    );
    rows.is(
        "the head that the app stores",
        &decoded.policy_head(),
        &Some(&publish_kit::head(&request.policy.message, 2)),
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
        &"move this device's signing to this key in policy version 2",
    );
    rows.is("the kind", &description.kind(), &"Move");
    let old = fingerprint(&kit.old.line());
    let detail = |label: &str| {
        description
            .details()
            .iter()
            .find(|detail| detail.label() == label)
            .map(|detail| detail.value().to_owned())
    };
    rows.is(
        "what it applies",
        &detail("what this applies"),
        &Some(format!(
            "This moves this device's signing onto its own key, which the move adds as mac in version 2 of the policy. The old key phone ({old}) stays an admin key of the account until you remove it."
        )),
    );
    let mac = fingerprint(&kit.helper.line);
    // signer.md's step 4: the tenant and every key are open, and the added key as the only change and the version
    // that it follows are what changed.
    let open = format!(
        concat!(
            "Your account's tenant is {tenant}. ",
            "The key list names the admin keys laptop ({laptop}), phone ({old}), backup-1 ({backup}) and mac ({mac}) ",
            "and the read keys of the devices mac ({read}, no seal key) and laptop ({other}, no seal key)."
        ),
        tenant = ACCOUNT_NAME,
        mac = mac,
        read = fingerprint(READ_KEY),
        laptop = fingerprint(ADMIN_1),
        old = old,
        backup = fingerprint(ADMIN_3),
        other = fingerprint(&generated_key(60)),
    );
    rows.is(
        "the open values, in the order of the step",
        &description.change().map(str::to_owned),
        &Some(open),
    );
    rows.is(
        "what changed",
        &detail("what changed"),
        &Some(format!(
            "The move adds this device's key as mac ({mac}) and moves the read key {read} from phone to it. This change takes effect only on top of version 1.",
            read = fingerprint(READ_KEY),
        )),
    );
    rows.end();
}

#[test]
fn a_request_that_is_not_the_pair_the_head_and_a_chunk_of_up_to_15_signatures_is_bad_framing() {
    let kit = Kit::new();
    let head = kit.head();
    let request = Kit::request(&kit.moved(&head));
    let good = kit.old.sign(POLICY, request.policy.message.as_bytes());
    let with = |signatures: Vec<Vec<u8>>| request.move_bytes(&head.text(), &signatures);
    let mut head_alone = request.bytes();
    string(&mut head_alone, head.text().as_bytes());
    let after = Request {
        documents: vec![part("tlmaccess-grants", "{}")],
        ..request.clone()
    }
    .move_bytes(&head.text(), std::slice::from_ref(&good));
    let unbound = Request {
        policy: mismatched(POLICY, &request.policy.message),
        ..request.clone()
    }
    .move_bytes(&head.text(), std::slice::from_ref(&good));
    let cases: Vec<(&str, Vec<u8>, FramingFault)> = vec![
        (
            "the pair and the head with no chunk of signatures",
            head_alone,
            FramingFault::PolicySignatures,
        ),
        (
            "a bundle pair after the chunk of signatures",
            after,
            FramingFault::AfterSignatures,
        ),
        (
            "16 signatures",
            with(vec![good.clone(); 16]),
            FramingFault::PolicySignatures,
        ),
        (
            "a policy preimage that is not the one of its message",
            unbound,
            FramingFault::Preimage,
        ),
        (
            "a request over the limit",
            vec![0; MOVE_LIMIT + 1],
            FramingFault::TooLarge { limit: 8_708_397 },
        ),
        // 6 empty chunks and then more bytes, which is no fault of the limit.
        (
            "a request of exactly the limit",
            vec![0; MOVE_LIMIT],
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
        &matches!(&largest, Some(Refusal::Batch { cause, .. }) if matches!(**cause, Refusal::Publish(PublishFault::Move(MoveFault::Signature(_))))),
        &true,
    );
    rows.is(
        "the limit is the pair, the head and the chunk of signatures, below the limit of a publish",
        &(
            FramingFault::TooLarge { limit: MOVE_LIMIT }.to_string(),
            MOVE_LIMIT < BATCH_LIMIT,
        ),
        &(
            "the request is longer than 8,708,397 bytes".to_owned(),
            true,
        ),
    );
    rows.end();
}

#[test]
fn every_state_but_no_baseline_or_an_unmatched_recovery_baseline_is_refused_before_any_document_is_read()
 {
    let kit = Kit::new();
    let head = kit.head();
    // The policy is no policy, so a row that read it would be refused for that and not for the state.
    let unread = Request {
        policy: part(POLICY, "{}"),
        ..Kit::request(&kit.moved(&head))
    };
    let stdin = signed_by(&head, &unread, &[&kit.old]);
    let baseline = head.text();
    let holding = |origin: Option<Origin>| {
        let context = kit.context().with_policy(publish_kit::head(&baseline, 1));
        match origin {
            Some(origin) => context.with_baseline_origin(origin),
            None => context,
        }
    };
    let anchor = Anchor::new(TENANT, 1, &Sha256::digest(baseline.as_bytes())).expect("an anchor");
    let cases: Vec<(&str, Context, Refusal)> = vec![
        (
            "the read key",
            Context::new(KeyRole::Read, &kit.helper.key(), NOW),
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
            "the first policy that this device signed, as the binary before the move stores it",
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
fn an_unmatched_move_or_recovery_baseline_at_a_higher_version_is_replaced_by_a_move_publish() {
    let kit = Kit::new();
    let head = kit.head();
    let stdin = kit.stdin(&head, &kit.moved(&head));
    let baseline = head.text();
    let mut rows = Rows::default();
    // The baseline is never opened, so its bytes need not be a policy at its version.
    for origin in [
        Origin::Move { matched: false },
        Origin::Recovery { matched: false },
    ] {
        let context = kit
            .context()
            .with_policy(publish_kit::head(&baseline, 5))
            .with_baseline_origin(origin.clone());
        rows.is(
            &format!("{origin:?} at version 5"),
            &run(&context, &stdin).err(),
            &None,
        );
    }
    rows.end();
}

#[test]
fn the_head_is_a_policy_of_the_tenant_at_the_version_below_that_lacks_this_devices_key_by_identity()
{
    let kit = Kit::new();
    let head = kit.head();
    let mut gap = kit.moved(&head);
    gap.version = 3;
    // The head holds this device's key as its FIDO twin, which the policy replaces with the key itself.
    let mut twin_head = kit.head();
    twin_head.admins.push(AdminRow {
        key: kit.helper.twin_line(),
        kind: "sk",
        label: "spare",
    });
    let mut twin_dropped = kit.moved(&twin_head);
    twin_dropped.admins.retain(|admin| admin.label != "spare");
    let no_policy = Kit::request(&kit.moved(&head)).move_bytes(
        "{}",
        &[kit.old.sign(
            POLICY,
            Kit::request(&kit.moved(&head)).policy.message.as_bytes(),
        )],
    );
    let cases: Vec<(&str, Vec<u8>, Option<Refusal>)> = vec![
        (
            "a head 2 versions below the policy",
            kit.stdin(&head, &gap),
            Some(moving(MoveFault::HeadNotBelow { head: 1 })),
        ),
        (
            "a head that holds this device's key as its FIDO twin",
            kit.stdin(&twin_head, &twin_dropped),
            Some(moving(MoveFault::HelperKeyInHead)),
        ),
        ("a head that is no policy", no_policy, None),
    ];
    let mut rows = Rows::default();
    for (name, stdin, want) in cases {
        let got = run(&kit.context(), &stdin).err();
        match want {
            Some(want) => rows.is(name, &got, &Some(want)),
            None => rows.is(
                name,
                &matches!(&got, Some(Refusal::Batch { cause, .. }) if matches!(**cause, Refusal::Publish(PublishFault::Move(MoveFault::Head(_))))),
                &true,
            ),
        }
    }
    rows.end();
}

#[test]
fn the_policy_is_its_head_with_only_this_key_added_and_1_read_key_moved_to_it_with_each_list_a_set()
{
    let kit = Kit::new();
    let head = kit.head();
    let changed = |change: fn(&mut Doc)| {
        let mut policy = kit.moved(&head);
        change(&mut policy);
        kit.stdin(&head, &policy)
    };
    let cases: Vec<(&str, Vec<u8>)> = vec![
        (
            "a policy that adds a second admin key",
            changed(|policy| {
                policy.admins.push(AdminRow {
                    key: generated_key(61),
                    kind: "software",
                    label: "tablet",
                });
            }),
        ),
        (
            "a policy that relabels an admin key of the head",
            changed(|policy| policy.admin("backup-1").label = "backup-2"),
        ),
        (
            "a policy that turns backup-1 into a recovery key",
            changed(|policy| policy.admin("backup-1").kind = "recovery"),
        ),
        (
            "a policy whose moved read key gets a seal key",
            changed(|policy| {
                policy.read("mac").seal = Some(seal_key_of(&Admin::new(20).line));
            }),
        ),
        (
            "a policy whose moved read key is another key",
            changed(|policy| policy.read("mac").key = generated_key(62)),
        ),
        (
            "a policy that also adds a grant",
            changed(|policy| {
                policy.edits.push((
                    r#""grants":[{"as":"deploy","#,
                    r#""grants":[{"as":"deploy","on":"s1","who":"owner"},{"as":"deploy","#,
                ));
            }),
        ),
    ];
    let mut rows = Rows::default();
    for (name, stdin) in cases {
        rows.is(
            name,
            &run(&kit.context(), &stdin).err(),
            &Some(moving(MoveFault::NotHeadPlusMove)),
        );
    }
    let reordered = changed(|policy| {
        policy.admins.rotate_right(1);
        policy.reads.reverse();
    });
    rows.is(
        "a policy whose admin keys and read keys come in another order than the head's",
        &run(&kit.context(), &reordered).err(),
        &None,
    );
    rows.end();
}

#[test]
fn this_devices_key_is_in_the_policy_by_encoding_and_never_as_a_recovery_key() {
    let kit = Kit::new();
    let head = kit.head();
    let mut as_twin = kit.moved(&head);
    as_twin.admin("mac").key = kit.helper.twin_line();
    let mut as_recovery = kit.moved(&head);
    as_recovery.admin("mac").kind = "recovery";
    let cases: Vec<(&str, Doc, Refusal)> = vec![
        (
            "a policy that lists this device's key only as its FIDO twin",
            as_twin,
            refused(Refusal::OwnKeyNotAdmin(OwnKeyFault::Recovery(CALL))),
        ),
        (
            "a policy that adds this device's key as a recovery key",
            as_recovery,
            publish(PublishFault::HelperKeyRecovery {
                label: Quoted::new("mac"),
            }),
        ),
    ];
    let mut rows = Rows::default();
    for (name, policy, want) in cases {
        rows.is(
            name,
            &run(&kit.context(), &kit.stdin(&head, &policy)).err(),
            &Some(want),
        );
    }
    rows.end();
}

#[test]
fn the_policys_signatures_count_only_by_old_in_its_namespace_and_by_both_checks() {
    let kit = Kit::new();
    let head = kit.head();
    let policy = kit.moved(&head);
    let stdin = kit.stdin(&head, &policy);
    let request = Kit::request(&policy);
    // The read key of `laptop` moves, so OLD is `laptop`, and `phone`'s signature is by another admin key of the head.
    let laptop_moves = kit.stdin(&head, &kit.moving(&head, "laptop"));
    let other_namespace = request.move_bytes(
        &head.text(),
        &[kit.old.sign(KEY_LIST, request.policy.message.as_bytes())],
    );
    let under = |verdict| kit.context().with_second_verifier(Counted::new(verdict));
    let quorum = SignatureFault::Sshsig(Reason::Quorum {
        untrusted_key: true,
    });
    let cases: Vec<(&str, Context, Vec<u8>, Refusal)> = vec![
        (
            "a move of laptop's read key that phone signed",
            kit.context(),
            laptop_moves,
            moving(MoveFault::Signature(quorum)),
        ),
        (
            "OLD's signature of the policy's bytes in the namespace of a key list",
            kit.context(),
            other_namespace,
            moving(MoveFault::Signature(SignatureFault::Sshsig(
                Reason::Namespace,
            ))),
        ),
        (
            "a second check that gives no verdict",
            under(Verdict::NoVerdict),
            stdin.clone(),
            moving(MoveFault::Signature(SignatureFault::CannotVerify)),
        ),
        (
            "a second check that refuses",
            under(Verdict::Refused),
            stdin.clone(),
            moving(MoveFault::Signature(SignatureFault::OpenSshRefused)),
        ),
        (
            "no second check",
            Context::new(KeyRole::Admin, &kit.helper.key(), NOW),
            stdin,
            moving(MoveFault::Signature(SignatureFault::CannotVerify)),
        ),
    ];
    let mut rows = Rows::default();
    for (name, context, stdin, want) in cases {
        rows.is(name, &run(&context, &stdin).err(), &Some(want));
    }
    rows.is(
        "a check that did not run never reads as a bad signature",
        &moving(MoveFault::Signature(SignatureFault::CannotVerify)).to_string(),
        &format!(
            "{REFUSAL}: the chunk of signatures holds no signature that both checks accept by the admin key of the head whose read key the move hands to this key, CannotVerify: the second check gave no verdict, so the signature is not accepted"
        ),
    );
    rows.end();
}

#[test]
fn the_policy_is_held_to_its_expiry_and_the_enrolled_tenant_and_its_seal_key_only_words_the_approval()
 {
    let kit = Kit::new();
    let head = kit.head();
    let mut expired = kit.moved(&head);
    expired
        .edits
        .push((r#""expires":2000000000"#, r#""expires":1600000000"#));
    let refusals: Vec<(&str, Context, Vec<u8>, Refusal)> = vec![
        (
            "a policy that has expired",
            kit.context(),
            kit.stdin(&head, &expired),
            refused(Refusal::Chain(ChainFault::Expired)),
        ),
        (
            "a policy of another tenant than the enrolled one",
            kit.context()
                .with_tenant(OTHER_TENANT)
                .expect("a tenant ID"),
            kit.stdin(&head, &kit.moved(&head)),
            refused(Refusal::Chain(ChainFault::EnrolledTenant)),
        ),
    ];
    let mut rows = Rows::default();
    for (name, context, stdin, want) in refusals {
        rows.is(name, &run(&context, &stdin).err(), &Some(want));
    }
    // signer.md's item 5 holds the tenant open in step 4 of a move, so a hold to the enrolled tenant keeps it open.
    let enrolled = kit.context().with_tenant(TENANT).expect("a tenant ID");
    let tenant = format!("Your account's tenant is {ACCOUNT_NAME}.");
    let opened = run(&enrolled, &kit.stdin(&head, &kit.moved(&head))).map(|decoded| {
        decoded
            .description()
            .change()
            .is_some_and(|open| open.contains(&tenant))
    });
    rows.is(
        "a policy of the enrolled tenant opens it",
        &opened,
        &Ok(true),
    );
    // The move keeps the seal key of the read key that it moves, so the head gives it the one that the policy keeps.
    let seal = seal_key_of(&Admin::new(20).line);
    let mut sealed_head = kit.head();
    sealed_head.read("phone").seal = Some(seal.clone());
    let sealed = kit.stdin(&sealed_head, &kit.moved(&sealed_head));
    let answer = |seal: &str| {
        kit.context()
            .with_seal_pub(SealKey::parse(seal).expect("a seal key"))
    };
    let unsealed =
        "This device makes and approves no invite until a later policy records its seal key.";
    for (name, context, says) in [
        (
            "a seal-pub answer that is not the moved read key's seal key",
            answer(&seal_key_of(&Admin::new(21).line)),
            true,
        ),
        (
            "the moved read key's seal key as the seal-pub answer",
            answer(&seal),
            false,
        ),
    ] {
        let change = run(&context, &sealed).map(|decoded| {
            decoded
                .description()
                .change()
                .unwrap_or_default()
                .contains(unsealed)
        });
        rows.is(name, &change, &Ok(says));
    }
    rows.end();
}
