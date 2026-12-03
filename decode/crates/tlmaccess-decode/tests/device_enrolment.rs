//! `decode` of the 3 documents of pairing.md's device flows: the device invite that the inviting device's read key
//! signs, the device join that the new device's admin key signs, and the join request that a new device that signed in
//! signs with its admin key, driven with the stdin of `sign --message-stdin` through the public entry point. sign.rs
//! holds that the admin key is refused in the invite's namespace and the read key in the join request's.
//!
//! The accepted documents are the worked examples of pairing.md, read from the spec itself, and each refused one changes
//! 1 field of an example so that the row goes red for the guard it is about.
// A refusal table is 1 list of rows, which rustfmt spreads over several lines each.
#![allow(clippy::too_many_lines)]

mod common;
mod stdin;

use std::fs;

use common::{base64, commits, corpus_key, generated_key, hold_plain_words, quoted, seal_key_of};
use sha2::{Digest, Sha256};
use stdin::string;
use tlmaccess_decode::follow::{Anchor, Origin};
use tlmaccess_decode::{
    Context, Decoded, JoinFault, KeyLine, KeyRole, PolicyHead, PublishFault, Quoted, Refusal,
    SealKey, Subcommand, decode,
};

const DEVICE_INVITE: &str = "tlmaccess-device-invite";
const DEVICE_JOIN: &str = "tlmaccess-device-join";
const JOIN_REQUEST: &str = "tlmaccess-join-request";
/// The tenant of pairing.md's examples, which is agentdoc.md's.
const TENANT: &str = "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77";
/// What a screen shows of `TENANT`: its first 8 hex digits.
const ACCOUNT_NAME: &str = "0b9c7a0e";
const OTHER_TENANT: &str = "1c2f5d0f-8b4e-4f63-8d97-4e3b2a1f6c85";
/// 2^53 - 1, the largest number that a document may hold.
const MAX_NUMBER: u64 = (1 << 53) - 1;

/// The line of pairing.md that starts with `prefix`, which is 1 of its worked examples.
fn pairing_example(prefix: &str) -> String {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../spec/pairing.md");
    let spec = fs::read_to_string(path).expect("pairing.md");
    spec.lines()
        .find(|line| line.starts_with(prefix))
        .expect("the example")
        .to_owned()
}

fn invite_example() -> String {
    pairing_example(r#"{"commits":"#)
}

/// The corpus's accepting policy for the tenant of pairing.md's examples, with `edits` applied. Its read key, the
/// device `phone`'s, is the key that signs an invite here.
fn stored_policy(edits: &[(&str, &str)]) -> PolicyHead {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../testvectors/policydoc/msg/policy-accept-base.json"
    );
    let corpus = fs::read_to_string(path).expect("the corpus policy");
    let text = [(
        r#""tenant":"0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74""#,
        &*format!(r#""tenant":"{TENANT}""#),
    )]
    .iter()
    .chain(edits)
    .fold(corpus, |text, (from, to)| {
        assert!(text.contains(from), "the policy has no {from}");
        text.replacen(from, to, 1)
    });
    PolicyHead::new(1, &Sha256::digest(text.as_bytes()), text.into_bytes()).expect("a hash")
}

fn read_key() -> KeyLine {
    KeyLine::parse(&corpus_key("ed25519-other")).expect("a corpus key line")
}

fn decode_with(context: &Context, namespace: &str, document: &[u8]) -> Result<Decoded, Refusal> {
    decode(
        Subcommand::Sign {
            message_stdin: true,
        },
        context,
        &stdin::stdin(namespace, document),
    )
}

/// The context of the inviting device: its read key and the policy that it holds. No device document holds a time that
/// the helper's clock bounds.
fn inviting(policy: PolicyHead) -> Context {
    Context::new(KeyRole::Read, &read_key(), 0).with_policy(policy)
}

fn details(decoded: &Decoded) -> Vec<(&str, &str)> {
    decoded
        .description()
        .details()
        .iter()
        .map(|detail| (detail.label(), detail.value()))
        .collect()
}

fn assert_signs_only_the_preimage(decoded: &Decoded, namespace: &str, document: &[u8]) {
    let [to_sign] = decoded.to_sign() else {
        panic!("a document signs 1 thing: {:?}", decoded.to_sign());
    };
    assert_eq!(to_sign.namespace(), Some(namespace));
    assert_eq!(to_sign.bytes(), stdin::preimage(namespace, document));
}

/// `document` with the value of its field `field`, written as JSON, replaced by `value`. A field that the document lacks
/// is a mistake of the test.
fn with(document: &str, field: &str, value: &str) -> String {
    let start = document
        .find(&format!("\"{field}\":"))
        .expect("a field of the document")
        + field.len()
        + 3;
    let rest = &document[start..];
    // A value ends at the comma or the brace that ends its member, outside any string, array or object in it.
    let (mut depth, mut in_string, mut escaped) = (0_i32, false, false);
    let end = rest
        .char_indices()
        .find(|&(_, ch)| {
            if in_string {
                match ch {
                    _ if escaped => escaped = false,
                    '\\' => escaped = true,
                    '"' => in_string = false,
                    _ => {}
                }
                return false;
            }
            match ch {
                '"' => in_string = true,
                '[' | '{' => depth += 1,
                ']' | '}' if depth > 0 => depth -= 1,
                ',' | '}' if depth == 0 => return true,
                _ => {}
            }
            false
        })
        .map(|(index, _)| start + index)
        .expect("the end of the value");
    format!("{}{value}{}", &document[..start], &document[end..])
}

/// The refusal of a device invite that breaks the rule whose sentence is `why`.
fn malformed(why: &'static str) -> Refusal {
    Refusal::Malformed {
        namespace: DEVICE_INVITE,
        why,
    }
}

#[test]
fn a_device_invite_is_described_by_its_label_the_policy_version_it_is_made_against_and_the_devices_it_names()
 {
    let document = invite_example();
    let decoded = decode_with(
        &inviting(stored_policy(&[])),
        DEVICE_INVITE,
        document.as_bytes(),
    )
    .expect("pairing.md's example decodes");
    let description = decoded.description();
    assert_eq!(
        description.reason(),
        "let whoever holds the device token add a device as desktop until 2023-11-14 22:28:20 UTC"
    );
    assert_eq!(description.kind(), "Device invite");
    assert_eq!(
        description.headlines(),
        [
            "Let whoever holds the device token add a device as desktop until 2023-11-14 22:28:20 UTC"
        ]
    );
    assert_eq!(description.change(), None);
    assert_eq!(
        details(&decoded),
        [
            ("label", "desktop"),
            ("valid for", "15 minutes"),
            ("policy version", "1"),
            (
                "devices of the invite's seal, as the invite says",
                "laptop, phone"
            ),
            ("expires", "2023-11-14 22:28:20 UTC"),
            ("invite id", "3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f"),
            (
                "invite key fingerprint",
                "SHA256:fe85JkIjo8VPe+XqXJGH5Mau1EMFdK1OdKvJUFicyA8"
            ),
            ("tenant", ACCOUNT_NAME),
            ("signed at", "2023-11-14 22:13:20 UTC"),
        ]
    );
    assert_signs_only_the_preimage(&decoded, DEVICE_INVITE, document.as_bytes());
}

#[test]
fn a_device_invite_that_breaks_a_rule_of_pairing_md_is_refused_by_that_rule() {
    let example = invite_example();
    let change = |field, value: &str| with(&example, field, value);
    // 13 admin keys after the policy's 3, which make the 16 that a policy holds at most.
    let more_admins: Vec<String> = (4..=16)
        .map(|seed| {
            format!(
                r#"{{"key":"{}","kind":"software","label":"device-{seed}"}}"#,
                generated_key(seed)
            )
        })
        .collect();
    let full = format!(
        r#""kind":"sk","label":"backup-1"}},{}]"#,
        more_admins.join(",")
    );
    let rows: Vec<(&str, Context, String, Refusal)> = vec![
        // The reader's rules, which the schema and the caps put in force.
        (
            "an agent invite's agent in place of the label",
            inviting(stored_policy(&[])),
            example.replace(r#""label":"desktop""#, r#""agent":"desktop""#),
            malformed("the document has a field that its type does not have"),
        ),
        (
            "over 4,096 bytes, in strings of 1,000 bytes",
            inviting(stored_policy(&[])),
            ["invite_id", "invite_key", "label", "tenant"]
                .iter()
                .fold(example.clone(), |document, field| {
                    with(&document, field, &quoted(&"a".repeat(1000)))
                }),
            malformed("the document is over a size cap"),
        ),
        (
            "17 commits",
            inviting(stored_policy(&[])),
            change(
                "commits",
                &commits(&(10..27).map(|n| format!("d{n}")).collect::<Vec<_>>()),
            ),
            malformed("the document is over a size cap"),
        ),
        // The rules of the fields, which are the agent invite's with label in place of agent.
        (
            "a tenant that is not a UUID",
            inviting(stored_policy(&[])),
            change("tenant", &quoted(&TENANT.to_uppercase())),
            malformed("the tenant is not a UUID in its 1 spelling"),
        ),
        (
            "an invite_id in upper case",
            inviting(stored_policy(&[])),
            change("invite_id", &quoted(&"3F".repeat(16))),
            malformed("the invite_id is not 32 lower-case hexadecimal digits"),
        ),
        (
            "a label with an upper-case letter",
            inviting(stored_policy(&[])),
            change("label", &quoted("Desktop")),
            malformed("the label is not an account name"),
        ),
        (
            "expires at ts",
            inviting(stored_policy(&[])),
            change("expires", "1700000000"),
            malformed("expires is not 1 to 3,600 seconds after ts"),
        ),
        (
            "an invite_key that is not a key",
            inviting(stored_policy(&[])),
            change("invite_key", &quoted("ssh-ed25519 AAAA")),
            malformed("the invite_key is not exactly 1 public key in its 1 spelling"),
        ),
        (
            "an invite_key that is not ssh-ed25519",
            inviting(stored_policy(&[])),
            change("invite_key", &quoted(&corpus_key("ecdsa-p256"))),
            malformed("the invite_key is not an ssh-ed25519 key"),
        ),
        // The rules of commits.
        (
            "no commits",
            inviting(stored_policy(&[])),
            change("commits", "[]"),
            malformed("the commits are empty"),
        ),
        (
            "a commit's device with an upper-case letter",
            inviting(stored_policy(&[])),
            change("commits", &commits(&["Laptop"])),
            malformed("a commit's device is not an account name"),
        ),
        (
            "a commit in upper case",
            inviting(stored_policy(&[])),
            change(
                "commits",
                &format!(r#"[{{"commit":"{}","device":"laptop"}}]"#, "A".repeat(64)),
            ),
            malformed("a commit is not 64 lower-case hexadecimal digits"),
        ),
        (
            "a device twice",
            inviting(stored_policy(&[])),
            change("commits", &commits(&["laptop", "laptop"])),
            malformed("the commits are not in ascending byte order of device with no device twice"),
        ),
        // The checks of the inviting device against the policy that it holds.
        (
            "no stored policy",
            Context::new(KeyRole::Read, &read_key(), 0),
            example.clone(),
            Refusal::DeviceInviteNoPolicy,
        ),
        (
            "another tenant than the stored policy's",
            inviting(stored_policy(&[])),
            change("tenant", &quoted("0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74")),
            malformed("the tenant is not the tenant of the policy that this device holds"),
        ),
        (
            "the label of an admin key",
            inviting(stored_policy(&[])),
            change("label", &quoted("phone")),
            malformed(
                "the label is the label of an admin key of the policy that this device holds, so the owner already has a device of that name",
            ),
        ),
        (
            "a stored policy with 16 admin keys",
            inviting(stored_policy(&[(
                r#""kind":"sk","label":"backup-1"}]"#,
                &full,
            )])),
            example.clone(),
            malformed(
                "the policy that this device holds has 16 admin keys, the most that a policy holds",
            ),
        ),
    ];
    let mut wrong = Vec::new();
    for (name, context, document, want) in rows {
        match decode_with(&context, DEVICE_INVITE, document.as_bytes()) {
            Err(got) if got == want => {}
            got => wrong.push(format!(
                "{name}: {:?}",
                got.map(|decoded| decoded.description().reason().to_owned())
            )),
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn the_largest_legal_device_invite_is_accepted_and_has_the_length_that_pairing_md_gives() {
    let devices: Vec<String> = (10..26).map(|n| format!("{}{n}", "a".repeat(30))).collect();
    let ed25519 = corpus_key("ed25519-other");
    let key = format!(
        "{} {}",
        ed25519.rsplit_once(' ').expect("a comment").0,
        "a".repeat(943)
    );
    assert_eq!(key.len(), 1024);
    let example = invite_example();
    let document = [
        ("commits", commits(&devices)),
        ("expires", MAX_NUMBER.to_string()),
        ("invite_id", quoted(&"f".repeat(32))),
        ("invite_key", quoted(&key)),
        ("label", quoted(&"a".repeat(32))),
        ("ts", (MAX_NUMBER - 3600).to_string()),
    ]
    .iter()
    .fold(example, |document, (field, value)| {
        with(&document, field, value)
    });
    assert_eq!(document.len(), 3192);
    let decoded = decode_with(
        &inviting(stored_policy(&[])),
        DEVICE_INVITE,
        document.as_bytes(),
    );
    assert!(decoded.is_ok(), "{:?}", decoded.err());
}

fn join_example() -> String {
    pairing_example(r#"{"invite_id":"3f3f"#)
}

/// The key line of the field `field` of `document`, which is a JSON string with no escape in it.
fn field_text(document: &str, field: &str) -> String {
    let start = document
        .find(&format!("\"{field}\":\""))
        .expect("a string field")
        + field.len()
        + 4;
    let end = start + document[start..].find('"').expect("the end of the string");
    document[start..end].to_owned()
}

/// The context of the new device, whose admin key is `key` and which holds no policy yet.
fn joining(key: &str) -> Context {
    Context::new(KeyRole::Admin, &KeyLine::parse(key).expect("a key line"), 0)
}

/// The anchor of a device token for `tenant`. A join is held to the anchor's tenant alone.
fn anchor_of(tenant: &str) -> Anchor {
    Anchor::new(tenant, 7, &[0xab; 32]).expect("a hash of 32 bytes")
}

/// The refusal of a device join that breaks the rule whose sentence is `why`.
fn join_malformed(why: &'static str) -> Refusal {
    Refusal::Malformed {
        namespace: DEVICE_JOIN,
        why,
    }
}

/// The refusal of a device join for what the device holds, with signer.md's words for it.
fn join_refused(fault: JoinFault) -> Refusal {
    Refusal::Batch {
        answer: "refusing to sign this join",
        cause: Box::new(Refusal::DeviceJoin(fault)),
    }
}

/// The helper's `seal-pub` answer, spelled as a `seal_key`.
fn seal_pub(text: &str) -> SealKey {
    SealKey::parse(text).expect("a seal key")
}

/// `line` without its comment.
fn bare(line: &str) -> String {
    line.rsplit_once(' ').expect("a comment").0.to_owned()
}

#[test]
fn a_device_join_is_described_by_its_tenant_its_invite_and_the_fingerprints_of_its_keys() {
    let document = join_example();
    let decoded = decode_with(
        &joining(&field_text(&document, "key")),
        DEVICE_JOIN,
        document.as_bytes(),
    )
    .expect("pairing.md's example decodes");
    let description = decoded.description();
    assert_eq!(
        description.reason(),
        "join this device to the account that invited it"
    );
    assert_eq!(description.kind(), "Device join");
    assert_eq!(
        description.headlines(),
        ["Join this device to the account that invited it"]
    );
    // This device holds no anchor, so the tenant is open (signer.md, "Approval headlines", item 5 of the open values).
    assert_eq!(
        description.change(),
        Some(format!("Your account's tenant is {ACCOUNT_NAME}.").as_str())
    );
    // The fingerprints are `ssh-keygen -lf` of the 2 key lines, and the SHA-256 of the seal key's 65 bytes.
    assert_eq!(
        details(&decoded),
        [
            ("tenant", ACCOUNT_NAME),
            ("invite id", "3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f"),
            (
                "admin key fingerprint",
                "SHA256:0u/o6v5dG9kGuyEnxv7IH6j0Ao57dIDrUruSyZqTrXo"
            ),
            ("admin key kind, as this device reports it", "software"),
            (
                "read key fingerprint",
                "SHA256:z/fSv0Z0RZS+Lccbc6ZoOWwt/fbj1VFJGSBKQbo4icE"
            ),
            (
                "seal key fingerprint",
                "SHA256:d+jiKjtbC9mMQj3EZg3RiEV8cANDThhqtwVuvcDMG5s"
            ),
            ("signed at", "2023-11-14 22:15:00 UTC"),
        ]
    );
    assert_signs_only_the_preimage(&decoded, DEVICE_JOIN, document.as_bytes());

    // A device that holds an anchor signs a join of the anchor's tenant, which the owner compared already, so it
    // describes it as one that holds none but for the open tenant.
    let anchored = decode_with(
        &joining(&field_text(&document, "key")).with_anchor(anchor_of(TENANT)),
        DEVICE_JOIN,
        document.as_bytes(),
    )
    .expect("a join of the anchor's tenant decodes");
    let anchored = anchored.description();
    assert_eq!(anchored.change(), None);
    assert_eq!(anchored.headlines(), description.headlines());
    assert_eq!(anchored.details(), description.details());

    // A helper that answers seal-pub signs a join whose seal_key is its answer, and describes it as one that answers none.
    let answering = decode_with(
        &joining(&field_text(&document, "key"))
            .with_seal_pub(seal_pub(&field_text(&document, "seal_key"))),
        DEVICE_JOIN,
        document.as_bytes(),
    )
    .expect("a join whose seal_key is the seal-pub answer decodes");
    assert_eq!(answering.description(), decoded.description());

    // seal_key is optional, and a device without one makes and approves no invite, which the owner is told here.
    let unsealed = document.replace(
        &format!(r#","seal_key":"{}""#, field_text(&document, "seal_key")),
        "",
    );
    let decoded = decode_with(
        &joining(&field_text(&document, "key")),
        DEVICE_JOIN,
        unsealed.as_bytes(),
    )
    .expect("a join without a seal key decodes");
    assert!(details(&decoded).contains(&(
        "seal key fingerprint",
        "none, so this device will make and approve no invite"
    )));
}

#[test]
fn a_device_join_that_breaks_a_rule_of_pairing_md_is_refused_by_that_rule() {
    let example = join_example();
    let own = field_text(&example, "key");
    let laptop = bare(&corpus_key("ed25519"));
    let change = |field, value: &str| with(&example, field, value);
    let answering =
        || joining(&own).with_seal_pub(seal_pub(&seal_key_of(&corpus_key("ecdsa-p256"))));
    let unsealed = example.replace(
        &format!(r#","seal_key":"{}""#, field_text(&example, "seal_key")),
        "",
    );
    let rows: Vec<(&str, Context, String, Refusal)> = vec![
        (
            "an agent join's agent_key in place of the key",
            joining(&own),
            example.replace(r#"{"invite_id""#, r#"{"agent_key":"x","invite_id""#),
            join_malformed("the document has a field that its type does not have"),
        ),
        (
            "over 2,048 bytes, in strings of 1,000 bytes",
            joining(&own),
            ["invite_id", "tenant", "kind"]
                .iter()
                .fold(example.clone(), |document, field| {
                    with(&document, field, &quoted(&"a".repeat(1000)))
                }),
            join_malformed("the document is over a size cap"),
        ),
        (
            "a tenant that is not a UUID",
            joining(&own),
            change("tenant", &quoted(&TENANT.to_uppercase())),
            join_malformed("the tenant is not a UUID in its 1 spelling"),
        ),
        (
            "an invite_id in upper case",
            joining(&own),
            change("invite_id", &quoted(&"3F".repeat(16))),
            join_malformed("the invite_id is not 32 lower-case hexadecimal digits"),
        ),
        (
            "a key with a comment",
            joining(&own),
            change("key", &quoted(&format!("{own} desktop"))),
            join_malformed(
                "the key is not exactly 1 public key in its 1 spelling, with no comment",
            ),
        ),
        (
            "a key that is not this device's admin key",
            joining(&corpus_key("ed25519")),
            example.clone(),
            join_malformed(
                "the key is not this device's admin key, which is the key that signs the join",
            ),
        ),
        (
            "a kind that is no admin key kind",
            joining(&own),
            change("kind", &quoted("hardware")),
            join_malformed("the kind is not se, sk, software or device"),
        ),
        (
            "the kind recovery, which no device joins as",
            joining(&own),
            change("kind", &quoted("recovery")),
            join_malformed("the kind is not se, sk, software or device"),
        ),
        (
            "a read_key with a comment",
            joining(&own),
            change("read_key", &quoted(&corpus_key("ed25519-other"))),
            join_malformed(
                "the read_key is not exactly 1 public key in its 1 spelling, with no comment",
            ),
        ),
        (
            "a read_key of another type",
            joining(&own),
            change("read_key", &quoted(&bare(&corpus_key("ecdsa-p384")))),
            join_malformed("the read_key is not an ssh-ed25519 or ecdsa-sha2-nistp256 key"),
        ),
        (
            "a read_key that is the key",
            joining(&own),
            change("read_key", &quoted(&own)),
            join_malformed("the read_key is the key, and a policy holds no key in 2 places"),
        ),
        (
            "a seal_key that is not a P-256 point",
            joining(&own),
            change("seal_key", &quoted(&base64(&[4; 65]))),
            join_malformed("the seal_key is not a P-256 point in its 1 spelling"),
        ),
        (
            "a tenant that is not the anchor's",
            joining(&own).with_anchor(anchor_of(OTHER_TENANT)),
            example.clone(),
            join_refused(JoinFault::Tenant {
                join: Quoted::new(ACCOUNT_NAME),
                anchor: Quoted::new("1c2f5d0f"),
            }),
        ),
        (
            // The policy's admin key laptop, which a device that has already joined holds.
            "a device that holds a baseline",
            joining(&laptop).with_policy(stored_policy(&[])),
            change("key", &quoted(&laptop)),
            join_refused(JoinFault::BaselineHeld),
        ),
        (
            // `decode` refuses every sign on an unmatched recovery baseline before it reads the join.
            "a device that holds an unmatched recovery baseline",
            joining(&laptop)
                .with_policy(stored_policy(&[]))
                .with_baseline_origin(Origin::Recovery { matched: false }),
            change("key", &quoted(&laptop)),
            Refusal::Batch {
                answer: "refusing to sign: unconfirmed baseline",
                cause: Box::new(Refusal::Publish(PublishFault::UnconfirmedRecovery {
                    baseline: 1,
                })),
            },
        ),
        (
            "a seal_key other than the helper's seal-pub answer",
            answering(),
            example.clone(),
            join_refused(JoinFault::SealKeyNotAnswered),
        ),
        (
            "no seal_key while the helper answers seal-pub",
            answering(),
            unsealed,
            join_refused(JoinFault::SealKeyNotAnswered),
        ),
    ];
    let mut wrong = Vec::new();
    for (name, context, document, want) in rows {
        match decode_with(&context, DEVICE_JOIN, document.as_bytes()) {
            Err(got) if got == want => {}
            got => wrong.push(format!(
                "{name}: {:?}",
                got.map(|decoded| decoded.description().reason().to_owned())
            )),
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert_eq!(
        join_refused(JoinFault::SealKeyNotAnswered).to_string(),
        "refusing to sign this join: it gives this device no seal key, or one other than the one that this helper holds"
    );
}

/// The key line of an RSA key whose line is `length` bytes, the longest that a key line may be at 1,024, which only a
/// modulus of about 5,912 bits reaches with no comment. The modulus is no one's key, and a join reads only its form.
fn rsa_line(length: usize) -> String {
    let wire_length = (length - "ssh-rsa ".len()) / 4 * 3;
    let modulus_length = wire_length - (4 + 7) - (4 + 3) - 4;
    let mut wire = Vec::new();
    string(&mut wire, b"ssh-rsa");
    string(&mut wire, &[1, 0, 1]);
    string(
        &mut wire,
        &[&[0x7f][..], &vec![0xab; modulus_length - 1]].concat(),
    );
    format!("ssh-rsa {}", base64(&wire))
}

#[test]
fn the_largest_legal_device_join_is_accepted_and_has_the_length_that_pairing_md_gives() {
    let key = rsa_line(1024);
    assert_eq!(key.len(), 1024);
    let read_key = bare(&corpus_key("ecdsa-p256"));
    assert_eq!(read_key.len(), 160);
    let document = [
        ("key", quoted(&key)),
        ("read_key", quoted(&read_key)),
        ("ts", MAX_NUMBER.to_string()),
    ]
    .iter()
    .fold(join_example(), |document, (field, value)| {
        with(&document, field, value)
    });
    assert_eq!(document.len(), 1445);
    let decoded = decode_with(&joining(&key), DEVICE_JOIN, document.as_bytes());
    assert!(decoded.is_ok(), "{:?}", decoded.err());
}

fn join_request_example() -> String {
    pairing_example(r#"{"commit":"17342b"#)
}

/// The refusal of a join request that breaks the rule whose sentence is `why`.
fn request_malformed(why: &'static str) -> Refusal {
    Refusal::Malformed {
        namespace: JOIN_REQUEST,
        why,
    }
}

#[test]
fn a_join_request_is_described_by_its_label_with_its_tenant_open_and_its_other_fields_in_the_details()
 {
    let document = join_request_example();
    let decoded = decode_with(
        &joining(&field_text(&document, "key")),
        JOIN_REQUEST,
        document.as_bytes(),
    )
    .expect("pairing.md's example decodes");
    let description = decoded.description();
    assert_eq!(
        description.reason(),
        "ask your other device to add this device as desktop"
    );
    assert_eq!(description.kind(), "Join request");
    // The label is the 1 value of the request that a headline holds, and the commit and the request_id stay out of it.
    assert_eq!(
        description.headlines(),
        ["Ask your other device to add this device as desktop"]
    );
    // This device holds no anchor, so the tenant is open (signer.md, "Approval headlines", item 5 of the open values).
    assert_eq!(
        description.change(),
        Some(format!("Your account's tenant is {ACCOUNT_NAME}.").as_str())
    );
    // The fingerprints are `ssh-keygen -lf` of the 2 key lines, and the SHA-256 of the seal key's 65 bytes.
    assert_eq!(
        details(&decoded),
        [
            ("tenant", ACCOUNT_NAME),
            ("request id", "2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f"),
            ("policy version", "7"),
            (
                "policy hash",
                "sha256:ab998269d4c3b58714867444408a0f3ace5b0d0cf57a02b8e729d719eb3c1658"
            ),
            (
                "commitment",
                "17342b55596b0050f3e0d9b9bc4bf4dad59f61443721e0fe4a82a956283ddfbe"
            ),
            (
                "admin key fingerprint",
                "SHA256:0u/o6v5dG9kGuyEnxv7IH6j0Ao57dIDrUruSyZqTrXo"
            ),
            ("admin key kind, as this device reports it", "software"),
            (
                "read key fingerprint",
                "SHA256:z/fSv0Z0RZS+Lccbc6ZoOWwt/fbj1VFJGSBKQbo4icE"
            ),
            (
                "seal key fingerprint",
                "SHA256:d+jiKjtbC9mMQj3EZg3RiEV8cANDThhqtwVuvcDMG5s"
            ),
            ("signed at", "2023-11-14 22:13:20 UTC"),
        ]
    );
    assert_eq!(hold_plain_words(description), Ok(()));
    assert_signs_only_the_preimage(&decoded, JOIN_REQUEST, document.as_bytes());
}

#[test]
fn a_join_request_that_breaks_a_rule_of_pairing_md_is_refused_by_that_rule() {
    let example = join_request_example();
    let own = field_text(&example, "key");
    let laptop = bare(&corpus_key("ed25519"));
    let change = |field, value: &str| with(&example, field, value);
    // The rules that the device join shares through 1 reader have their rows in the device join's table, so this table
    // holds the request's own rules and 1 row of the shared reader's key check, which ties the request to it.
    let rows: Vec<(&str, Context, String, Refusal)> = vec![
        (
            "over 2,048 bytes, in strings of 1,000 bytes",
            joining(&own),
            ["label", "kind"]
                .iter()
                .fold(example.clone(), |document, field| {
                    with(&document, field, &quoted(&"a".repeat(1000)))
                }),
            request_malformed("the document is over a size cap"),
        ),
        (
            "a key that is not this device's admin key",
            joining(&corpus_key("ed25519")),
            example.clone(),
            request_malformed(
                "the key is not this device's admin key, which is the key that signs the join",
            ),
        ),
        (
            "a label outside the account name grammar",
            joining(&own),
            change("label", &quoted("Desktop")),
            request_malformed("the label is not an account name"),
        ),
        (
            "a request_id in upper case",
            joining(&own),
            change("request_id", &quoted(&"2F".repeat(16))),
            request_malformed("the request_id is not 32 lower-case hexadecimal digits"),
        ),
        (
            "a commit of 63 digits",
            joining(&own),
            change("commit", &quoted(&"a".repeat(63))),
            request_malformed("the commit is not 64 lower-case hexadecimal digits"),
        ),
        (
            "a head that is not a hash",
            joining(&own),
            change("head", &quoted(&"ab".repeat(32))),
            request_malformed("the head is not sha256: and 64 lower-case hexadecimal digits"),
        ),
        (
            "a version of 0",
            joining(&own),
            change("version", "0"),
            request_malformed("the version is 0, and a policy's version is from 1"),
        ),
        (
            "a seal_key that is the empty string, since the request's is required",
            joining(&own),
            change("seal_key", &quoted("")),
            request_malformed("the seal_key is not a P-256 point in its 1 spelling"),
        ),
        (
            "a seal_key other than the helper's seal-pub answer",
            joining(&own).with_seal_pub(seal_pub(&seal_key_of(&corpus_key("ecdsa-p256")))),
            example.clone(),
            join_refused(JoinFault::SealKeyNotAnswered),
        ),
        (
            // The policy's admin key laptop, which a device that has already joined holds.
            "a device that holds a baseline",
            joining(&laptop).with_policy(stored_policy(&[])),
            change("key", &quoted(&laptop)),
            join_refused(JoinFault::BaselineHeld),
        ),
    ];
    let mut wrong = Vec::new();
    for (name, context, document, want) in rows {
        match decode_with(&context, JOIN_REQUEST, document.as_bytes()) {
            Err(got) if got == want => {}
            got => wrong.push(format!(
                "{name}: {:?}",
                got.map(|decoded| decoded.description().reason().to_owned())
            )),
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn the_largest_legal_join_request_is_accepted_and_has_the_length_that_pairing_md_gives() {
    let key = rsa_line(1024);
    let document = [
        ("key", quoted(&key)),
        ("read_key", quoted(&bare(&corpus_key("ecdsa-p256")))),
        ("label", quoted(&"a".repeat(32))),
        ("ts", MAX_NUMBER.to_string()),
        ("version", MAX_NUMBER.to_string()),
    ]
    .iter()
    .fold(join_request_example(), |document, (field, value)| {
        with(&document, field, value)
    });
    assert_eq!(document.len(), 1673);
    let decoded = decode_with(&joining(&key), JOIN_REQUEST, document.as_bytes());
    assert!(decoded.is_ok(), "{:?}", decoded.err());
}
