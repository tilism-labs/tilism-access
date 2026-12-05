//! `decode` of a `sign-publish` request, through its public entry point: the framing, the pair, the bundles, the host-key
//! pairs and the login certificate of signer.md's "`sign-publish`", under 1 description.
//!
//! The baseline is the corpus's accepting policy `policy-accept-base` with this test's own P-256 key as its admin key
//! `phone`, which is the key of the call, so that a host certificate can be signed by it. The next policy changes
//! `routine_sync_hours`, which every bundle copies, so a bundle that is tied to the baseline and not to the policy of its own
//! request is refused. The builders are written apart from the code under test on purpose: a change that makes both wrong in
//! the same way is not a thing a shared helper could catch.

#![allow(clippy::too_many_lines)]

mod common;
mod publish_kit;
mod stdin;

use std::fmt::Debug;
use std::sync::Arc;

use common::{
    base64, fido_seal_key, fingerprint, generated_key, hash_text, quoted, seal_key_of, strings,
    unbase64,
};
use publish_kit::bundle::{Cert, Doc, bundle_part};
use publish_kit::{
    ACCOUNT_NAME, ADMIN_1, ADMIN_3, Admin, GRANTS, HOST_KEY, KEY_LIST, NOW, POLICY, Part, READ_KEY,
    Request, TENANT, World, at_threshold_1, edited, head, host_key, key_list, mismatched, next,
    part, sealed, sealed_pair,
};
use sha2::{Digest, Sha256};
use stdin::{preimage, string};
use tlmaccess_decode::follow::{Anchor, Origin};
use tlmaccess_decode::{
    BATCH_LIMIT, BundleHead, BundleTieFault, CertFault, ChainFault, Context, Decoded, FramingFault,
    KeyRole, OwnKeyFault, PolicyHead, PublishFault, Quoted, Refusal, SealKey, Subcommand,
    TiedField, TiedPolicy, decode,
};

const PAIR: &str = "refusing to sign this publish as a pair";
const FIRST: &str = "refusing to sign the first publish";
const UNCONFIRMED: &str = "refusing to sign: unconfirmed baseline";

/// Puts the owner's login certificate last in the request.
impl Request {
    fn login(mut self, login: &Login) -> Self {
        self.login = Some(login.bytes());
        self
    }
}

/// A host certificate for `host` that `admin` names as its signer, signed by `signer`: the `host_cert` line of a bundle, and
/// the SHA-256 of its bytes to sign, which is what the certificate record holds.
fn host_cert(admin: &Admin, signer: &Admin, host: &str) -> (String, [u8; 32]) {
    Cert::host(host, admin).line(signer)
}

/// The owner's login certificate, as the bytes to sign, with each field that a row may break.
#[derive(Clone)]
struct Login {
    cert_type: u32,
    key_id: &'static str,
    principals: Vec<&'static str>,
    valid_after: i64,
    valid_before: i64,
    extensions: Vec<&'static str>,
    signer_wire: Vec<u8>,
}

impl Login {
    /// The login certificate that the baseline's next policy gives the owner: `deploy` on `s1` and `s2`, valid from a minute
    /// ago for 12 hours, signed by `admin`.
    fn of(admin: &Admin) -> Self {
        Self {
            cert_type: 1,
            key_id: "owner-login",
            principals: vec!["deploy@s1", "deploy@s2"],
            valid_after: NOW - 60,
            valid_before: NOW - 60 + 12 * 3600,
            extensions: vec!["permit-pty"],
            signer_wire: admin.wire.clone(),
        }
    }

    fn bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        string(&mut out, b"ssh-ed25519-cert-v01@openssh.com");
        string(&mut out, &[7; 32]);
        string(&mut out, &[9; 32]);
        out.extend_from_slice(&1_u64.to_be_bytes());
        out.extend_from_slice(&self.cert_type.to_be_bytes());
        string(&mut out, self.key_id.as_bytes());
        let mut principals = Vec::new();
        for principal in &self.principals {
            string(&mut principals, principal.as_bytes());
        }
        string(&mut out, &principals);
        out.extend_from_slice(&self.valid_after.unsigned_abs().to_be_bytes());
        out.extend_from_slice(&self.valid_before.unsigned_abs().to_be_bytes());
        string(&mut out, b"");
        let mut extensions = Vec::new();
        for extension in &self.extensions {
            string(&mut extensions, extension.as_bytes());
            string(&mut extensions, b"");
        }
        string(&mut out, &extensions);
        string(&mut out, b"");
        string(&mut out, &self.signer_wire);
        out
    }
}

/// A bundle of the first policy, which has the `routine_sync_hours` of the baseline and not of its next version.
fn first_bundle(doc: Doc) -> Doc {
    doc.with("routine_sync_hours", "24")
}

/// The baseline's admin key `backup-1` as the policy writes it, and as a recovery key.
const SK_BACKUP: &str = r#""kind":"sk","label":"backup-1""#;
const RECOVERY_BACKUP: &str = r#""kind":"recovery","label":"backup-1""#;

/// `policy` with its admin key `backup-1` designated as a recovery key.
fn designated(policy: &str) -> String {
    edited(policy, SK_BACKUP, RECOVERY_BACKUP)
}

fn run(context: &Context, request: &Request) -> Result<Decoded, Refusal> {
    decode(Subcommand::SignPublish, context, &request.bytes())
}

fn run_first(context: &Context, request: &Request) -> Result<Decoded, Refusal> {
    decode(Subcommand::SignFirstPublish, context, &request.bytes())
}

/// What a row wants of a refusal.
enum Want {
    /// The cause of the refusal, which `sign-publish` answers with the words of a pair in front.
    Cause(Refusal),
    /// A cause whose line holds this text.
    Says(&'static str),
}

/// The rows that went wrong, so that a test that a broken guard turns red lists every row of that guard.
#[derive(Default)]
struct Rows(Vec<String>);

impl Rows {
    fn is<T: PartialEq + Debug>(&mut self, name: &str, got: &T, want: &T) {
        if got != want {
            self.0.push(format!("{name}: got {got:?}, want {want:?}"));
        }
    }

    fn holds(&mut self, name: &str, holds: bool) {
        if !holds {
            self.0.push(name.to_owned());
        }
    }

    /// A request that is refused as a pair, for the cause that `want` says.
    fn refused(&mut self, name: &str, got: Result<Decoded, Refusal>, want: Want) {
        self.refused_with(PAIR, name, got, want);
    }

    /// A request that is refused with the words `words` in front, for the cause that `want` says.
    fn refused_with(
        &mut self,
        words: &'static str,
        name: &str,
        got: Result<Decoded, Refusal>,
        want: Want,
    ) {
        let Err(refusal) = got else {
            self.0.push(format!("{name}: was described"));
            return;
        };
        let Refusal::Batch { answer, cause } = &refusal else {
            self.0.push(format!("{name}: refused as {refusal:?}"));
            return;
        };
        self.is(&format!("{name}: the answer"), answer, &words);
        match want {
            Want::Cause(want) => self.is(&format!("{name}: the cause"), &**cause, &want),
            Want::Says(text) => self.holds(
                &format!("{name}: the cause says {text}, and reads {cause}"),
                cause.to_string().contains(text),
            ),
        }
        self.holds(
            &format!("{name}: the line starts with the answer"),
            refusal.to_string().starts_with(words),
        );
    }

    fn end(self) {
        assert!(
            self.0.is_empty(),
            "rows that are wrong:\n{}",
            self.0.join("\n")
        );
    }
}

fn publish(fault: PublishFault) -> Want {
    Want::Cause(Refusal::Publish(fault))
}

fn certificate(fault: CertFault) -> Want {
    Want::Cause(Refusal::Certificate(fault))
}

fn bundle_tie(fault: BundleTieFault) -> Want {
    Want::Cause(Refusal::BundleTie(TiedPolicy::Request, fault))
}

fn text<'a>(decoded: &'a Decoded, labelled: &str) -> Vec<&'a str> {
    decoded
        .description()
        .details()
        .iter()
        .filter(|detail| detail.label() == labelled)
        .map(tlmaccess_decode::Detail::value)
        .collect()
}

#[test]
fn a_publish_is_described_once_and_signs_every_document_in_the_order_of_the_answer() {
    let world = World::new();
    let (v2, pair) = world.pair(&[]);
    let s1_stored = Doc::of(&world.admin)
        .with("routine_sync_hours", "24")
        .text();
    let s1 = Doc::of(&world.admin).after(&s1_stored, 2).text();
    let s2 = Doc::s2(&world.admin).text();
    let hk = host_key("s1", TENANT);
    let login = Login::of(&world.admin);
    let request = pair
        .clone()
        .with([part(GRANTS, &s1), part(GRANTS, &s2), part(HOST_KEY, &hk)])
        .login(&login);
    let with_base_only = pair.with([part(GRANTS, &s1), part(HOST_KEY, &hk)]);
    let stored = BundleHead::new(
        1,
        &Sha256::digest(s1_stored.as_bytes()),
        s1_stored.clone().into_bytes(),
    )
    .expect("a hash of 32 bytes");
    let context = world.context().with_bundles(Arc::new(
        move |server: &str| -> Result<Option<BundleHead>, Refusal> {
            Ok((server == "s1").then(|| stored.clone()))
        },
    ));

    let decoded = run(&context, &request).expect("a publish that passes every check");

    let mut rows = Rows::default();
    let signed: Vec<(Option<&str>, Vec<u8>)> = decoded
        .to_sign()
        .iter()
        .map(|item| (item.namespace(), item.bytes().to_vec()))
        .collect();
    let want: Vec<(Option<&str>, Vec<u8>)> = vec![
        (Some(POLICY), preimage(POLICY, v2.as_bytes())),
        (Some(KEY_LIST), request.key_list.preimage.clone()),
        (Some(GRANTS), preimage(GRANTS, s1.as_bytes())),
        (Some(GRANTS), preimage(GRANTS, s2.as_bytes())),
        (Some(HOST_KEY), preimage(HOST_KEY, hk.as_bytes())),
        (None, login.bytes()),
    ];
    rows.is("what is signed, in the order of the answer", &signed, &want);

    let description = decoded.description();
    rows.is("the kind", &description.kind(), &"Apply");
    let headlines = description.headlines();
    for (name, phrase) in [
        (
            "the bundle in full",
            "Apply the access rules of server s2 in full, because none for it are stored here",
        ),
        (
            "the host key",
            "Trust reports from s1 signed by its host key (",
        ),
        (
            "the login certificate",
            "Log you in as deploy@s1 and deploy@s2 for 12 hours, with any command, from any address, with permit-pty (",
        ),
    ] {
        rows.holds(
            &format!("a headline has {name}: {headlines:?}"),
            headlines.iter().any(|line| line.starts_with(phrase)),
        );
    }
    let applies = text(&decoded, "what this applies").concat();
    for (name, phrase) in [
        (
            "the policy and what it follows",
            "This applies version 2 of the policy, which follows the stored version 1.",
        ),
        ("every server", "It signs the grants of 2 servers: s1, s2."),
        (
            "the bundle that has no base",
            "It shows the grants of s2 in full, because nothing stored here is what they follow or replace.",
        ),
        ("the host key", "It registers the host key of 1 server: s1."),
        (
            "the login line",
            "Log you in as deploy@s1 and deploy@s2 for 12 hours, with any command, from any address, with permit-pty (",
        ),
    ] {
        rows.holds(
            &format!("what it applies has {name}"),
            applies.contains(phrase),
        );
    }
    rows.is(
        "a later publish holds no open value",
        &description.change(),
        &None,
    );
    let change = text(&decoded, "what changed").concat();
    for (name, phrase) in [
        (
            "the policy change",
            "this changes the narrowing key and the sync keys",
        ),
        (
            "the keys that the list confirms",
            "The key list confirms the admin keys and the read keys of the stored policy, unchanged.",
        ),
        (
            "a bundle against its base",
            "Grants for server s1: Compared with the stored version 1",
        ),
        (
            "a bundle in full",
            "Grants for server s2: Nothing is stored on this Mac to compare it with",
        ),
    ] {
        rows.holds(
            &format!("the change has {name}: {change}"),
            change.contains(phrase),
        );
    }
    rows.is(
        "the host key row",
        &text(&decoded, "host key of s1").len(),
        &1,
    );
    rows.is(
        "the host key's signed-at row, which the single approval shows too",
        &text(&decoded, "host key of s1 signed at"),
        &vec!["2023-11-14 22:13:20 UTC"],
    );
    rows.is(
        "the login rows",
        &(
            text(&decoded, "login certificate valid for"),
            text(&decoded, "login principals"),
        ),
        &(vec!["12 hours"], vec!["deploy@s1, deploy@s2"]),
    );
    rows.is(
        "a row of a bundle names its server",
        &text(&decoded, "s2 grants server"),
        &vec!["s2"],
    );

    rows.is(
        "the policy head",
        &decoded.policy_head().map(PolicyHead::version),
        &Some(2),
    );
    let heads: Vec<(&str, u64, Vec<u8>)> = decoded
        .bundle_heads()
        .iter()
        .map(|(server, head)| (server.as_str(), head.version(), head.hash().to_vec()))
        .collect();
    rows.is(
        "1 bundle head for each server, in the order of the request",
        &heads,
        &vec![
            ("s1", 2, Sha256::digest(s1.as_bytes()).to_vec()),
            ("s2", 1, Sha256::digest(s2.as_bytes()).to_vec()),
        ],
    );
    // The digest frames the pair, then each bundle as its message with no preimage, then the host-key pair.
    let mut framed = Vec::new();
    for chunk in [
        &request.policy.preimage,
        v2.as_bytes(),
        &request.key_list.preimage,
        request.key_list.message.as_bytes(),
        s1.as_bytes(),
        &preimage(HOST_KEY, hk.as_bytes()),
        hk.as_bytes(),
    ] {
        string(&mut framed, chunk);
    }
    let digest = |decoded: &Decoded| decoded.publish_digest().map(|digest| digest.to_vec());
    rows.is(
        "the digest of the approved publish, for a request with no login certificate",
        &digest(&run(&context, &with_base_only).expect("the publish without its login")),
        &Some(Sha256::digest(&framed).to_vec()),
    );
    rows.is(
        "no digest for a request with a login certificate, which no record may let through unprompted",
        &digest(
            &run(&context, &with_base_only.clone().login(&login))
                .expect("the publish with its login"),
        ),
        &None,
    );
    rows.end();
}

/// A login that a grant of the policy brings to the servers that its bundles carry it to is 1 headline, the policy's,
/// because each bundle is judged by the policy's change against the baseline and not by headlines (signer.md, "Approval
/// headlines").
#[test]
fn a_grant_that_the_policy_adds_and_its_bundles_carry_is_1_headline() {
    let world = World::new();
    // At threshold 1 this device's 1 signature meets a change of the grants.
    let lone = at_threshold_1(&world.v1);
    let v2 = next(
        &lone,
        &lone,
        2,
        &[(
            r#""grants":[{"as":"deploy","on":"*","who":"owner"},"#,
            r#""grants":[{"as":"deploy","on":"*","who":"owner"},{"as":"ops","on":"*","who":"owner"},"#,
        )],
    );
    let pair = Request::pair(&v2, 2, &world.admin);
    let at_1 = |doc: Doc| doc.with("admin_threshold", "1");
    let (s1_stored, s2_stored) = (
        at_1(Doc::of(&world.admin)).text(),
        at_1(Doc::s2(&world.admin)).text(),
    );
    let gains = |doc: Doc, stored: &str, server: &str| {
        at_1(doc).after(stored, 2).with(
            "accounts",
            format!(r#"{{"ops":{{"admin_principals":["ops@{server}"]}}}}"#),
        )
    };
    let request = pair.with([
        bundle_part(&gains(Doc::of(&world.admin), &s1_stored, "s1")),
        bundle_part(&gains(Doc::s2(&world.admin), &s2_stored, "s2")),
    ]);
    let stored = move |server: &str| -> Result<Option<BundleHead>, Refusal> {
        let text = match server {
            "s1" => &s1_stored,
            "s2" => &s2_stored,
            _ => return Ok(None),
        };
        Ok(Some(
            BundleHead::new(
                1,
                &Sha256::digest(text.as_bytes()),
                text.clone().into_bytes(),
            )
            .expect("a hash of 32 bytes"),
        ))
    };
    let context = Context::new(KeyRole::Admin, &world.admin.key(), NOW)
        .with_policy(head(&lone, 1))
        .with_bundles(Arc::new(stored));

    let decoded = run(&context, &request).expect("a publish whose bundles carry the grant");

    let ops: Vec<&str> = decoded
        .description()
        .headlines()
        .into_iter()
        .filter(|line| line.contains("ops"))
        .collect();
    assert_eq!(
        ops,
        ["Give you access to every server of the tenant as ops"]
    );
}

#[test]
fn a_publish_with_its_host_certificates_has_the_digest_of_its_bundles_without_them_and_none_when_it_leaves_one_out()
 {
    let world = World::new();
    let admin = &world.admin;
    let (_, pair) = world.pair(&[]);
    let (s1_line, s1_hash) = host_cert(admin, admin, "s1");
    let (s2_line, s2_hash) = host_cert(admin, admin, "s2");
    let certified = |doc: Doc, line: &str| doc.with("host_cert", quoted(line));
    let request = |s1: &Doc, s2: &Doc| pair.clone().with([bundle_part(s1), bundle_part(s2)]);
    let (s1, s2) = (Doc::of(admin), Doc::s2(admin));
    let both = world
        .context()
        .with_certificate_record([s1_hash, s2_hash])
        .expect("32-byte hashes");
    let digest = |context: &Context, request: &Request| {
        run(context, request)
            .expect("a publish that passes every check")
            .publish_digest()
            .copied()
    };

    let bare = digest(&world.context(), &request(&s1, &s2));
    let mut rows = Rows::default();
    rows.holds(
        "the publish with no certificate has a digest",
        bare.is_some(),
    );
    rows.is(
        "the bundles with their certificates have the digest of the bundles without them",
        &digest(
            &both,
            &request(
                &certified(s1.clone(), &s1_line),
                &certified(s2.clone(), &s2_line),
            ),
        ),
        &bare,
    );
    rows.is(
        "a certificate of the record that no bundle carries leaves no digest",
        &digest(&both, &request(&certified(s1, &s1_line), &s2)),
        &None,
    );
    rows.end();
}

#[test]
fn the_key_list_names_a_key_that_it_adds_or_removes_and_one_that_it_changes_by_its_fingerprint() {
    let world = World::new();
    let admin = &world.admin;
    // A policy with a threshold of 1 is the one whose keys a single signature may change.
    let v1 = edited(
        &world.v1,
        r#""admin_threshold":2,"agents""#,
        r#""admin_threshold":1,"agents""#,
    );
    let context = Context::new(KeyRole::Admin, &admin.key(), NOW).with_policy(head(&v1, 1));
    let tablet = generated_key(71);
    let relabel = (r#""label":"laptop""#, r#""label":"main""#);
    let remove = (
        format!(
            r#",{{"key":{},"kind":"sk","label":"backup-1"}}]"#,
            quoted(ADMIN_3)
        ),
        "]".to_owned(),
    );
    // A read key's device is the label of an admin key, so the new one is on the key that `relabel` names `main`.
    let add = (
        r#"testvectors-ed25519-other"}]"#.to_owned(),
        format!(
            r#"testvectors-ed25519-other"}},{{"device":"main","key":{}}}]"#,
            quoted(&tablet)
        ),
    );
    let (laptop, backup) = (fingerprint(ADMIN_1), fingerprint(ADMIN_3));
    let cases = [
        (
            "a label that changes",
            vec![(relabel.0.to_owned(), relabel.1.to_owned())],
            format!("it changes admin key {laptop} (label)."),
        ),
        (
            "a key that comes in, a key that goes out and a label that changes",
            vec![(relabel.0.to_owned(), relabel.1.to_owned()), remove, add],
            format!(
                "it adds read key {}, removes admin key {backup} and changes admin key {laptop} (label).",
                fingerprint(&tablet)
            ),
        ),
    ];
    let mut rows = Rows::default();
    for (name, changes, says) in cases {
        let edits: Vec<(&str, &str)> = changes
            .iter()
            .map(|(from, to)| (from.as_str(), to.as_str()))
            .collect();
        let v2 = next(&v1, &v1, 2, &edits);
        let list = edits
            .iter()
            .fold(key_list(&v2, 2, admin), |list, (from, to)| {
                edited(&list, from, to)
            });
        let request = Request {
            key_list: part(KEY_LIST, &list),
            ..Request::pair(&v2, 2, admin)
        };
        match run(&context, &request) {
            Ok(decoded) => {
                let change = text(&decoded, "what changed").concat();
                rows.holds(
                    &format!("{name}: the change reads {change}"),
                    change.contains(&format!(
                        "The key list confirms the keys of the new policy: {says}"
                    )),
                );
            }
            Err(refusal) => rows.holds(&format!("{name}: refused as {refusal}"), false),
        }
    }
    rows.end();
}

#[test]
fn a_request_that_is_not_framed_as_a_publish_is_answered_bad_framing_before_anything_is_read() {
    let world = World::new();
    let (_, pair) = world.pair(&[]);
    let framed = pair.bytes();
    // The most chunks are those of the pair, of the entries of 70 bytes, which is 3 length prefixes and an armor of only
    // its header and footer, that 16,777,216 bytes hold, and of a login certificate, and 1 more is too many.
    let too_many = {
        let chunks = 4 + 2 * ((16 << 20) / 70) + 1 + 1;
        vec![0_u8; 4 * chunks]
    };
    let mut cut = pair.bytes();
    cut.truncate(cut.len() - 1);
    let with = |extra: Part| pair.clone().with([extra]).bytes();
    let bad_policy = Request {
        policy: mismatched(POLICY, &pair.policy.message),
        ..pair.clone()
    };
    let bad_key_list = Request {
        key_list: mismatched(KEY_LIST, &pair.key_list.message),
        ..pair.clone()
    };
    // A pair that does not start with a preimage is an entry in sign-publish, so its row is in sign_publish_records.rs.
    let cases: [(&str, Vec<u8>, FramingFault); 9] = [
        (
            "a request over the limit",
            vec![0; BATCH_LIMIT + 1],
            FramingFault::TooLarge { limit: BATCH_LIMIT },
        ),
        (
            "a last chunk that is cut short",
            cut,
            FramingFault::CutShort,
        ),
        (
            "a length that runs past the end",
            [framed.clone(), vec![0, 0, 1, 0, 1]].concat(),
            FramingFault::CutShort,
        ),
        (
            "more chunks than a request of the floor's bytes holds",
            too_many,
            FramingFault::TooManyChunks,
        ),
        (
            "a pair of a kind that a publish does not carry",
            with(part(POLICY, "{}")),
            FramingFault::Kind,
        ),
        (
            "a policy whose preimage commits to another message",
            bad_policy.bytes(),
            FramingFault::Preimage,
        ),
        (
            "a key list whose preimage commits to another message",
            bad_key_list.bytes(),
            FramingFault::Preimage,
        ),
        (
            "a bundle whose preimage commits to another message",
            with(mismatched(GRANTS, &Doc::of(&world.admin).text())),
            FramingFault::Preimage,
        ),
        (
            "a host key whose preimage commits to another message",
            with(mismatched(HOST_KEY, &host_key("s1", TENANT))),
            FramingFault::Preimage,
        ),
    ];
    // 3 whole chunks are fewer than the 4 of the pair.
    let mut three = Vec::new();
    for chunk in [
        &pair.policy.preimage[..],
        pair.policy.message.as_bytes(),
        b"x",
    ] {
        string(&mut three, chunk);
    }
    let mut rows = Rows::default();
    for (subcommand, batch) in [
        (Subcommand::SignPublish, "sign-publish"),
        (Subcommand::SignFirstPublish, "sign-first-publish"),
    ] {
        for (name, stdin, fault) in &cases {
            let got = decode(subcommand.clone(), &world.context(), stdin);
            let want = Refusal::Framing {
                batch,
                fault: *fault,
            };
            rows.is(
                &format!("{batch}: {name}"),
                &got.as_ref().err(),
                &Some(&want),
            );
            rows.holds(
                &format!("{batch}: {name}: the line starts with bad {batch} framing"),
                want.to_string()
                    .starts_with(&format!("bad {batch} framing")),
            );
        }
        rows.is(
            &format!("{batch}: 3 chunks"),
            &decode(subcommand.clone(), &world.context(), &three).err(),
            &Some(Refusal::Framing {
                batch,
                fault: FramingFault::TooFewChunks,
            }),
        );
    }
    // A batch that takes no records keeps the cap of what its pairs need: the 4 chunks, a bundle pair and a host-key pair
    // for each of a policy's 4,096 servers, and a login certificate.
    let past_pairs = vec![0_u8; 4 * (4 + 4 * 4096 + 1 + 1)];
    rows.is(
        "sign-first-publish: more chunks than its pairs and a login certificate",
        &decode(Subcommand::SignFirstPublish, &world.context(), &past_pairs).err(),
        &Some(Refusal::Framing {
            batch: "sign-first-publish",
            fault: FramingFault::TooManyChunks,
        }),
    );
    // The smallest request that a helper must accept is inside the limit: the pair of the largest documents (signer.md,
    // "The batches") and 16,777,216 bytes of chunks after it (signer.md, "`sign-host-certs`").
    rows.holds(
        "the limit leaves 16,777,216 bytes after the pair of the largest documents",
        BATCH_LIMIT >= 4_268_265 + 16_777_216,
    );
    rows.holds(
        "the limit is written with digit grouping",
        BATCH_LIMIT == 21_045_737
            && FramingFault::TooLarge { limit: BATCH_LIMIT }.to_string()
                == "the request is longer than 21,045,737 bytes",
    );
    rows.end();
}

#[test]
fn the_pair_is_refused_unless_its_1_signature_meets_the_next_policy_and_the_key_list_is_its_own() {
    let world = World::new();
    let admin = &world.admin;
    // A baseline at threshold 1, so that `need` is 1 for every change and counts 2 and 3 decide.
    let lone = edited(
        &world.v1,
        r#""admin_threshold":2"#,
        r#""admin_threshold":1"#,
    );
    let lone_recovery = designated(&lone);
    let held =
        |policy: &str| Context::new(KeyRole::Admin, &admin.key(), NOW).with_policy(head(policy, 1));
    let undesignated = next(
        &lone_recovery,
        &lone_recovery,
        2,
        &[(RECOVERY_BACKUP, SK_BACKUP)],
    );
    // The baseline has no recovery key, so no key of it can sign this, and its 1 signature meets counts 1 and 3.
    let designated_late = next(&lone, &lone, 2, &[(SK_BACKUP, RECOVERY_BACKUP)]);
    let swapped = next(
        &lone,
        &lone,
        2,
        &[(admin.line.as_str(), Admin::new(8).line.as_str())],
    );
    let v2 = next(&world.v1, &world.v1, 2, &[]);
    let v3 = next(&world.v1, &v2, 3, &[]);
    let v2_threshold = next(
        &world.v1,
        &world.v1,
        2,
        &[(
            r#""admin_threshold":2,"agents""#,
            r#""admin_threshold":3,"agents""#,
        )],
    );
    let v2_other_tenant = next(&world.v1, &world.v1, 2, &[(TENANT, OTHER_TENANT)]);
    let v2_wrong_previous = edited(
        &v2,
        &hash_text(world.v1.as_bytes()),
        &hash_text(b"another policy"),
    );
    let pair = |policy: &str, version| Request::pair(policy, version, admin);
    let mut rows = Rows::default();
    let cases: Vec<(&str, Context, Request, Want)> = vec![
        (
            "no policy held",
            Context::new(KeyRole::Admin, &admin.key(), NOW),
            pair(&v2, 2),
            publish(PublishFault::NoBaseline),
        ),
        (
            "the version that is held",
            world.context(),
            pair(&world.v1, 1),
            publish(PublishFault::NotNewer { baseline: 1 }),
        ),
        (
            "a version 2 ahead of the one held",
            world.context(),
            pair(&v3, 3),
            publish(PublishFault::NotNext { baseline: 1 }),
        ),
        (
            "a previous that is not the hash of the policy held",
            world.context(),
            pair(&v2_wrong_previous, 2),
            Want::Cause(Refusal::Chain(ChainFault::Previous)),
        ),
        (
            "a policy of another tenant than the one held",
            world.context(),
            pair(&v2_other_tenant, 2),
            Want::Cause(Refusal::Chain(ChainFault::Tenant)),
        ),
        (
            "a change that needs 2 signatures",
            world.context(),
            pair(&v2_threshold, 2),
            publish(PublishFault::NeedsQuorum { signatures: 2 }),
        ),
        (
            "a change against the recovery keys, which this key is not 1 of",
            held(&lone_recovery),
            pair(&undesignated, 2),
            publish(PublishFault::NeedsRecovery),
        ),
        (
            "a first recovery key designated after version 1",
            held(&lone),
            Request {
                key_list: part(KEY_LIST, &designated(&key_list(&designated_late, 2, admin))),
                ..pair(&designated_late, 2)
            },
            publish(PublishFault::NeedsRecovery),
        ),
        (
            "a change of the admin keys that leaves this key out",
            held(&lone),
            pair(&swapped, 2),
            Want::Says("needs 1 signature of the policy's own admin keys, and this key gives 0"),
        ),
        (
            "a key list of another policy",
            world.context(),
            Request {
                key_list: part(KEY_LIST, &key_list(&world.v1, 1, admin)),
                ..pair(&v2, 2)
            },
            Want::Cause(Refusal::KeyListTie(TiedPolicy::Request)),
        ),
        (
            "a key list under another namespace",
            world.context(),
            Request {
                key_list: part(HOST_KEY, &key_list(&v2, 2, admin)),
                ..pair(&v2, 2)
            },
            Want::Says("the key list is refused"),
        ),
        (
            "a policy under another namespace",
            world.context(),
            Request {
                policy: part(KEY_LIST, &v2),
                ..pair(&v2, 2)
            },
            Want::Says("the policy document is refused"),
        ),
        (
            "the read key",
            Context::new(KeyRole::Read, &admin.key(), NOW).with_policy(head(&world.v1, 1)),
            pair(&v2, 2),
            Want::Cause(Refusal::NotSignedByKey {
                namespace: POLICY,
                role: KeyRole::Read,
            }),
        ),
        (
            "an admin key that the policy held does not list",
            Context::new(KeyRole::Admin, &Admin::new(8).key(), NOW).with_policy(head(&world.v1, 1)),
            pair(&v2, 2),
            Want::Cause(Refusal::OwnKeyNotAdmin(OwnKeyFault::Stored)),
        ),
    ];
    for (name, context, request, want) in cases {
        rows.refused(name, run(&context, &request), want);
    }
    let held = run(&world.context(), &pair(&world.v1, 1));
    rows.holds(
        "the refusal names the version that is held",
        held.err().is_some_and(|refusal| {
            refusal
                .to_string()
                .contains("version 1 that this machine holds")
        }),
    );
    rows.end();
}

#[test]
fn the_pair_keeps_or_takes_the_helpers_own_seal_key_when_it_answers_seal_pub() {
    let world = World::new();
    let admin = &world.admin;
    let [answer, kept, other] = [20, 21, 22].map(|seed| seal_key_of(&Admin::new(seed).line));
    let (s, b, x) = (
        Some(answer.as_str()),
        Some(kept.as_str()),
        Some(other.as_str()),
    );
    let lone = at_threshold_1(&world.v1);
    let answering = |context: Context, seal: Option<&str>| match seal {
        Some(seal) => context.with_seal_pub(SealKey::parse(seal).expect("a seal key")),
        None => context,
    };
    // A sign-publish whose baseline gives this device `held` and whose policy gives it `given` after `changes`.
    let publish = |seal_pub, held: Option<&str>, given, changes: &[(&str, &str)]| {
        let baseline = sealed(&lone, held);
        let context =
            Context::new(KeyRole::Admin, &admin.key(), NOW).with_policy(head(&baseline, 1));
        let policy = next(&lone, &baseline, 2, &[]);
        (
            Subcommand::SignPublish,
            answering(context, seal_pub),
            sealed_pair(&policy, 2, admin, given, changes),
        )
    };
    let first = |seal_pub, given| {
        (
            Subcommand::SignFirstPublish,
            answering(world.first_context(), seal_pub),
            sealed_pair(&world.v1, 1, admin, given, &[]),
        )
    };
    let not_kept = format!(
        "{PAIR}: the policy gives this device's read key a seal key that is neither the one of the version 1 that this machine holds nor the one that this helper holds"
    );
    let not_answered = format!(
        "{FIRST}: the policy gives this device's read key no seal key, or one other than the one that this helper holds"
    );
    // The policy relabels this key phone2 and laptop's key phone, so the read key of device phone, which carries the
    // answer, is now laptop's, and this device has none.
    let relabel = [
        (r#""label":"phone""#, r#""label":"phone2""#),
        (r#""label":"laptop""#, r#""label":"phone""#),
    ];
    let cases = [
        ("no answer: B to X", publish(None, b, x, &[]), None),
        ("S: B kept", publish(s, b, b, &[]), None),
        ("S: B to S", publish(s, b, s, &[]), None),
        ("S: absent kept", publish(s, None, None, &[]), None),
        ("S: absent to S", publish(s, None, s, &[]), None),
        ("S: B to X", publish(s, b, x, &[]), Some(&not_kept)),
        ("S: B removed", publish(s, b, None, &[]), Some(&not_kept)),
        ("S: absent to X", publish(s, None, x, &[]), Some(&not_kept)),
        ("S: first with S", first(s, s), None),
        ("S: first with none", first(s, None), Some(&not_answered)),
        ("S: first with X", first(s, x), Some(&not_answered)),
        (
            "S: B, and the policy relabels this key and gives S to another device's read key",
            publish(s, b, s, &relabel),
            Some(&not_kept),
        ),
    ];
    let mut rows = Rows::default();
    for (name, (subcommand, context, request), want) in cases {
        let got = decode(subcommand, &context, &request.bytes())
            .map(|_| ())
            .map_err(|refusal| refusal.to_string());
        rows.is(name, &got, &want.map_or(Ok(()), |line| Err(line.clone())));
    }
    rows.end();
}

#[test]
fn a_bundle_is_refused_unless_it_is_tied_to_the_policy_of_its_request_for_a_server_of_it() {
    let world = World::new();
    let admin = &world.admin;
    let (_, pair) = world.pair(&[]);
    let s1 = || Doc::of(admin);
    let s2 = || Doc::s2(admin);
    let bundle = bundle_part;
    let cases: Vec<(&str, Request, Want)> = vec![
        (
            "a bundle that is tied to the baseline and not to the policy of its request",
            pair.clone()
                .with([bundle(&s1().with("routine_sync_hours", "24"))]),
            bundle_tie(BundleTieFault::Field(TiedField::RoutineSyncHours)),
        ),
        (
            "a server that the policy lacks",
            pair.clone()
                .with([bundle(&s1().with("server", quoted("s9")))]),
            Want::Says("for a server that the request's policy does not have"),
        ),
        (
            "2 bundles for 1 server",
            pair.clone().with([bundle(&s1()), bundle(&s1())]),
            publish(PublishFault::DuplicateBundle {
                server: Quoted::new("s1"),
            }),
        ),
        (
            "more bundles than the policy has servers",
            pair.clone().with([
                bundle(&s1()),
                bundle(&s2()),
                bundle(&s1().with("server", quoted("s3"))),
            ]),
            publish(PublishFault::TooManyBundles {
                bundles: 3,
                servers: 2,
            }),
        ),
    ];
    let mut rows = Rows::default();
    for (name, request, want) in cases {
        rows.refused(name, run(&world.context(), &request), want);
    }
    let mut recovery = World::new();
    recovery.v1 = designated(&recovery.v1);
    let (v2, pair) = recovery.pair(&[]);
    let pair = Request {
        key_list: part(KEY_LIST, &designated(&key_list(&v2, 2, admin))),
        ..pair
    };
    rows.refused(
        "a bundle that leaves out the recovery key that the policy designates",
        run(&recovery.context(), &pair.with([bundle(&s1())])),
        bundle_tie(BundleTieFault::Field(TiedField::RecoveryKeys)),
    );
    rows.end();
}

#[test]
fn a_bundle_with_a_host_certificate_is_signed_only_for_one_that_sign_host_certs_signed_with_this_key()
 {
    let world = World::new();
    let admin = &world.admin;
    let other = Admin::new(8);
    let (_, pair) = world.pair(&[]);
    let (line, hash) = host_cert(admin, admin, "s1");
    let (forged, forged_hash) = host_cert(admin, &other, "s1");
    let (for_s2, for_s2_hash) = host_cert(admin, admin, "s2");
    let with_cert = |line: &str| {
        pair.clone()
            .with([bundle_part(&Doc::of(admin).with("host_cert", quoted(line)))])
    };
    let record = |hashes: Vec<[u8; 32]>| {
        world
            .context()
            .with_certificate_record(hashes)
            .expect("32-byte hashes")
    };
    let mut rows = Rows::default();
    let ok = run(&record(vec![hash]), &with_cert(&line));
    rows.holds(
        "a certificate in the record, signed by this key",
        ok.is_ok(),
    );
    rows.refused(
        "a certificate that the record lacks",
        run(&record(vec![[0; 32]]), &with_cert(&line)),
        publish(PublishFault::HostCertNotRecorded {
            server: Quoted::new("s1"),
        }),
    );
    rows.refused(
        "no record",
        run(&world.context(), &with_cert(&line)),
        publish(PublishFault::HostCertNotRecorded {
            server: Quoted::new("s1"),
        }),
    );
    rows.refused(
        "a certificate in the record that another key signed",
        run(&record(vec![forged_hash]), &with_cert(&forged)),
        publish(PublishFault::HostCertSignature {
            server: Quoted::new("s1"),
        }),
    );
    rows.refused(
        "a certificate in the record and signed by this key that is for another server",
        run(&record(vec![for_s2_hash]), &with_cert(&for_s2)),
        publish(PublishFault::HostCertServer {
            server: Quoted::new("s1"),
        }),
    );
    rows.is(
        "a hash of the record that is not 32 bytes",
        &world
            .context()
            .with_certificate_record([vec![0_u8; 31]])
            .err(),
        &Some(Refusal::CertificateRecord),
    );
    rows.end();
}

#[test]
fn a_host_key_pair_is_refused_unless_it_names_a_server_of_the_policy_once_and_follows_every_bundle()
{
    let world = World::new();
    let admin = &world.admin;
    let (_, pair) = world.pair(&[]);
    let hk = |host: &str| part(HOST_KEY, &host_key(host, TENANT));
    let cases: Vec<(&str, Request, Want)> = vec![
        (
            "a bundle after a host key",
            pair.clone().with([hk("s1"), bundle_part(&Doc::of(admin))]),
            publish(PublishFault::BundleAfterHostKey),
        ),
        (
            "a server that the policy lacks",
            pair.clone().with([hk("s9")]),
            publish(PublishFault::HostKeyServer {
                server: Quoted::new("s9"),
            }),
        ),
        (
            "2 host keys for 1 server",
            pair.clone().with([hk("s1"), hk("s1")]),
            publish(PublishFault::DuplicateHostKey {
                server: Quoted::new("s1"),
            }),
        ),
        (
            "another tenant",
            pair.clone().with([part(
                HOST_KEY,
                &host_key("s1", "1c2d3e4f-5a6b-4c7d-8e9f-0a1b2c3d4e5f"),
            )]),
            publish(PublishFault::HostKeyTenant),
        ),
    ];
    let mut rows = Rows::default();
    for (name, request, want) in cases {
        rows.refused(name, run(&world.context(), &request), want);
    }
    rows.end();
}

#[test]
fn a_login_certificate_is_refused_unless_it_is_the_owners_for_the_policy_of_its_request() {
    let world = World::new();
    let admin = &world.admin;
    let login = Login::of(admin);
    let short = next(
        &world.v1,
        &world.v1,
        2,
        &[(
            r#""expires":2000000000"#,
            &format!(r#""expires":{}"#, NOW + 3600),
        )],
    );
    let late = Login {
        valid_before: NOW + 7200,
        ..login.clone()
    };
    let (_, pair) = world.pair(&[]);
    let cases: Vec<(&str, Request, CertFault)> = vec![
        (
            "a principal that the owner has no login for",
            pair.clone().login(&Login {
                principals: vec!["deploy@s1", "deploy@s2", "root@s1"],
                ..login.clone()
            }),
            CertFault::LoginPrincipals,
        ),
        (
            "a principal that the owner lacks",
            pair.clone().login(&Login {
                principals: vec!["deploy@s1"],
                ..login.clone()
            }),
            CertFault::LoginPrincipals,
        ),
        (
            "a principal listed twice",
            pair.clone().login(&Login {
                principals: vec!["deploy@s1", "deploy@s2", "deploy@s2"],
                ..login.clone()
            }),
            CertFault::LoginPrincipals,
        ),
        (
            "a key ID that is not owner-login",
            pair.clone().login(&Login {
                key_id: "agent-m",
                ..login.clone()
            }),
            CertFault::NotOwnerLogin,
        ),
        (
            "a host certificate",
            pair.clone().login(&Login {
                cert_type: 2,
                ..login.clone()
            }),
            CertFault::NotOwnerLogin,
        ),
        (
            "another signer than this key",
            pair.clone().login(&Login {
                signer_wire: Admin::new(8).wire,
                ..login.clone()
            }),
            CertFault::ForeignSigner,
        ),
        (
            "a life of more than 12 hours",
            pair.clone().login(&Login {
                valid_before: NOW - 60 + 12 * 3600 + 1,
                ..login.clone()
            }),
            CertFault::LoginTooLong,
        ),
        (
            "no permit-pty",
            pair.clone().login(&Login {
                extensions: Vec::new(),
                ..login.clone()
            }),
            CertFault::LoginNoPermitPty,
        ),
        (
            "a start more than 5 minutes ago",
            pair.clone().login(&Login {
                valid_after: NOW - 301,
                valid_before: NOW - 301 + 3600,
                ..login.clone()
            }),
            CertFault::NotAboutNow,
        ),
        (
            "a start more than 2 minutes ahead",
            pair.clone().login(&Login {
                valid_after: NOW + 121,
                valid_before: NOW + 121 + 3600,
                ..login.clone()
            }),
            CertFault::NotAboutNow,
        ),
        (
            "an end after the policy ends",
            Request::pair(&short, 2, admin).login(&late),
            CertFault::LoginOutlivesPolicy,
        ),
    ];
    let mut rows = Rows::default();
    for (name, request, fault) in cases {
        rows.refused(name, run(&world.context(), &request), certificate(fault));
    }
    // The window is closed at both ends: 5 minutes ago and 2 minutes ahead are inside it.
    for (name, valid_after) in [("5 minutes ago", NOW - 300), ("2 minutes ahead", NOW + 120)] {
        let edge = Login {
            valid_after,
            valid_before: valid_after + 3600,
            ..login.clone()
        };
        rows.holds(
            &format!("a start {name} is inside the window"),
            run(&world.context(), &pair.clone().login(&edge)).is_ok(),
        );
    }
    rows.end();
}

#[test]
fn a_first_publish_is_described_once_as_a_new_account_with_its_recovery_keys_apart_and_signs_every_document_in_order()
 {
    // backup-1 is a recovery key, which the key list names apart from the other keys.
    let mut world = World::new();
    world.v1 = designated(&world.v1);
    let admin = &world.admin;
    let compiled = |doc: Doc| first_bundle(doc).with("recovery_keys", strings(&[ADMIN_3]));
    let s1 = compiled(Doc::of(admin)).text();
    let s2 = compiled(Doc::s2(admin)).text();
    let hk = host_key("s1", TENANT);
    let login = Login::of(admin);
    let pair = world.first_pair();
    let request = Request {
        key_list: part(KEY_LIST, &designated(&pair.key_list.message)),
        ..pair
    }
    .with([part(GRANTS, &s1), part(GRANTS, &s2), part(HOST_KEY, &hk)])
    .login(&login);

    let decoded = run_first(&world.first_context(), &request)
        .expect("a first publish that passes every check");

    let mut rows = Rows::default();
    let signed: Vec<(Option<&str>, Vec<u8>)> = decoded
        .to_sign()
        .iter()
        .map(|item| (item.namespace(), item.bytes().to_vec()))
        .collect();
    let want: Vec<(Option<&str>, Vec<u8>)> = vec![
        (Some(POLICY), request.policy.preimage.clone()),
        (Some(KEY_LIST), request.key_list.preimage.clone()),
        (Some(GRANTS), preimage(GRANTS, s1.as_bytes())),
        (Some(GRANTS), preimage(GRANTS, s2.as_bytes())),
        (Some(HOST_KEY), preimage(HOST_KEY, hk.as_bytes())),
        (None, login.bytes()),
    ];
    rows.is("what is signed, in the order of the answer", &signed, &want);

    let description = decoded.description();
    let applies = text(&decoded, "what this applies").concat();
    for (name, phrase) in [
        (
            "the new account",
            "This starts a new account with version 1 of its policy, and no policy is stored here before it.",
        ),
        ("every server", "It signs the grants of 2 servers: s1, s2."),
        (
            "every bundle in full",
            "It shows the grants of s1, s2 in full, because nothing stored here is what they follow or replace.",
        ),
        ("the host key", "It registers the host key of 1 server: s1."),
        (
            "the login line",
            "Log you in as deploy@s1 and deploy@s2 for 12 hours, with any command, from any address, with permit-pty (",
        ),
    ] {
        rows.holds(
            &format!("what it applies has {name}"),
            applies.contains(phrase),
        );
    }
    let open = description.change().unwrap_or_default();
    let change = text(&decoded, "what changed").concat();
    let keys = format!(
        "The key list names the admin keys laptop ({}) and phone ({}) and the read keys of the devices phone ({}, no seal key). It also names the recovery keys backup-1 ({}).",
        fingerprint(ADMIN_1),
        fingerprint(&admin.line),
        fingerprint(READ_KEY),
        fingerprint(ADMIN_3),
    );
    for (name, phrase) in [
        (
            "the policy in full",
            "Nothing is stored on this Mac to compare it with, so everything in it is new.",
        ),
        (
            "a bundle in full",
            "Grants for server s1: Nothing is stored on this Mac to compare it with",
        ),
    ] {
        rows.holds(
            &format!("the change has {name}: {change}"),
            change.contains(phrase),
        );
    }
    rows.holds(
        &format!("the open values hold every key by its label, the recovery keys apart: {open}"),
        open.contains(keys.as_str()),
    );
    rows.is(
        "the policy head",
        &decoded.policy_head().map(PolicyHead::version),
        &Some(1),
    );
    let heads: Vec<(&str, u64, Vec<u8>)> = decoded
        .bundle_heads()
        .iter()
        .map(|(server, head)| (server.as_str(), head.version(), head.hash().to_vec()))
        .collect();
    rows.is(
        "1 bundle head for each server, in the order of the request",
        &heads,
        &vec![
            ("s1", 1, Sha256::digest(s1.as_bytes()).to_vec()),
            ("s2", 1, Sha256::digest(s2.as_bytes()).to_vec()),
        ],
    );
    rows.is(
        "no digest, because no sign-host-certs precedes a first publish",
        &decoded.publish_digest(),
        &None,
    );
    rows.end();
}

/// A row of the recovery gate: its name, the subcommand and its stdin, the words that its refusals start with, and its
/// refusal line once a `follow` matched the baseline, or `None` when it then decodes.
type GateRow<'a> = (&'a str, Subcommand, Vec<u8>, &'a str, Option<String>);

/// A kind of recovery baseline in the gate: its origin by whether a `follow` matched it, and the cause that names the
/// publish that stored it.
type GateKind = (fn(bool) -> Origin, &'static str);

/// signer.md, "The checks" and its "Answers" row of `refusing to sign: unconfirmed baseline`: on an unmatched recovery
/// baseline, a move baseline included, the helper signs nothing but a `sign-recovery-publish` that replaces it, so every
/// other subcommand that signs is refused before stdin is read, with the words that signer.md gives it and 1 cause that
/// names the baseline's version, the publish that stored it and no fork. Once a `follow` has matched the baseline, each
/// request is held to what it is held to today. The device join is a row of `device_enrolment.rs`, `sign-host-certs` 1
/// of `sign_host_certs.rs`, and `sign-recovery-publish`'s replacement 1 of `sign_recovery_publish.rs`.
#[test]
fn every_sign_is_refused_on_an_unmatched_recovery_baseline_and_held_as_today_once_a_follow_matched_it()
 {
    let world = World::new();
    let (v2, _) = world.pair(&[]);
    let v3 = next(&world.v1, &v2, 3, &[]);
    let kinds: [GateKind; 2] = [
        (
            |matched| Origin::Recovery { matched },
            "the policy that this machine holds is its recovery publish at version 2, which no follow has matched to the chain yet",
        ),
        (
            |matched| Origin::Move { matched },
            "the policy that this machine holds is its move publish at version 2, which no follow has matched to the chain yet",
        ),
    ];
    let cases: [GateRow<'_>; 4] = [
        (
            "sign-publish of the next version",
            Subcommand::SignPublish,
            Request::pair(&v3, 3, &world.admin).bytes(),
            PAIR,
            None,
        ),
        (
            "sign-first-publish",
            Subcommand::SignFirstPublish,
            world.first_pair().bytes(),
            FIRST,
            Some(format!(
                "{FIRST}: this machine holds a policy, and a first publish has none before it"
            )),
        ),
        (
            "sign of a login certificate",
            Subcommand::Sign {
                message_stdin: false,
            },
            Login::of(&world.admin).bytes(),
            UNCONFIRMED,
            None,
        ),
        (
            "sign --message-stdin of the next policy",
            Subcommand::Sign {
                message_stdin: true,
            },
            stdin::stdin(POLICY, v3.as_bytes()),
            UNCONFIRMED,
            None,
        ),
    ];
    let mut rows = Rows::default();
    for (origin, cause) in kinds {
        for (name, subcommand, input, words, matched) in &cases {
            let line = |matched| {
                let context = Context::new(KeyRole::Admin, &world.admin.key(), NOW)
                    .with_policy(head(&v2, 2))
                    .with_baseline_origin(origin(matched));
                decode(subcommand.clone(), &context, input)
                    .err()
                    .map(|refusal| refusal.to_string())
            };
            let name = format!("{name}, on {:?}", origin(false));
            rows.is(&name, &line(false), &Some(format!("{words}: {cause}")));
            rows.is(&format!("{name}, once matched"), &line(true), matched);
        }
    }
    rows.end();
}

#[test]
fn a_first_publish_is_refused_unless_it_is_version_1_of_a_machine_with_no_policy_or_anchor_and_its_own_key_list()
 {
    let world = World::new();
    let admin = &world.admin;
    let v2 = next(&world.v1, &world.v1, 2, &[]);
    let with_previous = edited(
        &world.v1,
        r#","read_keys":["#,
        &format!(
            r#","previous":"{}","read_keys":["#,
            hash_text(b"another policy")
        ),
    );
    let list = key_list(&world.v1, 1, admin);
    let backup = format!(
        r#",{{"key":{},"kind":"sk","label":"backup-1"}}"#,
        quoted(ADMIN_3)
    );
    let extra_reader = format!(
        r#"testvectors-ed25519-other"}},{{"device":"laptop","key":{}}}]"#,
        quoted(&generated_key(71))
    );
    let with_list = |list: String| Request {
        key_list: part(KEY_LIST, &list),
        ..world.first_pair()
    };
    let cases: Vec<(&str, Context, Request, Want)> = vec![
        (
            "a stored head",
            world.context(),
            world.first_pair(),
            publish(PublishFault::BaselineHeld),
        ),
        (
            "a stored head that does not open, which the refusal does not read",
            Context::new(KeyRole::Admin, &admin.key(), NOW).with_policy(
                PolicyHead::new(1, &[0; 32], world.v1.as_bytes().to_vec())
                    .expect("a hash of 32 bytes"),
            ),
            world.first_pair(),
            publish(PublishFault::BaselineHeld),
        ),
        (
            "an anchor held",
            world.first_context().with_anchor(
                Anchor::new(TENANT, 1, &Sha256::digest(world.v1.as_bytes())).expect("an anchor"),
            ),
            world.first_pair(),
            Want::Cause(Refusal::Chain(ChainFault::AnchorHeld)),
        ),
        (
            "version 2",
            world.first_context(),
            Request::pair(&v2, 2, admin),
            publish(PublishFault::NotFirst { version: 2 }),
        ),
        (
            "version 1 with a previous",
            world.first_context(),
            Request::pair(&with_previous, 1, admin),
            Want::Says("version 1 follows no document"),
        ),
        (
            "a key list that leaves out an admin key",
            world.first_context(),
            with_list(edited(&list, &backup, "")),
            Want::Cause(Refusal::KeyListTie(TiedPolicy::Request)),
        ),
        (
            "a key list that adds a read key",
            world.first_context(),
            with_list(edited(
                &list,
                r#"testvectors-ed25519-other"}]"#,
                &extra_reader,
            )),
            Want::Cause(Refusal::KeyListTie(TiedPolicy::Request)),
        ),
        (
            "the read key",
            Context::new(KeyRole::Read, &admin.key(), NOW),
            world.first_pair(),
            Want::Cause(Refusal::NotSignedByKey {
                namespace: POLICY,
                role: KeyRole::Read,
            }),
        ),
        (
            "an admin key that the policy does not list",
            Context::new(KeyRole::Admin, &Admin::new(8).key(), NOW),
            world.first_pair(),
            Want::Cause(Refusal::OwnKeyNotAdmin(OwnKeyFault::First)),
        ),
        (
            "a policy that lists this device's key as a recovery key",
            world.first_context(),
            sealed_pair(
                &world.v1,
                1,
                admin,
                None,
                &[(
                    r#""kind":"software","label":"phone""#,
                    r#""kind":"recovery","label":"phone""#,
                )],
            ),
            publish(PublishFault::HelperKeyRecovery {
                label: Quoted::new("phone"),
            }),
        ),
    ];
    let mut rows = Rows::default();
    for (name, context, request, want) in cases {
        rows.refused_with(FIRST, name, run_first(&context, &request), want);
    }
    rows.end();
}

/// A tenant that is not the one of the test policies.
const OTHER_TENANT: &str = "fedcba98-7654-3210-fedc-ba9876543210";

#[test]
fn a_first_publish_is_refused_for_a_held_tenant_and_signs_for_another_tenants_credential() {
    let world = World::new();
    let held = |tenants: &[&str]| {
        world
            .first_context()
            .with_held_tenants(tenants)
            .expect("held tenants")
    };
    let cases: Vec<(&str, Context, Option<Want>)> = vec![
        (
            "the policy's tenant among others, listed twice",
            held(&[TENANT, OTHER_TENANT, TENANT]),
            Some(publish(PublishFault::HeldTenant {
                tenant: Quoted::new(ACCOUNT_NAME),
            })),
        ),
        ("another tenant only", held(&[OTHER_TENANT]), None),
    ];
    let mut rows = Rows::default();
    for (name, context, want) in cases {
        let got = run_first(&context, &world.first_pair());
        match want {
            Some(want) => rows.refused_with(FIRST, name, got, want),
            None => rows.holds(
                &format!("{name}: signs, and reads {:?}", got.as_ref().err()),
                got.is_ok(),
            ),
        }
    }
    rows.end();
}

#[test]
fn a_plain_sign_of_a_version_1_policy_is_refused_for_a_held_tenant_and_described_for_another() {
    let world = World::new();
    let message = stdin::stdin(POLICY, world.v1.as_bytes());
    let sign = |held: &[&str]| {
        let context = world
            .first_context()
            .with_held_tenants(held)
            .expect("held tenants");
        decode(
            Subcommand::Sign {
                message_stdin: true,
            },
            &context,
            &message,
        )
    };
    let held = Refusal::Publish(PublishFault::HeldTenant {
        tenant: Quoted::new(ACCOUNT_NAME),
    });
    let mut rows = Rows::default();
    rows.is("the policy's tenant", &sign(&[TENANT]).err(), &Some(held));
    rows.holds("another tenant", sign(&[OTHER_TENANT]).is_ok());
    rows.end();
}

#[test]
fn a_held_tenant_that_is_not_a_lower_case_uuid_refuses_the_whole_list() {
    let world = World::new();
    let bad = [
        ("in upper case", TENANT.to_uppercase()),
        ("1 byte short", TENANT[..TENANT.len() - 1].to_owned()),
    ];
    let mut rows = Rows::default();
    for (name, tenant) in &bad {
        let got = world
            .first_context()
            .with_held_tenants([OTHER_TENANT, tenant.as_str()])
            .err();
        rows.is(name, &got, &Some(Refusal::HeldTenantId));
    }
    rows.end();
}

#[test]
fn a_first_publish_names_the_seal_key_of_each_read_key_in_the_change_sentence() {
    let world = World::new();
    let admin = &world.admin;
    let sealed = |text: &str| {
        edited(
            text,
            r#"testvectors-ed25519-other"}]"#,
            &format!(
                r#"testvectors-ed25519-other","seal_key":"{}"}}]"#,
                fido_seal_key()
            ),
        )
    };
    let policy = sealed(&world.v1);
    let request = Request {
        key_list: part(KEY_LIST, &sealed(&key_list(&policy, 1, admin))),
        ..Request::pair(&policy, 1, admin)
    };
    let decoded = run_first(&world.first_context(), &request)
        .expect("a first publish whose read key has a seal key");
    let seal = format!(
        "SHA256:{}",
        base64(&Sha256::digest(unbase64(&fido_seal_key()))).trim_end_matches('=')
    );
    let says = format!(
        "the read keys of the devices phone ({}, seal key {seal}).",
        fingerprint(READ_KEY)
    );
    let change = decoded.description().change().unwrap_or_default();
    assert!(change.contains(&says), "the change reads {change}");
}

#[test]
fn a_first_publish_is_held_to_the_enrolled_tenant_only_when_the_device_has_one_and_shows_it_when_held()
 {
    let world = World::new();
    let request = world.first_pair();
    let enrolled = |tenant: &str| {
        world
            .first_context()
            .with_tenant(tenant)
            .expect("a tenant ID")
    };
    let mut rows = Rows::default();
    rows.refused_with(
        FIRST,
        "a policy of another tenant than the enrolled one",
        run_first(&enrolled("0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b75"), &request),
        Want::Cause(Refusal::Chain(ChainFault::EnrolledTenant)),
    );
    // signer.md's step 3 shows the policy's tenant with no condition, so a hold to the enrolled tenant keeps it open.
    // The fixture sign-first-publish-accept-pair pins it open on a device with no enrolled tenant.
    let tenant = format!("Your account's tenant is {ACCOUNT_NAME}.");
    let held = run_first(&enrolled(TENANT), &request).map(|decoded| {
        decoded
            .description()
            .change()
            .unwrap_or_default()
            .to_owned()
    });
    rows.holds(
        &format!("a policy of the enrolled tenant: opens {held:?}"),
        held.is_ok_and(|open| open.contains(&tenant)),
    );
    let unheld = run_first(&world.first_context(), &request);
    rows.holds(
        &format!("a device with no enrolled tenant: refused as {unheld:?}"),
        unheld.is_ok(),
    );
    rows.end();
}

#[test]
fn a_first_publish_holds_each_other_document_to_what_sign_publish_checks_of_its_kind_and_refuses_a_previous()
 {
    let world = World::new();
    let admin = &world.admin;
    let pair = world.first_pair();
    let (line, _) = host_cert(admin, admin, "s1");
    let hk = |host: &str| part(HOST_KEY, &host_key(host, TENANT));
    let first = first_bundle(Doc::of(admin));
    let cases: Vec<(&str, Request, Want)> = vec![
        (
            "a bundle that has a previous",
            pair.clone()
                .with([bundle_part(&first.clone().after(&first.text(), 2))]),
            publish(PublishFault::FirstBundlePrevious {
                server: Quoted::new("s1"),
            }),
        ),
        (
            "a bundle that is tied to another policy",
            pair.clone().with([bundle_part(&Doc::of(admin))]),
            bundle_tie(BundleTieFault::Field(TiedField::RoutineSyncHours)),
        ),
        (
            "a bundle with a host certificate that the record lacks",
            pair.clone().with([bundle_part(&first_bundle(
                Doc::of(admin).with("host_cert", quoted(&line)),
            ))]),
            publish(PublishFault::HostCertNotRecorded {
                server: Quoted::new("s1"),
            }),
        ),
        (
            "a host key of a server that the policy lacks",
            pair.clone().with([hk("s9")]),
            publish(PublishFault::HostKeyServer {
                server: Quoted::new("s9"),
            }),
        ),
        (
            "a bundle after a host key",
            pair.clone()
                .with([hk("s1"), bundle_part(&first_bundle(Doc::of(admin)))]),
            publish(PublishFault::BundleAfterHostKey),
        ),
        (
            "a login certificate with a principal that the owner lacks",
            pair.clone().login(&Login {
                principals: vec!["deploy@s1"],
                ..Login::of(admin)
            }),
            certificate(CertFault::LoginPrincipals),
        ),
    ];
    let mut rows = Rows::default();
    for (name, request, want) in cases {
        rows.refused_with(
            FIRST,
            name,
            run_first(&world.first_context(), &request),
            want,
        );
    }
    // A first publish has nothing before it, so the store is never asked: a stored base that would not open must not
    // refuse a document that follows none.
    let unreadable =
        BundleHead::new(1, &[0; 32], first.text().into_bytes()).expect("a hash of 32 bytes");
    let store = Arc::new(move |server: &str| -> Result<Option<BundleHead>, Refusal> {
        Ok((server == "s1").then(|| unreadable.clone()))
    });
    rows.holds(
        "a stored base for s1 that does not open, which a first publish never reads",
        run_first(
            &world.first_context().with_bundles(store),
            &pair.with([bundle_part(&first)]),
        )
        .is_ok(),
    );
    rows.end();
}
