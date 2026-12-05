//! `decode` of a `sign-host-certs` request, through the public entry point (signer.md, "`sign-host-certs`"). The pair,
//! the key list, the bundles and the host keys are the ones that `sign_publish.rs` builds, from the same kit, so that the
//! record of the 2 subcommands is compared on the same chunks. The builders are written apart from the code under test on
//! purpose.

#![allow(clippy::too_many_lines)]

mod common;
mod publish_kit;
mod stdin;

use common::{generated_key, hex, quoted, seal_key_of, strings};
use publish_kit::bundle::{Cert, Doc, bundle_part, own_key};
use publish_kit::{
    ADMIN_1, ADMIN_3, Admin, GRANTS, HOST_KEY, KEY_LIST, NOW, POLICY, Part, Request, Rows, TENANT,
    World, at_threshold_1, edited, head, host_key, key_list, mismatched, next, part, sealed,
    sealed_pair,
};
use sha2::{Digest, Sha256};
use stdin::string;
use tlmaccess_decode::follow::Origin;
use tlmaccess_decode::{
    BundleTieFault, CertFault, Context, Decoded, FollowOnFault, FramingFault, HostCertsFault,
    KeyRole, PublishFault, Quoted, Refusal, SealKey, Subcommand, TiedField, TiedPolicy, decode,
    follow_on,
};

const ANSWER: &str = "refusing to sign these host certificates";
const NONCE: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
/// The longest that a helper signs a host certificate for, in seconds.
const THREE_YEARS: i64 = 94_608_000;

fn line(version: &str, expiry: &str, n: &str, k: &str) -> Vec<u8> {
    format!("tlmaccess-host-certs {version} {NONCE} {expiry} {n} {k}").into_bytes()
}

/// A `sign-host-certs` request: the line, the pairs of the publish that follows, its bundles with no `host_cert`, and the
/// bytes to sign of each certificate.
#[derive(Clone)]
struct HostCerts {
    line: Vec<u8>,
    /// The policy pair and the documents after it, which are the host-key pairs of a request that is framed.
    publish: Request,
    bundles: Vec<String>,
    certificates: Vec<Vec<u8>>,
}

fn push_part(out: &mut Vec<u8>, part: &Part) {
    string(out, &part.preimage);
    string(out, part.message.as_bytes());
}

impl HostCerts {
    /// The request that `tilism` sends for a publish with the bundles of `s1` and `s2` that registers the host key of
    /// `s1` and reissues the certificates of `s1` and `s2`, good for a minute.
    fn of(world: &World) -> Self {
        let (_, pair) = world.pair(&[]);
        Self {
            line: line("3", &(NOW + 60).to_string(), "2", "1"),
            publish: pair.with([part(HOST_KEY, &host_key("s1", TENANT))]),
            bundles: vec![Doc::of(&world.admin).text(), Doc::s2(&world.admin).text()],
            certificates: ["s1", "s2"]
                .map(|name| Cert::host(name, &world.admin).bytes())
                .to_vec(),
        }
    }

    fn with_line(mut self, line: Vec<u8>) -> Self {
        self.line = line;
        self
    }

    /// The same request with `bundles`, and a line that counts them.
    fn with_bundles(mut self, bundles: &[Doc]) -> Self {
        let count = bundles.len().to_string();
        self.line = line("3", &(NOW + 60).to_string(), &count, "1");
        self.bundles = bundles.iter().map(Doc::text).collect();
        self
    }

    fn with_certificates(mut self, certificates: Vec<Vec<u8>>) -> Self {
        self.certificates = certificates;
        self
    }

    fn bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        string(&mut out, &self.line);
        for part in [&self.publish.policy, &self.publish.key_list] {
            push_part(&mut out, part);
        }
        for bundle in &self.bundles {
            string(&mut out, bundle.as_bytes());
        }
        for part in &self.publish.documents {
            push_part(&mut out, part);
        }
        for certificate in &self.certificates {
            string(&mut out, certificate);
        }
        out
    }
}

fn run(context: &Context, request: &HostCerts) -> Result<Decoded, Refusal> {
    run_bytes(context, &request.bytes())
}

fn run_bytes(context: &Context, stdin: &[u8]) -> Result<Decoded, Refusal> {
    decode(Subcommand::SignHostCerts, context, stdin)
}

/// A refusal of `sign-host-certs` that is no fault of the framing, with the words that start it.
fn refused(cause: Refusal) -> Refusal {
    Refusal::Batch {
        answer: ANSWER,
        cause: Box::new(cause),
    }
}

fn framing(fault: FramingFault) -> Refusal {
    Refusal::Framing {
        batch: "sign-host-certs",
        fault,
    }
}

fn sha256(bytes: &[u8]) -> Vec<u8> {
    Sha256::digest(bytes).to_vec()
}

/// The digest line as signer.md defines it, from the bytes to sign of each certificate.
fn digest_line(certificates: &[Vec<u8>]) -> String {
    let mut hashes: Vec<Vec<u8>> = certificates.iter().map(|bytes| sha256(bytes)).collect();
    hashes.sort();
    format!("digest {}", hex(&sha256(&hashes.concat())))
}

/// The record of an approved publish as signer.md defines it, from the chunks that the request framed: the pair, each
/// bundle with no preimage, and the host-key pairs, each with its length.
fn approved_digest(request: &HostCerts) -> Vec<u8> {
    let mut framed = Vec::new();
    for part in [&request.publish.policy, &request.publish.key_list] {
        push_part(&mut framed, part);
    }
    for bundle in &request.bundles {
        string(&mut framed, bundle.as_bytes());
    }
    for part in &request.publish.documents {
        push_part(&mut framed, part);
    }
    sha256(&framed)
}

fn detail<'a>(decoded: &'a Decoded, label: &str) -> Vec<&'a str> {
    decoded
        .description()
        .details()
        .iter()
        .filter(|detail| detail.label() == label)
        .map(tlmaccess_decode::Detail::value)
        .collect()
}

#[test]
fn a_request_is_described_once_and_signs_the_certificates_in_the_order_of_the_chunks() {
    let world = World::new();
    let request = HostCerts::of(&world);
    let decoded = run(&world.context(), &request).expect("a request that decodes");
    let mut rows = Rows::default();

    let signed: Vec<_> = decoded
        .to_sign()
        .iter()
        .map(|to_sign| (to_sign.namespace(), to_sign.bytes().to_vec()))
        .collect();
    let chunks: Vec<_> = request
        .certificates
        .iter()
        .map(|bytes| (None, bytes.clone()))
        .collect();
    rows.is("what is signed, in order", &signed, &chunks);

    let record = decoded.host_certs().expect("a host certificates answer");
    rows.is("the nonce", &hex(record.nonce()), &NONCE.to_owned());
    rows.is("the expiry", &record.expiry(), &(NOW + 60));
    let hashes: Vec<_> = record
        .certificates()
        .iter()
        .map(|hash| hash.to_vec())
        .collect();
    let want: Vec<_> = request
        .certificates
        .iter()
        .map(|bytes| sha256(bytes))
        .collect();
    rows.is("the certificate record", &hashes, &want);
    rows.is(
        "the digest line",
        &record.digest_line().to_owned(),
        &digest_line(&request.certificates),
    );
    rows.is(
        "the approved publish, which holds the bundles",
        &decoded.publish_digest().map(|digest| digest.to_vec()),
        &Some(approved_digest(&request)),
    );
    rows.is(
        "no policy is stored",
        &decoded.policy_head().is_none(),
        &true,
    );
    rows.is(
        "no bundle is stored, because nothing of the publish is signed here",
        &decoded.bundle_heads().is_empty(),
        &true,
    );

    let applies = detail(&decoded, "what this applies").concat();
    rows.is(
        "what it applies names the grants of every bundle",
        &applies.contains("It signs the grants of 2 servers: s1, s2."),
        &true,
    );
    rows.is(
        "what it applies names the version that the stored policy is at, and not the policy's",
        &applies.contains("of the policy, which follows the stored version 1 and is then signed"),
        &true,
    );
    rows.is(
        "a row of a bundle names its server",
        &detail(&decoded, "s2 grants server"),
        &vec!["s2"],
    );
    // After the publish's headlines, 1 headline for each certificate in the order of the chunks, with every name of it.
    let headlines = decoded.description().headlines();
    let first = headlines.len().saturating_sub(2);
    for (at, names) in [
        (
            first,
            " as s1, s1-alias, 192.0.2.10 and 2001:db8::10, until ",
        ),
        (first + 1, " as s2 and 192.0.2.11, until "),
    ] {
        rows.is(
            &format!("headline {at} vouches for its certificate's key under every name"),
            &headlines
                .get(at)
                .is_some_and(|line| line.starts_with("Vouch for the key ") && line.contains(names)),
            &true,
        );
    }
    for (server, names) in [
        ("s1", vec!["s1", "s1-alias", "192.0.2.10", "2001:db8::10"]),
        ("s2", vec!["s2", "192.0.2.11"]),
    ] {
        rows.is(
            &format!("the names that the certificate of {server} carries"),
            &detail(&decoded, &format!("{server} certificate principal")),
            &names,
        );
    }
    rows.is(
        "the host key that the publish registers",
        &detail(&decoded, "host key of s1 signed at").len(),
        &1,
    );
    rows.end();
}

/// The follow-on that `tilism` sends after [`HostCerts::of`]: its pair, the bundles of `s1` and `s2` each with the
/// certificate that `admin` signed for it, and the host-key pair of `s1`.
fn sent_follow_on(world: &World, request: &HostCerts) -> Request {
    let admin = &world.admin;
    let certified = |doc: Doc, name: &str| {
        doc.with("host_cert", quoted(&Cert::host(name, admin).line(admin).0))
    };
    Request {
        documents: vec![
            bundle_part(&certified(Doc::of(admin), "s1")),
            bundle_part(&certified(Doc::s2(admin), "s2")),
            part(HOST_KEY, &host_key("s1", TENANT)),
        ],
        ..request.publish.clone()
    }
}

/// `sign-publish` of `follow` in a context that holds the certificate record of `certs`.
fn decode_follow_on(world: &World, certs: &Decoded, follow: &Request) -> Decoded {
    let record = certs.host_certs().expect("a host certificates answer");
    let context = world
        .context()
        .with_certificate_record(record.certificates())
        .expect("32-byte hashes");
    decode(Subcommand::SignPublish, &context, &follow.bytes())
        .expect("the follow-on that adds the certificates")
}

/// The DER ECDSA-Sig-Value that the helper answers for `field`, a certificate's signature field of the format and a
/// blob of 2 mpints, each of which is positive and so the content of a DER INTEGER as it stands.
fn der_of(field: &[u8]) -> Vec<u8> {
    let take = |rest: &mut &[u8]| {
        let (length, tail) = rest.split_first_chunk::<4>().expect("a length");
        let (value, tail) = tail.split_at(u32::from_be_bytes(*length) as usize);
        *rest = tail;
        value.to_vec()
    };
    let mut rest = field;
    take(&mut rest);
    let blob = take(&mut rest);
    let mut rest = blob.as_slice();
    let mut integers = Vec::new();
    for _ in 0..2 {
        let value = take(&mut rest);
        integers.extend([0x02, u8::try_from(value.len()).expect("a short integer")]);
        integers.extend(value);
    }
    let mut der = vec![
        0x30,
        u8::try_from(integers.len()).expect("a short sequence"),
    ];
    der.extend(integers);
    der
}

/// The helper's signature of each certificate of `request`, as it answers them.
fn signatures(world: &World, request: &HostCerts) -> Vec<Vec<u8>> {
    request
        .certificates
        .iter()
        .map(|to_sign| der_of(&world.admin.sign_field(to_sign)))
        .collect()
}

/// The approval opens with what `sign-publish`'s says of the same pair, bundles and host keys, and then names each
/// certificate, so the owner reads the publish that follows in the words of its own approval (signer.md, "`sign-host-certs`").
#[test]
fn the_approval_opens_with_the_headlines_that_sign_publish_gives_the_same_documents() {
    let world = World::new();
    let request = HostCerts::of(&world);
    let certs = run(&world.context(), &request).expect("a request that decodes");
    let same = Request {
        documents: vec![
            bundle_part(&Doc::of(&world.admin)),
            bundle_part(&Doc::s2(&world.admin)),
            part(HOST_KEY, &host_key("s1", TENANT)),
        ],
        ..request.publish.clone()
    };
    let publish = decode(Subcommand::SignPublish, &world.context(), &same.bytes())
        .expect("the same documents as a publish");
    let (published, approved) = (
        publish.description().headlines(),
        certs.description().headlines(),
    );
    assert_eq!(
        approved.get(..published.len()),
        Some(&published[..]),
        "the approval opens as the publish does"
    );
    assert_eq!(
        approved.len(),
        published.len() + 2,
        "1 headline for each certificate follows"
    );
}

#[test]
fn the_record_is_the_digest_that_sign_publish_computes_for_the_follow_on_that_adds_the_certificates()
 {
    let world = World::new();
    let request = HostCerts::of(&world);
    let certs = run(&world.context(), &request).expect("a request that decodes");
    let publish = decode_follow_on(&world, &certs, &sent_follow_on(&world, &request));
    assert!(certs.publish_digest().is_some());
    assert_eq!(certs.publish_digest(), publish.publish_digest());
}

#[test]
fn the_follow_on_signs_the_request_with_each_certificate_that_the_helper_signed_added_to_its_bundle()
 {
    let world = World::new();
    let request = HostCerts::of(&world);
    let built = follow_on(
        &request.bytes(),
        &approved_digest(&request),
        &signatures(&world, &request),
    )
    .expect("the follow-on of a request that decodes");
    let follow = sent_follow_on(&world, &request);
    let sent: Vec<_> = [&follow.policy, &follow.key_list]
        .into_iter()
        .chain(&follow.documents)
        .map(|part| part.preimage.clone())
        .collect();
    assert_eq!(
        built.preimages(),
        sent,
        "the preimages of the follow-on that Tilism Access sends"
    );
    assert_eq!(
        built.digest().to_vec(),
        sha256(&follow.bytes()),
        "the SHA-256 of the stdin of the follow-on that Tilism Access sends"
    );
    let certs = run(&world.context(), &request).expect("a request that decodes");
    let signed: Vec<_> = decode_follow_on(&world, &certs, &follow)
        .to_sign()
        .iter()
        .map(|to_sign| to_sign.bytes().to_vec())
        .collect();
    assert_eq!(
        built.preimages(),
        signed,
        "what sign-publish signs of that follow-on"
    );
}

#[test]
fn a_follow_on_that_the_request_and_the_signatures_cannot_build_is_refused() {
    let world = World::new();
    let admin = &world.admin;
    let ok = HostCerts::of(&world);
    let signed = |request: HostCerts| {
        let signatures = signatures(&world, &request);
        (request.bytes(), approved_digest(&request), signatures)
    };
    let certified = |names: &[&str]| {
        let certificates = names.iter().map(|name| Cert::host(name, admin).bytes());
        signed(ok.clone().with_certificates(certificates.collect()))
    };
    let bundles = |first: String| {
        signed(HostCerts {
            bundles: vec![first, Doc::s2(admin).text()],
            ..ok.clone()
        })
    };
    let (ok_bytes, ok_approved, ok_signatures) = signed(ok.clone());
    let holding = Doc::of(admin).with("host_cert", quoted(&Cert::host("s1", admin).line(admin).0));
    let rows = [
        (
            "a request that does not frame",
            (vec![0, 0, 0, 9], vec![0; 32], Vec::new()),
            FollowOnFault::Framing,
        ),
        (
            "a request that is not the approved one",
            (ok_bytes.clone(), vec![0; 32], ok_signatures.clone()),
            FollowOnFault::Unapproved,
        ),
        (
            "a signature short",
            (
                ok_bytes.clone(),
                ok_approved.clone(),
                ok_signatures[..1].to_vec(),
            ),
            FollowOnFault::Count {
                certificates: 2,
                signatures: 1,
            },
        ),
        (
            "a signature too many",
            (
                ok_bytes,
                ok_approved,
                [&ok_signatures[..], &ok_signatures[..1]].concat(),
            ),
            FollowOnFault::Count {
                certificates: 2,
                signatures: 3,
            },
        ),
        (
            "a certificate that is not laid out as OpenSSH has it",
            signed(
                ok.clone()
                    .with_certificates(vec![b"no certificate".to_vec()]),
            ),
            FollowOnFault::Certificate { index: 0 },
        ),
        (
            "a certificate of no bundle's server",
            certified(&["s1", "s3"]),
            FollowOnFault::Server { index: 1 },
        ),
        (
            "a bundle that is no grants document",
            bundles("{}".to_owned()),
            FollowOnFault::Bundle { index: 0 },
        ),
        (
            "a bundle that holds a host_cert",
            bundles(holding.text()),
            FollowOnFault::Bundle { index: 0 },
        ),
        (
            "a bundle that its host_cert makes no grants document",
            bundles(Doc::of(admin).with("host_cert_keep", "true").text()),
            FollowOnFault::Bundle { index: 0 },
        ),
    ];
    for (name, (stdin, approved, signatures), want) in rows {
        assert_eq!(
            follow_on(&stdin, &approved, &signatures),
            Err(want),
            "{name}"
        );
    }
}

#[test]
fn a_request_that_breaks_the_framing_is_answered_bad_framing_before_any_document_is_read() {
    let world = World::new();
    let ok = HostCerts::of(&world);
    let expiry = (NOW + 60).to_string();
    let with_line = |line: Vec<u8>| ok.clone().with_line(line).bytes();
    let spelled = |text: String| with_line(text.into_bytes());
    let hosts = |names: &[&str]| {
        let documents = names
            .iter()
            .map(|name| part(HOST_KEY, &host_key(name, TENANT)));
        world.pair(&[]).1.with(documents)
    };
    let mut cut = ok.bytes();
    cut.pop();
    let no_certificate = ok.clone().with_certificates(Vec::new());
    let grants_pair = HostCerts {
        line: line("3", &expiry, "0", "1"),
        publish: world.pair(&[]).1.with([part(GRANTS, "{}")]),
        bundles: Vec::new(),
        ..ok.clone()
    };
    let three_bundles = HostCerts {
        line: line("3", &expiry, "3", "1"),
        bundles: vec!["{}".to_owned(); 3],
        ..ok.clone()
    };
    let three_hosts = HostCerts {
        line: line("3", &expiry, "2", "3"),
        publish: hosts(&["s1", "s2", "s1"]),
        ..ok.clone()
    };
    let with_publish = |publish: Request| HostCerts {
        publish,
        ..ok.clone()
    };
    let bad_policy = with_publish(Request {
        policy: mismatched(POLICY, &ok.publish.policy.message),
        ..ok.publish.clone()
    });
    let bad_key_list = with_publish(Request {
        key_list: mismatched(KEY_LIST, &ok.publish.key_list.message),
        ..ok.publish.clone()
    });
    let bad_host_key = with_publish(Request {
        documents: vec![mismatched(HOST_KEY, &host_key("s1", TENANT))],
        ..ok.publish.clone()
    });
    let name = "tlmaccess-host-certs";
    let rows_to_check = [
        ("empty stdin", Vec::new(), FramingFault::CutShort),
        ("a chunk cut short", cut, FramingFault::CutShort),
        (
            "another name",
            spelled(format!("{name}s 3 {NONCE} {expiry} 2 1")),
            FramingFault::RequestLine,
        ),
        (
            "a double space",
            spelled(format!("{name}  3 {NONCE} {expiry} 2 1")),
            FramingFault::RequestLine,
        ),
        (
            "a newline at the end",
            spelled(format!("{name} 3 {NONCE} {expiry} 2 1\n")),
            FramingFault::RequestLine,
        ),
        (
            "a version that is no decimal",
            with_line(line("x", &expiry, "2", "1")),
            FramingFault::RequestLine,
        ),
        (
            "a version with a leading zero",
            with_line(line("03", &expiry, "2", "1")),
            FramingFault::RequestLine,
        ),
        (
            "a token missing, as in the line of version 2 with a version of 3",
            spelled(format!("{name} 3 {NONCE} {expiry} 1")),
            FramingFault::RequestLine,
        ),
        (
            "a token more",
            spelled(format!("{name} 3 {NONCE} {expiry} 2 1 1")),
            FramingFault::RequestLine,
        ),
        (
            "a nonce in upper case",
            spelled(format!("{name} 3 {} {expiry} 2 1", NONCE.to_uppercase())),
            FramingFault::RequestLine,
        ),
        (
            "a nonce of 31 bytes",
            spelled(format!("{name} 3 {} {expiry} 2 1", &NONCE[2..])),
            FramingFault::RequestLine,
        ),
        (
            "an expiry with a sign",
            with_line(line("3", &format!("+{expiry}"), "2", "1")),
            FramingFault::RequestLine,
        ),
        (
            "an expiry with a leading zero",
            with_line(line("3", &format!("0{expiry}"), "2", "1")),
            FramingFault::RequestLine,
        ),
        (
            "an expiry past 63 bits",
            with_line(line("3", "9223372036854775808", "2", "1")),
            FramingFault::RequestLine,
        ),
        (
            "a bundle count with a leading zero",
            with_line(line("3", &expiry, "02", "1")),
            FramingFault::RequestLine,
        ),
        (
            "a host-key count with a leading zero",
            with_line(line("3", &expiry, "2", "01")),
            FramingFault::RequestLine,
        ),
        (
            "a count past 64 bits",
            with_line(line("3", &expiry, "2", "99999999999999999999")),
            FramingFault::RequestLine,
        ),
        (
            "fewer chunks than the counts say",
            with_line(line("3", &expiry, "9", "1")),
            FramingFault::TooFewChunks,
        ),
        (
            "no certificate",
            no_certificate.bytes(),
            FramingFault::NoCertificate,
        ),
        (
            "a bundle pair where a host key belongs",
            grants_pair.bytes(),
            FramingFault::Kind,
        ),
        (
            "a bundle count above the policy's servers",
            three_bundles.bytes(),
            FramingFault::BundleCount,
        ),
        (
            "a host-key count above the policy's servers",
            three_hosts.bytes(),
            FramingFault::HostKeyCount,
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
            "a host key whose preimage commits to another message",
            bad_host_key.bytes(),
            FramingFault::Preimage,
        ),
    ];
    let mut rows = Rows::default();
    for (name, stdin, fault) in rows_to_check {
        let got = run_bytes(&world.context(), &stdin).err();
        rows.is(name, &got, &Some(framing(fault)));
    }
    rows.end();
}

#[test]
fn a_request_of_another_version_is_unknown_command_whatever_follows_the_line() {
    let world = World::new();
    let mut rows = Rows::default();
    for (name, version) in [
        ("version 2", "2"),
        ("a version past 64 bits", "99999999999999999999"),
    ] {
        let mut stdin = Vec::new();
        string(&mut stdin, &line(version, "1", "0", "0"));
        // A chunk that is cut short, which a request of version 3 would answer as framing.
        stdin.extend_from_slice(&[0, 0, 0, 9, 1]);
        let got = run_bytes(&world.context(), &stdin).err();
        rows.is(name, &got, &Some(Refusal::UnknownCommand));
    }
    rows.is(
        "the words of the answer",
        &Refusal::UnknownCommand.to_string(),
        &"unknown command".to_owned(),
    );
    rows.end();
}

#[test]
fn a_request_is_refused_unless_it_expires_within_the_next_2_minutes_by_the_clock_of_the_call() {
    let world = World::new();
    let mut rows = Rows::default();
    for (name, expiry, want) in [
        ("expiring now", NOW, Some(HostCertsFault::Expired)),
        (
            "expired a second ago",
            NOW - 1,
            Some(HostCertsFault::Expired),
        ),
        (
            "good for 121 seconds",
            NOW + 121,
            Some(HostCertsFault::TooFar),
        ),
        ("good for 1 second", NOW + 1, None),
        ("good for 120 seconds", NOW + 120, None),
    ] {
        let request = HostCerts::of(&world).with_line(line("3", &expiry.to_string(), "2", "1"));
        let got = run(&world.context(), &request);
        match want {
            Some(fault) => rows.is(name, &got.err(), &Some(refused(Refusal::HostCerts(fault)))),
            None => rows.is(name, &got.is_ok(), &true),
        }
    }
    rows.end();
}

#[test]
fn the_pair_and_the_host_keys_are_held_to_what_sign_publish_checks_of_them() {
    let world = World::new();
    let ok = HostCerts::of(&world);
    let third = next(&world.v1, &world.v1, 3, &[]);
    let skipped = HostCerts {
        publish: Request::pair(&third, 3, &world.admin)
            .with([part(HOST_KEY, &host_key("s1", TENANT))]),
        ..ok.clone()
    };
    let unknown_server = HostCerts {
        line: line("3", &(NOW + 60).to_string(), "2", "2"),
        publish: ok
            .publish
            .clone()
            .with([part(HOST_KEY, &host_key("s9", TENANT))]),
        ..ok.clone()
    };
    let read = Context::new(KeyRole::Read, &world.admin.key(), NOW).with_policy(head(&world.v1, 1));
    let none = Context::new(KeyRole::Admin, &world.admin.key(), NOW);
    // The helper answers seal-pub with S, its baseline gives this device B, and the policy gives it X.
    let [answer, kept, other] = [20, 21, 22].map(|seed| seal_key_of(&Admin::new(seed).line));
    let lone = at_threshold_1(&world.v1);
    let sealed_baseline = sealed(&lone, Some(&kept));
    let answering = Context::new(KeyRole::Admin, &world.admin.key(), NOW)
        .with_policy(head(&sealed_baseline, 1))
        .with_seal_pub(SealKey::parse(&answer).expect("a seal key"));
    let swapped_seal = HostCerts {
        publish: sealed_pair(
            &next(&lone, &sealed_baseline, 2, &[]),
            2,
            &world.admin,
            Some(&other),
            &[],
        )
        .with([part(HOST_KEY, &host_key("s1", TENANT))]),
        ..ok.clone()
    };
    let cases = [
        (
            "a policy that gives this device a seal key that is neither the baseline's nor the answer",
            answering,
            swapped_seal,
            Refusal::Publish(PublishFault::SealKeyNotKept { baseline: 1 }),
        ),
        (
            "a policy that skips a version",
            world.context(),
            skipped,
            Refusal::Publish(PublishFault::NotNext { baseline: 1 }),
        ),
        (
            "a host key for a server that the policy lacks",
            world.context(),
            unknown_server,
            Refusal::Publish(PublishFault::HostKeyServer {
                server: Quoted::new("s9"),
            }),
        ),
        (
            "the read key",
            read,
            ok.clone(),
            Refusal::NotSignedByKey {
                namespace: "tlmaccess-policy",
                role: KeyRole::Read,
            },
        ),
        (
            "no baseline",
            none,
            ok.clone(),
            Refusal::Publish(PublishFault::NoBaseline),
        ),
        (
            // The gate of `decode` reads only the origin, so the kit's version 1 stands in for a recovery publish.
            "an unmatched recovery baseline",
            world
                .context()
                .with_baseline_origin(Origin::Recovery { matched: false }),
            ok.clone(),
            Refusal::Publish(PublishFault::UnconfirmedRecovery { baseline: 1 }),
        ),
        (
            "an unmatched move baseline",
            world
                .context()
                .with_baseline_origin(Origin::Move { matched: false }),
            ok.clone(),
            Refusal::Publish(PublishFault::UnconfirmedMove { baseline: 1 }),
        ),
    ];
    let mut rows = Rows::default();
    for (name, context, request, cause) in cases {
        rows.is(name, &run(&context, &request).err(), &Some(refused(cause)));
    }
    let matched = world
        .context()
        .with_baseline_origin(Origin::Recovery { matched: true });
    rows.is(
        "a recovery baseline that a follow matched",
        &run(&matched, &ok).err(),
        &None,
    );
    rows.end();
}

#[test]
fn the_bundles_are_held_to_what_sign_publish_checks_of_them_and_each_certificate_to_a_bundle_and_the_names_of_its_server()
 {
    let world = World::new();
    let admin = &world.admin;
    let ok = HostCerts::of(&world);
    let (s1, s2) = (Doc::of(admin), Doc::s2(admin));
    let certified = |name: &str| quoted(&Cert::host(name, admin).line(admin).0);
    let bundles = |docs: Vec<Doc>| ok.clone().with_bundles(&docs);
    let principals = |change: fn(&mut Vec<String>)| {
        ok.clone().with_certificates(vec![
            Cert::host("s1", admin)
                .with(|c| change(&mut c.principals))
                .bytes(),
            Cert::host("s2", admin).bytes(),
        ])
    };
    let held = |fault| refused(Refusal::HostCerts(fault));
    let cases = [
        (
            "a bundle that is tied to another policy",
            bundles(vec![
                s1.clone().with("routine_sync_hours", "24"),
                s2.clone(),
            ]),
            refused(Refusal::BundleTie(
                TiedPolicy::Request,
                BundleTieFault::Field(TiedField::RoutineSyncHours),
            )),
        ),
        (
            "2 bundles for 1 server",
            bundles(vec![s1.clone(), s1.clone()]),
            refused(Refusal::Publish(PublishFault::DuplicateBundle {
                server: Quoted::new("s1"),
            })),
        ),
        (
            "a bundle that holds a host certificate",
            bundles(vec![
                s1.clone().with("host_cert", certified("s1")),
                s2.clone(),
            ]),
            held(HostCertsFault::BundleHoldsCertificate {
                server: Quoted::new("s1"),
            }),
        ),
        (
            "the bundle of a certified server that keeps the host's certificate",
            bundles(vec![s1.clone().with("host_cert_keep", "true"), s2.clone()]),
            held(HostCertsFault::KeepWithCertificate {
                server: Quoted::new("s1"),
            }),
        ),
        (
            "a certificate for a server that no bundle is for",
            bundles(vec![s1.clone()]),
            held(HostCertsFault::CertificateServer {
                key_id: Quoted::new("s2"),
            }),
        ),
        (
            "principals in another order",
            principals(|names| names.swap(1, 2)),
            held(HostCertsFault::CertificatePrincipals {
                key_id: Quoted::new("s1"),
            }),
        ),
        (
            "a principal left out",
            principals(|names| {
                names.pop();
            }),
            held(HostCertsFault::CertificatePrincipals {
                key_id: Quoted::new("s1"),
            }),
        ),
    ];
    let mut rows = Rows::default();
    for (name, request, want) in cases {
        rows.is(name, &run(&world.context(), &request).err(), &Some(want));
    }
    let keeps = bundles(vec![s1.clone(), s2.with("host_cert_keep", "true")])
        .with_certificates(vec![Cert::host("s1", admin).bytes()]);
    rows.is(
        "a bundle that keeps the host's certificate of a server that gets none",
        &run(&world.context(), &keeps).is_ok(),
        &true,
    );

    // A name that the policy repeats is repeated in the principals of its server's certificate.
    let twice = (
        r#""names":["s1-alias"]"#,
        r#""names":["s1-alias","s1-alias"]"#,
    );
    let repeated = HostCerts {
        publish: world
            .pair(&[twice])
            .1
            .with([part(HOST_KEY, &host_key("s1", TENANT))]),
        ..ok.clone()
    };
    let certificates = |s1: Cert| {
        repeated
            .clone()
            .with_certificates(vec![s1.bytes(), Cert::host("s2", admin).bytes()])
    };
    rows.is(
        "the principals of a server whose policy repeats a name, with the name repeated",
        &run(
            &world.context(),
            &certificates(
                Cert::host("s1", admin).with(|c| c.principals.insert(2, "s1-alias".to_owned())),
            ),
        )
        .is_ok(),
        &true,
    );
    rows.is(
        "the principals of a server whose policy repeats a name, with the name once",
        &run(&world.context(), &certificates(Cert::host("s1", admin))).err(),
        &Some(held(HostCertsFault::CertificatePrincipals {
            key_id: Quoted::new("s1"),
        })),
    );
    rows.end();
}

#[test]
fn a_certificate_is_signed_only_when_it_is_a_host_certificate_of_the_profile_for_this_key() {
    let world = World::new();
    let admin = &world.admin;
    let ok = HostCerts::of(&world);
    let host = || Cert::host("s1", admin);
    let rows_to_check = [
        (
            "a user certificate",
            host().with(|c| c.kind = 1),
            CertFault::NotHost,
        ),
        (
            "another signer",
            host().with(|c| c.signer_wire = Admin::new(8).wire),
            CertFault::ForeignSigner,
        ),
        (
            "the key of the call",
            host().with(|c| c.certified = own_key(admin)),
            CertFault::HostOwnKey,
        ),
        (
            "a key ID that is no name",
            host().with(|c| c.key_id = "web".to_owned()),
            CertFault::HostKeyIdNotAName,
        ),
        (
            "a wildcard",
            host().with(|c| c.principals.push("s*".to_owned())),
            CertFault::HostWildcard,
        ),
        (
            "a critical option",
            host().with(|c| {
                string(&mut c.critical_options, b"force-command");
                string(&mut c.critical_options, &[0, 0, 0, 2, b'l', b's']);
            }),
            CertFault::HostOptions,
        ),
        (
            "an extension",
            host().with(|c| {
                string(&mut c.extensions, b"permit-pty");
                string(&mut c.extensions, b"");
            }),
            CertFault::HostOptions,
        ),
        (
            "1 second more than 3 years",
            host().with(|c| c.valid_before = c.valid_after + THREE_YEARS + 1),
            CertFault::HostTooLong,
        ),
        (
            "begun 301 seconds ago",
            host().with(|c| c.valid_after = NOW - 301),
            CertFault::NotAboutNow,
        ),
        (
            "beginning in 121 seconds",
            host().with(|c| c.valid_after = NOW + 121),
            CertFault::NotAboutNow,
        ),
    ];
    let mut rows = Rows::default();
    for (name, cert, fault) in rows_to_check {
        let request = ok.clone().with_certificates(vec![cert.bytes()]);
        let got = run(&world.context(), &request).err();
        rows.is(name, &got, &Some(refused(Refusal::Certificate(fault))));
    }
    let not_a_certificate = ok.clone().with_certificates(vec![vec![1]]);
    rows.is(
        "bytes that are no certificate",
        &run(&world.context(), &not_a_certificate).err(),
        &Some(refused(Refusal::Certificate(CertFault::Truncated))),
    );
    let sshsig = ok.clone().with_certificates(vec![b"SSHSIG".to_vec()]);
    rows.is(
        "a chunk that starts as an SSHSIG preimage",
        &run(&world.context(), &sshsig).err(),
        &Some(refused(Refusal::PlainSshsig)),
    );
    let twins = [
        host(),
        host().with(|c| c.principals.push("again".to_owned())),
    ]
    .map(|cert| cert.bytes());
    rows.is(
        "2 certificates with the same key ID",
        &run(
            &world.context(),
            &ok.clone().with_certificates(twins.to_vec()),
        )
        .err(),
        &Some(refused(Refusal::HostCerts(
            HostCertsFault::DuplicateKeyId {
                key_id: Quoted::new("s1"),
            },
        ))),
    );
    let one_bad = vec![
        Cert::host("s2", admin).bytes(),
        host().with(|c| c.kind = 1).bytes(),
    ];
    rows.is(
        "1 bad certificate refuses all of them",
        &run(&world.context(), &ok.clone().with_certificates(one_bad)).err(),
        &Some(refused(Refusal::Certificate(CertFault::NotHost))),
    );
    rows.end();
}

#[test]
fn a_certificate_is_signed_at_the_edges_of_the_profile() {
    let world = World::new();
    let ok = HostCerts::of(&world);
    let host = || Cert::host("s1", &world.admin);
    let edges = [
        (
            "begun 300 seconds ago",
            host().with(|c| c.valid_after = NOW - 300),
        ),
        (
            "beginning in 120 seconds",
            host().with(|c| c.valid_after = NOW + 120),
        ),
        (
            "valid for 3 years",
            host().with(|c| c.valid_before = c.valid_after + THREE_YEARS),
        ),
    ];
    let mut rows = Rows::default();
    for (name, cert) in edges {
        let request = ok.clone().with_certificates(vec![cert.bytes()]);
        rows.is(name, &run(&world.context(), &request).is_ok(), &true);
    }
    rows.end();
}

#[test]
fn a_request_with_more_certificates_than_the_approval_shows_is_refused_before_any_is_read() {
    let world = World::new();
    let request = HostCerts::of(&world).with_certificates(vec![vec![0]; 4097]);
    assert_eq!(
        run(&world.context(), &request).err(),
        Some(refused(Refusal::HostCerts(
            HostCertsFault::TooManyCertificates {
                count: 4097,
                limit: 4096,
            }
        )))
    );
}

#[test]
fn the_agent_keys_that_the_pair_adds_are_named_as_sign_publish_names_them() {
    let world = World::new();
    let key = format!("{} k12", generated_key(43));
    let anchor = r#""agent-m":{"#;
    let added = format!(r#""agent-a":{{"key":{}}},{anchor}"#, quoted(&key));
    let (_, pair) = world.pair(&[(anchor, &added)]);
    let request = HostCerts {
        publish: pair.with([part(HOST_KEY, &host_key("s1", TENANT))]),
        ..HostCerts::of(&world)
    };
    let decoded = run(&world.context(), &request).expect("a request that decodes");
    let named: Vec<_> = decoded
        .agent_keys()
        .iter()
        .map(|agent| (agent.name(), agent.line()))
        .collect();
    assert_eq!(named, [("agent-a", key.as_str())]);
}

/// A publish that drops an admin key and carries no record says in the approval of its host certificates what that does
/// to the key's revocations, as `sign-publish` does (revocation.md, the describer paragraph's last sentence).
#[test]
fn a_publish_that_drops_an_admin_key_says_so_in_the_approval_of_its_certificates() {
    let world = World::new();
    let lone = at_threshold_1(&world.v1);
    let backup = format!(
        r#",{{"key":{},"kind":"sk","label":"backup-1"}}"#,
        quoted(ADMIN_3)
    );
    let v2 = next(&lone, &lone, 2, &[(&backup, "")]);
    let kept = [ADMIN_1, world.admin.line.as_str()];
    let compiled = |doc: Doc| {
        doc.with("admin_keys", strings(&kept))
            .with("admin_threshold", "1")
    };
    let request = HostCerts {
        publish: Request {
            key_list: part(
                KEY_LIST,
                &edited(&key_list(&v2, 2, &world.admin), &backup, ""),
            ),
            ..Request::pair(&v2, 2, &world.admin)
        }
        .with([part(HOST_KEY, &host_key("s1", TENANT))]),
        ..HostCerts::of(&world)
    }
    .with_bundles(&[
        compiled(Doc::of(&world.admin)),
        compiled(Doc::s2(&world.admin)),
    ]);
    let context = Context::new(KeyRole::Admin, &world.admin.key(), NOW).with_policy(head(&lone, 1));
    let decoded = run(&context, &request).expect("a request that decodes");
    let change = decoded.description().change().unwrap_or_default();
    assert!(
        change.ends_with("This drops a key that signs records and carries none of its records, so its revocations, if it signed any, can stop reaching servers enrolled after this change and stop acting on admin access and in their retires."),
        "{change}"
    );
}
