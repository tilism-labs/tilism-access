//! `sshsig::verify` and `sshsig::verify_quorum`, driven with the armored signatures of `testvectors/sshsig` and with
//! signatures built here, through the public entry points only.
//!
//! The corpus runs against an exact list of its refusals. The rows after it are the rules of sshsig.md that no case of
//! the corpus holds: the list rules, the check of the namespace asked for, and the flag bits of a FIDO signature that
//! are not user presence. The bounds of an RSA modulus are `KeyLine::parse`'s, which `tests/key_line.rs` holds, because
//! a trusted key is a `KeyLine`.

mod common;
mod stdin;

use std::fs;
use std::path::PathBuf;

use common::{CASES, base64, corpus, corpus_key, manifest, unbase64};
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use stdin::{preimage, string};
use tlmaccess_decode::KeyLine;
use tlmaccess_decode::sshsig::{Reason, verify, verify_quorum};

const NAMESPACE: &str = "tlmaccess-test";

/// Every refusal of the corpus and the reason it carries, which this file holds apart from the manifest so that a case
/// that is deleted or changed in the manifest fails here.
const REFUSALS: [(&str, &str); 45] = [
    ("refusal-armor-blank-line-after-footer", "Armor"),
    ("refusal-armor-blank-line-before-header", "Armor"),
    ("refusal-armor-blank-line-inside-body", "Armor"),
    ("refusal-armor-carriage-return-inside-line", "Armor"),
    ("refusal-armor-character-outside-base64", "Armor"),
    ("refusal-armor-crlf-line-ends", "Armor"),
    ("refusal-armor-empty-input", "Armor"),
    ("refusal-armor-footer-altered", "Armor"),
    ("refusal-armor-footer-cut-short", "Armor"),
    ("refusal-armor-header-altered", "Armor"),
    ("refusal-armor-header-and-footer-only", "Armor"),
    ("refusal-armor-no-footer", "Armor"),
    ("refusal-armor-no-header", "Armor"),
    ("refusal-armor-over-the-size-limit", "Armor"),
    ("refusal-armor-text-after-footer", "Armor"),
    ("refusal-armor-text-before-header", "Armor"),
    ("refusal-blob-byte-after-signature", "Format"),
    ("refusal-blob-cut-after-version", "Format"),
    ("refusal-blob-cut-inside-public-key", "Format"),
    ("refusal-blob-cut-inside-signature", "Format"),
    ("refusal-blob-length-runs-past-the-end", "Format"),
    ("refusal-blob-magic-is-not-sshsig", "Format"),
    ("refusal-blob-reserved-tag-signed", "Format"),
    ("refusal-blob-reserved-tag-unsigned", "Format"),
    ("refusal-blob-second-signature-after-the-first", "Format"),
    ("refusal-blob-version-0", "Format"),
    ("refusal-blob-version-16777217", "Format"),
    ("refusal-blob-version-2", "Format"),
    ("refusal-ecdsa-byte-after-s", "Format"),
    ("refusal-ecdsa-redundant-leading-zeros", "Format"),
    ("refusal-ed25519-byte-after-signature", "Format"),
    (
        "refusal-ed25519-key-ecdsa-signature-format",
        "SignatureAlgorithm",
    ),
    ("refusal-ed25519-s-plus-group-order", "BadSignature"),
    ("refusal-hash-sha1", "HashAlgorithm"),
    ("refusal-hash-sha384", "HashAlgorithm"),
    ("refusal-message-changed", "BadSignature"),
    ("refusal-namespace-other", "Namespace"),
    ("refusal-rsa-sha1", "SignatureAlgorithm"),
    ("refusal-sk-ecdsa-byte-after-counter", "Format"),
    ("refusal-sk-ecdsa-no-counter", "Format"),
    ("refusal-sk-ecdsa-no-user-presence", "UserPresence"),
    (
        "refusal-sk-ecdsa-user-verification-without-presence",
        "UserPresence",
    ),
    ("refusal-sk-ecdsa-webauthn-format", "SignatureAlgorithm"),
    ("refusal-sk-ed25519-byte-after-counter", "Format"),
    ("refusal-untrusted-key-hash-sha384", "UntrustedKey"),
];

/// The cases of the corpus that a verifier accepts: the 90 that `ssh-keygen` signed with each key, hash and version,
/// the control that the refusals are made from, and the 2 FIDO signatures that were authored in software.
const ACCEPTED: usize = 93;

fn reason_named(name: &str) -> Reason {
    match name {
        "Armor" => Reason::Armor,
        "Format" => Reason::Format,
        "Namespace" => Reason::Namespace,
        "HashAlgorithm" => Reason::HashAlgorithm,
        "SignatureAlgorithm" => Reason::SignatureAlgorithm,
        "UntrustedKey" => Reason::UntrustedKey,
        "BadSignature" => Reason::BadSignature,
        "UserPresence" => Reason::UserPresence,
        other => panic!("the reason {other} has no meaning in this harness"),
    }
}

fn family(path: &str) -> PathBuf {
    corpus().join("sshsig").join(path)
}

fn read(path: &str) -> Vec<u8> {
    let path = family(path);
    fs::read(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

fn sig(id: &str) -> Vec<u8> {
    read(&format!("sig/{id}.sig"))
}

fn message(file: &str) -> Vec<u8> {
    read(&format!("msg/{file}"))
}

fn key_of(path: &str) -> KeyLine {
    let line = String::from_utf8(read(path)).expect("a key line");
    KeyLine::parse(line.trim_end()).expect("a key line of the corpus")
}

fn corpus_key_line(name: &str) -> KeyLine {
    KeyLine::parse(&corpus_key(name)).expect("a key line of the corpus")
}

#[test]
fn every_case_of_the_sshsig_corpus_gets_the_verdict_it_names_and_none_is_skipped() {
    let manifest = manifest("sshsig", &CASES);
    // Every case is run, so that a failure names all the cases that a broken rule changes and not the first.
    let (mut accepted, mut refused, mut wrong) = (0, Vec::new(), Vec::new());
    for case in manifest.list("cases").unwrap() {
        let case = case.as_object().unwrap();
        let (id, namespace) = (
            case.string("id").unwrap(),
            case.string("namespace").unwrap(),
        );
        let file = |role: &str| {
            let (_, path) = case
                .map("files")
                .unwrap()
                .iter()
                .find(|(name, _)| name == role)
                .unwrap_or_else(|| panic!("{id} has no {role} file"));
            read(path.as_str().unwrap())
        };
        let trusted = [KeyLine::parse(String::from_utf8(file("pub")).unwrap().trim_end()).unwrap()];
        let got = verify(&file("sig"), namespace, &file("msg"), &trusted);
        match (case.string("want").unwrap(), got) {
            ("accept", Ok(key)) if key.wire() == trusted[0].wire() => accepted += 1,
            ("refuse", Err(reason)) if reason == reason_named(case.string("reason").unwrap()) => {
                refused.push((id.to_owned(), reason.name().to_owned()));
            }
            (want, got) => wrong.push(format!(
                "{id}: wanted {want} {}, got {got:?}",
                case.string("reason").unwrap()
            )),
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    refused.sort();
    let expected: Vec<(String, String)> = REFUSALS
        .iter()
        .map(|(id, reason)| ((*id).to_owned(), (*reason).to_owned()))
        .collect();
    assert_eq!(refused, expected);
    assert_eq!(accepted, ACCEPTED);
}

#[test]
fn an_empty_namespace_is_refused_before_the_armor_is_read() {
    let trusted = [corpus_key_line("ed25519")];
    assert_eq!(
        verify(b"", "", b"", &trusted).unwrap_err(),
        Reason::Namespace
    );
}

/// The first `length` bytes of `rest`, which then starts after them.
fn take<'a>(rest: &mut &'a [u8], length: usize) -> &'a [u8] {
    let (taken, tail) = rest.split_at(length);
    *rest = tail;
    taken
}

/// The first string of `rest`, which then starts after it.
fn field<'a>(rest: &mut &'a [u8]) -> &'a [u8] {
    let length = u32::from_be_bytes(take(rest, 4).try_into().unwrap());
    take(rest, usize::try_from(length).unwrap())
}

/// The Ed25519 secret of `testvectors/keys/ed25519`, read from its OpenSSH private key file, which is not encrypted.
fn ed25519_seed() -> [u8; 32] {
    let text = fs::read_to_string(corpus().join("keys/ed25519")).unwrap();
    let body: String = text
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    let file = unbase64(&body);
    let mut rest = file
        .strip_prefix(b"openssh-key-v1\0")
        .expect("an OpenSSH key");
    // The cipher, the key derivation and its options, the number of keys and the public key.
    for _ in 0..3 {
        field(&mut rest);
    }
    take(&mut rest, 4);
    field(&mut rest);
    let mut private = field(&mut rest);
    // 2 check integers, the type, the public point, then the secret and the point after it, and the comment.
    take(&mut private, 8);
    field(&mut private);
    field(&mut private);
    field(&mut private)[..32].try_into().unwrap()
}

/// An armored signature in `NAMESPACE` over `message` by the FIDO twin of the corpus's Ed25519 key, with the application
/// `ssh:` and the flags byte `flags`. The corpus has no such signature, because `ssh-keygen` needs a device for one.
fn fido_twin_signature(flags: u8, message: &[u8]) -> Vec<u8> {
    const TYPE: &[u8] = b"sk-ssh-ed25519@openssh.com";
    let counter = 7_u32.to_be_bytes();
    let application_digest = Sha256::digest(b"ssh:");
    let data_digest = Sha256::digest(preimage(NAMESPACE, message));
    let fido_data = [
        application_digest.as_slice(),
        &[flags][..],
        &counter[..],
        data_digest.as_slice(),
    ]
    .concat();
    let signature = SigningKey::from_bytes(&ed25519_seed()).sign(&fido_data);
    let mut signature_field = strings(&[TYPE, &signature.to_bytes()]);
    signature_field.push(flags);
    signature_field.extend_from_slice(&counter);
    armored_blob(fido_twin_key().wire(), &signature_field)
}

/// An armored signature in `NAMESPACE`, hashed with sha512, by the key whose wire form is `key`, with the signature
/// field `signature_field` as it is. The signature field is not checked here.
fn armored_blob(key: &[u8], signature_field: &[u8]) -> Vec<u8> {
    armored_blob_in(NAMESPACE, key, signature_field)
}

/// [`armored_blob`] in `namespace`.
fn armored_blob_in(namespace: &str, key: &[u8], signature_field: &[u8]) -> Vec<u8> {
    let mut blob = b"SSHSIG\0\0\0\x01".to_vec();
    blob.extend(strings(&[
        key,
        namespace.as_bytes(),
        b"",
        b"sha512",
        signature_field,
    ]));
    let encoded = base64(&blob);
    let mut armored = String::from("-----BEGIN SSH SIGNATURE-----\n");
    for line in encoded.as_bytes().chunks(70) {
        armored.push_str(std::str::from_utf8(line).unwrap());
        armored.push('\n');
    }
    armored.push_str("-----END SSH SIGNATURE-----\n");
    armored.into_bytes()
}

/// The FIDO twin of the corpus's Ed25519 key, which has its point and the application `ssh:`.
fn fido_twin_key() -> KeyLine {
    let point = key_of("../keys/ed25519.pub")
        .wire()
        .last_chunk::<32>()
        .copied()
        .unwrap();
    let wire = strings(&[b"sk-ssh-ed25519@openssh.com", &point, b"ssh:"]);
    KeyLine::parse(&format!("sk-ssh-ed25519@openssh.com {}", base64(&wire))).unwrap()
}

/// `fields`, each as a string of the SSH wire format.
fn strings(fields: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for field in fields {
        string(&mut out, field);
    }
    out
}

#[test]
fn a_fido_signature_is_accepted_whatever_flag_bits_besides_user_presence_it_has() {
    let msg = message("refusal.txt");
    // Every bit but 0x02 is set, so user verification and the bits that no one defines are all there.
    let signature = fido_twin_signature(0xfd, &msg);
    let trusted = [fido_twin_key()];
    assert!(verify(&signature, NAMESPACE, &msg, &trusted).is_ok());
}

/// Signature fields that no case of the corpus holds, each refused before a signature is checked or by a value that no
/// signature has, so none of them needs a key's secret. The key of a row is trusted, and its blob is otherwise good.
#[test]
fn a_signature_field_that_is_not_what_its_key_type_has_is_refused_for_the_reason_of_sshsig_md() {
    let p256_format = b"ecdsa-sha2-nistp256".as_slice();
    // An ECDSA signature field with the 2 integers `r` and `s` as given.
    let ecdsa = |r: &[u8], s: &[u8]| strings(&[p256_format, &strings(&[r, s])]);
    let wide = [&[1_u8][..], &[0; 32]].concat();
    let rows = [
        (
            "an RSA signature with a byte after the signature bytes",
            "rsa-2048",
            [strings(&[b"rsa-sha2-512", &[0; 256]]), vec![0]].concat(),
            Reason::Format,
        ),
        (
            "an ECDSA integer with a redundant leading 0xff byte",
            "ecdsa-p256",
            ecdsa(&[0xff, 0x80, 1], &[1]),
            Reason::Format,
        ),
        (
            "a negative ECDSA integer in its shortest form",
            "ecdsa-p256",
            ecdsa(&[0x80, 1], &[1]),
            Reason::BadSignature,
        ),
        (
            "an ECDSA integer wider than the curve",
            "ecdsa-p256",
            ecdsa(&wide, &[1]),
            Reason::BadSignature,
        ),
        (
            "a signature field that is cut inside its format",
            "ed25519",
            vec![0, 0, 0, 11, b's', b's', b'h'],
            Reason::Format,
        ),
        (
            "a signature field that is cut inside its signature bytes",
            "ed25519",
            [strings(&[b"ssh-ed25519"]), vec![0, 0, 0, 64], vec![1; 10]].concat(),
            Reason::Format,
        ),
        (
            "an ECDSA signature that is cut inside s",
            "ecdsa-p256",
            strings(&[
                p256_format,
                &[strings(&[&[1]]), vec![0, 0, 0, 32], vec![7; 3]].concat(),
            ]),
            Reason::Format,
        ),
    ];
    let mut wrong = Vec::new();
    for (name, key, field, want) in rows {
        let trusted = [corpus_key_line(key)];
        let signature = armored_blob(trusted[0].wire(), &field);
        let got = verify(&signature, NAMESPACE, &message("refusal.txt"), &trusted);
        if got.as_ref().err() != Some(&want) {
            wrong.push(format!("{name}: wanted {want:?}, got {got:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A positive ECDSA integer with its high bit set is written with a leading zero byte, and without it the same bytes
/// read as a negative integer. A signature in that second spelling is not a signature, and accepting it would give a
/// signature a second encoding. The corpus's P-256 signatures that have such an integer are written without the zero.
#[test]
fn an_ecdsa_integer_written_without_the_leading_zero_byte_it_needs_is_refused() {
    let trusted = [corpus_key_line("ecdsa-p256")];
    let msg = message("interop.txt");
    let manifest = manifest("sshsig", &CASES);
    let (mut changed, mut wrong) = (0, Vec::new());
    for case in manifest.list("cases").unwrap() {
        let id = case.as_object().unwrap().string("id").unwrap();
        if !id.starts_with("ecdsa-p256-sha512-") {
            continue;
        }
        let armored = String::from_utf8(sig(id)).unwrap();
        let body: String = armored
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect();
        let blob = unbase64(&body);
        let mut rest = blob.strip_prefix(b"SSHSIG\0\0\0\x01").unwrap();
        // The key, the namespace, the reserved field and the hash algorithm, then the signature field.
        for _ in 0..4 {
            field(&mut rest);
        }
        let mut signature_field = field(&mut rest);
        let format = field(&mut signature_field);
        let mut integers = field(&mut signature_field);
        let (r, s) = (field(&mut integers), field(&mut integers));
        if r.first() != Some(&0) && s.first() != Some(&0) {
            continue;
        }
        changed += 1;
        let unpadded = |integer: &[u8]| integer.strip_prefix(&[0]).unwrap_or(integer).to_vec();
        let signature_field = strings(&[format, &strings(&[&unpadded(r), &unpadded(s)])]);
        let forged = armored_blob(trusted[0].wire(), &signature_field);
        let got = verify(&forged, NAMESPACE, &msg, &trusted);
        if got.as_ref().err() != Some(&Reason::BadSignature) {
            wrong.push(format!("{id}: wanted BadSignature, got {got:?}"));
        }
    }
    assert!(
        changed > 0,
        "no P-256 signature of the corpus has an integer with a leading zero byte"
    );
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The rows of the list rules. The trusted keys are the Ed25519, P-256 and P-384 keys of the corpus, and a row's `want`
/// holds the indexes of the keys that it returns, in order.
struct Row {
    name: &'static str,
    signatures: Vec<Vec<u8>>,
    namespace: &'static str,
    message: &'static str,
    needed: usize,
    want: Result<Vec<usize>, Reason>,
}

fn rows() -> Vec<Row> {
    let mut rows = list_rows();
    rows.extend(signer_rows());
    rows
}

fn row(
    name: &'static str,
    signatures: Vec<Vec<u8>>,
    needed: usize,
    want: Result<Vec<usize>, Reason>,
) -> Row {
    Row {
        name,
        signatures,
        namespace: NAMESPACE,
        message: "interop.txt",
        needed,
        want,
    }
}

fn ed25519() -> Vec<u8> {
    sig("ed25519-sha512-OpenSSH_9.6p1")
}

fn p256() -> Vec<u8> {
    sig("ecdsa-p256-sha512-OpenSSH_9.6p1")
}

fn p384() -> Vec<u8> {
    sig("ecdsa-p384-sha512-OpenSSH_9.6p1")
}

/// The good signature by the Ed25519 key over `refusal.txt`, which the refusals of the corpus are made from.
fn control() -> Vec<u8> {
    sig("refusal-control-unmodified")
}

/// A signature field that no row reads, because every row that holds it refuses or ignores its signature first.
fn unread_field() -> Vec<u8> {
    strings(&[b"ssh-ed25519", &[0; 64]])
}

/// The wire form of the FIDO twin of the corpus's Ed25519 key with an application string that is too long for a key
/// line, which `KeyLine` refuses.
fn long_twin() -> Vec<u8> {
    let point = corpus_key_line("ed25519")
        .wire()
        .last_chunk::<32>()
        .copied();
    let wire = strings(&[
        b"sk-ssh-ed25519@openssh.com",
        &point.expect("an Ed25519 key ends with its point"),
        &[b'a'; 700],
    ]);
    let line = format!("sk-ssh-ed25519@openssh.com {}", base64(&wire));
    assert!(KeyLine::parse(&line).is_err(), "a key line refuses the key");
    wire
}

/// The wire form of a plain `ssh-ed25519` key with the point of the corpus's Ed25519 key and 1 byte after it. `signer_id`
/// reads the point and nothing after it, so the blob is that key's repeat although it is no key that `KeyLine` accepts.
fn point_with_trailing_byte() -> Vec<u8> {
    let point = corpus_key_line("ed25519")
        .wire()
        .last_chunk::<32>()
        .copied()
        .expect("an Ed25519 key ends with its point");
    let wire = [strings(&[b"ssh-ed25519", &point]), vec![0]].concat();
    let line = format!("ssh-ed25519 {}", base64(&wire));
    assert!(KeyLine::parse(&line).is_err(), "a key line refuses the key");
    wire
}

/// The wire form of the FIDO twin of the corpus's P-256 key, which has its curve and point and the application `ssh:`.
fn p256_twin() -> Vec<u8> {
    let key = corpus_key_line("ecdsa-p256");
    let mut rest = key.wire();
    field(&mut rest);
    let (curve, point) = (field(&mut rest), field(&mut rest));
    strings(&[b"sk-ecdsa-sha2-nistp256@openssh.com", curve, point, b"ssh:"])
}

/// The rows about what a list is made of and how it is read.
fn list_rows() -> Vec<Row> {
    let not_a_signature = b"not a signature".to_vec();
    vec![
        row(
            "a need of 0",
            vec![ed25519()],
            0,
            Err(Reason::Quorum {
                untrusted_key: false,
            }),
        ),
        row(
            "an empty namespace and a need of 0",
            vec![ed25519()],
            0,
            Err(Reason::Namespace),
        )
        .with_namespace(""),
        row("an empty list", vec![], 1, Err(Reason::SignatureCount)),
        row(
            "17 signatures",
            vec![ed25519(); 17],
            1,
            Err(Reason::SignatureCount),
        ),
        row(
            "a key and the FIDO twin of that key",
            vec![control(), fido_twin_signature(1, &message("refusal.txt"))],
            1,
            Err(Reason::DuplicateSigner),
        )
        .with_message("refusal.txt"),
        row(
            "a P-256 key and the FIDO twin of that key",
            vec![p256(), armored_blob(&p256_twin(), &unread_field())],
            1,
            Err(Reason::DuplicateSigner),
        ),
        row(
            "a key and a twin that a key line refuses, which is still the key's twin",
            vec![control(), armored_blob(&long_twin(), &unread_field())],
            1,
            Err(Reason::DuplicateSigner),
        )
        .with_message("refusal.txt"),
        row(
            "a key and a plain Ed25519 blob of its point with a byte after the point",
            vec![
                control(),
                armored_blob(&point_with_trailing_byte(), &unread_field()),
            ],
            1,
            Err(Reason::DuplicateSigner),
        )
        .with_message("refusal.txt"),
        row(
            "2 signatures by 1 signer and a malformed one",
            vec![ed25519(), ed25519(), not_a_signature.clone()],
            1,
            Err(Reason::DuplicateSigner),
        ),
        row(
            "a bad signature before a malformed one",
            vec![p256(), not_a_signature],
            1,
            Err(Reason::Armor),
        )
        .with_message("refusal.txt"),
    ]
}

/// The rows about which signatures count, and the namespace, the message and the number of signers that they are held
/// to.
fn signer_rows() -> Vec<Row> {
    let in_other_namespace = armored_blob_in(
        "tlmaccess-other",
        corpus_key_line("rsa-2048").wire(),
        &unread_field(),
    );
    vec![
        row(
            "a signature by an untrusted key in another hash and a good one",
            vec![control(), sig("refusal-untrusted-key-hash-sha384")],
            1,
            Ok(vec![0]),
        )
        .with_message("refusal.txt"),
        row(
            "a signature by an untrusted key in another namespace and a good one",
            vec![control(), in_other_namespace],
            1,
            Ok(vec![0]),
        )
        .with_message("refusal.txt"),
        row(
            "a signature by a trusted key in another namespace",
            vec![ed25519()],
            1,
            Err(Reason::Namespace),
        )
        .with_namespace("tlmaccess-other"),
        row(
            "a signature by a trusted key over another message",
            vec![control(), p256()],
            1,
            Err(Reason::BadSignature),
        )
        .with_message("refusal.txt"),
        row(
            "1 good signer when 2 are needed",
            vec![control()],
            2,
            Err(Reason::Quorum {
                untrusted_key: false,
            }),
        )
        .with_message("refusal.txt"),
        row(
            "1 good signer and an untrusted one when 2 are needed",
            vec![control(), sig("refusal-untrusted-key-hash-sha384")],
            2,
            Err(Reason::Quorum {
                untrusted_key: true,
            }),
        )
        .with_message("refusal.txt"),
        row(
            "3 good signers, returned in the order of the list",
            vec![p384(), ed25519(), p256()],
            3,
            Ok(vec![2, 0, 1]),
        ),
    ]
}

impl Row {
    fn with_message(mut self, message: &'static str) -> Self {
        self.message = message;
        self
    }

    fn with_namespace(mut self, namespace: &'static str) -> Self {
        self.namespace = namespace;
        self
    }
}

#[test]
fn a_list_of_signatures_is_checked_as_a_whole_by_the_rules_of_sshsig_md() {
    let trusted = [
        corpus_key_line("ed25519"),
        corpus_key_line("ecdsa-p256"),
        corpus_key_line("ecdsa-p384"),
    ];
    let mut wrong = Vec::new();
    for row in rows() {
        let got = verify_quorum(
            &row.signatures,
            row.namespace,
            &message(row.message),
            &trusted,
            row.needed,
        )
        .map(|keys| {
            keys.iter()
                .map(|key| {
                    trusted
                        .iter()
                        .position(|trusted| trusted.wire() == key.wire())
                        .expect("a returned key is a trusted key")
                })
                .collect::<Vec<_>>()
        });
        if got != row.want {
            wrong.push(format!("{}: wanted {:?}, got {got:?}", row.name, row.want));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
