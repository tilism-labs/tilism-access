//! `decode` of `sign`, driven with the raw stdin bytes that the helper reads, through the public entry point only.

use std::collections::BTreeSet;
use std::fs;

use sha2::{Digest, Sha512};
use tlmaccess_decode::{
    CertFault, Context, Decoded, FrameFault, KeyLine, KeyRole, PreimageFault, Quoted, Refusal,
    STDIN_LIMIT, Subcommand, Undescribed, decode,
};

mod stdin;

use stdin::{frame, preimage as sha512_preimage, stdin, string};

const SIGN_FRAMED: Subcommand = Subcommand::Sign {
    message_stdin: true,
};
const SIGN_PLAIN: Subcommand = Subcommand::Sign {
    message_stdin: false,
};
const KEY_CHECK: &str = "tlmaccess-key-check";

/// A preimage whose 4 fields a refusal row sets as it likes, where `sha512_preimage` writes the 1 that a signer would.
fn preimage(namespace: &[u8], reserved: &[u8], algorithm: &[u8], digest: &[u8]) -> Vec<u8> {
    let mut out = b"SSHSIG".to_vec();
    for field in [namespace, reserved, algorithm, digest] {
        string(&mut out, field);
    }
    out
}

fn context(role: KeyRole) -> Context {
    let line = fs::read_to_string(format!(
        "{}/../../../testvectors/keys/ed25519.pub",
        env!("CARGO_MANIFEST_DIR")
    ))
    .expect("a corpus key");
    Context::new(
        role,
        &KeyLine::parse(line.trim()).expect("a corpus key line"),
        // The documents here are not tokens, so the clock is not read.
        0,
    )
}

fn framed(role: KeyRole, input: &[u8]) -> Result<Decoded, Refusal> {
    decode(SIGN_FRAMED, &context(role), input)
}

fn key_check_message(random: &[u8]) -> Vec<u8> {
    [b"tlmaccess-key-check\n".as_slice(), random].concat()
}

#[test]
fn a_key_check_is_described_by_its_random_bytes_and_signs_only_the_preimage() {
    let first = key_check_message(&[0xab; 32]);
    let decoded = framed(KeyRole::Admin, &stdin(KEY_CHECK, &first)).expect("a key check decodes");

    let description = decoded.description();
    assert_eq!(description.reason(), "check that this key signs");
    assert_eq!(description.headlines(), ["Check that this key signs"]);
    assert_eq!(description.kind(), "Key check");
    assert_eq!(description.change(), None);
    let details: Vec<(&str, &str)> = description
        .details()
        .iter()
        .map(|detail| (detail.label(), detail.value()))
        .collect();
    assert_eq!(
        details,
        [
            ("namespace", KEY_CHECK),
            ("random bytes", "ab".repeat(32).as_str())
        ]
    );
    let [to_sign] = decoded.to_sign() else {
        panic!("a key check signs 1 thing: {:?}", decoded.to_sign());
    };
    assert_eq!(to_sign.namespace(), Some(KEY_CHECK));
    assert_eq!(to_sign.bytes(), sha512_preimage(KEY_CHECK, &first));

    let second = framed(
        KeyRole::Admin,
        &stdin(KEY_CHECK, &key_check_message(&[0xcd; 32])),
    )
    .expect("decodes");
    assert_ne!(
        description.details(),
        second.description().details(),
        "2 checks must not read as 1"
    );
}

#[test]
fn a_key_check_message_without_its_text_and_32_random_bytes_is_refused() {
    let cases = [
        (
            "another text",
            [b"tlmaccess-key-chec\n".as_slice(), &[0; 33]].concat(),
        ),
        ("31 random bytes", key_check_message(&[1; 31])),
        ("33 random bytes", key_check_message(&[1; 33])),
        ("no random bytes", key_check_message(&[])),
    ];
    for (name, message) in cases {
        let got = framed(KeyRole::Admin, &stdin(KEY_CHECK, &message));
        assert!(
            matches!(
                got,
                Err(Refusal::Malformed {
                    namespace: KEY_CHECK,
                    ..
                })
            ),
            "{name}: {got:?}"
        );
    }
}

#[test]
fn stdin_that_is_not_a_length_frame_is_refused() {
    let pre = sha512_preimage(KEY_CHECK, b"m");
    let cases = [
        ("empty stdin", vec![], Refusal::EmptyInput),
        (
            "a cut length",
            vec![0, 0, 0],
            Refusal::Frame(FrameFault::TooShort),
        ),
        (
            "a length past the end",
            [&[0, 0, 1, 0][..], &pre].concat(),
            Refusal::Frame(FrameFault::LengthPastEnd),
        ),
        (
            "a length of 4 GiB less 1",
            [&[0xff; 4][..], &pre].concat(),
            Refusal::Frame(FrameFault::LengthPastEnd),
        ),
        (
            "no message after the preimage",
            frame(&pre, b""),
            Refusal::Frame(FrameFault::EmptyMessage),
        ),
        (
            "a length of 0",
            vec![0, 0, 0, 0, b'x'],
            Refusal::Preimage(PreimageFault::Magic),
        ),
    ];
    for (name, input, want) in cases {
        assert_eq!(framed(KeyRole::Admin, &input).unwrap_err(), want, "{name}");
    }
}

#[test]
fn a_preimage_that_is_not_exactly_an_sshsig_preimage_is_refused() {
    let digest = Sha512::digest(b"m").as_slice().to_vec();
    let good = preimage(KEY_CHECK.as_bytes(), b"", b"sha512", &digest);
    let mut trailing = good.clone();
    trailing.push(0);
    let mut wrong_magic = good.clone();
    wrong_magic[5] = b'X';
    let cases = [
        (
            "wrong magic",
            wrong_magic,
            Refusal::Preimage(PreimageFault::Magic),
        ),
        (
            "a field cut short",
            good[..good.len() - 1].to_vec(),
            Refusal::Preimage(PreimageFault::Truncated),
        ),
        (
            "only the magic",
            b"SSHSIG".to_vec(),
            Refusal::Preimage(PreimageFault::Truncated),
        ),
        (
            "bytes after the hash",
            trailing,
            Refusal::Preimage(PreimageFault::TrailingBytes),
        ),
        (
            "an empty namespace",
            preimage(b"", b"", b"sha512", &digest),
            Refusal::Preimage(PreimageFault::NamespaceGrammar),
        ),
        (
            "a namespace with a space",
            preimage(b"tlmaccess key-check", b"", b"sha512", &digest),
            Refusal::Preimage(PreimageFault::NamespaceGrammar),
        ),
        (
            "a namespace that is not ASCII",
            preimage("tlmaccess-caf\u{e9}".as_bytes(), b"", b"sha512", &digest),
            Refusal::Preimage(PreimageFault::NamespaceGrammar),
        ),
        (
            "an algorithm that is not text",
            preimage(KEY_CHECK.as_bytes(), b"", b"sha\xff", &digest),
            Refusal::HashAlgorithm(Quoted::new("sha\u{fffd}")),
        ),
        (
            "a sha512 hash of 63 bytes",
            preimage(KEY_CHECK.as_bytes(), b"", b"sha512", &digest[..63]),
            Refusal::Preimage(PreimageFault::DigestLength),
        ),
    ];
    for (name, pre, want) in cases {
        assert_eq!(
            framed(KeyRole::Admin, &frame(&pre, b"m")).unwrap_err(),
            want,
            "{name}"
        );
    }
}

#[test]
fn stdin_longer_than_the_limit_is_refused_before_it_is_parsed() {
    // Without the cap this reaches the certificate refusal, and a stdin of exactly the limit still does.
    let at_limit = vec![0; STDIN_LIMIT];
    assert_eq!(
        decode(SIGN_PLAIN, &context(KeyRole::Admin), &at_limit).unwrap_err(),
        Refusal::Certificate(CertFault::UnknownKeyType)
    );
    let past_limit = vec![0; STDIN_LIMIT + 1];
    for subcommand in [SIGN_PLAIN, SIGN_FRAMED] {
        assert_eq!(
            decode(subcommand, &context(KeyRole::Admin), &past_limit).unwrap_err(),
            Refusal::InputTooLarge
        );
    }
}

#[test]
fn a_plain_sign_refuses_an_sshsig_and_empty_stdin() {
    let cases = [
        (
            "an SSHSIG preimage",
            sha512_preimage(KEY_CHECK, b"m"),
            Refusal::PlainSshsig,
        ),
        (
            "only the SSHSIG magic",
            b"SSHSIG".to_vec(),
            Refusal::PlainSshsig,
        ),
        ("empty stdin", vec![], Refusal::EmptyInput),
    ];
    for (name, input, want) in cases {
        assert_eq!(
            decode(SIGN_PLAIN, &context(KeyRole::Admin), &input).unwrap_err(),
            want,
            "{name}"
        );
    }
}

/// The rows of sshsig.md's namespace table, with whether each of this device's keys signs in the namespace. A key that
/// does not is refused before any describer reads the message. A key that does reaches the describer, which refuses the
/// 1-byte message of this test as not described yet, as malformed, or, for a policy, a grants document, a key list or a
/// revocation record, as no document of its kind.
const NAMESPACES: [(&str, bool, bool); 32] = [
    ("tlmaccess-grants", true, false),
    ("tlmaccess-grants-delegated", false, false),
    ("tlmaccess-revoke-owner", true, false),
    ("tlmaccess-revoke-narrowing", false, false),
    ("tlmaccess-revoke-agent", false, true),
    ("tlmaccess-revoke-delegated", false, false),
    ("tlmaccess-sync", false, false),
    ("tlmaccess-host-report", false, false),
    ("tlmaccess-host-logins", false, false),
    ("tlmaccess-host-claims", false, false),
    ("tlmaccess-host-key", true, false),
    ("tlmaccess-agent-request", false, false),
    ("tlmaccess-cert-ask", false, false),
    ("tlmaccess-agent-invite", true, false),
    ("tlmaccess-agent-join", false, false),
    ("tlmaccess-join-request", true, false),
    ("tlmaccess-device-invite", false, true),
    ("tlmaccess-device-join", true, false),
    ("tlmaccess-policy", true, false),
    ("tlmaccess-keylist", true, false),
    ("tlmaccess-key-handle", true, false),
    ("tlmaccess-read", true, true),
    ("tlmaccess-call", true, true),
    ("tlmaccess-console", true, false),
    ("tlmaccess-signin-method", true, false),
    ("tlmaccess-signup", true, false),
    ("tlmaccess-closure", true, false),
    ("tlmaccess-key-check", true, false),
    ("tlmaccess-audit-head", false, false),
    ("tlmaccess-ca-binding", false, false),
    ("tlmaccess-release", false, false),
    ("tlmaccess-agent-invite-approval", false, false),
];

#[test]
fn each_key_signs_only_in_the_namespaces_that_its_role_signs() {
    for (namespace, admin, read) in NAMESPACES {
        for (role, signs) in [(KeyRole::Admin, admin), (KeyRole::Read, read)] {
            let got = framed(role, &stdin(namespace, b"x")).unwrap_err();
            let refused_for_the_key = matches!(&got, Refusal::NotSignedByKey { namespace: n, role: r } if *n == namespace && *r == role);
            let reached_the_describer = matches!(got, Refusal::NotDescribed(Undescribed::Namespace(n)) if n == namespace)
                || matches!(got, Refusal::Malformed { namespace: n, .. } if n == namespace)
                || (matches!(got, Refusal::Policy(_)) && namespace == "tlmaccess-policy")
                || (matches!(got, Refusal::Grants(_)) && namespace == "tlmaccess-grants")
                || (matches!(got, Refusal::KeyList(_)) && namespace == "tlmaccess-keylist")
                || (matches!(got, Refusal::Revocation(_))
                    && namespace.starts_with("tlmaccess-revoke-"));
            assert_eq!(
                refused_for_the_key, !signs,
                "{namespace} for the {role} key: {got:?}"
            );
            assert_eq!(
                reached_the_describer, signs,
                "{namespace} for the {role} key: {got:?}"
            );
        }
    }
}

#[test]
fn a_namespace_that_sshsig_md_does_not_list_is_refused_as_unknown() {
    let got = framed(KeyRole::Admin, &stdin("tlmaccess-unlisted", b"x")).unwrap_err();
    assert_eq!(
        got,
        Refusal::UnknownNamespace(Quoted::new("tlmaccess-unlisted"))
    );
}

#[test]
fn the_role_expectations_above_cover_every_namespace_of_the_spec() {
    // The decoder's own table is compared with the spec by a unit test in namespaces.rs. This keeps the expectations
    // of the test above complete, so that a namespace added to both the spec and the table must also be given roles.
    let spec = fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../spec/sshsig.md"
    ))
    .expect("sshsig.md");
    let from_spec: BTreeSet<&str> = spec
        .lines()
        .filter_map(|line| line.strip_prefix("| `"))
        .filter_map(|rest| rest.split_once('`'))
        .map(|(name, _)| name)
        .filter(|name| name.starts_with("tlmaccess-"))
        .collect();
    let ours: BTreeSet<&str> = NAMESPACES
        .iter()
        .map(|(namespace, ..)| *namespace)
        .collect();
    assert_eq!(ours, from_spec);
}

/// The sshsig family of `testvectors/` holds the signature blobs that OpenSSH and the Go core agree on, not stdin of
/// the helper. Each case here takes the namespace, reserved field and hash algorithm that its blob commits to and
/// builds the preimage the helper would be sent for the message, so the decoder reads the corpus's own fields.
#[test]
fn the_sshsig_corpus_fields_decode_to_the_corpus_verdicts() {
    let cases = [
        // A sha512 preimage in a namespace that no tilism object uses gets as far as the namespace table.
        (
            "ed25519-sha512-OpenSSH_9.6p1",
            "interop.txt",
            Refusal::UnknownNamespace(Quoted::new("tlmaccess-test")),
        ),
        (
            "ed25519-sha256-OpenSSH_9.6p1",
            "interop.txt",
            Refusal::HashAlgorithm(Quoted::new("sha256")),
        ),
        (
            "refusal-hash-sha1",
            "refusal.txt",
            Refusal::HashAlgorithm(Quoted::new("sha1")),
        ),
        (
            "refusal-hash-sha384",
            "refusal.txt",
            Refusal::HashAlgorithm(Quoted::new("sha384")),
        ),
        (
            "refusal-blob-reserved-tag-signed",
            "refusal.txt",
            Refusal::Preimage(PreimageFault::ReservedNotEmpty),
        ),
    ];
    for (id, message, want) in cases {
        let (namespace, reserved, algorithm) = blob_fields(id);
        let message = fs::read(vector(&format!("msg/{message}"))).expect("a corpus message");
        let pre = preimage(
            &namespace,
            &reserved,
            &algorithm,
            Sha512::digest(&message).as_slice(),
        );
        assert_eq!(
            framed(KeyRole::Admin, &frame(&pre, &message)).unwrap_err(),
            want,
            "{id}"
        );
    }

    // refusal-message-changed: the signature was made over refusal.txt and the message that arrives is tampered.txt.
    let (namespace, reserved, algorithm) = blob_fields("refusal-message-changed");
    let signed = fs::read(vector("msg/refusal.txt")).expect("the signed message");
    let tampered = fs::read(vector("msg/tampered.txt")).expect("the tampered message");
    let pre = preimage(
        &namespace,
        &reserved,
        &algorithm,
        Sha512::digest(&signed).as_slice(),
    );
    assert_eq!(
        framed(KeyRole::Admin, &frame(&pre, &tampered)).unwrap_err(),
        Refusal::MessageMismatch
    );
}

fn vector(path: &str) -> String {
    format!(
        "{}/../../../testvectors/sshsig/{path}",
        env!("CARGO_MANIFEST_DIR")
    )
}

/// The namespace, reserved field and hash algorithm of the blob of a corpus case (sshsig.md, "The signature blob").
fn blob_fields(id: &str) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let armor = fs::read_to_string(vector(&format!("sig/{id}.sig"))).expect("a corpus signature");
    let body: String = armor
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    let blob = base64(&body);
    // The magic, the version, then the public key string.
    let mut rest = &blob[6 + 4..];
    let mut next = || {
        let length = usize::try_from(u32::from_be_bytes(rest[..4].try_into().expect("4 bytes")))
            .expect("fits");
        let field = rest[4..4 + length].to_vec();
        rest = &rest[4 + length..];
        field
    };
    let _public_key = next();
    (next(), next(), next())
}

fn base64(text: &str) -> Vec<u8> {
    let (mut out, mut accumulator, mut bits) = (Vec::new(), 0_u32, 0_u32);
    for byte in text.bytes().filter(|byte| *byte != b'=') {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            other => panic!("{other} is not base64"),
        };
        accumulator = (accumulator << 6 | u32::from(value)) & 0xFFFF;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from(accumulator >> bits & 0xFF).expect("a byte"));
        }
    }
    out
}
