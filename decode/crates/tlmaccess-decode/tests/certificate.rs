//! `decode` of a plain `sign`, driven with the to-be-signed bytes of certificates, through the public entry point only.
//!
//! The certificates are built here from a known-good structure, apart from the decoder on purpose: a change that makes
//! both wrong in the same way is not a thing a shared helper could catch. The ssh-keygen certificate of the shared
//! corpus checks the layout against bytes that OpenSSH wrote. #374 (signer vectors built by Go) replaces the built
//! ones.
// The refusal table is 1 row for each rule, so it is long.
#![allow(clippy::too_many_lines)]

use std::fs;

use sha2::{Digest, Sha256};
use tlmaccess_decode::{
    CertFault, CertField, Context, Decoded, KeyFault, KeyLine, KeyRole, PolicyHead, Refusal,
    Subcommand, decode,
};

const SIGN_PLAIN: Subcommand = Subcommand::Sign {
    message_stdin: false,
};
/// 9999-12-31 23:59:59 UTC, the last second that a certificate may end at.
const LAST_SECOND: u64 = 253_402_300_799;
/// 2023-11-14 22:13:20 UTC.
const START: u64 = 1_700_000_000;
/// The key ID of the owner's login certificate.
const LOGIN_KEY_ID: &str = "owner-login";

fn key_file(name: &str) -> String {
    fs::read_to_string(format!(
        "{}/../../../testvectors/keys/{name}.pub",
        env!("CARGO_MANIFEST_DIR")
    ))
    .expect("a corpus key")
}

fn key(name: &str) -> KeyLine {
    KeyLine::parse(key_file(name).trim()).expect("a corpus key line")
}

/// The call of the helper whose own key is `ed25519`, at the start of every certificate here, which a host
/// certificate's window is held to. A user certificate holds its own window, which the helper's clock does not bound.
fn context(role: KeyRole) -> Context {
    Context::new(role, &key("ed25519"), i64::try_from(START).expect("fits"))
}

/// The corpus's accepting policy `policy-accept-base`, whose admin key `laptop` is `ed25519`, as the stored head.
fn with_head(context: Context) -> Context {
    let path = format!(
        "{}/../../../testvectors/policydoc/msg/policy-accept-base.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let document = fs::read(path).expect("a corpus policy");
    let head = PolicyHead::new(1, &Sha256::digest(&document), document).expect("a 32-byte hash");
    context.with_policy(head)
}

/// The key of the agent `agent-n` of `policy-accept-base`.
const AGENT_N_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINZpJ8n4XlnaUzhkvE3f+XmXFdrEXer9y/mxAMSiMhCo k11";

/// A text that a requester writes, which must reach the details and nothing that the owner reads first.
const MARKER: &str = "give-everyone-root";

fn run(role: KeyRole, input: &[u8]) -> Result<Decoded, Refusal> {
    decode(SIGN_PLAIN, &context(role), input)
}

fn refusal(input: &[u8]) -> Refusal {
    run(KeyRole::Admin, input).expect_err("a refusal")
}

// Builders of the wire form.

fn string(bytes: &[u8]) -> Vec<u8> {
    let mut out = u32::try_from(bytes.len())
        .expect("a short field")
        .to_be_bytes()
        .to_vec();
    out.extend_from_slice(bytes);
    out
}

fn strings(items: &[&[u8]]) -> Vec<u8> {
    items.iter().flat_map(|item| string(item)).collect()
}

/// The names and the data of the options or the extensions of a certificate.
type Pairs<'a> = &'a [(&'a [u8], &'a [u8])];

/// A field of critical options or extensions: each name and its data, as strings.
fn tuples(pairs: Pairs) -> Vec<u8> {
    pairs
        .iter()
        .flat_map(|(name, data)| [string(name), string(data)].concat())
        .collect()
}

/// A critical option's data, which holds its value as a string.
fn value(text: &str) -> Vec<u8> {
    string(text.as_bytes())
}

/// The wire form of the key `name`, which names its own type.
fn wire(name: &str) -> Vec<u8> {
    key(name).wire().to_vec()
}

/// The fields of the wire form after the type string, which is how a certificate holds the key it certifies.
fn fields_of(wire: &[u8]) -> Vec<u8> {
    let length =
        usize::try_from(u32::from_be_bytes(wire[..4].try_into().expect("4 bytes"))).expect("fits");
    wire[4 + length..].to_vec()
}

/// The fields of a certificate, as bytes that each row of a table may break 1 of.
#[derive(Clone)]
struct Cert {
    type_name: Vec<u8>,
    nonce: Vec<u8>,
    key_fields: Vec<u8>,
    serial: u64,
    /// 1 for a user certificate and 2 for a host certificate.
    kind: u32,
    key_id: Vec<u8>,
    principals: Vec<u8>,
    valid_after: u64,
    valid_before: u64,
    critical_options: Vec<u8>,
    extensions: Vec<u8>,
    reserved: Vec<u8>,
    signature_key: Vec<u8>,
    trailing: Vec<u8>,
}

impl Cert {
    /// A certificate for the key file `key_name`, signed by the helper's key, with the fields that every kind shares.
    fn of(key_name: &str, kind: u32, key_id: &str, principals: &[&str]) -> Self {
        let certified = key(key_name);
        let principals: Vec<&[u8]> = principals.iter().map(|p| p.as_bytes()).collect();
        Self {
            type_name: format!("{}-cert-v01@openssh.com", certified.key_type().name()).into_bytes(),
            nonce: vec![0x22; 32],
            key_fields: fields_of(certified.wire()),
            serial: 0,
            kind,
            key_id: key_id.as_bytes().to_vec(),
            principals: strings(&principals),
            valid_after: START,
            valid_before: START + 660,
            critical_options: Vec::new(),
            extensions: Vec::new(),
            reserved: Vec::new(),
            signature_key: wire("ed25519"),
            trailing: Vec::new(),
        }
    }

    /// An agent's request for a root login: a user certificate of 11 minutes with both critical options that tilism
    /// sets and `permit-pty`.
    fn agent_request() -> Self {
        Self {
            serial: 0x0123_4567_89ab_cdef,
            critical_options: tuples(&[
                (b"force-command", &value("/usr/bin/id")),
                (b"source-address", &value("203.0.113.7")),
            ]),
            extensions: tuples(&[(b"permit-pty", b"")]),
            ..Self::of("ed25519-other", 1, "agent-m", &["root@s2"])
        }
    }

    /// The owner's login certificate: 12 hours, no critical option, only `permit-pty`.
    fn owner_login() -> Self {
        Self {
            valid_before: START + 12 * 3600,
            extensions: tuples(&[(b"permit-pty", b"")]),
            ..Self::of("ed25519-other", 1, LOGIN_KEY_ID, &["owner@s1", "owner@s2"])
        }
    }

    /// A host certificate of the longest life that a helper signs for one, with no option and no extension.
    fn host() -> Self {
        Self {
            valid_before: START + 94_608_000,
            ..Self::of(
                "ecdsa-p256",
                2,
                "s2",
                &["s2", "s2.example.org", "192.0.2.7"],
            )
        }
    }

    fn bytes(&self) -> Vec<u8> {
        [
            string(&self.type_name),
            string(&self.nonce),
            self.key_fields.clone(),
            self.serial.to_be_bytes().to_vec(),
            self.kind.to_be_bytes().to_vec(),
            string(&self.key_id),
            string(&self.principals),
            self.valid_after.to_be_bytes().to_vec(),
            self.valid_before.to_be_bytes().to_vec(),
            string(&self.critical_options),
            string(&self.extensions),
            string(&self.reserved),
            string(&self.signature_key),
            self.trailing.clone(),
        ]
        .concat()
    }
}

fn details(decoded: &Decoded) -> Vec<(&str, &str)> {
    decoded
        .description()
        .details()
        .iter()
        .map(|detail| (detail.label(), detail.value()))
        .collect()
}

/// Checks that `decoded` signs exactly the bytes it was given, with no namespace.
fn assert_signs_only(decoded: &Decoded, input: &[u8]) {
    let [to_sign] = decoded.to_sign() else {
        panic!("a certificate signs 1 thing: {:?}", decoded.to_sign());
    };
    assert_eq!(to_sign.namespace(), None);
    assert_eq!(to_sign.bytes(), input);
}

#[test]
fn an_agents_request_certificate_is_described_field_by_field_and_signs_the_bytes_it_was_given() {
    let mut cert = Cert::agent_request();
    // Text of the certificate that would pass for part of a sentence, or for a direction mark.
    cert.key_id = "agent-m\u{202E}x".as_bytes().to_vec();
    let input = cert.bytes();
    let decoded = run(KeyRole::Admin, &input).expect("an agent's certificate decodes");
    let (certified, signer) = (
        key("ed25519-other").fingerprint(),
        key("ed25519").fingerprint(),
    );

    let description = decoded.description();
    // The headline is longer than a prompt's reason, which then cuts it at a word.
    assert_eq!(
        description.reason(),
        format!("let the key {certified} log in as root@s2 for 11 minutes, with a forced [...]")
    );
    assert_eq!(description.kind(), "Agent certificate");
    assert_eq!(
        description.headlines(),
        [format!(
            "Let the key {certified} log in as root@s2 for 11 minutes, with a forced command, \
             from 203.0.113.7, with permit-pty"
        )]
    );
    assert_eq!(description.change(), None);
    assert_eq!(
        details(&decoded),
        [
            ("key ID", "agent-m\\u{202E}x"),
            ("principal", "root@s2"),
            ("certified key", format!("ssh-ed25519 {certified}").as_str()),
            ("valid after", "2023-11-14 22:13:20 UTC"),
            ("valid before", "2023-11-14 22:24:20 UTC"),
            ("lifetime", "11 minutes"),
            ("force-command", "/usr/bin/id"),
            ("source-address", "203.0.113.7"),
            ("extension", "permit-pty"),
            ("type", "user"),
            ("serial", "81985529216486895"),
            ("signed by", signer.as_str()),
            ("nonce", "22".repeat(32).as_str()),
        ]
    );
    assert_signs_only(&decoded, &input);
}

#[test]
fn the_owners_login_certificate_is_described_by_its_principals_and_its_window() {
    let input = Cert::owner_login().bytes();
    let decoded = run(KeyRole::Admin, &input).expect("a login certificate decodes");
    let certified = key("ed25519-other").fingerprint();

    let description = decoded.description();
    assert_eq!(
        description.reason(),
        "log you in as owner@s1 and owner@s2 for 12 hours, with any command, from any address, with \
         permit-pty [...]"
    );
    assert_eq!(description.kind(), "Login certificate");
    assert_eq!(
        description.headlines(),
        [format!(
            "Log you in as owner@s1 and owner@s2 for 12 hours, with any command, from any address, \
             with permit-pty ({certified})"
        )]
    );
    let details = details(&decoded);
    assert_eq!(
        details[..8],
        [
            ("key ID", "owner-login"),
            ("principal", "owner@s1"),
            ("principal", "owner@s2"),
            ("certified key", format!("ssh-ed25519 {certified}").as_str()),
            ("valid after", "2023-11-14 22:13:20 UTC"),
            ("valid before", "2023-11-15 10:13:20 UTC"),
            ("lifetime", "12 hours"),
            ("critical options", "none"),
        ]
    );
    assert_eq!(details[8], ("extension", "permit-pty"));
    assert_signs_only(&decoded, &input);
}

#[test]
fn a_host_certificate_is_described_by_its_names_and_says_when_it_has_no_option_or_extension() {
    let input = Cert::host().bytes();
    let decoded = run(KeyRole::Admin, &input).expect("a host certificate decodes");
    let certified = key("ecdsa-p256").fingerprint();

    let description = decoded.description();
    assert_eq!(
        description.reason(),
        format!("vouch for the key {certified} as s2, s2.example.org and 192.0.2.7, until [...]")
    );
    assert_eq!(description.kind(), "Host certificate");
    assert_eq!(
        description.headlines(),
        [format!(
            "Vouch for the key {certified} as s2, s2.example.org and 192.0.2.7, until 2026-11-13 \
             22:13:20 UTC"
        )]
    );
    let details = details(&decoded);
    assert_eq!(
        details[..11],
        [
            ("key ID", "s2"),
            ("principal", "s2"),
            ("principal", "s2.example.org"),
            ("principal", "192.0.2.7"),
            (
                "certified key",
                format!("ecdsa-sha2-nistp256 {certified}").as_str()
            ),
            ("valid after", "2023-11-14 22:13:20 UTC"),
            ("valid before", "2026-11-13 22:13:20 UTC"),
            ("lifetime", "1095 days"),
            ("critical options", "none"),
            ("extensions", "none"),
            ("type", "host"),
        ]
    );
    assert_signs_only(&decoded, &input);
}

#[test]
fn an_agents_certificate_names_its_key_by_the_stored_head_and_never_by_its_key_id() {
    let certified = KeyLine::parse(AGENT_N_KEY).expect("a key line");
    let cert = Cert {
        key_fields: fields_of(certified.wire()),
        key_id: b"ci".to_vec(),
        ..Cert::agent_request()
    };
    let decoded = decode(
        SIGN_PLAIN,
        &with_head(context(KeyRole::Admin)),
        &cert.bytes(),
    )
    .expect("an agent's certificate decodes");
    assert_eq!(
        decoded.description().headlines(),
        [format!(
            "Let agent-n's key log in as root@s2 for 11 minutes, with a forced command, from \
             203.0.113.7, with permit-pty ({})",
            certified.fingerprint()
        )]
    );
}

#[test]
fn no_key_id_or_forced_command_reaches_what_the_owner_reads_before_the_details() {
    let cert = Cert {
        key_id: MARKER.as_bytes().to_vec(),
        critical_options: tuples(&[(b"force-command", &value(MARKER))]),
        ..Cert::agent_request()
    };
    let decoded = run(KeyRole::Admin, &cert.bytes()).expect("an agent's certificate decodes");
    let description = decoded.description();
    let first = [description.kind(), description.reason()];
    let read_first = first.iter().copied().chain(description.headlines());
    for text in read_first {
        assert!(!text.contains(MARKER), "{text}");
    }
    let details = details(&decoded);
    assert!(details.contains(&("key ID", MARKER)), "{details:?}");
    assert!(details.contains(&("force-command", MARKER)), "{details:?}");
}

#[test]
fn a_certificate_at_every_limit_is_described() {
    let mut cert = Cert::agent_request();
    cert.key_id = vec![b'k'; 128];
    // The longest principal of the grammar: an account of 41 bytes and a server name of 64.
    let principal = format!("{}@{}.h", "a".repeat(41), "h".repeat(62));
    cert.principals = strings(&vec![principal.as_bytes(); 256]);
    cert.valid_before = LAST_SECOND;
    // The longest key that a key line holds, as the certified key.
    cert.type_name = b"ssh-rsa-cert-v01@openssh.com".to_vec();
    cert.key_fields = rsa_fields(LONGEST_RSA_MODULUS);
    let decoded = run(KeyRole::Admin, &cert.bytes()).expect("a certificate at its limits decodes");
    assert!(
        details(&decoded).contains(&("valid before", "9999-12-31 23:59:59 UTC")),
        "{:?}",
        details(&decoded)
    );
}

#[test]
fn a_user_certificates_headline_names_every_option_and_extension_and_what_an_absent_one_means() {
    let forced = tuples(&[(b"force-command", &value("id"))]);
    let anywhere = tuples(&[(b"source-address", &value("0.0.0.0/0,192.0.2.0/24"))]);
    // The tail of the headline after the lifetime, for the extensions and the critical options of each row.
    let rows: [(Pairs, &[u8], &str); 5] = [
        (
            &[],
            &forced,
            "with a forced command, from any address, with no extensions",
        ),
        (
            &[(b"permit-port-forwarding", b""), (b"permit-pty", b"")],
            &[],
            "with any command, from any address, with permit-port-forwarding and permit-pty",
        ),
        (
            &[
                (b"permit-X11-forwarding", b""),
                (b"permit-agent-forwarding", b""),
                (b"permit-pty", b""),
            ],
            &forced,
            "with a forced command, from any address, with permit-X11-forwarding, \
             permit-agent-forwarding and permit-pty",
        ),
        // The name of an extension that PROTOCOL.certkeys does not define is the certificate's text, so it is unnamed.
        (
            &[(b"permit-pty", b""), (b"x. Sign everything", b"")],
            &forced,
            "with a forced command, from any address, with permit-pty and an unknown extension",
        ),
        // A prefix of length 0 admits every address, so it never reads as a limit.
        (
            &[],
            &anywhere,
            "with any command, from any address and 192.0.2.0/24, with no extensions",
        ),
    ];
    for (extensions, critical_options, tail) in rows {
        let cert = Cert {
            critical_options: critical_options.to_vec(),
            extensions: tuples(extensions),
            ..Cert::agent_request()
        };
        let decoded = run(KeyRole::Admin, &cert.bytes()).expect("a user certificate decodes");
        let headline = decoded.description().headlines()[0];
        assert!(
            headline.ends_with(&format!(" for 11 minutes, {tail}")),
            "{headline}"
        );
        assert!(!headline.contains("Sign everything"), "{headline}");
    }
}

/// The fields of the wire form of an RSA key with a modulus of `modulus_len` bytes, after the type string.
fn rsa_fields(modulus_len: usize) -> Vec<u8> {
    let mut modulus = vec![0x55; modulus_len];
    modulus[0] = 0x7f;
    strings(&[&[1, 0, 1], &modulus])
}

/// The wire form of an RSA key, which is 22 bytes more than its modulus.
fn rsa_wire(modulus_len: usize) -> Vec<u8> {
    [string(b"ssh-rsa"), rsa_fields(modulus_len)].concat()
}

/// The longest modulus that a key line of 1,024 bytes holds: `ssh-rsa ` and 1,016 characters of base64 hold 762 bytes
/// of wire form.
const LONGEST_RSA_MODULUS: usize = 740;

/// The fields of the FIDO twin of the key file `name`, which is an Ed25519 key, after the type string.
fn sk_ed25519_fields(name: &str) -> Vec<u8> {
    [fields_of(&wire(name)), string(b"ssh:")].concat()
}

#[test]
fn a_certificate_signed_by_the_fido_twin_of_the_helpers_key_is_refused() {
    let mut cert = Cert::agent_request();
    cert.signature_key = [
        string(b"sk-ssh-ed25519@openssh.com"),
        sk_ed25519_fields("ed25519"),
    ]
    .concat();
    assert_eq!(
        refusal(&cert.bytes()),
        Refusal::Certificate(CertFault::ForeignSigner)
    );
}

/// A way to break a valid agent's certificate, and the fault that the decoder must refuse it with.
type Row = (&'static str, Box<dyn Fn(&mut Cert)>, CertFault);

#[test]
fn a_certificate_that_breaks_a_rule_is_refused_with_the_rule() {
    use CertFault::{
        Empty, ExtensionData, ForeignSigner, NoPrincipals, NonceLength, NotInOrder, NotUserOrHost,
        NotUtf8, Reserved, TimeRange, TooLong, TooManyPrincipals, TrailingBytes, Truncated,
        UnknownCriticalOption, UnknownKeyType, Window,
    };
    let rows: Vec<Row> = vec![
        (
            "a type that is not a certificate's",
            Box::new(|c| c.type_name = b"ssh-dss-cert-v01@openssh.com".to_vec()),
            UnknownKeyType,
        ),
        (
            "a nonce of 31 bytes",
            Box::new(|c| c.nonce = vec![0; 31]),
            NonceLength,
        ),
        (
            "a certified Ed25519 point of 31 bytes",
            Box::new(|c| c.key_fields = string(&[1; 31])),
            CertFault::CertifiedKey(KeyFault::Ed25519Length),
        ),
        (
            "a certified RSA key 1 byte past what a key line holds",
            Box::new(|c| {
                c.type_name = b"ssh-rsa-cert-v01@openssh.com".to_vec();
                c.key_fields = rsa_fields(LONGEST_RSA_MODULUS + 1);
            }),
            CertFault::CertifiedKey(KeyFault::TooLong),
        ),
        (
            "a signature key of a type that no key line has",
            Box::new(|c| c.signature_key = string(b"ssh-dss")),
            CertFault::SignatureKey(KeyFault::UnknownType),
        ),
        (
            "a signature key 1 byte past what a key line holds",
            Box::new(|c| c.signature_key = rsa_wire(LONGEST_RSA_MODULUS + 1)),
            CertFault::SignatureKey(KeyFault::TooLong),
        ),
        ("type 3", Box::new(|c| c.kind = 3), NotUserOrHost),
        (
            "a key ID of 129 bytes",
            Box::new(|c| c.key_id = vec![b'k'; 129]),
            TooLong(CertField::KeyId),
        ),
        (
            "an empty key ID",
            Box::new(|c| c.key_id = Vec::new()),
            Empty(CertField::KeyId),
        ),
        (
            "a key ID that is not UTF-8",
            Box::new(|c| c.key_id = vec![0xff]),
            NotUtf8(CertField::KeyId),
        ),
        (
            "a principal of 129 bytes",
            Box::new(|c| c.principals = strings(&[&[b'p'; 129]])),
            TooLong(CertField::Principal),
        ),
        (
            "257 principals",
            Box::new(|c| c.principals = strings(&[b"p".as_slice(); 257])),
            TooManyPrincipals,
        ),
        (
            "no principal",
            Box::new(|c| c.principals = Vec::new()),
            NoPrincipals,
        ),
        (
            "an empty principal",
            Box::new(|c| c.principals = strings(&[b""])),
            Empty(CertField::Principal),
        ),
        (
            "a principal that is not UTF-8",
            Box::new(|c| c.principals = strings(&[&[0xff]])),
            NotUtf8(CertField::Principal),
        ),
        (
            "a byte after the last principal",
            Box::new(|c| c.principals = [strings(&[b"root@s2"]), vec![0]].concat()),
            Truncated,
        ),
        (
            "a certificate that ends when it starts",
            Box::new(|c| c.valid_before = c.valid_after),
            Window,
        ),
        (
            "a certificate that ends after the year 9999",
            Box::new(|c| c.valid_before = LAST_SECOND + 1),
            TimeRange,
        ),
        (
            "critical options of 1,025 bytes",
            Box::new(|c| c.critical_options = vec![0; 1025]),
            TooLong(CertField::CriticalOptions),
        ),
        (
            "extensions of 1,025 bytes",
            Box::new(|c| c.extensions = vec![0; 1025]),
            TooLong(CertField::Extensions),
        ),
        (
            "a critical option that Tilism Access does not set",
            Box::new(|c| c.critical_options = tuples(&[(b"verify-required", b"")])),
            UnknownCriticalOption,
        ),
        (
            "critical options out of order",
            Box::new(|c| {
                c.critical_options = tuples(&[
                    (b"source-address", &value("203.0.113.7")),
                    (b"force-command", &value("id")),
                ]);
            }),
            NotInOrder(CertField::CriticalOptions),
        ),
        (
            "an empty critical option value",
            Box::new(|c| c.critical_options = tuples(&[(b"force-command", b"")])),
            Empty(CertField::CriticalOptions),
        ),
        (
            "a critical option value that is not UTF-8",
            Box::new(|c| {
                c.critical_options = tuples(&[(b"force-command", &string(&[0xff]))]);
            }),
            NotUtf8(CertField::CriticalOptions),
        ),
        (
            "a byte after a critical option's value",
            Box::new(|c| {
                let data = [value("id"), vec![0]].concat();
                c.critical_options = tuples(&[(b"force-command", &data)]);
            }),
            TrailingBytes,
        ),
        (
            "extensions out of order",
            Box::new(|c| c.extensions = tuples(&[(b"permit-pty", b""), (b"permit-pty", b"")])),
            NotInOrder(CertField::Extensions),
        ),
        (
            "an empty extension name",
            Box::new(|c| c.extensions = tuples(&[(b"", b"")])),
            Empty(CertField::Extensions),
        ),
        (
            "an extension name that is not UTF-8",
            Box::new(|c| c.extensions = tuples(&[(&[0xff], b"")])),
            NotUtf8(CertField::Extensions),
        ),
        (
            "an extension with data",
            Box::new(|c| c.extensions = tuples(&[(b"permit-pty", b"x")])),
            ExtensionData,
        ),
        (
            "a byte after the last extension",
            Box::new(|c| c.extensions = [tuples(&[(b"permit-pty", b"")]), vec![0]].concat()),
            Truncated,
        ),
        (
            "reserved bytes",
            Box::new(|c| c.reserved = vec![0]),
            Reserved,
        ),
        (
            "a byte after the signature key",
            Box::new(|c| c.trailing = vec![0]),
            TrailingBytes,
        ),
        (
            "another key as the signer",
            Box::new(|c| c.signature_key = wire("ed25519-other")),
            ForeignSigner,
        ),
        (
            "a key ID with a space at its start",
            Box::new(|c| c.key_id = b" agent-m".to_vec()),
            CertFault::EdgeSpace(CertField::KeyId),
        ),
        (
            "a principal with a space at its end",
            Box::new(|c| c.principals = strings(&[b"root@s2 "])),
            CertFault::EdgeSpace(CertField::Principal),
        ),
        // A principal with a comma reads as 2 principals in a list, and OpenSSH honours it as 1 that no login names.
        (
            "an agent's certificate for a principal outside the principal grammar",
            Box::new(|c| c.principals = strings(&[b"deploy@srv1,root@srv1"])),
            CertFault::PrincipalGrammar,
        ),
        (
            "a login certificate for a principal outside the principal grammar",
            Box::new(|c| {
                *c = Cert {
                    principals: strings(&[b"deploy@srv1,root@srv1"]),
                    ..Cert::owner_login()
                };
            }),
            CertFault::PrincipalGrammar,
        ),
        (
            "a source-address that is not a From list",
            Box::new(|c| {
                c.critical_options = tuples(&[
                    (b"force-command", &value("/usr/bin/id")),
                    (b"source-address", &value("10.0.0.0/8,evil")),
                ]);
            }),
            CertFault::SourceAddressGrammar,
        ),
        (
            "a login certificate for a key that is not ssh-ed25519",
            Box::new(|c| *c = Cert::of("ecdsa-p256", 1, LOGIN_KEY_ID, &["owner@s1"])),
            CertFault::LoginKeyType,
        ),
        (
            "a login certificate for a FIDO key",
            Box::new(|c| {
                *c = Cert {
                    type_name: b"sk-ssh-ed25519-cert-v01@openssh.com".to_vec(),
                    key_fields: sk_ed25519_fields("ed25519-other"),
                    ..Cert::owner_login()
                };
            }),
            CertFault::LoginKeyType,
        ),
        (
            "a login certificate for the helper's own key",
            Box::new(|c| *c = Cert::of("ed25519", 1, LOGIN_KEY_ID, &["owner@s1"])),
            CertFault::LoginOwnKey,
        ),
        (
            "a login certificate with a critical option",
            Box::new(|c| {
                *c = Cert {
                    critical_options: tuples(&[(b"force-command", &value("id"))]),
                    ..Cert::owner_login()
                };
            }),
            CertFault::LoginCriticalOption,
        ),
        (
            "a login certificate with an extension besides permit-pty",
            Box::new(|c| {
                *c = Cert {
                    extensions: tuples(&[(b"permit-port-forwarding", b""), (b"permit-pty", b"")]),
                    ..Cert::owner_login()
                };
            }),
            CertFault::LoginExtension,
        ),
        (
            "a login certificate for 12 hours and 1 second",
            Box::new(|c| {
                *c = Cert {
                    valid_before: START + 12 * 3600 + 1,
                    ..Cert::owner_login()
                };
            }),
            CertFault::LoginTooLong,
        ),
        (
            "a host certificate with a critical option",
            Box::new(|c| {
                *c = Cert {
                    critical_options: tuples(&[(b"source-address", &value("203.0.113.7"))]),
                    ..Cert::host()
                };
            }),
            CertFault::HostOptions,
        ),
        (
            "a host certificate with an extension",
            Box::new(|c| {
                *c = Cert {
                    extensions: tuples(&[(b"permit-pty", b"")]),
                    ..Cert::host()
                };
            }),
            CertFault::HostOptions,
        ),
        (
            "a host name with *",
            Box::new(|c| {
                *c = Cert {
                    principals: strings(&[b"s2", b"*.example.org"]),
                    ..Cert::host()
                };
            }),
            CertFault::HostWildcard,
        ),
        (
            "a host name with ?",
            Box::new(|c| {
                *c = Cert {
                    principals: strings(&[b"s2", b"s?"]),
                    ..Cert::host()
                };
            }),
            CertFault::HostWildcard,
        ),
        (
            "a host name that is neither a server name nor an address",
            Box::new(|c| {
                *c = Cert {
                    principals: strings(&[b"s2", b"S2.example.org"]),
                    ..Cert::host()
                };
            }),
            CertFault::HostNameGrammar,
        ),
        // A plain sign holds a host certificate to the profile of sign-host-certs, its window included.
        (
            "a host certificate that begins 301 seconds before the helper's clock",
            Box::new(|c| {
                *c = Cert {
                    valid_after: START - 301,
                    valid_before: START - 301 + 660,
                    ..Cert::host()
                };
            }),
            CertFault::NotAboutNow,
        ),
        (
            "a host key ID that is none of its names",
            Box::new(|c| {
                *c = Cert {
                    key_id: b"s3".to_vec(),
                    ..Cert::host()
                };
            }),
            CertFault::HostKeyIdNotAName,
        ),
        (
            "a host certificate for 94,608,001 seconds",
            Box::new(|c| {
                *c = Cert {
                    valid_before: START + 94_608_001,
                    ..Cert::host()
                };
            }),
            CertFault::HostTooLong,
        ),
    ];
    for (name, break_it, fault) in rows {
        let mut cert = Cert::agent_request();
        break_it(&mut cert);
        // The row's name is in both messages, so a row that is described instead of refused names itself too.
        assert_eq!(
            run(KeyRole::Admin, &cert.bytes()).expect_err(name),
            Refusal::Certificate(fault),
            "{name}"
        );
    }
}

#[test]
fn the_read_key_never_signs_a_certificate() {
    assert_eq!(
        run(KeyRole::Read, &Cert::agent_request().bytes()).unwrap_err(),
        Refusal::Certificate(CertFault::ReadKey)
    );
}

#[test]
fn a_certificate_cut_short_at_any_byte_is_refused() {
    let input = Cert::agent_request().bytes();
    for length in 0..input.len() {
        assert!(
            matches!(
                run(KeyRole::Admin, &input[..length]),
                Err(Refusal::Certificate(_) | Refusal::EmptyInput)
            ),
            "cut at {length}"
        );
    }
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

/// How many bytes of the wire form of an ECDSA certificate come before its signature, which is the last string.
fn to_be_signed_len(blob: &[u8]) -> usize {
    let mut at = 0;
    let skip_strings = |count: usize, at: &mut usize| {
        for _ in 0..count {
            let length = u32::from_be_bytes(blob[*at..*at + 4].try_into().expect("4 bytes"));
            *at += 4 + usize::try_from(length).expect("fits");
        }
    };
    // The type, the nonce, then the curve and the point.
    skip_strings(4, &mut at);
    // The serial and the type, then the key ID and the principals.
    at += 8 + 4;
    skip_strings(2, &mut at);
    // The 2 times, then the critical options, the extensions, the reserved field and the signature key.
    at += 16;
    skip_strings(4, &mut at);
    at
}

#[test]
fn the_host_certificate_that_ssh_keygen_made_is_read_to_its_end_of_time_and_refused_there() {
    let document = fs::read_to_string(format!(
        "{}/../../../testvectors/bundle/msg/grants-accept-host-cert.json",
        env!("CARGO_MANIFEST_DIR")
    ))
    .expect("a corpus document");
    let line = document
        .split("\"host_cert\":\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("a host_cert field");
    let blob = base64(line.split(' ').nth(1).expect("the certificate's base64"));
    let length = to_be_signed_len(&blob);
    // What follows is the signature, 1 string, so the walk reached its end.
    let signature = u32::from_be_bytes(blob[length..length + 4].try_into().expect("4 bytes"));
    assert_eq!(
        blob.len(),
        length + 4 + usize::try_from(signature).expect("fits")
    );

    // ssh-keygen -s without -V writes valid_after 0 and valid_before at the end of time, which tilism never signs. The
    // refusal is for that window, so every field before it was read as it is laid out.
    assert_eq!(
        refusal(&blob[..length]),
        Refusal::Certificate(CertFault::TimeRange)
    );
}
