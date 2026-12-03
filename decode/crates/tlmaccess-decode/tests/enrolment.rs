//! `decode` of the 3 documents that the owner's admin key signs to enrol something: the host key document, the agent
//! invite and the key handle document, driven with the stdin of `sign --message-stdin` through the public entry point.
//!
//! The corpus of `testvectors/` holds none of these documents (hostreport.md, agentdoc.md and policydoc.md say so), so
//! the accepted documents are the examples that the spec files show, read from the spec itself, and the refused ones are
//! built here from the same fields. #374's vectors, built by the Go core, will replace the built ones.
// The refusal table and the largest documents are long on purpose, as 1 table and 1 test each.
#![allow(clippy::too_many_lines)]

mod common;
mod stdin;

use std::fs;

use common::commits;
use stdin::string;
use tlmaccess_decode::{Context, Decoded, KeyLine, KeyRole, Refusal, Subcommand, decode};

const HOST_KEY: &str = "tlmaccess-host-key";
const AGENT_INVITE: &str = "tlmaccess-agent-invite";
const KEY_HANDLE: &str = "tlmaccess-key-handle";

/// 2^53 - 1, the largest number that a document may hold.
const MAX_NUMBER: u64 = (1 << 53) - 1;
/// A host name of 64 bytes, the longest there is.
const HOST_64: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.aaaaaaaaaaaaaaaaaaaaaaaaaaaaa.aa";

/// The admin key that signs every document here. These documents don't name the signer, so any corpus key will do.
fn admin_key() -> KeyLine {
    let line = fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../testvectors/keys/ed25519.pub"
    ))
    .expect("the corpus key file");
    KeyLine::parse(line.trim()).expect("a corpus key line")
}

fn decode_document(namespace: &str, document: &[u8]) -> Result<Decoded, Refusal> {
    decode(
        Subcommand::Sign {
            message_stdin: true,
        },
        // No enrolment document holds a time that the helper's clock bounds.
        &Context::new(KeyRole::Admin, &admin_key(), 0),
        &stdin::stdin(namespace, document),
    )
}

/// A line for each document that `decode` refused, which is none when every document is accepted. A document is a name
/// for the line, a namespace and the bytes.
fn refused<'a>(documents: impl IntoIterator<Item = (&'a str, &'a str, Vec<u8>)>) -> Vec<String> {
    documents
        .into_iter()
        .filter_map(|(name, namespace, document)| {
            decode_document(namespace, &document)
                .err()
                .map(|refusal| format!("{name}: {refusal}"))
        })
        .collect()
}

fn testvectors(path: &str) -> String {
    format!("{}/../../../{path}", env!("CARGO_MANIFEST_DIR"))
}

/// The key line in the corpus file `path` of `testvectors/`.
fn key_line(path: &str) -> String {
    fs::read_to_string(testvectors(&format!("testvectors/{path}")))
        .expect("a corpus key")
        .trim()
        .to_owned()
}

/// The first JSON example that the spec file shows after the heading, which is the document that the section describes.
fn spec_example(file: &str, heading: &str) -> Vec<u8> {
    let spec = fs::read_to_string(testvectors(&format!("spec/{file}"))).expect("a spec file");
    let section = spec
        .split_once(&format!("\n{heading}\n"))
        .expect("the section")
        .1;
    let example = section.split_once("```json\n").expect("an example").1;
    example
        .split_once("\n```")
        .expect("the end of the example")
        .0
        .as_bytes()
        .to_vec()
}

/// The v0.2 agent invite of pairing.md's worked examples. agentdoc.md's own example is the v0.1 form, which has no
/// `commits` and which a v0.2 reader refuses.
fn pairing_agent_invite() -> Vec<u8> {
    let spec = fs::read_to_string(testvectors("spec/pairing.md")).expect("pairing.md");
    spec.lines()
        .find(|line| line.starts_with(r#"{"agent":"agent-m","commits":"#))
        .expect("the example")
        .as_bytes()
        .to_vec()
}

// The documents are built from their fields in the order that canonical JSON writes them, which is the order of the
// spec's tables, so a row of the refusal table changes 1 field of a document that is otherwise accepted.

type Fields = Vec<(&'static str, String)>;

/// What a row of the refusal table changes, the namespace and the bytes of the document.
type Case = (&'static str, &'static str, Vec<u8>);

/// A JSON string with the escapes that canonical JSON writes.
fn quoted(text: &str) -> String {
    let mut out = String::from("\"");
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

fn object(fields: &Fields) -> Vec<u8> {
    let members: Vec<String> = fields
        .iter()
        .map(|(name, value)| format!("\"{name}\":{value}"))
        .collect();
    format!("{{{}}}", members.join(",")).into_bytes()
}

/// `fields` with the value of `name` replaced. A name that no field has is a mistake of the test.
fn with(mut fields: Fields, name: &str, value: String) -> Fields {
    let field = fields
        .iter_mut()
        .find(|(field, _)| *field == name)
        .expect("a field of the document");
    field.1 = value;
    fields
}

fn without(mut fields: Fields, name: &str) -> Fields {
    let before = fields.len();
    fields.retain(|(field, _)| *field != name);
    assert_eq!(fields.len() + 1, before, "no field {name}");
    fields
}

fn host_key_fields() -> Fields {
    vec![
        ("host", quoted("s2")),
        ("key", quoted(&key_line("keys/ed25519.pub"))),
        ("tenant", quoted("0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74")),
        ("ts", "1700000000".to_owned()),
    ]
}

const TENANT_UUID: &str = "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77";
/// What a screen shows of `TENANT_UUID`: its first 8 hex digits.
const ACCOUNT_NAME: &str = "0b9c7a0e";

fn invite_fields() -> Fields {
    vec![
        ("agent", quoted("agent-m")),
        ("commits", commits(&["laptop", "phone"])),
        ("expires", "1700000900".to_owned()),
        ("invite_id", quoted(&"1f".repeat(16))),
        ("invite_key", quoted(&key_line("keys/ed25519-other.pub"))),
        ("tenant", quoted(TENANT_UUID)),
        ("ts", "1700000000".to_owned()),
    ]
}

fn handle_key() -> String {
    key_line("sshsig/pub/sk-ecdsa-sha512-authored.pub")
}

/// The wire form of the key on a key line, which is the base64 of its second word.
fn wire_of(line: &str) -> Vec<u8> {
    let encoded = line.split(' ').nth(1).expect("a key line has a key");
    let (mut out, mut accumulator, mut bits) = (Vec::new(), 0_u32, 0_u32);
    for byte in encoded.bytes().filter(|byte| *byte != b'=') {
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

fn base64_of(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let group = chunk
            .iter()
            .fold(0_u32, |group, byte| (group << 8) | u32::from(*byte))
            << (8 * (3 - chunk.len()));
        for position in 0..4 {
            if position <= chunk.len() {
                let index = usize::try_from(group >> (18 - 6 * position) & 63).expect("6 bits");
                out.push(char::from(ALPHABET[index]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The parts of the bytes of an OpenSSH private key file, each of which a row of the refusal table may change.
struct KeyFile<'a> {
    magic: &'a [u8],
    cipher: &'a [u8],
    kdf: &'a [u8],
    options: Vec<u8>,
    keys: u32,
    public_key: Vec<u8>,
    encrypted: usize,
    trailing: &'a [u8],
}

/// The options of the bcrypt derivation: a salt and a number of rounds.
fn options(salt: usize, rounds: u32, trailing: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    string(&mut out, &vec![7; salt]);
    out.extend_from_slice(&rounds.to_be_bytes());
    out.extend_from_slice(trailing);
    out
}

/// A file that the rules accept for `public_key`: `ssh-keygen -t ecdsa-sk -a 100` writes this header. The encrypted
/// section of 32 bytes makes the base64 end in padding.
fn key_file(public_key: Vec<u8>) -> KeyFile<'static> {
    KeyFile {
        magic: b"openssh-key-v1\0",
        cipher: b"aes256-ctr",
        kdf: b"bcrypt",
        options: options(16, 100, b""),
        keys: 1,
        public_key,
        encrypted: 32,
        trailing: b"",
    }
}

impl KeyFile<'_> {
    fn bytes(&self) -> Vec<u8> {
        let mut out = self.magic.to_vec();
        for field in [self.cipher, self.kdf, &self.options] {
            string(&mut out, field);
        }
        out.extend_from_slice(&self.keys.to_be_bytes());
        string(&mut out, &self.public_key);
        string(&mut out, &vec![0x5a; self.encrypted]);
        out.extend_from_slice(self.trailing);
        out
    }
}

/// The text that `ssh-keygen` writes for a key file, with `width` characters to a line of base64.
fn handle_text(file: &[u8], width: usize) -> String {
    let encoded = base64_of(file);
    let mut text = String::from("-----BEGIN OPENSSH PRIVATE KEY-----\n");
    for line in encoded.as_bytes().chunks(width) {
        text.push_str(std::str::from_utf8(line).expect("ASCII"));
        text.push('\n');
    }
    text.push_str("-----END OPENSSH PRIVATE KEY-----\n");
    text
}

fn handle_fields_for(file: &KeyFile<'_>) -> Fields {
    vec![
        ("handle", quoted(&handle_text(&file.bytes(), 70))),
        ("key", quoted(&handle_key())),
        ("label", quoted("backup-1")),
        ("tenant", quoted("0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74")),
        ("ts", "1700000000".to_owned()),
    ]
}

fn handle_fields() -> Fields {
    handle_fields_for(&key_file(wire_of(&handle_key())))
}

/// `text` with the first `from` replaced by `to`, which must be there.
fn replaced(text: &str, from: &str, to: &str) -> String {
    assert!(text.contains(from), "the text has no {from:?}");
    text.replacen(from, to, 1)
}

/// The handle of a document as a row of the refusal table changes the text of the handle.
fn handle_text_row(change: impl Fn(&str) -> String) -> Fields {
    let good = handle_text(&key_file(wire_of(&handle_key())).bytes(), 70);
    with(handle_fields(), "handle", quoted(&change(&good)))
}

/// The handle of a document whose file a row of the refusal table has changed.
fn handle_file_row(change: impl Fn(&mut KeyFile<'_>)) -> Fields {
    let mut file = key_file(wire_of(&handle_key()));
    change(&mut file);
    handle_fields_for(&file)
}

#[test]
fn a_host_key_document_is_described_by_its_server_and_the_fingerprint_of_its_key() {
    let document = spec_example("hostreport.md", "## The host key document");
    let decoded = decode_document(HOST_KEY, &document).expect("the spec's example decodes");
    let description = decoded.description();
    let fingerprint = "SHA256:9TVAGAV8pMvfSP6GRl7nL1CiE/CFzAQmr3r3aMP5N1Q";
    // The headline names the server, and the fingerprint is open beside it.
    let headline = format!("Trust reports from s2 signed by its host key ({fingerprint})");
    assert_eq!(description.reason(), format!("t{}", &headline[1..]));
    assert_eq!(description.kind(), "Host key");
    assert_eq!(description.headlines(), [headline.as_str()]);
    assert_eq!(description.change(), None);
    assert_eq!(
        details(&decoded),
        [
            ("server", "s2"),
            ("key fingerprint", fingerprint),
            ("key type", "ssh-ed25519"),
            ("tenant", "0b1f4c9e"),
            ("signed at", "2023-11-14 22:13:20 UTC"),
        ]
    );
    assert_signs_only_the_preimage(&decoded, HOST_KEY, &document);
}

#[test]
fn an_agent_invite_is_described_by_the_fingerprint_of_its_key_and_how_long_it_lives() {
    let document = pairing_agent_invite();
    let decoded = decode_document(AGENT_INVITE, &document).expect("the spec's example decodes");
    let fingerprint = "SHA256:fe85JkIjo8VPe+XqXJGH5Mau1EMFdK1OdKvJUFicyA8";
    assert_eq!(
        decoded.description().reason(),
        "let whoever holds the join token add agent agent-m until 2023-11-14 22:28:20 UTC"
    );
    assert_eq!(decoded.description().kind(), "Agent invite");
    assert_eq!(
        decoded.description().headlines(),
        ["Let whoever holds the join token add agent agent-m until 2023-11-14 22:28:20 UTC"]
    );
    assert_eq!(decoded.description().change(), None);
    assert_eq!(
        details(&decoded),
        [
            ("agent", "agent-m"),
            ("valid for", "15 minutes"),
            (
                "devices of the invite's seal, as the invite says",
                "laptop, phone"
            ),
            ("expires", "2023-11-14 22:28:20 UTC"),
            ("invite id", "1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f"),
            ("invite key fingerprint", fingerprint),
            ("tenant", ACCOUNT_NAME),
            ("signed at", "2023-11-14 22:13:20 UTC"),
        ]
    );
    assert_signs_only_the_preimage(&decoded, AGENT_INVITE, &document);
}

#[test]
fn a_key_handle_document_is_described_by_the_label_and_the_fingerprint_of_its_backup_key() {
    let document = spec_example("policydoc.md", "## The key handle document");
    let decoded = decode_document(KEY_HANDLE, &document).expect("the spec's example decodes");
    let fingerprint = "SHA256:8lqqR3x7q4l83OrYFppznZBRqzjArFE4z2MssDlOErc";
    // No policy is stored, so no head names the key, and its label is the document's, which names no key.
    let headline = format!("Keep the key handle of the key {fingerprint} at your coordinator");
    assert_eq!(
        decoded.description().reason(),
        format!("k{}", &headline[1..])
    );
    assert_eq!(decoded.description().headlines(), [headline.as_str()]);
    assert_eq!(decoded.description().kind(), "Key handle");
    assert_eq!(decoded.description().change(), None);
    assert_eq!(
        details(&decoded),
        [
            ("label", "backup-1"),
            ("key fingerprint", fingerprint),
            ("tenant", "0b1f4c9e"),
            ("signed at", "2023-11-14 22:13:20 UTC"),
        ]
    );
    assert_signs_only_the_preimage(&decoded, KEY_HANDLE, &document);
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

const CANONICAL: &str = "the bytes are not the canonical form of a JSON object";
const UNKNOWN_FIELD: &str = "the document has a field that its type does not have";
const MISSING_FIELD: &str = "the document lacks a field that its type requires";
const OVER_CAP: &str = "the document is over a size cap";
const TENANT_NAME: &str = "the tenant is not a UUID in its 1 spelling";
const KEY_LINE: &str = "the key is not exactly 1 public key in its 1 spelling";
const INVITE_KEY_LINE: &str = "the invite_key is not exactly 1 public key in its 1 spelling";
const INVITE_KEY_TYPE: &str = "the invite_key is not an ssh-ed25519 key";
const AGENT_NAME: &str = "the agent is not an account name other than owner and owner-login";
const EXPIRES: &str = "expires is not 1 to 3,600 seconds after ts";
const HANDLE_KEY_TYPE: &str = "the key is not an sk-ecdsa-sha2-nistp256@openssh.com key";
const NOT_A_KEY_FILE: &str = "the handle is not an OpenSSH private key file";
const NOT_ENCRYPTED: &str = "the handle is not encrypted with aes256-ctr and bcrypt";
const OPTIONS: &str =
    "the key derivation options of the handle are not a 16-byte salt and at least 16 rounds";
const NOT_SSH_KEYGEN_TEXT: &str =
    "the handle is not the text that ssh-keygen writes, which is base64 in lines of 70 characters";

#[test]
fn a_document_that_breaks_a_rule_of_its_type_is_refused_by_that_rule() {
    // A row: what it changes, the namespace, the document and the sentence of the rule that must refuse it. Each row
    // breaks 1 rule of a document that is otherwise accepted, so the sentence says which guard fired.
    let host = |name, fields| (name, HOST_KEY, object(&fields));
    let invite = |name, fields| (name, AGENT_INVITE, object(&fields));
    let handle = |name, fields| (name, KEY_HANDLE, object(&fields));
    let a = |count| "a".repeat(count);
    let other_wire = wire_of(&key_line("keys/ed25519.pub"));
    // The last 40 bytes are the encrypted section and 4 bytes of the public key's string before it.
    let good_file = key_file(wire_of(&handle_key())).bytes();
    let rows: Vec<(Case, &str)> = vec![
        // The reader's rules, which each type's schema and caps put in force.
        (
            (
                "host key, not canonical",
                HOST_KEY,
                br#"{"host": "s2"}"#.to_vec(),
            ),
            CANONICAL,
        ),
        (
            host("host key, an unknown field", {
                let mut fields = host_key_fields();
                fields.push(("zone", quoted("a")));
                fields
            }),
            UNKNOWN_FIELD,
        ),
        (
            host(
                "host key, a missing field",
                without(host_key_fields(), "tenant"),
            ),
            MISSING_FIELD,
        ),
        (
            host(
                "host key, over 2,048 bytes",
                with(
                    with(host_key_fields(), "host", quoted(&a(1000))),
                    "tenant",
                    quoted(&a(1000)),
                ),
            ),
            OVER_CAP,
        ),
        (
            host(
                "host key, a string over 1,600 bytes",
                with(host_key_fields(), "tenant", quoted(&a(1700))),
            ),
            OVER_CAP,
        ),
        (
            invite(
                "invite, over 4,096 bytes",
                ["agent", "invite_id", "invite_key", "tenant"]
                    .into_iter()
                    .fold(invite_fields(), |fields, field| {
                        with(fields, field, quoted(&a(1000)))
                    }),
            ),
            OVER_CAP,
        ),
        (
            invite(
                "invite, the v0.1 form, which has no commits",
                without(invite_fields(), "commits"),
            ),
            MISSING_FIELD,
        ),
        (
            invite(
                "invite, a string over 1,024 bytes",
                with(invite_fields(), "agent", quoted(&a(1100))),
            ),
            OVER_CAP,
        ),
        (
            handle(
                "key handle, over 12,288 bytes",
                with(
                    with(handle_fields(), "handle", quoted(&a(8000))),
                    "label",
                    quoted(&a(4400)),
                ),
            ),
            OVER_CAP,
        ),
        (
            handle(
                "key handle, a string over 8,192 bytes",
                with(handle_fields(), "label", quoted(&a(8200))),
            ),
            OVER_CAP,
        ),
        // The host key document.
        (
            host(
                "host key, a host with an upper-case letter",
                with(host_key_fields(), "host", quoted("S2")),
            ),
            "the host is not a server name",
        ),
        (
            host(
                "host key, a tenant that is a host name",
                with(host_key_fields(), "tenant", quoted("a1.example.test")),
            ),
            TENANT_NAME,
        ),
        (
            host(
                "host key, a key that is not a key line",
                with(host_key_fields(), "key", quoted("ssh-ed25519 AAAA")),
            ),
            KEY_LINE,
        ),
        // The agent invite.
        (
            invite(
                "invite, a tenant that is not a UUID",
                with(invite_fields(), "tenant", quoted("home")),
            ),
            "the tenant is not a UUID in its 1 spelling",
        ),
        (
            invite(
                "invite, an invite_id in upper case",
                with(invite_fields(), "invite_id", quoted(&"1F".repeat(16))),
            ),
            "the invite_id is not 32 lower-case hexadecimal digits",
        ),
        (
            invite(
                "invite, an agent that is not an account name",
                with(invite_fields(), "agent", quoted("Agent-M")),
            ),
            AGENT_NAME,
        ),
        (
            invite(
                "invite, an agent called owner",
                with(invite_fields(), "agent", quoted("owner")),
            ),
            AGENT_NAME,
        ),
        (
            invite(
                "invite, expires equal to ts",
                with(invite_fields(), "expires", "1700000000".to_owned()),
            ),
            EXPIRES,
        ),
        (
            invite(
                "invite, expires before ts",
                with(invite_fields(), "expires", "1699999999".to_owned()),
            ),
            EXPIRES,
        ),
        (
            invite(
                "invite, expires 3,601 seconds after ts",
                with(invite_fields(), "expires", "1700003601".to_owned()),
            ),
            EXPIRES,
        ),
        (
            invite(
                "invite, an invite_key that is not a key line",
                with(invite_fields(), "invite_key", quoted("ssh-ed25519 AAAA")),
            ),
            INVITE_KEY_LINE,
        ),
        (
            invite(
                "invite, an invite_key of a plain ECDSA type",
                with(
                    invite_fields(),
                    "invite_key",
                    quoted(&key_line("keys/ecdsa-p256.pub")),
                ),
            ),
            INVITE_KEY_TYPE,
        ),
        (
            invite(
                "invite, an invite_key of the FIDO twin of ssh-ed25519",
                with(
                    invite_fields(),
                    "invite_key",
                    quoted(&key_line("sshsig/pub/sk-ed25519-sha512-authored.pub")),
                ),
            ),
            INVITE_KEY_TYPE,
        ),
        // The key handle document: its names and key, then the text of its file, then the header of the file.
        (
            handle(
                "key handle, a tenant that is a host name",
                with(handle_fields(), "tenant", quoted("a1.example.test")),
            ),
            TENANT_NAME,
        ),
        (
            handle(
                "key handle, a label that is not an account name",
                with(handle_fields(), "label", quoted("Backup")),
            ),
            "the label is not an account name",
        ),
        (
            handle(
                "key handle, a key that is not a key line",
                with(
                    handle_fields(),
                    "key",
                    quoted("sk-ecdsa-sha2-nistp256@openssh.com AAAA"),
                ),
            ),
            KEY_LINE,
        ),
        (
            handle(
                "key handle, a plain ECDSA key",
                with(
                    handle_fields(),
                    "key",
                    quoted(&key_line("keys/ecdsa-p256.pub")),
                ),
            ),
            HANDLE_KEY_TYPE,
        ),
        (
            handle(
                "key handle, the FIDO twin of ssh-ed25519",
                with(
                    handle_fields(),
                    "key",
                    quoted(&key_line("sshsig/pub/sk-ed25519-sha512-authored.pub")),
                ),
            ),
            HANDLE_KEY_TYPE,
        ),
        (
            handle(
                "handle, no begin line",
                with(handle_fields(), "handle", quoted("not a key file")),
            ),
            "the handle does not start with the begin line of an OpenSSH private key",
        ),
        (
            handle(
                "handle, text after the end line",
                handle_text_row(|good| format!("{good}x")),
            ),
            "the handle does not end with the end line of an OpenSSH private key",
        ),
        (
            handle(
                "handle, lines of 71 characters",
                with(
                    handle_fields(),
                    "handle",
                    quoted(&handle_text(&key_file(wire_of(&handle_key())).bytes(), 71)),
                ),
            ),
            NOT_SSH_KEYGEN_TEXT,
        ),
        (
            handle(
                "handle, a CR before a line feed",
                handle_text_row(|good| {
                    let (begin, body) =
                        good.split_at("-----BEGIN OPENSSH PRIVATE KEY-----\n".len());
                    format!("{begin}{}", replaced(body, "\n", "\r\n"))
                }),
            ),
            NOT_SSH_KEYGEN_TEXT,
        ),
        (
            handle(
                "handle, base64 without its padding",
                handle_text_row(|good| replaced(good, "==\n-----END", "\n-----END")),
            ),
            NOT_SSH_KEYGEN_TEXT,
        ),
        (
            handle(
                "handle, a PEM header line",
                handle_text_row(|good| {
                    replaced(good, "KEY-----\n", "KEY-----\nProc-Type: 4,ENCRYPTED\n")
                }),
            ),
            NOT_SSH_KEYGEN_TEXT,
        ),
        (
            handle(
                "handle, no OpenSSH magic",
                handle_file_row(|file| file.magic = b"openssh-key-v2\0"),
            ),
            NOT_A_KEY_FILE,
        ),
        (
            handle(
                "handle, a header cut short",
                with(
                    handle_fields(),
                    "handle",
                    quoted(&handle_text(&good_file[..good_file.len() - 40], 70)),
                ),
            ),
            NOT_A_KEY_FILE,
        ),
        (
            handle(
                "handle, bytes after the encrypted section",
                handle_file_row(|file| file.trailing = b"x"),
            ),
            NOT_A_KEY_FILE,
        ),
        (
            handle(
                "handle, the cipher none beside bcrypt",
                handle_file_row(|file| file.cipher = b"none"),
            ),
            NOT_ENCRYPTED,
        ),
        (
            handle(
                "handle, the key derivation none beside aes256-ctr",
                handle_file_row(|file| file.kdf = b"none"),
            ),
            NOT_ENCRYPTED,
        ),
        (
            handle(
                "handle, a salt of 15 bytes",
                handle_file_row(|file| file.options = options(15, 100, b"")),
            ),
            OPTIONS,
        ),
        (
            handle(
                "handle, 15 rounds",
                handle_file_row(|file| file.options = options(16, 15, b"")),
            ),
            OPTIONS,
        ),
        (
            handle(
                "handle, bytes after the rounds",
                handle_file_row(|file| file.options = options(16, 100, b"x")),
            ),
            OPTIONS,
        ),
        (
            handle("handle, 2 keys", handle_file_row(|file| file.keys = 2)),
            "the handle does not hold exactly 1 key",
        ),
        (
            handle(
                "handle, an empty encrypted section",
                handle_file_row(|file| file.encrypted = 0),
            ),
            "the encrypted section of the handle is not a positive multiple of 16 bytes",
        ),
        (
            handle(
                "handle, an encrypted section of 17 bytes",
                handle_file_row(|file| file.encrypted = 17),
            ),
            "the encrypted section of the handle is not a positive multiple of 16 bytes",
        ),
        (
            handle(
                "handle, another public key than the document's",
                handle_file_row(|file| file.public_key = other_wire.clone()),
            ),
            "the handle holds another public key than the key of the document",
        ),
    ];
    // Every row is run, so that a guard that fails shows all of the rows that it should have refused.
    let failures: Vec<String> = rows
        .into_iter()
        .filter_map(|((name, namespace, document), why)| {
            let want = Err(Refusal::Malformed { namespace, why });
            let got = decode_document(namespace, &document);
            (got != want).then(|| match got {
                Ok(_) => format!("{name}: accepted"),
                Err(refusal) => format!("{name}: {refusal}"),
            })
        })
        .collect();
    assert!(
        failures.is_empty(),
        "rows that their rule did not refuse:\n{}",
        failures.join("\n")
    );
}

#[test]
fn documents_at_the_edge_of_each_rule_are_accepted() {
    let rsa = key_line("keys/rsa-2048.pub");
    let documents = [
        // A host key document takes a key of any type that a key line may have.
        (
            "host key, an RSA key",
            HOST_KEY,
            with(host_key_fields(), "key", quoted(&rsa)),
        ),
        (
            "host key, a ts of 0",
            HOST_KEY,
            with(host_key_fields(), "ts", "0".to_owned()),
        ),
        // A tenant ID has no version or variant checked, so the nil UUID is 1.
        (
            "host key, the nil UUID as the tenant",
            HOST_KEY,
            with(
                host_key_fields(),
                "tenant",
                quoted("00000000-0000-0000-0000-000000000000"),
            ),
        ),
        (
            "handle, the nil UUID as the tenant",
            KEY_HANDLE,
            with(
                handle_fields(),
                "tenant",
                quoted("00000000-0000-0000-0000-000000000000"),
            ),
        ),
        // An invite lives 1 to 3,600 seconds.
        (
            "invite, 1 second",
            AGENT_INVITE,
            with(invite_fields(), "expires", "1700000001".to_owned()),
        ),
        // 3,599 seconds, which reads "59 minutes 59 seconds", is the longest reason of an invite, and its cap is 120.
        (
            "invite, 3,599 seconds",
            AGENT_INVITE,
            with(invite_fields(), "expires", "1700003599".to_owned()),
        ),
        (
            "invite, 3,600 seconds",
            AGENT_INVITE,
            with(invite_fields(), "expires", "1700003600".to_owned()),
        ),
        // A handle with the fewest rounds, the shortest encrypted section and a base64 text with no padding.
        (
            "handle, 16 rounds and 16 bytes",
            KEY_HANDLE,
            handle_file_row(|file| {
                file.options = options(16, 16, b"");
                file.encrypted = 16;
            }),
        ),
    ];
    let refusals = refused(
        documents
            .into_iter()
            .map(|(name, namespace, fields)| (name, namespace, object(&fields))),
    );
    assert!(refusals.is_empty(), "refused:\n{}", refusals.join("\n"));
}

#[test]
fn a_time_past_the_year_9999_is_shown_as_seconds_and_the_document_is_still_accepted() {
    // The spec lets a time be as large as 2^53 - 1, which no calendar of the decoder writes.
    let host_key = |ts: u64| object(&with(host_key_fields(), "ts", ts.to_string()));
    let cases = [
        (0, "1970-01-01 00:00:00 UTC"),
        (253_402_300_799, "9999-12-31 23:59:59 UTC"),
        (
            253_402_300_800,
            "253402300800 s after 1970, past the year 9999",
        ),
        (
            MAX_NUMBER,
            "9007199254740991 s after 1970, past the year 9999",
        ),
    ];
    for (ts, want) in cases {
        let decoded = decode_document(HOST_KEY, &host_key(ts)).expect("a host key document");
        assert_eq!(
            details(&decoded).last(),
            Some(&("signed at", want)),
            "ts {ts}"
        );
    }

    let invite = object(&with(
        with(invite_fields(), "ts", (MAX_NUMBER - 3600).to_string()),
        "expires",
        MAX_NUMBER.to_string(),
    ));
    let decoded = decode_document(AGENT_INVITE, &invite).expect("an invite");
    assert!(
        decoded.description().headlines()[0]
            .ends_with(" until 9007199254740991 s after 1970, past the year 9999"),
        "{}",
        decoded.description().headlines()[0]
    );
    let details = details(&decoded);
    assert!(details.contains(&("valid for", "1 hour")), "{details:?}");
    assert!(
        details.contains(&(
            "signed at",
            "9007199254737391 s after 1970, past the year 9999"
        )),
        "{details:?}"
    );
}

#[test]
fn the_largest_legal_document_of_each_type_is_accepted_and_has_the_length_that_the_spec_gives() {
    let ed25519 = key_line("keys/ed25519.pub");
    let sk_ecdsa = handle_key();

    // hostreport.md: a key whose comment is backslashes, written at 1,599 bytes, and every other text at its cap.
    let host_key = object(&vec![
        ("host", quoted(HOST_64)),
        (
            "key",
            quoted(&format!(
                "{} {}",
                ed25519.rsplit_once(' ').expect("a comment").0,
                "\\".repeat(759)
            )),
        ),
        ("tenant", quoted(TENANT_UUID)),
        ("ts", MAX_NUMBER.to_string()),
    ]);
    assert_eq!(host_key.len(), 1753);

    // agentdoc.md: a key line of 1,024 bytes, 16 entries in commits with each device at 32 bytes, and every other text
    // at its cap.
    let key_of_1024 = format!(
        "{} {}",
        ed25519.rsplit_once(' ').expect("a comment").0,
        "a".repeat(943)
    );
    assert_eq!(key_of_1024.len(), 1024);
    let devices: Vec<String> = (10..26).map(|n| format!("{}{n}", "a".repeat(30))).collect();
    let invite = object(&vec![
        ("agent", quoted(&"a".repeat(32))),
        ("commits", commits(&devices)),
        ("expires", MAX_NUMBER.to_string()),
        ("invite_id", quoted(&"f".repeat(32))),
        ("invite_key", quoted(&key_of_1024)),
        ("tenant", quoted(TENANT_UUID)),
        ("ts", (MAX_NUMBER - 3600).to_string()),
    ]);
    assert_eq!(invite.len(), 3192);

    // policydoc.md: a key line of 1,024 bytes whose comment is backslashes, a handle as long as a string may be written
    // with an encrypted section that is a multiple of 16 bytes, and a label, a tenant ID and a ts at their caps.
    let key_line_1024 = format!("{sk_ecdsa} {}", "\\".repeat(1024 - sk_ecdsa.len() - 1));
    let fields_for = |encrypted: usize| -> Fields {
        let file = KeyFile {
            encrypted,
            ..key_file(wire_of(&sk_ecdsa))
        };
        vec![
            ("handle", quoted(&handle_text(&file.bytes(), 70))),
            ("key", quoted(&key_line_1024)),
            ("label", quoted(&"a".repeat(32))),
            ("tenant", quoted(TENANT_UUID)),
            ("ts", MAX_NUMBER.to_string()),
        ]
    };
    let written_handle = |encrypted: usize| {
        let handle = &fields_for(encrypted)[0].1;
        handle.len() - 2
    };
    let encrypted = (1..=1000)
        .map(|blocks| blocks * 16)
        .take_while(|encrypted| written_handle(*encrypted) <= 8192)
        .last()
        .expect("a handle fits");
    let handle = object(&fields_for(encrypted));
    assert_eq!(handle.len(), 10_165);

    let refusals = refused([
        ("host key", HOST_KEY, host_key),
        ("invite", AGENT_INVITE, invite),
        ("key handle", KEY_HANDLE, handle),
    ]);
    assert!(refusals.is_empty(), "refused:\n{}", refusals.join("\n"));
}
