//! The schemas that the tests of the reader share: the document type of `pkg/bundle` that the decoder of the sync proof will
//! own, and the manifests of the shared corpus. The schemas of the policy document, the grants document and the revocation
//! record are the decoder's own, `tlmaccess_decode::policy::FIELDS`, `tlmaccess_decode::grants::FIELDS` and
//! `tlmaccess_decode::revocation::FIELDS`. Each field list is in UTF-16 order, as `check_schema` requires.
// Each test crate that includes this module uses some of the schemas and not the others.
#![allow(dead_code)]

use std::fmt::Write;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use sha2::{Digest, Sha256};
use tlmaccess_decode::canonical::{Field, Limits, Object, Reason, Schema, read};
use tlmaccess_decode::follow::{Baseline, Origin, Verdict, follow};
use tlmaccess_decode::{BundleHead, BundleStore, Description, KeyLine, PolicyHead};

const STR: Schema = Schema::Str;
const UINT: Schema = Schema::Uint;

// pkg/bundle: the sync proof.
pub static SYNC: [Field; 7] = [
    Field::required("aud", STR),
    Field::required("head_hash", STR),
    Field::required("head_version", UINT),
    Field::required("host", STR),
    Field::required("nonce", STR),
    Field::required("records", STR),
    Field::required("ts", UINT),
];
pub const SYNC_LIMITS: Limits = Limits {
    max_bytes: 1024,
    max_depth: 1,
    max_key: 12,
    max_string: 224,
    max_entries: 7,
    max_values: 8,
    max_held: 4 << 10,
};

// The manifests.
const CASE: [Field; 7] = [
    Field::required("files", Schema::map(&STR)),
    Field::required("id", STR),
    Field::required("namespace", STR),
    Field::optional("openssh", Schema::map(&STR)),
    Field::optional("reason", STR),
    Field::required("source", STR),
    Field::required("want", STR),
];
pub static CASES: [Field; 1] = [Field::required(
    "cases",
    Schema::list(&Schema::Object(&CASE)),
)];
const TEXT: [Field; 2] = [Field::required("id", STR), Field::required("text", STR)];
pub static STRINGS: [Field; 1] = [Field::required(
    "strings",
    Schema::list(&Schema::Object(&TEXT)),
)];
pub const MANIFEST_LIMITS: Limits = Limits {
    max_bytes: 8 << 20,
    max_depth: 6,
    max_key: 64,
    max_string: 8 << 10,
    max_entries: 4096,
    max_values: 512_000,
    max_held: 32 << 20,
};

/// The shared corpus in `testvectors/`.
pub fn corpus() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../testvectors")
}

/// The manifest of 1 family of the corpus, read by the reader under test.
pub fn manifest(family: &str, fields: &'static [Field]) -> Object {
    read_manifest(&corpus().join(family).join("manifest.json"), fields)
}

/// The client strings templates, which live in pkg/texts beside the Go code that fills them, read by the reader under
/// test.
pub fn templates(fields: &'static [Field]) -> Object {
    read_manifest(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../pkg/texts/strings.json"),
        fields,
    )
}

fn read_manifest(path: &Path, fields: &'static [Field]) -> Object {
    let bytes = fs::read(path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    read(&bytes, &MANIFEST_LIMITS, fields).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

/// What the reader charges for `doc`: the smallest `max_held` under which it accepts the document, found by halving.
/// Every other cap of `limits` must hold for the document, since the search treats any `Limit` as the memory bound. It
/// panics on a document that the reader refuses for another reason, or that costs more than 8 times the bound.
pub fn charged(doc: &[u8], fields: &'static [Field], limits: &Limits) -> usize {
    let accepts = |max_held: usize| match read(
        doc,
        &Limits {
            max_held,
            ..*limits
        },
        fields,
    ) {
        Ok(_) => true,
        Err(err) if err.reason() == Reason::Limit => false,
        Err(err) => panic!("the document is not legal: {err}"),
    };
    let (mut low, mut high) = (0, limits.max_held.saturating_mul(8));
    assert!(
        accepts(high),
        "the document costs more than 8 times the bound"
    );
    while low + 1 < high {
        let middle = low + (high - low) / 2;
        if accepts(middle) {
            high = middle;
        } else {
            low = middle;
        }
    }
    high
}

// The builders of documents and keys. They are written apart from the code under test on purpose: a change that makes
// both wrong in the same way is not a thing a shared helper could catch.

/// The text of a key of `testvectors/keys/`.
pub fn corpus_key(name: &str) -> String {
    let path = corpus().join("keys").join(format!("{name}.pub"));
    let line = fs::read_to_string(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    line.trim_end().to_owned()
}

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// The canonical padded base64 of `bytes`.
pub fn base64(bytes: &[u8]) -> String {
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let mut group = [0_u8; 3];
        group[..chunk.len()].copy_from_slice(chunk);
        let bits = u32::from_be_bytes([0, group[0], group[1], group[2]]);
        for position in 0..4 {
            if position <= chunk.len() {
                let index = usize::try_from((bits >> (18 - 6 * position)) & 63).unwrap();
                out.push(char::from(ALPHABET[index]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The bytes of base64 text, which is canonical.
pub fn unbase64(text: &str) -> Vec<u8> {
    let (mut out, mut accumulator, mut count) = (Vec::new(), 0_u32, 0_u32);
    for byte in text.bytes().filter(|byte| *byte != b'=') {
        let value = ALPHABET.iter().position(|c| *c == byte).expect("base64");
        accumulator = (accumulator << 6) | u32::try_from(value).expect("6 bits");
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push(u8::try_from(accumulator >> count).expect("a byte"));
            accumulator &= (1 << count) - 1;
        }
    }
    out
}

/// `bytes` as lower-case hex, 2 digits for each byte.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, byte| {
        write!(out, "{byte:02x}").expect("a write to a string");
        out
    })
}

/// The bytes that lower-case hex digits spell.
///
/// # Errors
///
/// A line that says why `text` is not an even count of lower-case hex digits.
pub fn unhex(text: &str) -> Result<Vec<u8>, String> {
    let digit = |byte: u8| match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(format!("{text:?} is not lower-case hex")),
    };
    if !text.len().is_multiple_of(2) {
        return Err(format!("{text:?} has an odd count of hex digits"));
    }
    text.as_bytes()
        .chunks(2)
        .map(|pair| Ok(digit(pair[0])? << 4 | digit(pair[1])?))
        .collect()
}

/// `sha256:` and the digits of the hash of `bytes`, which is what a `previous` holds.
pub fn hash_text(bytes: &[u8]) -> String {
    format!("sha256:{}", hex(&Sha256::digest(bytes)))
}

/// The fingerprint of a key line, which `ssh-keygen -l` prints.
pub fn fingerprint(line: &str) -> String {
    let wire = unbase64(line.split(' ').nth(1).expect("a key line"));
    format!(
        "SHA256:{}",
        base64(&Sha256::digest(&wire)).trim_end_matches('=')
    )
}

/// An `ssh-ed25519` key line for the point of 32 bytes of `seed`. Ed25519 points are not checked for being on the
/// curve, so any 32 bytes make a key, and each seed makes another one.
pub fn generated_key(seed: u8) -> String {
    let mut wire = Vec::new();
    for field in [b"ssh-ed25519".as_slice(), [seed; 32].as_slice()] {
        wire.extend_from_slice(&u32::try_from(field.len()).unwrap().to_be_bytes());
        wire.extend_from_slice(field);
    }
    format!("ssh-ed25519 {}", base64(&wire))
}

/// The seal key that spells the point of a P-256 key line. Its wire form is the type, the curve and the point, which
/// is the last 65 bytes, and those start at byte 39, a multiple of 3, so that the point's base64 is the last 88
/// characters of the line's.
pub fn seal_key_of(p256_line: &str) -> String {
    let wire = p256_line.split(' ').nth(1).unwrap();
    let seal = &wire[wire.len() - 88..];
    assert!(seal.starts_with('B'), "the point starts with 0x04");
    seal.to_owned()
}

/// The FIDO twin of an `ssh-ed25519` key line: the same point, as an `sk-ssh-ed25519@openssh.com` key.
pub fn fido_twin(line: &str) -> String {
    let mut parts = line.split(' ');
    let wire = unbase64(parts.nth(1).expect("a key line"));
    let point = &wire[wire.len() - 32..];
    let mut twin = Vec::new();
    for field in [
        b"sk-ssh-ed25519@openssh.com".as_slice(),
        point,
        b"ssh:".as_slice(),
    ] {
        twin.extend_from_slice(&u32::try_from(field.len()).unwrap().to_be_bytes());
        twin.extend_from_slice(field);
    }
    format!(
        "sk-ssh-ed25519@openssh.com {} {}",
        base64(&twin),
        parts.next().expect("a comment")
    )
}

/// The key line of the corpus's FIDO P-256 key, whose point is no point of any other corpus key.
pub fn fido_key() -> String {
    let path = corpus().join("sshsig/pub/sk-ecdsa-sha512-authored.pub");
    let line = fs::read_to_string(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    line.trim_end().to_owned()
}

/// The seal key that spells the point of [`fido_key`], which no key of a corpus policy has, so a row can give a read key
/// a seal key that is the point of no key in its document. In the wire form the point is the 65 bytes at offset 54,
/// after the strings of the key type (4 + 34 bytes) and the curve (4 + 8) and the 4 bytes of its own length.
pub fn fido_seal_key() -> String {
    let wire = unbase64(fido_key().split(' ').nth(1).expect("a key line"));
    let point = wire.get(54..119).expect("the point of a FIDO P-256 key");
    assert_eq!(point.first(), Some(&4), "the point starts with 0x04");
    base64(point)
}

/// `text` with each `<kN>` written as the key line `generated_key(N)`.
pub fn with_keys(text: &str) -> String {
    (1..=20).fold(text.to_owned(), |text, seed| {
        text.replace(&format!("<k{seed}>"), &generated_key(seed))
    })
}

/// `text` as a JSON string.
pub fn quoted(text: &str) -> String {
    format!("\"{}\"", text.replace('\n', "\\n").replace('\r', "\\r"))
}

/// The JSON array of the strings.
pub fn strings(items: &[&str]) -> String {
    let items: Vec<String> = items.iter().map(|item| quoted(item)).collect();
    format!("[{}]", items.join(","))
}

/// The JSON of an invite's `commits` with 1 entry for each device, each with the commitment 64 `0`s.
pub fn commits<S: AsRef<str>>(devices: &[S]) -> String {
    let entries: Vec<String> = devices
        .iter()
        .map(|device| {
            format!(
                r#"{{"commit":"{}","device":"{}"}}"#,
                "0".repeat(64),
                device.as_ref()
            )
        })
        .collect();
    format!("[{}]", entries.join(","))
}

/// The store of the bases that a helper holds once `follow` has read `bases`, the grants entries of a signer case's
/// `bases` file, from the baseline `head` (testvectors/README.md, "The signer family"). The case's signatures are the
/// corpus's own, so the second check accepts each one that the first check accepted. It panics on a request that
/// `follow` refuses, since a case's bases pass.
pub fn held_bases(head: PolicyHead, bases: &[u8]) -> Arc<dyn BundleStore> {
    fn good(_: &str, _: &[u8], _: &[u8], _: &KeyLine) -> Verdict {
        Verdict::Good
    }
    let baseline = Baseline {
        head,
        origin: Origin::Followed,
    };
    let followed = follow(Some(&baseline), bases, &good);
    assert!(
        followed.refusal().is_none(),
        "follow refuses the bases: {:?}",
        followed.refusal()
    );
    let kept: Vec<(String, BundleHead)> = followed
        .bases()
        .iter()
        .map(|base| (base.server().to_owned(), base.head().clone()))
        .collect();
    Arc::new(move |server: &str| {
        Ok(kept
            .iter()
            .find(|(name, _)| name == server)
            .map(|(_, head)| head.clone()))
    })
}

/// Whether `word`, lower case, is one that no approval says, because the apps show the decoder's text unchanged and
/// keep them off every screen: a policy is applied and never published, and the owner is never told of a head. A
/// "publish" is banned at the start of a word, such as "published", and a "head" only as a whole word or its plural,
/// so that "headline" passes.
pub fn is_banned(word: &str) -> bool {
    word.starts_with("publish") || word == "head" || word == "heads"
}

/// Whether `text` holds a tenant ID in full: 36 bytes of lower-case hexadecimal digits with a hyphen at the offsets 8,
/// 13, 18 and 23 (readauth.md's audience). A screen names an account by the first 8 digits only (signer.md, "Approval
/// headlines"), so no approval text holds one.
pub fn holds_full_tenant_id(text: &str) -> bool {
    text.as_bytes().windows(36).any(|window| {
        window.iter().enumerate().all(|(at, byte)| {
            if [8, 13, 18, 23].contains(&at) {
                *byte == b'-'
            } else {
                byte.is_ascii_digit() || (b'a'..=b'f').contains(byte)
            }
        })
    })
}

/// Whether the reason, kind, every headline, change and every detail of `description` are free of the banned words (see
/// [`is_banned`]), whatever their case, and of a full tenant ID.
///
/// It scans the whole text, escaped document values included, since it can't tell them from the decoder's fixed text.
/// So the names of the corpus hold neither word: no tenant, server, label or key comment of its documents is
/// "publish...", "head" or "heads", and a corpus case that adds one fails here for the document's words.
///
/// No corpus case reaches the floor's headline (revocation.md, "What the owner's tool does"), so the test of
/// `sign_publish_records.rs` that builds a request past the floor holds it here.
pub fn hold_plain_words(description: &Description) -> Result<(), String> {
    let texts = [description.reason(), description.kind()]
        .into_iter()
        .chain(description.headlines())
        .chain(description.change())
        .chain(
            description
                .details()
                .iter()
                .flat_map(|detail| [detail.label(), detail.value()]),
        );
    for text in texts {
        if holds_full_tenant_id(text) {
            return Err(format!("an approval shows a full tenant ID: {text}"));
        }
        let lowered = text.to_lowercase();
        let found = lowered
            .split(|c: char| !c.is_alphanumeric())
            .find(|word| is_banned(word));
        if let Some(word) = found {
            return Err(format!("an approval says {word:?}: {text}"));
        }
    }
    Ok(())
}
