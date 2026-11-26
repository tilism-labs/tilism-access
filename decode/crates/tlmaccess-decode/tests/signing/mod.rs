//! Signed entries for the tests of `follow`: Ed25519 keys made from a seed, the armored SSHSIG that they make over a
//! message in a namespace, and the framing of a request. It is written apart from the decoder on purpose: a change that
//! makes both wrong in the same way is not a thing that a shared helper could catch.
// Each test crate that includes this module uses some of it.
#![allow(dead_code)]

use std::fs;

use ed25519_dalek::{Signer as _, SigningKey};
use tlmaccess_decode::KeyLine;
use tlmaccess_decode::follow::{SecondVerifier, Verdict};

use crate::common::{base64, corpus, hash_text};
use crate::stdin::{preimage, string};

pub const POLICY: &str = "tlmaccess-policy";
pub const GRANTS: &str = "tlmaccess-grants";
pub const DELEGATED: &str = "tlmaccess-grants-delegated";

/// An Ed25519 key whose secret is its seed byte repeated, so that every test can name the key that signs.
pub struct Signer {
    key: SigningKey,
    wire: Vec<u8>,
}

impl Signer {
    pub fn new(seed: u8) -> Self {
        Self::of_secret(&[seed; 32])
    }

    /// The key whose secret is `secret`, as the corpus's generator makes its fixed-seed keys.
    pub fn of_secret(secret: &[u8; 32]) -> Self {
        let key = SigningKey::from_bytes(secret);
        let point = key.verifying_key().to_bytes();
        let mut wire = Vec::new();
        string(&mut wire, b"ssh-ed25519");
        string(&mut wire, &point);
        Self { key, wire }
    }

    /// The key line, which has no comment.
    pub fn line(&self) -> String {
        format!("ssh-ed25519 {}", base64(&self.wire))
    }

    pub fn key_line(&self) -> KeyLine {
        KeyLine::parse(&self.line()).expect("a key line")
    }

    /// The key line of the key's FIDO twin: the same point as an `sk-ssh-ed25519@openssh.com` key, which this signer
    /// cannot sign as.
    pub fn twin_line(&self) -> String {
        let mut wire = Vec::new();
        string(&mut wire, b"sk-ssh-ed25519@openssh.com");
        string(&mut wire, &self.key.verifying_key().to_bytes());
        string(&mut wire, b"ssh:");
        format!("sk-ssh-ed25519@openssh.com {}", base64(&wire))
    }

    /// The armored signature over `message` in `namespace`, hashed with sha512.
    pub fn sign(&self, namespace: &str, message: &[u8]) -> Vec<u8> {
        let signature = self.key.sign(&preimage(namespace, message));
        let mut field = Vec::new();
        string(&mut field, b"ssh-ed25519");
        string(&mut field, &signature.to_bytes());
        armored(namespace, &self.wire, &field)
    }
}

/// An armored signature blob in `namespace` for the key `wire`, whose signature field is `signature_field` as it is.
pub fn armored(namespace: &str, wire: &[u8], signature_field: &[u8]) -> Vec<u8> {
    let mut blob = b"SSHSIG\0\0\0\x01".to_vec();
    for field in [wire, namespace.as_bytes(), b"", b"sha512", signature_field] {
        string(&mut blob, field);
    }
    let encoded = base64(&blob);
    let mut text = String::from("-----BEGIN SSH SIGNATURE-----\n");
    for line in encoded.as_bytes().chunks(70) {
        text.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
        text.push('\n');
    }
    text.push_str("-----END SSH SIGNATURE-----\n");
    text.into_bytes()
}

/// An armored signature in `namespace` that no key made, which holds the namespace and nothing a verifier accepts.
pub fn unsigned(namespace: &str) -> Vec<u8> {
    armored(namespace, &Signer::new(250).wire, b"unread")
}

/// An entry of a request: `document`, then 1 chunk that holds `signatures` as chunks.
pub fn entry(document: &[u8], signatures: &[Vec<u8>]) -> Vec<u8> {
    let mut chunk = Vec::new();
    for signature in signatures {
        string(&mut chunk, signature);
    }
    let mut out = Vec::new();
    string(&mut out, document);
    string(&mut out, &chunk);
    out
}

/// The entry of `document` that each of `signers` signed in `namespace`.
pub fn signed(namespace: &str, document: &str, signers: &[&Signer]) -> Vec<u8> {
    let signatures: Vec<Vec<u8>> = signers
        .iter()
        .map(|signer| signer.sign(namespace, document.as_bytes()))
        .collect();
    entry(document.as_bytes(), &signatures)
}

/// `text` with the first `from` written as `to`. It panics when `text` has no `from`, so that a row whose anchor drifted
/// from the corpus fails and is not read as a guard that held.
pub fn edit(text: &str, from: &str, to: &str) -> String {
    assert!(text.contains(from), "the document has no {from}");
    text.replacen(from, to, 1)
}

/// `text` with each of `edits` applied in order.
pub fn edits(text: &str, edits: &[(&str, &str)]) -> String {
    edits
        .iter()
        .fold(text.to_owned(), |text, (from, to)| edit(&text, from, to))
}

/// The corpus's accepting policy `policy-accept-base`, which is at version 1.
pub fn corpus_policy() -> String {
    let path = corpus().join("policydoc/msg/policy-accept-base.json");
    fs::read_to_string(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

/// The corpus policy at `version` after `previous`, with `admins` as its admin keys and `threshold` as its threshold,
/// and then each of `changes` applied.
pub fn policy(
    version: u64,
    previous: Option<&str>,
    admins: &[&Signer],
    threshold: u64,
    changes: &[(&str, &str)],
) -> String {
    let base = corpus_policy();
    let (_, rest) = base
        .split_once(r#"],"admin_threshold":2,"#)
        .expect("the corpus policy has 3 admin keys and a threshold of 2");
    // The read key of the corpus policy names the device `phone`, which has to be the label of an admin key.
    let keys: Vec<String> = admins
        .iter()
        .zip(["laptop", "phone", "backup-1"])
        .map(|(admin, label)| {
            format!(
                r#"{{"key":"{}","kind":"software","label":"{label}"}}"#,
                admin.line()
            )
        })
        .collect();
    assert_eq!(keys.len(), admins.len(), "a corpus policy has 3 labels");
    let mut text = format!(
        r#"{{"admin_keys":[{}],"admin_threshold":{threshold},{rest}"#,
        keys.join(",")
    );
    if let Some(previous) = previous {
        text = edit(
            &text,
            r#","read_keys":["#,
            &format!(
                r#","previous":"{}","read_keys":["#,
                hash_text(previous.as_bytes())
            ),
        );
    }
    text = edit(
        &text,
        r#""version":1}"#,
        &format!(r#""version":{version}}}"#),
    );
    edits(&text, changes)
}

/// The verifier that accepts every signature.
pub fn accepting(_: &str, _: &[u8], _: &[u8], _: &KeyLine) -> Verdict {
    Verdict::Good
}

/// A verifier that answers `verdict` for the signatures in `listed` and accepts every other.
pub struct Listed {
    pub listed: Vec<Vec<u8>>,
    pub verdict: Verdict,
}

impl SecondVerifier for Listed {
    fn verify(&self, _: &str, _: &[u8], signature: &[u8], _: &KeyLine) -> Verdict {
        if self.listed.iter().any(|listed| listed == signature) {
            self.verdict
        } else {
            Verdict::Good
        }
    }
}
