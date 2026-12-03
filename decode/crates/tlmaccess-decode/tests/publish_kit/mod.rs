//! The documents that the tests of `sign-publish` and `sign-host-certs` build the pair of a publish from. The baseline is
//! the corpus's accepting policy `policy-accept-base` with a P-256 key of the test as its admin key `phone`, which is
//! the key of the call, and the next policy changes `routine_sync_hours`, which every bundle copies. They are written
//! apart from the code under test on purpose: a change that makes both wrong in the same way is not a thing a shared
//! helper could catch.
// Each test crate that includes this module uses some of it.
#![allow(dead_code)]

pub mod bundle;

use std::fmt::Debug;
use std::fs;

use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use sha2::{Digest, Sha256};
use tlmaccess_decode::{Context, KeyLine, KeyRole, PolicyHead};

use crate::common::{base64, corpus, generated_key, hash_text, quoted};
use crate::stdin::{preimage, string};

pub const TENANT: &str = "0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74";
/// What a screen shows of `TENANT`: its first 8 hex digits.
pub const ACCOUNT_NAME: &str = "0b1f4c9e";
pub const NOW: i64 = 1_700_000_000;
pub const EXPIRES: i64 = 2_000_000_000;
pub const POLICY: &str = "tlmaccess-policy";
pub const KEY_LIST: &str = "tlmaccess-keylist";
pub const GRANTS: &str = "tlmaccess-grants";
pub const HOST_KEY: &str = "tlmaccess-host-key";

// The key lines of `policy-accept-base`, which the documents copy. The second admin key is replaced by the key of the call.
pub const ADMIN_1: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBG3c9B02GKG5KwL91+XmbQZXmD7Oidj0C2I6UMoiCqV testvectors-ed25519";
pub const ADMIN_2: &str = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBO0U1qK4DR5AU8bKKflWrpMMsbbt/1IvS8+WewHWwJgShLeAn6pKcVr2193+D6jUpcV9GIKAgpMfaDeRmkKDils= testvectors-ecdsa-p256";
pub const ADMIN_3: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDl7W68PlJF7Af3PrV7U11eW1L7iTy1qtjfA3ObeeDrJ k3";
pub const READ_KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOd9kMuRnmyQb1xZx+5oIm58d+oQrtI5kHgM+Uy/vkLP testvectors-ed25519-other";
pub const BREAK_GLASS: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKuk/sOqEsl9ubtQq8nfN/OwmkklXEbhZeQHmJ4OdwqX k9";
pub const ROUTINE_CA: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGdgsfYmcMZD3a+tGTeqmB9mlCbVJUpQZEBHCDDDSGrC k5";
pub const SYNC_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJqDN7Q8+funwFiPVrYld/RuA5BBg11e7EXnP07oKYK5 k8";

/// A P-256 key made from a seed, as the helper's key is.
pub struct Admin {
    pub signing: SigningKey,
    /// The key line, with a comment.
    pub line: String,
    /// The wire form of the key, which a certificate names as its signature key.
    pub wire: Vec<u8>,
}

impl Admin {
    pub fn new(seed: u8) -> Self {
        let signing = SigningKey::from_slice(&[seed; 32]).expect("a P-256 scalar");
        let point = signing.verifying_key().to_sec1_point(false);
        let mut wire = Vec::new();
        for field in [
            b"ecdsa-sha2-nistp256".as_slice(),
            b"nistp256",
            point.as_bytes(),
        ] {
            string(&mut wire, field);
        }
        let line = format!("ecdsa-sha2-nistp256 {} signer", base64(&wire));
        Self {
            signing,
            line,
            wire,
        }
    }

    pub fn key(&self) -> KeyLine {
        KeyLine::parse(&self.line).expect("a key line")
    }

    /// The key line of the key's FIDO twin: the same point as an `sk-ecdsa-sha2-nistp256@openssh.com` key, which a
    /// verifier does not count as this key.
    pub fn twin_line(&self) -> String {
        let point = &self.wire[self.wire.len() - 65..];
        let mut wire = Vec::new();
        for field in [
            b"sk-ecdsa-sha2-nistp256@openssh.com".as_slice(),
            b"nistp256",
            point,
            b"ssh:",
        ] {
            string(&mut wire, field);
        }
        format!(
            "sk-ecdsa-sha2-nistp256@openssh.com {} signer",
            base64(&wire)
        )
    }

    /// The signature field of a certificate over `data`: the format and the blob of 2 mpints.
    pub fn sign_field(&self, data: &[u8]) -> Vec<u8> {
        let signature: Signature = self.signing.sign(data);
        let bytes = signature.to_bytes();
        let (r, s) = bytes.as_slice().split_at(32);
        let mut blob = Vec::new();
        string(&mut blob, &mpint(r));
        string(&mut blob, &mpint(s));
        let mut field = Vec::new();
        string(&mut field, b"ecdsa-sha2-nistp256");
        string(&mut field, &blob);
        field
    }
}

/// `value` as the magnitude of an SSH mpint: no leading zero, and 1 in front when the top bit is set.
pub fn mpint(value: &[u8]) -> Vec<u8> {
    let start = value.iter().position(|byte| *byte != 0).unwrap_or(0);
    let magnitude = &value[start..];
    let mut out = Vec::new();
    if magnitude.first().is_some_and(|byte| byte & 0x80 != 0) {
        out.push(0);
    }
    out.extend_from_slice(magnitude);
    out
}

pub fn edited(text: &str, from: &str, to: &str) -> String {
    assert!(text.contains(from), "{from} is not in the text");
    text.replacen(from, to, 1)
}

/// The baseline: the corpus policy at version 1, with the key of `admin` as its second admin key.
pub fn baseline(admin: &Admin) -> String {
    let path = corpus().join("policydoc/msg/policy-accept-base.json");
    let text = fs::read_to_string(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    edited(&text, ADMIN_2, &admin.line)
}

pub fn head(text: &str, version: u64) -> PolicyHead {
    PolicyHead::new(
        version,
        &Sha256::digest(text.as_bytes()),
        text.as_bytes().to_vec(),
    )
    .expect("a hash of 32 bytes")
}

/// The policy `base`, which is the baseline, as the version `version` after `previous`, with `routine_sync_hours` of 12, and
/// then each of `changes`.
pub fn next(base: &str, previous: &str, version: u64, changes: &[(&str, &str)]) -> String {
    let mut text = edited(
        base,
        r#","read_keys":["#,
        &format!(
            r#","previous":"{}","read_keys":["#,
            hash_text(previous.as_bytes())
        ),
    );
    text = edited(
        &text,
        r#""version":1}"#,
        &format!(r#""version":{version}}}"#),
    );
    text = edited(
        &text,
        r#""routine_sync_hours":24"#,
        r#""routine_sync_hours":12"#,
    );
    changes
        .iter()
        .fold(text, |text, (from, to)| edited(&text, from, to))
}

/// The policy `policy` at threshold 1, so that `need` is 1 for every change and only the counts of this key decide.
pub fn at_threshold_1(policy: &str) -> String {
    edited(policy, r#""admin_threshold":2"#, r#""admin_threshold":1"#)
}

/// A policy or key list of the kit with `seal` as the `seal_key` of its 1 read key, the device `phone`'s, and with none
/// for `None`.
pub fn sealed(text: &str, seal: Option<&str>) -> String {
    seal.map_or_else(
        || text.to_owned(),
        |seal| {
            edited(
                text,
                r#"testvectors-ed25519-other"}]"#,
                &format!(r#"testvectors-ed25519-other","seal_key":"{seal}"}}]"#),
            )
        },
    )
}

/// The pair of `policy`, which is at `version`, after [`sealed`] with `seal` and each of `changes`, which the key list
/// takes too, so `changes` are edits that both documents spell alike, such as a label.
pub fn sealed_pair(
    policy: &str,
    version: u64,
    admin: &Admin,
    seal: Option<&str>,
    changes: &[(&str, &str)],
) -> Request {
    let edit = |text: &str| {
        changes.iter().fold(sealed(text, seal), |text, (from, to)| {
            edited(&text, from, to)
        })
    };
    let policy = edit(policy);
    Request {
        key_list: part(KEY_LIST, &edit(&key_list(&policy, version, admin))),
        ..Request::pair(&policy, version, admin)
    }
}

/// The key list of `policy`, which is at `version`, as policydoc.md writes it for the corpus policy.
pub fn key_list(policy: &str, version: u64, admin: &Admin) -> String {
    format!(
        concat!(
            r#"{{"admin_keys":[{{"key":{k1},"kind":"se","label":"laptop"}},"#,
            r#"{{"key":{k2},"kind":"software","label":"phone"}},"#,
            r#"{{"key":{k3},"kind":"sk","label":"backup-1"}}],"policy":"{hash}","#,
            r#""read_keys":[{{"device":"phone","key":{read}}}],"tenant":"{tenant}","version":{version}}}"#
        ),
        k1 = quoted(ADMIN_1),
        k2 = quoted(&admin.line),
        k3 = quoted(ADMIN_3),
        hash = hash_text(policy.as_bytes()),
        read = quoted(READ_KEY),
        tenant = TENANT,
        version = version,
    )
}

/// The host key document that enrols a key for `host` of `tenant`.
pub fn host_key(host: &str, tenant: &str) -> String {
    format!(
        r#"{{"host":"{host}","key":{},"tenant":"{tenant}","ts":1700000000}}"#,
        quoted(&generated_key(30))
    )
}

/// One signed document of a request: the namespace of its preimage, the preimage as the request carries it, and the
/// message. A row breaks the preimage to show that the pair is checked.
#[derive(Clone)]
pub struct Part {
    pub preimage: Vec<u8>,
    pub message: String,
}

pub fn part(namespace: &str, message: &str) -> Part {
    Part {
        preimage: preimage(namespace, message.as_bytes()),
        message: message.to_owned(),
    }
}

/// The preimage that commits to another message than the part's.
pub fn mismatched(namespace: &str, message: &str) -> Part {
    Part {
        preimage: preimage(namespace, b"another message"),
        ..part(namespace, message)
    }
}

/// A `sign-publish` request: the policy and its key list, the documents after them in order, and a login certificate.
#[derive(Clone)]
pub struct Request {
    pub policy: Part,
    pub key_list: Part,
    pub documents: Vec<Part>,
    pub login: Option<Vec<u8>>,
}

impl Request {
    /// The pair of `policy`, which is at `version`, with its own key list.
    pub fn pair(policy: &str, version: u64, admin: &Admin) -> Self {
        Self {
            policy: part(POLICY, policy),
            key_list: part(KEY_LIST, &key_list(policy, version, admin)),
            documents: Vec::new(),
            login: None,
        }
    }

    pub fn with(mut self, documents: impl IntoIterator<Item = Part>) -> Self {
        self.documents.extend(documents);
        self
    }

    pub fn bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for part in [&self.policy, &self.key_list]
            .into_iter()
            .chain(&self.documents)
        {
            string(&mut out, &part.preimage);
            string(&mut out, part.message.as_bytes());
        }
        if let Some(login) = &self.login {
            string(&mut out, login);
        }
        out
    }

    /// The stdin of a `sign-recovery-publish` of this pair: the pair, then 1 chunk that holds `signatures` as chunks, then
    /// the documents after the pair, which the call refuses to take.
    pub fn recovery_bytes(&self, signatures: &[Vec<u8>]) -> Vec<u8> {
        self.bytes_with(&[signatures_chunk(signatures)])
    }

    /// The stdin of a `sign-move-publish` of this pair: the pair, then the chunk of `head`, then 1 chunk that holds
    /// `signatures` as chunks, then the documents after the pair, which the call refuses to take.
    pub fn move_bytes(&self, head: &str, signatures: &[Vec<u8>]) -> Vec<u8> {
        self.bytes_with(&[head.as_bytes().to_vec(), signatures_chunk(signatures)])
    }

    /// The pair, then each of `chunks`, then the documents after the pair.
    fn bytes_with(&self, chunks: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Self {
            documents: Vec::new(),
            login: None,
            ..self.clone()
        }
        .bytes();
        let after = self.bytes().split_off(out.len());
        for chunk in chunks {
            string(&mut out, chunk);
        }
        out.extend(after);
        out
    }
}

/// The chunk of a policy's signatures, which holds each of `signatures` as a chunk.
fn signatures_chunk(signatures: &[Vec<u8>]) -> Vec<u8> {
    let mut chunk = Vec::new();
    for signature in signatures {
        string(&mut chunk, signature);
    }
    chunk
}

/// The rows that went wrong, so that a test that a broken guard turns red lists every row of that guard.
#[derive(Default)]
pub struct Rows(Vec<String>);

impl Rows {
    pub fn is<T: PartialEq + Debug>(&mut self, name: &str, got: &T, want: &T) {
        if got != want {
            self.0.push(format!("{name}: got {got:?}, want {want:?}"));
        }
    }

    pub fn end(self) {
        assert!(
            self.0.is_empty(),
            "rows that are wrong:\n{}",
            self.0.join("\n")
        );
    }
}

/// What the tests build a call from.
pub struct World {
    pub admin: Admin,
    /// The baseline that the call holds, at version 1.
    pub v1: String,
}

impl World {
    pub fn new() -> Self {
        let admin = Admin::new(7);
        let v1 = baseline(&admin);
        Self { admin, v1 }
    }

    pub fn context(&self) -> Context {
        Context::new(KeyRole::Admin, &self.admin.key(), NOW).with_policy(head(&self.v1, 1))
    }

    /// The next policy, with its pair.
    pub fn pair(&self, changes: &[(&str, &str)]) -> (String, Request) {
        let v2 = next(&self.v1, &self.v1, 2, changes);
        let request = Request::pair(&v2, 2, &self.admin);
        (v2, request)
    }

    /// The call of a first publish, which holds no policy.
    pub fn first_context(&self) -> Context {
        Context::new(KeyRole::Admin, &self.admin.key(), NOW)
    }

    /// The pair of a first publish, which is the baseline as the first policy.
    pub fn first_pair(&self) -> Request {
        Request::pair(&self.v1, 1, &self.admin)
    }
}
