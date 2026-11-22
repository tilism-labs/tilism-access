//! The bundles and the host certificates that the tests of `sign-publish` and `sign-host-certs` build, for the servers `s1`
//! and `s2` of the corpus policy. Written apart from the code under test on purpose.

use std::collections::BTreeMap;

use super::{
    ADMIN_1, ADMIN_3, Admin, BREAK_GLASS, EXPIRES, GRANTS, NOW, Part, READ_KEY, ROUTINE_CA,
    SYNC_KEY, TENANT, part,
};
use crate::common::{base64, corpus_key, hash_text, quoted, strings};
use crate::stdin::string;
use sha2::{Digest, Sha256};

/// A grants document as the JSON of each field, in the order of their names.
#[derive(Clone)]
pub struct Doc(BTreeMap<&'static str, String>);

impl Doc {
    /// The document of server `s1` that the policy compiles to under `admin`, with `routine_sync_hours` of 12.
    pub fn of(admin: &Admin) -> Self {
        let fields = [
            ("admin_keys", strings(&[ADMIN_1, &admin.line, ADMIN_3])),
            ("admin_threshold", "2".to_owned()),
            ("break_glass", strings(&[BREAK_GLASS])),
            ("expires", EXPIRES.to_string()),
            ("narrowing_key", quoted(&corpus_key("ecdsa-p521"))),
            ("read_keys", strings(&[READ_KEY])),
            ("routine_ca", quoted(ROUTINE_CA)),
            ("routine_ca_operator", quoted("customer")),
            ("routine_sync_hours", "12".to_owned()),
            ("server", quoted("s1")),
            ("sync_keys", strings(&[SYNC_KEY])),
            ("tenant", quoted(TENANT)),
            ("version", "1".to_owned()),
        ];
        Self(fields.into_iter().collect())
    }

    /// The document of server `s2`, which has a root account and so an owner account.
    pub fn s2(admin: &Admin) -> Self {
        Self::of(admin)
            .with("server", quoted("s2"))
            .with("root_account", quoted("admin"))
            .with("break_glass_account", quoted("aaraj"))
    }

    pub fn with(mut self, field: &'static str, json: impl Into<String>) -> Self {
        self.0.insert(field, json.into());
        self
    }

    pub fn after(self, previous: &str, version: u64) -> Self {
        self.with("version", version.to_string())
            .with("previous", quoted(&hash_text(previous.as_bytes())))
    }

    pub fn text(&self) -> String {
        let members: Vec<String> = self
            .0
            .iter()
            .map(|(field, json)| format!("\"{field}\":{json}"))
            .collect();
        format!("{{{}}}", members.join(","))
    }
}

pub fn bundle_part(doc: &Doc) -> Part {
    part(GRANTS, &doc.text())
}

/// A host certificate as the bytes to sign, with each field that a row may break.
#[derive(Clone)]
pub struct Cert {
    pub kind: u32,
    pub key_id: String,
    pub principals: Vec<String>,
    pub valid_after: i64,
    pub valid_before: i64,
    pub critical_options: Vec<u8>,
    pub extensions: Vec<u8>,
    /// The certificate type name, and the fields of the certified key after the nonce.
    pub certified: (&'static str, Vec<u8>),
    pub signer_wire: Vec<u8>,
}

/// The principals that the corpus policy gives server `name`: its name, its `names` and its `addrs`.
pub fn principals(name: &str) -> Vec<String> {
    let own: &[&str] = match name {
        "s1" => &["s1-alias", "192.0.2.10", "2001:db8::10"],
        "s2" => &["192.0.2.11"],
        _ => &[],
    };
    std::iter::once(name)
        .chain(own.iter().copied())
        .map(str::to_owned)
        .collect()
}

impl Cert {
    /// The certificate that `tilism` builds for server `name`: the principals that the policy gives it, from a minute ago
    /// for 1 year, for an ed25519 key that is not the helper's, with `admin` as its signature key.
    pub fn host(name: &str, admin: &Admin) -> Self {
        let mut key = Vec::new();
        string(&mut key, &[9; 32]);
        Self {
            kind: 2,
            key_id: name.to_owned(),
            principals: principals(name),
            valid_after: NOW - 60,
            valid_before: NOW - 60 + 365 * 86_400,
            critical_options: Vec::new(),
            extensions: Vec::new(),
            certified: ("ssh-ed25519-cert-v01@openssh.com", key),
            signer_wire: admin.wire.clone(),
        }
    }

    pub fn with(mut self, change: impl FnOnce(&mut Self)) -> Self {
        change(&mut self);
        self
    }

    /// The bytes to sign.
    pub fn bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        string(&mut out, self.certified.0.as_bytes());
        string(&mut out, &[7; 32]);
        out.extend_from_slice(&self.certified.1);
        out.extend_from_slice(&0_u64.to_be_bytes());
        out.extend_from_slice(&self.kind.to_be_bytes());
        string(&mut out, self.key_id.as_bytes());
        let mut principals = Vec::new();
        for principal in &self.principals {
            string(&mut principals, principal.as_bytes());
        }
        string(&mut out, &principals);
        out.extend_from_slice(&self.valid_after.unsigned_abs().to_be_bytes());
        out.extend_from_slice(&self.valid_before.unsigned_abs().to_be_bytes());
        string(&mut out, &self.critical_options);
        string(&mut out, &self.extensions);
        string(&mut out, b"");
        string(&mut out, &self.signer_wire);
        out
    }

    /// The `host_cert` line of a bundle: the certificate with the signature of `signer` after it, and the SHA-256 of its
    /// bytes to sign, which is what the certificate record holds.
    pub fn line(&self, signer: &Admin) -> (String, [u8; 32]) {
        let to_sign = self.bytes();
        let mut wire = to_sign.clone();
        string(&mut wire, &signer.sign_field(&to_sign));
        (
            format!("ssh-ed25519-cert-v01@openssh.com {}", base64(&wire)),
            Sha256::digest(&to_sign).into(),
        )
    }
}

/// The key of `admin` as a certificate certifies it, which is its wire form after the type name.
pub fn own_key(admin: &Admin) -> (&'static str, Vec<u8>) {
    let (_, fields) = admin.wire.split_at("ecdsa-sha2-nistp256".len() + 4);
    ("ecdsa-sha2-nistp256-cert-v01@openssh.com", fields.to_vec())
}
