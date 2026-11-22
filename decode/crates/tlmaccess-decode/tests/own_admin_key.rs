//! `decode` holds an admin sign to the admin keys of the policy that would check it, through its public entry point: with
//! a stored policy, this device's key must be one of its admin keys, and with none, a first policy must list it.
//!
//! Every document is the corpus's `policy-accept-base`, whose admin keys are the corpus keys `ed25519`, `ecdsa-p256` and
//! a key of no corpus file, and whose only read key is the corpus key `ed25519-other`. The builders are written apart
//! from the code under test on purpose: a change that makes both wrong in the same way is not a thing a shared helper
//! could catch.

mod common;
mod stdin;

use std::fs;

use common::{corpus, corpus_key, fido_twin};
use sha2::{Digest, Sha256};
use stdin::stdin;
use tlmaccess_decode::{
    Context, KeyLine, KeyRole, OwnKeyFault, PolicyHead, Refusal, Subcommand, decode,
};

const POLICY: &str = "tlmaccess-policy";
const KEY_CHECK: &str = "tlmaccess-key-check";
const READ: &str = "tlmaccess-read";
/// The tenant of the corpus's policies.
const TENANT: &str = "0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74";
/// The moment of every call, which is before the expiry of every corpus policy.
const NOW: i64 = 1_700_000_000;

fn corpus_policy(id: &str) -> String {
    let path = corpus().join("policydoc/msg").join(format!("{id}.json"));
    fs::read_to_string(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

fn head_of(text: &str) -> PolicyHead {
    PolicyHead::new(
        1,
        &Sha256::digest(text.as_bytes()),
        text.as_bytes().to_vec(),
    )
    .expect("a hash of 32 bytes")
}

fn key_check() -> Vec<u8> {
    [b"tlmaccess-key-check\n".as_slice(), &[7; 32]].concat()
}

/// A read token of the corpus's tenant, which names `key_file`'s key as the key of the call.
fn read_token(key_file: &str) -> Vec<u8> {
    let key = KeyLine::parse(&corpus_key(key_file)).expect("a corpus key line");
    format!(
        r#"{{"aud":"{TENANT} https://coord.example.org:8443 sha256:{}","exp":{},"iat":{NOW},"key":"{}","proc":"/tilism.access.owner.v1.OwnerService/ListRecords"}}"#,
        "ab".repeat(32),
        NOW + 300,
        key.fingerprint()
    )
    .into_bytes()
}

/// What a call asks, and what the decoder has to answer.
struct Row {
    name: &'static str,
    role: KeyRole,
    /// The corpus key file of this device's key.
    key: &'static str,
    stored: Option<PolicyHead>,
    /// The SSHSIG namespace of the sign, or `None` for a plain sign, whose stdin is `message` as it is.
    namespace: Option<&'static str>,
    message: Vec<u8>,
    want: Result<(), Refusal>,
}

impl Row {
    /// What `decode` answers for the row's call, without the description.
    fn decoded(&self) -> Result<(), Refusal> {
        let key = KeyLine::parse(&corpus_key(self.key)).expect("a corpus key line");
        let mut context = Context::new(self.role, &key, NOW);
        if let Some(stored) = &self.stored {
            context = context.with_policy(stored.clone());
        }
        let (message_stdin, input) = match self.namespace {
            Some(namespace) => (true, stdin(namespace, &self.message)),
            None => (false, self.message.clone()),
        };
        decode(Subcommand::Sign { message_stdin }, &context, &input).map(drop)
    }
}

#[test]
fn an_admin_sign_is_held_to_the_admin_keys_of_the_policy_that_checks_it() {
    let base = corpus_policy("policy-accept-base");
    let laptop = corpus_key("ed25519");
    assert!(
        base.contains(&laptop),
        "the corpus policy no longer lists {laptop}"
    );
    let twin_listed = base.replacen(&laptop, &fido_twin(&laptop), 1);
    let not_listed = Refusal::OwnKeyNotAdmin;
    let rows = [
        Row {
            name: "a stored policy that lacks the key",
            role: KeyRole::Admin,
            key: "ed25519-other",
            stored: Some(head_of(&base)),
            namespace: Some(POLICY),
            message: base.clone().into_bytes(),
            want: Err(not_listed(OwnKeyFault::Stored)),
        },
        Row {
            name: "a stored policy that lists only the key's FIDO twin",
            role: KeyRole::Admin,
            key: "ed25519",
            stored: Some(head_of(&twin_listed)),
            namespace: Some(POLICY),
            message: base.clone().into_bytes(),
            want: Err(not_listed(OwnKeyFault::Stored)),
        },
        Row {
            name: "a stored policy that lacks the key, for a plain sign",
            role: KeyRole::Admin,
            key: "ed25519-other",
            stored: Some(head_of(&base)),
            namespace: None,
            message: b"not a certificate".to_vec(),
            want: Err(not_listed(OwnKeyFault::Stored)),
        },
        Row {
            name: "a key check of a key that the stored policy lacks",
            role: KeyRole::Admin,
            key: "ed25519-other",
            stored: Some(head_of(&base)),
            namespace: Some(KEY_CHECK),
            message: key_check(),
            want: Ok(()),
        },
        Row {
            name: "a first policy that lacks the key",
            role: KeyRole::Admin,
            key: "ed25519-other",
            stored: None,
            namespace: Some(POLICY),
            message: base.clone().into_bytes(),
            want: Err(not_listed(OwnKeyFault::First)),
        },
        Row {
            name: "a later policy with nothing stored, which the document does not say who signs",
            role: KeyRole::Admin,
            key: "ed25519-other",
            stored: None,
            namespace: Some(POLICY),
            message: corpus_policy("policy-accept-second-version").into_bytes(),
            want: Ok(()),
        },
        Row {
            name: "the read key's token, whatever the stored policy lists",
            role: KeyRole::Read,
            key: "ed25519-other",
            stored: Some(head_of(&twin_listed)),
            namespace: Some(READ),
            message: read_token("ed25519-other"),
            want: Ok(()),
        },
    ];
    let wrong: Vec<String> = rows
        .into_iter()
        .filter_map(|row| {
            let got = row.decoded();
            let Row { name, want, .. } = row;
            (got != want).then(|| format!("{name}: wanted {want:?}, got {got:?}"))
        })
        .collect();
    assert!(wrong.is_empty(), "rows that went wrong: {wrong:#?}");
}
