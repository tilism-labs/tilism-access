//! `decode` of a policy document, through its public entry point: the document is described as a change against the
//! stored policy, with what the change needs of the admin keys, and it is refused when it cannot follow the stored one.
//!
//! The stored policy and the documents after it are made from the corpus's accepting document `policy-accept-base`, with
//! the edits of 1 rule at a time, so that a row goes red for the guard it is about and for no other. The builders are
//! written apart from the code under test on purpose: a change that makes both wrong in the same way is not a thing a
//! shared helper could catch.

mod common;
mod stdin;

use std::fs;

use common::{
    base64, corpus, corpus_key, fido_seal_key, fido_twin, generated_key, hash_text, quoted,
    seal_key_of, unbase64,
};
use sha2::{Digest, Sha256};
use stdin::stdin;
use tlmaccess_decode::canonical::{Limits, read};
use tlmaccess_decode::follow::Anchor;
use tlmaccess_decode::policy::FIELDS;
use tlmaccess_decode::{
    ChainFault, Context, Decoded, KeyLine, KeyRole, PolicyHead, Refusal, SealKey, StoredFault,
    Subcommand, decode,
};

const NAMESPACE: &str = "tlmaccess-policy";
/// The expiry of every corpus policy.
const EXPIRES: i64 = 2_000_000_000;
/// The last second that the corpus policies are fresh in.
const FRESH: i64 = EXPIRES - 1;

// Key lines of `policy-accept-base`, which the rows replace.
const ADMIN_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDl7W68PlJF7Af3PrV7U11eW1L7iTy1qtjfA3ObeeDrJ k3";
/// The admin key `phone` of `policy-accept-base`, its entry in the admin keys and its read key's entry, which is the
/// read keys' only one.
const PHONE_KEY: &str = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBO0U1qK4DR5AU8bKKflWrpMMsbbt/1IvS8+WewHWwJgShLeAn6pKcVr2193+D6jUpcV9GIKAgpMfaDeRmkKDils= testvectors-ecdsa-p256";
const PHONE_ENTRY: &str = r#",{"key":"ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBO0U1qK4DR5AU8bKKflWrpMMsbbt/1IvS8+WewHWwJgShLeAn6pKcVr2193+D6jUpcV9GIKAgpMfaDeRmkKDils= testvectors-ecdsa-p256","kind":"software","label":"phone"}"#;
const PHONE_READ_KEY: &str = r#""read_keys":[{"device":"phone","key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOd9kMuRnmyQb1xZx+5oIm58d+oQrtI5kHgM+Uy/vkLP testvectors-ed25519-other"}],"#;
/// The relay key of the base document's CA host.
const RELAY_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIfMrQStKFq3PEbK5/k/CoDi8pMzaeBBZghrnPT/2BPJ k6";
const READ_KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOd9kMuRnmyQb1xZx+5oIm58d+oQrtI5kHgM+Uy/vkLP testvectors-ed25519-other";
const BREAK_GLASS: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKuk/sOqEsl9ubtQq8nfN/OwmkklXEbhZeQHmJ4OdwqX k9";
const ROUTINE_CA: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGdgsfYmcMZD3a+tGTeqmB9mlCbVJUpQZEBHCDDDSGrC k5";
const SYNC_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJqDN7Q8+funwFiPVrYld/RuA5BBg11e7EXnP07oKYK5 k8";
/// The second key of the delegation `ops`.
const DELEGATE_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBex1NHjp9ltjsEeBPRJxGiThpZ87WnwuhZvcI4OFFPM k13";
const AGENT_N: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINZpJ8n4XlnaUzhkvE3f+XmXFdrEXer9y/mxAMSiMhCo k11";
/// The owner's grant of the base document, which covers every server.
const OWNER_GRANT: &str = r#"{"as":"deploy","on":"*","who":"owner"}"#;
/// The owner's grant narrowed to the server `s1`, and to the servers that carry the tag `web`, which `s1` and `s2` do.
const OWNER_GRANT_ON_S1: &str = r#"{"as":"deploy","on":"s1","who":"owner"}"#;
const OWNER_GRANT_ON_WEB: &str = r#"{"as":"deploy","on":"tag:web","who":"owner"}"#;

fn corpus_text(id: &str) -> String {
    let path = corpus().join("policydoc/msg").join(format!("{id}.json"));
    fs::read_to_string(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

fn base() -> String {
    corpus_text("policy-accept-base")
}

/// The stored policy that is `text` at `version`.
fn head(version: u64, text: &str) -> PolicyHead {
    PolicyHead::new(
        version,
        &Sha256::digest(text.as_bytes()),
        text.as_bytes().to_vec(),
    )
    .expect("a hash of 32 bytes")
}

/// `text` with the first `from` written as `to`. It panics when `text` has no `from`, so that a row whose anchor drifted
/// from the corpus fails and is not read as a guard that held.
fn edit(text: &str, from: &str, to: &str) -> String {
    assert!(text.contains(from), "the document has no {from}");
    text.replacen(from, to, 1)
}

fn edits(text: &str, pairs: &[(String, String)]) -> String {
    pairs
        .iter()
        .fold(text.to_owned(), |text, (from, to)| edit(&text, from, to))
}

/// An edit: what to find and what to write in its place.
fn swap(from: &str, to: &str) -> (String, String) {
    (from.to_owned(), to.to_owned())
}

/// The document `text`, which is at version 1, written as the version `version` that follows `previous`.
fn follow(text: &str, previous: &str, version: u64) -> String {
    let text = edit(
        text,
        r#""version":1}"#,
        &format!(r#""version":{version}}}"#),
    );
    edit(
        &text,
        r#","read_keys":["#,
        &format!(
            r#","previous":"{}","read_keys":["#,
            hash_text(previous.as_bytes())
        ),
    )
}

/// The version after `previous`, which is the document `text` at version 2.
fn next_of(text: &str, previous: &str) -> String {
    follow(text, previous, 2)
}

fn describe(stored: Option<&PolicyHead>, now: i64, text: &str) -> Result<Decoded, Refusal> {
    describe_enrolled(None, stored, now, text)
}

/// The same call on a device that is enrolled in the tenant `enrolled`, when it is given one.
fn describe_enrolled(
    enrolled: Option<&str>,
    stored: Option<&PolicyHead>,
    now: i64,
    text: &str,
) -> Result<Decoded, Refusal> {
    let line = corpus_key("ed25519");
    let key = KeyLine::parse(&line).expect("a corpus key line");
    let mut context = Context::new(KeyRole::Admin, &key, now);
    if let Some(stored) = stored {
        context = context.with_policy(stored.clone());
    }
    if let Some(enrolled) = enrolled {
        context = context.with_tenant(enrolled).expect("a tenant ID");
    }
    decode(
        Subcommand::Sign {
            message_stdin: true,
        },
        &context,
        &stdin(NAMESPACE, text.as_bytes()),
    )
}

/// The labels and values of the details view.
fn rows(decoded: &Decoded) -> Vec<(&str, &str)> {
    decoded
        .description()
        .details()
        .iter()
        .map(|detail| (detail.label(), detail.value()))
        .collect()
}

fn shows(decoded: &Decoded, label: &str, part: &str) -> bool {
    rows(decoded)
        .iter()
        .any(|(shown, value)| *shown == label && value.contains(part))
}

fn detail_value<'a>(decoded: &'a Decoded, label: &str) -> &'a str {
    rows(decoded)
        .into_iter()
        .find_map(|(shown, value)| (shown == label).then_some(value))
        .unwrap_or_else(|| panic!("no detail {label}"))
}

/// The change sentence of the comparison, which leads the details.
fn change_of(decoded: &Decoded) -> &str {
    detail_value(decoded, "what changed")
}

/// What the document is against the stored policy, or why it is described in full, which the details hold after the
/// change sentence.
fn applies(decoded: &Decoded) -> &str {
    detail_value(decoded, "what this applies")
}

/// The fingerprint of a key line, which `ssh-keygen -l` prints.
fn fingerprint(line: &str) -> String {
    let wire = unbase64(line.split(' ').nth(1).expect("a key line"));
    format!(
        "SHA256:{}",
        base64(&Sha256::digest(&wire)).trim_end_matches('=')
    )
}

/// The fingerprint of a seal key, the base64 of its 65 bytes, as signer.md's open values write it.
fn seal_fingerprint(seal: &str) -> String {
    format!(
        "SHA256:{}",
        base64(&Sha256::digest(unbase64(seal))).trim_end_matches('=')
    )
}

/// `text` as a JSON string.
fn json(text: &str) -> String {
    format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
}

/// The edits that make the base document's routine CA the vendor's: no operator, and no envelope grant, which the vendor
/// may not have.
fn vendor_edits() -> Vec<(String, String)> {
    vec![
        swap(r#""routine_ca_operator":"customer","#, ""),
        swap(
            r#",{"as":"root","commands":["/usr/bin/id"],"envelope":true,"on":"s2","ttl_s":600,"who":"agent-m"}"#,
            "",
        ),
    ]
}

/// The edit that adds the agent `agent-o`, with the key line `key`, after `agent-n`.
fn add_agent(key: &str) -> (String, String) {
    let last = format!(r#""agent-n":{{"key":{}}}"#, json(AGENT_N));
    let added = format!(r#"{last},"agent-o":{{"key":{}}}"#, json(key));
    (last, added)
}

/// The edit that adds the host `name`, which has no tag, after `s2`.
fn add_host(name: &str) -> (String, String) {
    let last = r#""target":"aaraj@s2.example.test"}"#;
    let added = format!(r#"{last},"{name}":{{"target":"aaraj@{name}.example.test"}}"#);
    swap(last, &added)
}

/// The edit that gives the base document, which revokes no host key, the revoked host key `key`.
fn revoke(key: &str) -> (String, String) {
    swap(
        r#"}],"roles""#,
        &format!(r#"}}],"revoked_host_keys":[{}],"roles""#, json(key)),
    )
}

/// The edit that gives the base document, which has no console, the console URL `url`.
fn console(url: &str) -> (String, String) {
    swap(
        r#","coordinator_pin""#,
        &format!(r#","console_url":"{url}","coordinator_pin""#),
    )
}

/// The edit that adds the delegation `ops2`, with the key line `key`, after `ops`. It signs as root, for any command.
fn new_delegation(key: &str) -> (String, String) {
    swap(
        r#""max_ttl_s":3600}}},"expires""#,
        &format!(
            r#""max_ttl_s":3600}}}},"ops2":{{"expires":1900000000,"keys":[{}],"quorum":1,"scope":{{"accounts":["root"],"hosts":["tag:web"],"kinds":["cert"]}}}}}},"expires""#,
            json(key)
        ),
    )
}

struct Row {
    name: &'static str,
    /// The edits that make the stored policy from the base document, which are none for a row that compares against the
    /// base itself.
    stored: Vec<(String, String)>,
    edits: Vec<(String, String)>,
    /// What the change sentence leads with.
    noun: &'static str,
    /// What the change needs of the stored policy, such as `2 of 3 admin keys`.
    need: &'static str,
    /// A detail label and a part of its value, which a row of the table is shown as.
    shown: Vec<(&'static str, String)>,
    /// Parts of the change sentence.
    says: Vec<String>,
    /// The headlines, in their order.
    heads: Vec<String>,
    /// The OS prompt's reason, for a row about which headline names it.
    reason: Option<&'static str>,
}

fn row(
    name: &'static str,
    edits: Vec<(String, String)>,
    noun: &'static str,
    need: &'static str,
    shown: Vec<(&'static str, String)>,
) -> Row {
    Row {
        name,
        stored: Vec::new(),
        edits,
        noun,
        need,
        shown,
        says: Vec::new(),
        heads: Vec::new(),
        reason: None,
    }
}

impl Row {
    /// The row compared against the base document with `stored` edits, for a change that depends on what the stored policy
    /// holds and not only on what the next one does.
    fn against(self, stored: Vec<(String, String)>) -> Self {
        Self { stored, ..self }
    }

    fn heads(self, heads: &[String]) -> Self {
        Self {
            heads: heads.to_vec(),
            ..self
        }
    }

    fn says(self, part: String) -> Self {
        let mut says = self.says;
        says.push(part);
        Self { says, ..self }
    }

    fn reason(self, reason: &'static str) -> Self {
        Self {
            reason: Some(reason),
            ..self
        }
    }
}

/// The 1 headline of a policy that changes nothing.
const NOTHING_CHANGES: &str = "This changes nothing that anyone can do";

const QUORUM: &str = "2 of 3 admin keys";
const ONE: &str = "1 of 3 admin keys";
/// A server name of 40 bytes, which the host grammar allows.
const LONG_SERVER: &str = "db-primary-01.eu-west-1.prod.example.com";
/// What a change of the admin keys needs, which the document's own threshold of its own keys signs as well.
const ADMIN_CHANGE: &str = "2 of 3 admin keys, and 2 of its own 3 admin keys";

/// 1 row for each kind of change, in the order that the change sentence leads with, and for each input of `need`.
#[allow(
    clippy::too_many_lines,
    reason = "1 table of every kind of change, so that a plant shows every row it turns red"
)]
fn kinds() -> Vec<Row> {
    let narrowing = format!(r#","narrowing_key":{}"#, quoted(&corpus_key("ecdsa-p521")));
    let replaced = |number: u8, comment: &str| format!("{} {comment}", generated_key(number));
    // The global role deploy with only a root shell, and a role deploy of s1's own beside its role logs.
    let root_shell = swap(
        r#""sudo":["/usr/bin/systemctl restart caddy"],"sudo_as":{"postgres":["/usr/bin/psql"]}"#,
        r#""sudo":["/bin/sh"]"#,
    );
    let on_s1 = |role: &str| {
        swap(
            r#""roles":{"logs":{"account":"logs","groups":["adm"]}}"#,
            &format!(r#""roles":{{"deploy":{role},"logs":{{"account":"logs","groups":["adm"]}}}}"#),
        )
    };
    let long_server = swap(
        r#""hosts":{"s1":"#,
        &format!(r#""hosts":{{"{LONG_SERVER}":"#),
    );
    let add_ci = swap(
        r#""roles":{"deploy":"#,
        r#""roles":{"ci":{"account":"ci","sudo":["/usr/bin/id"]},"deploy":"#,
    );
    // A delegation for s1 alone with 1 key, which s1 holds and then no host holds.
    let s1_key = generated_key(48);
    let for_s1 = Delegated {
        hosts: r#"["s1"]"#,
        keys: &[&s1_key],
        ..Delegated::default()
    };
    let held = delegation_edit(&Delegated {
        host: Some("s1"),
        ..for_s1
    });
    let unheld = delegation_edit(&for_s1);
    // The edit that gives s1 the tags `tags` in place of its own.
    let s1_tags = |tags: &str| {
        swap(
            r#""tags":["web"],"target":"aaraj@s1"#,
            &format!(r#""tags":{tags},"target":"aaraj@s1"#),
        )
    };
    vec![
        row(
            "an admin key is relabelled",
            vec![swap(r#""label":"backup-1""#, r#""label":"backup-2""#)],
            "the admin keys",
            ADMIN_CHANGE,
            vec![
                ("admin key", "changed key SHA256:".to_owned()),
                (
                    "admin key",
                    "label backup-2, kind sk, and differs in label".to_owned(),
                ),
            ],
        )
        .heads(&[format!("Rename backup-1's admin key to backup-2 ({})", fingerprint(ADMIN_KEY))]),
        row(
            "an admin key has another kind",
            vec![swap(
                r#""kind":"sk","label":"backup-1""#,
                r#""kind":"software","label":"backup-1""#,
            )],
            "the admin keys",
            ADMIN_CHANGE,
            vec![("admin key", "kind software".to_owned())],
        )
        .heads(&[format!("Change how backup-1's admin key is held from sk to software ({})", fingerprint(ADMIN_KEY))]),
        row(
            "an admin key is rewritten as its FIDO twin",
            vec![swap(ADMIN_KEY, &fido_twin(ADMIN_KEY))],
            "the admin keys",
            ADMIN_CHANGE,
            vec![("admin key", "differs in key".to_owned())],
        )
        .heads(&[format!("Replace backup-1's admin key ({})", fingerprint(&fido_twin(ADMIN_KEY)))]),
        // Only a designation moves, so the lead is not the admin keys, and the recovery key is named with its need.
        row(
            "a recovery key has another kind",
            vec![],
            "the recovery keys",
            "2 of 3 admin keys, a recovery key among them, and 2 of its own 3 admin keys",
            vec![("recovery key", format!("removed {}", fingerprint(ADMIN_KEY)))],
        )
        .against(vec![swap(
            r#""kind":"sk","label":"backup-1""#,
            r#""kind":"recovery","label":"backup-1""#,
        )])
        .says(format!(
            "this changes the recovery keys (1 removed). This change of the recovery keys needs a recovery key's signature: it removes recovery key {}.",
            fingerprint(ADMIN_KEY)
        ))
        .heads(&["Stop backup-1's admin key being a recovery key, which needs a recovery key's signature".to_owned()]),
        // A key that comes in or goes out as an admin key of kind `recovery` is counted once, under the recovery keys, so
        // the lead is not the admin keys.
        row(
            "a new admin key is a recovery key",
            vec![swap(
                r#"}],"admin_threshold""#,
                &format!(
                    r#"}},{{"key":{},"kind":"recovery","label":"recovery-1"}}],"admin_threshold""#,
                    json(&generated_key(45))
                ),
            )],
            "the recovery keys",
            "2 of 3 admin keys, a recovery key among them, and 2 of its own 4 admin keys",
            vec![(
                "recovery key",
                format!("added {}", fingerprint(&generated_key(45))),
            )],
        )
        .says(format!(
            "this changes the recovery keys (1 added). This change of the recovery keys needs a recovery key's signature: it adds recovery key {}.",
            fingerprint(&generated_key(45))
        ))
        .heads(&[format!("Add recovery key recovery-1 ({})", fingerprint(&generated_key(45)))]),
        row(
            "a recovery key goes out with its admin key",
            vec![swap(
                &format!(r#",{{"key":{},"kind":"sk","label":"backup-1"}}"#, json(ADMIN_KEY)),
                "",
            )],
            "the recovery keys",
            "2 of 3 admin keys, a recovery key among them, and 2 of its own 2 admin keys",
            vec![("recovery key", format!("removed {}", fingerprint(ADMIN_KEY)))],
        )
        .against(vec![swap(
            r#""kind":"sk","label":"backup-1""#,
            r#""kind":"recovery","label":"backup-1""#,
        )])
        .says(format!(
            "this changes the recovery keys (1 removed). This change of the recovery keys needs a recovery key's signature: it removes recovery key {}.",
            fingerprint(ADMIN_KEY)
        ))
        .heads(&["Remove recovery key backup-1, which needs a recovery key's signature".to_owned()]),
        row(
            "the threshold is raised",
            vec![swap(r#""admin_threshold":2"#, r#""admin_threshold":3"#)],
            "the admin threshold",
            "2 of 3 admin keys, and 3 of its own 3 admin keys",
            vec![("admin threshold", "changed 2 to 3".to_owned())],
        )
        .heads(&["Require 3 of 3 admin keys to approve changes, instead of 2 of 3 admin keys".to_owned()]),
        row(
            "the threshold is lowered",
            vec![swap(r#""admin_threshold":2"#, r#""admin_threshold":1"#)],
            "the admin threshold",
            "2 of 3 admin keys, and 1 of its own 3 admin keys",
            vec![("admin threshold", "changed 2 to 1".to_owned())],
        )
        .heads(&["Let 1 of 3 admin keys approve changes, instead of 2 of 3 admin keys".to_owned()]),
        row(
            "a read key moves to another device",
            vec![swap(r#""device":"phone""#, r#""device":"laptop""#)],
            "the read keys and seal keys",
            QUORUM,
            vec![("read key", "device laptop".to_owned())],
        )
        .heads(&[format!("Rename phone's read key to laptop ({})", fingerprint(READ_KEY))]),
        row(
            "a read key gets a seal key",
            vec![swap(
                r#"testvectors-ed25519-other"}],"roles""#,
                &format!(
                    r#"testvectors-ed25519-other","seal_key":"{}"}}],"roles""#,
                    fido_seal_key()
                ),
            )],
            "the read keys and seal keys",
            QUORUM,
            vec![("read key", "seal key SHA256:".to_owned())],
        )
        .heads(&[format!("Give phone's read key a new seal key ({})", seal_fingerprint(&fido_seal_key()))]),
        row(
            "a break-glass key is replaced",
            vec![swap(BREAK_GLASS, &replaced(40, "k9"))],
            "the break-glass keys",
            QUORUM,
            vec![
                (
                    "break-glass key",
                    format!("added {}", fingerprint(&generated_key(40))),
                ),
                (
                    "break-glass key",
                    format!("removed {}", fingerprint(BREAK_GLASS)),
                ),
            ],
        )
        .heads(&[format!("Add emergency key {} for every server", fingerprint(&generated_key(40))), format!("Remove emergency key {}", fingerprint(BREAK_GLASS))]),
        row(
            "a revoked host key is added",
            vec![revoke(&generated_key(46))],
            "the revoked host keys",
            ONE,
            vec![(
                "revoked host key",
                format!("added {}", fingerprint(&generated_key(46))),
            )],
        )
        .heads(&[format!("Stop trusting host key {}", fingerprint(&generated_key(46)))]),
        row(
            "a revoked host key is dropped",
            vec![],
            "the revoked host keys",
            QUORUM,
            vec![(
                "revoked host key",
                format!("removed {}", fingerprint(&generated_key(46))),
            )],
        )
        .against(vec![revoke(&generated_key(46))])
        .heads(&[format!("Trust host key {} again", fingerprint(&generated_key(46)))]),
        row(
            "an owner grant stops covering a server",
            vec![swap(OWNER_GRANT, OWNER_GRANT_ON_S1)],
            "which servers the owner's grants cover",
            QUORUM,
            vec![(
                "owner grants",
                "account deploy, no longer covers s2".to_owned(),
            )],
        )
        .heads(&["Take your access as deploy on s2, every server enrolled later".to_owned()]),
        row(
            "an owner grant covers a server that only the new policy has",
            vec![swap(
                r#"}},"narrowing_key""#,
                r#"},"s3":{"addrs":["192.0.2.12"],"tags":["web"]}},"narrowing_key""#,
            )],
            "which servers the owner's grants cover",
            QUORUM,
            vec![("owner grants", "covers the new servers s3".to_owned())],
        )
        .heads(&["Add server s3, answering to 192.0.2.12, tagged web, which gives agent-m access as logs and you access as deploy, and which delegation ops may sign for".to_owned()]),
        row(
            "an owner grant gains a server that both policies have",
            vec![],
            "which servers the owner's grants cover",
            QUORUM,
            vec![("owner grants", "account deploy, now covers s2".to_owned())],
        )
        .against(vec![swap(OWNER_GRANT, OWNER_GRANT_ON_S1)])
        .heads(&["Give you access to s2, every server enrolled later as deploy, which reaches root on s2".to_owned()]),
        row(
            "an owner grant on a tag covers a new server that only the new policy tags",
            vec![
                swap(OWNER_GRANT, OWNER_GRANT_ON_WEB),
                swap(
                    r#"}},"narrowing_key""#,
                    r#"},"s3":{"addrs":["192.0.2.12"],"tags":["web"]}},"narrowing_key""#,
                ),
            ],
            "which servers the owner's grants cover",
            QUORUM,
            vec![("owner grants", "covers the new servers s3".to_owned())],
        )
        .against(vec![swap(OWNER_GRANT, OWNER_GRANT_ON_WEB)])
        .heads(&["Add server s3, answering to 192.0.2.12, tagged web, which gives agent-m access as logs and you access as deploy, and which delegation ops may sign for".to_owned()]),
        row(
            "the routine CA's key is replaced",
            vec![swap(ROUTINE_CA, &replaced(41, "k5"))],
            "the routine CA",
            ONE,
            vec![("routine CA key", "changed now".to_owned())],
        )
        .heads(&[format!("Replace the routine CA ({})", fingerprint(&generated_key(41)))]),
        row(
            "the routine CA's operator becomes the vendor",
            vendor_edits(),
            "the routine CA",
            ONE,
            vec![(
                "routine CA operator",
                "changed from the customer to the vendor".to_owned(),
            )],
        )
        .heads(&[
            "Take 1 of agent-m's grants as root on s2, which leaves other access as root there".to_owned(),
            "Let the vendor run the routine CA".to_owned(),
        ]),
        row(
            "the CA host is renamed",
            vec![swap(
                r#""name":"ca.example.test""#,
                r#""name":"ca2.example.test""#,
            )],
            "the routine CA",
            ONE,
            vec![("CA host", "name ca2.example.test".to_owned())],
        )
        .heads(&[format!("Move the routine CA to ca2.example.test (relay key {})", fingerprint(RELAY_KEY))]),
        row(
            "the narrowing key is removed",
            vec![swap(&narrowing, "")],
            "the narrowing key and the sync keys",
            ONE,
            vec![("narrowing key", "removed SHA256:".to_owned())],
        )
        .heads(&["Remove the narrowing key, which ends the coordinator's way to narrow routine access".to_owned()]),
        row(
            "a sync key is replaced",
            vec![swap(SYNC_KEY, &replaced(42, "k8"))],
            "the narrowing key and the sync keys",
            ONE,
            vec![("sync key", "added SHA256:".to_owned())],
        )
        .heads(&[format!("Add sync key {}", fingerprint(&generated_key(42))), format!("Remove sync key {}", fingerprint(SYNC_KEY))]),
        row(
            "the sync hours change",
            vec![swap(
                r#""routine_sync_hours":24"#,
                r#""routine_sync_hours":48"#,
            )],
            "the narrowing key and the sync keys",
            ONE,
            vec![("sync hours", "changed 24 to 48".to_owned())],
        )
        .heads(&["Let routine access last 48 hours without a sync, instead of 24 hours".to_owned()]),
        row(
            "an agent is added",
            vec![add_agent(&replaced(43, "agent o"))],
            "the agents",
            ONE,
            vec![(
                "agent",
                format!("added agent-o: key {}", fingerprint(&generated_key(43))),
            )],
        )
        .heads(&[format!("Add agent agent-o, signing in from any address (key {})", fingerprint(&generated_key(43)))]),
        row(
            "an agent's key is replaced",
            vec![swap(AGENT_N, &replaced(44, "k11"))],
            "the agents",
            ONE,
            vec![("agent", "agent-n is now key".to_owned())],
        )
        .heads(&[format!("Replace agent agent-n's key (key {})", fingerprint(&generated_key(44)))]),
        row(
            "an agent goes",
            vec![swap(&format!(r#","agent-n":{{"key":{}}}"#, json(AGENT_N)), "")],
            "the agents",
            ONE,
            vec![],
        )
        .heads(&["Remove agent agent-n".to_owned()]),
        row(
            "a role gets a sudo command",
            vec![swap(
                r#"["/usr/bin/systemctl restart caddy"]"#,
                r#"["/usr/bin/systemctl restart caddy","/bin/sh"]"#,
            )],
            "the roles",
            ONE,
            vec![(
                "role",
                r#"sudo "/usr/bin/systemctl restart caddy", "/bin/sh" with no arguments"#
                    .to_owned(),
            )],
        )
        .heads(&["Give role deploy sudo /bin/sh, which reaches root on s1, s2".to_owned()]),
        // A command with many words outruns the reason, which is cut at a word of it and not before its command.
        row(
            "a role gets a sudo command that outruns the reason",
            vec![swap(
                r#"["/usr/bin/systemctl restart caddy"]"#,
                r#"["/usr/bin/systemctl restart caddy","/usr/bin/docker compose --file /srv/app/compose.yml --project-name app up --detach --remove-orphans"]"#,
            )],
            "the roles",
            ONE,
            vec![],
        )
        .heads(&["Give role deploy sudo /usr/bin/docker compose --file /srv/app/compose.yml --project-name app up --detach --remove-orphans, which reaches root on s1, s2".to_owned()])
        .reason("give role deploy sudo /usr/bin/docker compose --file /srv/app/compose.yml --project-name app up --detach [...]"),
        // A host's role replaces the global one whole, so the one that goes puts the global role back on its server.
        // The server name is the longest that a headline holds in practice, which leaves the reason no room for the root
        // clause, so only the line's order keeps what the account gains inside the reason.
        row(
            "a host's role that gave less than the global role goes",
            vec![root_shell.clone(), long_server.clone()],
            "the roles",
            ONE,
            vec![],
        )
        .against(vec![root_shell.clone(), long_server, on_s1(r#"{"account":"deploy"}"#)])
        .heads(&[format!("Give role deploy on server {LONG_SERVER} sudo /bin/sh, which reaches root on {LONG_SERVER}, by putting the global role back")])
        .reason("give role deploy on server db-primary-01.eu-west-1.prod.example.com sudo /bin/sh, which reaches root on [...]"),
        row(
            "a host's role that gave other commands than the global role goes",
            vec![root_shell.clone()],
            "the roles",
            ONE,
            vec![],
        )
        .against(vec![
            root_shell,
            on_s1(r#"{"account":"deploy","sudo":["/usr/bin/id"]}"#),
        ])
        .heads(&[
            "Give role deploy on server s1 sudo /bin/sh, which reaches root on s1, by putting the global role back".to_owned(),
            "Take sudo /usr/bin/id from role deploy on server s1".to_owned(),
        ]),
        row(
            "a host's role that gave more than the global role goes",
            vec![],
            "the roles",
            ONE,
            vec![],
        )
        .against(vec![on_s1(
            r#"{"account":"deploy","sudo":["/bin/sh","/usr/bin/systemctl restart caddy"],"sudo_as":{"postgres":["/usr/bin/psql"]}}"#,
        )])
        .heads(&["Remove role deploy on server s1".to_owned()]),
        row(
            "a host's role that gave the same as the global role goes",
            vec![],
            "the roles",
            ONE,
            vec![],
        )
        .against(vec![on_s1(
            r#"{"account":"deploy","sudo":["/usr/bin/systemctl restart caddy"],"sudo_as":{"postgres":["/usr/bin/psql"]}}"#,
        )])
        .heads(&["Remove role deploy on server s1, which puts back the global role and changes nothing that anyone can do".to_owned()]),
        row("a role comes in", vec![add_ci.clone()], "the roles", ONE, vec![])
            .heads(&["Add role ci for the account ci, with sudo /usr/bin/id, which reaches root on s1, s2".to_owned()]),
        row("a role goes", vec![], "the roles", ONE, vec![])
            .against(vec![add_ci])
            .heads(&["Remove role ci".to_owned()]),
        row(
            "a role loses a sudo command",
            vec![swap(r#","sudo_as":{"postgres":["/usr/bin/psql"]}"#, "")],
            "the roles",
            ONE,
            vec![],
        )
        .heads(&["Take sudo as postgres /usr/bin/psql from role deploy".to_owned()]),
        row(
            "a role's groups change",
            vec![swap(r#""groups":["systemd-journal"]"#, r#""groups":["adm"]"#)],
            "the roles",
            ONE,
            vec![],
        )
        .heads(&["Give role logs the groups adm".to_owned()]),
        row(
            "a grant has another lifetime and moves from a tag to a server",
            vec![swap(
                r#""on":"tag:web","ttl_s":1800"#,
                r#""on":"s1","ttl_s":900"#,
            )],
            "the grants",
            ONE,
            vec![
                (
                    "grant",
                    "added who agent-m, as logs, on host s1, lifetime in seconds 900".to_owned(),
                ),
                (
                    "grant",
                    "removed who agent-m, as logs, on tag:web, lifetime in seconds 1800".to_owned(),
                ),
                ("grant", r#"command "/usr/bin/journalctl""#.to_owned()),
            ],
        )
        .heads(&[
            "Give agent-m access to s1 as logs, up to 15 minutes a login, with a forced command, with no approval, without an envelope"
                .to_owned(),
            "Take agent-m's access as logs on s2".to_owned(),
            "Take 1 of agent-m's grants as logs on s1, which leaves other access as logs there".to_owned(),
        ]),
        // Terms that change on the same servers are a grant that comes and 1 that goes, and each is told.
        row(
            "a grant has another lifetime on the same servers",
            vec![swap(
                r#""on":"tag:web","ttl_s":1800"#,
                r#""on":"tag:web","ttl_s":900"#,
            )],
            "the grants",
            ONE,
            vec![
                (
                    "grant",
                    "added who agent-m, as logs, on tag:web, lifetime in seconds 900".to_owned(),
                ),
                (
                    "grant",
                    "removed who agent-m, as logs, on tag:web, lifetime in seconds 1800".to_owned(),
                ),
            ],
        )
        .heads(&[
            "Give agent-m access to s1, s2 as logs, up to 15 minutes a login, with a forced command, with no approval, without an envelope"
                .to_owned(),
            "Take 1 of agent-m's grants as logs on s1, s2, which leaves other access as logs there".to_owned(),
        ]),
        row(
            "a grant comes in that the subject's other grants give already",
            vec![swap(
                r#"{"approval":"required""#,
                r#"{"as":"logs","command":"/usr/bin/journalctl","on":"s1","ttl_s":1800,"who":"agent-m"},{"approval":"required""#,
            )],
            "the grants",
            ONE,
            vec![],
        )
        .heads(&["Add a grant of agent-m's access as logs on s1, which its other grants give already".to_owned()]),
        // policydoc.md's "Grants that give the same access" compares an envelope grant's commands as a set.
        row(
            "an envelope grant's commands are reordered",
            vec![swap(
                r#""commands":["/usr/bin/id"]"#,
                r#""commands":["/usr/bin/whoami","/usr/bin/id"]"#,
            )],
            "the grants",
            ONE,
            vec![],
        )
        .against(vec![swap(
            r#""commands":["/usr/bin/id"]"#,
            r#""commands":["/usr/bin/id","/usr/bin/whoami"]"#,
        )])
        .heads(&[NOTHING_CHANGES.to_owned()]),
        row(
            "a host has another port",
            vec![swap(r#""port":2222"#, r#""port":2223"#)],
            "the hosts",
            ONE,
            vec![
                ("host", "s1 is now".to_owned()),
                ("host", "differs in port".to_owned()),
            ],
        )
        .heads(&[
            "Reach server s1 as aaraj@s1.example.test on port 2223, with root logging in directly, checking its host key strictly, running commands through sudo"
                .to_owned(),
        ]),
        row(
            "a server goes",
            vec![],
            "the hosts",
            ONE,
            vec![],
        )
        .against(vec![add_host("s3")])
        .heads(&["Remove server s3".to_owned()]),
        row(
            "a server gains a tag that a grant names",
            vec![s1_tags(r#"["db","web"]"#)],
            "the hosts",
            ONE,
            vec![],
        )
        .heads(&["Tag server s1 db, which gives agent-m access as root".to_owned()]),
        row(
            "a server loses a tag that a grant and a delegation name",
            vec![swap(r#""tags":["db","web"]"#, r#""tags":["db"]"#)],
            "the hosts",
            ONE,
            vec![],
        )
        .heads(&["Untag server s2 web, which takes agent-m's access as logs, and which delegation ops may no longer sign for".to_owned()]),
        row(
            "a server's tag that nothing names is renamed",
            vec![s1_tags(r#"["spare2","web"]"#)],
            "the hosts",
            ONE,
            vec![],
        )
        .against(vec![s1_tags(r#"["spare","web"]"#)])
        .heads(&[
            "Tag server s1 spare2, which no grant or delegation names".to_owned(),
            "Untag server s1 spare, which no grant or delegation names".to_owned(),
        ]),
        row(
            "a server answers to another name",
            vec![swap(r#""names":["s1-alias"]"#, r#""names":["s1-other"]"#)],
            "the hosts",
            ONE,
            vec![],
        )
        .heads(&[
            "Let server s1 answer to s1-other".to_owned(),
            "Stop server s1 answering to s1-alias".to_owned(),
        ]),
        row(
            "a delegation has another quorum and reaches every server",
            vec![
                swap(r#""quorum":2"#, r#""quorum":1"#),
                swap(r#""hosts":["tag:web"],"kinds""#, r#""hosts":["*"],"kinds""#),
            ],
            "the delegations",
            ONE,
            vec![
                ("delegation", "ops is now".to_owned()),
                ("delegation", "differs in quorum".to_owned()),
                ("delegation", "hosts every server".to_owned()),
                (
                    "delegation",
                    r#"commands "/usr/local/bin/deploy""#.to_owned(),
                ),
            ],
        )
        .heads(&[
            "Let delegation ops sign certificates for every server of the tenant, as deploy, for agent-m, with 1 forced command, up to 1 hour a certificate, until 2030-03-17 17:46:40 UTC, with a quorum of 1 of 2 keys"
                .to_owned(),
        ]),
        // A scope with no `agents` allows every agent of the document, so the headline says so.
        row(
            "a delegation's scope no longer names its agents",
            vec![swap(r#""agents":["agent-m"],"#, "")],
            "the delegations",
            ONE,
            vec![("delegation", "differs in agents".to_owned())],
        )
        .heads(&[
            "Let delegation ops sign certificates for s1, s2, as deploy, for any agent, with 1 forced command, up to 1 hour a certificate, until 2030-03-17 17:46:40 UTC, with a quorum of 2 of 2 keys"
                .to_owned(),
        ]),
        row("a delegation goes", vec![], "the delegations", ONE, vec![])
            .against(vec![new_delegation(&generated_key(47))])
            .heads(&["Remove delegation ops2".to_owned()]),
        row(
            "a delegation's certificates get shorter",
            vec![swap(r#""max_ttl_s":3600}"#, r#""max_ttl_s":1800}"#)],
            "the delegations",
            ONE,
            vec![],
        )
        .heads(&["Narrow what delegation ops may sign, in longest certificate".to_owned()]),
        // A key that its host no longer holds signs for more than that host, though the scope's words stay.
        row("a delegation's host lets go of its key", vec![unheld], "the delegations", ONE, vec![])
            .against(vec![held])
            .heads(&["Let delegation web1 sign certificates for s1, for no account, for any agent, with any command, up to 1 day a certificate, until 2030-03-17 17:46:40 UTC, with a quorum of 1 of 1 key".to_owned()]),
        row(
            "a service has another URL",
            vec![swap(
                r#""coordinator_url":"https://coordinator.example.test""#,
                r#""coordinator_url":"https://coordinator2.example.test""#,
            )],
            "the services",
            ONE,
            vec![(
                "service",
                "coordinator is now url https://coordinator2.example.test".to_owned(),
            )],
        )
        .heads(&["Move your coordinator to another address".to_owned()]),
        row(
            "a console URL is added",
            vec![console("https://console.example.test")],
            "the services",
            QUORUM,
            vec![(
                "console URL",
                "added https://console.example.test".to_owned(),
            )],
        )
        .heads(&["Move your console to another address".to_owned()]),
        // A device's admin key and read key are 1 headline, which names the device by its label alone.
        row(
            "a device comes in with its admin key and its read key",
            vec![
                add_admin_key(51, "tablet"),
                swap(
                    r#"testvectors-ed25519-other"}],"roles""#,
                    &format!(
                        r#"testvectors-ed25519-other"}},{{"device":"tablet","key":{}}}],"roles""#,
                        json(&generated_key(52))
                    ),
                ),
            ],
            "the admin keys",
            "2 of 3 admin keys, and 2 of its own 4 admin keys",
            vec![
                ("admin key", "label tablet".to_owned()),
                ("read key", "device tablet".to_owned()),
            ],
        )
        .heads(&[format!(
            "Add tablet to your account (admin key {}, read key {})",
            fingerprint(&generated_key(51)),
            fingerprint(&generated_key(52))
        )]),
        row(
            "an admin key comes in alone",
            vec![add_admin_key(54, "desk")],
            "the admin keys",
            "2 of 3 admin keys, and 2 of its own 4 admin keys",
            vec![("admin key", "label desk".to_owned())],
        )
        .heads(&[format!(
            "Let desk's admin key approve changes ({})",
            fingerprint(&generated_key(54))
        )]),
        row(
            "a read key comes in alone",
            vec![swap(
                r#"testvectors-ed25519-other"}],"roles""#,
                &format!(
                    r#"testvectors-ed25519-other"}},{{"device":"laptop","key":{}}}],"roles""#,
                    json(&generated_key(53))
                ),
            )],
            "the read keys and seal keys",
            QUORUM,
            vec![("read key", "device laptop".to_owned())],
        )
        .heads(&[format!(
            "Let laptop's read key read your account ({})",
            fingerprint(&generated_key(53))
        )]),
        row(
            "a narrowing key is added",
            vec![],
            "the narrowing key and the sync keys",
            ONE,
            vec![("narrowing key", "added SHA256:".to_owned())],
        )
        .against(vec![swap(&narrowing, "")])
        .heads(&[format!(
            "Let the narrowing key narrow routine access ({})",
            fingerprint(&corpus_key("ecdsa-p521"))
        )]),
        // The threshold names both thresholds with the number of admin keys of each document, and needs a recovery
        // key's signature, because the head has a recovery key (policydoc.md, "Recovery keys").
        row(
            "the threshold goes from 1 of 2 to 2 of 3 under a recovery key",
            vec![designate_backup()],
            "the admin keys",
            "1 of 2 admin keys, a recovery key among them, and 2 of its own 3 admin keys",
            vec![("admin threshold", "changed 1 to 2".to_owned())],
        )
        .against(vec![
            designate_backup(),
            swap(r#""admin_threshold":2"#, r#""admin_threshold":1"#),
            swap(PHONE_ENTRY, ""),
            swap(PHONE_READ_KEY, ""),
        ])
        .heads(&[
            format!(
                "Add phone to your account (admin key {}, read key {})",
                fingerprint(PHONE_KEY),
                fingerprint(READ_KEY)
            ),
            "Require 2 of 3 admin keys to approve changes, instead of 1 of 2 admin keys, which needs a recovery key's signature"
                .to_owned(),
        ]),
    ]
}

/// The edit that adds an admin key of kind `sk`, with the generated key of `seed` and the label `label`, after the
/// last one.
fn add_admin_key(seed: u8, label: &str) -> (String, String) {
    swap(
        r#"}],"admin_threshold""#,
        &format!(
            r#"}},{{"key":{},"kind":"sk","label":"{label}"}}],"admin_threshold""#,
            json(&generated_key(seed))
        ),
    )
}

/// The edit that makes the admin key `backup-1` a recovery key.
fn designate_backup() -> (String, String) {
    swap(
        r#""kind":"sk","label":"backup-1""#,
        r#""kind":"recovery","label":"backup-1""#,
    )
}

/// Holds when no row went wrong, and fails with every row that did, so that a guard that breaks shows all of its rows and
/// not the first.
fn all_rows_hold(failures: &[String]) {
    assert!(
        failures.is_empty(),
        "{} rows went wrong:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// `Ok` when `holds`, and the row's `message` when it does not.
fn ensure(holds: bool, message: impl FnOnce() -> String) -> Result<(), String> {
    if holds { Ok(()) } else { Err(message()) }
}

fn check_kind(row: &Row, base: &str) -> Result<(), String> {
    let stored = edits(base, &row.stored);
    let next = next_of(&edits(base, &row.edits), &stored);
    let decoded = describe(Some(&head(1, &stored)), FRESH, &next)
        .map_err(|refusal| format!("{}: {refusal}", row.name))?;
    let change = change_of(&decoded);
    let lead = format!(
        "Compared with the stored version 1, this changes {} (",
        row.noun
    );
    ensure(change.starts_with(&lead), || {
        format!("{}: {change}", row.name)
    })?;
    ensure(
        change.ends_with(&format!(" It needs {}.", row.need)),
        || format!("{}: {change}", row.name),
    )?;
    // The headline names the stored policy as whose admin keys the first count reads.
    let of_stored = row
        .need
        .replacen(" admin keys", " admin keys of the stored policy", 1);
    let headline = applies(&decoded);
    ensure(
        headline.ends_with(&format!(", and it needs {of_stored} to sign it.")),
        || format!("{}: {headline}", row.name),
    )?;
    let headlines = decoded.description().headlines();
    ensure(headlines == row.heads, || {
        format!("{}: headlines {headlines:?}", row.name)
    })?;
    if let Some(reason) = row.reason {
        let got = decoded.description().reason();
        ensure(got == reason, || format!("{}: reason {got:?}", row.name))?;
    }
    for part in &row.says {
        ensure(change.contains(part.as_str()), || {
            format!("{}: no {part:?} in {change}", row.name)
        })?;
    }
    for (label, part) in &row.shown {
        ensure(shows(&decoded, label, part), || {
            format!(
                "{}: no {label} with {part} in {:?}",
                row.name,
                rows(&decoded)
            )
        })?;
    }
    Ok(())
}

#[test]
fn a_change_is_described_by_its_strongest_kind_and_what_it_needs_of_the_stored_admin_keys() {
    let base = base();
    let failures: Vec<String> = kinds()
        .iter()
        .filter_map(|row| check_kind(row, &base).err())
        .collect();
    all_rows_hold(&failures);
}

#[test]
fn a_rewriting_that_keeps_every_identity_is_no_change_and_needs_1_signature() {
    let base = base();
    let stored = head(1, &base);
    let cases = [
        (
            "a break-glass key as its FIDO twin",
            swap(BREAK_GLASS, &fido_twin(BREAK_GLASS)),
        ),
        (
            "a break-glass key with another comment",
            swap(BREAK_GLASS, &BREAK_GLASS.replace(" k9", " renamed")),
        ),
    ];
    let nothing = format!("Nothing differs from the stored version 1. It needs {ONE}.");
    let failures: Vec<String> = cases
        .into_iter()
        .filter_map(|(name, edit_of)| {
            let next = next_of(&edits(&base, &[edit_of]), &base);
            let decoded = describe(Some(&stored), FRESH, &next).unwrap();
            ensure(
                change_of(&decoded) == nothing
                    && decoded.description().headlines() == [NOTHING_CHANGES],
                || format!("{name}: {}", change_of(&decoded)),
            )
            .err()
        })
        .collect();
    all_rows_hold(&failures);
}

#[test]
fn a_relabelled_admin_key_is_1_changed_key_and_is_neither_added_nor_removed() {
    let base = base();
    let relabel = swap(r#""label":"backup-1""#, r#""label":"backup-2""#);
    let next = next_of(&edits(&base, &[relabel]), &base);
    let decoded = describe(Some(&head(1, &base)), FRESH, &next).unwrap();
    let change = change_of(&decoded);
    assert!(
        change.contains("the admin keys (1 changed)."),
        "the sentence counts the key as changed: {change}"
    );
    assert!(
        !change.contains(" It adds ") && !change.contains(" It removes "),
        "the sentence names no key that comes in or goes out: {change}"
    );
}

#[test]
fn a_read_key_whose_seal_key_changes_is_named_and_one_whose_device_changes_is_not() {
    let base = base();
    let with_seal = edit(
        &base,
        r#"testvectors-ed25519-other"}],"roles""#,
        &format!(
            r#"testvectors-ed25519-other","seal_key":"{}"}}],"roles""#,
            fido_seal_key()
        ),
    );
    let moved = edit(&base, r#""device":"phone""#, r#""device":"laptop""#);
    let says = format!(
        "It adds read key {} (its seal key changes).",
        fingerprint(READ_KEY)
    );
    let cases = [
        ("a seal key that goes", &with_seal, &base, true),
        ("a device that changes", &base, &moved, false),
    ];
    let failures: Vec<String> = cases
        .into_iter()
        .filter_map(|(name, stored, next, named)| {
            let decoded = describe(Some(&head(1, stored)), FRESH, &next_of(next, stored)).unwrap();
            let change = change_of(&decoded);
            let counted = change.contains("the read keys and seal keys (1 changed)");
            let names_it = change.contains(&says);
            let names_none = !change.contains(" It adds ");
            let holds = counted && if named { names_it } else { names_none };
            ensure(holds, || format!("{name}: {change}")).err()
        })
        .collect();
    all_rows_hold(&failures);
}

/// The `ca_root` of the corpus's document with roots, as the PEM text that the owner's tool writes, and the same
/// certificate with its base64 wrapped at 76 characters instead of 64.
fn roots() -> (String, String) {
    let text = corpus_text("policy-accept-services-with-ca-roots");
    let object = read(text.as_bytes(), &Limits::GRANTS, &FIELDS).unwrap();
    let services = object.optional_object("services").unwrap().unwrap();
    let root = services.string("ca_root").unwrap().to_owned();
    let body: String = root
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    let lines: Vec<&str> = body
        .as_bytes()
        .chunks(76)
        .map(|chunk| std::str::from_utf8(chunk).unwrap())
        .collect();
    let wrapped = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        lines.join("\n")
    );
    assert_ne!(root, wrapped, "the root is written differently");
    (root, wrapped)
}

#[test]
fn a_root_that_is_wrapped_again_is_no_change_and_another_url_is() {
    let text = corpus_text("policy-accept-services-with-ca-roots");
    let (root, wrapped) = roots();
    let stored = head(1, &text);

    let rewrapped = edit(&text, &quoted(&root), &quoted(&wrapped));
    let decoded = describe(Some(&stored), FRESH, &next_of(&rewrapped, &text)).unwrap();
    assert_eq!(
        change_of(&decoded),
        format!("Nothing differs from the stored version 1. It needs {ONE}.")
    );

    let moved = edit(
        &text,
        "https://ca.example.test:8443",
        "https://ca.example.test:8444",
    );
    let decoded = describe(Some(&stored), FRESH, &next_of(&moved, &text)).unwrap();
    assert!(
        change_of(&decoded).contains("this changes the services (1 changed)"),
        "{}",
        change_of(&decoded)
    );
}

/// What every move of the console to an address costs the owner, which the change sentence and the open values both end with.
const MOVE_WARNING: &str = "Passkeys work only at the address where they were made, so every passkey must be added again at the new address. If you sign in with Google, GitHub or Apple, that sign-in works at the new address only once your coordination service has registered it with them.";

/// What a move that drops the console costs the owner, in place of [`MOVE_WARNING`].
const REMOVED_WARNING: &str = "Your account no longer names a Console, so every session in the Console ends. Passkeys work only at the address where they were made, so every passkey must be added again once your account names a Console again.";

/// A co-signer reads in the change sentence each revoked host key that comes in or goes out, that a drop needs the
/// stored threshold, and that the console moves, from what to what, with the recovery key's signature that a move needs
/// when the stored policy has a recovery key. A move, a first console included, also shows both URLs and what the move
/// costs in the open values, and a change of the services that keeps the console warns of nothing.
#[test]
fn a_revoked_host_key_or_a_console_url_that_differs_is_shown_in_the_change_sentence() {
    let base = base();
    let revoked = fingerprint(&generated_key(45));
    let with_key = edits(&base, &[revoke(&generated_key(45))]);
    let with_console = edits(&base, &[console("https://console.example.test")]);
    let with_recovery = edit(
        &with_console,
        r#""kind":"sk","label":"backup-1""#,
        r#""kind":"recovery","label":"backup-1""#,
    );
    let moved = format!(
        "The console URL changes from https://console.example.test to https://console2.example.test. {MOVE_WARNING}"
    );
    let cases = [
        (
            "an added revoked host key",
            &base,
            with_key.clone(),
            format!(". It adds revoked host key {revoked}. It needs {ONE}."),
            None,
        ),
        (
            "a dropped revoked host key",
            &with_key,
            base.clone(),
            format!(
                ". It stops revoking host key {revoked}, which needs the admin threshold of the stored version 1. It needs {QUORUM}."
            ),
            None,
        ),
        (
            "a console URL that changes under a stored policy with no recovery key",
            &with_console,
            edit(&with_console, "console.example", "console2.example"),
            format!(
                ". The console moves from https://console.example.test to https://console2.example.test. {MOVE_WARNING} It needs {QUORUM}."
            ),
            Some(moved.clone()),
        ),
        (
            "a console URL that changes under a stored recovery key",
            &with_recovery,
            edit(&with_recovery, "console.example", "console2.example"),
            format!(
                ". The console moves from https://console.example.test to https://console2.example.test, which needs a recovery key's signature. {MOVE_WARNING} It needs {QUORUM}, a recovery key among them."
            ),
            Some(moved),
        ),
        (
            "a first console URL under a stored policy that names none",
            &base,
            with_console.clone(),
            format!(
                ". The console moves from none to https://console.example.test. {MOVE_WARNING} It needs {QUORUM}."
            ),
            Some(format!(
                "The console URL is now https://console.example.test, where none was named. {MOVE_WARNING}"
            )),
        ),
        (
            "a console URL that is dropped",
            &with_console,
            base.clone(),
            format!(
                ". The console moves from https://console.example.test to none. {REMOVED_WARNING} It needs {QUORUM}."
            ),
            Some(format!(
                "The console URL https://console.example.test is no longer named. {REMOVED_WARNING}"
            )),
        ),
        (
            "a coordinator pin that changes under a console that stays",
            &with_console,
            edit(&with_console, "sha256:aaaa", "sha256:cccc"),
            format!(
                "Compared with the stored version 1, this changes the services (1 changed). It needs {ONE}."
            ),
            None,
        ),
    ];
    let failures: Vec<String> = cases
        .into_iter()
        .filter_map(|(name, stored, next, says, open)| {
            let decoded = describe(Some(&head(1, stored)), FRESH, &next_of(&next, stored)).unwrap();
            let change = change_of(&decoded);
            let shown = decoded.description().change();
            ensure(change.ends_with(&says) && shown == open.as_deref(), || {
                format!("{name}: {change} | open: {shown:?}")
            })
            .err()
        })
        .collect();
    all_rows_hold(&failures);
}

#[test]
fn a_dropped_revoked_host_key_is_named_once_in_the_change_sentence() {
    let base = base();
    let key = generated_key(45);
    let stored = edits(&base, &[revoke(&key)]);
    let decoded = describe(Some(&head(1, &stored)), FRESH, &next_of(&base, &stored)).unwrap();
    let change = change_of(&decoded);
    let named = change.matches(&fingerprint(&key)).count();
    assert_eq!(named, 1, "the key is named {named} times: {change}");
}

#[test]
fn a_policy_with_nothing_stored_names_no_revoked_host_key_among_the_keys_it_brings_in() {
    let decoded = describe(None, FRESH, &corpus_text("policy-accept-revoked-host-keys")).unwrap();
    let change = change_of(&decoded);
    assert!(change.contains("It brings in 8 keys: "), "{change}");
    assert!(!change.contains("revoked host key"), "{change}");
    assert!(
        shows(&decoded, "revoked host key", "added SHA256:"),
        "{:?}",
        rows(&decoded)
    );
}

#[test]
fn every_kind_of_change_is_in_the_sentence_and_the_details_strongest_first() {
    // The rows that change a field that another row changes, or that would break a rule next to the others. A row against
    // another stored policy is left out too, because its edits are those of a next policy that follows that one.
    const LEFT_OUT: [&str; 13] = [
        "an admin key has another kind",
        "the threshold is lowered",
        "a read key moves to another device",
        "an owner grant covers a server that only the new policy has",
        "the routine CA's operator becomes the vendor",
        "a sync key is replaced",
        "the sync hours change",
        "the CA host is renamed",
        "an agent's key is replaced",
        "a device comes in with its admin key and its read key",
        "a read key comes in alone",
        "a grant has another lifetime on the same servers",
        "a role gets a sudo command that outruns the reason",
    ];
    let base = base();
    let all: Vec<(String, String)> = kinds()
        .into_iter()
        .filter(|row| row.stored.is_empty() && !LEFT_OUT.contains(&row.name))
        .flat_map(|row| row.edits)
        .collect();
    let next = next_of(&edits(&base, &all), &base);
    let decoded = describe(Some(&head(1, &base)), FRESH, &next).unwrap();

    let nouns = [
        "the admin keys",
        "the recovery keys",
        "the admin threshold",
        "the read keys and seal keys",
        "the break-glass keys",
        "the revoked host keys",
        "which servers the owner's grants cover",
        "the routine CA",
        "the narrowing key and the sync keys",
        "the agents",
        "the roles",
        "the grants",
        "the hosts",
        "the delegations",
        "the services",
    ];
    let change = change_of(&decoded);
    let places: Vec<usize> = nouns
        .iter()
        .map(|noun| {
            change
                .find(noun)
                .unwrap_or_else(|| panic!("no {noun} in {change}"))
        })
        .collect();
    assert!(
        places.windows(2).all(|pair| pair[0] < pair[1]),
        "the kinds are not in order: {change}"
    );
    let mut labels: Vec<&str> = Vec::new();
    for (label, _) in rows(&decoded)
        .into_iter()
        .skip_while(|(label, _)| *label != "admin key")
    {
        if !labels.contains(&label) {
            labels.push(label);
        }
    }
    assert_eq!(
        labels,
        [
            "admin key",
            "recovery key",
            "admin threshold",
            "read key",
            "break-glass key",
            "revoked host key",
            "owner grants",
            "routine CA key",
            "narrowing key",
            "agent",
            "role",
            "grant",
            "host",
            "delegation",
            "service",
            "console URL"
        ]
    );
}

#[test]
fn a_policy_with_nothing_stored_is_described_in_full_and_gives_its_head() {
    let base = base();
    let decoded = describe(None, FRESH, &base).unwrap();
    let description = decoded.description();
    assert_eq!(description.kind(), "Policy");
    assert!(
        applies(&decoded).contains("in full, because no policy is stored here to compare it with"),
        "{}",
        applies(&decoded)
    );
    for label in [
        "admin key",
        "read key",
        "break-glass key",
        "routine CA key",
        "agent",
        "role",
        "grant",
        "host",
        "delegation",
        "service",
    ] {
        assert!(
            shows(&decoded, label, "added "),
            "{label} is not shown as added: {:?}",
            rows(&decoded)
        );
    }
    assert_eq!(detail_value(&decoded, "routine CA run by"), "the customer");
    assert_eq!(
        detail_value(&decoded, "document hash"),
        hash_text(base.as_bytes())
    );
    assert_eq!(decoded.policy_head(), Some(&head(1, &base)));
}

#[test]
fn a_policy_with_nothing_stored_counts_and_names_the_keys_that_come_in_and_flags_a_root_role() {
    let vendor = edits(&base(), &vendor_edits());
    let reaching = swap(
        r#""logs":{"account":"logs","groups":["systemd-journal"]}"#,
        r#""logs":{"account":"logs","groups":["docker"]}"#,
    );
    let designated = swap(
        r#""kind":"sk","label":"backup-1""#,
        r#""kind":"recovery","label":"backup-1""#,
    );
    let decoded = describe(None, FRESH, &edits(&vendor, &[reaching, designated])).unwrap();
    let change = change_of(&decoded);
    // 2 admin keys, 1 recovery key, 1 read key, 1 break-glass key, the routine CA key and 2 delegate keys in the list,
    // which the count of 8 is of, so the recovery key is counted once. The 2 agent keys have a sentence each after it,
    // and the count leaves them out.
    let start = "Nothing is stored on this Mac to compare it with, so everything in it is new. It brings in 8 keys: ";
    assert!(change.starts_with(start), "{change}");
    assert!(
        change.ends_with(" It flags the role logs as reaching root."),
        "{change}"
    );
    for (label, line) in [
        ("recovery key", ADMIN_KEY),
        ("read key", READ_KEY),
        ("break-glass key", BREAK_GLASS),
        ("routine CA key", ROUTINE_CA),
    ] {
        let named = format!("{label} {}", fingerprint(line));
        assert!(change.contains(&named), "no {named} in {change}");
    }
    // An agent with no grant of its own is named with no grants, not with another agent's.
    let agent = format!(
        "It adds agent agent-n, key {}, with no grants of its own.",
        fingerprint(AGENT_N)
    );
    assert!(change.contains(&agent), "no {agent} in {change}");
    // The 2 keys of the new delegation are named together.
    assert!(
        change.contains(&format!(
            " and {} (in a new delegation with",
            fingerprint(DELEGATE_KEY)
        )),
        "{change}"
    );
    assert!(!change.contains(&fingerprint(SYNC_KEY)), "{change}");
}

#[test]
fn only_a_first_document_with_nothing_stored_is_said_to_need_its_own_keys() {
    let base = base();
    let later = follow(
        &base,
        "a document of the head that this machine never saw",
        4,
    );
    let cases = [
        (
            "version 1",
            base,
            "needs at least 2 of its own 3 admin keys",
            true,
        ),
        (
            "a later version",
            later,
            "the signatures it needs are set by a version that this device has not seen",
            false,
        ),
    ];
    let failures: Vec<String> = cases
        .into_iter()
        .filter_map(|(name, text, said, claims_own_keys)| {
            let decoded = describe(None, FRESH, &text).unwrap();
            let headline = applies(&decoded);
            ensure(
                headline.contains(said) && headline.contains("at least") == claims_own_keys,
                || format!("{name}: {headline}"),
            )
            .err()
        })
        .collect();
    all_rows_hold(&failures);
}

#[test]
fn a_key_that_comes_in_under_a_kind_that_gives_access_is_named_in_the_change_sentence() {
    let base = base();
    let stored = head(1, &base);
    let replaced = |old: &str, seed: u8, comment: &str| {
        swap(old, &format!("{} {comment}", generated_key(seed)))
    };
    let cases = [
        (
            "an admin key",
            replaced(ADMIN_KEY, 60, "k3"),
            Some(("admin key", 60)),
        ),
        (
            "a read key",
            replaced(READ_KEY, 61, "testvectors-ed25519-other"),
            Some(("read key", 61)),
        ),
        (
            "a break-glass key",
            replaced(BREAK_GLASS, 62, "k9"),
            Some(("break-glass key", 62)),
        ),
        ("a sync key", replaced(SYNC_KEY, 63, "k8"), None),
        (
            "a routine CA key that replaces the other",
            replaced(ROUTINE_CA, 64, "k5"),
            Some(("routine CA key", 64)),
        ),
        (
            "a key that joins a delegation that is kept",
            replaced(DELEGATE_KEY, 65, "k13"),
            Some(("delegate key", 65)),
        ),
        (
            "a delegation that differs and has no new key",
            swap(r#""quorum":2"#, r#""quorum":1"#),
            None,
        ),
    ];
    let failures: Vec<String> = cases
        .into_iter()
        .filter_map(|(name, edit_of, named)| {
            let next = next_of(&edits(&base, &[edit_of]), &base);
            let decoded = describe(Some(&stored), FRESH, &next).unwrap();
            let change = change_of(&decoded);
            let holds = match named {
                Some((label, seed)) => change.contains(&format!(
                    ". It adds {label} {}. It needs ",
                    fingerprint(&generated_key(seed))
                )),
                None => !change.contains(" It adds "),
            };
            ensure(holds, || format!("{name}: {change}")).err()
        })
        .collect();
    all_rows_hold(&failures);
}

/// The agents that `add_agents` writes after `agent-n`, in the order of their names, each with the seed of its key.
const NEW_AGENTS: [(&str, u8); 7] = [
    ("agent-o", 80),
    ("agent-p", 81),
    ("agent-q", 82),
    ("agent-r", 83),
    ("agent-s", 84),
    ("agent-t", 85),
    ("agent-u", 86),
];

/// The edit that adds the first `count` of `NEW_AGENTS` after `agent-n`, each with no grant.
fn add_agents(count: usize) -> (String, String) {
    let last = format!(r#""agent-n":{{"key":{}}}"#, json(AGENT_N));
    let added: Vec<String> = NEW_AGENTS
        .iter()
        .take(count)
        .map(|(name, seed)| format!(r#","{name}":{{"key":{}}}"#, json(&generated_key(*seed))))
        .collect();
    (last.clone(), format!("{last}{}", added.concat()))
}

/// The sentence that names the agent of `NEW_AGENTS` at `position` when it has no grant.
fn named_without_grants(position: usize) -> String {
    let (name, seed) = NEW_AGENTS[position];
    format!(
        "It adds agent {name}, key {}, with no grants of its own.",
        fingerprint(&generated_key(seed))
    )
}

/// The edit that gives `agent-o` the grants `grants`, after the last grant of `agent-m`.
fn add_grants(grants: &[&str]) -> (String, String) {
    swap(
        r#""who":"agent-m"}]"#,
        &format!(r#""who":"agent-m"}},{}]"#, grants.join(",")),
    )
}

#[test]
fn a_new_or_rekeyed_agent_is_named_in_a_sentence_of_its_own_with_its_key_and_grants() {
    let base = base();
    let stored = head(1, &base);
    let rekey = swap(
        &corpus_key("rsa-2048"),
        &format!("{} k12", generated_key(90)),
    );
    let all: Vec<String> = (0..NEW_AGENTS.len()).map(named_without_grants).collect();
    let agent_o = fingerprint(&generated_key(80));
    let cases = [
        (
            "an agent with grants on 2 targets, 1 of them written twice",
            vec![
                add_agents(1),
                add_grants(&[
                    r#"{"as":"logs","on":"tag:web","who":"agent-o"}"#,
                    r#"{"as":"logs","on":"s1","who":"agent-o"}"#,
                    r#"{"as":"logs","on":"s1","ttl_s":600,"who":"agent-o"}"#,
                ]),
            ],
            format!("It adds agent agent-o, key {agent_o}, to role logs on host s1 and tag:web."),
        ),
        (
            "an agent with no grant, beside another agent that has some",
            vec![add_agents(1)],
            named_without_grants(0),
        ),
        (
            "an agent whose key is replaced, with an approval grant and an envelope grant",
            vec![rekey],
            format!(
                "It gives agent agent-m a new key, {}, to role logs on tag:web and to role root on tag:db (approval required) \
                 and to role root on host s2 (envelope).",
                fingerprint(&generated_key(90))
            ),
        ),
        (
            "7 agents, which are all named, each in its own sentence",
            vec![add_agents(7)],
            all.join(" "),
        ),
        (
            "a server named none",
            vec![
                // The keys of an object are in order, so `none` comes before `s1`.
                swap(
                    r#""hosts":{"s1":"#,
                    r#""hosts":{"none":{"target":"aaraj@none.example.test"},"s1":"#,
                ),
                add_agents(1),
                add_grants(&[r#"{"as":"logs","on":"none","who":"agent-o"}"#]),
            ],
            format!("It adds agent agent-o, key {agent_o}, to role logs on host none."),
        ),
        (
            "a role named nothing, which reads as a role and not as no access",
            vec![
                add_agents(1),
                add_grants(&[
                    r#"{"approval":"required","as":"nothing","max_s":1800,"on":"s1","who":"agent-o"}"#,
                ]),
            ],
            format!(
                "It adds agent agent-o, key {agent_o}, to role nothing on host s1 (approval required)."
            ),
        ),
        (
            "every server",
            vec![
                add_agents(1),
                add_grants(&[r#"{"as":"logs","on":"*","who":"agent-o"}"#]),
            ],
            format!("It adds agent agent-o, key {agent_o}, to role logs on every server."),
        ),
    ];
    let failures: Vec<String> = cases
        .into_iter()
        .filter_map(|(name, edits_of, named)| {
            let next = next_of(&edits(&base, &edits_of), &base);
            let decoded = describe(Some(&stored), FRESH, &next).unwrap();
            let change = change_of(&decoded);
            ensure(change.contains(&format!(" {named} It needs ")), || {
                format!("{name}: {change}")
            })
            .err()
        })
        .collect();
    all_rows_hold(&failures);
}

/// The base document with the delegation `web1` after `ops`, which the host `host` holds with the key line `key` until
/// `expires`.
fn with_host_delegation(host: &str, key: &str, expires: i64) -> String {
    let hosts = format!(r#"["{host}"]"#);
    with_delegation(&Delegated {
        host: Some(host),
        hosts: &hosts,
        kinds: r#"["cert"]"#,
        keys: &[key],
        expires,
        ..Delegated::default()
    })
}

/// The delegation that `with_delegation` adds after `ops`, with `hosts`, `kinds` and `accounts` as JSON lists, where no
/// accounts is the empty text, since the document leaves out an empty list. It has no agents and no commands, which is
/// every agent and every command.
struct Delegated<'a> {
    name: &'a str,
    host: Option<&'a str>,
    hosts: &'a str,
    kinds: &'a str,
    accounts: &'a str,
    keys: &'a [&'a str],
    expires: i64,
}

impl Default for Delegated<'_> {
    fn default() -> Self {
        Self {
            name: "web1",
            host: None,
            hosts: r#"["*"]"#,
            kinds: r#"["cert"]"#,
            accounts: "",
            keys: &[],
            expires: 1_900_000_000,
        }
    }
}

/// The base document with the delegation `delegated` added after `ops`.
fn with_delegation(delegated: &Delegated<'_>) -> String {
    let (anchor, added) = delegation_edit(delegated);
    edit(&base(), &anchor, &added)
}

/// The edit that adds the delegation `delegated` after `ops`.
fn delegation_edit(delegated: &Delegated<'_>) -> (String, String) {
    let Delegated {
        name,
        host,
        hosts,
        kinds,
        accounts,
        keys,
        expires,
    } = delegated;
    let held = host.map_or_else(String::new, |host| format!(r#""host":"{host}","#));
    let keys: Vec<String> = keys.iter().map(|key| json(key)).collect();
    let accounts = if accounts.is_empty() {
        String::new()
    } else {
        format!(r#""accounts":{accounts},"#)
    };
    swap(
        r#""max_ttl_s":3600}}},"expires""#,
        &format!(
            r#""max_ttl_s":3600}}}},"{name}":{{"expires":{expires},{held}"keys":[{}],"quorum":1,"scope":{{{accounts}"hosts":{hosts},"kinds":{kinds}}}}}}},"expires""#,
            keys.join(",")
        ),
    )
}

#[test]
fn a_key_that_a_host_holds_is_named_with_its_host_when_it_comes_in_goes_out_or_moves() {
    let base = base();
    let key = generated_key(67);
    let (s1, s2) = (
        with_host_delegation("s1", &key, 1_900_000_000),
        with_host_delegation("s2", &key, 1_900_000_000),
    );
    let s1_later = with_host_delegation("s1", &key, 1_900_000_001);
    let (named, nothing) = (
        format!("delegate key {} held by host", fingerprint(&key)),
        None::<&str>,
    );
    // The row, what is stored, what follows, the host that the sentence says comes in and the host it says goes out, and
    // the part of the delegation's detail row.
    let cases = [
        ("added", &base, &s1, Some("s1"), nothing, "held by host s1"),
        ("removed", &s1, &base, nothing, Some("s1"), "web1"),
        (
            "moved",
            &s1,
            &s2,
            Some("s2"),
            Some("s1"),
            "differs in held by host",
        ),
        (
            "kept with another expiry",
            &s1,
            &s1_later,
            nothing,
            nothing,
            "differs in expires",
        ),
    ];
    let failures: Vec<String> = cases
        .into_iter()
        .filter_map(|(name, from, to, comes, goes, detail)| {
            let decoded = describe(Some(&head(1, from)), FRESH, &next_of(to, from)).unwrap();
            let change = change_of(&decoded);
            // A key of a new delegation is named once more, by what the delegation signs for, so the host ends the note
            // or is followed by that.
            let says = |verb: &str, host: Option<&str>| match host {
                Some(host) => change
                    .split_once(&format!(". It {verb} {named} {host}"))
                    .is_some_and(|(_, after)| {
                        after.starts_with(". ") || after.starts_with(" and ")
                    }),
                None => !change.contains(&format!(" It {verb} ")),
            };
            ensure(
                says("adds", comes)
                    && says("removes", goes)
                    && shows(&decoded, "delegation", detail),
                || format!("{name}: {change}"),
            )
            .err()
        })
        .collect();
    all_rows_hold(&failures);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "1 table of every place that a key comes in from, so that a plant shows every row it turns red"
)]
fn a_key_that_comes_in_is_named_with_what_it_gains_and_a_key_that_moves_to_less_is_not() {
    let (key, added) = (generated_key(68), generated_key(69));
    let (named, new) = (fingerprint(&key), fingerprint(&added));
    let held = with_host_delegation("s1", &key, 1_900_000_000);
    let wide = Delegated {
        kinds: r#"["cert","policy"]"#,
        accounts: r#"["root"]"#,
        keys: &[&key],
        ..Delegated::default()
    };
    let freed = with_delegation(&wide);
    let freed_with_new_key = with_delegation(&Delegated {
        keys: &[&key, &added],
        ..wide
    });
    let moved = with_delegation(&Delegated {
        name: "web2",
        ..wide
    });
    let narrow = with_delegation(&Delegated {
        hosts: r#"["s1"]"#,
        keys: &[&key],
        ..Delegated::default()
    });
    let narrow_moved = with_delegation(&Delegated {
        name: "web2",
        hosts: r#"["s1"]"#,
        keys: &[&key],
        ..Delegated::default()
    });
    let held_by_s1 = Delegated {
        name: "web2",
        host: Some("s1"),
        hosts: r#"["s1"]"#,
        keys: &[&key],
        ..Delegated::default()
    };
    let held_wider = with_delegation(&Delegated {
        accounts: r#"["root"]"#,
        expires: 1_900_000_001,
        ..held_by_s1
    });
    let held_narrower = with_delegation(&held_by_s1);
    let held_with_other_key = with_delegation(&Delegated {
        name: "web1",
        keys: &[&added],
        ..held_by_s1
    });
    let (anchor, new_wide) = new_delegation(&key);
    let base = base();
    let in_a_new_delegation = edit(&base, &anchor, &new_wide);
    let two_in_a_new_delegation = with_delegation(&Delegated {
        keys: &[&key, &added],
        ..Delegated::default()
    });
    let freed_note = format!(
        "delegate key {named} (no longer held by host s1, now with hosts every server, kinds cert, policy, accounts root, any agent, \
         any command, quorum 1, longest certificate 86400 seconds (the default), expires 2030-03-17 17:46:40 UTC)"
    );
    // The row, what is stored, what follows, what the change sentence says changed, and the whole of what it says
    // between the summary and the need.
    let cases = [
        (
            "host dropped and scope widened",
            &held,
            &freed,
            "the delegations (1 changed)",
            format!(
                ". It adds {freed_note}. It removes delegate key {named} held by host s1. \
                 It widens delegation web1 (hosts, kinds, accounts). It needs "
            ),
        ),
        (
            "host dropped and a key added in the same edit",
            &held,
            &freed_with_new_key,
            "the delegations (1 changed)",
            format!(
                ". It adds {freed_note} and delegate key {new}. It removes delegate key {named} held by host s1. \
                 It widens delegation web1 (hosts, kinds, accounts). It needs "
            ),
        ),
        (
            "host's key moved to a delegation with a new ID and no host",
            &held,
            &moved,
            "the delegations (1 added, 1 removed)",
            format!(
                ". It adds {freed_note}. It removes delegate key {named} held by host s1. It needs "
            ),
        ),
        (
            "host gained",
            &narrow,
            &held,
            "the delegations (1 changed)",
            format!(". It adds delegate key {named} held by host s1. It needs "),
        ),
        (
            "key moved to a wider delegation with a new ID",
            &narrow,
            &moved,
            "the delegations (1 added, 1 removed)",
            format!(
                ". It adds delegate key {named} (moved from delegation web1, widening hosts, kinds, accounts). It needs "
            ),
        ),
        (
            "key moved into a host's delegation with a new ID that widens accounts and expires",
            &narrow,
            &held_wider,
            "the delegations (1 added, 1 removed)",
            format!(
                ". It adds delegate key {named} held by host s1 and delegate key {named} \
                 (moved from delegation web1, widening accounts, expires). It needs "
            ),
        ),
        (
            "a host's key replaced by a new key",
            &held,
            &held_with_other_key,
            "the delegations (1 changed)",
            format!(
                ". It adds delegate key {new} held by host s1. It removes delegate key {named} held by host s1. It needs "
            ),
        ),
        (
            "key moved into a host's delegation with a new ID that gives less",
            &freed,
            &held_narrower,
            "the delegations (1 added, 1 removed)",
            format!(". It adds delegate key {named} held by host s1. It needs "),
        ),
        (
            "key moved to a narrower delegation with a new ID",
            &freed,
            &narrow_moved,
            "the delegations (1 added, 1 removed)",
            ". It needs ".to_owned(),
        ),
        (
            "key in a new delegation that signs as root for any command",
            &base,
            &in_a_new_delegation,
            "the delegations (1 added)",
            format!(
                ". It adds delegate key {named} (in a new delegation with hosts tag:web, kinds cert, accounts root, \
                 any agent, any command, quorum 1, longest certificate 86400 seconds (the default), expires 2030-03-17 17:46:40 UTC). \
                 It needs "
            ),
        ),
        (
            "2 keys in a new delegation, which has its reach written once",
            &base,
            &two_in_a_new_delegation,
            "the delegations (1 added)",
            format!(
                ". It adds delegate keys {named} and {new} (in a new delegation with hosts every server, kinds cert, accounts none, \
                 any agent, any command, quorum 1, longest certificate 86400 seconds (the default), expires 2030-03-17 17:46:40 UTC). \
                 It needs "
            ),
        ),
    ];
    let failures: Vec<String> = cases
        .into_iter()
        .filter_map(|(name, from, to, clause, sentence)| {
            let decoded = describe(Some(&head(1, from)), FRESH, &next_of(to, from)).unwrap();
            let change = change_of(&decoded);
            let wanted = format!(
                "Compared with the stored version 1, this changes {clause}{sentence}{ONE}."
            );
            ensure(change == wanted, || format!("{name}: {change}")).err()
        })
        .collect();
    all_rows_hold(&failures);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "1 table of every field that widens, so that a plant shows every row it turns red"
)]
fn a_delegation_that_gives_more_is_named_in_the_sentence_and_one_that_gives_less_is_not() {
    let base = base();
    let hosts = |was: &str, now: &str| {
        swap(
            &format!(r#""hosts":[{was}]"#),
            &format!(r#""hosts":[{now}]"#),
        )
    };
    // The row, the edits that make the stored policy from the base document, the edits that make what follows it, and
    // the fields that the sentence says widen, or none when it says nothing of the delegation.
    let cases = vec![
        (
            "a host that the scope names comes in",
            vec![hosts(r#""tag:web""#, r#""s1""#)],
            vec![hosts(r#""tag:web""#, r#""s1","s2""#)],
            Some("hosts"),
        ),
        (
            "a host gains a tag that the scope names",
            vec![hosts(r#""tag:web""#, r#""tag:db""#)],
            vec![
                hosts(r#""tag:web""#, r#""tag:db""#),
                swap(r#""tags":["web"]"#, r#""tags":["web","db"]"#),
            ],
            Some("hosts"),
        ),
        (
            "a host is added where the scope names every host",
            vec![hosts(r#""tag:web""#, r#""*""#)],
            vec![hosts(r#""tag:web""#, r#""*""#), add_host("s3")],
            Some("hosts"),
        ),
        (
            "an agent is added where the scope names no agent",
            vec![swap(r#""agents":["agent-m"],"#, "")],
            vec![
                swap(r#""agents":["agent-m"],"#, ""),
                add_agent(&generated_key(70)),
            ],
            Some("agents"),
        ),
        (
            "an account comes in",
            vec![],
            vec![swap(
                r#""accounts":["deploy"]"#,
                r#""accounts":["deploy","logs"]"#,
            )],
            Some("accounts"),
        ),
        (
            "the policy kind comes in",
            vec![],
            vec![swap(r#""kinds":["cert"]"#, r#""kinds":["cert","policy"]"#)],
            Some("kinds"),
        ),
        (
            "an agent comes in",
            vec![],
            vec![swap(
                r#""agents":["agent-m"]"#,
                r#""agents":["agent-m","agent-n"]"#,
            )],
            Some("agents"),
        ),
        (
            "the agents are no longer limited",
            vec![],
            vec![swap(r#""agents":["agent-m"],"#, "")],
            Some("agents"),
        ),
        (
            "a command comes in",
            vec![],
            vec![swap(
                r#""commands":["/usr/local/bin/deploy"]"#,
                r#""commands":["/usr/local/bin/deploy","/usr/bin/id"]"#,
            )],
            Some("commands"),
        ),
        (
            "the delegation expires later",
            vec![],
            vec![swap(r#""expires":1900000000"#, r#""expires":1900000001"#)],
            Some("expires"),
        ),
        (
            "the longest certificate gets longer",
            vec![],
            vec![swap(r#""max_ttl_s":3600"#, r#""max_ttl_s":7200"#)],
            Some("longest certificate"),
        ),
        (
            "the longest certificate is no longer set, which is 86,400, after a smaller one",
            vec![],
            vec![swap(r#","max_ttl_s":3600"#, "")],
            Some("longest certificate"),
        ),
        (
            "the quorum gets lower",
            vec![],
            vec![swap(r#""quorum":2"#, r#""quorum":1"#)],
            Some("quorum"),
        ),
        (
            "a host comes in where the stored one has every host",
            vec![hosts(r#""tag:web""#, r#""*""#)],
            vec![hosts(r#""tag:web""#, r#""*","s1""#)],
            None,
        ),
        (
            "every field gives less than the stored one",
            vec![
                swap(
                    r#""accounts":["deploy"]"#,
                    r#""accounts":["deploy","logs"]"#,
                ),
                swap(r#""kinds":["cert"]"#, r#""kinds":["cert","policy"]"#),
                swap(r#""agents":["agent-m"],"#, ""),
                swap(r#""commands":["/usr/local/bin/deploy"],"#, ""),
                swap(r#""expires":1900000000"#, r#""expires":1900000001"#),
                swap(r#","max_ttl_s":3600"#, ""),
                swap(r#""quorum":2"#, r#""quorum":1"#),
            ],
            vec![hosts(r#""tag:web""#, r#""s1""#)],
            None,
        ),
    ];
    let failures: Vec<String> = cases
        .into_iter()
        .filter_map(|(name, stored_edits, edits_of, widened)| {
            let (stored_text, next) = (edits(&base, &stored_edits), edits(&base, &edits_of));
            let decoded = describe(
                Some(&head(1, &stored_text)),
                FRESH,
                &next_of(&next, &stored_text),
            )
            .unwrap();
            let change = change_of(&decoded);
            // The delegate keys stay where they are, so none is named, and only the delegation's own widening is. An
            // agent that the row adds is named as an agent.
            let holds = !change.contains("delegate key")
                && match widened {
                    Some(fields) => change
                        .contains(&format!(". It widens delegation ops ({fields}). It needs ")),
                    None => !change.contains(" It widens "),
                };
            ensure(holds, || format!("{name}: {change}")).err()
        })
        .collect();
    all_rows_hold(&failures);
}

#[test]
fn a_field_whose_absence_means_unrestricted_is_shown_as_what_it_allows_and_never_as_none() {
    let base = base();
    // The row, the field that the edit drops from the base document, the detail that shows the kept item, and the words
    // of the absence that it must hold (policydoc.md, "The agent object" and "The scope object").
    let cases = [
        (
            "an agent's from",
            r#""from":"192.0.2.4/31,198.51.100.7","#,
            "agent",
            "from any address",
        ),
        (
            "a scope's agents",
            r#""agents":["agent-m"],"#,
            "delegation",
            ", any agent, ",
        ),
        (
            "a scope's commands",
            r#""commands":["/usr/local/bin/deploy"],"#,
            "delegation",
            ", any command, ",
        ),
        (
            "a scope's max_ttl_s",
            r#","max_ttl_s":3600"#,
            "delegation",
            "longest certificate 86400 seconds (the default)",
        ),
    ];
    let failures: Vec<String> = cases
        .into_iter()
        .filter_map(|(name, field, label, absent)| {
            let decoded = describe(
                Some(&head(1, &base)),
                FRESH,
                &next_of(&edit(&base, field, ""), &base),
            )
            .unwrap();
            ensure(shows(&decoded, label, absent), || {
                format!("{name}: {}", detail_value(&decoded, label))
            })
            .err()
        })
        .collect();
    all_rows_hold(&failures);
}

#[test]
fn an_agent_whose_from_allows_more_addresses_is_named_in_the_sentence_and_one_that_allows_fewer_is_not()
 {
    let base = base();
    let from = |now: Option<&str>| {
        swap(
            r#""from":"192.0.2.4/31,198.51.100.7","#,
            &now.map_or_else(String::new, |now| format!(r#""from":"{now}","#)),
        )
    };
    // The row, the from that agent-m has after the edit, the widening that the sentence names, or none, and the
    // headline.
    let cases = [
        (
            "the from is dropped",
            None,
            Some("It widens agent agent-m (from, now any address)."),
            "Let agent agent-m sign in from any address",
        ),
        (
            "the from gains an address",
            Some("192.0.2.4/31,198.51.100.7,203.0.113.9"),
            Some("It widens agent agent-m (from, now 192.0.2.4/31,198.51.100.7,203.0.113.9)."),
            "Let agent agent-m sign in from 192.0.2.4/31, 198.51.100.7 and 203.0.113.9",
        ),
        (
            "the from loses an address",
            Some("198.51.100.7"),
            None,
            "Limit agent agent-m to signing in from 198.51.100.7",
        ),
    ];
    let failures: Vec<String> = cases
        .into_iter()
        .filter_map(|(name, now, widens, headline)| {
            let next = next_of(&edits(&base, &[from(now)]), &base);
            let decoded = describe(Some(&head(1, &base)), FRESH, &next).unwrap();
            let change = change_of(&decoded);
            let headlines = decoded.description().headlines();
            let holds = match widens {
                Some(note) => change.contains(note),
                None => !change.contains(" It widens "),
            } && headlines == [headline];
            ensure(holds, || format!("{name}: {change} {headlines:?}")).err()
        })
        .collect();
    all_rows_hold(&failures);
}

#[test]
fn a_role_that_reaches_root_is_flagged_and_is_no_change_when_the_stored_policy_has_it_too() {
    let customer = base();
    let vendor = edits(&customer, &vendor_edits());
    let stored = edit(
        &vendor,
        r#""logs":{"account":"logs","groups":["systemd-journal"]}"#,
        r#""logs":{"account":"logs","groups":["docker"]}"#,
    );
    let decoded = describe(Some(&head(1, &stored)), FRESH, &next_of(&stored, &stored)).unwrap();
    assert_eq!(decoded.description().headlines(), [NOTHING_CHANGES]);
    assert_eq!(
        change_of(&decoded),
        format!(
            "Nothing differs from the stored version 1. It flags the role logs as reaching root. It needs {ONE}."
        )
    );
    assert!(shows(
        &decoded,
        "root-reaching role",
        "logs is in the groups docker"
    ));
}

#[test]
fn a_document_that_follows_the_stored_one_gives_its_own_head() {
    let base = base();
    let next = next_of(&base, &base);
    let decoded = describe(Some(&head(1, &base)), FRESH, &next).unwrap();
    assert_eq!(decoded.policy_head(), Some(&head(2, &next)));
    assert_eq!(decoded.to_sign()[0].namespace(), Some(NAMESPACE));
}

#[test]
fn a_document_is_refused_unless_it_follows_the_stored_policy_and_is_fresh() {
    let base = base();
    let stored = head(1, &base);
    let second = next_of(&base, &base);
    let other_tenant = |text: &str| {
        edit(
            text,
            r#""tenant":"0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74""#,
            r#""tenant":"5e2f0c1d-8a3b-4f6e-b7c9-1d2e3f4a5b6c""#,
        )
    };
    let cases = [
        (
            "another tenant, at the next version",
            Some(&stored),
            FRESH,
            other_tenant(&second),
            Refusal::Chain(ChainFault::Tenant),
        ),
        (
            "another tenant, at a later version",
            Some(&stored),
            FRESH,
            other_tenant(&follow(&base, &base, 5)),
            Refusal::Chain(ChainFault::Tenant),
        ),
        (
            "a version that is 2 after the stored one, whose previous is the unseen version between",
            Some(&stored),
            FRESH,
            follow(&base, &second, 3),
            Refusal::Chain(ChainFault::Gap),
        ),
        (
            "the next version that names another previous",
            Some(&stored),
            FRESH,
            corpus_text("policy-accept-second-version"),
            Refusal::Chain(ChainFault::Previous),
        ),
        (
            "a document that expires at the clock",
            Some(&stored),
            EXPIRES,
            second.clone(),
            Refusal::Chain(ChainFault::Expired),
        ),
        (
            "a first document that expires at the clock",
            None,
            EXPIRES,
            base.clone(),
            Refusal::Chain(ChainFault::Expired),
        ),
    ];
    let failures: Vec<String> = cases
        .into_iter()
        .filter_map(|(name, stored, now, text, want)| {
            let got = describe(stored, now, &text);
            ensure(matches!(&got, Err(refusal) if *refusal == want), || {
                format!(
                    "{name}: wanted {want:?}, got {:?}",
                    got.map(|_| "a description")
                )
            })
            .err()
        })
        .collect();
    all_rows_hold(&failures);
}

/// A first policy becomes the head that picks the tenant of every token the read key signs, so it is for the tenant that
/// the device is enrolled in when the device has one. With no enrolled tenant nothing holds it, so its tenant is open
/// (signer.md, item 5 of the open values).
#[test]
fn a_first_policy_is_for_the_enrolled_tenant_and_shows_its_tenant_open_when_nothing_holds_it() {
    const ENROLLED: &str = "01234567-89ab-cdef-0123-456789abcdef";
    let base = base();
    let own = edit(
        &base,
        r#""tenant":"0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74""#,
        &format!(r#""tenant":"{ENROLLED}""#),
    );
    let cases = [
        (
            "a policy of the enrolled tenant",
            Some(ENROLLED),
            own,
            Ok(None),
        ),
        (
            "a policy on a device with no enrolled tenant",
            None,
            base.clone(),
            Ok(Some("Your account's tenant is 0b1f4c9e.".to_owned())),
        ),
        (
            "a policy of another tenant",
            Some(ENROLLED),
            base,
            Err(Refusal::Chain(ChainFault::EnrolledTenant)),
        ),
    ];
    let failures: Vec<String> = cases
        .into_iter()
        .filter_map(|(name, enrolled, text, want)| {
            let got = describe_enrolled(enrolled, None, FRESH, &text)
                .map(|decoded| decoded.description().change().map(str::to_owned));
            ensure(got == want, || {
                format!("{name}: wanted {want:?}, got {got:?}")
            })
            .err()
        })
        .collect();
    all_rows_hold(&failures);
}

/// A device that holds an anchor takes its first baseline only from the anchor, by `follow` (signer.md, "`follow`",
/// step 2), so it signs no policy with nothing stored, even the one that the anchor names.
#[test]
fn a_policy_with_nothing_stored_is_refused_while_the_device_holds_an_anchor() {
    let base = base();
    let key = KeyLine::parse(&corpus_key("ed25519")).expect("a corpus key line");
    let anchor = Anchor::new(
        "0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74",
        1,
        &Sha256::digest(base.as_bytes()),
    )
    .expect("an anchor");
    let context = Context::new(KeyRole::Admin, &key, FRESH).with_anchor(anchor);
    let got = decode(
        Subcommand::Sign {
            message_stdin: true,
        },
        &context,
        &stdin(NAMESPACE, base.as_bytes()),
    );
    assert_eq!(
        got.err(),
        Some(Refusal::Chain(ChainFault::AnchorHeld)),
        "the anchor's own policy, signed with nothing stored"
    );
}

/// The batches are the only path that holds a policy to the seal key of the helper's own device (signer.md,
/// "`seal-pub` and `open-seal`"), so a helper that answers `seal-pub` signs no policy through a plain `sign`.
#[test]
fn a_plain_sign_of_a_policy_is_refused_while_the_helper_answers_seal_pub() {
    let base = base();
    let key = KeyLine::parse(&corpus_key("ed25519")).expect("a corpus key line");
    let answer = SealKey::parse(&seal_key_of(&corpus_key("ecdsa-p256"))).expect("a seal key");
    let context = Context::new(KeyRole::Admin, &key, FRESH).with_seal_pub(answer);
    let got = decode(
        Subcommand::Sign {
            message_stdin: true,
        },
        &context,
        &stdin(NAMESPACE, base.as_bytes()),
    );
    assert_eq!(
        got.err().map(|refusal| refusal.to_string()),
        Some("refusing to sign: the policy document is refused: this helper answers seal-pub, and it signs a policy only in sign-publish, sign-host-certs or sign-first-publish, which hold this device's seal key".to_owned()),
    );
}

/// A row of the stored policies that are refused: its name, the head, and what the refusal has to be.
type Stored = (&'static str, PolicyHead, fn(&Refusal) -> bool);

#[test]
fn a_stored_policy_that_is_not_what_its_head_says_is_refused_and_never_described_in_full() {
    let base = base();
    let next = next_of(&base, &base);
    let mut flipped = Sha256::digest(base.as_bytes()).to_vec();
    flipped[0] ^= 1;

    let too_long = vec![b' '; Limits::GRANTS.max_bytes + 1];
    let cases: [Stored; 4] = [
        (
            "a document longer than a policy may be, whose hash is right",
            PolicyHead::new(1, &Sha256::digest(&too_long), too_long).unwrap(),
            |got| *got == Refusal::StoredPolicy(StoredFault::TooLarge),
        ),
        (
            "a document that does not hash to its hash",
            PolicyHead::new(1, &flipped, base.clone().into_bytes()).unwrap(),
            |got| *got == Refusal::StoredPolicy(StoredFault::HashMismatch),
        ),
        (
            "a document that breaks a rule",
            head(1, &corpus_text("policy-refuse-threshold-0")),
            |got| {
                matches!(got, Refusal::StoredPolicy(StoredFault::Document(fault))
                    if fault.reason().name() == "Invalid")
            },
        ),
        (
            "a document at another version than the head's",
            head(5, &base),
            |got| *got == Refusal::StoredPolicy(StoredFault::VersionMismatch),
        ),
    ];
    let failures: Vec<String> = cases
        .iter()
        .filter_map(|(name, stored, is_wanted)| {
            let got = describe(Some(stored), FRESH, &next).map(|_| "a description");
            ensure(matches!(&got, Err(refusal) if is_wanted(refusal)), || {
                format!("{name}: {got:?}")
            })
            .err()
        })
        .collect();
    all_rows_hold(&failures);
}

#[test]
fn a_server_that_only_the_stored_policy_has_is_not_a_move_of_the_owners_grants() {
    // The stored policy has a server `s3` that the owner's grant on `*` covers. The next policy drops it and covers the
    // servers that carry `web`, which `s3` never carried, so only the server that is gone loses the grant.
    let base = base();
    let with_s3 = edit(
        &base,
        r#"}},"narrowing_key""#,
        r#"},"s3":{"addrs":["192.0.2.12"],"tags":["x"]}},"narrowing_key""#,
    );
    let narrowed = edit(&base, OWNER_GRANT, OWNER_GRANT_ON_WEB);
    let decoded = describe(
        Some(&head(1, &with_s3)),
        FRESH,
        &next_of(&narrowed, &with_s3),
    )
    .unwrap();
    assert_eq!(
        change_of(&decoded),
        "Compared with the stored version 1, this changes the grants (1 added, 1 removed) and the hosts (1 removed). It needs 1 of 3 admin keys."
    );
}

#[test]
fn a_document_that_is_not_ahead_of_the_stored_one_is_described_for_the_app_to_refuse() {
    let base = base();
    let second_of_corpus = corpus_text("policy-accept-second-version");
    let cases = [
        (
            "the same version",
            head(1, &base),
            base.clone(),
            "which has the version of the stored policy, 1,",
        ),
        (
            "an older version",
            head(2, &second_of_corpus),
            base.clone(),
            "which is older than the stored version 2,",
        ),
    ];
    let check = |(name, stored, next, position): &(&str, PolicyHead, String, &str)| {
        let decoded =
            describe(Some(stored), FRESH, next).map_err(|refusal| format!("{name}: {refusal}"))?;
        let nothing = format!(
            "Nothing differs from the stored version {}. It needs {ONE}.",
            stored.version()
        );
        ensure(applies(&decoded).contains(position), || {
            format!("{name}: {}", applies(&decoded))
        })?;
        ensure(change_of(&decoded) == nothing, || {
            format!("{name}: {}", change_of(&decoded))
        })
    };
    let failures: Vec<String> = cases.iter().filter_map(|row| check(row).err()).collect();
    all_rows_hold(&failures);
}

#[test]
fn a_key_is_shown_by_its_fingerprint_first_and_its_comment_quoted_and_clipped_after_it() {
    let base = base();
    let stored = head(1, &base);
    // A comment that looks like a fingerprint and pads the line with spaces, which is longer than the 64 characters
    // that a description shows of it.
    let imitation = format!("SHA256:{}{}pad", "A".repeat(43), " ".repeat(25));
    let clipped: String = imitation.chars().take(64).collect();
    let cases = [
        (
            "a comment that imitates a fingerprint and pads the line",
            imitation,
            format!("comment \"{clipped}...\")"),
        ),
        (
            "a comment of 100 characters",
            "c".repeat(100),
            format!("comment \"{}...\")", "c".repeat(64)),
        ),
        (
            "a comment with a backslash",
            r"a\b".to_owned(),
            r#"comment "a\\b")"#.to_owned(),
        ),
    ];
    let check = |(name, comment, shown): &(&str, String, String)| {
        let line = format!("{} {comment}", generated_key(50));
        let next = next_of(&edits(&base, &[add_agent(&line)]), &base);
        let decoded = describe(Some(&stored), FRESH, &next)
            .map_err(|refusal| format!("{name}: {refusal}"))?;
        let value = detail_value(&decoded, "agent");
        let start = format!(
            "added agent-o: key {} (ssh-ed25519, ",
            fingerprint(&generated_key(50))
        );
        ensure(value.starts_with(&start), || format!("{name}: {value}"))?;
        ensure(value[start.len()..].starts_with(shown), || {
            format!("{name}: {value}")
        })
    };
    let failures: Vec<String> = cases.iter().filter_map(|row| check(row).err()).collect();
    all_rows_hold(&failures);
}

#[test]
fn a_command_of_the_document_is_quoted_and_escaped_so_it_cannot_pass_for_the_describers_words() {
    let base = base();
    let stored = head(1, &base);
    let old = r#"["/usr/bin/systemctl restart caddy"]"#;
    let cases = [
        (
            "a quote that would end the command and start another",
            r#"["/bin/x\", \"/bin/y"]"#.to_owned(),
            r#"sudo "/bin/x\", \"/bin/y","#.to_owned(),
        ),
        (
            "a control character and a right-to-left override",
            format!("[\"a\\u0007b{}c\"]", '\u{202E}'),
            r#"sudo "a\u{0007}b\u{202E}c" with no arguments,"#.to_owned(),
        ),
        (
            "a program with no arguments",
            r#"["/usr/bin/id"]"#.to_owned(),
            r#"sudo "/usr/bin/id" with no arguments, sudo as postgres may run "/usr/bin/psql" with no arguments"#
                .to_owned(),
        ),
        (
            "a run of 2 spaces, which is shown and a single space is not",
            r#"["/bin/a  b c"]"#.to_owned(),
            r#"sudo "/bin/a\u{0020}\u{0020}b c","#.to_owned(),
        ),
        (
            "150 spaces that would push a second command out of sight",
            format!(r#"["/bin/true{}; rm -rf /"]"#, " ".repeat(150)),
            format!(r#"sudo "/bin/true{}; rm -rf /","#, r"\u{0020}".repeat(150)),
        ),
    ];
    let check = |(name, list, shown): &(&str, String, String)| {
        let next = next_of(&edit(&base, old, list), &base);
        let decoded = describe(Some(&stored), FRESH, &next)
            .map_err(|refusal| format!("{name}: {refusal}"))?;
        ensure(shows(&decoded, "role", shown), || {
            format!("{name}: {:?}", rows(&decoded))
        })
    };
    let failures: Vec<String> = cases.iter().filter_map(|row| check(row).err()).collect();
    all_rows_hold(&failures);
}

#[test]
fn a_forced_command_is_never_said_to_take_no_arguments_because_a_shell_parses_it() {
    let base = base();
    let stored = head(1, &base);
    let cases = [
        (
            "a routine grant's command",
            swap(
                r#""command":"/usr/bin/journalctl""#,
                r#""command":"/usr/bin/id;/bin/sh""#,
            ),
            "grant",
            r#"command "/usr/bin/id;/bin/sh""#,
        ),
        (
            "an envelope grant's commands",
            swap(
                r#""commands":["/usr/bin/id"]"#,
                r#""commands":["/usr/bin/id;/bin/sh"]"#,
            ),
            "grant",
            r#"commands "/usr/bin/id;/bin/sh""#,
        ),
        (
            "a delegation's scope",
            swap(
                r#""commands":["/usr/local/bin/deploy"]"#,
                r#""commands":["/usr/local/bin/deploy;/bin/sh"]"#,
            ),
            "delegation",
            r#"commands "/usr/local/bin/deploy;/bin/sh""#,
        ),
    ];
    let check = |(name, edit_of, label, shown): &(&str, (String, String), &str, &str)| {
        let next = next_of(&edits(&base, std::slice::from_ref(edit_of)), &base);
        let decoded = describe(Some(&stored), FRESH, &next)
            .map_err(|refusal| format!("{name}: {refusal}"))?;
        let values: Vec<&str> = rows(&decoded)
            .into_iter()
            .filter_map(|(row, value)| (row == *label).then_some(value))
            .collect();
        ensure(
            values.iter().any(|value| value.contains(shown))
                && values
                    .iter()
                    .all(|value| !value.contains("with no arguments")),
            || format!("{name}: {values:?}"),
        )
    };
    let failures: Vec<String> = cases.iter().filter_map(|row| check(row).err()).collect();
    all_rows_hold(&failures);
}

#[test]
fn a_role_in_a_group_that_reaches_root_is_flagged_under_a_vendor_run_ca_when_a_routine_grant_names_it()
 {
    let customer = base();
    let vendor = edits(&customer, &vendor_edits());
    let global = swap(
        r#""logs":{"account":"logs","groups":["systemd-journal"]}"#,
        r#""logs":{"account":"logs","groups":["docker"]}"#,
    );
    let on_host = swap(
        r#""roles":{"logs":{"account":"logs","groups":["adm"]}}"#,
        r#""roles":{"logs":{"account":"logs","groups":["wheel"]}}"#,
    );
    let unused = swap(
        r#""deploy":{"account":"deploy","sudo""#,
        r#""deploy":{"account":"deploy","groups":["docker"],"sudo""#,
    );
    let cases = [
        (
            "a global role",
            &vendor,
            global.clone(),
            Some("logs is in the groups docker"),
        ),
        (
            "the role of a host",
            &vendor,
            on_host,
            Some("logs on host s1 is in the groups wheel"),
        ),
        ("a role that no routine grant names", &vendor, unused, None),
        ("a customer-run CA", &customer, global, None),
    ];
    let check = |(name, stored_text, edit_of, flagged): &(
        &str,
        &String,
        (String, String),
        Option<&str>,
    )| {
        let next = next_of(
            &edits(stored_text, std::slice::from_ref(edit_of)),
            stored_text,
        );
        let decoded = describe(Some(&head(1, stored_text)), FRESH, &next)
            .map_err(|refusal| format!("{name}: {refusal}"))?;
        let got = rows(&decoded)
            .into_iter()
            .find_map(|(label, value)| (label == "root-reaching role").then_some(value));
        let holds = match (&got, flagged) {
            (Some(value), Some(part)) => value.contains(part),
            (None, None) => true,
            _ => false,
        };
        ensure(holds, || {
            format!("{name}: shown {got:?}, wanted {flagged:?}")
        })
    };
    let failures: Vec<String> = cases.iter().filter_map(|row| check(row).err()).collect();
    all_rows_hold(&failures);
}
