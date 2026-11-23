//! `decode` of a key list, through its public entry point: the list is read to policydoc.md, "The key list", and is
//! signed only when its bytes are those of the list that the stored policy gives.
//!
//! The lists are built from the corpus's accepting policy documents by taking the text of the policy's own key arrays,
//! its tenant and its version, and writing the hash of the policy's bytes, so that the oracle shares no code with the
//! builder under test (`KeyList::of`). A row of a table edits 1 field of an accepted list, so that it goes red for the
//! guard it is about and for no other. The corpus holds no key list (policydoc.md says so), so the spec's own example is
//! the 1 list that is not built here.
#![allow(clippy::too_many_lines)]

mod common;
mod stdin;

use std::fs;

use common::{corpus, corpus_key, fido_seal_key, generated_key, hash_text, seal_key_of};
use sha2::{Digest, Sha256};
use stdin::{preimage, stdin};
use tlmaccess_decode::canonical::Reason as Canonical;
use tlmaccess_decode::keylist::{KeyList, NAMESPACE};
use tlmaccess_decode::policy::{Policy, Reason};
use tlmaccess_decode::{
    Context, Decoded, KeyLine, KeyRole, PolicyHead, Refusal, StoredFault, Subcommand, TieFault,
    TiedPolicy, ToSign, decode,
};

/// The 73,728 bytes that a key list may have.
const CAP: usize = 72 << 10;
/// 2^53 - 1, the largest version.
const MAX_VERSION: u64 = (1 << 53) - 1;
/// The key line of the backup admin key in the corpus's policies.
const BACKUP_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDl7W68PlJF7Af3PrV7U11eW1L7iTy1qtjfA3ObeeDrJ k3";

const MISSING: Reason = Reason::Document(Canonical::MissingField);
const UNKNOWN: Reason = Reason::Document(Canonical::UnknownField);
const NOT_CANONICAL: Reason = Reason::Document(Canonical::NotCanonical);
const FIELD_TYPE: Reason = Reason::Document(Canonical::FieldType);
const LIMIT: Reason = Reason::Document(Canonical::Limit);

fn corpus_policy(id: &str) -> String {
    let path = corpus().join("policydoc/msg").join(format!("{id}.json"));
    fs::read_to_string(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

fn base() -> String {
    corpus_policy("policy-accept-base")
}

/// `text` with the first `from` written as `to`. It panics when `text` has no `from`, so that a row whose anchor drifted
/// from the corpus fails and is not read as a guard that held.
fn edit(text: &str, from: &str, to: &str) -> String {
    assert!(text.contains(from), "the text has no {from}");
    text.replacen(from, to, 1)
}

/// What the policy writes for `name`, from the text after its key to the next `,` or `}`. The tenant and the version
/// are such values in the corpus.
fn value<'a>(policy: &'a str, name: &str) -> &'a str {
    let key = format!("\"{name}\":");
    let start = policy.find(&key).expect("a field of the policy") + key.len();
    let rest = &policy[start..];
    &rest[..rest.find([',', '}']).expect("the end of the value")]
}

/// The array that the policy writes as `name`, from its `[` to its `]`. No key array of the corpus holds a `]`.
fn array<'a>(policy: &'a str, name: &str) -> Option<&'a str> {
    let start = policy.find(&format!("\"{name}\":["))? + name.len() + 3;
    let end = start + policy[start..].find(']')? + 1;
    Some(&policy[start..end])
}

fn admin(key: &str, kind: &str, label: &str) -> String {
    format!(r#"{{"key":"{key}","kind":"{kind}","label":"{label}"}}"#)
}

fn read(device: &str, key: &str, seal: Option<&str>) -> String {
    let seal = seal.map_or_else(String::new, |seal| format!(r#","seal_key":"{seal}""#));
    format!(r#"{{"device":"{device}","key":"{key}"{seal}}}"#)
}

fn array_of(objects: &[String]) -> String {
    format!("[{}]", objects.join(","))
}

/// The admin keys of `policy-accept-base`: the laptop, the phone with a P-256 key, and the backup.
fn base_admins() -> [String; 3] {
    [
        admin(&corpus_key("ed25519"), "se", "laptop"),
        admin(&corpus_key("ecdsa-p256"), "software", "phone"),
        admin(BACKUP_KEY, "sk", "backup-1"),
    ]
}

/// The read key of `policy-accept-base`, which is the phone's.
fn base_read() -> String {
    read("phone", &corpus_key("ed25519-other"), None)
}

type Fields = Vec<(&'static str, String)>;

/// The members of the list that `policy` gives, in key order, each as the JSON text of its value.
fn fields_of(policy: &str) -> Fields {
    let mut fields = vec![
        (
            "admin_keys",
            array(policy, "admin_keys").expect("admin keys").to_owned(),
        ),
        ("policy", format!("\"{}\"", hash_text(policy.as_bytes()))),
    ];
    fields.extend(array(policy, "read_keys").map(|keys| ("read_keys", keys.to_owned())));
    fields.push(("tenant", value(policy, "tenant").to_owned()));
    fields.push(("version", value(policy, "version").to_owned()));
    fields
}

fn object(fields: &Fields) -> String {
    let members: Vec<String> = fields
        .iter()
        .map(|(name, value)| format!("\"{name}\":{value}"))
        .collect();
    format!("{{{}}}", members.join(","))
}

/// The list that `policy` gives.
fn list_of(policy: &str) -> String {
    object(&fields_of(policy))
}

/// The list of the base policy with the value of `name` replaced. A name that the list lacks is a mistake of the test.
fn base_list_with(name: &str, value: &str) -> String {
    let mut fields = fields_of(&base());
    let field = fields
        .iter_mut()
        .find(|(field, _)| *field == name)
        .expect("a field of the list");
    value.clone_into(&mut field.1);
    object(&fields)
}

/// The list of the base policy without the field `name`.
fn base_list_without(name: &str) -> String {
    let mut fields = fields_of(&base());
    fields.retain(|(field, _)| *field != name);
    object(&fields)
}

fn base_list_with_admins(keys: &[String]) -> String {
    base_list_with("admin_keys", &array_of(keys))
}

fn base_list_with_reads(keys: &[String]) -> String {
    base_list_with("read_keys", &array_of(keys))
}

fn head_of(policy: &str) -> PolicyHead {
    PolicyHead::new(
        value(policy, "version").parse().expect("a version"),
        &Sha256::digest(policy.as_bytes()),
        policy.as_bytes().to_vec(),
    )
    .expect("a hash of 32 bytes")
}

fn describe(stored: Option<&PolicyHead>, list: &[u8]) -> Result<Decoded, Refusal> {
    let key = KeyLine::parse(&corpus_key("ed25519")).expect("a corpus key line");
    let mut context = Context::new(KeyRole::Admin, &key, 0);
    if let Some(stored) = stored {
        context = context.with_policy(stored.clone());
    }
    decode(
        Subcommand::Sign {
            message_stdin: true,
        },
        &context,
        &stdin(NAMESPACE, list),
    )
}

/// How the reader answers `list` against `policy` as the stored one: the reason that it refuses with, written as the
/// `Debug` of a [`Reason`], or what else happened.
fn reader_answer(policy: &str, list: &str) -> String {
    match describe(Some(&head_of(policy)), list.as_bytes()) {
        Err(Refusal::KeyList(fault)) => format!("{:?}", fault.reason()),
        Err(other) => format!("another refusal: {other}"),
        Ok(_) => "accepted".to_owned(),
    }
}

/// Compares what a row got with what it wants, for a row that reports its fault instead of stopping the table.
#[allow(clippy::needless_pass_by_value)] // a row writes its values where it compares them, as assert_eq! reads
fn same<T: PartialEq + std::fmt::Debug>(what: &str, got: T, want: T) -> Result<(), String> {
    if got == want {
        Ok(())
    } else {
        Err(format!("{what}: got {got:?}, want {want:?}"))
    }
}

/// The checks of 1 row of the table of accepted lists, which are all of what the list's description and signature say
/// and that the builder and the reader write the list's bytes.
fn check_accepted(policy: &str, list: &str) -> Result<(), String> {
    let decoded = describe(Some(&head_of(policy)), list.as_bytes())
        .map_err(|refusal| format!("refused: {refusal}"))?;
    let version = value(policy, "version");
    let count = |field: &str, member: &str| {
        array(policy, field)
            .map_or(0, |keys| keys.matches(member).count())
            .to_string()
    };
    let description = decoded.description();
    same(
        "the reason",
        description.reason(),
        format!("confirm the key list of policy version {version}").as_str(),
    )?;
    same("the kind", description.kind(), "Key list")?;
    same("the change", description.change(), None)?;
    let shown: Vec<(&str, &str)> = description
        .details()
        .iter()
        .map(|detail| (detail.label(), detail.value()))
        .collect();
    let (admins, reads) = (
        count("admin_keys", r#""label":"#),
        count("read_keys", r#""device":"#),
    );
    same(
        "the details",
        shown,
        vec![
            ("policy version", version),
            ("admin keys", admins.as_str()),
            ("read keys", reads.as_str()),
        ],
    )?;
    let namespaces: Vec<_> = decoded.to_sign().iter().map(ToSign::namespace).collect();
    same("the namespaces signed", namespaces, vec![Some(NAMESPACE)])?;
    same(
        "the bytes signed",
        decoded
            .to_sign()
            .iter()
            .map(|sign| sign.bytes().to_vec())
            .collect(),
        vec![preimage(NAMESPACE, list.as_bytes())],
    )?;
    same("the baseline moved", decoded.policy_head().is_some(), false)?;

    // The builder and the reader write what the oracle wrote.
    let parsed = Policy::parse("tlmaccess-policy", policy.as_bytes()).map_err(|e| e.to_string())?;
    same(
        "the list that the policy gives",
        KeyList::of(parsed.doc(), &hash_text(policy.as_bytes())).encode(),
        list.as_bytes().to_vec(),
    )?;
    let read_back = KeyList::parse(NAMESPACE, list.as_bytes()).map_err(|e| e.to_string())?;
    same(
        "read, and written again",
        read_back.encode(),
        list.as_bytes().to_vec(),
    )
}

/// The text of the smallest policy document in the spec and of the example list, whose `policy` is its hash.
fn spec_example() -> (String, String) {
    let path = format!("{}/../../../spec/policydoc.md", env!("CARGO_MANIFEST_DIR"));
    let spec = fs::read_to_string(path).expect("policydoc.md");
    let policy = spec
        .lines()
        .find(|line| line.starts_with(r#"{"admin_keys":"#) && line.contains(r#""hosts":{},"#))
        .expect("the smallest policy document");
    let list = spec
        .split_once("\n### Example\n")
        .and_then(|(_, rest)| rest.split_once("```json\n"))
        .and_then(|(_, rest)| rest.split_once("\n```"))
        .expect("the example of the key list")
        .0;
    (policy.to_owned(), list.to_owned())
}

#[test]
fn the_base_rows_are_the_corpus_keys() {
    let policy = base();
    assert_eq!(
        array(&policy, "admin_keys"),
        Some(array_of(&base_admins()).as_str())
    );
    assert_eq!(
        array(&policy, "read_keys"),
        Some(array_of(&[base_read()]).as_str())
    );
}

#[test]
fn a_list_that_the_stored_policy_gives_is_described_by_what_it_confirms_and_signed_as_it_is() {
    let (small, small_list) = spec_example();
    let seal = fido_seal_key();
    let sealed = edit(
        &base(),
        r#"testvectors-ed25519-other"}]"#,
        &format!(r#"testvectors-ed25519-other","seal_key":"{seal}"}}]"#),
    );
    let backslash = edit(&base(), r#" k3""#, r#" k\\3""#);
    let p256 = corpus_policy("policy-accept-p256-read-key");
    let second = corpus_policy("policy-accept-second-version");
    let services = corpus_policy("policy-accept-services-with-ca-roots");
    let rows = [
        ("the spec's example", small, Some(small_list)),
        ("base", base(), None),
        ("a P-256 read key", p256, None),
        ("version 2", second, None),
        ("services", services, None),
        ("a read key with a seal key", sealed, None),
        ("a comment with a backslash", backslash, None),
    ];
    let wrong: Vec<String> = rows
        .into_iter()
        .filter_map(|(name, policy, given)| {
            let list = given.unwrap_or_else(|| list_of(&policy));
            check_accepted(&policy, &list)
                .err()
                .map(|fault| format!("{name}: {fault}"))
        })
        .collect();
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn a_list_that_the_reader_refuses_is_refused_with_the_reason_of_the_spec() {
    let [laptop, phone, backup] = base_admins();
    let phone_key = corpus_key("ed25519-other");
    let seal = fido_seal_key();
    let too_many = |object: &String| array_of(&vec![object.clone(); 17]);
    let rows: Vec<(&str, String, Reason)> = vec![
        // The cap, the closed field set and the types, which the canonical reader owns.
        ("a list of 73,729 bytes", "x".repeat(CAP + 1), LIMIT),
        (
            "a list of exactly 73,728 bytes",
            "x".repeat(CAP),
            NOT_CANONICAL,
        ),
        (
            "a field that the list lacks",
            edit(
                &list_of(&base()),
                r#""version":1}"#,
                r#""version":1,"zone":1}"#,
            ),
            UNKNOWN,
        ),
        ("no tenant", base_list_without("tenant"), MISSING),
        ("no version", base_list_without("version"), MISSING),
        ("no policy", base_list_without("policy"), MISSING),
        ("no admin keys", base_list_without("admin_keys"), MISSING),
        (
            "a version that is a string",
            base_list_with("version", "\"1\""),
            FIELD_TYPE,
        ),
        (
            "a version past 2^53 - 1",
            base_list_with("version", &(MAX_VERSION + 1).to_string()),
            NOT_CANONICAL,
        ),
        (
            "read keys that are written empty",
            base_list_with("read_keys", "[]"),
            NOT_CANONICAL,
        ),
        (
            "17 admin keys",
            base_list_with("admin_keys", &too_many(&laptop)),
            LIMIT,
        ),
        (
            "17 read keys",
            base_list_with("read_keys", &too_many(&base_read())),
            LIMIT,
        ),
        (
            "an admin key with no kind",
            base_list_with_admins(&[
                edit(&laptop, r#""kind":"se","#, ""),
                phone.clone(),
                backup.clone(),
            ]),
            MISSING,
        ),
        (
            "an admin key with no label",
            base_list_with_admins(&[
                edit(&laptop, r#","label":"laptop""#, ""),
                phone.clone(),
                backup.clone(),
            ]),
            MISSING,
        ),
        (
            "an admin key with no key",
            base_list_with_admins(&[
                edit(
                    &laptop,
                    &format!(r#""key":"{}","#, corpus_key("ed25519")),
                    "",
                ),
                phone.clone(),
                backup.clone(),
            ]),
            MISSING,
        ),
        (
            "an admin key with a field of its own",
            base_list_with_admins(&[
                edit(
                    &laptop,
                    r#""label":"laptop"}"#,
                    r#""label":"laptop","zone":"a"}"#,
                ),
                phone.clone(),
                backup.clone(),
            ]),
            UNKNOWN,
        ),
        (
            "a read key with no device",
            base_list_with_reads(&[edit(&base_read(), r#""device":"phone","#, "")]),
            MISSING,
        ),
        (
            "a read key with no key",
            base_list_with_reads(&[r#"{"device":"phone"}"#.to_owned()]),
            MISSING,
        ),
        (
            "a seal key that is written empty",
            base_list_with_reads(&[edit(&base_read(), r#""}"#, r#"","seal_key":""}"#)]),
            NOT_CANONICAL,
        ),
        // The grammars and the counts of the list's own fields.
        (
            "a tenant that is a host name",
            base_list_with("tenant", "\"a1.example.test\""),
            Reason::Name,
        ),
        (
            "a version of 0",
            base_list_with("version", "0"),
            Reason::Invalid,
        ),
        (
            "a policy that is not a hash",
            base_list_with("policy", "\"sha512:\""),
            Reason::Invalid,
        ),
        (
            "no admin key, and so no device for a read key",
            edit(
                &base_list_with("admin_keys", "[]"),
                &format!(r#","read_keys":{}"#, array_of(&[base_read()])),
                "",
            ),
            Reason::Invalid,
        ),
        // The rules that hold the keys of a policy, which the list shares with it.
        (
            "an admin key that is not a key line",
            base_list_with_admins(&[
                admin("not a key", "se", "laptop"),
                phone.clone(),
                backup.clone(),
            ]),
            Reason::Key,
        ),
        (
            "a read key of a type that a read key may not have",
            base_list_with_reads(&[read("phone", &corpus_key("ecdsa-p384"), None)]),
            Reason::Key,
        ),
        (
            "an admin key in 2 places",
            base_list_with_admins(&[
                laptop.clone(),
                phone.clone(),
                admin(&corpus_key("ed25519"), "sk", "backup-1"),
            ]),
            Reason::Key,
        ),
        (
            "an admin key that is also a read key",
            base_list_with_reads(&[read("phone", &corpus_key("ed25519"), None)]),
            Reason::Key,
        ),
        (
            "a seal key that is not a P-256 point",
            base_list_with_reads(&[read("phone", &phone_key, Some("AAAA"))]),
            Reason::Key,
        ),
        (
            "a seal key that is the point of an admin key",
            base_list_with_reads(&[read(
                "phone",
                &phone_key,
                Some(&seal_key_of(&corpus_key("ecdsa-p256"))),
            )]),
            Reason::Key,
        ),
        (
            "a seal key of 2 read keys",
            base_list_with_reads(&[
                read("phone", &phone_key, Some(&seal)),
                read("laptop", &generated_key(4), Some(&seal)),
            ]),
            Reason::Key,
        ),
        (
            "a label that is not an account name",
            base_list_with_admins(&[
                admin(&corpus_key("ed25519"), "se", "Bad Label"),
                phone.clone(),
                backup.clone(),
            ]),
            Reason::Name,
        ),
        (
            "a label of 2 admin keys",
            base_list_with_admins(&[
                laptop.clone(),
                phone.clone(),
                edit(&backup, r#""label":"backup-1""#, r#""label":"laptop""#),
            ]),
            Reason::Invalid,
        ),
        (
            "a kind outside the 5",
            base_list_with_admins(&[
                laptop.clone(),
                phone.clone(),
                edit(&backup, r#""kind":"sk""#, r#""kind":"usb""#),
            ]),
            Reason::Invalid,
        ),
        (
            "5 admin keys of kind recovery",
            base_list_with_admins(&[
                edit(&laptop, r#""kind":"se""#, r#""kind":"recovery""#),
                edit(&phone, r#""kind":"software""#, r#""kind":"recovery""#),
                edit(&backup, r#""kind":"sk""#, r#""kind":"recovery""#),
                admin(&generated_key(5), "recovery", "recovery-4"),
                admin(&generated_key(6), "recovery", "recovery-5"),
            ]),
            Reason::Invalid,
        ),
        (
            "a read key whose device is the label of no admin key",
            base_list_with_reads(&[read("tablet", &phone_key, None)]),
            Reason::Invalid,
        ),
        (
            "a device with 2 read keys",
            base_list_with_reads(&[base_read(), read("phone", &generated_key(4), None)]),
            Reason::Invalid,
        ),
    ];
    let wrong: Vec<String> = rows
        .into_iter()
        .filter_map(|(name, list, want)| {
            let got = reader_answer(&base(), &list);
            (got != format!("{want:?}")).then(|| format!("{name}: {got}, want {want:?}"))
        })
        .collect();
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn a_seal_key_that_is_the_point_of_a_read_key_is_refused() {
    let policy = corpus_policy("policy-accept-p256-read-key");
    let p256 = corpus_key("ecdsa-p256");
    let list = edit(
        &list_of(&policy),
        &format!(r#"{p256}"}}"#),
        &format!(r#"{p256}","seal_key":"{}"}}"#, seal_key_of(&p256)),
    );
    assert_eq!(reader_answer(&policy, &list), format!("{:?}", Reason::Key));
}

#[test]
fn a_list_that_is_not_byte_for_byte_the_one_of_the_stored_policy_is_refused() {
    let [laptop, phone, backup] = base_admins();
    let seal = fido_seal_key();
    let sealed_read = read("phone", &corpus_key("ed25519-other"), Some(&seal));
    let rows = [
        (
            "another tenant",
            base_list_with("tenant", "\"5e2f0c1d-8a3b-4f6e-b7c9-1d2e3f4a5b6c\""),
        ),
        ("another version", base_list_with("version", "2")),
        (
            "another policy hash",
            base_list_with("policy", &format!("\"sha256:{}\"", "0".repeat(64))),
        ),
        (
            "an admin key added",
            base_list_with_admins(&[
                laptop.clone(),
                phone.clone(),
                backup.clone(),
                admin(&generated_key(9), "sk", "tablet"),
            ]),
        ),
        (
            "an admin key dropped",
            base_list_with_admins(&[laptop.clone(), phone.clone()]),
        ),
        (
            "2 admin keys swapped",
            base_list_with_admins(&[phone.clone(), laptop.clone(), backup.clone()]),
        ),
        (
            "an admin key's kind changed",
            base_list_with_admins(&[
                edit(&laptop, r#""kind":"se""#, r#""kind":"sk""#),
                phone.clone(),
                backup.clone(),
            ]),
        ),
        ("the read keys dropped", base_list_without("read_keys")),
        ("a seal key added", base_list_with_reads(&[sealed_read])),
    ];
    let head = head_of(&base());
    let wrong: Vec<String> = rows
        .into_iter()
        .filter_map(|(name, list)| {
            let read = KeyList::parse(NAMESPACE, list.as_bytes());
            if let Err(fault) = read {
                return Some(format!("{name}: the reader refuses it, as {fault}"));
            }
            let got = describe(Some(&head), list.as_bytes());
            let tied = matches!(
                got,
                Err(Refusal::KeyListTie(TiedPolicy::Stored, TieFault::Differs))
            );
            (!tied).then(|| format!("{name}: {got:?}"))
        })
        .collect();
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn a_list_is_refused_when_no_policy_is_stored_and_the_refusal_says_so() {
    let refusal = describe(None, list_of(&base()).as_bytes()).unwrap_err();
    assert_eq!(
        refusal,
        Refusal::KeyListTie(TiedPolicy::Stored, TieFault::NoPolicy)
    );
    assert!(
        refusal.to_string().contains("signed no policy"),
        "{refusal}"
    );
}

#[test]
fn a_list_that_differs_is_refused_in_a_plain_sign_as_not_the_one_that_the_stored_policy_gives() {
    let refusal = describe(
        Some(&head_of(&base())),
        base_list_without("read_keys").as_bytes(),
    )
    .unwrap_err();
    assert!(
        refusal
            .to_string()
            .contains("not the list that the stored policy gives"),
        "{refusal}"
    );
}

#[test]
fn a_list_is_described_only_against_a_stored_policy_that_is_what_its_head_says() {
    let policy = base();
    let wrong_hash = PolicyHead::new(1, &[0; 32], policy.as_bytes().to_vec()).expect("32 bytes");
    assert_eq!(
        describe(Some(&wrong_hash), list_of(&policy).as_bytes()).unwrap_err(),
        Refusal::StoredPolicy(StoredFault::HashMismatch)
    );
}

#[test]
fn a_message_signed_in_another_namespace_is_not_read_as_a_list() {
    let err = KeyList::parse("tlmaccess-policy", list_of(&base()).as_bytes()).unwrap_err();
    assert_eq!(err.reason(), Reason::Namespace);
}
