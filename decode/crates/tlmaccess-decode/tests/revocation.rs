//! `Record::parse` and `decode` of the 2 revocation records that the helper signs, through their public entry points: the
//! cases of the bundle family of the shared corpus whose namespace is `tlmaccess-revoke-owner` or
//! `tlmaccess-revoke-agent`, the rules that a record satisfies alone, and the 2 roles' records judged against the stored
//! policy, which is the corpus's accepting policy `policy-accept-base`.
//!
//! Each row sets 1 rule or guard, so that a plant of it turns that row red and no other. The builders are written apart
//! from the code under test on purpose: a change that makes both wrong in the same way is not a thing a shared helper
//! could catch.

mod common;
mod stdin;

use std::collections::BTreeSet;
use std::fs;

use common::{
    CASES, base64, corpus, corpus_key, fingerprint, generated_key, hash_text, manifest, quoted,
    unbase64, with_keys,
};
use sha2::{Digest, Sha256};
use stdin::{preimage, stdin, string};
use tlmaccess_decode::carry::Held;
use tlmaccess_decode::follow::Origin;
use tlmaccess_decode::revocation::{Record, Shape};
use tlmaccess_decode::{
    Context, Decoded, Detail, KeyLine, KeyRole, PolicyHead, RECORD_LIMIT, RecordFault, Refusal,
    StoredFault, Subcommand, decode,
};

const OWNER: &str = "tlmaccess-revoke-owner";
const AGENT: &str = "tlmaccess-revoke-agent";
/// The tenant of `policy-accept-base`.
const TENANT: &str = "0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74";
/// The tenant ID of another deployment.
const OTHER_TENANT: &str = "5e2f0c1d-8a3b-4f6e-b7c9-1d2e3f4a5b6c";
/// The `ts` of every record, and a clock 100 seconds after it.
const TS: i64 = 1_700_000_000;
const NOW: i64 = TS + 100;
/// How long past its `not_after` an entry still counts: 7 days.
const GRACE: i64 = 604_800;
const A_RECORD: &str = "sha256:abababababababababababababababababababababababababababababababab";

// Keys of `policy-accept-base`, by what the policy makes of them.
const ADMIN_K3: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDl7W68PlJF7Af3PrV7U11eW1L7iTy1qtjfA3ObeeDrJ k3";
const BREAK_GLASS: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKuk/sOqEsl9ubtQq8nfN/OwmkklXEbhZeQHmJ4OdwqX k9";
const ROUTINE_CA: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGdgsfYmcMZD3a+tGTeqmB9mlCbVJUpQZEBHCDDDSGrC k5";
/// The second key of the delegation `ops`, which signs certificates.
const DELEGATE_K13: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBex1NHjp9ltjsEeBPRJxGiThpZ87WnwuhZvcI4OFFPM k13";
/// The key of the agent `agent-n`. The key of `agent-m` is the corpus's RSA key.
const AGENT_N: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINZpJ8n4XlnaUzhkvE3f+XmXFdrEXer9y/mxAMSiMhCo k11";
/// The read key of the policy, which no entry may name as a certificate's CA or as a key to revoke.
const READ_KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOd9kMuRnmyQb1xZx+5oIm58d+oQrtI5kHgM+Uy/vkLP testvectors-ed25519-other";

fn corpus_message(id: &str) -> Vec<u8> {
    let path = corpus().join("bundle/msg").join(format!("{id}.json"));
    fs::read(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

// The corpus.

/// Every case of the bundle family in the 2 namespaces that the helper signs records in, by case ID.
const RUN: [&str; 8] = [
    "revoke-agent-accept",
    "revoke-owner-accept-every-entry-shape",
    "revoke-owner-accept-tenant-scope",
    "revoke-owner-refuse-bad-scope",
    "revoke-owner-refuse-entry-that-is-a-key-and-a-ca",
    "revoke-owner-refuse-key-that-is-not-a-key",
    "revoke-owner-refuse-no-entries",
    "revoke-owner-refuse-role-of-another-namespace",
];

#[test]
fn every_owner_and_agent_case_of_the_corpus_gets_its_verdict() {
    let cases = manifest("bundle", &CASES);
    let mut run = BTreeSet::new();
    for case in cases.list("cases").unwrap() {
        let case = case.as_object().unwrap();
        let (id, namespace, want, reason) = (
            case.string("id").unwrap(),
            case.string("namespace").unwrap(),
            case.string("want").unwrap(),
            case.string("reason").unwrap(),
        );
        if namespace != OWNER && namespace != AGENT {
            continue;
        }
        let got = Record::parse(namespace, &corpus_message(id));
        let agrees = match (&got, want) {
            (Ok(_), "accept") => true,
            (Err(fault), "refuse") => fault.reason().name() == reason,
            _ => false,
        };
        assert!(
            agrees,
            "{id}: the corpus wants {want} {reason}, and the reader gave {got:?}"
        );
        run.insert(id.to_owned());
    }
    let listed: BTreeSet<String> = RUN.iter().map(|id| (*id).to_owned()).collect();
    assert_eq!(run, listed, "a case of these namespaces is not in RUN");
}

/// The carry reads a record of every namespace, so every revocation case of the bundle family, the narrowing and
/// delegated ones included, gets its corpus verdict through its reader.
#[test]
fn every_revocation_case_of_the_corpus_gets_its_verdict_through_the_carrys_reader() {
    let cases = manifest("bundle", &CASES);
    let mut namespaces = BTreeSet::new();
    for case in cases.list("cases").unwrap() {
        let case = case.as_object().unwrap();
        let (id, namespace, want, reason) = (
            case.string("id").unwrap(),
            case.string("namespace").unwrap(),
            case.string("want").unwrap(),
            case.string("reason").unwrap(),
        );
        if !namespace.starts_with("tlmaccess-revoke-") {
            continue;
        }
        let got = Held::read(namespace, &corpus_message(id), Vec::new()).map(|_| ());
        let agrees = match (&got, want) {
            (Ok(()), "accept") => true,
            (Err(fault), "refuse") => fault.reason().name() == reason,
            _ => false,
        };
        assert!(
            agrees,
            "{id}: the corpus wants {want} {reason}, and the carry's reader gave {got:?}"
        );
        namespaces.insert(namespace.to_owned());
    }
    let all = [
        AGENT,
        "tlmaccess-revoke-delegated",
        "tlmaccess-revoke-narrowing",
        OWNER,
    ];
    assert_eq!(
        namespaces,
        all.map(str::to_owned).into(),
        "a namespace has no case"
    );
}

// The builders of records.

/// A record of `role` for `tenant` and `scope`, with the lists `lists` written as the members of the object that come
/// before `role`, in the key order of canonical form.
fn record_of(role: &str, tenant: &str, scope: &str, lists: &str) -> String {
    format!(r#"{{{lists}"role":"{role}","scope":"{scope}","tenant":"{tenant}","ts":{TS}}}"#)
}

fn owner_record(add: &[String]) -> String {
    record_of(
        "owner",
        TENANT,
        "tenant",
        &format!(r#""add":[{}],"#, add.join(",")),
    )
}

fn agent_record(add: &[String]) -> String {
    record_of(
        "agent",
        TENANT,
        "tenant",
        &format!(r#""add":[{}],"#, add.join(",")),
    )
}

fn key_entry(line: &str) -> String {
    format!(r#"{{"key":{}}}"#, quoted(line))
}

fn serial_entry(ca: &str, serial: u64, not_after: Option<i64>) -> String {
    let until = not_after.map_or_else(String::new, |time| format!(r#""not_after":{time},"#));
    format!(r#"{{"ca":{},{until}"serial":"{serial}"}}"#, quoted(ca))
}

fn id_entry(ca: &str, id: &str, not_after: Option<i64>) -> String {
    let until = not_after.map_or_else(String::new, |time| format!(r#","not_after":{time}"#));
    format!(r#"{{"ca":{},"id":{}{until}}}"#, quoted(ca), quoted(id))
}

fn principal_entry(ca: &str, principal: &str) -> String {
    format!(
        r#"{{"ca":{},"principal":{}}}"#,
        quoted(ca),
        quoted(principal)
    )
}

fn line_entry(ca: &str, principal: &str, command: &str) -> String {
    format!(
        r#"{{"ca":{},"command":{},"principal":{}}}"#,
        quoted(ca),
        quoted(command),
        quoted(principal)
    )
}

/// The wire form of `line`'s FIDO twin: the same Ed25519 point as `sk-ssh-ed25519@openssh.com` with the application
/// `ssh:`.
fn fido_twin(line: &str) -> String {
    fido_twin_for(line, "ssh:")
}

/// The same twin with another application string, which is no part of the key's identity.
fn fido_twin_for(line: &str, application: &str) -> String {
    let wire = unbase64(line.split(' ').nth(1).expect("a key line"));
    let point = &wire[wire.len() - 32..];
    let mut twin = Vec::new();
    for field in [
        b"sk-ssh-ed25519@openssh.com".as_slice(),
        point,
        application.as_bytes(),
    ] {
        twin.extend_from_slice(&u32::try_from(field.len()).unwrap().to_be_bytes());
        twin.extend_from_slice(field);
    }
    format!("sk-ssh-ed25519@openssh.com {}", base64(&twin))
}

// The reader.

/// The reason of the refusal of `record`, read in `namespace`, or `None` for a record that is accepted.
fn parse_reason(namespace: &str, record: &str) -> Option<&'static str> {
    Record::parse(namespace, with_keys(record).as_bytes())
        .err()
        .map(|fault| fault.reason().name())
}

#[test]
fn an_entry_is_refused_with_the_reason_of_the_rule_that_it_breaks() {
    let hash = "sha256:cd".to_owned() + &"cd".repeat(31);
    let rows = [
        (
            "a key with a not_after",
            r#"{"key":"<k1>","not_after":5}"#.to_owned(),
            "Invalid",
        ),
        (
            "a key with an ID",
            r#"{"id":"x","key":"<k1>"}"#.to_owned(),
            "Invalid",
        ),
        (
            "a key with a command",
            r#"{"command":"/bin/true","key":"<k1>"}"#.to_owned(),
            "Invalid",
        ),
        (
            "neither a key nor a CA",
            r#"{"id":"x"}"#.to_owned(),
            "Invalid",
        ),
        (
            "a CA that names nothing",
            r#"{"ca":"<k1>"}"#.to_owned(),
            "Invalid",
        ),
        (
            "a CA that names a serial and an ID",
            r#"{"ca":"<k1>","id":"x","serial":"7"}"#.to_owned(),
            "Invalid",
        ),
        (
            "a command without a principal",
            r#"{"ca":"<k1>","command":"/bin/true","id":"x"}"#.to_owned(),
            "Invalid",
        ),
        (
            "a not_after on a principal",
            r#"{"ca":"<k1>","not_after":5,"principal":"deploy@s2"}"#.to_owned(),
            "Invalid",
        ),
        (
            "a negative not_after",
            r#"{"ca":"<k1>","id":"x","not_after":-5}"#.to_owned(),
            "Invalid",
        ),
        (
            "a CA that is not a key",
            r#"{"ca":"junk","id":"x"}"#.to_owned(),
            "Key",
        ),
        (
            "a reserved principal",
            r#"{"ca":"<k1>","principal":"sync@s2"}"#.to_owned(),
            "Name",
        ),
        (
            "a principal with an upper-case host",
            r#"{"ca":"<k1>","principal":"deploy@S2"}"#.to_owned(),
            "Name",
        ),
        (
            "an ID with a space",
            r#"{"ca":"<k1>","id":"a b"}"#.to_owned(),
            "Name",
        ),
        (
            "an ID with a hash sign",
            r#"{"ca":"<k1>","id":"a#b"}"#.to_owned(),
            "Name",
        ),
        (
            "an ID of 129 bytes",
            format!(r#"{{"ca":"<k1>","id":"{}"}}"#, "a".repeat(129)),
            "Name",
        ),
        (
            "a forced command with a quote",
            r#"{"ca":"<k1>","command":"say \"hi\"","principal":"deploy@s2"}"#.to_owned(),
            "Name",
        ),
        (
            "an of that is not a record ID",
            r#"{"key":"<k1>","of":{"index":0,"record":"sha256:ab"}}"#.to_owned(),
            "Invalid",
        ),
        (
            "an of at the position 1000",
            format!(r#"{{"key":"<k1>","of":{{"index":1000,"record":"{hash}"}}}}"#),
            "Invalid",
        ),
    ];
    assert_rows(rows.map(|(name, entry, reason)| {
        let record = record_of("owner", TENANT, "tenant", &format!(r#""add":[{entry}],"#));
        (name, parse_reason(OWNER, &record), Some(reason))
    }));
}

#[test]
fn a_record_is_refused_with_the_reason_of_the_rule_that_it_breaks() {
    let key = r#""add":[{"key":"<k1>"}],"#;
    let hash = "cd".repeat(32);
    let rows = [
        (
            "a namespace that the helper never signs",
            "tlmaccess-revoke-narrowing",
            record_of("narrowing", TENANT, "tenant", key),
            "Namespace",
        ),
        (
            "a tenant that is not a tenant ID",
            OWNER,
            record_of("owner", "a_b", "tenant", key),
            "Name",
        ),
        (
            "an owner's role in the agent namespace",
            AGENT,
            record_of("owner", TENANT, "tenant", key),
            "Invalid",
        ),
        (
            "a server scope with an upper-case letter",
            OWNER,
            record_of("owner", TENANT, "server:Web1", key),
            "Name",
        ),
        (
            "a clear in an agent record",
            AGENT,
            record_of(
                "agent",
                TENANT,
                "tenant",
                &format!(
                    r#""add":[{{"key":"<k1>"}}],"clear":[{{"index":0,"record":"sha256:{hash}"}}],"#
                ),
            ),
            "Invalid",
        ),
        (
            "a retire in an agent record",
            AGENT,
            record_of(
                "agent",
                TENANT,
                "tenant",
                &format!(r#""retire":["sha256:{hash}"],"#),
            ),
            "Invalid",
        ),
        (
            "a retire that is not a record ID",
            OWNER,
            record_of("owner", TENANT, "tenant", r#""retire":["sha256:ab"],"#),
            "Invalid",
        ),
        (
            "a clear whose record is not an ID",
            OWNER,
            record_of(
                "owner",
                TENANT,
                "tenant",
                r#""clear":[{"index":0,"record":"sha256:ab"}],"#,
            ),
            "Invalid",
        ),
        (
            "a clear at the position 1000",
            OWNER,
            record_of(
                "owner",
                TENANT,
                "tenant",
                &format!(r#""clear":[{{"index":1000,"record":"sha256:{hash}"}}],"#),
            ),
            "Invalid",
        ),
        (
            "a record of more than 64 KiB",
            OWNER,
            record_of(
                "owner",
                TENANT,
                "tenant",
                &format!(
                    r#""retire":[{}],"#,
                    vec![format!(r#""sha256:{hash}""#); 900].join(",")
                ),
            ),
            "Limit",
        ),
    ];
    assert_rows(rows.map(|(name, namespace, record, reason)| {
        (name, parse_reason(namespace, &record), Some(reason))
    }));
}

#[test]
fn a_record_reads_into_the_shape_of_each_entry() {
    let record = Record::parse(
        OWNER,
        &corpus_message("revoke-owner-accept-every-entry-shape"),
    )
    .expect("the corpus's record of every shape");
    let shapes: Vec<&str> = record
        .add
        .iter()
        .map(|entry| match &entry.shape {
            Shape::Key(_) => "key",
            Shape::Serial { .. } => "serial",
            Shape::Id { .. } => "id",
            Shape::Principal { .. } => "principal",
            Shape::Line { .. } => "line",
            _ => "another shape",
        })
        .collect();
    assert_eq!(shapes, ["key", "serial", "id", "principal", "line"]);
    assert_eq!(record.add[0].of.as_ref().map(|of| of.index), Some(3));
    assert_eq!(record.add[2].shape.not_after(), Some(2_000_000_000));
    assert_eq!((record.clear.len(), record.retire.len()), (1, 1));
}

// The describers.

fn policy_text() -> String {
    let path = corpus().join("policydoc/msg/policy-accept-base.json");
    fs::read_to_string(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

fn stored_head(text: &str, hash: &[u8]) -> PolicyHead {
    PolicyHead::new(1, hash, text.as_bytes().to_vec()).expect("a hash of 32 bytes")
}

/// The policy that this machine last signed.
fn stored() -> PolicyHead {
    let text = policy_text();
    stored_head(&text, &Sha256::digest(text.as_bytes()))
}

fn sign(
    role: KeyRole,
    stored: Option<&PolicyHead>,
    now: i64,
    namespace: &str,
    record: &str,
) -> Result<Decoded, Refusal> {
    let key = KeyLine::parse(&corpus_key("ed25519")).expect("a corpus key line");
    let mut context = Context::new(role, &key, now);
    if let Some(stored) = stored {
        context = context.with_policy(stored.clone());
    }
    decode(
        Subcommand::Sign {
            message_stdin: true,
        },
        &context,
        &stdin(namespace, record.as_bytes()),
    )
}

/// What the admin key does with `record` against the stored policy.
fn owner(stored: Option<&PolicyHead>, record: &str) -> Result<Decoded, Refusal> {
    sign(KeyRole::Admin, stored, NOW, OWNER, record)
}

/// What the read key does with `record` against the stored policy.
fn agent(stored: Option<&PolicyHead>, record: &str) -> Result<Decoded, Refusal> {
    sign(KeyRole::Read, stored, NOW, AGENT, record)
}

/// Checks every row of a table, as a name with what the code gave and what it should give, and fails with the name of
/// each row that disagrees, so that a plant of 1 guard shows every row that the guard decides and not the first.
fn assert_rows<T: PartialEq + std::fmt::Debug>(
    rows: impl IntoIterator<Item = (&'static str, T, T)>,
) {
    let wrong: Vec<String> = rows
        .into_iter()
        .filter(|(_, got, want)| got != want)
        .map(|(name, got, want)| format!("{name}: gave {got:?}, wants {want:?}"))
        .collect();
    assert!(
        wrong.is_empty(),
        "rows that went wrong:\n{}",
        wrong.join("\n")
    );
}

/// The reason of a refusal of a record, or the whole refusal when it is another one.
fn reason_of(result: Result<Decoded, Refusal>) -> String {
    match result {
        Ok(_) => "accepted".to_owned(),
        Err(Refusal::Revocation(fault)) => fault.reason().name().to_owned(),
        Err(other) => format!("{other:?}"),
    }
}

/// The value of the detail row `label`.
fn detail<'a>(decoded: &'a Decoded, label: &str) -> &'a str {
    decoded
        .description()
        .details()
        .iter()
        .find(|row| row.label() == label)
        .map_or_else(|| panic!("no row {label}"), Detail::value)
}

/// A key as the description shows it: its fingerprint, its type and its comment.
fn shown(line: &str) -> String {
    let key = KeyLine::parse(line).expect("a key line");
    let comment = key
        .comment()
        .map_or_else(String::new, |comment| format!(", comment \"{comment}\""));
    format!("{} ({}{comment})", key.fingerprint(), key.key_type().name())
}

#[test]
fn an_owner_record_is_described_by_what_each_entry_takes_away_and_what_it_needs() {
    let admin_ca = corpus_key("ed25519");
    let key = generated_key(2);
    let record = owner_record(&[
        serial_entry(ROUTINE_CA, 1201, Some(TS + 3_600)),
        key_entry(&key),
        id_entry(&admin_ca, "agent-m", Some(TS + 86_400)),
    ]);
    let decoded = owner(Some(&stored()), &record)
        .expect("an owner record that the policy lets the owner sign");
    let description = decoded.description();

    assert_eq!(
        description.reason(),
        "send a revocation record of 3 entries"
    );
    assert_eq!(description.kind(), "Revocation");
    assert_eq!(
        description.headlines()[0],
        format!(
            "This signs a revocation record for the tenant {TENANT}, which applies on every server of the tenant."
        )
    );
    let admin_entry = format!(
        "every certificate with the key ID \"agent-m\" under the CA {} [an admin key], the certificate ending 2023-11-15 22:13:20 UTC, which touches admin access",
        shown(&admin_ca)
    );
    let key_text = format!("the key {}, wherever a host uses it", shown(&key));
    let serial_text = format!(
        "the certificate with serial 1201 under the CA {} [the routine CA], the certificate ending 2023-11-14 23:13:20 UTC",
        shown(ROUTINE_CA)
    );
    assert_eq!(
        description.change(),
        Some(
            format!("It revokes 1 key, 1 certificate ID and 1 certificate serial, the strongest first: {admin_entry}; {key_text}; {serial_text}. It needs 2 of 3 admin keys of the stored policy to sign it.").as_str()
        )
    );
    let rows: Vec<(&str, &str)> = description
        .details()
        .iter()
        .map(|row| (row.label(), row.value()))
        .collect();
    assert_eq!(
        rows,
        [
            ("tenant", TENANT),
            ("scope", "every server of the tenant"),
            ("written at", "2023-11-14 22:13:20 UTC"),
            ("signatures needed", "2 of 3 admin keys"),
            ("add 0", serial_text.as_str()),
            ("add 1", key_text.as_str()),
            ("add 2", admin_entry.as_str()),
        ]
    );
    let [to_sign] = decoded.to_sign() else {
        panic!("1 signature: {:?}", decoded.to_sign());
    };
    assert_eq!(to_sign.namespace(), Some(OWNER));
    assert_eq!(to_sign.bytes(), preimage(OWNER, record.as_bytes()));
}

/// A key entry that consolidates the entry 2 of `A_RECORD`, which has no effect from v0.2.
fn copied_key(line: &str) -> String {
    format!(
        r#"{},"of":{{"index":2,"record":"{A_RECORD}"}}}}"#,
        key_entry(line).trim_end_matches('}')
    )
}

#[test]
fn sign_message_stdin_refuses_a_clear_and_an_of_as_fields_without_effect_and_a_retire_as_unseen() {
    // Each record adds an entry that the stored policy lets the owner revoke, so that only the field under test
    // refuses, except the record of the retire, whose add would refuse it as an add beside a retire.
    let refusal = |fields: String| {
        owner(
            Some(&stored()),
            &record_of("owner", TENANT, "tenant", &fields),
        )
        .err()
    };
    let add = |entry: String| format!(r#""add":[{entry}],"#);
    let clear = format!(r#""clear":[{{"index":0,"record":"{A_RECORD}"}}],"#);
    assert_rows([
        (
            "a clear",
            refusal(add(key_entry(&generated_key(2))) + &clear),
            Some(Refusal::Record(RecordFault::Clear)),
        ),
        (
            "an entry with of",
            refusal(add(copied_key(&generated_key(2)))),
            Some(Refusal::Record(RecordFault::Of)),
        ),
        (
            "a retire",
            refusal(format!(r#""retire":["{A_RECORD}"],"#)),
            Some(Refusal::RevocationEndsUnseen),
        ),
    ]);
}

#[test]
fn an_owner_record_that_names_a_principal_says_what_it_may_need() {
    // A principal on an ordinary account needs 1 key by the stored policy, which a host may raise for a principal that it
    // treats as an admin principal.
    let record = owner_record(&[principal_entry(ROUTINE_CA, "deploy@s1")]);
    let decoded = owner(Some(&stored()), &record).expect("an owner record");
    let principal_text = format!(
        "the principal deploy@s1 from every line of the CA {} [the routine CA]",
        shown(ROUTINE_CA)
    );
    assert_eq!(
        decoded.description().change(),
        Some(
            format!("It revokes 1 principal, the strongest first: {principal_text}. It needs 1 of 3 admin keys of the stored policy to sign it. A host may need more for a principal that it treats as an admin principal, which the stored policy does not say.").as_str()
        )
    );
}

#[test]
fn an_owner_record_needs_the_threshold_only_for_an_entry_that_touches_admin_access() {
    let admin_ca = corpus_key("ed25519");
    let rows = [
        ("a key", key_entry(&generated_key(2)), "1 of 3 admin keys"),
        (
            "a serial of the routine CA",
            serial_entry(ROUTINE_CA, 7, None),
            "1 of 3 admin keys",
        ),
        (
            "a principal on an ordinary account",
            principal_entry(ROUTINE_CA, "deploy@s1"),
            "1 of 3 admin keys",
        ),
        (
            "a serial of an admin key",
            serial_entry(&admin_ca, 7, None),
            "2 of 3 admin keys",
        ),
        (
            "a principal of the root account of a server",
            principal_entry(ROUTINE_CA, "admin@s2"),
            "2 of 3 admin keys",
        ),
        (
            "a principal of the owner's account on a server with a root account",
            principal_entry(ROUTINE_CA, "aaraj@s1"),
            "2 of 3 admin keys",
        ),
    ];
    assert_rows(rows.map(|(name, entry, want)| {
        let got = owner(Some(&stored()), &owner_record(&[entry])).map_or_else(
            |refusal| format!("{refusal:?}"),
            |decoded| detail(&decoded, "signatures needed").to_owned(),
        );
        (name, got, want.to_owned())
    }));
}

#[test]
fn an_owner_record_that_the_stored_policy_does_not_let_the_owner_revoke_is_refused_before_any_prompt()
 {
    let rows = [
        (
            "an admin key",
            owner_record(&[key_entry(&corpus_key("ed25519"))]),
            "Scope",
        ),
        (
            "the FIDO twin of an admin key",
            owner_record(&[key_entry(&fido_twin(ADMIN_K3))]),
            "Scope",
        ),
        (
            "a break-glass key",
            owner_record(&[key_entry(BREAK_GLASS)]),
            "Scope",
        ),
        (
            "an admin key among other entries",
            owner_record(&[serial_entry(ROUTINE_CA, 7, None), key_entry(ADMIN_K3)]),
            "Scope",
        ),
        (
            "another tenant",
            record_of(
                "owner",
                OTHER_TENANT,
                "tenant",
                &format!(r#""add":[{}],"#, key_entry(&generated_key(2))),
            ),
            "Scope",
        ),
        (
            "an ordinary key",
            owner_record(&[key_entry(&generated_key(2))]),
            "accepted",
        ),
        (
            "a read key, which is no admin key",
            owner_record(&[key_entry(READ_KEY)]),
            "accepted",
        ),
        (
            "a certificate under an admin key, which needs the quorum and is not refused",
            owner_record(&[serial_entry(ADMIN_K3, 7, None)]),
            "accepted",
        ),
        (
            "a line under the routine CA",
            owner_record(&[line_entry(ROUTINE_CA, "deploy@s1", "/bin/true")]),
            "accepted",
        ),
        // The entries that a host on the stored policy does not act on, which would leave the owner approving a give-back
        // that never happens there.
        (
            "the FIDO twin of a break-glass key",
            owner_record(&[key_entry(&fido_twin(BREAK_GLASS))]),
            "Scope",
        ),
        (
            "an entry under a CA that the stored policy does not hold",
            owner_record(&[id_entry(&generated_key(2), "agent-m", None)]),
            "Scope",
        ),
        (
            "a line under an admin key, which has no bounded line",
            owner_record(&[line_entry(ADMIN_K3, "deploy@s1", "/bin/true")]),
            "Scope",
        ),
    ];
    assert_rows(rows.map(|(name, record, want)| {
        (
            name,
            reason_of(owner(Some(&stored()), &record)),
            want.to_owned(),
        )
    }));
}

#[test]
fn an_owner_record_with_no_stored_policy_is_described_with_its_tenant_and_nothing_judged() {
    // The owner reads it and approves it, so an admin key and the tenant are not checked: nothing is stored to check
    // them against.
    let record = record_of(
        "owner",
        TENANT,
        "server:s2",
        &format!(
            r#""add":[{},{}],"#,
            key_entry(ADMIN_K3),
            id_entry(&generated_key(2), "agent-m", None)
        ),
    );
    let decoded = owner(None, &record).expect("an owner record is described with no stored policy");
    let description = decoded.description();
    assert!(
        description.headlines()[0].ends_with(
            "No policy is stored on this Mac, so the tenant is not checked against one."
        ),
        "{}",
        description.headlines()[0]
    );
    assert!(
        description.change().is_some_and(|change| change.ends_with(
            "No policy is stored on this Mac, so this cannot say how many admin keys the record needs, or whether it names an admin key or a break-glass key."
        )),
        "{:?}",
        description.change()
    );
    assert_eq!(detail(&decoded, "tenant"), TENANT);
    assert_eq!(detail(&decoded, "scope"), "the server s2");
    assert!(
        description
            .details()
            .iter()
            .all(|row| row.label() != "signatures needed")
    );
}

#[test]
fn the_change_sentence_names_the_strongest_entries_first_and_counts_the_rest() {
    // 5 entries of an ID under the routine CA, then 2 keys and 1 serial under an admin key: the admin entry comes first,
    // then the keys, and the IDs follow, so the change names 5 entries and counts the 3 that it leaves to the details.
    let admin_ca = corpus_key("ed25519");
    let mut add: Vec<String> = (1..=5)
        .map(|n| id_entry(ROUTINE_CA, &format!("agent-{n}"), None))
        .collect();
    add.extend([
        key_entry(&generated_key(2)),
        key_entry(&generated_key(3)),
        serial_entry(&admin_ca, 9, None),
    ]);
    let decoded = owner(Some(&stored()), &owner_record(&add)).expect("8 entries");
    let change = decoded.description().change().expect("a change");
    let named = |text: &str| {
        change
            .find(text)
            .unwrap_or_else(|| panic!("{text} is not in {change}"))
    };
    assert!(named("serial 9") < named(&shown(&generated_key(2))));
    assert!(named(&shown(&generated_key(3))) < named("agent-1"));
    assert!(named("agent-2") < named("and 3 more, which the details list"));
    assert!(!change.contains("agent-5"), "{change}");
    assert!(
        change.contains("It revokes 2 keys, 5 certificate IDs and 1 certificate serial,"),
        "{change}"
    );
    let rows = decoded.description().details();
    assert_eq!(
        rows.iter()
            .filter(|row| row.label().starts_with("add "))
            .count(),
        8
    );
}

#[test]
fn the_change_sentence_names_each_key_of_a_ca_once_and_keeps_its_room_for_the_other_entries() {
    // 1 signature revokes the routine CA or a delegation's key, and a host then loses everything that the CA signs, so
    // the sentence names each such key by what it is and its fingerprint even when the record has more of them than the
    // sentence has room for, and those keys do not count toward the room of the other entries. The record holds 6 CA keys
    // and 7 other entries: an ordinary key, 5 IDs, and a serial under an admin key, which the sentence must name. It ends
    // with 4 repeats of the routine CA's key, which the sentence names once: the same wire form, and 3 FIDO twins whose
    // application strings differ, which a host removes with the key. The comment of a key is the caller's and says
    // nothing.
    let extra: Vec<String> = (101..=104).map(generated_key).collect();
    let keys = extra
        .iter()
        .map(|key| quoted(key))
        .collect::<Vec<_>>()
        .join(",");
    let text = policy_text().replace(" k13\"]", &format!(" k13\",{keys}]"));
    let policy = stored_head(&text, &Sha256::digest(text.as_bytes()));
    let old_laptop = ROUTINE_CA.replace(" k5", " old-laptop");
    let ca_keys = [
        (old_laptop.clone(), "the routine CA"),
        (DELEGATE_K13.to_owned(), "a key of the delegation ops"),
    ]
    .into_iter()
    .chain(
        extra
            .into_iter()
            .map(|key| (key, "a key of the delegation ops")),
    )
    .collect::<Vec<_>>();
    let twins = [
        fido_twin(ROUTINE_CA),
        fido_twin_for(ROUTINE_CA, "ssh:other"),
        fido_twin_for(ROUTINE_CA, "ssh:another"),
    ];
    let plain = generated_key(2);
    let mut add: Vec<String> = (1..=5)
        .map(|n| id_entry(ROUTINE_CA, &format!("agent-{n}"), None))
        .collect();
    add.insert(0, key_entry(&plain));
    add.extend(ca_keys.iter().map(|(key, _)| key_entry(key)));
    add.push(key_entry(ROUTINE_CA));
    add.extend(twins.iter().map(|twin| key_entry(twin)));
    add.push(serial_entry(ADMIN_K3, 9, None));
    let decoded = owner(Some(&policy), &owner_record(&add)).expect("17 entries");
    let change = decoded.description().change().expect("a change");
    for (key, class) in &ca_keys {
        let named = format!("the key {} [{class}], wherever a host uses it", shown(key));
        assert!(change.contains(&named), "{named} is not in {change}");
    }
    let routine = KeyLine::parse(ROUTINE_CA)
        .expect("a key line")
        .fingerprint();
    assert_eq!(
        change.matches(&format!("the key {routine} ")).count(),
        1,
        "{change}"
    );
    for twin in &twins {
        assert!(!change.contains(&shown(twin)), "{change}");
    }
    // The 5 other entries that it names are the serial, the ordinary key and the first 3 IDs.
    let at = |text: &str| {
        change
            .find(text)
            .unwrap_or_else(|| panic!("{text} is not in {change}"))
    };
    assert!(at(&shown(&old_laptop)) < at("serial 9"), "{change}");
    assert!(at("serial 9") < at(&shown(&plain)), "{change}");
    assert!(at(&shown(&plain)) < at("agent-3"), "{change}");
    assert!(!change.contains("agent-4"), "{change}");
    assert!(
        change.contains("and 6 more, which the details list"),
        "{change}"
    );
}

#[test]
fn the_stored_policy_is_held_to_what_its_head_says_before_a_record_is_judged_against_it() {
    let text = policy_text();
    let bad = stored_head(&text, &Sha256::digest(b"another policy"));
    assert_eq!(
        owner(Some(&bad), &owner_record(&[key_entry(&generated_key(2))])).unwrap_err(),
        Refusal::StoredPolicy(StoredFault::HashMismatch)
    );
}

#[test]
fn an_agent_record_is_held_to_the_agent_row_of_the_table() {
    let rsa = corpus_key("rsa-2048");
    let admin_ca = corpus_key("ed25519");
    let rows = [
        // What the agent row allows.
        (
            "the key of an agent",
            agent_record(&[key_entry(AGENT_N)]),
            "accepted",
        ),
        (
            "the key of an agent as a FIDO twin",
            agent_record(&[key_entry(&fido_twin(AGENT_N))]),
            "accepted",
        ),
        (
            "the RSA key of an agent",
            agent_record(&[key_entry(&rsa)]),
            "accepted",
        ),
        (
            "an ID that is an agent's name under the routine CA",
            agent_record(&[id_entry(ROUTINE_CA, "agent-m", Some(TS + 600))]),
            "accepted",
        ),
        (
            "an ID that is an agent's name under the CA of a delegation that signs certificates",
            agent_record(&[id_entry(DELEGATE_K13, "agent-n", None)]),
            "accepted",
        ),
        // What it does not.
        (
            "a key that is no agent's",
            agent_record(&[key_entry(&generated_key(2))]),
            "Scope",
        ),
        (
            "an admin key",
            agent_record(&[key_entry(ADMIN_K3)]),
            "Scope",
        ),
        (
            "the read key",
            agent_record(&[key_entry(READ_KEY)]),
            "Scope",
        ),
        (
            "an ID that is no agent's name",
            agent_record(&[id_entry(ROUTINE_CA, "agent-x", None)]),
            "Scope",
        ),
        (
            "an agent's name as an ID under an admin key, whatever the agent is called",
            agent_record(&[id_entry(&admin_ca, "agent-m", None)]),
            "Scope",
        ),
        (
            "an agent's name as an ID under a CA that the policy does not hold",
            agent_record(&[id_entry(&generated_key(2), "agent-m", None)]),
            "Scope",
        ),
        (
            "an agent's name as an ID under the FIDO twin of the routine CA, which is another CA",
            agent_record(&[id_entry(&fido_twin(ROUTINE_CA), "agent-m", None)]),
            "Scope",
        ),
        (
            "a serial",
            agent_record(&[serial_entry(ROUTINE_CA, 7, None)]),
            "Scope",
        ),
        (
            "a principal of an agent's name",
            agent_record(&[principal_entry(ROUTINE_CA, "agent-m@s1")]),
            "Scope",
        ),
        (
            "an agent's key among entries that are not",
            agent_record(&[key_entry(AGENT_N), key_entry(&generated_key(2))]),
            "Scope",
        ),
        (
            "another tenant",
            record_of(
                "agent",
                OTHER_TENANT,
                "tenant",
                &format!(r#""add":[{}],"#, key_entry(AGENT_N)),
            ),
            "Scope",
        ),
    ];
    assert_rows(rows.map(|(name, record, want)| {
        (
            name,
            reason_of(agent(Some(&stored()), &record)),
            want.to_owned(),
        )
    }));
}

#[test]
fn an_agent_record_with_an_of_is_refused_as_a_field_without_effect_like_an_owner_record() {
    let record = agent_record(&[copied_key(AGENT_N)]);
    assert_eq!(reason_of(agent(Some(&stored()), &record)), "Record(Of)");
}

#[test]
fn an_agent_record_is_refused_with_no_stored_policy_because_the_read_key_signs_without_asking() {
    assert_eq!(
        reason_of(agent(None, &agent_record(&[key_entry(AGENT_N)]))),
        "Scope"
    );
}

#[test]
fn an_agent_record_names_no_id_under_the_key_of_a_delegation_that_signs_no_certificates() {
    // The policy's delegation `ops` signs certificates, so its key is a CA of the agent row. With `policy` as its only
    // kind it signs none, and its key is no CA at all.
    let text = policy_text().replace(r#""kinds":["cert"]"#, r#""kinds":["policy"]"#);
    let policy = stored_head(&text, &Sha256::digest(text.as_bytes()));
    let record = agent_record(&[id_entry(DELEGATE_K13, "agent-n", None)]);
    assert_eq!(reason_of(agent(Some(&policy), &record)), "Scope");
}

#[test]
fn an_agent_record_is_described_by_the_agents_it_revokes_and_signs_only_the_preimage() {
    let rsa = corpus_key("rsa-2048");
    let record = agent_record(&[
        key_entry(AGENT_N),
        id_entry(ROUTINE_CA, "agent-m", None),
        id_entry(DELEGATE_K13, "agent-m", None),
        key_entry(&rsa),
    ]);
    let decoded = agent(Some(&stored()), &record).expect("an agent record");
    let description = decoded.description();
    assert_eq!(description.reason(), "revoke the access of 2 agents");
    assert_eq!(description.kind(), "Agent revocation");
    assert_eq!(
        description.headlines()[0],
        "This revokes the keys and certificate IDs of the agents agent-n and agent-m, which the read key signs without asking you."
    );
    assert_eq!(description.change(), None);
    let rows: Vec<(&str, &str)> = description
        .details()
        .iter()
        .map(|row| (row.label(), row.value()))
        .collect();
    let (n_key, routine, delegate, m_key) = (
        format!(
            "the key {}, wherever a host uses it, for the agent agent-n",
            shown(AGENT_N)
        ),
        format!(
            "every certificate with the key ID \"agent-m\" under the CA {} [the routine CA], for the agent agent-m",
            shown(ROUTINE_CA)
        ),
        format!(
            "every certificate with the key ID \"agent-m\" under the CA {} [a key of the delegation ops], for the agent agent-m",
            shown(DELEGATE_K13)
        ),
        format!(
            "the key {}, wherever a host uses it, for the agent agent-m",
            shown(&rsa)
        ),
    );
    assert_eq!(
        rows,
        [
            ("tenant", TENANT),
            ("scope", "every server of the tenant"),
            ("written at", "2023-11-14 22:13:20 UTC"),
            ("add 0", n_key.as_str()),
            ("add 1", routine.as_str()),
            ("add 2", delegate.as_str()),
            ("add 3", m_key.as_str()),
        ]
    );
    let [to_sign] = decoded.to_sign() else {
        panic!("1 signature: {:?}", decoded.to_sign());
    };
    assert_eq!(to_sign.namespace(), Some(AGENT));
    assert_eq!(to_sign.bytes(), preimage(AGENT, record.as_bytes()));
}

#[test]
fn the_headline_of_an_agent_record_names_only_the_kinds_that_the_record_holds() {
    let rows = [
        ("keys only", key_entry(AGENT_N), "keys of the agent agent-n"),
        (
            "IDs only",
            id_entry(ROUTINE_CA, "agent-m", None),
            "certificate IDs of the agent agent-m",
        ),
    ];
    assert_rows(rows.map(|(name, entry, names)| {
        let decoded = agent(Some(&stored()), &agent_record(&[entry])).expect("an agent record");
        let want =
            format!("This revokes the {names}, which the read key signs without asking you.");
        (name, decoded.description().headlines()[0].to_owned(), want)
    }));
}

#[test]
fn an_entry_past_its_not_after_by_more_than_the_grace_stays_in_a_record_that_is_signed() {
    // revocation.md reads the time only as the host's mark, and it keeps a record's ID while the record is live, so the
    // helper's own clock refuses nothing. An entry 1 second past the grace is one that the host stops counting, and the
    // helper still signs the record, as every host keeps it.
    let stale = NOW - GRACE - 1;
    let rows = [
        (
            "an owner entry",
            owner(
                Some(&stored()),
                &owner_record(&[serial_entry(ROUTINE_CA, 7, Some(stale))]),
            ),
        ),
        (
            "an agent entry",
            agent(
                Some(&stored()),
                &agent_record(&[id_entry(ROUTINE_CA, "agent-m", Some(stale))]),
            ),
        ),
    ];
    assert_rows(rows.map(|(name, result)| (name, reason_of(result), "accepted".to_owned())));
}

#[test]
fn a_record_near_the_cap_is_described_in_full_with_every_entry() {
    // 640 entries of 95 bytes fit in 64 KiB. Each is looked up in the sets that the policy gave, so the work is the
    // number of entries.
    let add: Vec<String> = vec![key_entry(AGENT_N); 640];
    let record = agent_record(&add);
    assert!(record.len() < 64 << 10, "{} bytes", record.len());
    let decoded = agent(Some(&stored()), &record).expect("640 entries");
    assert_eq!(decoded.description().details().len(), 3 + 640);
}

// `sign-record`.

/// The stdin of `sign-record`: each of `chunks` behind its length.
fn chunked(chunks: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for chunk in chunks {
        string(&mut out, chunk);
    }
    out
}

/// The stdin of a request that is `record` under `commit`, which a test may have broken.
fn framed(commit: &[u8], record: &str) -> Vec<u8> {
    chunked(&[commit, record.as_bytes()])
}

/// The request that signs `record`, with the records `named` after it, under a preimage that commits to `record`.
fn record_request(record: &str, named: &[&str]) -> Vec<u8> {
    let commit = preimage(OWNER, record.as_bytes());
    let mut chunks: Vec<&[u8]> = vec![commit.as_slice(), record.as_bytes()];
    chunks.extend(named.iter().map(|chunk| chunk.as_bytes()));
    chunked(&chunks)
}

/// The context of a `sign-record` call that the corpus's admin key makes, against the stored policy `stored`.
fn admin_context(stored: Option<&PolicyHead>) -> Context {
    let key = KeyLine::parse(&corpus_key("ed25519")).expect("a corpus key line");
    let context = Context::new(KeyRole::Admin, &key, NOW);
    match stored {
        Some(stored) => context.with_policy(stored.clone()),
        None => context,
    }
}

/// What the admin key does with `stdin` against the stored policy.
fn sign_record(stored: Option<&PolicyHead>, stdin: &[u8]) -> Result<Decoded, Refusal> {
    decode(Subcommand::SignRecord, &admin_context(stored), stdin)
}

/// The whole stderr of a refusal, or `accepted`.
fn answer(result: Result<Decoded, Refusal>) -> String {
    result.map_or_else(|refusal| refusal.to_string(), |_| "accepted".to_owned())
}

/// A record of `role` and `scope` for the tenant that adds `entries`, which a retire of the owner may name.
fn target(role: &str, scope: &str, entries: &[String]) -> String {
    let add = format!(r#""add":[{}],"#, entries.join(","));
    record_of(role, TENANT, scope, &add)
}

/// An owner record of `scope` whose retire names each of `targets` by its ID, in order.
fn retire_of(scope: &str, targets: &[&str]) -> String {
    let ids: Vec<String> = targets
        .iter()
        .map(|target| quoted(&hash_text(target.as_bytes())))
        .collect();
    let retire = format!(r#""retire":[{}],"#, ids.join(","));
    record_of("owner", TENANT, scope, &retire)
}

/// What the owner is told of a record: the parts of a description.
#[derive(Debug, PartialEq)]
struct Described {
    reason: String,
    headlines: Vec<String>,
    change: String,
    details: Vec<(String, String)>,
}

impl Described {
    /// The parts of what `decoded` shows, which is a revocation.
    fn of(decoded: &Decoded) -> Self {
        let shown = decoded.description();
        assert_eq!(shown.kind(), "Revocation", "the kind");
        Self {
            reason: shown.reason().to_owned(),
            headlines: shown
                .headlines()
                .iter()
                .copied()
                .map(str::to_owned)
                .collect(),
            change: shown.change().expect("a change").to_owned(),
            details: shown
                .details()
                .iter()
                .map(|row| (row.label().to_owned(), row.value().to_owned()))
                .collect(),
        }
    }
}

fn assert_described(name: &str, decoded: &Decoded, want: &Described) {
    let got = Described::of(decoded);
    assert_eq!(got.reason, want.reason, "{name}: the reason");
    assert_eq!(got.headlines, want.headlines, "{name}: the headlines");
    assert_eq!(got.change, want.change, "{name}: the change");
    assert_eq!(got.details, want.details, "{name}: the details");
}

/// The words for where a record applies, from its `scope` field.
fn scope_words(scope: &str) -> String {
    scope.strip_prefix("server:").map_or_else(
        || "every server of the tenant".to_owned(),
        |server| format!("the server {server}"),
    )
}

/// The headline of a key entry that a retire ends, as `who_and_what` writes it, without its final period.
fn regains_key(key: &str, on: &str) -> String {
    format!(
        "the key {} regains every login it gives on {on}",
        fingerprint(key)
    )
}

/// The line that headlines every record that signs, which comes after the lines of what a retire ends.
fn signs_headline(scope: &str) -> String {
    format!(
        "This signs a revocation record for the tenant {TENANT}, which applies on {}.",
        scope_words(scope)
    )
}

/// The rows that every record of the tests below starts with, then `rest`. The stored policy needs 1 of 3 admin keys
/// for a record that adds nothing that touches admin access, and its threshold is 2, so a retire's record needs at
/// least that 1.
fn record_rows(scope: &str, rest: Vec<(String, String)>) -> Vec<(String, String)> {
    let first = [
        ("tenant", TENANT.to_owned()),
        ("scope", scope_words(scope)),
        ("written at", "2023-11-14 22:13:20 UTC".to_owned()),
        ("signatures needed", "at least 1 of 3 admin keys".to_owned()),
    ];
    let first = first.map(|(label, value)| (label.to_owned(), value));
    first.into_iter().chain(rest).collect()
}

/// The row of a held target of the record, for the retire at position `at`.
fn retire_row(at: usize, id: &str, role: &str, scope: &str, entries: &str) -> (String, String) {
    (
        format!("retire {at}"),
        format!(
            "{id}, a record of the role {role} that applies on {}, with {entries}",
            scope_words(scope)
        ),
    )
}

/// The sentence that names a target that holds `entry`.
fn retire_sentence_of(id: &str, role: &str, scope: &str, entry: &str) -> String {
    format!(
        "A retire ends the record {id} of the role {role}, which applies on {} and holds {entry}.",
        scope_words(scope)
    )
}

/// What the owner reads of the need of a record that adds no entry that touches admin access, at a threshold of 1.
const NEEDS_1: &str = "It needs 1 of 3 admin keys of the stored policy to sign it.";
/// The same at the stored policy's threshold of 2, where each retire acts at the price of its target.
const NEEDS_AT_LEAST_1: &str =
    "It needs at least 1 of 3 admin keys of the stored policy to sign it.";
/// What a retire of such a record costs at the stored policy's threshold of 2.
const PRICE: &str = "A retire acts at the price of its target, so a retire of a record that touches admin access acts only once 2 of 3 admin keys of the stored policy sign this record.";

#[test]
fn sign_record_headlines_every_entry_that_a_retire_ends_and_signs_the_preimage() {
    let (key, ops) = (generated_key(2), id_entry(DELEGATE_K13, "agent-n", None));
    let agent_target = target("agent", "tenant", &[key_entry(&key)]);
    let delegated = target("delegated:ops", "tenant", &[ops]);
    let record = retire_of("tenant", &[&agent_target, &delegated]);
    let request = record_request(&record, &[&agent_target, &delegated]);
    let decoded =
        sign_record(Some(&stored()), &request).expect("a record that retires 2 held records");

    let (agent_id, delegated_id) = (
        hash_text(agent_target.as_bytes()),
        hash_text(delegated.as_bytes()),
    );
    let all = "every server of the tenant";
    let headlines = format!(
        "{}; the certificates of ID agent-n under {} regains their logins on {all}.",
        regains_key(&key, all),
        fingerprint(DELEGATE_K13)
    );
    let entry = format!("the key {}, wherever a host uses it", shown(&key));
    let ops_entry = format!(
        "every certificate with the key ID \"agent-n\" under the CA {}",
        shown(DELEGATE_K13)
    );
    let change = format!(
        "{} {} {NEEDS_AT_LEAST_1} {PRICE}",
        retire_sentence_of(&agent_id, "agent", "tenant", &entry),
        retire_sentence_of(&delegated_id, "delegated:ops", "tenant", &ops_entry),
    );
    let want = Described {
        reason: "send a revocation record that ends 2 records".to_owned(),
        headlines: vec![headlines, signs_headline("tenant")],
        change,
        details: record_rows(
            "tenant",
            vec![
                retire_row(0, &agent_id, "agent", "tenant", "1 entry"),
                retire_row(1, &delegated_id, "delegated:ops", "tenant", "1 entry"),
            ],
        ),
    };
    assert_described("2 targets", &decoded, &want);
    let [to_sign] = decoded.to_sign() else {
        panic!("1 signature: {:?}", decoded.to_sign());
    };
    assert_eq!(to_sign.namespace(), Some(OWNER));
    assert_eq!(to_sign.bytes(), preimage(OWNER, record.as_bytes()));
}

#[test]
fn a_retire_ends_a_target_where_both_records_apply() {
    let key = generated_key(2);
    let all = "every server of the tenant";
    // The scope of the record, the scope of its target, where the retire ends the target, if anywhere, and the words
    // that the change adds when that is fewer servers than the target applies on.
    let rows = [
        ("tenant and tenant", "tenant", "tenant", Some(all), ""),
        (
            "tenant and a server",
            "tenant",
            "server:db1",
            Some("db1"),
            "",
        ),
        (
            "a server and tenant",
            "server:web1",
            "tenant",
            Some("web1"),
            " This record applies only on the server web1, so the retire ends its entries only on web1.",
        ),
        (
            "the same server",
            "server:web1",
            "server:web1",
            Some("web1"),
            "",
        ),
        (
            "2 servers",
            "server:web1",
            "server:db1",
            None,
            " This record applies only on the server web1, so the retire ends none of its entries.",
        ),
    ];
    assert_rows(rows.map(|(name, scope, target_scope, on, reach)| {
        let held = target("agent", target_scope, &[key_entry(&key)]);
        let record = retire_of(scope, &[&held]);
        let decoded = sign_record(Some(&stored()), &record_request(&record, &[&held]))
            .unwrap_or_else(|refusal| panic!("{name}: {refusal}"));
        let id = hash_text(held.as_bytes());
        let entry = format!("the key {}, wherever a host uses it", shown(&key));
        // A record of a server names it, and a target that it ends nowhere is not counted.
        let ended = if on.is_some() {
            "1 record"
        } else {
            "0 records"
        };
        let place = scope
            .strip_prefix("server:")
            .map_or_else(String::new, |server| format!(" on {server}"));
        let want = Described {
            reason: format!("send a revocation record that ends {ended}{place}"),
            headlines: on
                .map(|on| format!("{}.", regains_key(&key, on)))
                .into_iter()
                .chain([signs_headline(scope)])
                .collect(),
            change: format!(
                "{}{reach} {NEEDS_AT_LEAST_1} {PRICE}",
                retire_sentence_of(&id, "agent", target_scope, &entry)
            ),
            details: record_rows(
                scope,
                vec![retire_row(0, &id, "agent", target_scope, "1 entry")],
            ),
        };
        (name, Described::of(&decoded), want)
    }));
}

#[test]
fn the_count_headline_leads_past_16_headlines_and_names_the_servers_that_they_name() {
    // Each target is a scope and the seeds of the keys that it holds, 1 key for each entry.
    type Spec = (&'static str, std::ops::RangeInclusive<u8>);
    // The name of the row, its targets, the entries and principals of the count headline if it leads, and its servers.
    type Row = (
        &'static str,
        [Spec; 2],
        Option<(usize, usize)>,
        &'static str,
    );
    let rows: [Row; 4] = [
        (
            "16 headlines",
            [("server:web1", 10..=17), ("server:db1", 20..=27)],
            None,
            "",
        ),
        (
            "17 headlines on 2 servers",
            [("server:web1", 10..=18), ("server:db1", 20..=27)],
            Some((17, 17)),
            "db1, web1",
        ),
        (
            "17 headlines, a key twice, 1 target of the tenant",
            [("tenant", 10..=17), ("server:web1", 17..=25)],
            Some((17, 16)),
            "every server of the tenant",
        ),
        (
            "17 headlines of the tenant",
            [("tenant", 10..=17), ("tenant", 20..=28)],
            Some((17, 17)),
            "every server of the tenant",
        ),
    ];
    for (name, specs, count, servers) in rows {
        let targets: Vec<String> = specs
            .iter()
            .map(|(scope, seeds)| {
                let entries: Vec<String> = seeds
                    .clone()
                    .map(|seed| key_entry(&generated_key(seed)))
                    .collect();
                target("agent", scope, &entries)
            })
            .collect();
        let held: Vec<&str> = targets.iter().map(String::as_str).collect();
        let record = retire_of("tenant", &held);
        let decoded = sign_record(Some(&stored()), &record_request(&record, &held))
            .unwrap_or_else(|refusal| panic!("{name}: {refusal}"));
        let lines: Vec<String> = specs
            .iter()
            .flat_map(|(scope, seeds)| {
                let on = scope
                    .strip_prefix("server:")
                    .unwrap_or("every server of the tenant");
                seeds
                    .clone()
                    .map(move |seed| regains_key(&generated_key(seed), on))
            })
            .collect();
        let mut headlines = Vec::new();
        if let Some((entries, principals)) = count {
            headlines.push(format!(
                "{entries} revocations stop when this record takes effect, giving back access to {principals} principals, certificates or keys on {servers}."
            ));
        }
        headlines.push(format!("{}.", lines.join("; ")));
        headlines.push(signs_headline("tenant"));
        assert_eq!(
            decoded.description().headlines(),
            headlines,
            "{name}: the headlines"
        );
    }
}

#[test]
fn an_entry_of_a_target_past_its_not_after_is_still_headlined_because_the_describer_has_no_clock() {
    let stale = serial_entry(ROUTINE_CA, 7, Some(NOW - GRACE - 1));
    let held = target("agent", "tenant", &[stale]);
    let record = retire_of("tenant", &[&held]);
    let decoded = sign_record(Some(&stored()), &record_request(&record, &[&held]))
        .expect("a retire of a target with an expired entry");
    assert_eq!(
        decoded.description().headlines()[0],
        format!(
            "the certificate of serial 7 under {} regains its logins on every server of the tenant.",
            fingerprint(ROUTINE_CA)
        )
    );
}

#[test]
fn a_retire_is_priced_in_the_change_only_where_the_threshold_is_above_1() {
    let key = generated_key(2);
    let held = target("agent", "tenant", &[key_entry(&key)]);
    let record = retire_of("tenant", &[&held]);
    let request = record_request(&record, &[&held]);
    let entry = format!("the key {}, wherever a host uses it", shown(&key));
    let sentence = retire_sentence_of(&hash_text(held.as_bytes()), "agent", "tenant", &entry);
    let one = policy_text().replace(r#""admin_threshold":2"#, r#""admin_threshold":1"#);
    let at_1 = stored_head(&one, &Sha256::digest(one.as_bytes()));
    // The change and the row of the signatures needed, which say the same of a retire's price.
    let rows = [
        (
            "at 2",
            stored(),
            (
                format!("{sentence} {NEEDS_AT_LEAST_1} {PRICE}"),
                "at least 1 of 3 admin keys",
            ),
        ),
        (
            "at 1",
            at_1,
            (format!("{sentence} {NEEDS_1}"), "1 of 3 admin keys"),
        ),
    ];
    assert_rows(rows.map(|(name, policy, (change, needed))| {
        let decoded = sign_record(Some(&policy), &request).expect("a retire");
        let got = (
            decoded.description().change().expect("a change").to_owned(),
            detail(&decoded, "signatures needed").to_owned(),
        );
        (name, got, (change, needed.to_owned()))
    }));
}

#[test]
fn a_request_that_is_not_framed_is_refused_as_framing_before_anything_is_read() {
    let record = owner_record(&[key_entry(&generated_key(2))]);
    let too_many =
        "there are more chunks than a request of the batch that a helper must accept holds";
    let no_pair = "there are fewer than the 2 chunks of the preimage and the record";
    let unbound = "a pair does not start with an SSHSIG preimage of sha512 that holds the SHA-512 of its message";
    let rows = [
        (
            "over the limit",
            vec![0; RECORD_LIMIT + 1],
            "the request is longer than 16,843,898 bytes",
        ),
        (
            "at the limit, in empty chunks",
            vec![0; RECORD_LIMIT],
            too_many,
        ),
        ("259 chunks", vec![0; 4 * 259], too_many),
        (
            "a cut length",
            vec![0, 0, 0, 9, 1],
            "a chunk length is cut short or runs past the end of stdin",
        ),
        (
            "the preimage alone",
            chunked(&[&preimage(OWNER, record.as_bytes())]),
            no_pair,
        ),
        (
            "a preimage of another namespace",
            framed(&preimage(AGENT, record.as_bytes()), &record),
            "the preimage is not of the namespace tlmaccess-revoke-owner",
        ),
        (
            "a preimage of another message",
            framed(&preimage(OWNER, b"another message"), &record),
            unbound,
        ),
    ];
    assert_rows(rows.map(|(name, stdin, cause)| {
        let got = answer(sign_record(Some(&stored()), &stdin));
        (name, got, format!("bad sign-record framing: {cause}"))
    }));
}

#[test]
fn an_unmatched_baseline_refuses_a_framed_request_and_leaves_a_badly_framed_one_to_its_framing() {
    let record = owner_record(&[key_entry(&generated_key(2))]);
    let held = |origin| admin_context(Some(&stored())).with_baseline_origin(origin);
    let unmatched = held(Origin::Move { matched: false });
    let matched = held(Origin::Move { matched: true });
    let good = record_request(&record, &[]);
    let one_chunk = chunked(&[&preimage(OWNER, record.as_bytes())]);
    let rows = [
        (
            "an unmatched move baseline and a good request",
            decode(Subcommand::SignRecord, &unmatched, &good),
            "refusing to sign: unconfirmed baseline: the policy that this machine holds is its move publish at version 1, which no follow has matched to the chain yet",
        ),
        (
            "the same baseline and 1 chunk",
            decode(Subcommand::SignRecord, &unmatched, &one_chunk),
            "bad sign-record framing: there are fewer than the 2 chunks of the preimage and the record",
        ),
        (
            "a matched move baseline and a good request",
            decode(Subcommand::SignRecord, &matched, &good),
            "accepted",
        ),
    ];
    assert_rows(rows.map(|(name, result, want)| (name, answer(result), want.to_owned())));
}

#[test]
fn only_the_admin_key_of_the_stored_policy_signs_a_record() {
    let request = record_request(&owner_record(&[key_entry(&generated_key(2))]), &[]);
    let as_key = |role, key: &str| {
        let key = KeyLine::parse(key).expect("a key line");
        let context = Context::new(role, &key, NOW).with_policy(stored());
        answer(decode(Subcommand::SignRecord, &context, &request))
    };
    assert_rows([
        (
            "the read key",
            as_key(KeyRole::Read, &corpus_key("ed25519")),
            "refusing to sign this record: the read key never signs in the namespace \"tlmaccess-revoke-owner\"".to_owned(),
        ),
        (
            "an admin key that the policy lacks",
            as_key(KeyRole::Admin, &generated_key(7)),
            "refusing to sign this record: this Mac's key is refused: it is not an admin key of the policy that this Mac last signed, so every verifier would refuse what it signs".to_owned(),
        ),
        (
            "an admin key that the policy lists",
            as_key(KeyRole::Admin, &corpus_key("ed25519")),
            "accepted".to_owned(),
        ),
    ]);
}

#[test]
fn a_message_that_is_no_acceptable_owner_record_is_refused_as_a_record() {
    let key = generated_key(2);
    let refused = "refusing to sign this record: ";
    let clear = format!(
        r#""add":[{}],"clear":[{{"index":0,"record":"{A_RECORD}"}}],"#,
        key_entry(&key)
    );
    let other_tenant = record_of(
        "owner",
        OTHER_TENANT,
        "tenant",
        &format!(r#""add":[{}],"#, key_entry(&key)),
    );
    let add_and_retire = record_of(
        "owner",
        TENANT,
        "tenant",
        &format!(r#""add":[{}],"retire":["{A_RECORD}"],"#, key_entry(&key)),
    );
    let rows = [
        (
            "an agent record",
            agent_record(&[key_entry(AGENT_N)]),
            "the revocation record is refused as Invalid: the role is not the role of the namespace that signs the record",
        ),
        (
            "a clear",
            record_of("owner", TENANT, "tenant", &clear),
            "the record has a clear, which has no effect from v0.2, so no owner device signs one",
        ),
        (
            "an entry with an of",
            owner_record(&[copied_key(&key)]),
            "an entry of the record has an of, which has no effect from v0.2, so no owner device signs one",
        ),
        (
            "an add beside a retire",
            add_and_retire,
            "the record adds an entry beside a retire, and a record that holds a retire can't be retired",
        ),
        (
            "another tenant than the stored policy's",
            other_tenant,
            "the revocation record is refused as Scope: the record is for another tenant than the stored policy",
        ),
        (
            "an added admin key",
            owner_record(&[key_entry(ADMIN_K3)]),
            "the revocation record is refused as Scope: an owner record may not revoke an admin key or a break-glass key, which only a grants document under quorum removes",
        ),
    ];
    assert_rows(rows.map(|(name, record, cause)| {
        let got = answer(sign_record(Some(&stored()), &record_request(&record, &[])));
        (name, got, format!("{refused}{cause}"))
    }));
}

#[test]
fn the_named_records_are_exactly_the_distinct_ids_of_the_retire_in_the_order_of_first_naming() {
    let a = target("agent", "tenant", &[key_entry(&generated_key(2))]);
    let b = target("agent", "tenant", &[key_entry(&generated_key(3))]);
    let id_b = hash_text(b.as_bytes());
    let (a_b_a, only_a) = (
        retire_of("tenant", &[&a, &b, &a]),
        retire_of("tenant", &[&a]),
    );
    let refused = "refusing to sign this record: ";
    let missing = |id: &str| {
        format!(
            "{refused}the request holds no record for the ID {id} that the retire names, so the owner would approve an end of revocation they can't see"
        )
    };
    let extra =
        format!("{refused}the request holds more records than the retire names, each ID once");
    let order = format!(
        "{refused}named record 1 is out of order: the request lists the records in the order that the retire first names their IDs"
    );
    let hash = format!(
        "{refused}named record 1 is no record that the retire names: its SHA-256 is no ID of the retire"
    );
    let (ra, rb) = (a.as_str(), b.as_str());
    let rows = [
        (
            "A, B, A with A, B",
            &a_b_a,
            vec![ra, rb],
            "accepted".to_owned(),
        ),
        ("A, B, A with A, B, A", &a_b_a, vec![ra, rb, ra], extra),
        ("A, B, A with A alone", &a_b_a, vec![ra], missing(&id_b)),
        ("A, B, A with B, A", &a_b_a, vec![rb, ra], order),
        ("A with the record B", &only_a, vec![rb], hash),
    ];
    assert_rows(rows.map(|(name, record, named, want)| {
        let got = answer(sign_record(
            Some(&stored()),
            &record_request(record, &named),
        ));
        (name, got, want)
    }));
}

#[test]
fn a_named_record_is_held_only_when_it_is_a_record_that_a_retire_acts_on() {
    let plain = "not a record";
    let no_record = Record::parse(AGENT, plain.as_bytes()).expect_err("bytes that are no record");
    let other_tenant = record_of(
        "agent",
        OTHER_TENANT,
        "tenant",
        &format!(r#""add":[{}],"#, key_entry(&generated_key(2))),
    );
    let with_retire = record_of(
        "owner",
        TENANT,
        "tenant",
        &format!(r#""retire":["{A_RECORD}"],"#),
    );
    let names_no_record = record_of(
        "owner",
        TENANT,
        "tenant",
        &format!(r#""retire":["{}"],"#, hash_text(plain.as_bytes())),
    );
    let refused = "refusing to sign this record: named record 1 ";
    let rows = [
        (
            "bytes that hash to the ID and are no record",
            names_no_record,
            plain,
            format!("{refused}is refused as {no_record}"),
        ),
        (
            "a record of another tenant",
            retire_of("tenant", &[&other_tenant]),
            other_tenant.as_str(),
            format!("{refused}is of another tenant than the record, so a retire of it never acts"),
        ),
        (
            "a record that holds a retire",
            retire_of("tenant", &[&with_retire]),
            with_retire.as_str(),
            format!("{refused}holds a retire, so a retire of it never acts"),
        ),
    ];
    assert_rows(rows.map(|(name, record, named, want)| {
        let got = answer(sign_record(
            Some(&stored()),
            &record_request(&record, &[named]),
        ));
        (name, got, want)
    }));
}

#[test]
fn the_largest_request_of_256_named_records_near_64_kib_is_accepted() {
    // 560 serial entries of about 110 bytes each are near the 64 KiB of a record, and a serial that no other target has
    // keeps each target's ID its own, so that the retire names 256 distinct IDs. A serial of 0 is an empty value, which
    // canonical form refuses, so the serials start at 1.
    let targets: Vec<String> = (0..256_u64)
        .map(|at| {
            let entries: Vec<String> = (0..560)
                .map(|serial| serial_entry(ROUTINE_CA, at * 1000 + serial + 1, None))
                .collect();
            target("agent", "tenant", &entries)
        })
        .collect();
    assert!(
        targets
            .iter()
            .all(|held| held.len() <= 64 << 10 && held.len() > 55 << 10)
    );
    let held: Vec<&str> = targets.iter().map(String::as_str).collect();
    let record = retire_of("tenant", &held);
    let request = record_request(&record, &held);
    assert!(request.len() <= RECORD_LIMIT, "{} bytes", request.len());
    let decoded = sign_record(Some(&stored()), &request).expect("256 named records of 64 KiB");
    let entries = 256 * 560;
    assert_eq!(
        decoded.description().headlines()[0],
        format!(
            "{entries} revocations stop when this record takes effect, giving back access to {entries} principals, certificates or keys on every server of the tenant."
        )
    );
    assert_eq!(decoded.description().details().len(), 4 + 256);
}
