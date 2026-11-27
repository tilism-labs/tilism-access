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
    CASES, base64, corpus, corpus_key, generated_key, manifest, quoted, unbase64, with_keys,
};
use sha2::{Digest, Sha256};
use stdin::{preimage, stdin};
use tlmaccess_decode::carry::Held;
use tlmaccess_decode::revocation::{Record, Shape};
use tlmaccess_decode::{
    Context, Decoded, Detail, KeyLine, KeyRole, PolicyHead, Refusal, StoredFault, Subcommand,
    decode,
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
    let copied_key = format!(
        r#"{},"of":{{"index":2,"record":"{A_RECORD}"}}}}"#,
        key_entry(&key).trim_end_matches('}')
    );
    let record = owner_record(&[
        serial_entry(ROUTINE_CA, 1201, Some(TS + 3_600)),
        copied_key,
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
    let key_text = format!(
        "the key {}, wherever a host uses it, copied from entry 2 of the record {A_RECORD}",
        shown(&key)
    );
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

#[test]
fn an_owner_record_with_a_clear_or_a_retire_is_refused_because_this_helper_holds_none_of_the_records_they_name()
 {
    // Each record also adds an entry that the stored policy lets the owner revoke, so only the clear or the retire refuses.
    let refusal = |ends: String| {
        let add = format!(r#""add":[{}],"#, key_entry(&generated_key(2)));
        owner(
            Some(&stored()),
            &record_of("owner", TENANT, "tenant", &(add + &ends)),
        )
        .err()
    };
    let unseen = Some(Refusal::RevocationEndsUnseen);
    assert_rows([
        (
            "a clear",
            refusal(format!(r#""clear":[{{"index":0,"record":"{A_RECORD}"}}],"#)),
            unseen.clone(),
        ),
        (
            "a retire",
            refusal(format!(r#""retire":["{A_RECORD}"],"#)),
            unseen,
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
