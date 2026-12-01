//! `tlmaccess_decode::carry` through its public API: the reader of a record of any of the 4 namespaces, the keys that a
//! change of policy drops, and the [`Judge`] of a grants document or a policy's projection, ported from `pkg/bundle`'s
//! `scope` and `pkg/policydoc`'s carry. The documents are the corpus's accepting policy `policy-accept-base` and its
//! grants document of server `s2` with a root and a break-glass account, `grants-accept-root-and-break-glass-account`.
//!
//! Each row sets 1 rule or guard, so that a plant of it turns that row red and no other. The builders are written apart
//! from the code under test on purpose.

// A table is 1 list of rows, which rustfmt spreads over several lines for each row.
#![allow(clippy::too_many_lines)]

mod common;

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;

use common::{corpus, fido_twin, generated_key, hash_text, quoted, strings};
use tlmaccess_decode::KeyLine;
use tlmaccess_decode::carry::{
    CarryCase, CarryChange, CarryFault, CarryInput, CarryReason, CarryServer, Counted,
    DroppedRecord, Held, Judge, Verdict, check, dropped_signing_keys, plan,
};
use tlmaccess_decode::grants::{self, Grants};
use tlmaccess_decode::names::RevocationScope;
use tlmaccess_decode::policy::{self, Policy};
use tlmaccess_decode::revocation::{HeldRole, Record, Shape};

const NARROWING: &str = "tlmaccess-revoke-narrowing";
const DELEGATED: &str = "tlmaccess-revoke-delegated";
const TENANT: &str = "0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74";
const TS: u64 = 1_700_000_000;

// The keys of the corpus policy, which its grants document of `s2` copies, but for `backup-1`.
const ADMIN: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBG3c9B02GKG5KwL91+XmbQZXmD7Oidj0C2I6UMoiCqV testvectors-ed25519";
/// The corpus policy's third admin key, `backup-1`.
const BACKUP: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDl7W68PlJF7Af3PrV7U11eW1L7iTy1qtjfA3ObeeDrJ k3";
const ROUTINE_CA: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGdgsfYmcMZD3a+tGTeqmB9mlCbVJUpQZEBHCDDDSGrC k5";
const READ_KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOd9kMuRnmyQb1xZx+5oIm58d+oQrtI5kHgM+Uy/vkLP testvectors-ed25519-other";

fn corpus_text(path: &str) -> String {
    let path = corpus().join(path);
    fs::read_to_string(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

fn grants() -> Grants {
    let text = corpus_text("bundle/msg/grants-accept-root-and-break-glass-account.json");
    Grants::parse("tlmaccess-grants", text.as_bytes()).expect("the corpus grants document")
}

fn corpus_policy() -> String {
    corpus_text("policydoc/msg/policy-accept-base.json")
}

fn policy(text: &str) -> Policy {
    Policy::parse("tlmaccess-policy", text.as_bytes()).unwrap_or_else(|fault| panic!("{fault:?}"))
}

fn edited(text: &str, from: &str, to: &str) -> String {
    assert!(text.contains(from), "{from} is not in the text");
    text.replacen(from, to, 1)
}

fn narrowing_key() -> String {
    grants()
        .doc()
        .narrowing_key
        .as_ref()
        .expect("a narrowing key")
        .line()
}

// The builders of records and their entries, each written in the key order of canonical form.

fn serial(ca: &str, not_after: Option<u64>) -> String {
    numbered(ca, 7, not_after)
}

/// The entry of certificate `serial` under `ca`.
fn numbered(ca: &str, serial: u64, not_after: Option<u64>) -> String {
    let until = not_after.map_or_else(String::new, |time| format!(r#""not_after":{time},"#));
    format!(r#"{{"ca":{},{until}"serial":"{serial}"}}"#, quoted(ca))
}

/// A record of `role` with the entries `add` and the retires `retire`, for the tenant and scope given, at `ts`.
struct Rec<'a> {
    role: &'a str,
    tenant: &'a str,
    scope: &'a str,
    ts: u64,
    add: Vec<String>,
    retire: Vec<String>,
}

impl<'a> Rec<'a> {
    fn new(role: &'a str, add: &[String]) -> Self {
        Self {
            role,
            tenant: TENANT,
            scope: "tenant",
            ts: TS,
            add: add.to_vec(),
            retire: Vec::new(),
        }
    }

    fn text(&self) -> String {
        let list = |name: &str, items: &[String]| {
            if items.is_empty() {
                String::new()
            } else {
                format!(r#""{name}":[{}],"#, items.join(","))
            }
        };
        let retire: Vec<String> = self.retire.iter().map(|id| quoted(id)).collect();
        format!(
            r#"{{{}{}"role":"{}","scope":"{}","tenant":"{}","ts":{}}}"#,
            list("add", &self.add),
            list("retire", &retire),
            self.role,
            self.scope,
            self.tenant,
            self.ts
        )
    }
}

// The reader.

#[test]
fn a_record_of_any_namespace_is_read_with_the_role_that_its_namespace_fixes() {
    let entry = serial(ROUTINE_CA, Some(2_000_000_000));
    let read = |namespace: &str, role: &str| {
        let text = Rec::new(role, std::slice::from_ref(&entry)).text();
        Held::read(namespace, text.as_bytes(), Vec::new()).map(|held| (held.id, held.record.role))
    };
    let delegated = Rec::new("delegated:routine", std::slice::from_ref(&entry)).text();
    assert_eq!(
        read(DELEGATED, "delegated:routine").expect("Go's ValidDelegationID takes routine"),
        (
            hash_text(delegated.as_bytes()),
            HeldRole::Delegated("routine".to_owned())
        ),
        "a delegated record is held by the hash of its bytes, with its delegation's ID"
    );
    let refusals = [
        (
            "the agent's role in the narrowing namespace",
            NARROWING,
            "agent",
            "Invalid",
        ),
        (
            "a role that is not delegated:<id>",
            DELEGATED,
            "owner",
            "Name",
        ),
        (
            "a delegation ID that starts with _",
            DELEGATED,
            "delegated:_ci",
            "Name",
        ),
        (
            "a namespace of no record",
            "tlmaccess-grants",
            "owner",
            "Namespace",
        ),
    ];
    for (name, namespace, role, reason) in refusals {
        let got = read(namespace, role)
            .map(|_| ())
            .map_err(|fault| fault.reason().name());
        assert_eq!(got, Err(reason), "{name}");
    }
}

// The keys that a change drops. Each row is a row of pkg/policydoc/carry_test.go.

/// The role and key line of each key that the change from the corpus policy to `next` drops.
fn dropped_from_corpus(next: &str) -> Vec<(HeldRole, String)> {
    let (head, next) = (policy(&corpus_policy()), policy(next));
    dropped_signing_keys(head.doc(), next.doc())
        .into_iter()
        .map(|dropped| (dropped.role, dropped.key.line()))
        .collect()
}

/// The corpus policy's admin key `laptop` as its `admin_keys` holds it.
fn laptop_entry() -> String {
    format!(r#"{{"key":"{ADMIN}","kind":"se","label":"laptop"}}"#)
}

/// The corpus policy's admin key `backup-1` as its `admin_keys` holds it.
fn backup_entry() -> String {
    format!(r#"{{"key":"{BACKUP}","kind":"sk","label":"backup-1"}}"#)
}

#[test]
fn a_change_drops_a_key_that_leaves_its_field_in_its_wire_form() {
    let base = corpus_policy();
    let laptop = laptop_entry();
    let tablet = format!(r#"{{"key":"{READ_KEY}","kind":"software","label":"tablet"}}"#);
    let read_keys = format!(r#","read_keys":[{{"device":"phone","key":"{READ_KEY}"}}]"#);
    let rows = [
        // TestDroppedSigningKeysDropsAKeyRewrittenAsItsFIDOTwin
        (
            "an admin key rewritten as its FIDO twin",
            edited(
                &base,
                &laptop,
                &format!(
                    r#"{{"key":"{}","kind":"sk","label":"laptop"}}"#,
                    fido_twin(ADMIN)
                ),
            ),
            vec![(HeldRole::Owner, ADMIN.to_owned())],
        ),
        // TestDroppedSigningKeysKeepsAKeyWhoseLabelChanged
        (
            "a key whose label and device change",
            edited(
                &edited(&base, r#""label":"laptop""#, r#""label":"desk""#),
                r#""device":"phone""#,
                r#""device":"desk""#,
            ),
            vec![],
        ),
        // TestDroppedSigningKeysNamesTheRoleOfTheFieldThatLostTheKey
        (
            "admin_keys",
            edited(&base, &format!(",{}", backup_entry()), ""),
            vec![(HeldRole::Owner, BACKUP.to_owned())],
        ),
        (
            "read_keys",
            edited(&base, &read_keys, ""),
            vec![(HeldRole::Agent, READ_KEY.to_owned())],
        ),
        (
            "narrowing_key",
            edited(&base, &narrowing_key(), &generated_key(40)),
            vec![(HeldRole::Narrowing, narrowing_key())],
        ),
        (
            "a read key that becomes an admin key",
            edited(
                &edited(&base, &read_keys, ""),
                r#""label":"backup-1"}"#,
                &format!(r#""label":"backup-1"}},{tablet}"#),
            ),
            vec![(HeldRole::Agent, READ_KEY.to_owned())],
        ),
    ];
    for (name, next, want) in rows {
        assert_eq!(dropped_from_corpus(&next), want, "{name}");
    }
}

/// `TestCarryForReadsTheTenantAndEachPoliciesThreshold`: a next policy with only the admin key `phone`, at threshold 1.
#[test]
fn a_carry_change_reads_the_tenant_and_each_policys_threshold() {
    let base = corpus_policy();
    let next = [
        (format!("{},", laptop_entry()), String::new()),
        (format!(",{}", backup_entry()), String::new()),
        (
            r#""admin_threshold":2"#.to_owned(),
            r#""admin_threshold":1"#.to_owned(),
        ),
    ]
    .iter()
    .fold(base.clone(), |text, (from, to)| edited(&text, from, to));
    let (head, next) = (policy(&base), policy(&next));
    let change = CarryChange::of(head.doc(), next.doc());
    assert_eq!(
        (
            change.tenant,
            change.head.admin_threshold,
            change.next.admin_threshold,
            change.dropped.len(),
            change.threshold_above_1()
        ),
        (TENANT, 2, 1, 2, true)
    );
}

// The judge.

const OWNER: &str = "tlmaccess-revoke-owner";
const AGENT: &str = "tlmaccess-revoke-agent";
const OTHER_TENANT: &str = "5e2f0c1d-8a3b-4f6e-b7c9-1d2e3f4a5b6c";

// The other keys of the grants document of `s2`, by what it makes of them.
const ADMIN_P256: &str = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBO0U1qK4DR5AU8bKKflWrpMMsbbt/1IvS8+WewHWwJgShLeAn6pKcVr2193+D6jUpcV9GIKAgpMfaDeRmkKDils= testvectors-ecdsa-p256";
const BREAK_GLASS: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOITTDefZxfgUtWk8ih6cKlIOBMdD52SyG8hbHzwEGkG k10";
/// The first key of the delegation `ci`, which signs certificates.
const CI_KEY: &str = "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBIv2Fw8GulN7aoC4EC3wIkL+ijzbltzxZeMf4aqi795Clqe5f2hRYDpd8yCRtBihAjO8PXI2u8gvEdbdFLVul0qd1k67qp0HZNwKZxKbFu6L58AANXMhuYDrLKc9bDV8rA== testvectors-ecdsa-p384";

fn agent_m_key() -> String {
    grants().doc().agents.get("agent-m").expect("agent-m").keys[0].line()
}

fn key(line: &str) -> String {
    format!(r#"{{"key":{}}}"#, quoted(line))
}

fn id(ca: &str, id: &str) -> String {
    format!(r#"{{"ca":{},"id":"{id}"}}"#, quoted(ca))
}

fn principal(ca: &str, principal: &str) -> String {
    format!(r#"{{"ca":{},"principal":"{principal}"}}"#, quoted(ca))
}

fn line(ca: &str, principal: &str) -> String {
    format!(
        r#"{{"ca":{},"command":"/usr/local/bin/deploy","principal":"{principal}"}}"#,
        quoted(ca)
    )
}

impl Rec<'_> {
    fn owner(add: &[String]) -> Self {
        Self::new("owner", add)
    }

    /// An owner record that retires the record `target`.
    fn retiring(target: &Held) -> Self {
        Self {
            retire: vec![target.id.clone()],
            ..Self::owner(&[])
        }
    }

    /// The record read in `namespace`, signed by `signers`.
    fn held_in(&self, namespace: &str, signers: &[&str]) -> Held {
        let signers = signers
            .iter()
            .map(|line| KeyLine::parse(line).expect("a key line"))
            .collect();
        Held::read(namespace, self.text().as_bytes(), signers)
            .unwrap_or_else(|fault| panic!("{}: {fault:?}", self.text()))
    }

    /// The owner record, signed by `signers`.
    fn held(&self, signers: &[&str]) -> Held {
        self.held_in(OWNER, signers)
    }
}

/// The 1 entry of a record of the role of `namespace`.
fn shape_of(namespace: &str, role: &str, entry: &str) -> (HeldRole, Shape) {
    let held = Rec::new(role, &[entry.to_owned()]).held_in(namespace, &[]);
    (held.record.role, held.record.add[0].shape.clone())
}

/// The 5 shapes by the 4 roles of revocation.md's "What each role may revoke", against Go's `scope.check`
/// (admit.go:762-802), by the grants document of `s2`: the need of each entry, or `None` for a refusal.
#[test]
fn each_role_may_revoke_only_the_shapes_of_its_row() {
    let grants = grants();
    let judge = Judge::of_grants(grants.doc());
    let agent_m = agent_m_key();
    let rows: [(&str, &str, &str, String, Option<usize>); 33] = [
        (
            "an owner key entry",
            OWNER,
            "owner",
            key(&generated_key(20)),
            Some(1),
        ),
        (
            "an owner entry of an admin key",
            OWNER,
            "owner",
            key(ADMIN),
            None,
        ),
        (
            "an owner entry of an admin key's FIDO twin",
            OWNER,
            "owner",
            key(&fido_twin(ADMIN)),
            None,
        ),
        (
            "an owner entry of a break-glass key",
            OWNER,
            "owner",
            key(BREAK_GLASS),
            None,
        ),
        (
            "an owner serial of the routine CA",
            OWNER,
            "owner",
            serial(ROUTINE_CA, None),
            Some(1),
        ),
        (
            "an owner serial of an admin CA",
            OWNER,
            "owner",
            serial(ADMIN, None),
            Some(2),
        ),
        (
            "an owner serial of a CA the document lacks",
            OWNER,
            "owner",
            serial(&generated_key(21), None),
            None,
        ),
        (
            "an owner serial of the routine CA's FIDO twin",
            OWNER,
            "owner",
            serial(&fido_twin(ROUTINE_CA), None),
            None,
        ),
        (
            "an owner ID of the routine CA",
            OWNER,
            "owner",
            id(ROUTINE_CA, "agent-m"),
            Some(1),
        ),
        (
            "an owner principal of an admin principal",
            OWNER,
            "owner",
            principal(ROUTINE_CA, "ops@s2"),
            Some(2),
        ),
        (
            "an owner principal of the break-glass account",
            OWNER,
            "owner",
            principal(ROUTINE_CA, "owner@s2"),
            Some(2),
        ),
        (
            "an owner principal of a routine account",
            OWNER,
            "owner",
            principal(ROUTINE_CA, "deploy@s2"),
            Some(1),
        ),
        (
            "an owner line of the routine CA",
            OWNER,
            "owner",
            line(ROUTINE_CA, "deploy@s2"),
            Some(1),
        ),
        (
            "an owner line of an admin CA",
            OWNER,
            "owner",
            line(ADMIN, "deploy@s2"),
            None,
        ),
        (
            "a narrowing key entry",
            NARROWING,
            "narrowing",
            key(&generated_key(20)),
            None,
        ),
        (
            "a narrowing serial with its expiry",
            NARROWING,
            "narrowing",
            serial(ROUTINE_CA, Some(2_000_000_000)),
            Some(1),
        ),
        (
            "a narrowing serial without its expiry",
            NARROWING,
            "narrowing",
            serial(ROUTINE_CA, None),
            None,
        ),
        (
            "a narrowing line of the routine CA",
            NARROWING,
            "narrowing",
            line(ROUTINE_CA, "deploy@s2"),
            Some(1),
        ),
        (
            "a narrowing principal of the routine CA",
            NARROWING,
            "narrowing",
            principal(ROUTINE_CA, "deploy@s2"),
            Some(1),
        ),
        (
            "a narrowing ID of a delegation's CA",
            NARROWING,
            "narrowing",
            id(CI_KEY, "agent-m"),
            None,
        ),
        ("an agent's own key", AGENT, "agent", key(&agent_m), Some(1)),
        (
            "a key of no agent",
            AGENT,
            "agent",
            key(&generated_key(20)),
            None,
        ),
        (
            "an agent's ID under the routine CA",
            AGENT,
            "agent",
            id(ROUTINE_CA, "agent-m"),
            Some(1),
        ),
        (
            "an agent's ID under an admin CA",
            AGENT,
            "agent",
            id(ADMIN, "agent-m"),
            None,
        ),
        (
            "an agent principal",
            AGENT,
            "agent",
            principal(ROUTINE_CA, "deploy@s2"),
            None,
        ),
        (
            "an agent serial of the routine CA",
            AGENT,
            "agent",
            serial(ROUTINE_CA, None),
            None,
        ),
        (
            "an agent line of the routine CA",
            AGENT,
            "agent",
            line(ROUTINE_CA, "deploy@s2"),
            None,
        ),
        (
            "a delegate's serial under its own CA",
            DELEGATED,
            "delegated:ci",
            serial(CI_KEY, None),
            Some(1),
        ),
        (
            "a delegate's ID under its own CA",
            DELEGATED,
            "delegated:ci",
            id(CI_KEY, "agent-m"),
            Some(1),
        ),
        (
            "a delegate's key entry",
            DELEGATED,
            "delegated:ci",
            key(&generated_key(20)),
            None,
        ),
        (
            "a delegate's line under its own CA",
            DELEGATED,
            "delegated:ci",
            line(CI_KEY, "deploy@s2"),
            None,
        ),
        (
            "a delegate's ID under another delegation's ID",
            DELEGATED,
            "delegated:ops",
            id(CI_KEY, "agent-m"),
            None,
        ),
        (
            "a delegate's principal under its own CA",
            DELEGATED,
            "delegated:ci",
            principal(CI_KEY, "deploy@s2"),
            None,
        ),
    ];
    for (name, namespace, role, entry, want) in rows {
        let (role, shape) = shape_of(namespace, role, &entry);
        assert_eq!(judge.check(&role, &shape).ok(), want, "{name}");
    }
}

/// The policy's projection holds no account, so a principal on a host's `root_account` is no admin principal by it
/// (revocation.md, "Admission by the policy"), while the grants document of that host makes it 1.
#[test]
fn only_a_grants_document_makes_a_root_account_principal_touch_admin_access() {
    let text = edited(
        &corpus_policy(),
        r#""root_account":"admin""#,
        r#""root_account":"tlmroot""#,
    );
    let (policy, grants) = (policy(&text), grants());
    let (role, shape) = shape_of(OWNER, "owner", &principal(ROUTINE_CA, "tlmroot@s2"));
    assert_eq!(
        (
            Judge::of_policy(policy.doc()).check(&role, &shape).ok(),
            Judge::of_grants(grants.doc()).check(&role, &shape).ok()
        ),
        (Some(1), Some(2))
    );
}

/// Go's `need` and `nowAdmin` read the threshold as at least 1 (revoke.go:62), so a projection of 0, which no parsed
/// policy holds, prices an entry on admin access at 1 and skips it in an owner record that no admin key signed.
#[test]
fn a_threshold_of_0_counts_as_1() {
    let mut doc = policy(&corpus_policy()).doc().clone();
    doc.admin_threshold = 0;
    let judge = Judge::of_policy(&doc);
    let (role, shape) = shape_of(OWNER, "owner", &serial(ADMIN, None));
    assert_eq!(
        (judge.need(&shape), judge.now_admin(&role, 0, &shape)),
        (1, true)
    );
}

/// What an entry needs of a retire of its record, and whether render skips it for a record of a role with some
/// signatures, by Go's `scope.need` and `scope.nowAdmin`, whose skips match a CA by its identity.
#[test]
fn render_skips_an_entry_on_admin_access_unless_an_owner_record_has_the_threshold() {
    let grants = grants();
    let judge = Judge::of_grants(grants.doc());
    let rows = [
        (
            "an admin key, with the threshold",
            "owner",
            2,
            key(ADMIN),
            2,
            true,
        ),
        (
            "a break-glass key's FIDO twin",
            "agent",
            1,
            key(&fido_twin(BREAK_GLASS)),
            2,
            true,
        ),
        (
            "a serial of an admin CA, with the threshold",
            "owner",
            2,
            serial(ADMIN, None),
            2,
            false,
        ),
        (
            "a serial of an admin CA, below it",
            "owner",
            1,
            serial(ADMIN, None),
            2,
            true,
        ),
        (
            "a serial under an admin key's FIDO twin, which a retire prices and render skips by identity",
            "owner",
            1,
            serial(&fido_twin(ADMIN), None),
            2,
            true,
        ),
        (
            "an admin principal, in an agent record",
            "agent",
            2,
            principal(ROUTINE_CA, "ops@s2"),
            2,
            true,
        ),
        (
            "a routine serial",
            "agent",
            1,
            serial(ROUTINE_CA, None),
            1,
            false,
        ),
    ];
    for (name, role, signers, entry, need, skipped) in rows {
        let role = if role == "owner" {
            HeldRole::Owner
        } else {
            HeldRole::Agent
        };
        let (_, shape) = shape_of(OWNER, "owner", &entry);
        assert_eq!(
            (judge.need(&shape), judge.now_admin(&role, signers, &shape)),
            (need, skipped),
            "{name}"
        );
    }
}

/// The signers that a document counts for a record of each role other than the owner, whose own rows are the walk's.
#[test]
fn a_document_counts_a_records_distinct_signers_among_the_keys_of_its_role() {
    let grants = grants();
    let judge = Judge::of_grants(grants.doc());
    let narrowing = narrowing_key();
    let entry = serial(CI_KEY, Some(2_000_000_000));
    let rows = [
        (
            "the narrowing key",
            NARROWING,
            "narrowing",
            narrowing.as_str(),
            1,
        ),
        ("a read key, twice", AGENT, "agent", READ_KEY, 1),
        ("an admin key in an agent record", AGENT, "agent", ADMIN, 0),
        (
            "a key of the delegation that the role names",
            DELEGATED,
            "delegated:ci",
            CI_KEY,
            1,
        ),
        (
            "a key of another delegation",
            DELEGATED,
            "delegated:ops",
            CI_KEY,
            0,
        ),
    ];
    for (name, namespace, role, signer, want) in rows {
        let held =
            Rec::new(role, std::slice::from_ref(&entry)).held_in(namespace, &[signer, signer]);
        assert_eq!(
            judge.counted(&held),
            Counted {
                signers: want,
                refused: false
            },
            "{name}"
        );
    }
}

/// Which records the walk of the grants document of `s2` retires, by Go's `retiredIDs`: a target that holds no retire,
/// retired by the most signatures of a supported retire that names it when they pay the most that an entry of the
/// target needs, with only records of the document's tenant and server taking part.
#[test]
fn a_retire_ends_its_target_only_with_supported_signatures_that_pay_its_price() {
    let grants = grants();
    let judge = Judge::of_grants(grants.doc());
    let routine = Rec::owner(&[serial(ROUTINE_CA, None)]).held(&[ADMIN]);
    let admin = Rec::owner(&[serial(ADMIN, None)]).held(&[ADMIN, ADMIN_P256]);
    let retiring = Rec {
        retire: vec![routine.id.clone()],
        ..Rec::owner(&[serial(ROUTINE_CA, None)])
    }
    .held(&[ADMIN]);
    let elsewhere = Rec {
        scope: "server:s1",
        ..Rec::owner(&[serial(ROUTINE_CA, None)])
    }
    .held(&[ADMIN]);
    let both = [ADMIN, ADMIN_P256];
    let rows: [(&str, &Held, Vec<Held>, bool); 12] = [
        (
            "1 signature for a price of 1",
            &routine,
            vec![Rec::retiring(&routine).held(&[ADMIN])],
            true,
        ),
        (
            "1 signature for a price of 2",
            &admin,
            vec![Rec::retiring(&admin).held(&[ADMIN])],
            false,
        ),
        (
            "2 signatures for a price of 2",
            &admin,
            vec![Rec::retiring(&admin).held(&both)],
            true,
        ),
        (
            "1 admin key twice",
            &admin,
            vec![Rec::retiring(&admin).held(&[ADMIN, ADMIN])],
            false,
        ),
        (
            "an admin key's FIDO twin",
            &routine,
            vec![Rec::retiring(&routine).held(&[&fido_twin(ADMIN)])],
            false,
        ),
        (
            "a read key",
            &routine,
            vec![Rec::retiring(&routine).held(&[READ_KEY])],
            false,
        ),
        (
            "a retire in a record that its signatures do not support",
            &routine,
            vec![
                Rec {
                    add: vec![key(ADMIN)],
                    ..Rec::retiring(&routine)
                }
                .held(&both),
            ],
            false,
        ),
        (
            "a target that holds a retire",
            &retiring,
            vec![Rec::retiring(&retiring).held(&both)],
            false,
        ),
        (
            "a target for another server",
            &elsewhere,
            vec![Rec::retiring(&elsewhere).held(&both)],
            false,
        ),
        (
            "a retire for another server",
            &routine,
            vec![
                Rec {
                    scope: "server:s1",
                    ..Rec::retiring(&routine)
                }
                .held(&both),
            ],
            false,
        ),
        (
            "a retire of another tenant",
            &routine,
            vec![
                Rec {
                    tenant: OTHER_TENANT,
                    ..Rec::retiring(&routine)
                }
                .held(&both),
            ],
            false,
        ),
        (
            "the better of 2 retires",
            &admin,
            vec![
                Rec::retiring(&admin).held(&[ADMIN]),
                Rec {
                    ts: TS + 1,
                    ..Rec::retiring(&admin)
                }
                .held(&both),
            ],
            true,
        ),
    ];
    for (name, target, retirers, want) in rows {
        let mut held = retirers;
        held.push(target.clone());
        let retired: BTreeSet<&str> = judge.retired_ids(&held).into_iter().collect();
        let expected: BTreeSet<&str> = if want {
            [target.id.as_str()].into()
        } else {
            BTreeSet::new()
        };
        assert_eq!(retired, expected, "{name}");
    }
}

// The plan. Each table holds the rows of pkg/bundle's carry_test.go that its comment names, on Go's fixture
// (carry_test.go:11-15): head's admin keys are 1 and 2 and next's are 2 and 10, so key 1 is the dropped owner key, and
// the narrowing key moves from 6 to 16. Both thresholds are 1. Each server's documents are the corpus grants document
// of `s2` for that server with those keys, whose account `ops` holds the admin principal `ops@<server>` and `deploy` the
// routine principal `deploy@<server>`. The key of seed N is `generated_key(N)`.

const A1: u8 = 1;
const A2: u8 = 2;
const A10: u8 = 10;
const N3: u8 = 3;
const N6: u8 = 6;
const N16: u8 = 16;
/// A key of no document.
const NOBODY: u8 = 9;

/// A record ID that no row holds (`otherID` in `carry_test.go`).
fn other_id() -> String {
    format!("sha256:{}", "ab".repeat(32))
}

fn routine_serial(serial: u64) -> String {
    numbered(ROUTINE_CA, serial, None)
}

/// An entry that the narrowing key may revoke, which holds an expiry.
fn narrowing_serial(serial: u64) -> String {
    numbered(ROUTINE_CA, serial, Some(2_000_000_000))
}

impl Rec<'_> {
    /// The record read in `namespace`, signed by the keys of `seeds`.
    fn signed(&self, namespace: &str, seeds: &[u8]) -> Held {
        let lines: Vec<String> = seeds.iter().map(|seed| generated_key(*seed)).collect();
        let signers: Vec<&str> = lines.iter().map(String::as_str).collect();
        self.held_in(namespace, &signers)
    }
}

/// An owner record at `TS + ts` of `scope` with the entries `add` and the retires of `retire`.
fn owner_at<'a>(ts: u64, scope: &'a str, add: &[String], retire: &[&Held]) -> Rec<'a> {
    Rec {
        scope,
        ts: TS + ts,
        retire: retire.iter().map(|held| held.id.clone()).collect(),
        ..Rec::owner(add)
    }
}

/// The text of the corpus grants document as `server` holds it under a policy whose admin keys are `admins` and whose
/// narrowing key is `narrowing` (`carryDoc` in `carry_test.go`).
fn carry_grants_text(server: &str, admins: [u8; 2], narrowing: u8) -> String {
    let text = corpus_text("bundle/msg/grants-accept-root-and-break-glass-account.json");
    let keys = [generated_key(admins[0]), generated_key(admins[1])];
    let text = edited(
        &text,
        &strings(&[ADMIN, ADMIN_P256]),
        &strings(&[keys[0].as_str(), keys[1].as_str()]),
    );
    let text = edited(&text, r#""admin_threshold":2"#, r#""admin_threshold":1"#);
    edited(&text, &narrowing_key(), &generated_key(narrowing))
        .replace("@s2", &format!("@{server}"))
        .replace(r#""s2""#, &format!(r#""{server}""#))
}

fn carry_grants(text: &str) -> grants::Doc {
    Grants::parse("tlmaccess-grants", text.as_bytes())
        .unwrap_or_else(|fault| panic!("{fault:?}"))
        .doc()
        .clone()
}

fn head_doc(server: &str) -> grants::Doc {
    carry_grants(&carry_grants_text(server, [A1, A2], N6))
}

/// `server`'s document of next, with `from` written as `to`.
fn next_doc_edited(server: &str, from: &str, to: &str) -> grants::Doc {
    carry_grants(&edited(
        &carry_grants_text(server, [A2, A10], N16),
        from,
        to,
    ))
}

fn next_doc(server: &str) -> grants::Doc {
    carry_grants(&carry_grants_text(server, [A2, A10], N16))
}

/// The corpus policy with the admin keys `admins` at threshold 1 and the narrowing key `narrowing`.
fn carry_policy(admins: [u8; 2], narrowing: u8) -> policy::Doc {
    policy(&carry_policy_text(admins, narrowing)).doc().clone()
}

/// The text of [`carry_policy`].
fn carry_policy_text(admins: [u8; 2], narrowing: u8) -> String {
    // The read key's device names an admin key's label, so the labels stay the corpus's.
    let entry = |seed: u8, label: &str| {
        format!(
            r#"{{"key":"{}","kind":"software","label":"{label}"}}"#,
            generated_key(seed)
        )
    };
    let phone = format!(r#"{{"key":"{ADMIN_P256}","kind":"software","label":"phone"}}"#);
    let text = edited(
        &corpus_policy(),
        &format!("[{},{phone},{}]", laptop_entry(), backup_entry()),
        &format!(
            "[{},{}]",
            entry(admins[0], "laptop"),
            entry(admins[1], "phone")
        ),
    );
    let text = edited(&text, r#""admin_threshold":2"#, r#""admin_threshold":1"#);
    edited(&text, &narrowing_key(), &generated_key(narrowing))
}

/// 1 server of a row and the documents that the caller holds of it.
struct Srv {
    name: &'static str,
    in_head: bool,
    in_next: bool,
    head: Option<grants::Doc>,
    next: Option<grants::Doc>,
    /// Whether `next` is a bundle of the request and not a base.
    bundled: bool,
}

/// A server of head and next whose 2 documents the caller holds (`both` in `carry_test.go`).
fn both(name: &'static str) -> Srv {
    Srv {
        name,
        in_head: true,
        in_next: true,
        head: Some(head_doc(name)),
        next: Some(next_doc(name)),
        bundled: false,
    }
}

/// A server of head and next whose document of head the caller lacks.
fn no_base(name: &'static str) -> Srv {
    Srv {
        head: None,
        ..both(name)
    }
}

fn next_only(name: &'static str) -> Srv {
    Srv {
        in_head: false,
        head: None,
        ..both(name)
    }
}

fn head_only(name: &'static str) -> Srv {
    Srv {
        in_next: false,
        next: None,
        ..both(name)
    }
}

/// The 2 policies and the servers of a row.
struct World {
    head: policy::Doc,
    next: policy::Doc,
    servers: Vec<Srv>,
}

impl World {
    fn of(servers: Vec<Srv>) -> Self {
        Self {
            head: carry_policy([A1, A2], N6),
            next: carry_policy([A2, A10], N16),
            servers,
        }
    }

    /// The world with the threshold of head and of next, each when it is not 0, in the policy and every document
    /// (`withThresholds` in `carry_test.go`).
    fn at(mut self, head: u64, next: u64) -> Self {
        if head != 0 {
            self.head.admin_threshold = head;
            for doc in self.servers.iter_mut().filter_map(|srv| srv.head.as_mut()) {
                doc.admin_threshold = head;
            }
        }
        if next != 0 {
            self.next.admin_threshold = next;
            for doc in self.servers.iter_mut().filter_map(|srv| srv.next.as_mut()) {
                doc.admin_threshold = next;
            }
        }
        self
    }

    fn input<'a>(&'a self, records: &'a [Held]) -> CarryInput<'a> {
        CarryInput {
            change: CarryChange::of(&self.head, &self.next),
            records,
            servers: self
                .servers
                .iter()
                .map(|srv| CarryServer {
                    name: srv.name,
                    in_head: srv.in_head,
                    in_next: srv.in_next,
                    head: srv.head.as_ref(),
                    next: srv.next.as_ref(),
                    bundled: srv.bundled,
                })
                .collect(),
        }
    }

    fn plan<'a>(&'a self, records: &'a [Held]) -> Vec<DroppedRecord<'a>> {
        plan(&self.input(records)).unwrap_or_else(|fault| panic!("{fault}"))
    }
}

/// A verdict as the tables write it: where it acted, where it is carried, and why not.
type Seen<'a> = (Vec<&'a str>, Vec<&'a str>, Option<CarryReason<'a>>);

/// What a row changes of a valid input.
type Edit<'a> = Box<dyn Fn(&mut CarryInput<'a>) + 'a>;

/// The record of `plan` that is `held`, which the row lists.
fn listed<'p, 'a>(plan: &'p [DroppedRecord<'a>], held: &Held) -> &'p DroppedRecord<'a> {
    let record = plan.iter().find(|record| record.held.id == held.id);
    record.expect("the row lists the record")
}

fn seen<'a>(verdict: &Verdict<'a>) -> Seen<'a> {
    (
        verdict.acted_on.to_vec(),
        verdict.carry_on.to_vec(),
        verdict.reason,
    )
}

/// Which records a change lists and in which case, by rules 1 to 3 of `PlanCarry`, as positions in the row's records.
#[test]
fn a_change_lists_a_dropped_keys_record_in_its_case_unless_a_retire_ended_it_everywhere() {
    let owner_r = owner_at(1, "tenant", &[routine_serial(1)], &[]).signed(OWNER, &[A1]);
    let ops = principal(ROUTINE_CA, "ops@s1");
    let below = owner_at(1, "server:s1", std::slice::from_ref(&ops), &[]).signed(OWNER, &[A1, A2]);
    let no_next = Srv {
        next: None,
        ..both("s1")
    };
    let retire_by = |scope, seed| owner_at(2, scope, &[], &[&owner_r]).signed(OWNER, &[seed]);
    let s3 = || next_only("s3");
    let s4 = || head_only("s4");
    let rows = vec![
        // TestPlanCarryListsNoRecordThatAKeptKeyOfItsRoleAlsoSigned
        (
            "a record that a kept key of its role also signed",
            World::of(vec![both("s1"), both("s2")]),
            vec![
                owner_r.clone(),
                owner_at(2, "tenant", &[routine_serial(2)], &[]).signed(OWNER, &[A1, A2]),
            ],
            vec![(0, CarryCase::NoSigner)],
        ),
        (
            "a narrowing record that only a dropped admin key signed",
            World::of(vec![both("s1")]),
            vec![Rec::new("narrowing", &[narrowing_serial(1)]).signed(NARROWING, &[A1])],
            vec![],
        ),
        // TestPlanCarryNamesCase2ForAnOwnerRecordBelowNextsThreshold
        (
            "an owner record below next's threshold",
            World::of(vec![both("s1")]).at(0, 2),
            vec![below.clone()],
            vec![(0, CarryCase::BelowNeed)],
        ),
        // TestPlanCarryJudgesACase2RecordOnAServerWithNoNextDocumentAtNextsThreshold
        (
            "an owner record on a server with no next document, priced at next's threshold",
            World::of(vec![no_next]).at(0, 2),
            vec![below],
            vec![(0, CarryCase::BelowNeed)],
        ),
        // TestPlanCarryJudgesACase2RecordByNextsKeysWhenNoServerOfNextIsInItsScope
        (
            "an owner record that no server of next is in the scope of, priced by next's keys",
            World::of(vec![both("s1")]).at(0, 2),
            vec![
                owner_at(1, "server:s9", &[key(&generated_key(A10))], &[]).signed(OWNER, &[A1, A2]),
            ],
            vec![(0, CarryCase::BelowNeed)],
        ),
        // TestPlanCarryListsNoRecordThatARetireEndedOnEveryJudgedServer
        (
            "a record that a retire ended on every judged server",
            World::of(vec![both("s1"), both("s2")]),
            vec![owner_r.clone(), retire_by("tenant", A2)],
            vec![],
        ),
        // TestPlanCarryListsARecordThatARetireEndedOnEveryJudgedServerWhenAnotherServerIsNotJudged
        (
            "a record that a retire ended on every judged server, with another not judged",
            World::of(vec![both("s1"), no_base("s2")]),
            vec![owner_r.clone(), retire_by("server:s1", A2)],
            vec![(0, CarryCase::NoSigner)],
        ),
        // TestPlanCarrySkipsARecordOnAServerOnlyNextHoldsWhenARetireOfItReachesThere
        (
            "a record of a server only next holds, with no retire",
            World::of(vec![s3(), s4()]),
            vec![owner_r.clone()],
            vec![(0, CarryCase::NoSigner)],
        ),
        (
            "a retire that acted under head on another server",
            World::of(vec![s3(), s4()]),
            vec![owner_r.clone(), retire_by("tenant", A2)],
            vec![],
        ),
        (
            "a retire of a listed record that next's document supports, with no server of head",
            World::of(vec![s3()]),
            vec![owner_r.clone(), retire_by("tenant", A1)],
            vec![(1, CarryCase::NoSigner)],
        ),
        (
            "a retire that no key of head signed and no listed record holds",
            World::of(vec![s3(), s4()]),
            vec![owner_r.clone(), retire_by("tenant", NOBODY)],
            vec![(0, CarryCase::NoSigner)],
        ),
    ];
    for (name, world, records, want) in rows {
        let plan = world.plan(&records);
        let mut listed: Vec<(usize, CarryCase)> = plan
            .iter()
            .map(|record| {
                let at = records.iter().position(|held| held.id == record.held.id);
                (at.expect("a record of the row"), record.case)
            })
            .collect();
        listed.sort_by_key(|(at, _)| *at);
        assert_eq!(listed, want, "{name}");
    }
}

/// Where step 1 skips a listed record, and by which retire on a server that only next holds
/// (`TestPlanCarrySkipsARecordOnAServerOnlyNextHoldsWhenARetireMayHaveActedOnAHeadServerWithNoDocument`).
#[test]
fn a_retire_that_may_have_acted_on_a_server_of_head_with_no_document_skips_the_record() {
    let r = owner_at(1, "tenant", &[routine_serial(1)], &[]).signed(OWNER, &[A1]);
    for (name, seed, skipped) in [
        ("a retire that head's keys fully support", A2, true),
        ("a retire that no key of head signed", NOBODY, false),
    ] {
        let q = owner_at(2, "tenant", &[], &[&r]).signed(OWNER, &[seed]);
        let records = [r.clone(), q.clone()];
        let world = World::of(vec![no_base("s1"), next_only("s3")]);
        let plan = world.plan(&records);
        let record = listed(&plan, &r);
        let skips: Vec<(&str, Option<&str>)> = record
            .skipped
            .iter()
            .map(|skip| (skip.server, skip.by))
            .collect();
        let want = if skipped {
            vec![("s3", Some(q.id.as_str()))]
        } else {
            vec![]
        };
        assert_eq!(skips, want, "{name}");
    }
}

/// The verdict on 1 entry of a listed record, by rules 5, 6 and 8: which judged servers it acted on under head, where
/// it is carried, and why not. Each row names its record and entry by position.
#[test]
fn an_entry_is_carried_only_where_it_acted_under_head_and_would_act_under_next() {
    let r = owner_at(1, "tenant", &[routine_serial(1)], &[]).signed(OWNER, &[A1]);
    let ended_on_s1 = owner_at(2, "server:s1", &[], &[&r]).signed(OWNER, &[A1]);
    let narrowing = |add: &[String]| Rec::new("narrowing", add).signed(NARROWING, &[N6]);
    let two = narrowing(&[principal(ROUTINE_CA, "ops@s1"), narrowing_serial(2)]);
    let kept_retire = owner_at(2, "server:s1", &[], &[&two]).signed(OWNER, &[A2]);
    let behind = Srv {
        head: Some(carry_grants(&carry_grants_text("s1", [A1, A2], N3))),
        ..both("s1")
    };
    let promoted = Srv {
        next: Some(next_doc_edited(
            "s1",
            r#""deploy":{"bounded""#,
            r#""deploy":{"admin_principals":["deploy@s1"],"bounded""#,
        )),
        ..both("s1")
    };
    let drops_ci = Srv {
        next: Some(next_doc_edited("s1", CI_KEY, &generated_key(30))),
        ..both("s1")
    };
    let did_not_act = Some(CarryReason::DidNotAct("s1"));
    let rows = vec![
        // TestPlanCarrySkipsARecordOnTheServerWhereAnActingRetireEndedIt
        (
            "an entry of a record that a retire ended on s1",
            World::of(vec![both("s1"), both("s2")]),
            vec![r.clone(), ended_on_s1],
            (0, 0),
            (vec!["s2"], vec!["s2"], None),
        ),
        // TestPlanCarryDoesNotCarryANarrowingEntryUnderACAThatIsNotRoutine
        (
            "a narrowing entry under a delegate's CA",
            World::of(vec![both("s1"), both("s2")]),
            vec![narrowing(&[
                numbered(CI_KEY, 5, Some(2_000_000_000)),
                narrowing_serial(6),
            ])],
            (0, 0),
            (vec![], vec![], did_not_act),
        ),
        (
            "a narrowing entry under the routine CA beside 1 under a delegate's CA",
            World::of(vec![both("s1"), both("s2")]),
            vec![narrowing(&[
                numbered(CI_KEY, 5, Some(2_000_000_000)),
                narrowing_serial(6),
            ])],
            (0, 1),
            (vec!["s1", "s2"], vec!["s1", "s2"], None),
        ),
        // TestPlanCarryDoesNotCarryAnEntryThatRenderSkippedUnderHead
        (
            "a narrowing entry on an admin principal of s1",
            World::of(vec![both("s1"), both("s2")]),
            vec![narrowing(&[principal(ROUTINE_CA, "ops@s1")])],
            (0, 0),
            (vec!["s2"], vec![], did_not_act),
        ),
        // TestPlanCarryDoesNotCarryAnEntryOfARecordThatTheHeadDocumentCountsAtNoSigner
        (
            "an entry of a record that s1's head document counts at no signer",
            World::of(vec![behind, both("s2")]),
            vec![narrowing(&[narrowing_serial(1)])],
            (0, 0),
            (vec!["s2"], vec![], did_not_act),
        ),
        // TestPlanCarryJudgesTheRulesOnAServerWhereARetireEndedTheRecord
        (
            "an entry that did not act on s1, where a kept key's retire ended its record",
            World::of(vec![both("s1"), both("s2")]),
            vec![two.clone(), kept_retire.clone()],
            (0, 0),
            (vec!["s2"], vec![], did_not_act),
        ),
        (
            "the same entry without that retire",
            World::of(vec![both("s1"), both("s2")]),
            vec![two.clone()],
            (0, 0),
            (vec!["s2"], vec![], did_not_act),
        ),
        (
            "an entry of that record that acted on both servers",
            World::of(vec![both("s1"), both("s2")]),
            vec![two, kept_retire],
            (0, 1),
            (vec!["s2"], vec!["s2"], None),
        ),
        // TestPlanCarryDoesNotCarryAnEntryOnAPrincipalThatNextMakesAdmin
        (
            "a narrowing entry on a principal that next makes admin",
            World::of(vec![promoted, both("s2")]),
            vec![narrowing(&[principal(ROUTINE_CA, "deploy@s1")])],
            (0, 0),
            (
                vec!["s1", "s2"],
                vec![],
                Some(CarryReason::RenderSkips("s1")),
            ),
        ),
        (
            "an owner entry on an admin principal, which 1 signature carries at threshold 1",
            World::of(vec![both("s1")]),
            vec![
                owner_at(1, "tenant", &[principal(ROUTINE_CA, "ops@s1")], &[]).signed(OWNER, &[A1]),
            ],
            (0, 0),
            (vec!["s1"], vec!["s1"], None),
        ),
        // TestPlanCarryDoesNotCarryAnEntryUnderACAThatNextDoesNotHold
        (
            "an owner entry under a CA that next does not hold",
            World::of(vec![drops_ci, both("s2")]),
            vec![owner_at(1, "tenant", &[id(CI_KEY, "build-1")], &[]).signed(OWNER, &[A1])],
            (0, 0),
            (vec!["s1", "s2"], vec![], Some(CarryReason::OwnerRow("s1"))),
        ),
        // TestPlanCarryCarriesNothingWhenEitherThresholdIsAbove1
        (
            "an entry when head's threshold is 2",
            World::of(vec![both("s1")]).at(2, 0),
            vec![r.clone()],
            (0, 0),
            (vec!["s1"], vec![], Some(CarryReason::Threshold)),
        ),
        (
            "an entry when next's threshold is 2",
            World::of(vec![both("s1")]).at(0, 2),
            vec![r],
            (0, 0),
            (vec!["s1"], vec![], Some(CarryReason::Threshold)),
        ),
    ];
    for (name, world, records, (record, entry), want) in rows {
        let plan = world.plan(&records);
        let record = listed(&plan, &records[record]);
        assert_eq!(seen(&record.entries[entry]), want, "{name}");
    }
}

/// The verdict on 1 retire of a listed record, and whether its target is served, by rule 8 and the walk's price.
#[test]
fn a_retire_is_carried_only_where_it_acted_and_its_target_is_served() {
    let target = owner_at(1, "tenant", &[routine_serial(9)], &[]).signed(OWNER, &[A2]);
    let holds_retire = Rec {
        retire: vec![other_id()],
        ..Rec::owner(&[])
    }
    .signed(OWNER, &[A2]);
    let ordinary = owner_at(2, "tenant", &[routine_serial(3)], &[]).signed(OWNER, &[A2]);
    let r = owner_at(1, "tenant", &[routine_serial(1)], &[]).signed(OWNER, &[A1]);
    let gate = |head, next| World::of(vec![both("s1")]).at(head, next);
    let gated = || owner_at(2, "tenant", &[routine_serial(1)], &[&target]).signed(OWNER, &[A1]);
    let rows = vec![
        // TestPlanCarrySkipsARecordOnTheServerWhereAnActingRetireEndedIt
        (
            "a retire that acted on s1",
            World::of(vec![both("s1"), both("s2")]),
            vec![
                r.clone(),
                owner_at(2, "server:s1", &[], &[&r]).signed(OWNER, &[A1]),
            ],
            ((vec!["s1"], vec!["s1"], None), true),
        ),
        // TestPlanCarryCarriesNothingWhenEitherThresholdIsAbove1
        (
            "a retire when head's threshold is 2",
            gate(2, 0),
            vec![target.clone(), gated()],
            ((vec!["s1"], vec![], Some(CarryReason::Threshold)), true),
        ),
        (
            "a retire when next's threshold is 2",
            gate(0, 2),
            vec![target.clone(), gated()],
            ((vec!["s1"], vec![], Some(CarryReason::Threshold)), true),
        ),
        // TestPlanCarryDoesNotCarryARetireWhoseTargetIsNotServed
        (
            "a retire whose target is not served",
            World::of(vec![both("s1")]),
            vec![
                Rec {
                    retire: vec![other_id()],
                    ..Rec::owner(&[])
                }
                .signed(OWNER, &[A1]),
            ],
            ((vec![], vec![], Some(CarryReason::TargetNotServed)), false),
        ),
        // TestPlanCarryDoesNotCarryARetireThatTheHeadsPriceDidNotMeet
        (
            "a retire of a target that holds a retire",
            World::of(vec![both("s1")]),
            vec![
                holds_retire.clone(),
                owner_at(3, "tenant", &[], &[&holds_retire]).signed(OWNER, &[A1]),
            ],
            ((vec![], vec![], Some(CarryReason::DidNotAct("s1"))), true),
        ),
        (
            "a retire in a record that its signatures do not support",
            World::of(vec![both("s1")]),
            vec![
                ordinary.clone(),
                owner_at(4, "tenant", &[key(&generated_key(A2))], &[&ordinary])
                    .signed(OWNER, &[A1]),
            ],
            ((vec![], vec![], Some(CarryReason::DidNotAct("s1"))), true),
        ),
        // TestPlanCarryDoesNotCarryARetireWhoseTargetHoldsARetireOnAServerOnlyNextHolds
        (
            "a retire of a target that holds a retire, on a server only next holds",
            World::of(vec![next_only("s3")]),
            vec![
                holds_retire.clone(),
                owner_at(2, "tenant", &[], &[&holds_retire]).signed(OWNER, &[A1]),
            ],
            ((vec![], vec![], Some(CarryReason::DidNotAct("s3"))), true),
        ),
    ];
    for (name, world, records, want) in rows {
        let plan = world.plan(&records);
        let retirer = records.last().expect("the retirer is last");
        let retire = &listed(&plan, retirer).retires[0];
        assert_eq!((seen(&retire.verdict), retire.served), want, "{name}");
    }
}

/// Which servers judge a listed record's first entry, by rule 7: the servers of next in its scope, judged when the
/// caller holds what that server needs, with a server that only head holds in neither list.
#[test]
fn a_record_is_judged_on_the_servers_of_next_that_the_caller_holds_documents_for() {
    let r = owner_at(1, "tenant", &[routine_serial(1)], &[]).signed(OWNER, &[A1]);
    let of_s1 = owner_at(1, "server:s1", &[routine_serial(1)], &[]).signed(OWNER, &[A1]);
    let ended_on_s1 = owner_at(2, "server:s1", &[], &[&r]).signed(OWNER, &[A2]);
    let rows = vec![
        // TestPlanCarryNarrowsATenantRecordToTheJudgedServersWhenABaseIsMissing
        (
            "a tenant record with a server whose base is missing",
            World::of(vec![no_base("s1"), both("s2")]),
            vec![r.clone()],
            (
                vec!["s2"],
                vec!["s1"],
                (vec!["s2"], vec!["s2"], None),
                false,
            ),
        ),
        // TestPlanCarryCarriesToAServerOfNextOnlyByNextAlone
        (
            "a tenant record with a server that only next holds",
            World::of(vec![both("s1"), next_only("s3")]),
            vec![r.clone()],
            (
                vec!["s1", "s3"],
                vec![],
                (vec!["s1"], vec!["s1", "s3"], None),
                true,
            ),
        ),
        // TestPlanCarryKeepsTenantScopeWhenOnlyAServerOfHeadIsLeftOut
        (
            "a tenant record with a server that only head holds",
            World::of(vec![both("s1"), head_only("s4")]),
            vec![r.clone()],
            (vec!["s1"], vec![], (vec!["s1"], vec!["s1"], None), true),
        ),
        // TestPlanCarryListsARecordThatARetireEndedOnEveryJudgedServerWhenAnotherServerIsNotJudged
        (
            "a tenant record ended on its 1 judged server",
            World::of(vec![both("s1"), no_base("s2")]),
            vec![r, ended_on_s1],
            (
                vec!["s1"],
                vec!["s2"],
                (vec![], vec![], Some(CarryReason::NoJudgedServer)),
                false,
            ),
        ),
        // TestPlanCarryCarriesNothingOfARecordWithNoJudgedServerLeftToCarryOn
        (
            "a server record whose server's base is missing",
            World::of(vec![no_base("s1")]),
            vec![of_s1],
            (
                vec![],
                vec!["s1"],
                (vec![], vec![], Some(CarryReason::NoJudgedServer)),
                false,
            ),
        ),
    ];
    for (name, world, records, want) in rows {
        let plan = world.plan(&records);
        let record = listed(&plan, &records[0]);
        let entry = &record.entries[0];
        assert_eq!(
            (
                record.judged.clone(),
                record.unjudged.clone(),
                seen(entry),
                record.covers_scope(&entry.carry_on)
            ),
            want,
            "{name}"
        );
    }
}

/// The bounds come before the first loop, so input past them is refused at no cost, and input at them is read
/// (`TestPlanCarryRefusesInputOverItsBounds`, `TestPlanCarryAdmitsAsManyServersAsBothPoliciesHoldAndTheirRecords`). The
/// widest row is 2 policies' 8,192 servers.
#[test]
fn a_plan_refuses_input_past_its_bounds_before_it_reads_any() {
    let world = World::of(vec![both("s1"), both("s2")]);
    // The smallest record, since the row holds 1 server's total and 1.
    let record = Rec {
        retire: vec![other_id()],
        ..Rec::owner(&[])
    }
    .signed(OWNER, &[]);
    let many = vec![record; 200_001];
    let nameless = |count| {
        vec![
            CarryServer {
                name: "",
                in_head: true,
                in_next: false,
                head: None,
                next: None,
                bundled: false,
            };
            count
        ]
    };
    let limit = CarryFault::Limit("more records than the servers' total");
    let rows: Vec<(&str, Edit<'_>, CarryFault)> = vec![
        (
            "more records than 1 server's total",
            Box::new(|input| input.servers.clear()),
            limit,
        ),
        (
            "more servers than 2 policies hold",
            Box::new(move |input| input.servers = nameless(8_193)),
            CarryFault::Limit("more servers than 2 policies hold"),
        ),
        (
            "more dropped keys than a policy holds",
            Box::new(|input| {
                let first = input.change.dropped[0].clone();
                input.change.dropped.resize(34, first);
            }),
            CarryFault::Limit("more dropped keys than a policy holds"),
        ),
        (
            "every host replaced, past the bound",
            Box::new(move |input| input.servers = nameless(8_192)),
            CarryFault::Name("a server name that is no server name"),
        ),
        (
            "2 servers' total, past the bound",
            Box::new(|_| ()),
            CarryFault::DuplicateId("a record held twice"),
        ),
    ];
    for (name, edit, want) in rows {
        let mut input = world.input(&many);
        edit(&mut input);
        assert_eq!(plan(&input).err(), Some(want), "{name}");
    }
}

/// Input that no caller could build is refused (`TestPlanCarryRefusesInputThatNoCallerCouldHaveBuilt`). Its rows of a
/// nil key and of a record that does not load or whose bytes are not its ID have no port, because a [`DroppedKey`]
/// holds a key and [`Held::read`] reads the bytes and hashes them itself.
#[test]
fn a_plan_refuses_input_that_no_caller_could_build() {
    let world = World::of(vec![both("s1")]);
    let record = owner_at(1, "tenant", &[routine_serial(1)], &[]).signed(OWNER, &[A1]);
    let other = Rec {
        tenant: OTHER_TENANT,
        ..owner_at(1, "tenant", &[routine_serial(1)], &[])
    }
    .signed(OWNER, &[A1]);
    let mut zero = world.next.clone();
    zero.admin_threshold = 0;
    let mut elsewhere = world.head.clone();
    elsewhere.tenant = OTHER_TENANT.to_owned();
    let s2 = next_doc("s2");
    let records_twice = [record.clone(), record.clone()];
    let others = [other];
    let records = [record];
    let rows: Vec<(&str, Edit<'_>, CarryFault)> = vec![
        (
            "a tenant that is no tenant ID",
            Box::new(|input| input.change.tenant = "tenant"),
            CarryFault::Name("a tenant that is no tenant ID"),
        ),
        (
            "a change that drops no key",
            Box::new(|input| input.change.dropped.clear()),
            CarryFault::Invalid("the change drops no key that signs records"),
        ),
        (
            "a dropped key of a delegate's role",
            Box::new(|input| input.change.dropped[0].role = HeldRole::Delegated("ci".to_owned())),
            CarryFault::Invalid("a dropped key of a delegate, whose records no step carries"),
        ),
        (
            "a threshold of 0 in next",
            Box::new(|input| input.change.next = &zero),
            CarryFault::Invalid("an admin_threshold that no document holds"),
        ),
        (
            "a policy of another tenant",
            Box::new(|input| input.change.next = &elsewhere),
            CarryFault::Scope("a policy of another tenant"),
        ),
        (
            "a server named twice",
            Box::new(|input| input.servers.push(input.servers[0])),
            CarryFault::Invalid("a server named twice"),
        ),
        (
            "a server of neither policy",
            Box::new(|input| {
                let server = &mut input.servers[0];
                (server.in_head, server.in_next, server.head, server.next) =
                    (false, false, None, None);
            }),
            CarryFault::Invalid("a server of neither policy"),
        ),
        (
            "a head document for a server that head does not hold",
            Box::new(|input| input.servers[0].in_head = false),
            CarryFault::Invalid("a document of a policy that lacks the server"),
        ),
        (
            "a document for another server",
            Box::new(|input| input.servers[0].next = Some(&s2)),
            CarryFault::Scope("a document of another tenant or server"),
        ),
        (
            "a record of another tenant",
            Box::new(|input| input.records = &others),
            CarryFault::Scope("a record of another tenant"),
        ),
        (
            "a record held twice",
            Box::new(|input| input.records = &records_twice),
            CarryFault::DuplicateId("a record held twice"),
        ),
    ];
    for (name, edit, want) in rows {
        let mut input = world.input(&records);
        edit(&mut input);
        assert_eq!(plan(&input).err(), Some(want), "{name}");
    }
}

// The check. Each row is a row of pkg/bundle's carrycheck_test.go, on its `listedInput`: 1 listed record, which the
// dropped key 1 alone signed and which holds serials 1 and 2 for the whole tenant, on the servers s1 and s2.

/// The record of `rec` as a request's pair holds it, read in `namespace`.
fn pair_in(namespace: &str, rec: &Rec) -> Record {
    Record::parse(namespace, rec.text().as_bytes()).unwrap_or_else(|fault| panic!("{fault:?}"))
}

/// An owner pair of `scope` with the entries `add`.
fn pair(scope: &str, add: &[String]) -> Record {
    pair_in(OWNER, &owner_at(9, scope, add, &[]))
}

/// A row of the check: its name, world, records and pairs, what it changes of the input, and what `check` answers.
type CheckRow<'a> = (
    &'a str,
    World,
    Vec<Held>,
    Vec<Record>,
    fn(&mut CarryInput),
    Result<(), CarryFault>,
);

/// What `check` answers for each row: whether the helper signs the pairs, or the fault that refuses them
/// (`TestCheckCarry*`). The row of a listed record that does not load has no port, because [`Held::read`] reads it.
#[test]
fn a_helper_signs_only_pairs_that_the_plan_carries_on_their_scope() {
    let serials =
        owner_at(1, "tenant", &[routine_serial(1), routine_serial(2)], &[]).signed(OWNER, &[A1]);
    let two = || World::of(vec![both("s1"), both("s2")]);
    let tenant = || vec![pair("tenant", &[routine_serial(1)])];
    let renamed = ROUTINE_CA.replace(" k5", " routine");
    let other = Rec {
        tenant: OTHER_TENANT,
        ..owner_at(9, "tenant", &[routine_serial(1)], &[])
    };
    let narrowing = Rec::new(
        "narrowing",
        &[principal(ROUTINE_CA, "ops@s1"), narrowing_serial(2)],
    );
    let ends_on_s1 = |target: &Held| owner_at(2, "server:s1", &[], &[target]).signed(OWNER, &[A2]);
    // carrycheck_test.go:157's records: r is ended on s1 by q, which the dropped key also signed, and r3 is carried on
    // every server.
    let r = owner_at(1, "tenant", &[routine_serial(1)], &[]).signed(OWNER, &[A1]);
    let q = owner_at(2, "server:s1", &[], &[&r]).signed(OWNER, &[A1]);
    let r3 = owner_at(3, "tenant", &[routine_serial(3)], &[]).signed(OWNER, &[A1]);
    let retire_r = pair_in(OWNER, &owner_at(9, "server:s1", &[], &[&r]));
    let not_owners = pair_in(AGENT, &Rec::new("agent", &[routine_serial(1)]));
    let carry_fault = |why| Err(CarryFault::Invalid(why));
    let unheld = carry_fault("an item that no listed record holds");
    let elsewhere = carry_fault("an item that no listed record carries there");
    let rows: Vec<CheckRow> = vec![
        (
            "the tool's tenant pair",
            two(),
            vec![serials.clone()],
            tenant(),
            |_| (),
            Ok(()),
        ),
        // TestCheckCarryRefusesAPairWithAnEntryThatNoListedRecordHolds
        (
            "an entry that no listed record holds",
            two(),
            vec![serials.clone()],
            vec![pair("tenant", &[routine_serial(1), routine_serial(99)])],
            |_| (),
            unheld,
        ),
        (
            "an entry whose CA's comment is another",
            two(),
            vec![serials.clone()],
            vec![pair("tenant", &[numbered(&renamed, 1, None)])],
            |_| (),
            unheld,
        ),
        // TestCheckCarryRefusesAPairThatHoldsAddAndRetire
        (
            "a pair that holds add and retire",
            two(),
            vec![serials.clone()],
            vec![pair_in(
                OWNER,
                &owner_at(9, "tenant", &[routine_serial(1)], &[&serials]),
            )],
            |_| (),
            carry_fault("a record pair with add and retire, which a carry never packs"),
        ),
        // TestCheckCarryRefusesAPairWhenAThresholdIsAbove1
        (
            "head's threshold is 2",
            two().at(2, 0),
            vec![serials.clone()],
            tenant(),
            |_| (),
            carry_fault("a record pair at an admin_threshold above 1"),
        ),
        (
            "next's threshold is 2",
            two().at(0, 2),
            vec![serials.clone()],
            tenant(),
            |_| (),
            carry_fault("a record pair at an admin_threshold above 1"),
        ),
        // TestCheckCarryRefusesATenantPairWhenABaseIsMissing
        (
            "a tenant pair with s1's base missing",
            World::of(vec![no_base("s1"), both("s2")]),
            vec![serials.clone()],
            tenant(),
            |_| (),
            elsewhere,
        ),
        (
            "a pair for s2 with s1's base missing",
            World::of(vec![no_base("s1"), both("s2")]),
            vec![serials.clone()],
            vec![pair("server:s2", &[routine_serial(1)])],
            |_| (),
            Ok(()),
        ),
        // TestCheckCarryRefusesAPairOrARequestThatBreaksARuleOfChecks1To4
        (
            "a pair of another tenant",
            two(),
            vec![serials.clone()],
            vec![pair_in(OWNER, &other)],
            |_| (),
            Err(CarryFault::Scope("a record pair of another tenant")),
        ),
        (
            "a pair of another role",
            two(),
            vec![serials.clone()],
            vec![not_owners],
            |_| (),
            carry_fault("a record pair that is not the owner's"),
        ),
        (
            "a tenant pair for an item of a record of 1 server's scope",
            two(),
            vec![owner_at(1, "server:s1", &[routine_serial(1)], &[]).signed(OWNER, &[A1])],
            tenant(),
            |_| (),
            elsewhere,
        ),
        (
            "a pair for a server that no listed record is carried on",
            two(),
            vec![serials.clone()],
            vec![pair("server:s9", &[routine_serial(1)])],
            |_| (),
            elsewhere,
        ),
        // The bound, before the plan.
        (
            "an entry that no dropped key signed and that no retire names",
            two(),
            vec![
                serials.clone(),
                owner_at(2, "tenant", &[routine_serial(3)], &[]).signed(OWNER, &[A2]),
            ],
            tenant(),
            |_| (),
            carry_fault(
                "an entry that no dropped key of its role signed and that no retire of such a record names",
            ),
        ),
        (
            "an entry that the dropped key signed with full support, which is not listed",
            two(),
            vec![
                serials.clone(),
                owner_at(2, "tenant", &[routine_serial(3)], &[]).signed(OWNER, &[A1, A2]),
            ],
            tenant(),
            |_| (),
            carry_fault("an entry that is not listed nor a listed retire's target"),
        ),
        (
            "a change that drops no key",
            two(),
            vec![serials.clone()],
            tenant(),
            |input| input.change.dropped.clear(),
            carry_fault("the change drops no key that signs records"),
        ),
        // TestCheckCarryAcceptsTheToolsPairsWhenTheHelperLacksTheOwnersRetireOfAListedRecord: the tool's plan with the
        // owner's retire carries the serial on s2 alone, so the tool packs it for s2, and the helper is not sent that
        // retire.
        (
            "the tool's pair for s2 without the owner's retire that ended the record on s1",
            two(),
            vec![narrowing.signed(NARROWING, &[N6])],
            vec![pair("server:s2", &[narrowing_serial(2)])],
            |_| (),
            Ok(()),
        ),
        // TestCheckCarryAcceptsWhatPackCarryBuilt, with PackCarry's 3 pairs written out: r3's entry for the tenant, r's
        // entry for s2, and q's retire of r for s1, so a retire's verdict is the one that its pair is held to.
        (
            "an entry pair of each scope and a retire pair",
            two(),
            vec![r.clone(), q, r3],
            vec![
                pair("tenant", &[routine_serial(3)]),
                pair("server:s2", &[routine_serial(1)]),
                retire_r,
            ],
            |_| (),
            Ok(()),
        ),
    ];
    let tool = [
        narrowing.signed(NARROWING, &[N6]),
        ends_on_s1(&narrowing.signed(NARROWING, &[N6])),
    ];
    let tool_world = two();
    let tool_plan = tool_world.plan(&tool);
    let carried_on: &[&str] = &listed(&tool_plan, &tool[0]).entries[1].carry_on;
    assert_eq!(
        carried_on,
        &["s2"],
        "the tool carries the serial on s2 alone"
    );
    for (name, world, records, pairs, edit, want) in rows {
        let mut input = world.input(&records);
        edit(&mut input);
        assert_eq!(check(&input, &pairs), want, "{name}");
    }
}

/// The keys that the agents rows give `agent-m` in place of the corpus's RSA key, which has no FIDO twin: the key that
/// the baseline and every base give it, and the key that the policy gives it. The 3rd is the key of `agent-a`, an agent
/// that only the baseline lists.
const AGENT_M: u8 = 29;
const AGENT_M_ROTATED: u8 = 30;
const AGENT_A: u8 = 31;

/// The key that the baseline and every base give `agent-m`, which is the key that the pair of the agents ends. It has a
/// comment, which its FIDO twin keeps.
fn leaving_key() -> String {
    format!("{} k{AGENT_M}", generated_key(AGENT_M))
}

/// A server of head and next whose base lists `agent-m` under [`leaving_key`], and whose bundle of the request lists
/// the agent and the key of `listing`, or no agent.
fn bundled_listing(name: &'static str, listing: Option<(&str, &str)>) -> Srv {
    let member = format!(r#""agent-m":{{"keys":[{}]}}"#, quoted(&agent_m_key()));
    let text = carry_grants_text(name, [A2, A10], N16);
    let bundle = match listing {
        Some((agent, key)) => {
            let listed = format!(r#""{agent}":{{"keys":[{}]}}"#, quoted(key));
            edited(&text, &member, &listed)
        }
        None => edited(&text, &format!(r#""agents":{{{member}}},"#), ""),
    };
    Srv {
        in_next: true,
        next: Some(carry_grants(&bundle)),
        bundled: true,
        ..based(name)
    }
}

/// A server of head that the policy drops, whose base lists `agent-m` under [`leaving_key`].
fn based(name: &'static str) -> Srv {
    let base = edited(
        &carry_grants_text(name, [A1, A2], N6),
        &agent_m_key(),
        &leaving_key(),
    );
    Srv {
        in_next: false,
        head: Some(carry_grants(&base)),
        next: None,
        bundled: false,
        ..both(name)
    }
}

/// The world of the pair of agents with the policy texts `head` and `next`, which [`agents_text`] writes.
fn agents_world(servers: Vec<Srv>, head: &str, next: &str) -> World {
    World {
        head: policy(head).doc().clone(),
        next: policy(next).doc().clone(),
        servers,
    }
}

/// The text of the policy of head, or of next when `next`, with `agent_m` as the key of `agent-m`.
fn agents_text(next: bool, agent_m: &str) -> String {
    let text = if next {
        carry_policy_text([A2, A10], N16)
    } else {
        carry_policy_text([A1, A2], N6)
    };
    edited(&text, &agent_m_key(), agent_m)
}

/// A row of the pair of agents: its name, world and pairs, and what `check` answers.
type PairRow<'a> = (&'a str, World, Vec<Record>, Result<(), CarryFault>);

/// What `check` answers of the last pair, with `agent-m` as the agent whose key [`leaving_key`] the policy replaces,
/// and the rows that the corpus has no case for (`TestCheckAgentsPairRefusesAPairWhereTheCorpusHasNoRow`). A FIDO twin
/// is on the same point with another wire form.
#[test]
fn the_last_pair_may_end_the_agents_removed_keys_and_nothing_else() {
    let leaving = leaving_key();
    let rotated = generated_key(AGENT_M_ROTATED);
    let bundled = || vec![bundled_listing("s1", None), bundled_listing("s2", None)];
    let world = |head: &str, next: &str| {
        agents_world(
            bundled(),
            &agents_text(false, head),
            &agents_text(true, next),
        )
    };
    let held = || vec![pair("tenant", &[key(&leaving)])];
    let unheld = Err(CarryFault::Invalid("an item that no listed record holds"));
    let other_tenant = Rec {
        tenant: OTHER_TENANT,
        ..owner_at(9, "tenant", &[key(&leaving)], &[])
    };
    // agent-a is an agent of the baseline alone, which the corpus orders before agent-m.
    let agent_a = format!(
        r#""agents":{{"agent-a":{{"key":{}}},"#,
        quoted(&generated_key(AGENT_A))
    );
    let with_agent_a = edited(&agents_text(false, &leaving), r#""agents":{"#, &agent_a);
    // The machine of agent-m became a device of the owner, and the policy drops every server, so that no bundle is
    // judged.
    let read_key = edited(&agents_text(true, &rotated), READ_KEY, &leaving);
    let twin = fido_twin(&leaving);
    let rows: Vec<PairRow> = vec![
        (
            "the pair of the agent whose key the policy replaces",
            world(&leaving, &rotated),
            held(),
            Ok(()),
        ),
        (
            "a pair of another tenant",
            world(&leaving, &rotated),
            vec![pair_in(OWNER, &other_tenant)],
            Err(CarryFault::Scope("a record pair of another tenant")),
        ),
        (
            "an entry that is no key entry",
            world(&leaving, &rotated),
            vec![pair("tenant", &[key(&leaving), routine_serial(1)])],
            unheld,
        ),
        // The bases are older than the baseline, which already gives agent-m the policy's key.
        (
            "a key that the agent holds in a base and not in the baseline",
            world(&rotated, &rotated),
            held(),
            unheld,
        ),
        (
            "a key of an agent of the baseline that no base lists",
            agents_world(bundled(), &with_agent_a, &agents_text(true, &rotated)),
            vec![pair("tenant", &[key(&generated_key(AGENT_A))])],
            unheld,
        ),
        // agent-m reaches no server, so no bundle lists it.
        (
            "a policy that keeps the agent under the FIDO twin of its key",
            world(&leaving, &twin),
            held(),
            unheld,
        ),
        (
            "a policy with no servers that holds the key as a read key",
            agents_world(
                vec![based("s1"), based("s2")],
                &agents_text(false, &leaving),
                &read_key,
            ),
            held(),
            unheld,
        ),
        (
            "a bundle that lists the FIDO twin of the key under another agent",
            agents_world(
                vec![
                    bundled_listing("s1", Some(("mirror", &twin))),
                    bundled_listing("s2", Some(("mirror", &twin))),
                ],
                &agents_text(false, &leaving),
                &agents_text(true, &rotated),
            ),
            held(),
            unheld,
        ),
    ];
    for (name, world, pairs, want) in rows {
        assert_eq!(check(&world.input(&[]), &pairs), want, "{name}");
    }
}

/// The pairs are bounded by the servers of the request, here 1 server's total, before the plan runs
/// (`TestCheckCarryBoundsThePairsByTheServersOfTheRequest`), which refuses a change that drops no key.
#[test]
fn a_check_refuses_more_pairs_than_the_servers_total_before_it_plans() {
    let world = World::of(vec![both("s1")]);
    let records = [owner_at(1, "tenant", &[routine_serial(1)], &[]).signed(OWNER, &[A1])];
    let other = Rec {
        tenant: OTHER_TENANT,
        retire: vec![other_id()],
        ..Rec::owner(&[])
    };
    let pairs = vec![pair_in(OWNER, &other); 200_001];
    let mut input = world.input(&records);
    input.change.dropped.clear();
    let unplanned = CarryFault::Invalid("the change drops no key that signs records");
    for (name, count, want) in [
        ("1 server's total", 200_000, unplanned),
        (
            "1 more",
            200_001,
            CarryFault::Limit("more records than the servers' total"),
        ),
    ] {
        assert_eq!(check(&input, &pairs[..count]), Err(want), "{name}");
    }
}

/// The plan's limits on records and dropped keys come before the bound in `check`, so input past them is refused before
/// the bound reads each record's signers and retires. Each row's records are a record that no dropped key signed, which
/// the bound would refuse.
#[test]
fn a_check_refuses_input_past_the_plans_limits_before_the_bound() {
    let world = World::of(vec![both("s1")]);
    let unsigned = owner_at(1, "tenant", &[routine_serial(1)], &[]).signed(OWNER, &[A2]);
    let many = vec![unsigned; 200_001];
    let rows = [
        (
            "more records than 1 server's total",
            200_001,
            1,
            CarryFault::Limit("more records than the servers' total"),
        ),
        (
            "more dropped keys than a policy holds",
            1,
            34,
            CarryFault::Limit("more dropped keys than a policy holds"),
        ),
    ];
    for (name, records, dropped, want) in rows {
        let mut input = world.input(&many[..records]);
        let first = input.change.dropped[0].clone();
        input.change.dropped.resize(dropped, first);
        assert_eq!(check(&input, &[]), Err(want), "{name}");
    }
}

/// What a pair names an item by, as `check` does: an entry by its shape and a retire by its target.
fn item_names<R>(record: &Record<R>) -> Vec<String> {
    let entries = record.add.iter().map(|entry| format!("{:?}", entry.shape));
    let retires = record.retire.iter().map(|id| format!("retire {id}"));
    entries.chain(retires).collect()
}

/// `fits` as it was before it indexed where each item is carried, kept here only as the reference: each item of `pair`
/// scans every listed item that it names, and a server pair searches each one's servers in turn.
fn old_fits(plan: &[DroppedRecord], pair: &Record) -> Result<(), CarryFault> {
    for item in item_names(pair) {
        let (mut held, mut carried) = (false, false);
        for record in plan {
            let retires = record.retires.iter().map(|retire| &retire.verdict);
            let verdicts = record.entries.iter().chain(retires);
            for (name, verdict) in item_names(&record.held.record).into_iter().zip(verdicts) {
                if name != item {
                    continue;
                }
                held = true;
                carried |= verdict.carried()
                    && match &pair.scope {
                        RevocationScope::Tenant => {
                            record.held.record.scope == RevocationScope::Tenant
                                && record.covers_scope(&verdict.carry_on)
                        }
                        RevocationScope::Server(name) => verdict.carry_on.contains(&name.as_str()),
                    };
            }
        }
        if !held {
            return Err(CarryFault::Invalid("an item that no listed record holds"));
        }
        if !carried {
            return Err(CarryFault::Invalid(
                "an item that no listed record carries there",
            ));
        }
    }
    Ok(())
}

/// Indexing where each item is carried keeps every answer of the old `fits`, on the generated servers with records of
/// each scope that the dropped key signed: entries that several records hold, some of them on 1 server's admin
/// principal, and retirers that name a target twice and 1 that the input lacks. Each item gets 1 pair of each scope,
/// for a server of the input or 1 that it lacks.
#[test]
fn a_check_that_indexes_where_items_are_carried_keeps_every_answer_of_the_old_fits() {
    const SERVERS: usize = 8;
    let world = generated_world(SERVERS, 1, 1);
    let server = |n: usize| &*Box::leak(format!("server:s{n}").into_boxed_str());
    let ops = |n: usize| principal(ROUTINE_CA, &format!("ops@s{n}"));
    let mut records: Vec<Held> = (0..24)
        .map(|n: usize| {
            let at = u64::try_from(n).unwrap();
            let mut add = vec![routine_serial(at % 4 + 1)];
            add.extend((n % 2 == 1).then(|| ops(n % SERVERS + 1)));
            let scope = if n.is_multiple_of(3) {
                "tenant"
            } else {
                server(n % SERVERS + 1)
            };
            owner_at(at, scope, &add, &[]).signed(OWNER, &[A1])
        })
        .collect();
    for n in 0..SERVERS {
        let named = [&records[n], &records[n], &records[n * 3 % 24]];
        let mut retirer = owner_at(100 + u64::try_from(n).unwrap(), "tenant", &[], &named);
        if n % 2 == 1 {
            retirer.scope = server(n + 1);
        }
        retirer.retire.push(other_id());
        records.push(retirer.signed(OWNER, &[A1]));
    }
    let input = world.input(&records);
    assert_eq!(check(&input, &[]), Ok(()), "the records pass without pairs");
    let plan = world.plan(&records);
    let scopes = (1..=SERVERS + 1).map(server).chain(["tenant"]);
    let mut entries: Vec<String> = (1..=5).map(routine_serial).collect();
    entries.extend((1..=SERVERS).map(ops));
    let mut pairs = Vec::new();
    for scope in scopes {
        pairs.extend(
            entries
                .iter()
                .map(|entry| pair(scope, std::slice::from_ref(entry))),
        );
        let retire = |id: &String| {
            let rec = Rec {
                retire: vec![id.clone()],
                ..owner_at(9, scope, &[], &[])
            };
            pair_in(OWNER, &rec)
        };
        pairs.extend(records.iter().map(|held| retire(&held.id)));
        pairs.push(retire(&other_id()));
    }
    let answers: Vec<_> = pairs
        .iter()
        .map(|pair| check(&input, std::slice::from_ref(pair)))
        .collect();
    let want: Vec<_> = pairs.iter().map(|pair| old_fits(&plan, pair)).collect();
    let kinds: HashSet<String> = want.iter().map(|answer| format!("{answer:?}")).collect();
    assert_eq!(
        kinds.len(),
        3,
        "the row passes pairs and refuses each way: {kinds:?}"
    );
    let differs: Vec<String> = (answers.iter().zip(&want).enumerate())
        .filter(|(_, (answer, want))| answer != want)
        .map(|(n, _)| format!("{:?} {:?}", pairs[n].scope, item_names(&pairs[n])))
        .collect();
    assert_eq!(
        differs,
        Vec::<String>::new(),
        "the pairs whose answer differs"
    );
}

// The differential rows. `Old` is the plan as it was before it indexed the held targets, priced each target once by each
// judge, read no entry of a record that has the threshold, shared its server sets and judged entries by class: each rule
// reads every retire and every entry again on each server. It is written with the public judge alone and kept here only as the
// reference, so each row holds `plan` to it on a generated input of many servers and retires.

/// A listed record as the differential rows compare it: its ID, case, servers and skips, and each verdict.
#[derive(Debug, PartialEq)]
struct Planned<'a> {
    id: &'a str,
    case: CarryCase,
    judged: Vec<&'a str>,
    unjudged: Vec<&'a str>,
    skipped: Vec<(&'a str, Option<&'a str>)>,
    entries: Vec<Seen<'a>>,
    retires: Vec<(Seen<'a>, bool)>,
}

impl<'a> Planned<'a> {
    fn of(record: &DroppedRecord<'a>) -> Self {
        let held: &'a Held = record.held;
        let retires = record.retires.iter();
        Self {
            id: &held.id,
            case: record.case,
            judged: record.judged.clone(),
            unjudged: record.unjudged.clone(),
            skipped: record
                .skipped
                .iter()
                .map(|skip| (skip.server, skip.by))
                .collect(),
            entries: record.entries.iter().map(seen).collect(),
            retires: retires
                .map(|retire| (seen(&retire.verdict), retire.served))
                .collect(),
        }
    }
}

fn old_applies(record: &Record<HeldRole>, server: Option<&str>) -> bool {
    record.tenant == TENANT
        && match &record.scope {
            RevocationScope::Tenant => true,
            RevocationScope::Server(name) => Some(name.as_str()) == server,
        }
}

fn old_retired_by(judge: &Judge, target: &Record<HeldRole>, named: usize) -> bool {
    let price = target
        .add
        .iter()
        .map(|entry| judge.need(&entry.shape))
        .fold(1, usize::max);
    named > 0 && target.retire.is_empty() && named >= price
}

fn old_retires(judge: &Judge, retirer: Counted, target: &Record<HeldRole>) -> bool {
    !retirer.refused && old_retired_by(judge, target, retirer.signers)
}

fn old_holds(judge: &Judge, record: &Record<HeldRole>, signers: usize) -> bool {
    let need = record.add.iter().try_fold(1, |need, entry| {
        judge
            .check(&record.role, &entry.shape)
            .map(|own| need.max(own))
    });
    need.is_ok_and(|need| signers >= need)
}

fn old_retired_ids<'h>(judge: &Judge, server: &str, held: &'h [Held]) -> HashSet<&'h str> {
    let applying: Vec<&Held> = held
        .iter()
        .filter(|held| old_applies(&held.record, Some(server)))
        .collect();
    let mut named: HashMap<&str, usize> = HashMap::new();
    for retirer in &applying {
        let counted = judge.counted(retirer);
        if counted.refused {
            continue;
        }
        for id in &retirer.record.retire {
            let most = named.entry(id.as_str()).or_default();
            *most = (*most).max(counted.signers);
        }
    }
    let retired = applying.into_iter().filter(|target| {
        named
            .get(target.id.as_str())
            .is_some_and(|most| old_retired_by(judge, &target.record, *most))
    });
    retired.map(|target| target.id.as_str()).collect()
}

fn old_acts(judge: &Judge, role: &HeldRole, counted: Counted, shape: &Shape) -> bool {
    counted.signers > 0
        && judge.check(role, shape).is_ok()
        && !judge.now_admin(role, counted.signers, shape)
}

struct OldServer<'a> {
    at: CarryServer<'a>,
    head: Option<Judge<'a>>,
    next: Option<Judge<'a>>,
}

struct OldOn<'r, 'a> {
    name: &'a str,
    head: Option<(&'r Judge<'a>, Counted)>,
    next: &'r Judge<'a>,
    skipped: bool,
}

struct Old<'i, 'a> {
    input: &'i CarryInput<'a>,
    by_id: HashMap<&'a str, &'a Held>,
    retires_of: HashMap<&'a str, Vec<&'a Held>>,
    servers: Vec<OldServer<'a>>,
    head: Judge<'a>,
    next: Judge<'a>,
    listed: HashSet<&'a str>,
}

/// The reference's plan of a valid `input`, in ID order.
fn old_plan<'a>(input: &CarryInput<'a>) -> Vec<Planned<'a>> {
    let mut records: Vec<&Held> = input.records.iter().collect();
    records.sort_by(|a, b| a.id.cmp(&b.id));
    let mut retires_of: HashMap<&str, Vec<&Held>> = HashMap::new();
    for &held in &records {
        for id in &held.record.retire {
            retires_of.entry(id).or_default().push(held);
        }
    }
    let mut servers: Vec<OldServer> = input
        .servers
        .iter()
        .map(|&at| OldServer {
            at,
            head: at.head.map(Judge::of_grants),
            next: at.next.map(Judge::of_grants),
        })
        .collect();
    servers.sort_by(|a, b| a.at.name.cmp(b.at.name));
    let mut old = Old {
        input,
        by_id: records
            .iter()
            .map(|&held| (held.id.as_str(), held))
            .collect(),
        retires_of,
        servers,
        head: Judge::of_policy(input.change.head),
        next: Judge::of_policy(input.change.next),
        listed: HashSet::new(),
    };
    let listed: Vec<(&Held, CarryCase)> = records
        .iter()
        .filter_map(|&held| old.case_of(held).map(|case| (held, case)))
        .collect();
    old.listed = listed.iter().map(|(held, _)| held.id.as_str()).collect();
    let listed = listed.into_iter();
    listed
        .filter_map(|(held, case)| old.judge(held, case))
        .collect()
}

impl<'a> Old<'_, 'a> {
    fn signed_by_dropped(&self, held: &Held) -> bool {
        self.input.change.dropped.iter().any(|dropped| {
            dropped.role == held.record.role
                && held
                    .signers
                    .iter()
                    .any(|signer| signer.wire() == dropped.key.wire())
        })
    }

    fn case_of(&self, held: &Held) -> Option<CarryCase> {
        if !self.signed_by_dropped(held) {
            return None;
        }
        let have = self.next.counted(held).signers;
        if have == 0 {
            return Some(CarryCase::NoSigner);
        }
        let (mut priced, mut blind) = (false, false);
        for server in self.in_scope(held) {
            let Some(next) = &server.next else {
                blind = true;
                continue;
            };
            priced = true;
            if have < self.need(next, false, held) {
                return Some(CarryCase::BelowNeed);
            }
        }
        let below = (blind || !priced) && have < self.need(&self.next, blind, held);
        below.then_some(CarryCase::BelowNeed)
    }

    fn need(&self, judge: &Judge, blind: bool, held: &Held) -> usize {
        if held.record.role != HeldRole::Owner {
            return 1;
        }
        let threshold = usize::try_from(self.input.change.next.admin_threshold).unwrap();
        let targets = held
            .record
            .retire
            .iter()
            .filter_map(|id| self.by_id.get(id.as_str()));
        let shapes = held
            .record
            .add
            .iter()
            .chain(targets.flat_map(|target| &target.record.add));
        let need = |shape: &Shape| {
            if blind && !matches!(shape, Shape::Key(_)) {
                threshold.max(1)
            } else {
                judge.need(shape)
            }
        };
        shapes.map(|entry| need(&entry.shape)).fold(1, usize::max)
    }

    fn in_scope<'s>(&'s self, held: &'s Held) -> impl Iterator<Item = &'s OldServer<'a>> {
        let servers = self.servers.iter().filter(|server| server.at.in_next);
        servers.filter(|server| old_applies(&held.record, Some(server.at.name)))
    }

    fn judge(&self, held: &'a Held, case: CarryCase) -> Option<Planned<'a>> {
        let servers: Vec<&OldServer<'a>> = self.in_scope(held).collect();
        let under_head = self.retires_under_head(held, &servers);
        let (mut judged, mut unjudged, mut skipped, mut on) = (vec![], vec![], vec![], vec![]);
        for server in servers {
            let name = server.at.name;
            let next = match &server.next {
                Some(next) if !server.at.in_head || server.at.head.is_some() => next,
                _ => {
                    unjudged.push(name);
                    continue;
                }
            };
            judged.push(name);
            let skip = self.ended_on(held, server, next, &under_head);
            let base = server
                .head
                .as_ref()
                .map(|judge| (judge, judge.counted(held)));
            on.push(OldOn {
                name,
                head: base,
                next,
                skipped: skip.is_some(),
            });
            skipped.extend(skip);
        }
        if unjudged.is_empty() && !on.is_empty() && on.iter().all(|server| server.skipped) {
            return None;
        }
        let entries = held.record.add.iter();
        let entries = entries.map(|entry| self.entry_verdict(&on, held, &entry.shape));
        let retires = held
            .record
            .retire
            .iter()
            .map(|id| self.retire_verdict(&on, id));
        Some(Planned {
            id: &held.id,
            case,
            judged,
            unjudged,
            skipped,
            entries: entries.collect(),
            retires: retires.collect(),
        })
    }

    fn ended_on(
        &self,
        held: &Held,
        server: &OldServer<'a>,
        next: &Judge<'a>,
        under_head: &HashSet<&str>,
    ) -> Option<(&'a str, Option<&'a str>)> {
        let name = server.at.name;
        if let Some(head) = &server.head {
            let retired = old_retired_ids(head, name, self.input.records);
            return retired.contains(held.id.as_str()).then_some((name, None));
        }
        let ends = |retirer: &&&Held| {
            let acted = under_head.contains(retirer.id.as_str());
            old_applies(&retirer.record, Some(name))
                && (acted || self.kept_by_next(retirer, held, next))
        };
        let by = self.retires_of(held).iter().find(ends);
        by.map(|&retirer| (name, Some(retirer.id.as_str())))
    }

    fn retires_of(&self, held: &Held) -> &[&'a Held] {
        self.retires_of
            .get(held.id.as_str())
            .map_or(&[][..], Vec::as_slice)
    }

    fn retires_under_head(&self, target: &Held, servers: &[&OldServer<'a>]) -> HashSet<&'a str> {
        if servers.iter().all(|server| server.at.in_head) {
            return HashSet::new();
        }
        let acted = |retirer: &&Held| {
            self.servers.iter().any(|server| {
                let judge = match &server.head {
                    Some(judge) => judge,
                    None if server.at.in_head => &self.head,
                    None => return false,
                };
                let name = Some(server.at.name);
                old_applies(&retirer.record, name)
                    && old_applies(&target.record, name)
                    && old_retires(judge, judge.counted(retirer), &target.record)
            })
        };
        let retirers = self.retires_of(target).iter().copied().filter(acted);
        retirers.map(|retirer| retirer.id.as_str()).collect()
    }

    fn kept_by_next(&self, retirer: &Held, target: &Held, next: &Judge<'a>) -> bool {
        self.listed.contains(retirer.id.as_str())
            && target.record.retire.is_empty()
            && old_holds(next, &retirer.record, 1)
    }

    fn entry_verdict(&self, on: &[OldOn<'_, 'a>], held: &Held, shape: &Shape) -> Seen<'a> {
        let role = &held.record.role;
        self.decide(on.iter(), |server| {
            let acted = server
                .head
                .map(|(head, counted)| old_acts(head, role, counted, shape));
            let refusal = if acted == Some(false) {
                Some(CarryReason::DidNotAct(server.name))
            } else if server.next.now_admin(role, 1, shape) {
                Some(CarryReason::RenderSkips(server.name))
            } else if server.next.check(&HeldRole::Owner, shape).is_err() {
                Some(CarryReason::OwnerRow(server.name))
            } else {
                None
            };
            (acted == Some(true), refusal)
        })
    }

    fn retire_verdict(&self, on: &[OldOn<'_, 'a>], target: &str) -> (Seen<'a>, bool) {
        let Some(&target) = self.by_id.get(target) else {
            let reason = if self.input.change.threshold_above_1() {
                CarryReason::Threshold
            } else {
                CarryReason::TargetNotServed
            };
            return ((vec![], vec![], Some(reason)), false);
        };
        let reached = on
            .iter()
            .filter(|server| old_applies(&target.record, Some(server.name)));
        let verdict = self.decide(reached, |server| {
            let passes = match server.head {
                Some((head, counted)) => old_retires(head, counted, &target.record),
                None => old_retired_by(server.next, &target.record, 1),
            };
            let refusal = (!passes).then_some(CarryReason::DidNotAct(server.name));
            (passes && server.head.is_some(), refusal)
        });
        (verdict, true)
    }

    fn decide<'r>(
        &self,
        on: impl Iterator<Item = &'r OldOn<'r, 'a>>,
        outcome: impl Fn(&OldOn<'r, 'a>) -> (bool, Option<CarryReason<'a>>),
    ) -> Seen<'a>
    where
        'a: 'r,
    {
        let (mut acted_on, mut carry_on) = (Vec::new(), Vec::new());
        let mut refusal = None;
        for server in on {
            let (acted, why) = outcome(server);
            if !server.skipped {
                acted_on.extend(acted.then_some(server.name));
                carry_on.push(server.name);
            }
            refusal = refusal.or(why);
        }
        let reason = match refusal {
            _ if self.input.change.threshold_above_1() => Some(CarryReason::Threshold),
            None if carry_on.is_empty() => Some(CarryReason::NoJudgedServer),
            refusal => refusal,
        };
        if reason.is_some() {
            carry_on.clear();
        }
        (acted_on, carry_on, reason)
    }
}

/// `count` servers named `s1` and up, by turns a server of both, 1 whose base the caller lacks, 1 that only next holds
/// and 1 that only head holds, at the thresholds `head` and `next`.
fn generated_world(count: usize, head: u64, next: u64) -> World {
    let kinds: [fn(&'static str) -> Srv; 4] = [both, no_base, next_only, head_only];
    let name = |n: usize| &*Box::leak(format!("s{n}").into_boxed_str());
    let servers = (1..=count)
        .map(|n| kinds[n % kinds.len()](name(n)))
        .collect();
    World::of(servers).at(head, next)
}

/// Records for `servers` servers: targets of each scope by each mix of signers, half of them with an entry on the admin
/// principal of 1 server, which costs the threshold there, and a quarter with 1 under an admin CA, which costs it
/// everywhere, narrowing records that act on every server but 1, and owner retirers, mostly of 1 server, that name
/// targets twice, other retirers and records that the input lacks. The retirers' signers cycle out of step with their
/// targets, so 1 target has retirers with different signatures.
fn generated_records(servers: usize) -> Vec<Held> {
    let scope = |n: usize| -> &'static str {
        if n % 4 == 3 {
            Box::leak(format!("server:s{}", n % servers + 1).into_boxed_str())
        } else {
            "tenant"
        }
    };
    let ops = |n: usize| principal(ROUTINE_CA, &format!("ops@s{}", n % servers + 1));
    let at = |n: usize| TS + u64::try_from(n).unwrap();
    let signers: [&[u8]; 5] = [&[A1], &[A1], &[A1, A2], &[A1, A10], &[A2]];
    let mut records: Vec<Held> = (0..16)
        .map(|n| {
            let mut add = vec![routine_serial(at(n))];
            add.extend((n % 2 == 1).then(|| ops(n)));
            add.extend((n % 4 == 2).then(|| numbered(&generated_key(A2), at(n), None)));
            let target = Rec {
                scope: scope(n),
                ts: at(n),
                ..Rec::owner(&add)
            };
            target.signed(OWNER, signers[n % signers.len()])
        })
        .collect();
    for n in 0..4 {
        let add = [ops(n * 3), narrowing_serial(at(n))];
        let narrowing = Rec {
            ts: at(n),
            ..Rec::new("narrowing", &add)
        };
        records.push(narrowing.signed(NARROWING, &[N6]));
    }
    let targets = records.len();
    let signers: [&[u8]; 6] = [
        &[A1],
        &[A1, A2],
        &[A2],
        &[A1, A2, A10],
        &[A1, A10],
        &[NOBODY],
    ];
    for n in 0..24 {
        let mut retire: Vec<String> = (0..4)
            .map(|k| match k % 2 {
                1 => format!("sha256:{:064x}", n * 4 + k),
                _ => records[(n * 7 + k * 13 + n * k * 3) % targets].id.clone(),
            })
            .collect();
        retire.push(retire[0].clone());
        retire.extend((n >= 12).then(|| records[targets + n - 12].id.clone()));
        let retirer = Rec {
            scope: scope(n * 4 + 3 * usize::from(n % 3 != 0)),
            ts: at(100 + n),
            retire,
            ..Rec::owner(&[])
        };
        records.push(retirer.signed(OWNER, signers[(n + n / 6) % signers.len()]));
    }
    records
}

/// [`generated_records`] with a listed owner record and a listed narrowing record whose entries are of every value that
/// some document reads, each beside 1 that differs only in what no document reads, and an owner target of them that
/// listed retirers name. The plan judges an entry by its class, and the reference judges each entry.
fn classed_records(servers: usize) -> Vec<Held> {
    let mut records = generated_records(servers);
    let routine = |serial| numbered(ROUTINE_CA, serial, None);
    let owner = [
        routine(7001),
        routine(7002),
        numbered(ROUTINE_CA, 7003, Some(2_000_000_000)),
        numbered(&generated_key(A2), 7004, None),
        numbered(&generated_key(A1), 7005, None),
        numbered(&generated_key(NOBODY), 7006, None),
        numbered(CI_KEY, 7007, None),
        key(&generated_key(A1)),
        key(&generated_key(NOBODY)),
        key(&generated_key(N16)),
        key(&agent_m_key()),
        principal(ROUTINE_CA, "ops@s4"),
        principal(ROUTINE_CA, "ops@s2"),
        principal(ROUTINE_CA, "tlmroot@x"),
        principal(ROUTINE_CA, "owner@y"),
        principal(ROUTINE_CA, "nobody@s4"),
        principal(ROUTINE_CA, "other@s4"),
        line(ROUTINE_CA, "ops@s8"),
        line(ROUTINE_CA, "deploy@s2"),
        id(ROUTINE_CA, "agent-m"),
        id(ROUTINE_CA, "someone"),
        id(CI_KEY, "agent-m"),
    ];
    let fat = owner_at(7000, "tenant", &owner, &[]).signed(OWNER, &[A1]);
    let narrowing = [
        narrowing_serial(7101),
        narrowing_serial(7102),
        routine(7103),
        principal(ROUTINE_CA, "ops@s4"),
        principal(ROUTINE_CA, "nobody@s4"),
        line(ROUTINE_CA, "root@s2"),
        line(ROUTINE_CA, "deploy@s2"),
        numbered(&generated_key(A2), 7104, Some(2_000_000_000)),
    ];
    let narrowing = Rec {
        ts: TS + 7100,
        ..Rec::new("narrowing", &narrowing)
    };
    let narrowing = narrowing.signed(NARROWING, &[N6]);
    let retirer = owner_at(7200, "tenant", &[], &[&fat]).signed(OWNER, &[A1]);
    let server_retirer = owner_at(7201, "server:s4", &[], &[&fat]).signed(OWNER, &[A1, A2]);
    records.extend([fat, narrowing, retirer, server_retirer]);
    records
}

/// Each change that made the plan cheaper keeps every verdict of the reference on a generated input of many servers
/// and retires. Each row names the change that its plant breaks.
#[test]
fn a_cheaper_plan_keeps_the_verdicts_of_the_plan_that_read_every_retire_on_every_server() {
    let generated: fn(usize) -> Vec<Held> = generated_records;
    let rows = [
        (
            "retires of held targets beside retires of records the input lacks",
            20,
            (1, 1),
            generated,
        ),
        (
            "targets whose price by head differs from server to server",
            28,
            (2, 1),
            generated,
        ),
        (
            "records at and below next's threshold",
            20,
            (1, 2),
            generated,
        ),
        (
            "targets that retirers of different signatures name",
            16,
            (2, 2),
            generated,
        ),
        (
            "entries that act on some of the servers",
            32,
            (1, 1),
            generated,
        ),
        (
            "entries of 1 class beside entries that some document tells apart",
            12,
            (2, 2),
            classed_records,
        ),
    ];
    let differs = rows
        .into_iter()
        .filter(|&(name, servers, (head, next), records)| {
            let world = generated_world(servers, head, next);
            let records = records(servers);
            let input = world.input(&records);
            let planned: Vec<Planned> = world.plan(&records).iter().map(Planned::of).collect();
            let want = old_plan(&input);
            assert!(!want.is_empty(), "{name}: the row lists records");
            planned != want
        });
    let differs: Vec<&str> = differs.map(|(name, ..)| name).collect();
    assert_eq!(differs, Vec::<&str>::new(), "the rows whose plan differs");
}
