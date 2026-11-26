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

use std::collections::BTreeSet;
use std::fs;

use common::{corpus, fido_twin, generated_key, hash_text, quoted};
use tlmaccess_decode::KeyLine;
use tlmaccess_decode::carry::{CarryChange, Counted, Held, Judge, dropped_signing_keys};
use tlmaccess_decode::grants::Grants;
use tlmaccess_decode::policy::Policy;
use tlmaccess_decode::revocation::{HeldRole, Shape};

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
    let until = not_after.map_or_else(String::new, |time| format!(r#""not_after":{time},"#));
    format!(r#"{{"ca":{},{until}"serial":"7"}}"#, quoted(ca))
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
    let rows: [(&str, &str, &str, String, Option<usize>); 26] = [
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
            "a delegate's serial under its own CA",
            DELEGATED,
            "delegated:ci",
            serial(CI_KEY, None),
            Some(1),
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

/// What an entry needs of a retire of its record, and whether render skips it for a record of a role with some
/// signatures, by Go's `scope.need` and `scope.nowAdmin`.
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
