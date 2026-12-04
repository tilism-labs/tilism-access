//! `decode` of a grants document, through its public entry point: the document is tied to the stored policy, and described
//! as a change against its base, or in full when it has none.
//!
//! The stored policy is the corpus's accepting document `policy-accept-base`. The grants documents are built here from the
//! values of that policy, with the edits of 1 rule at a time, so that a row goes red for the guard it is about and for no
//! other. The builders are written apart from the code under test on purpose: a change that makes both wrong in the same
//! way is not a thing a shared helper could catch.

#![allow(clippy::too_many_lines)]

mod common;
mod stdin;

use std::collections::BTreeMap;
use std::fmt::Debug;
use std::fs;
use std::sync::Arc;

use common::{corpus, corpus_key, fingerprint, generated_key, hash_text, quoted, strings};
use sha2::{Digest, Sha256};
use stdin::stdin;
use tlmaccess_decode::canonical::Limits;
use tlmaccess_decode::grants::{Grants, Reason};
use tlmaccess_decode::{
    BundleChainFault, BundleHead, BundleTieFault, Context, Decoded, Detail, EntryFault, KeyLine,
    KeyRole, PolicyHead, Quoted, Refusal, StoredFault, Subcommand, TiedEntry, TiedField,
    TiedPolicy, decode,
};

const NAMESPACE: &str = "tlmaccess-grants";
const TENANT: &str = "0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74";
/// The expiry of the corpus policy, and so of every grants document that is tied to it.
const EXPIRES: i64 = 2_000_000_000;
/// The last second that the corpus policy is fresh in.
const FRESH: i64 = EXPIRES - 1;

// The key lines of `policy-accept-base`, which the grants documents copy.
const ADMIN_1: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBG3c9B02GKG5KwL91+XmbQZXmD7Oidj0C2I6UMoiCqV testvectors-ed25519";
const ADMIN_2: &str = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBO0U1qK4DR5AU8bKKflWrpMMsbbt/1IvS8+WewHWwJgShLeAn6pKcVr2193+D6jUpcV9GIKAgpMfaDeRmkKDils= testvectors-ecdsa-p256";
const ADMIN_3: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDl7W68PlJF7Af3PrV7U11eW1L7iTy1qtjfA3ObeeDrJ k3";
const READ_KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOd9kMuRnmyQb1xZx+5oIm58d+oQrtI5kHgM+Uy/vkLP testvectors-ed25519-other";
const BREAK_GLASS: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKuk/sOqEsl9ubtQq8nfN/OwmkklXEbhZeQHmJ4OdwqX k9";
const ROUTINE_CA: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGdgsfYmcMZD3a+tGTeqmB9mlCbVJUpQZEBHCDDDSGrC k5";
const SYNC_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJqDN7Q8+funwFiPVrYld/RuA5BBg11e7EXnP07oKYK5 k8";

fn policy_text() -> String {
    let path = corpus().join("policydoc/msg/policy-accept-base.json");
    fs::read_to_string(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

/// The stored policy that is `text` at version 1.
fn policy_head(text: &str) -> PolicyHead {
    PolicyHead::new(
        1,
        &Sha256::digest(text.as_bytes()),
        text.as_bytes().to_vec(),
    )
    .expect("a hash of 32 bytes")
}

/// The host certificate line of the corpus's accepting document `grants-accept-host-cert`.
fn host_cert_line() -> String {
    let path = corpus().join("bundle/msg/grants-accept-host-cert.json");
    let text = fs::read_to_string(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    let (_, rest) = text
        .split_once(r#""host_cert":""#)
        .expect("a host certificate");
    rest.split_once('"')
        .expect("the end of the line")
        .0
        .to_owned()
}

/// `text` with its first `from` replaced by `to`. An edit of something that the text does not hold would test nothing,
/// so it is a panic.
fn edited(text: &str, from: &str, to: &str) -> String {
    assert!(text.contains(from), "{from} is not in the text");
    text.replacen(from, to, 1)
}

/// The delegation `ci` of the description tests, as a member of the `delegations` of a policy and of a grants document,
/// which spell it the same way when it has no `commands` and no `accounts`.
fn ci() -> String {
    format!(
        r#""ci":{{"expires":4000000000,"keys":[{}],"quorum":1,"scope":{{"hosts":["s1"],"kinds":["cert"]}}}}"#,
        quoted(&generated_key(15))
    )
}

/// The role `ops`, as a member of the `roles` of a policy and of a grants document.
const OPS_ROLE: &str = r#""ops":{"account":"ops","sudo":["/usr/bin/id"]}"#;

/// The corpus policy with the delegation `ci` and the global role `ops` added, which the documents of the description
/// tests are the compile of.
fn describing_policy() -> String {
    let with_role = edited(
        &policy_text(),
        r#""logs":{"account":"logs","groups":["systemd-journal"]}}"#,
        &format!(r#""logs":{{"account":"logs","groups":["systemd-journal"]}},{OPS_ROLE}}}"#),
    );
    edited(
        &with_role,
        r#""delegations":{"ops":"#,
        &format!(r#""delegations":{{{},"ops":"#, ci()),
    )
}

/// `policy` with the root account `adm` on its server `s1`, whose owner account is then the user of its target, `owner`.
fn owned_by_adm(policy: &str) -> String {
    let with_root = edited(
        policy,
        r#"groups":["adm"]}},"strict":true"#,
        r#"groups":["adm"]}},"root_account":"adm","strict":true"#,
    );
    edited(&with_root, "aaraj@s1.example.test", "owner@s1.example.test")
}

/// The fingerprint of the key that the corpus's host certificate certifies.
fn host_cert_fingerprint() -> String {
    Grants::parse(
        NAMESPACE,
        fs::read(corpus().join("bundle/msg/grants-accept-host-cert.json"))
            .expect("the corpus")
            .as_slice(),
    )
    .expect("an accepting document")
    .doc()
    .host_cert
    .as_ref()
    .expect("a host certificate")
    .key
    .fingerprint()
}

/// A grants document as the JSON of each of its fields, which are written in the order of their names, as the canonical
/// form has them.
#[derive(Clone)]
struct Doc(BTreeMap<&'static str, String>);

impl Doc {
    /// The grants document of the server `s1` that the policy compiles to: every tied field is the policy's.
    fn base() -> Self {
        let fields = [
            ("admin_keys", strings(&[ADMIN_1, ADMIN_2, ADMIN_3])),
            ("admin_threshold", "2".to_owned()),
            ("break_glass", strings(&[BREAK_GLASS])),
            ("expires", EXPIRES.to_string()),
            ("narrowing_key", quoted(&corpus_key("ecdsa-p521"))),
            ("read_keys", strings(&[READ_KEY])),
            ("routine_ca", quoted(ROUTINE_CA)),
            ("routine_ca_operator", quoted("customer")),
            ("routine_sync_hours", "24".to_owned()),
            ("server", quoted("s1")),
            ("sync_keys", strings(&[SYNC_KEY])),
            ("tenant", quoted(TENANT)),
            ("version", "1".to_owned()),
        ];
        Self(fields.into_iter().collect())
    }

    fn with(mut self, field: &'static str, json: impl Into<String>) -> Self {
        self.0.insert(field, json.into());
        self
    }

    fn without(mut self, field: &str) -> Self {
        self.0.remove(field);
        self
    }

    fn server(self, name: &str) -> Self {
        self.with("server", quoted(name))
    }

    /// This document as the version `version` after `previous`, the text of the document that it follows.
    fn after(self, previous: &str, version: u64) -> Self {
        self.with("version", version.to_string())
            .with("previous", quoted(&hash_text(previous.as_bytes())))
    }

    fn text(&self) -> String {
        let members: Vec<String> = self
            .0
            .iter()
            .map(|(field, json)| format!("\"{field}\":{json}"))
            .collect();
        format!("{{{}}}", members.join(","))
    }
}

/// What the app answers when the decoder asks for the grants document of a server.
#[derive(Clone)]
enum Store {
    /// The context has no store, which is an app that keeps no grants documents.
    Absent,
    /// A store that has `head` for `server` and nothing for any other.
    Holds(String, BundleHead),
    Empty,
    Fails,
}

fn bundle_head(text: &str, version: u64) -> BundleHead {
    BundleHead::new(
        version,
        &Sha256::digest(text.as_bytes()),
        text.as_bytes().to_vec(),
    )
    .expect("a hash of 32 bytes")
}

/// The store that holds the document `text` at version 1 for the server `s1`.
fn holds(text: &str) -> Store {
    Store::Holds("s1".to_owned(), bundle_head(text, 1))
}

fn context(policy: Option<&PolicyHead>, store: &Store, now: i64) -> Context {
    let key = KeyLine::parse(&corpus_key("ed25519")).expect("a corpus key line");
    let mut context = Context::new(KeyRole::Admin, &key, now);
    if let Some(policy) = policy {
        context = context.with_policy(policy.clone());
    }
    let store = store.clone();
    match store {
        Store::Absent => context,
        answer => context.with_bundles(Arc::new(move |server: &str| match &answer {
            Store::Holds(name, head) if name == server => Ok(Some(head.clone())),
            Store::Fails => Err(Refusal::BundleStore),
            _ => Ok(None),
        })),
    }
}

fn run(
    text: &str,
    policy: Option<&PolicyHead>,
    store: &Store,
    now: i64,
) -> Result<Decoded, Refusal> {
    decode(
        Subcommand::Sign {
            message_stdin: true,
        },
        &context(policy, store, now),
        &stdin(NAMESPACE, text.as_bytes()),
    )
}

/// `doc` described against the stored document `stored`, on a fresh clock, under `policy`.
fn against_under(policy: &str, stored: &Doc, doc: &Doc) -> Result<Decoded, Refusal> {
    let stored = stored.text();
    let doc = doc.clone().after(&stored, 2).text();
    run(&doc, Some(&policy_head(policy)), &holds(&stored), FRESH)
}

/// `doc` described against the stored document `stored`, on a fresh clock, under the policy of the description tests.
fn against(stored: &Doc, doc: &Doc) -> Result<Decoded, Refusal> {
    against_under(&describing_policy(), stored, doc)
}

/// The change sentence, which a grants document holds in its details, because it has no open value of its own.
fn change_of(decoded: &Decoded) -> &str {
    assert_eq!(
        decoded.description().change(),
        None,
        "a grants document holds no open value"
    );
    let [sentence] = detail(decoded, "what changed")[..] else {
        panic!("a grants document has 1 change sentence");
    };
    sentence
}

fn detail<'a>(decoded: &'a Decoded, label: &str) -> Vec<&'a str> {
    decoded
        .description()
        .details()
        .iter()
        .filter(|detail| detail.label() == label)
        .map(Detail::value)
        .collect()
}

/// The rows of a test that went wrong. A test that stopped at its first wrong row would hide the others that a broken guard
/// turns red, so a test lists them all, and a plant shows exactly the rows that its guard owns.
#[derive(Default)]
struct Rows(Vec<String>);

impl Rows {
    #[expect(
        clippy::needless_pass_by_value,
        reason = "a row is written as the 2 values that it compares"
    )]
    fn is<T: PartialEq + Debug>(&mut self, name: &str, got: T, want: T) {
        if got != want {
            self.0.push(format!("{name}: got {got:?}, want {want:?}"));
        }
    }

    fn holds(&mut self, name: &str, holds: bool) {
        if !holds {
            self.0.push(name.to_owned());
        }
    }

    fn end(self) {
        assert!(
            self.0.is_empty(),
            "rows that are wrong:\n{}",
            self.0.join("\n")
        );
    }
}

#[test]
fn a_grants_document_is_refused_unless_it_is_tied_to_the_stored_policy() {
    let policy = policy_head(&policy_text());
    let other_comment = ADMIN_1.replace("testvectors-ed25519", "renamed");
    let base = Doc::base;
    let field = |which| Refusal::BundleTie(TiedPolicy::Stored, BundleTieFault::Field(which));
    let cases = [
        (
            "tenant",
            base().with("tenant", quoted("1c2d3e4f-5a6b-4c7d-8e9f-0a1b2c3d4e5f")),
            Refusal::BundleTie(TiedPolicy::Stored, BundleTieFault::Tenant),
        ),
        (
            "a server that the policy lacks",
            base().server("s9"),
            Refusal::BundleTie(TiedPolicy::Stored, BundleTieFault::Server),
        ),
        (
            "an admin key of another comment",
            base().with(
                "admin_keys",
                strings(&[other_comment.as_str(), ADMIN_2, ADMIN_3]),
            ),
            field(TiedField::AdminKeys),
        ),
        (
            "admin_keys",
            base().with("admin_keys", strings(&[ADMIN_1, ADMIN_2])),
            field(TiedField::AdminKeys),
        ),
        (
            "admin_threshold",
            base().with("admin_threshold", "1"),
            field(TiedField::AdminThreshold),
        ),
        (
            "read_keys",
            base().without("read_keys"),
            field(TiedField::ReadKeys),
        ),
        (
            "routine_ca",
            base().with("routine_ca", quoted(&generated_key(12))),
            field(TiedField::RoutineCa),
        ),
        (
            "routine_ca_operator",
            base().without("routine_ca_operator"),
            field(TiedField::RoutineCaOperator),
        ),
        (
            "narrowing_key",
            base().without("narrowing_key"),
            field(TiedField::NarrowingKey),
        ),
        (
            "sync_keys",
            base().with("sync_keys", strings(&[generated_key(14).as_str()])),
            field(TiedField::SyncKeys),
        ),
        (
            "routine_sync_hours",
            base().with("routine_sync_hours", "48"),
            field(TiedField::RoutineSyncHours),
        ),
        (
            "break_glass",
            base().without("break_glass"),
            field(TiedField::BreakGlass),
        ),
        (
            "expires",
            base().with("expires", (EXPIRES - 1).to_string()),
            field(TiedField::Expires),
        ),
    ];
    let mut rows = Rows::default();
    for (name, doc, want) in cases {
        let got = run(&doc.text(), Some(&policy), &Store::Empty, FRESH);
        rows.is(name, got.err(), Some(want));
    }
    rows.is(
        "no stored policy, whatever the store holds",
        run(&Doc::base().text(), None, &Store::Empty, FRESH).err(),
        Some(Refusal::BundleNoPolicy),
    );
    let reordered = Doc::base().with("admin_keys", strings(&[ADMIN_3, ADMIN_1, ADMIN_2]));
    rows.holds(
        "a list is compared as a set",
        run(&reordered.text(), Some(&policy), &Store::Empty, FRESH).is_ok(),
    );
    rows.end();
}

/// Runs each document of `cases` under its policy, with no stored document, and checks that it is refused as `want`
/// says, or accepted when `want` is `None`.
fn tied_rows(cases: Vec<(&str, &String, Doc, Option<Refusal>)>) {
    let mut rows = Rows::default();
    for (name, policy, doc, want) in cases {
        let got = run(
            &doc.text(),
            Some(&policy_head(policy)),
            &Store::Empty,
            FRESH,
        );
        rows.is(name, got.err(), want);
    }
    rows.end();
}

#[test]
fn a_grants_document_is_refused_unless_its_root_and_break_glass_accounts_are_its_servers() {
    let policy = policy_text();
    let no_break_glass = edited(
        &policy,
        &format!(r#""break_glass":[{}],"#, quoted(BREAK_GLASS)),
        "",
    );
    let s2 = || {
        Doc::base()
            .server("s2")
            .with("root_account", quoted("admin"))
            .with("break_glass_account", quoted("aaraj"))
    };
    let field = |which| {
        Some(Refusal::BundleTie(
            TiedPolicy::Stored,
            BundleTieFault::Field(which),
        ))
    };
    tied_rows(vec![
        (
            "a server with its root account and its owner account",
            &policy,
            s2(),
            None,
        ),
        (
            "another root account",
            &policy,
            s2().with("root_account", quoted("other")),
            field(TiedField::RootAccount),
        ),
        (
            "a root account on a server that has none",
            &policy,
            Doc::base()
                .with("root_account", quoted("admin"))
                .with("break_glass_account", quoted("aaraj")),
            field(TiedField::RootAccount),
        ),
        (
            "another owner account",
            &policy,
            s2().with("break_glass_account", quoted("someone")),
            field(TiedField::BreakGlassAccount),
        ),
        (
            "no break-glass keys and no owner account",
            &no_break_glass,
            s2().without("break_glass").without("break_glass_account"),
            None,
        ),
        (
            "an owner account where the policy has no break-glass keys",
            &no_break_glass,
            s2().without("break_glass"),
            field(TiedField::BreakGlassAccount),
        ),
    ]);
}

// The key lines of the corpus policy's delegation `ops`, and the key of its agent `agent-n`.
const OPS_KEY_1: &str = "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBIv2Fw8GulN7aoC4EC3wIkL+ijzbltzxZeMf4aqi795Clqe5f2hRYDpd8yCRtBihAjO8PXI2u8gvEdbdFLVul0qd1k67qp0HZNwKZxKbFu6L58AANXMhuYDrLKc9bDV8rA== testvectors-ecdsa-p384";
const OPS_KEY_2: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBex1NHjp9ltjsEeBPRJxGiThpZ87WnwuhZvcI4OFFPM k13";
const AGENT_N_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINZpJ8n4XlnaUzhkvE3f+XmXFdrEXer9y/mxAMSiMhCo k11";
/// The policy's global role `deploy`, and its role `logs` as it has it globally and as its server `s1` has it.
const DEPLOY_ROLE: &str = r#""deploy":{"account":"deploy","sudo":["/usr/bin/systemctl restart caddy"],"sudo_as":{"postgres":["/usr/bin/psql"]}}"#;
const LOGS_GLOBAL: &str = r#"{"account":"logs","groups":["systemd-journal"]}"#;
const LOGS_OF_S1: &str = r#"{"account":"logs","groups":["adm"]}"#;
/// The account `logs` as the compile writes it for a routine grant, which is what reaches the role `logs`.
const LOGS_ACCOUNT: &str = r#"{"routine_principals":["logs@s1"]}"#;
/// The 1 bounded line that the compile writes for the delegation `ops` on `s1`.
const OPS_LINE: &str = r#"{"ca":"ops","command":"/usr/local/bin/deploy","principal":"deploy@s1"}"#;

/// The delegations of a document for `server` that the compile writes from the corpus policy's delegation `ops`.
fn ops(server: &str) -> String {
    ops_keyed(server, &[OPS_KEY_1, OPS_KEY_2])
}

fn ops_keyed(server: &str, keys: &[&str]) -> String {
    format!(
        r#"{{"ops":{{"expires":1900000000,"keys":{},"quorum":2,"scope":{{"accounts":["deploy"],"hosts":["{server}"],"kinds":["cert"]}}}}}}"#,
        strings(keys)
    )
}

fn roles(logs: &str) -> String {
    format!(r#"{{{DEPLOY_ROLE},"logs":{logs}}}"#)
}

fn agent_m(keys: &[&str]) -> String {
    format!(r#"{{"agent-m":{{"keys":{}}}}}"#, strings(keys))
}

/// The accounts that reach the accounts of the roles `deploy` and `logs`: `deploy` through the bounded `line`, and `logs`
/// through a routine principal.
fn accounts(line: &str) -> String {
    format!(r#"{{"deploy":{{"bounded":[{line}]}},"logs":{LOGS_ACCOUNT}}}"#)
}

#[test]
fn a_grants_document_is_refused_unless_its_delegations_roles_and_agents_are_the_policys() {
    let policy = policy_text();
    let rsa = corpus_key("rsa-2048");
    let on = |hosts: &str| edited(&policy, r#""hosts":["tag:web"]"#, hosts);
    let (on_s1, on_s2, on_any, on_db) = (
        on(r#""hosts":["s1"]"#),
        on(r#""hosts":["s2"]"#),
        on(r#""hosts":["*"]"#),
        on(r#""hosts":["tag:db"]"#),
    );
    let no_commands = edited(&policy, r#""commands":["/usr/local/bin/deploy"],"#, "");
    let two_groups = edited(&policy, r#"["adm"]"#, r#"["adm","staff"]"#);

    let entry = |entry, id: &str, fault| {
        Some(Refusal::BundleTie(
            TiedPolicy::Stored,
            BundleTieFault::Entry {
                entry,
                id: Quoted::new(id),
                fault,
            },
        ))
    };
    let delegation = |field| entry(TiedEntry::Delegation, "ops", EntryFault::Differs(field));
    let role = |id, field| entry(TiedEntry::Role, id, EntryFault::Differs(field));
    let agent = |field| entry(TiedEntry::Agent, "agent-m", EntryFault::Differs(field));
    let line = Some(Refusal::BundleTie(
        TiedPolicy::Stored,
        BundleTieFault::LineCommand {
            delegation: Quoted::new("ops"),
        },
    ));

    // Documents of `s1` that hold 1 kind of entry, and the document that holds all of them and so is the compile.
    let delegations = |json: String| Doc::base().with("delegations", json);
    let deploy_account = r#""deploy":{"routine_principals":["deploy@s1"]}"#;
    let with_roles = |json: String| {
        Doc::base().with("roles", json).with(
            "accounts",
            format!("{{{deploy_account},\"logs\":{LOGS_ACCOUNT}}}"),
        )
    };
    let with_agents = |json: String| Doc::base().with("agents", json);
    let with_line = |line: &str| delegations(ops("s1")).with("accounts", accounts(line));
    let ops_edited = |from: &str, to: &str| delegations(edited(&ops("s1"), from, to));
    let roles_edited = |from: &str, to: &str| with_roles(edited(&roles(LOGS_OF_S1), from, to));
    let compile = delegations(ops("s1"))
        .with("roles", roles(LOGS_OF_S1))
        .with("agents", agent_m(&[&rsa]))
        .with("accounts", accounts(OPS_LINE));
    // The document of `s2`, which has no role of its own and is covered by the delegation through its tag. The delegation
    // reaches the account of `deploy`, and a routine principal reaches the account of `logs`.
    let compile_s2 = Doc::base()
        .server("s2")
        .with("root_account", quoted("admin"))
        .with("break_glass_account", quoted("aaraj"))
        .with("delegations", ops("s2"))
        .with("roles", roles(LOGS_GLOBAL))
        .with("accounts", r#"{"logs":{"routine_principals":["logs@s2"]}}"#);
    let routine_line = r#"{"ca":"routine","command":"/usr/bin/id","principal":"deploy@s1"}"#;
    let other_line = OPS_LINE.replace("/usr/local/bin/deploy", "/usr/bin/id");

    let cases = vec![
        (
            "the compile, which holds fewer agents than the policy",
            &policy,
            compile,
            None,
        ),
        (
            "the compile of the server that has no role of its own",
            &policy,
            compile_s2,
            None,
        ),
        (
            "a delegation with its keys in another order",
            &policy,
            delegations(ops_keyed("s1", &[OPS_KEY_2, OPS_KEY_1])),
            None,
        ),
        (
            "a delegation whose scope names the server",
            &on_s1,
            delegations(ops("s1")),
            None,
        ),
        (
            "a delegation whose scope is every server",
            &on_any,
            delegations(ops("s1")),
            None,
        ),
        (
            "a role whose groups are in another order",
            &two_groups,
            with_roles(edited(
                &roles(LOGS_OF_S1),
                r#"["adm"]"#,
                r#"["staff","adm"]"#,
            )),
            None,
        ),
        (
            "a routine line, which no delegation's commands bound",
            &policy,
            Doc::base().with("accounts", accounts(routine_line)),
            None,
        ),
        (
            "a line of a delegation that the policy gives no commands",
            &no_commands,
            with_line(&other_line),
            None,
        ),
        (
            "a delegation that the policy lacks",
            &policy,
            delegations(edited(&ops("s1"), r#""ops""#, r#""ci""#)),
            entry(TiedEntry::Delegation, "ci", EntryFault::Unknown),
        ),
        (
            "a delegation whose scope names another server",
            &on_s2,
            delegations(ops("s1")),
            entry(TiedEntry::Delegation, "ops", EntryFault::NotOnServer),
        ),
        (
            "a delegation whose scope names a tag that the server lacks",
            &on_db,
            delegations(ops("s1")),
            entry(TiedEntry::Delegation, "ops", EntryFault::NotOnServer),
        ),
        (
            "a delegation with another key",
            &policy,
            delegations(ops_keyed("s1", &[OPS_KEY_1, &generated_key(31)])),
            delegation("keys"),
        ),
        (
            "a delegation with another kind",
            &policy,
            ops_edited(r#""kinds":["cert"]"#, r#""kinds":["cert","policy"]"#),
            delegation("kinds"),
        ),
        (
            "a delegation with another account",
            &policy,
            ops_edited(
                r#""accounts":["deploy"]"#,
                r#""accounts":["deploy","logs"]"#,
            ),
            delegation("accounts"),
        ),
        (
            "a delegation with another quorum",
            &policy,
            ops_edited(r#""quorum":2"#, r#""quorum":1"#),
            delegation("quorum"),
        ),
        (
            "a delegation with another expiry",
            &policy,
            ops_edited(r#""expires":1900000000"#, r#""expires":1900000001"#),
            delegation("expires"),
        ),
        (
            "a delegation whose hosts are more than the server",
            &policy,
            ops_edited(r#""hosts":["s1"]"#, r#""hosts":["s1","s2"]"#),
            delegation("hosts"),
        ),
        (
            "a delegation whose hosts are another server",
            &policy,
            ops_edited(r#""hosts":["s1"]"#, r#""hosts":["s2"]"#),
            delegation("hosts"),
        ),
        (
            "a role that the policy lacks",
            &policy,
            roles_edited(r#","logs":"#, r#","extra":{"account":"extra"},"logs":"#),
            entry(TiedEntry::Role, "extra", EntryFault::Unknown),
        ),
        (
            "the global role, where the server has its own",
            &policy,
            with_roles(roles(LOGS_GLOBAL)),
            role("logs", "groups"),
        ),
        (
            "a role with another account",
            &policy,
            roles_edited(r#""account":"deploy""#, r#""account":"deploy2""#),
            role("deploy", "account"),
        ),
        (
            "a role with another sudo command",
            &policy,
            roles_edited("restart caddy", "restart nginx"),
            role("deploy", "sudo"),
        ),
        (
            "a role with another command for a run-as user",
            &policy,
            roles_edited("/usr/bin/psql", "/usr/bin/pg_dump"),
            role("deploy", "sudo_as"),
        ),
        (
            "a role without a run-as user",
            &policy,
            roles_edited(r#","sudo_as":{"postgres":["/usr/bin/psql"]}"#, ""),
            role("deploy", "sudo_as"),
        ),
        (
            "a role with another run-as user",
            &policy,
            roles_edited(
                r#""postgres":["/usr/bin/psql"]"#,
                r#""postgres":["/usr/bin/psql"],"www":["/usr/bin/nginx -s reload"]"#,
            ),
            role("deploy", "sudo_as"),
        ),
        (
            "a role with a run-as user that has no commands",
            &policy,
            roles_edited(
                r#""postgres":["/usr/bin/psql"]"#,
                r#""postgres":["/usr/bin/psql"],"www":[]"#,
            ),
            role("deploy", "sudo_as"),
        ),
        (
            "a role whose account no account or delegation of the document names",
            &policy,
            Doc::base()
                .with("roles", roles(LOGS_OF_S1))
                .with("accounts", format!("{{{deploy_account}}}")),
            entry(TiedEntry::Role, "logs", EntryFault::Unreached),
        ),
        (
            "an agent that the policy lacks",
            &policy,
            with_agents(agent_m(&[&rsa]).replace("agent-m", "agent-x")),
            entry(TiedEntry::Agent, "agent-x", EntryFault::Unknown),
        ),
        (
            "an agent with the key of another",
            &policy,
            with_agents(agent_m(&[AGENT_N_KEY])),
            agent("keys"),
        ),
        (
            "an agent with 2 keys",
            &policy,
            with_agents(agent_m(&[&rsa, AGENT_N_KEY])),
            agent("keys"),
        ),
        (
            "a line of a delegation with a command that it lacks",
            &policy,
            with_line(&other_line),
            line.clone(),
        ),
        (
            "a line of a delegation with no command",
            &policy,
            with_line(&OPS_LINE.replace(r#""command":"/usr/local/bin/deploy","#, "")),
            line,
        ),
    ];
    tied_rows(cases);
}

#[test]
fn a_grants_document_for_a_server_that_the_policy_lacks_is_refused_in_a_plain_sign_by_the_stored_policy()
 {
    let policy = policy_head(&policy_text());
    let refusal = run(
        &Doc::base().server("s9").text(),
        Some(&policy),
        &Store::Empty,
        FRESH,
    )
    .expect_err("a server that the policy lacks");
    assert!(
        refusal
            .to_string()
            .contains("for a server that the stored policy does not have"),
        "{refusal}"
    );
}

#[test]
fn the_refusal_of_an_entry_names_it_by_its_id() {
    let doc = Doc::base().with("delegations", ops("s1").replace("ops", "ci"));
    let policy = policy_head(&policy_text());
    let refusal = run(&doc.text(), Some(&policy), &Store::Empty, FRESH)
        .expect_err("a delegation that the policy lacks");
    assert!(
        refusal.to_string().contains(r#"delegation "ci""#),
        "{refusal}"
    );
}

#[test]
fn a_grants_document_that_the_reader_refuses_or_that_has_expired_is_refused() {
    let policy = policy_head(&policy_text());
    let base = Doc::base().text();
    let version_0 = Doc::base().with("version", "0").text();
    let mut rows = Rows::default();
    let got = run(&version_0, Some(&policy), &Store::Empty, FRESH).err();
    rows.holds(
        "a document that the reader refuses is a grants refusal",
        matches!(&got, Some(Refusal::Grants(fault)) if fault.reason() == Reason::Invalid),
    );
    rows.holds(
        "a document that expires after the clock's second is described",
        run(&base, Some(&policy), &Store::Empty, FRESH).is_ok(),
    );
    rows.is(
        "a document that expires at the clock's second",
        run(&base, Some(&policy), &Store::Empty, EXPIRES).err(),
        Some(Refusal::BundleChain(BundleChainFault::Expired)),
    );
    rows.end();
}

#[test]
fn a_stored_grants_document_that_cannot_be_trusted_or_read_is_a_refusal_and_never_a_description_in_full()
 {
    let base = Doc::base().text();
    let next = Doc::base().after(&base, 2).text();
    let policy = policy_head(&policy_text());
    let at = |store: Store| run(&next, Some(&policy), &store, FRESH).err();
    let held = |text: &str, version: u64| Store::Holds("s1".to_owned(), bundle_head(text, version));
    let stored = |fault| Some(Refusal::StoredBundle(fault));
    let wrong_hash = BundleHead::new(1, &[0xaa; 32], base.as_bytes().to_vec()).expect("32 bytes");
    let other_server = Doc::base().server("s2").text();
    let other_tenant = Doc::base()
        .with("tenant", quoted("1c2d3e4f-5a6b-4c7d-8e9f-0a1b2c3d4e5f"))
        .text();

    let mut rows = Rows::default();
    rows.is(
        "a store that fails",
        at(Store::Fails),
        Some(Refusal::BundleStore),
    );
    rows.is(
        "a document that does not hash to its hash",
        at(Store::Holds("s1".to_owned(), wrong_hash)),
        stored(StoredFault::HashMismatch),
    );
    rows.is(
        "a document that is not at its version",
        at(held(&base, 2)),
        stored(StoredFault::VersionMismatch),
    );
    rows.is(
        "the document of another server",
        at(held(&other_server, 1)),
        stored(StoredFault::Subject),
    );
    rows.is(
        "the document of another tenant",
        at(held(&other_tenant, 1)),
        stored(StoredFault::Subject),
    );
    rows.holds(
        "a document that is no grants document",
        matches!(
            at(held("{}", 1)),
            Some(Refusal::StoredBundle(StoredFault::Grants(_)))
        ),
    );
    let too_long = vec![b' '; Limits::GRANTS.max_bytes + 1];
    let too_long = BundleHead::new(1, &Sha256::digest(&too_long), too_long).expect("32 bytes");
    rows.is(
        "a document longer than a grants document may be, whose hash is right",
        at(Store::Holds("s1".to_owned(), too_long)),
        stored(StoredFault::TooLarge),
    );
    rows.end();
}

#[test]
fn a_document_is_described_against_the_base_that_it_follows_or_replaces_and_in_full_otherwise() {
    let policy = policy_head(&describing_policy());
    let first = Doc::base();
    let first_text = first.text();
    // A document at version 2 that follows `first`, as a delegate's does, and so a base that an owner document at the
    // same version and `previous` replaces when the app took it in as a delegated one.
    let second = Doc::base().after(&first_text, 2);
    let described_as = |delegated: bool, stored: &Doc, version: u64, next: &Doc| {
        let head = bundle_head(&stored.text(), version).with_delegated(delegated);
        let store = Store::Holds("s1".to_owned(), head);
        run(&next.text(), Some(&policy), &store, FRESH)
    };
    // The stored document that the app took in as an owner document, which is how it holds a bundle that it signed.
    let described =
        |stored: &Doc, version: u64, next: &Doc| described_as(false, stored, version, next);
    let applies = |decoded: Result<Decoded, Refusal>| {
        decoded.map_or_else(
            |refusal| refusal.to_string(),
            |decoded| detail(&decoded, "what this applies").concat(),
        )
    };
    let follows = |version: u64| format!("which follows the stored version {version}.");
    let in_full = |version: u64| {
        format!(
            "in full, because the stored version {version} is neither the document that it follows nor one that it replaces, so there is nothing to compare it with."
        )
    };

    let mut rows = Rows::default();
    rows.holds(
        "the next version that names the stored hash",
        applies(described(&first, 1, &second)).ends_with(&follows(1)),
    );
    rows.holds(
        "a version 1,000 ahead that names the stored hash",
        applies(described(&first, 1, &Doc::base().after(&first_text, 1001))).ends_with(&follows(1)),
    );
    rows.holds(
        "the version and the previous of a stored delegated document",
        applies(described_as(true, &second, 2, &second))
            .ends_with("which replaces the stored delegated version 2, because it has that version and follows the same document."),
    );
    rows.holds(
        "the version and the previous of a stored owner document",
        applies(described(&second, 2, &second)).ends_with(
            "in full, because the stored version 2 is an owner document, which has this version and follows the same document but is not replaced by it, so there is nothing to compare it with.",
        ),
    );
    for (name, stored, version, next) in [
        (
            "the next version that names another hash",
            &first,
            1,
            Doc::base().after("another document", 2),
        ),
        (
            "the next version that names none",
            &first,
            1,
            Doc::base().with("version", "2"),
        ),
        (
            "the stored version, when neither has a previous",
            &first,
            1,
            Doc::base(),
        ),
        (
            "the stored version and another previous",
            &second,
            2,
            Doc::base().after("another document", 2),
        ),
        (
            "the previous of the stored document at another version",
            &second,
            2,
            Doc::base().after(&first_text, 3),
        ),
        (
            "a version that follows a document that is not the stored one",
            &first,
            1,
            Doc::base().after("the version between", 3),
        ),
        (
            "a version below the stored one",
            &Doc::base().with("version", "3"),
            3,
            Doc::base().after("another document", 2),
        ),
    ] {
        rows.holds(
            name,
            applies(described(stored, version, &next)).ends_with(&in_full(version)),
        );
    }

    let unrelated = described(&first, 1, &root_accounts().after("another document", 2))
        .expect("a document with a base that is none of its own");
    rows.is(
        "an unrelated base: the reason",
        unrelated.description().reason(),
        "apply the access rules of server s1 in full, because the stored ones are not what these follow or replace",
    );
    rows.holds(
        "an unrelated base: everything is new",
        change_of(&unrelated).starts_with("Nothing stored on this Mac is what it follows or replaces, so everything in it is new. It brings in 6 keys: ")
            && change_of(&unrelated).contains(" It opens 3 ways in to accounts that reach root: "),
    );
    rows.is(
        "an unrelated base: no stored version is shown",
        detail(&unrelated, "stored version"),
        Vec::<&str>::new(),
    );
    rows.end();
}

/// 1 row of the descriptions: the document that was stored, the document that is signed, the headlines and the pieces of
/// the change sentence that they give, and the rows of the details.
struct Row {
    name: &'static str,
    policy: String,
    stored: Doc,
    next: Doc,
    /// The headlines, in their order.
    heads: Vec<String>,
    change: Vec<String>,
    details: Vec<(&'static str, String)>,
}

fn row(name: &'static str, stored: Doc, next: Doc, heads: &[&str]) -> Row {
    Row {
        name,
        policy: describing_policy(),
        stored,
        next,
        heads: heads.iter().map(|head| (*head).to_owned()).collect(),
        change: Vec::new(),
        details: Vec::new(),
    }
}

impl Row {
    /// The row's document is tied to `policy`, which is the policy of the description tests unless a row says another.
    fn under(mut self, policy: String) -> Self {
        self.policy = policy;
        self
    }

    fn says(mut self, pieces: &[&str]) -> Self {
        self.change
            .extend(pieces.iter().map(|piece| (*piece).to_owned()));
        self
    }

    fn lists(mut self, label: &'static str, value: &str) -> Self {
        self.details.push((label, value.to_owned()));
        self
    }
}

/// The accounts, roles and bounded lines that give 3 ways into accounts that reach root: `root`, which always does, and
/// `ops`, whose role has a sudo command.
fn root_accounts() -> Doc {
    Doc::base()
        .with(
            "accounts",
            r#"{"ops":{"bounded":[{"ca":"routine","principal":"ops@s1"}],"routine_principals":["ops@s1"]},"root":{"bounded":[{"ca":"routine","command":"/usr/local/bin/deploy","from":"192.0.2.0/24","principal":"root@s1"}]}}"#,
        )
        .with("roles", format!("{{{OPS_ROLE}}}"))
}

#[test]
fn each_kind_of_change_is_named_against_the_stored_grants_document() {
    let base = Doc::base();
    // The role `ops` must be reached by an account of the document, which gives it the way into root that its sudo
    // command opens.
    let reached_ops = base
        .clone()
        .with("accounts", r#"{"ops":{"routine_principals":["ops@s1"]}}"#);
    // The account `logs` reaches the role `logs`, which has groups and no sudo command, so it opens no way into root.
    let logs_account = base
        .clone()
        .with("accounts", format!(r#"{{"logs":{LOGS_ACCOUNT}}}"#));
    let fp = |line: &str| fingerprint(line);
    let ci = format!("{{{}}}", ci());
    // The key that the corpus policy gives its agent `agent-m`.
    let agent_m = corpus_key("rsa-2048");
    let cert = host_cert_line();
    let cert_key = host_cert_fingerprint();
    let rows = vec![
        row(
            "admin keys",
            base.clone().with("admin_keys", strings(&[ADMIN_1, ADMIN_2])),
            base.clone(),
            &["Bring the access rules of server s1 up to your policy, which changes the admin keys"],
        )
        .says(&[
            "Compared with the stored version 1, this changes the admin keys (1 added).",
            &format!(" It adds admin key {}.", fp(ADMIN_3)),
        ]),
        row(
            "a recovery key that is replaced by another admin key",
            base.clone().with("recovery_keys", strings(&[ADMIN_2])),
            base.clone().with("recovery_keys", strings(&[ADMIN_3])),
            &["Bring the access rules of server s1 up to your policy, which changes the recovery keys"],
        )
        // The tie holds the document's recovery keys to the policy's, which designates `backup-1`, ADMIN_3.
        .under(edited(
            &describing_policy(),
            r#""kind":"sk","label":"backup-1""#,
            r#""kind":"recovery","label":"backup-1""#,
        ))
        // Only designations move, so no admin key is counted, and each recovery key is named with what it needs.
        .says(&[
            "Compared with the stored version 1, this changes the recovery keys (1 added, 1 removed).",
            &format!(
                " This change of the recovery keys needs a recovery key's signature: it adds recovery key {} and removes recovery key {}.",
                fp(ADMIN_3),
                fp(ADMIN_2)
            ),
        ])
        .lists("recovery key", &format!("added {}", fp(ADMIN_3)))
        .lists("recovery key", &format!("removed {}", fp(ADMIN_2))),
        // A key that comes in or goes out as an admin key and a recovery key is counted once, under the recovery keys.
        row(
            "an admin key that comes in as a recovery key",
            base.clone().with("admin_keys", strings(&[ADMIN_1, ADMIN_2])),
            base.clone().with("recovery_keys", strings(&[ADMIN_3])),
            &["Bring the access rules of server s1 up to your policy, which changes the recovery keys"],
        )
        .under(edited(
            &describing_policy(),
            r#""kind":"sk","label":"backup-1""#,
            r#""kind":"recovery","label":"backup-1""#,
        ))
        .says(&[&format!(
            "Compared with the stored version 1, this changes the recovery keys (1 added). This change of the recovery keys needs a recovery key's signature: it adds recovery key {}.",
            fp(ADMIN_3)
        )]),
        row(
            "a recovery key that goes out with its admin key",
            base.clone().with("recovery_keys", strings(&[ADMIN_3])),
            base.clone().with("admin_keys", strings(&[ADMIN_1, ADMIN_2])),
            &["Bring the access rules of server s1 up to your policy, which changes the recovery keys"],
        )
        .under(edited(
            &describing_policy(),
            &format!(r#",{{"key":{},"kind":"sk","label":"backup-1"}}"#, quoted(ADMIN_3)),
            "",
        ))
        .says(&[&format!(
            "Compared with the stored version 1, this changes the recovery keys (1 removed). This change of the recovery keys needs a recovery key's signature: it removes recovery key {}.",
            fp(ADMIN_3)
        )]),
        row(
            "the admin threshold",
            base.clone().with("admin_threshold", "1"),
            base.clone(),
            &["Bring the access rules of server s1 up to your policy, which changes the admin threshold"],
        )
        .says(&["this changes the admin threshold (1 changed)."])
        .lists("admin threshold", "changed 1 to 2"),
        // A threshold that moves is against the recovery keys of a base that has one, though no recovery key moves.
        row(
            "the admin threshold beside a recovery key",
            base.clone()
                .with("admin_threshold", "1")
                .with("recovery_keys", strings(&[ADMIN_3])),
            base.clone().with("recovery_keys", strings(&[ADMIN_3])),
            &["Bring the access rules of server s1 up to your policy, which changes the admin threshold"],
        )
        .under(edited(
            &describing_policy(),
            r#""kind":"sk","label":"backup-1""#,
            r#""kind":"recovery","label":"backup-1""#,
        ))
        .says(&[
            "this changes the admin threshold (1 changed). This change of the admin threshold needs a recovery key's signature.",
        ]),
        row(
            "the routine CA key",
            base.clone().with("routine_ca", quoted(&generated_key(12))),
            base.clone(),
            &["Bring the access rules of server s1 up to your policy, which changes the routine CA"],
        )
        .says(&[
            "this changes the routine CA (1 changed).",
            &format!(" It adds routine CA key {}.", fp(ROUTINE_CA)),
        ]),
        row(
            "the routine CA's operator",
            base.clone().without("routine_ca_operator"),
            base.clone(),
            &["Bring the access rules of server s1 up to your policy, which changes the routine CA"],
        )
        .lists("routine CA operator", "changed from the vendor to the customer"),
        row(
            "read keys",
            base.clone().without("read_keys"),
            base.clone(),
            &["Bring the access rules of server s1 up to your policy, which changes the read keys"],
        )
        .says(&[
            "this changes the read keys (1 added).",
            &format!(" It adds read key {}.", fp(READ_KEY)),
        ]),
        row(
            "break-glass keys",
            base.clone().without("break_glass"),
            base.clone(),
            &["Bring the access rules of server s1 up to your policy, which changes the break-glass keys"],
        )
        .says(&[&format!(" It adds break-glass key {}.", fp(BREAK_GLASS))]),
        row(
            "the coordinator's keys",
            base.clone().with("routine_sync_hours", "12"),
            base.clone(),
            &["Bring the access rules of server s1 up to your policy, which changes the coordinator's keys"],
        )
        .lists("sync hours", "changed 12 to 24"),
        row(
            "the expiry",
            base.clone().with("expires", "1999999000"),
            base.clone(),
            &["Bring the access rules of server s1 up to your policy, which changes the expiry"],
        )
        .lists("expiry", "changed 2033-05-18 03:16:40 UTC to 2033-05-18 03:33:20 UTC"),
        row(
            "confirm_by, shown as a time, beside an expiry change so that the description has a change",
            base.clone().with("expires", "1999999000"),
            base.clone().with("confirm_by", "1999999000"),
            &["Bring the access rules of server s1 up to your policy, which changes the expiry"],
        )
        .lists("confirm by", "2033-05-18 03:16:40 UTC"),
        row(
            "a way into root",
            base.clone(),
            base.clone()
                .with("accounts", r#"{"root":{"admin_principals":["root@s1"]}}"#),
            &["Let root@s1 with an admin key's certificate log in to root on s1, which no grant of your policy gives"],
        )
        .says(&[
            "this changes root access (1 added) and the accounts (1 added).",
            " It flags account root on server s1, through an admin certificate for the principal root@s1 as reaching root.",
        ])
        .lists("root access", "added account root on server s1, through an admin certificate for the principal root@s1"),
        row(
            "ways into root that a role and a bounded line give",
            base.clone(),
            root_accounts(),
            &["Bring the access rules of server s1 up to your policy, which changes the roles", "Let ops@s1 with the routine CA's certificate and ops@s1 with the routine CA's certificate (from any address, with any command) log in to ops on s1, which no grant of your policy gives", "Let root@s1 with the routine CA's certificate (from 192.0.2.0/24, with a forced command) log in to root on s1, which no grant of your policy gives"],
        )
        .says(&[
            "root access (3 added)",
            "account ops on server s1, through a routine certificate for the principal ops@s1",
            "account ops on server s1, through a bounded line of the routine CA for the principal ops@s1, with no forced command, from any address",
            r#"account root on server s1, through a bounded line of the routine CA for the principal root@s1, forcing the command "/usr/local/bin/deploy", from 192.0.2.0/24 as reaching root."#,
        ]),
        row(
            "the root account",
            base.clone(),
            base.clone().with("root_account", quoted("adm")).with("break_glass_account", quoted("owner")),
            &["Bring the access rules of server s1 up to your policy, which changes the root and break-glass accounts"],
        )
        .lists("root account", "added adm")
        .lists("break-glass account", "added owner")
        .under(owned_by_adm(&describing_policy())),
        row(
            "an approver",
            base.clone(),
            base.clone().with("delegations", ci.clone()),
            &["Bring the access rules of server s1 up to your policy, which changes the approvers"],
        )
        .says(&[
            "this changes the approvers (1 added).",
            &format!(" It adds approver key {}.", fp(&generated_key(15))),
        ])
        .lists("approver", "hosts host s1"),
        row(
            "keys and approvers that go out",
            base.clone()
                .with("delegations", ci)
                .with("read_keys", strings(&[READ_KEY, &generated_key(18)])),
            base.clone(),
            &["Bring the access rules of server s1 up to your policy, which changes the approvers and the read keys"],
        )
        .says(&[
            "this changes the approvers (1 removed) and the read keys (1 removed).",
            &format!(
                " It removes approver key {} and read key {}.",
                fp(&generated_key(15)),
                fp(&generated_key(18))
            ),
        ]),
        row(
            "a host certificate",
            base.clone(),
            base.clone().with("host_cert", quoted(&cert)),
            &[&format!("Vouch for the host key of server s1 ({cert_key})")],
        )
        .says(&[&format!(" It adds host certificate key {cert_key}.")])
        .lists("host certificate", &format!("certifies the key {cert_key} ")),
        row(
            "a host certificate that the host keeps",
            base.clone(),
            base.clone().with("host_cert_keep", "true"),
            &["Let server s1 keep serving the host certificate it has"],
        )
        .lists("host certificate", "the host keeps serving the certificate it has")
        .lists("host certificate kept", "added the host keeps serving the certificate it has"),
        row(
            "an agent",
            base.clone(),
            base.clone().with("agents", format!(r#"{{"agent-m":{{"keys":[{}]}}}}"#, quoted(&agent_m))),
            &["Bring the access rules of server s1 up to your policy, which changes the agents"],
        )
        .says(&[
            "this changes the agents (1 added).",
            &format!(" It adds agent key {}.", fp(&agent_m)),
        ]),
        row(
            "a role",
            reached_ops.clone(),
            reached_ops.with("roles", format!("{{{OPS_ROLE}}}")),
            &["Bring the access rules of server s1 up to your policy, which changes the roles"],
        )
        .lists("role", r#"added ops: account ops, groups none, sudo "/usr/bin/id" with no arguments, sudo as none"#),
        row(
            "a role that does not reach root",
            logs_account.clone(),
            logs_account.with("roles", format!(r#"{{"logs":{LOGS_OF_S1}}}"#)),
            &["Bring the access rules of server s1 up to your policy, which changes the roles"],
        )
        .says(&["this changes the roles (1 added)."]),
        // The policy gives logs on s1 only as a bounded line, because agent-m's grant forces a command and agent-m has a
        // `from`, so a routine principal for it is the document's own.
        row(
            "an account with a login that the policy gives another way",
            base.clone(),
            base.clone().with("accounts", r#"{"logs":{"routine_principals":["logs@s1"]}}"#),
            &["Let logs@s1 with the routine CA's certificate log in to logs on s1, which no grant of your policy gives"],
        )
        .says(&["this changes the accounts (1 added)."]),
        row(
            "an account with a login that the policy gives",
            base.clone(),
            base.clone().with("accounts", r#"{"deploy":{"admin_principals":["deploy@s1"]}}"#),
            &["Let deploy@s1 with an admin key's certificate log in to deploy on s1, which your policy gives and the stored access rules lacked"],
        )
        .says(&["this changes the accounts (1 added)."]),
        row(
            "nothing",
            base.clone(),
            base.clone(),
            &["This changes nothing that anyone can do"],
        )
        .says(&["Nothing differs from the stored version 1."]),
    ];
    let mut wrong = Rows::default();
    for Row {
        name,
        policy,
        stored,
        next,
        heads,
        change,
        details,
    } in rows
    {
        let decoded = match against_under(&policy, &stored, &next) {
            Ok(decoded) => decoded,
            Err(refusal) => {
                wrong.holds(&format!("{name}: refused as {refusal}"), false);
                continue;
            }
        };
        wrong.is(
            &format!("{name}: the headlines"),
            decoded.description().headlines(),
            heads.iter().map(String::as_str).collect(),
        );
        for piece in &change {
            wrong.holds(
                &format!("{name}: {piece:?} is in {:?}", change_of(&decoded)),
                change_of(&decoded).contains(piece.as_str()),
            );
        }
        for (label, value) in &details {
            let shown = detail(&decoded, label);
            wrong.holds(
                &format!("{name}: {label} is {shown:?}, and has {value:?}"),
                shown.iter().any(|shown| shown.contains(value.as_str())),
            );
        }
    }
    wrong.end();
}

#[test]
fn the_change_sentence_lists_the_kinds_of_change_strongest_first() {
    let base = Doc::base();
    let stored = base
        .clone()
        .with("admin_keys", strings(&[ADMIN_1, ADMIN_2]))
        .with("routine_ca", quoted(&generated_key(12)));
    let next = root_accounts()
        .with("delegations", format!("{{{}}}", ci()))
        .with("host_cert", quoted(&host_cert_line()));
    let decoded = against(&stored, &next).expect("described");

    let mut rows = Rows::default();
    rows.holds(
        "the clauses are in the order of the kinds",
        change_of(&decoded).starts_with("Compared with the stored version 1, this changes the admin keys (1 added), root access (3 added), the approvers (1 added), the routine CA (1 changed), the host certificate (1 added), the roles (1 added) and the accounts (2 added)."),
    );
    rows.holds(
        "the keys that come in are named in the order of the kinds, and not in the order that they were compared in",
        change_of(&decoded).contains(&format!(
            " It adds admin key {}, approver key {}, routine CA key {} and host certificate key {}.",
            fingerprint(ADMIN_3),
            fingerprint(&generated_key(15)),
            fingerprint(ROUTINE_CA),
            host_cert_fingerprint(),
        )),
    );
    rows.end();
}

#[test]
fn a_bounded_line_field_whose_absence_means_unrestricted_is_shown_as_what_it_allows_and_never_as_none()
 {
    // The row, a bounded line that leaves out 1 of `command` and `from`, and the words of its absence (bundle.md, "The
    // bounded line object").
    let cases = [
        (
            "a line's command",
            r#"{"ca":"routine","from":"192.0.2.0/24","principal":"ops@s1"}"#,
            "principal ops@s1, no forced command, from 192.0.2.0/24",
        ),
        (
            "a line's from",
            r#"{"ca":"routine","command":"/usr/local/bin/deploy","principal":"ops@s1"}"#,
            r#"command "/usr/local/bin/deploy", from any address"#,
        ),
    ];
    let mut rows = Rows::default();
    for (name, line, absent) in cases {
        let next = Doc::base().with("accounts", format!(r#"{{"ops":{{"bounded":[{line}]}}}}"#));
        let decoded = against(&Doc::base(), &next).expect("described");
        let shown = detail(&decoded, "account");
        rows.holds(
            &format!("{name}: {shown:?}"),
            shown.iter().any(|shown| shown.contains(absent)),
        );
    }
    rows.end();
}

#[test]
fn a_grants_document_with_no_stored_one_is_described_in_full_and_its_head_is_given_back() {
    let policy = policy_head(&describing_policy());
    let text = root_accounts().text();
    let keys = [ADMIN_1, ADMIN_2, ADMIN_3, READ_KEY, BREAK_GLASS, ROUTINE_CA];
    let mut rows = Rows::default();
    for (name, store) in [
        ("no store", Store::Absent),
        ("an empty store", Store::Empty),
    ] {
        let decoded = run(&text, Some(&policy), &store, FRESH).expect(name);
        let description = decoded.description();
        rows.is(
            &format!("{name}: the headlines"),
            description.headlines(),
            vec![
                "Apply the access rules of server s1 in full, because none for it are stored here",
                "Let ops@s1 with the routine CA's certificate and ops@s1 with the routine CA's certificate (from any address, with any command) log in to ops on s1, which no grant of your policy gives",
                "Let root@s1 with the routine CA's certificate (from 192.0.2.0/24, with a forced command) log in to root on s1, which no grant of your policy gives",
            ],
        );
        rows.is(
            &format!("{name}: what it applies"),
            detail(&decoded, "what this applies"),
            vec!["This applies version 1 of the access rules for server s1, in full, because no access rules for this server are stored here to compare them with."],
        );
        let change = change_of(&decoded);
        rows.holds(
            &format!("{name}: it says everything is new and counts the keys"),
            change.starts_with("Nothing is stored on this Mac to compare it with, so everything in it is new. It brings in 6 keys: "),
        );
        for key in keys {
            rows.holds(
                &format!("{name}: it names {key}"),
                change.contains(&fingerprint(key)),
            );
        }
        rows.holds(
            &format!("{name}: it counts and names the ways into root"),
            change.contains(
                " It opens 3 ways in to accounts that reach root: account ops on server s1, ",
            ),
        );
        let head = decoded.bundle_heads().first().map(|(server, head)| {
            (
                server.as_str(),
                head.version(),
                head.hash().to_vec(),
                head.document().to_vec(),
            )
        });
        rows.is(
            &format!("{name}: the head that it gives back"),
            head,
            Some((
                "s1",
                1,
                Sha256::digest(text.as_bytes()).to_vec(),
                text.clone().into_bytes(),
            )),
        );
    }
    rows.end();
}
