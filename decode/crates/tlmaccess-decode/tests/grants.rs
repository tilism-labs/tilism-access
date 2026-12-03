//! `Grants::parse`, through its public entry point: the cases of the bundle family of the shared corpus whose namespace
//! is `tlmaccess-grants`, and documents built from a full one for each rule and guard that the corpus has no case for.
//! Every field of the tables of bundle.md has a row that accepts it and a row that refuses it.
//!
//! The builders are written apart from the code under test on purpose: a change that makes both wrong in the same way
//! is not a thing a shared helper could catch.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use common::{
    CASES, base64, corpus, corpus_key, fido_twin, generated_key, manifest, quoted, strings,
    with_keys,
};
use tlmaccess_decode::canonical::{Field, Limits, Object, Schema, read};
use tlmaccess_decode::grants::{FIELDS, Fault, Grants, NAMESPACE, Reason};
use tlmaccess_decode::{KeyLine, KeyType};

const A_HASH: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";

fn corpus_message(id: &str) -> Vec<u8> {
    let path = corpus().join("bundle/msg").join(format!("{id}.json"));
    fs::read(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

// The corpus.

const READ_BY_REVOCATION: &str =
    "a revocation record that the helper signs, which tests/revocation.rs runs";
const NEVER_SIGNED: &str = "a namespace that this helper never signs";

/// Every case of the bundle family that is not in the namespace `tlmaccess-grants`, by case ID, and why this reader
/// does not run it. The test below fails for a case that is neither run nor listed, and for a listed case that is not
/// in the manifest or is a grants case.
const NOT_RUN: [(&str, &str); 28] = [
    ("grants-delegated-accept-base", NEVER_SIGNED),
    ("grants-delegated-refuse-confirm-by", NEVER_SIGNED),
    ("grants-refuse-unknown-namespace", NEVER_SIGNED),
    ("revoke-agent-accept", READ_BY_REVOCATION),
    ("revoke-delegated-accept", NEVER_SIGNED),
    ("revoke-narrowing-accept", NEVER_SIGNED),
    ("revoke-narrowing-refuse-retire", NEVER_SIGNED),
    ("revoke-owner-accept-every-entry-shape", READ_BY_REVOCATION),
    ("revoke-owner-accept-tenant-scope", READ_BY_REVOCATION),
    ("revoke-owner-refuse-bad-scope", READ_BY_REVOCATION),
    ("revoke-owner-refuse-clear", READ_BY_REVOCATION),
    (
        "revoke-owner-refuse-entry-that-is-a-key-and-a-ca",
        READ_BY_REVOCATION,
    ),
    (
        "revoke-owner-refuse-key-that-is-not-a-key",
        READ_BY_REVOCATION,
    ),
    ("revoke-owner-refuse-no-entries", READ_BY_REVOCATION),
    ("revoke-owner-refuse-of", READ_BY_REVOCATION),
    (
        "revoke-owner-refuse-role-of-another-namespace",
        READ_BY_REVOCATION,
    ),
    ("sync-accept", NEVER_SIGNED),
    ("sync-refuse-aud-over-cap", NEVER_SIGNED),
    ("sync-refuse-empty-aud", NEVER_SIGNED),
    ("sync-refuse-head-hash-without-prefix", NEVER_SIGNED),
    ("sync-refuse-head-version-0", NEVER_SIGNED),
    ("sync-refuse-host-that-is-no-host-name", NEVER_SIGNED),
    ("sync-refuse-missing-field", NEVER_SIGNED),
    ("sync-refuse-nonce-of-63-digits", NEVER_SIGNED),
    ("sync-refuse-not-canonical", NEVER_SIGNED),
    ("sync-refuse-ns-field", NEVER_SIGNED),
    ("sync-refuse-records-in-upper-case", NEVER_SIGNED),
    ("sync-refuse-wrong-type", NEVER_SIGNED),
];

#[test]
fn every_grants_case_of_the_corpus_gets_its_verdict_and_every_other_case_is_listed() {
    let cases = manifest("bundle", &CASES);
    let (mut accepted, mut refused) = (0, 0);
    let mut skipped = BTreeSet::new();
    for case in cases.list("cases").unwrap() {
        let case = case.as_object().unwrap();
        let (id, namespace, want, reason) = (
            case.string("id").unwrap(),
            case.string("namespace").unwrap(),
            case.string("want").unwrap(),
            case.string("reason").unwrap(),
        );
        let listed = NOT_RUN.iter().any(|(listed, _)| *listed == id);
        if namespace != NAMESPACE {
            assert!(listed, "{id} (in {namespace}) is neither run nor listed");
            skipped.insert(id.to_owned());
            continue;
        }
        assert!(
            !listed,
            "{id} is in {NAMESPACE}, and it is listed as not run"
        );
        let got = Grants::parse(namespace, &corpus_message(id));
        let agrees = match (&got, want) {
            (Ok(_), "accept") => true,
            (Err(fault), "refuse") => fault.reason().name() == reason,
            _ => false,
        };
        assert!(
            agrees,
            "{id}: the corpus wants {want} {reason}, and the reader gave {got:?}"
        );
        if want == "accept" {
            accepted += 1;
        } else {
            refused += 1;
        }
    }
    let listed: BTreeSet<String> = NOT_RUN.iter().map(|(id, _)| (*id).to_owned()).collect();
    assert_eq!(listed.len(), NOT_RUN.len(), "a case is listed twice");
    assert_eq!(skipped, listed, "a listed case is not in the manifest");
    assert!(
        refused >= 17 && accepted >= 5,
        "only {refused} refusals and {accepted} accepts were checked"
    );
}

#[test]
fn a_message_of_another_namespace_is_never_read_as_a_grants_document() {
    let fault = Grants::parse(
        "tlmaccess-grants-delegated",
        &corpus_message("grants-delegated-accept-base"),
    )
    .unwrap_err();
    assert_eq!(fault.reason(), Reason::Namespace);
}

// The documents of the tests below.

/// The fields of a certificate as the wire holds them. `host()` is a valid host certificate for an Ed25519 key.
struct Cert {
    type_name: &'static str,
    key_fields: Vec<u8>,
    kind: u32,
    /// The bytes of the principals field, which hold the principals as strings.
    principals: Vec<u8>,
    window: (u64, u64),
    options: Vec<u8>,
    signature: Vec<u8>,
    trailing: Vec<u8>,
}

const RSA_CERT: &str = "ssh-rsa-cert-v01@openssh.com";

/// The fields of an RSA key with the exponent 65,537 and a modulus of exactly `bits` bits, as a certificate holds them
/// after its type.
fn rsa_fields(bits: usize) -> Vec<u8> {
    let top = 1_u8 << ((bits - 1) % 8);
    let mut modulus = vec![top];
    modulus.resize(bits.div_ceil(8), 1);
    if top & 0x80 != 0 {
        modulus.insert(0, 0);
    }
    [string(&[1, 0, 1]), string(&modulus)].concat()
}

/// A string of the SSH wire form: a 4-byte length and the bytes.
fn string(bytes: &[u8]) -> Vec<u8> {
    let length = u32::try_from(bytes.len()).unwrap();
    [length.to_be_bytes().as_slice(), bytes].concat()
}

/// The name and the data of each pair of a field of critical options, as strings.
fn pairs(items: &[(&[u8], &[u8])]) -> Vec<u8> {
    items
        .iter()
        .flat_map(|(name, data)| [string(name), string(data)].concat())
        .collect()
}

impl Cert {
    fn host() -> Self {
        Self {
            type_name: "ssh-ed25519-cert-v01@openssh.com",
            key_fields: string(&[7; 32]),
            kind: 2,
            principals: string(b"s2"),
            window: (0, u64::MAX),
            options: Vec::new(),
            signature: [string(b"ssh-ed25519"), string(&[9; 64])].concat(),
            trailing: Vec::new(),
        }
    }

    fn wire(&self) -> Vec<u8> {
        let signer = [string(b"ssh-ed25519"), string(&[8; 32])].concat();
        [
            string(self.type_name.as_bytes()),
            string(&[0; 32]),
            self.key_fields.clone(),
            0_u64.to_be_bytes().to_vec(),
            self.kind.to_be_bytes().to_vec(),
            string(b"s2"),
            string(&self.principals),
            self.window.0.to_be_bytes().to_vec(),
            self.window.1.to_be_bytes().to_vec(),
            string(&self.options),
            string(b""),
            string(b""),
            string(&signer),
            string(&self.signature),
            self.trailing.clone(),
        ]
        .concat()
    }

    /// The line of the certificate, written under `type_name`.
    fn line_as(type_name: &str, wire: &[u8]) -> String {
        format!("{type_name} {} host-key", base64(wire))
    }

    fn line(&self) -> String {
        Self::line_as(self.type_name, &self.wire())
    }
}

/// A grants document as the fields it holds, each as the JSON it is written as. The writer sorts the keys, which is the
/// canonical order for names of plain ASCII, and `<kN>` stands for the key line `generated_key(N)`.
#[derive(Clone)]
struct Draft(BTreeMap<&'static str, String>);

const ACCOUNTS: &str = r#"{"deploy":{"bounded":[{"ca":"ci","command":"/usr/local/bin/deploy","from":"192.0.2.0/24","principal":"deploy@s2"}],"delegated":{"bot":["bot-job@s2"]},"routine_principals":["deploy@s2"]},"logs":{"routine_principals":["logs@s2"]},"ops":{"admin_principals":["ops@s2"]},"root":{"admin_principals":["root@s2"]}}"#;
const DELEGATIONS: &str = r#"{"bot":{"expires":4000000000,"keys":["<k9>"],"quorum":1,"scope":{"accounts":["deploy"],"hosts":["s2"],"kinds":["policy"]}},"ci":{"expires":4000000000,"keys":["<k10>","<k12>"],"quorum":2,"scope":{"accounts":["deploy"],"hosts":["s2"],"kinds":["cert"]}}}"#;
const ROLES: &str = r#"{"deploy":{"account":"deploy","sudo_as":{"www":["/usr/bin/nginx -s reload"]}},"logs":{"account":"logs","groups":["systemd-journal"]},"ops":{"account":"ops","sudo":["/usr/bin/systemctl restart caddy"]}}"#;

/// A delegation that nothing else in the document names, with 1 key and a quorum of 1.
fn delegate(scope: &str) -> String {
    format!(r#"{{"expires":4000000000,"keys":["<k13>"],"quorum":1,"scope":{scope}}}"#)
}

/// The JSON array of the key lines `generated_key(n)` for each `n` of `seeds`.
fn key_array(seeds: std::ops::RangeInclusive<u8>) -> String {
    let keys: Vec<String> = seeds.map(generated_key).collect();
    strings(&keys.iter().map(String::as_str).collect::<Vec<_>>())
}

impl Draft {
    /// The smallest document that satisfies every rule: a document with 1 admin key and nothing else.
    fn base() -> Self {
        Self(BTreeMap::from([
            ("admin_keys", r#"["<k1>"]"#.to_owned()),
            ("admin_threshold", "1".to_owned()),
            ("expires", "2000000000".to_owned()),
            ("server", quoted("s2")),
            ("tenant", quoted("0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74")),
            ("version", "1".to_owned()),
        ]))
    }

    /// A document that writes every field but `confirm_by`, `routine_ca_operator` and `host_cert_keep`, whose routine
    /// CA the vendor holds. The accounts and the delegations are laid out so that each rule of the table below has its
    /// own cause: the delegation `bot` signs documents and has the delegated principals, `ci` signs certificates and
    /// has the bounded line, and no role gives `deploy`, `logs` or the 2 accounts that the document names root.
    fn full() -> Self {
        let fields = [
            ("accounts", ACCOUNTS.to_owned()),
            ("admin_keys", r#"["<k1>","<k2>"]"#.to_owned()),
            ("admin_threshold", "2".to_owned()),
            (
                "agents",
                r#"{"agent-m":{"keys":["<k4>","<k5>"]}}"#.to_owned(),
            ),
            ("break_glass", r#"["<k11>"]"#.to_owned()),
            ("break_glass_account", quoted("aaraj")),
            ("delegations", DELEGATIONS.to_owned()),
            ("expires", "2000000000".to_owned()),
            ("host_cert", quoted(&Cert::host().line())),
            ("narrowing_key", r#""<k7>""#.to_owned()),
            ("previous", quoted(A_HASH)),
            ("read_keys", r#"["<k3>"]"#.to_owned()),
            ("recovery_keys", r#"["<k2>"]"#.to_owned()),
            ("roles", ROLES.to_owned()),
            ("root_account", quoted("admin")),
            ("routine_ca", r#""<k6>""#.to_owned()),
            ("routine_sync_hours", "24".to_owned()),
            ("server", quoted("s2")),
            ("sync_keys", r#"["<k8>"]"#.to_owned()),
            ("tenant", quoted("0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74")),
            ("version", "2".to_owned()),
        ];
        Self(fields.into_iter().collect())
    }

    fn with(mut self, field: &'static str, json: impl Into<String>) -> Self {
        self.0.insert(field, json.into());
        self
    }

    /// The document with the field left out.
    fn without(mut self, field: &'static str) -> Self {
        self.0.remove(field);
        self
    }

    /// The document with the first `from` in the JSON of the field written as `to`. It panics when the field has no
    /// `from`, so a row that no longer matches the document fails and is not read as a refusal that it never made.
    fn edit(mut self, field: &'static str, from: &str, to: &str) -> Self {
        let json = self.0.get_mut(field).expect("the document has the field");
        assert!(json.contains(from), "{field} has no {from}: {json}");
        *json = json.replacen(from, to, 1);
        self
    }

    /// The document with the member `key` added at the end of the object of the field, which must sort after the others.
    fn add_to_map(mut self, field: &'static str, key: &str, json: &str) -> Self {
        let map = self.0.get_mut(field).expect("the document has the field");
        let body = map.strip_suffix('}').expect("the field is an object");
        *map = format!("{body},{}:{json}}}", quoted(key));
        self
    }

    /// The document with the routine CA held by the customer, so that no rule on a vendor-run CA decides it.
    fn customer_run(self) -> Self {
        self.with("routine_ca_operator", quoted("customer"))
    }

    /// The document with every routine principal taken out of its accounts.
    fn without_routine_principals(self) -> Self {
        self.edit("accounts", r#","routine_principals":["deploy@s2"]"#, "")
            .edit(
                "accounts",
                r#""logs":{"routine_principals":["logs@s2"]},"#,
                "",
            )
    }

    /// The document with the principals that the delegation `bot` added taken out of its accounts.
    fn without_delegated(self) -> Self {
        self.edit("accounts", r#""delegated":{"bot":["bot-job@s2"]},"#, "")
    }

    fn bytes(&self) -> Vec<u8> {
        let members: Vec<String> = self
            .0
            .iter()
            .map(|(field, json)| format!("\"{field}\":{}", with_keys(json)))
            .collect();
        format!("{{{}}}", members.join(",")).into_bytes()
    }

    fn parse(&self) -> Result<Grants, Fault> {
        Grants::parse(NAMESPACE, &self.bytes())
    }
}

/// The fingerprint of the key line `generated_key(seed)`, which tells which key a field holds.
fn fingerprint(seed: u8) -> String {
    KeyLine::parse(&generated_key(seed)).unwrap().fingerprint()
}

fn fingerprints(keys: &[KeyLine]) -> Vec<String> {
    keys.iter().map(KeyLine::fingerprint).collect()
}

#[test]
fn the_full_document_is_typed_field_by_field() {
    let grants = Draft::full().parse().unwrap();
    let doc = grants.doc();
    assert_eq!(
        (doc.tenant.as_str(), doc.server.as_str(), doc.version),
        ("0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74", "s2", 2)
    );
    assert_eq!(doc.previous.as_deref(), Some(A_HASH));
    assert_eq!((doc.expires, doc.admin_threshold), (2_000_000_000, 2));
    let held = |keys: &[KeyLine]| fingerprints(keys);
    assert_eq!(held(&doc.admin_keys), [fingerprint(1), fingerprint(2)]);
    assert_eq!(held(&doc.recovery_keys), [fingerprint(2)]);
    assert_eq!(held(&doc.read_keys), [fingerprint(3)]);
    assert_eq!(
        held(&doc.agents.get("agent-m").unwrap().keys),
        [fingerprint(4), fingerprint(5)]
    );
    assert_eq!(
        doc.routine_ca.as_ref().map(KeyLine::fingerprint),
        Some(fingerprint(6))
    );
    assert_eq!(
        doc.narrowing_key.as_ref().map(KeyLine::fingerprint),
        Some(fingerprint(7))
    );
    assert_eq!(held(&doc.sync_keys), [fingerprint(8)]);
    assert_eq!(held(&doc.break_glass), [fingerprint(11)]);
    assert_eq!(doc.routine_sync_hours, Some(24));
    assert_eq!(
        (
            doc.root_account.as_deref(),
            doc.break_glass_account.as_deref()
        ),
        (Some("admin"), Some("aaraj"))
    );
    assert!(doc.routine_ca_operator.is_none());
    assert_eq!(
        doc.host_cert.as_ref().map(|cert| cert.key.key_type()),
        Some(KeyType::Ed25519)
    );
    assert!(!doc.host_cert_keep);

    let bot = doc.delegations.get("bot").unwrap();
    assert_eq!(held(&bot.keys), [fingerprint(9)]);
    assert_eq!((bot.quorum, bot.expires), (1, 4_000_000_000));
    let scope = &bot.scope;
    assert_eq!(
        (&scope.hosts[..], &scope.kinds[..], &scope.accounts[..]),
        (
            &["s2".to_owned()][..],
            &["policy".to_owned()][..],
            &["deploy".to_owned()][..]
        )
    );
    let names: Vec<&str> = doc.accounts.members().map(|(name, _)| name).collect();
    assert_eq!(names, ["deploy", "logs", "ops", "root"]);
    let deploy = doc.accounts.get("deploy").unwrap();
    assert_eq!(deploy.routine_principals, ["deploy@s2"]);
    assert_eq!(deploy.delegated.get("bot").unwrap(), &["bot-job@s2"]);
    let line = &deploy.bounded[0];
    assert_eq!(
        (
            line.ca.as_str(),
            line.principal.as_str(),
            line.command.as_deref(),
            line.from.as_deref()
        ),
        (
            "ci",
            "deploy@s2",
            Some("/usr/local/bin/deploy"),
            Some("192.0.2.0/24")
        )
    );
    assert_eq!(
        doc.accounts.get("ops").unwrap().admin_principals,
        ["ops@s2"]
    );
    let ops = doc.roles.get("ops").unwrap();
    assert_eq!(ops.sudo, ["/usr/bin/systemctl restart caddy"]);
    assert_eq!(doc.roles.get("logs").unwrap().groups, ["systemd-journal"]);
    assert_eq!(
        doc.roles.get("deploy").unwrap().sudo_as.get("www").unwrap(),
        &["/usr/bin/nginx -s reload"]
    );
}

// The rows. A row names the field it is about by its path in the schema, with the fields of an object inside a list or
// a map under the path of the list or the map. A row refuses a document by 1 guard, which is why it starts from the
// full document and changes 1 thing, or from the smallest one.

type Refusal = (&'static str, &'static str, Draft, Reason);
type Acceptance = (&'static str, &'static str, Draft);

/// The full document with the host certificate that `change` makes.
fn certified(change: impl Fn(&mut Cert)) -> Draft {
    let mut cert = Cert::host();
    change(&mut cert);
    Draft::full().with("host_cert", quoted(&cert.line()))
}

/// The full document with a host certificate for an RSA key of `bits` bits.
fn rsa_host(bits: usize) -> Draft {
    certified(|c| {
        c.type_name = RSA_CERT;
        c.key_fields = rsa_fields(bits);
    })
}

/// The full document with the host certificate line `line`.
fn with_line(line: &str) -> Draft {
    Draft::full().with("host_cert", quoted(line))
}

/// A document whose routine CA the customer holds and whose only account is `root`, with a bounded line of the routine
/// CA on it that has the JSON `extra` after its `ca`.
fn routine_line_on_root(extra: &str) -> Draft {
    Draft::base()
        .with("routine_ca", r#""<k3>""#)
        .customer_run()
        .with(
            "accounts",
            format!(
                r#"{{"root":{{"bounded":[{{"ca":"routine"{extra},"principal":"root@s2"}}]}}}}"#
            ),
        )
}

#[allow(
    clippy::too_many_lines,
    reason = "1 table of every refusal, so that a plant shows every row it turns red"
)]
fn refusals() -> Vec<Refusal> {
    use Reason::{Invalid, Key, Name};
    let full = Draft::full;
    let p256 = corpus_key("ecdsa-p256");
    let cert = Cert::host();
    let mut cut = cert.wire();
    cut.pop();
    vec![
        // The header.
        ("server", "a server with an upper-case letter", full().with("server", quoted("S2")), Name),
        ("previous", "a previous that is not a hash", full().with("previous", quoted("sha256:ABC")), Invalid),
        ("expires", "an expiry of 0", full().with("expires", "0"), Invalid),
        ("confirm_by", "a confirm_by before 1970", full().with("confirm_by", "-1"), Invalid),
        // The keys.
        ("read_keys", "a read key that is an admin key", full().edit("read_keys", "<k3>", "<k1>"), Key),
        ("agents.keys", "an agent's key that is an admin key", full().edit("agents", "<k4>", "<k1>"), Key),
        ("routine_ca", "the routine CA that is an admin key", full().edit("routine_ca", "<k6>", "<k1>"), Key),
        (
            "narrowing_key",
            "the narrowing key that is an admin key with another comment",
            full().edit("narrowing_key", "<k7>", "<k1> another comment"),
            Key,
        ),
        ("sync_keys", "a sync key that is an admin key", full().edit("sync_keys", "<k8>", "<k1>"), Key),
        ("delegations.keys", "a delegate's key that is an admin key", full().edit("delegations", "<k9>", "<k1>"), Key),
        ("break_glass", "an emergency key that is an admin key", full().edit("break_glass", "<k11>", "<k1>"), Key),
        ("sync_keys", "a sync key that is not Ed25519", full().with("sync_keys", strings(&[p256.as_str()])), Key),
        // The threshold, the sync fields and the operator.
        (
            "admin_threshold",
            "a threshold of 16 for 16 admin keys",
            Draft::base().with("admin_keys", key_array(1..=16)).with("admin_threshold", "16"),
            Invalid,
        ),
        ("admin_threshold", "a threshold of 0", full().with("admin_threshold", "0"), Invalid),
        // The recovery keys. The corpus refuses one that is no admin key at all.
        (
            "recovery_keys",
            "a recovery key that is the FIDO twin of an admin key",
            full().with("recovery_keys", strings(&[fido_twin(&format!("{} k2", generated_key(2))).as_str()])),
            Invalid,
        ),
        ("recovery_keys", "a recovery key listed twice", full().with("recovery_keys", r#"["<k2>","<k2>"]"#), Key),
        ("routine_sync_hours", "a window over 8,784 hours", full().with("routine_sync_hours", "8785"), Invalid),
        ("routine_sync_hours", "a window and no sync key", full().without("sync_keys"), Invalid),
        ("routine_ca_operator", "an operator that is not customer", full().with("routine_ca_operator", quoted("vendor")), Invalid),
        // The host certificate.
        (
            "host_cert",
            "a line that names another certificate type than the certificate",
            with_line(&Cert::line_as("ecdsa-sha2-nistp256-cert-v01@openssh.com", &cert.wire())),
            Key,
        ),
        ("host_cert", "a certified Ed25519 key of 31 bytes", certified(|c| c.key_fields = string(&[7; 31])), Key),
        (
            "host_cert",
            "critical options out of order",
            certified(|c| c.options = pairs(&[(b"b", b""), (b"a", b"")])),
            Key,
        ),
        (
            "host_cert",
            "a critical option whose data has a byte after its value",
            certified(|c| c.options = pairs(&[(b"a", &[string(b"x"), vec![0]].concat())])),
            Key,
        ),
        ("host_cert", "a certified RSA key of 2,047 bits", rsa_host(2047), Key),
        ("host_cert", "a certified RSA key of 16,385 bits", rsa_host(16_385), Key),
        (
            "host_cert",
            "a principals field whose last string is cut short",
            certified(|c| c.principals = [string(b"s2"), vec![0, 0, 0, 5, b'a', b'b']].concat()),
            Key,
        ),
        (
            "host_cert",
            "a critical option whose data holds an empty string",
            certified(|c| c.options = pairs(&[(b"a", &string(b""))])),
            Key,
        ),
        ("host_cert", "a signature with a byte after its blob", certified(|c| c.signature.push(0)), Key),
        ("host_cert", "a byte after the signature", certified(|c| c.trailing = vec![0]), Key),
        ("host_cert", "a certificate cut short", with_line(&Cert::line_as(cert.type_name, &cut)), Key),
        ("host_cert", "an option before the type", with_line(&format!("restrict {}", cert.line())), Key),
        ("host_cert", "a space at the end of the line", with_line(&format!("{} ", cert.line())), Key),
        ("host_cert", "a comma in the comment", with_line(&format!("{},", cert.line())), Key),
        // The root account and the break-glass account.
        ("break_glass_account", "a break-glass account and no root account", full().without("root_account"), Invalid),
        ("root_account", "emergency keys and no break-glass account", full().without("break_glass_account"), Invalid),
        ("break_glass_account", "the root account as the break-glass account", full().with("break_glass_account", quoted("admin")), Invalid),
        ("root_account", "root as the root account", full().with("root_account", quoted("root")), Invalid),
        ("root_account", "a reserved root account", full().with("root_account", quoted("toor")), Name),
        ("break_glass_account", "a reserved break-glass account", full().with("break_glass_account", quoted("sync")), Name),
        (
            "root_account",
            "a root account that has a routine principal",
            full()
                .customer_run()
                .add_to_map("accounts", "svc", r#"{"routine_principals":["svc@s2"]}"#)
                .with("root_account", quoted("svc")),
            Invalid,
        ),
        (
            "break_glass_account",
            "a break-glass account that has a routine bounded line",
            full()
                .customer_run()
                .add_to_map("accounts", "svc", r#"{"bounded":[{"ca":"routine","principal":"svc@s2"}]}"#)
                .with("break_glass_account", quoted("svc")),
            Invalid,
        ),
        // The agents and the accounts.
        ("agents", "a reserved agent name", full().edit("agents", "agent-m", "toor"), Name),
        ("accounts", "a reserved account name", full().add_to_map("accounts", "sync", r#"{"admin_principals":["zz@s2"]}"#), Name),
        ("accounts.admin_principals", "an admin principal with an upper-case host", full().edit("accounts", r#""ops@s2""#, r#""ops@S2""#), Name),
        ("accounts.routine_principals", "a routine principal with a reserved local part", full().edit("accounts", r#""logs@s2""#, r#""sync@s2""#), Name),
        (
            "accounts.routine_principals",
            "a routine principal and no routine CA",
            full().without_delegated().without("routine_ca"),
            Invalid,
        ),
        // The principals that delegates added.
        ("accounts.delegated", "principals under a delegation that the document lacks", full().edit("accounts", r#""delegated":{"bot""#, r#""delegated":{"zz""#), Invalid),
        ("accounts.delegated", "a delegation that does not sign documents", full().edit("delegations", r#""kinds":["policy"]"#, r#""kinds":["cert"]"#), Invalid),
        (
            "accounts.delegated",
            "a delegation whose scope omits the account",
            full().edit("delegations", r#""accounts":["deploy"],"hosts":["s2"],"kinds":["policy"]"#, r#""accounts":["logs"],"hosts":["s2"],"kinds":["policy"]"#),
            Invalid,
        ),
        (
            "accounts.delegated",
            "a delegation whose scope omits the server",
            full().edit("delegations", r#""hosts":["s2"],"kinds":["policy"]"#, r#""hosts":["s3"],"kinds":["policy"]"#),
            Invalid,
        ),
        ("accounts.delegated", "a delegated principal with an upper-case local part", full().edit("accounts", r#""bot-job@s2""#, r#""Bot-job@s2""#), Name),
        (
            "accounts.delegated",
            "a delegated principal and no routine CA",
            full().without_routine_principals().without("routine_ca"),
            Invalid,
        ),
        // The roles.
        ("roles", "a reserved role name", full().edit("roles", r#""ops":{"account":"ops""#, r#""operator":{"account":"ops""#), Name),
        ("roles.account", "a reserved account", full().edit("roles", r#""account":"ops""#, r#""account":"toor""#), Name),
        ("roles.account", "root as the account", full().edit("roles", r#""account":"ops""#, r#""account":"root""#), Invalid),
        ("roles.account", "the root account as the account", full().edit("roles", r#""account":"ops""#, r#""account":"admin""#), Invalid),
        ("roles.account", "the break-glass account as the account", full().edit("roles", r#""account":"ops""#, r#""account":"aaraj""#), Invalid),
        ("roles.groups", "a reserved group", full().edit("roles", r#""systemd-journal""#, r#""shutdown""#), Name),
        ("roles.sudo", "a sudo command that is not an absolute path", full().edit("roles", r#""/usr/bin/systemctl restart caddy""#, r#""systemctl restart caddy""#), Name),
        ("roles.sudo_as", "a sudo_as command with a wildcard", full().edit("roles", r#""/usr/bin/nginx -s reload""#, r#""/usr/bin/nginx *""#), Name),
        ("roles.sudo_as", "a reserved run-as user", full().edit("roles", r#""www":["#, r#""operator":["#), Name),
        // A role that nothing else names, so that the run-as user is the 1 thing that is wrong.
        ("roles.sudo_as", "root as the run-as user", full().add_to_map("roles", "zz", r#"{"account":"zz","sudo_as":{"root":["/usr/bin/id"]}}"#), Invalid),
        ("roles.sudo_as", "the root account as the run-as user", full().add_to_map("roles", "zz", r#"{"account":"zz","sudo_as":{"admin":["/usr/bin/id"]}}"#), Invalid),
        ("roles.sudo_as", "the break-glass account as the run-as user", full().add_to_map("roles", "zz", r#"{"account":"zz","sudo_as":{"aaraj":["/usr/bin/id"]}}"#), Invalid),
        // The delegations.
        ("delegations", "a reserved delegation ID", full().edit("delegations", r#""ci":{"#, r#""halt":{"#), Name),
        (
            "delegations.quorum",
            "a quorum of 16 for 16 keys",
            Draft::base().with(
                "delegations",
                format!(
                    r#"{{"zz":{{"expires":4000000000,"keys":{},"quorum":16,"scope":{{"hosts":["s2"],"kinds":["cert"]}}}}}}"#,
                    key_array(2..=17)
                ),
            ),
            Invalid,
        ),
        ("delegations.quorum", "a quorum of 0", full().edit("delegations", r#""quorum":1"#, r#""quorum":0"#), Invalid),
        ("delegations.expires", "an expiry of 0", full().edit("delegations", r#""expires":4000000000"#, r#""expires":0"#), Invalid),
        ("delegations.scope.hosts", "no host", full().add_to_map("delegations", "zz", &delegate(r#"{"hosts":[],"kinds":["cert"]}"#)), Invalid),
        ("delegations.scope.kinds", "no kind", full().add_to_map("delegations", "zz", &delegate(r#"{"hosts":["s2"],"kinds":[]}"#)), Invalid),
        ("delegations.scope.kinds", "a kind that is neither cert nor policy", full().add_to_map("delegations", "zz", &delegate(r#"{"hosts":["s2"],"kinds":["root"]}"#)), Invalid),
        ("delegations.scope.hosts", "a host that is not a host name", full().add_to_map("delegations", "zz", &delegate(r#"{"hosts":["a_b"],"kinds":["cert"]}"#)), Name),
        ("delegations.scope.accounts", "a reserved account", full().add_to_map("delegations", "zz", &delegate(r#"{"accounts":["toor"],"hosts":["s2"],"kinds":["cert"]}"#)), Name),
        (
            "delegations.scope.accounts",
            "a delegate of documents with an account that has sudo",
            full().add_to_map("delegations", "zz", &delegate(r#"{"accounts":["ops"],"hosts":["s2"],"kinds":["policy"]}"#)),
            Invalid,
        ),
        (
            "delegations.scope.accounts",
            "a delegate of documents with an account that runs commands as 1 that has sudo",
            full().customer_run().edit("roles", r#""www":["#, r#""ops":["#),
            Invalid,
        ),
        (
            "delegations.scope.accounts",
            "a delegate of documents with an account that reaches sudo in 2 steps",
            full()
                .customer_run()
                .edit("roles", r#""www":["#, r#""logs":["#)
                .edit("roles", r#""groups":["systemd-journal"]"#, r#""groups":["systemd-journal"],"sudo_as":{"ops":["/usr/bin/id"]}"#),
            Invalid,
        ),
        (
            "delegations.scope.accounts",
            "a delegate of documents with root",
            full().add_to_map("delegations", "zz", &delegate(r#"{"accounts":["root"],"hosts":["s2"],"kinds":["policy"]}"#)),
            Invalid,
        ),
        (
            "delegations.scope.accounts",
            "a delegate of documents with the root account",
            full().add_to_map("delegations", "zz", &delegate(r#"{"accounts":["admin"],"hosts":["s2"],"kinds":["policy"]}"#)),
            Invalid,
        ),
        (
            "delegations.scope.accounts",
            "a delegate of documents with the break-glass account",
            full().add_to_map("delegations", "zz", &delegate(r#"{"accounts":["aaraj"],"hosts":["s2"],"kinds":["policy"]}"#)),
            Invalid,
        ),
        // The bounded lines.
        ("accounts.bounded.principal", "a principal with an upper-case host", full().edit("accounts", r#""principal":"deploy@s2""#, r#""principal":"deploy@S2""#), Name),
        ("accounts.bounded.command", "a command with a double quote", full().edit("accounts", r"/usr/local/bin/deploy", r#"/usr/local/bin/de\"ploy"#), Name),
        ("accounts.bounded.from", "a from with a character that no address has", full().edit("accounts", r#""from":"192.0.2.0/24""#, r#""from":"192.0.2.0/24 ""#), Name),
        (
            "accounts.bounded.ca",
            "a line of the routine CA and no routine CA",
            Draft::base().with("accounts", r#"{"logs":{"bounded":[{"ca":"routine","principal":"logs@s2"}]}}"#),
            Invalid,
        ),
        ("accounts.bounded.command", "a line of the routine CA on root with no command", routine_line_on_root(""), Invalid),
        ("accounts.bounded.ca", "a CA that is no delegation", full().edit("accounts", r#""ca":"ci""#, r#""ca":"zz""#), Invalid),
        ("accounts.bounded.ca", "a delegation that does not sign certificates", full().edit("delegations", r#""kinds":["cert"]"#, r#""kinds":["policy"]"#), Invalid),
        (
            "accounts.bounded.ca",
            "a delegation whose scope omits the account",
            full().edit("delegations", r#""accounts":["deploy"],"hosts":["s2"],"kinds":["cert"]"#, r#""accounts":["logs"],"hosts":["s2"],"kinds":["cert"]"#),
            Invalid,
        ),
        (
            "accounts.bounded.ca",
            "a delegation whose scope omits the server",
            full().edit("delegations", r#""hosts":["s2"],"kinds":["cert"]"#, r#""hosts":["s3"],"kinds":["cert"]"#),
            Invalid,
        ),
        (
            "accounts.bounded.command",
            "a line of a delegation with no command on an account that reaches root",
            full()
                .edit("delegations", r#""accounts":["deploy"],"hosts":["s2"],"kinds":["cert"]"#, r#""accounts":["deploy","root"],"hosts":["s2"],"kinds":["cert"]"#)
                .edit("accounts", r#""root":{"admin_principals":["root@s2"]}"#, r#""root":{"admin_principals":["root@s2"],"bounded":[{"ca":"ci","principal":"root@s2"}]}"#),
            Invalid,
        ),
        // A routine CA that the vendor holds.
        (
            "accounts.routine_principals",
            "a routine principal on an account that has sudo",
            full().edit("accounts", r#""ops":{"admin_principals":["ops@s2"]}"#, r#""ops":{"admin_principals":["ops@s2"],"routine_principals":["ops@s2"]}"#),
            Invalid,
        ),
        (
            "accounts.bounded",
            "a line of the routine CA on an account that has sudo",
            full().edit("accounts", r#""ops":{"admin_principals":["ops@s2"]}"#, r#""ops":{"admin_principals":["ops@s2"],"bounded":[{"ca":"routine","command":"/usr/bin/id","principal":"ops@s2"}]}"#),
            Invalid,
        ),
    ]
}

#[allow(
    clippy::too_many_lines,
    reason = "1 table of every acceptance, so that a plant shows every row it turns red"
)]
fn acceptances() -> Vec<Acceptance> {
    let full = Draft::full;
    let cert = Cert::host();
    vec![
        ("*", "the smallest document", Draft::base()),
        ("*", "the full document", full()),
        ("previous", "a later version that has no previous", full().without("previous")),
        ("previous", "a first version that has a previous", full().with("version", "1")),
        (
            "admin_threshold",
            "a threshold of 15 for 16 admin keys",
            Draft::base().with("admin_keys", key_array(1..=16)).with("admin_threshold", "15"),
        ),
        (
            "delegations.quorum",
            "a quorum of 15 for 16 keys, and a kind that repeats",
            Draft::base().with(
                "delegations",
                format!(
                    r#"{{"zz":{{"expires":4000000000,"keys":{},"quorum":15,"scope":{{"hosts":["s2"],"kinds":["cert","cert"]}}}}}}"#,
                    key_array(2..=17)
                ),
            ),
        ),
        (
            "delegations.scope.accounts",
            "a delegate of certificates with an account that has sudo, and of both kinds with another",
            full().add_to_map("delegations", "zz", &delegate(r#"{"accounts":["ops"],"hosts":["s2"],"kinds":["cert"]}"#)),
        ),
        (
            "accounts.bounded.command",
            "a line of a delegation on an account that reaches root, with a command",
            full()
                .edit("delegations", r#""accounts":["deploy"],"hosts":["s2"],"kinds":["cert"]"#, r#""accounts":["deploy","root"],"hosts":["s2"],"kinds":["cert"]"#)
                .edit("accounts", r#""root":{"admin_principals":["root@s2"]}"#, r#""root":{"admin_principals":["root@s2"],"bounded":[{"ca":"ci","command":"/usr/bin/id","principal":"root@s2"}]}"#),
        ),
        ("accounts.bounded.command", "a line of the routine CA on root, with a command", routine_line_on_root(r#","command":"/usr/bin/id""#)),
        (
            "accounts.bounded.from",
            "a from of upper-case hexadecimal digits that is no list of addresses",
            full().edit("accounts", r#""from":"192.0.2.0/24""#, r#""from":"FE80::/10,2001:DB8::1/200""#),
        ),
        (
            "accounts.routine_principals",
            "a routine principal on an account that has sudo, when the customer holds the CA",
            full()
                .customer_run()
                .edit("accounts", r#""ops":{"admin_principals":["ops@s2"]}"#, r#""ops":{"admin_principals":["ops@s2"],"routine_principals":["ops@s2"]}"#),
        ),
        (
            "accounts.bounded",
            "a line of the routine CA with no command on an account that has no sudo, when the vendor holds the CA",
            full().edit("accounts", r#""logs":{"routine_principals":["logs@s2"]}"#, r#""logs":{"bounded":[{"ca":"routine","principal":"logs@s2"}],"routine_principals":["logs@s2"]}"#),
        ),
        (
            "host_cert",
            "a certificate whose window ends before it starts, with an option that Tilism Access does not set",
            certified(|c| {
                c.window = (10, 5);
                c.options = pairs(&[(b"verify-required", &string(b"x"))]);
            }),
        ),
        (
            "host_cert",
            "a certificate with a FIDO signature, whose flags and counter follow its blob",
            certified(|c| {
                c.signature = [string(b"sk-ssh-ed25519@openssh.com"), string(&[9; 64]), vec![1, 0, 0, 0, 5]].concat();
            }),
        ),
        ("host_cert", "a certified RSA key of 8,192 bits, which no key line is long enough to hold", rsa_host(8192)),
        ("host_cert", "a certificate with a comment, and none", with_line(&Cert::line_as(cert.type_name, &cert.wire()).replace(" host-key", ""))),
    ]
}

/// Fails with every row that went wrong, so that a change shows all the rows it breaks and not the first.
fn assert_no_row_went_wrong(wrong: &[String]) {
    assert!(
        wrong.is_empty(),
        "{} rows went wrong:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

#[test]
fn a_document_of_every_accepted_shape_is_accepted() {
    let wrong: Vec<String> = acceptances()
        .into_iter()
        .filter_map(|(path, what, draft)| {
            let fault = draft.parse().err()?;
            Some(format!("{path}: {what} was refused: {fault}"))
        })
        .collect();
    assert_no_row_went_wrong(&wrong);
}

#[test]
fn a_document_that_breaks_a_rule_is_refused_with_the_reason_of_the_rule() {
    let wrong: Vec<String> = refusals()
        .into_iter()
        .filter_map(|(path, what, draft, reason)| match draft.parse() {
            Ok(_) => Some(format!("{path}: {what} was accepted")),
            Err(fault) if fault.reason() != reason => Some(format!(
                "{path}: {what} was refused as {:?} and not {reason:?}: {fault}",
                fault.reason()
            )),
            Err(_) => None,
        })
        .collect();
    assert_no_row_went_wrong(&wrong);
}

// What the schema holds, and what the rows cover of it.

/// Calls `visit` with the path of every field of the schema, with the fields of an object inside a list or a map under
/// the path of the list or the map, and the type of the field. A list or a map that holds lists or maps has them under
/// the path and `.*`.
fn walk(fields: &'static [Field], prefix: &str, visit: &mut impl FnMut(&str, &'static Schema)) {
    for field in fields {
        let path = if prefix.is_empty() {
            field.name.to_owned()
        } else {
            format!("{prefix}.{}", field.name)
        };
        visit(&path, &field.schema);
        walk_inside(&field.schema, &path, visit);
    }
}

fn walk_inside(schema: &'static Schema, path: &str, visit: &mut impl FnMut(&str, &'static Schema)) {
    match schema {
        Schema::Object(inner) => walk(inner, path, visit),
        Schema::List { elem, .. } | Schema::Map { elem, .. } => match elem {
            Schema::List { .. } | Schema::Map { .. } => {
                let inner = format!("{path}.*");
                visit(&inner, elem);
                walk_inside(elem, &inner, visit);
            }
            _ => walk_inside(elem, path, visit),
        },
        _ => {}
    }
}

/// The fields of the objects inside a field of the schema, if it holds objects.
fn fields_inside(schema: &'static Schema) -> Option<&'static [Field]> {
    match schema {
        Schema::Object(fields) => Some(fields),
        Schema::List { elem, .. } | Schema::Map { elem, .. } => fields_inside(elem),
        _ => None,
    }
}

/// The objects that `object` holds in the field, which is an object, a list of objects or a map of objects.
fn objects_in<'o>(object: &'o Object, field: &Field) -> Vec<&'o Object> {
    match field.schema {
        Schema::Object(_) => vec![object.object(field.name).unwrap()],
        Schema::List {
            elem: Schema::Object(_),
            ..
        } => object
            .list(field.name)
            .unwrap()
            .iter()
            .map(|value| value.as_object().unwrap())
            .collect(),
        Schema::Map {
            elem: Schema::Object(_),
            ..
        } => object
            .map(field.name)
            .unwrap()
            .iter()
            .map(|(_, value)| value.as_object().unwrap())
            .collect(),
        _ => Vec::new(),
    }
}

/// Adds the path of every field that the document writes, which is every field that is not empty.
fn written(object: &Object, fields: &'static [Field], prefix: &str, paths: &mut BTreeSet<String>) {
    for field in fields {
        let name = field.name;
        let is_written = match field.schema {
            Schema::Str => !object.string(name).unwrap().is_empty(),
            Schema::Bool => object.boolean(name).unwrap(),
            Schema::Int => object.int(name).unwrap() != 0,
            Schema::Uint | Schema::Decimal => object.uint(name).unwrap() != 0,
            Schema::List { .. } => !object.list(name).unwrap().is_empty(),
            Schema::Map { .. } => !object.map(name).unwrap().is_empty(),
            Schema::Object(_) => true,
        };
        if !is_written {
            continue;
        }
        let path = if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix}.{name}")
        };
        if let Some(inner) = fields_inside(&field.schema) {
            for child in objects_in(object, field) {
                written(child, inner, &path, paths);
            }
        }
        paths.insert(path);
    }
}

/// The cases of the corpus that refuse a field, which the table above does not repeat.
const CORPUS_REFUSALS: [(&str, &str); 5] = [
    ("tenant", "grants-refuse-bad-tenant"),
    ("version", "grants-refuse-version-0"),
    ("admin_keys", "grants-refuse-admin-key-twice"),
    ("host_cert", "grants-refuse-host-cert-that-is-a-user-cert"),
    ("host_cert_keep", "grants-refuse-host-cert-and-keep"),
];

/// The cases of the corpus that accept a field, which no row of the table writes.
const CORPUS_ACCEPTS: [&str; 3] = [
    "grants-accept-confirm-by",
    "grants-accept-customer-run-routine-ca",
    "grants-accept-host-cert-keep",
];

#[test]
fn every_field_of_the_schema_has_a_row_that_accepts_it_and_a_row_that_refuses_it() {
    let mut fields = BTreeSet::new();
    walk(&FIELDS, "", &mut |path, _| {
        if !path.ends_with(".*") {
            fields.insert(path.to_owned());
        }
    });
    assert!(
        fields.len() >= 40,
        "the walk found only {} fields",
        fields.len()
    );

    let mut accepted = BTreeSet::new();
    let documents = acceptances()
        .into_iter()
        .map(|(_, _, draft)| draft.bytes())
        .chain(CORPUS_ACCEPTS.iter().map(|id| corpus_message(id)));
    for document in documents {
        let object = read(&document, &Limits::GRANTS, &FIELDS).unwrap();
        written(&object, &FIELDS, "", &mut accepted);
    }
    let mut tags: Vec<&str> = refusals().iter().map(|(path, ..)| *path).collect();
    for (path, id) in CORPUS_REFUSALS {
        let fault = Grants::parse(NAMESPACE, &corpus_message(id)).unwrap_err();
        assert_ne!(fault.reason(), Reason::Namespace, "{id}");
        tags.push(path);
    }
    // A row for a field of an object also refuses the object, so the list or the map that holds it is covered.
    let refuses = |field: &str| {
        tags.iter()
            .any(|tag| *tag == field || tag.starts_with(&format!("{field}.")))
    };
    for field in &fields {
        assert!(
            accepted.contains(field),
            "no accepted document writes {field}"
        );
        assert!(refuses(field), "no row refuses {field}");
    }
}

/// The caps of bundle.md's tables (the `Limits` column and the cap of each field), by path.
const CAPS: [(&str, usize); 23] = [
    ("accounts", 256),
    ("accounts.admin_principals", 32),
    ("accounts.bounded", 128),
    ("accounts.delegated", 64),
    ("accounts.delegated.*", 4),
    ("accounts.routine_principals", 128),
    ("admin_keys", 16),
    ("agents", 256),
    ("agents.keys", 4),
    ("break_glass", 16),
    ("delegations", 64),
    ("delegations.keys", 16),
    ("delegations.scope.accounts", 256),
    ("delegations.scope.hosts", 256),
    ("delegations.scope.kinds", 2),
    ("read_keys", 16),
    ("recovery_keys", 4),
    ("roles", 128),
    ("roles.groups", 32),
    ("roles.sudo", 128),
    ("roles.sudo_as", 16),
    ("roles.sudo_as.*", 128),
    ("sync_keys", 4),
];

#[test]
fn the_caps_of_the_schema_are_the_limits_of_the_tables() {
    let mut caps = BTreeMap::new();
    walk(&FIELDS, "", &mut |path, schema| {
        if let Schema::List { max: Some(max), .. } | Schema::Map { max: Some(max), .. } = schema {
            caps.insert(path.to_owned(), *max);
        }
    });
    let want: BTreeMap<String, usize> = CAPS
        .iter()
        .map(|(path, cap)| ((*path).to_owned(), *cap))
        .collect();
    assert_eq!(caps, want);
}

#[test]
fn a_chain_of_128_roles_that_run_commands_as_the_next_reaches_root_from_the_first() {
    let roles: Vec<String> = (0..128)
        .map(|n| {
            let tail = if n == 127 {
                r#""sudo":["/usr/bin/id"]"#.to_owned()
            } else {
                format!(r#""sudo_as":{{"a{}":["/usr/bin/id"]}}"#, n + 1)
            };
            format!(r#""r{n:03}":{{"account":"a{n}",{tail}}}"#)
        })
        .collect();
    let roles = format!("{{{}}}", roles.join(","));
    let chain = Draft::base().with("roles", roles);
    chain.parse().unwrap();
    let scope = |account: &str| {
        format!(
            r#"{{"zz":{}}}"#,
            delegate(&format!(
                r#"{{"accounts":["{account}"],"hosts":["s2"],"kinds":["policy"]}}"#
            ))
        )
    };
    // The first account of the chain reaches root in 127 steps, and the last of them is 1 account that has sudo.
    for account in ["a0", "a127"] {
        let fault = chain
            .clone()
            .with("delegations", scope(account))
            .parse()
            .unwrap_err();
        assert_eq!(fault.reason(), Reason::Invalid, "{account}");
    }
}
