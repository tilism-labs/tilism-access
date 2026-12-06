//! `Policy::parse`, through its public entry point: the policydoc family of the shared corpus, and documents built from
//! the smallest one for each rule and guard that the corpus has no case for.
//!
//! The builders are written apart from the code under test on purpose: a change that makes both wrong in the same way
//! is not a thing a shared helper could catch.

mod common;

use std::collections::BTreeMap;
use std::fs;

use common::{
    CASES, corpus, corpus_key, fido_key, fido_seal_key, fido_twin, generated_key, manifest, quoted,
    seal_key_of, strings, with_keys,
};
use tlmaccess_decode::KeyLine;
use tlmaccess_decode::canonical::{self, Limits, read};
use tlmaccess_decode::policy::{FIELDS, Fault, NAMESPACE, Policy, Reason};

const A_HASH: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";

fn corpus_document(id: &str) -> Vec<u8> {
    let path = corpus().join("policydoc/msg").join(format!("{id}.json"));
    fs::read(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

#[test]
fn every_case_of_the_policydoc_corpus_gets_its_verdict_and_its_reason() {
    let cases = manifest("policydoc", &CASES);
    let (mut accepted, mut refused) = (0, 0);
    for case in cases.list("cases").unwrap() {
        let case = case.as_object().unwrap();
        let (id, namespace, want, reason) = (
            case.string("id").unwrap(),
            case.string("namespace").unwrap(),
            case.string("want").unwrap(),
            case.string("reason").unwrap(),
        );
        let got = Policy::parse(namespace, &corpus_document(id));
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
    assert!(
        refused >= 10 && accepted >= 4,
        "only {refused} refusals and {accepted} accepts were checked"
    );
}

/// What the corpus's fullest document holds, read back through the accessors.
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "1 document read back field by field, which a split would only scatter"
)]
fn the_fullest_corpus_document_is_typed_field_by_field() {
    let policy = Policy::parse(
        NAMESPACE,
        &corpus_document("policy-accept-services-with-ca-roots"),
    )
    .unwrap();
    let doc = policy.doc();
    assert_eq!(
        (
            doc.tenant.as_str(),
            doc.version,
            doc.previous.as_deref(),
            doc.expires
        ),
        (
            "0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74",
            1,
            None,
            2_000_000_000
        )
    );
    let admins: Vec<_> = doc
        .admin_keys
        .iter()
        .map(|admin| {
            (
                admin.label.as_str(),
                admin.kind.as_str(),
                admin.key.comment(),
            )
        })
        .collect();
    assert_eq!(
        admins,
        [
            ("laptop", "se", Some("testvectors-ed25519")),
            ("phone", "software", Some("testvectors-ecdsa-p256")),
            ("backup-1", "sk", Some("k3")),
        ]
    );
    assert_eq!(doc.admin_threshold, 2);
    assert_eq!(doc.read_keys[0].device, "phone");
    assert!(doc.read_keys[0].seal_key.is_none());
    assert_eq!(doc.routine_ca_operator.as_deref(), Some("customer"));
    assert_eq!(doc.routine_sync_hours, Some(24));
    assert_eq!(
        (
            doc.sync_keys.len(),
            doc.break_glass.len(),
            doc.routine_ca.is_some(),
            doc.narrowing_key.is_some()
        ),
        (1, 1, true, true)
    );
    assert_eq!(doc.ca_host.as_ref().unwrap().name, "ca.example.test");

    let hosts: Vec<_> = doc.hosts.members().map(|(name, _)| name).collect();
    assert_eq!(hosts, ["s1", "s2"]);
    let s1 = doc.hosts.get("s1").unwrap();
    assert_eq!(s1.names, ["s1-alias"]);
    assert_eq!(s1.addrs, ["192.0.2.10", "2001:db8::10"]);
    assert_eq!(s1.tags, ["web"]);
    assert_eq!(
        (s1.port, s1.strict, s1.sudo, s1.target.as_deref()),
        (Some(2222), true, true, Some("aaraj@s1.example.test"))
    );
    assert_eq!(s1.roles.get("logs").unwrap().groups, ["adm"]);
    let s2 = doc.hosts.get("s2").unwrap();
    assert_eq!(
        (
            s2.root_account.as_deref(),
            s2.port,
            s2.strict,
            s2.roles.len()
        ),
        (Some("admin"), None, false, 0)
    );
    assert!(doc.hosts.get("s3").is_none());

    assert_eq!(
        doc.agents.get("agent-m").unwrap().from.as_deref(),
        Some("192.0.2.4/31,198.51.100.7")
    );
    assert_eq!(doc.agents.get("agent-n").unwrap().from, None);

    let deploy = doc.roles.get("deploy").unwrap();
    assert_eq!(deploy.account, "deploy");
    assert_eq!(deploy.sudo, ["/usr/bin/systemctl restart caddy"]);
    assert_eq!(deploy.sudo_as.get("postgres").unwrap(), &["/usr/bin/psql"]);
    assert_eq!(doc.roles.get("logs").unwrap().groups, ["systemd-journal"]);

    let grants = &doc.grants;
    assert_eq!(grants.len(), 4);
    assert_eq!(
        (
            grants[0].who.as_str(),
            grants[0].as_name.as_str(),
            grants[0].on.as_str()
        ),
        ("owner", "deploy", "*")
    );
    assert_eq!(
        (grants[1].ttl_s, grants[1].command.as_deref()),
        (Some(1800), Some("/usr/bin/journalctl"))
    );
    assert_eq!(
        (
            grants[2].approval.as_deref(),
            grants[2].max_s,
            grants[2].ttl_s
        ),
        (Some("required"), Some(1800), None)
    );
    assert_eq!((grants[3].envelope, grants[3].ttl_s), (true, Some(600)));
    assert_eq!(grants[3].commands, ["/usr/bin/id"]);

    let ops = doc.delegations.get("ops").unwrap();
    assert_eq!(
        (ops.keys.len(), ops.quorum, ops.expires),
        (2, 2, 1_900_000_000)
    );
    let scope = &ops.scope;
    assert_eq!(scope.hosts, ["tag:web"]);
    assert_eq!(scope.kinds, ["cert"]);
    assert_eq!(scope.accounts, ["deploy"]);
    assert_eq!(scope.agents, ["agent-m"]);
    assert_eq!(scope.commands, ["/usr/local/bin/deploy"]);
    assert_eq!(scope.max_ttl_s, Some(3600));

    let services = doc.services.as_ref().unwrap();
    let coordinator = services.coordinator.as_ref().unwrap();
    assert_eq!(
        coordinator.url.as_deref(),
        Some("https://coordinator.example.test")
    );
    let pin = coordinator.pin.as_deref().unwrap();
    assert!(pin.starts_with("ca-sha256:") && coordinator.root.is_some());
    assert_eq!(
        services.ca.as_ref().unwrap().url.as_deref(),
        Some("https://ca.example.test:8443")
    );
}

#[test]
fn a_delegation_that_names_its_host_is_typed_with_it() {
    let policy =
        Policy::parse(NAMESPACE, &corpus_document("policy-accept-host-delegation")).unwrap();
    let delegations = &policy.doc().delegations;
    assert_eq!(delegations.get("web1").unwrap().host.as_deref(), Some("s1"));
    assert_eq!(delegations.get("ops").unwrap().host, None);
}

/// The corpus case of the revoked host keys fills every key field, and every string of its text that is a key line is a
/// key of `Doc::keys`, which finds a key in any field, one that a later version adds included.
#[test]
fn the_keys_of_a_policy_are_every_key_line_of_its_text() {
    let bytes = corpus_document("policy-accept-revoked-host-keys");
    let text = std::str::from_utf8(&bytes).unwrap();
    // A key line holds no quote, so it is a whole string of the JSON, between 2 of its quotes.
    let lines: Vec<KeyLine> = text
        .split('"')
        .skip(1)
        .step_by(2)
        .filter_map(|string| KeyLine::parse(string).ok())
        .collect();
    let mut want: Vec<&[u8]> = lines.iter().map(KeyLine::wire).collect();
    let policy = Policy::parse(NAMESPACE, &bytes).unwrap();
    let mut got: Vec<&[u8]> = policy.doc().keys().map(KeyLine::wire).collect();
    want.sort_unstable();
    got.sort_unstable();
    assert_eq!(got, want);
}

#[test]
fn the_revoked_host_keys_and_the_console_url_are_typed_from_their_corpus_cases() {
    let revoked = Policy::parse(
        NAMESPACE,
        &corpus_document("policy-accept-revoked-host-keys"),
    )
    .unwrap();
    let comments: Vec<_> = revoked
        .doc()
        .revoked_host_keys
        .iter()
        .map(|key| key.comment())
        .collect();
    assert_eq!(comments, [Some("k40"), Some("k41")]);
    let console = Policy::parse(NAMESPACE, &corpus_document("policy-accept-console-url")).unwrap();
    let services = console.doc().services.as_ref().unwrap();
    assert_eq!(
        services.console_url.as_deref(),
        Some("https://console.example.test")
    );
}

#[test]
fn a_document_that_leaves_every_optional_field_out_has_none_of_them() {
    let policy = Draft::base().parse().unwrap();
    let doc = policy.doc();
    assert_eq!(doc.admin_keys.len(), 1);
    assert!(doc.read_keys.is_empty() && doc.sync_keys.is_empty());
    assert!(doc.break_glass.is_empty() && doc.grants.is_empty());
    assert!(doc.revoked_host_keys.is_empty());
    assert!(doc.hosts.is_empty() && doc.agents.is_empty());
    assert!(doc.roles.is_empty() && doc.delegations.is_empty());
    assert!(doc.routine_ca.is_none() && doc.narrowing_key.is_none());
    assert!(doc.ca_host.is_none() && doc.services.is_none());
    assert_eq!(
        (doc.routine_ca_operator.as_deref(), doc.routine_sync_hours),
        (None, None)
    );
}

// The documents of the tests below.

/// A pin of the given prefix, `sha256` or `ca-sha256`, whose 64 digits are all `digit`.
fn pin(prefix: &str, digit: char) -> String {
    format!("{prefix}:{}", digit.to_string().repeat(64))
}

/// The `admin_keys` array of `(key, label, kind)`.
fn admin_keys(keys: &[(&str, &str, &str)]) -> String {
    let keys: Vec<String> = keys
        .iter()
        .map(|(key, label, kind)| {
            format!(
                r#"{{"key":{},"kind":"{kind}","label":"{label}"}}"#,
                quoted(key)
            )
        })
        .collect();
    format!("[{}]", keys.join(","))
}

/// The `read_keys` array of `(key, device, seal key)`, with an empty seal key left out.
fn read_keys(keys: &[(&str, &str, &str)]) -> String {
    let keys: Vec<String> = keys
        .iter()
        .map(|(key, device, seal)| {
            let seal = if seal.is_empty() {
                String::new()
            } else {
                format!(r#","seal_key":{}"#, quoted(seal))
            };
            format!(r#"{{"device":"{device}","key":{}{seal}}}"#, quoted(key))
        })
        .collect();
    format!("[{}]", keys.join(","))
}

fn ca_host(name: &str, relay_key: &str) -> String {
    format!(r#"{{"name":"{name}","relay_key":{}}}"#, quoted(relay_key))
}

/// A policy document as the fields it holds, each as the JSON it is written as. The writer sorts the keys, which is
/// the canonical order for names of plain ASCII.
struct Draft(BTreeMap<&'static str, String>);

impl Draft {
    /// The smallest document that satisfies every rule: a first document with 1 admin key, `laptop`, and nothing else.
    fn base() -> Self {
        let key = corpus_key("ed25519");
        Self(BTreeMap::from([
            ("admin_keys", admin_keys(&[(&key, "laptop", "software")])),
            ("admin_threshold", "1".to_owned()),
            ("expires", "2000000000".to_owned()),
            ("hosts", "{}".to_owned()),
            ("tenant", quoted("0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74")),
            ("version", "1".to_owned()),
        ]))
    }

    /// A first document that uses every field once, with 3 admin keys of a threshold of 2 and the routine CA in the
    /// customer's hands: `pkg/policydoc`'s `baseDoc`, which the rows of rules 7 to 15 change in 1 place each. Each
    /// `<kN>` of a field is the key line `generated_key(N)`, so every key of the document is its own.
    fn full() -> Self {
        let services = format!(
            r#"{{"ca_pin":"{}","ca_url":"https://ca.example.test:8443","coordinator_pin":"{}","coordinator_url":"https://coordinator.example.test"}}"#,
            pin("sha256", 'b'),
            pin("sha256", 'a')
        );
        let fields = [
            (
                "admin_keys",
                r#"[{"key":"<k1>","kind":"se","label":"laptop"},{"key":"<k2>","kind":"software","label":"phone"},{"key":"<k3>","kind":"sk","label":"backup-1"}]"#.to_owned(),
            ),
            ("admin_threshold", "2".to_owned()),
            (
                "agents",
                r#"{"agent-m":{"from":"192.0.2.4/31,198.51.100.7","key":"<k10>"},"agent-n":{"key":"<k11>"}}"#.to_owned(),
            ),
            ("break_glass", r#"["<k9>"]"#.to_owned()),
            (
                "ca_host",
                r#"{"name":"ca.example.test","relay_key":"<k6>"}"#.to_owned(),
            ),
            (
                "delegations",
                r#"{"ops":{"expires":1900000000,"keys":["<k12>","<k13>"],"quorum":2,"scope":{"accounts":["deploy"],"agents":["agent-m"],"commands":["/usr/local/bin/deploy"],"hosts":["tag:web"],"kinds":["cert"],"max_ttl_s":3600}}}"#.to_owned(),
            ),
            ("expires", "2000000000".to_owned()),
            (
                "grants",
                r#"[{"as":"deploy","on":"*","who":"owner"},{"as":"logs","command":"/usr/bin/journalctl","on":"tag:web","ttl_s":1800,"who":"agent-m"},{"approval":"required","as":"root","max_s":1800,"on":"tag:db","who":"agent-m"},{"as":"root","commands":["/usr/bin/id"],"envelope":true,"on":"s2","ttl_s":600,"who":"agent-m"}]"#.to_owned(),
            ),
            (
                "hosts",
                r#"{"s1":{"addrs":["192.0.2.10","2001:db8::10"],"names":["s1-alias"],"port":2222,"roles":{"logs":{"account":"logs","groups":["adm"]}},"strict":true,"sudo":true,"tags":["web"],"target":"aaraj@s1.example.test"},"s2":{"addrs":["192.0.2.11"],"root_account":"admin","tags":["db","web"],"target":"aaraj@s2.example.test"}}"#.to_owned(),
            ),
            ("narrowing_key", r#""<k7>""#.to_owned()),
            (
                "read_keys",
                r#"[{"device":"phone","key":"<k4>","seal_key":"<seal>"}]"#.to_owned(),
            ),
            (
                "roles",
                r#"{"deploy":{"account":"deploy","sudo":["/usr/bin/systemctl restart caddy"],"sudo_as":{"postgres":["/usr/bin/psql"]}},"logs":{"account":"logs","groups":["systemd-journal"]}}"#.to_owned(),
            ),
            ("routine_ca", r#""<k5>""#.to_owned()),
            ("routine_ca_operator", r#""customer""#.to_owned()),
            ("routine_sync_hours", "24".to_owned()),
            ("services", services),
            ("sync_keys", r#"["<k8>"]"#.to_owned()),
            ("tenant", quoted("0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74")),
            ("version", "1".to_owned()),
        ];
        let seal = seal_key_of(&corpus_key("ecdsa-p256"));
        Self(
            fields
                .into_iter()
                .map(|(field, json)| (field, with_keys(&json.replace("<seal>", &seal))))
                .collect(),
        )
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
        let from = with_keys(from);
        assert!(json.contains(&from), "{field} has no {from}: {json}");
        *json = json.replacen(&from, &with_keys(to), 1);
        self
    }

    /// The document with the JSON element written at the end of the array field.
    fn push(mut self, field: &'static str, element: &str) -> Self {
        let json = self.0.get_mut(field).expect("the document has the field");
        let body = json.strip_suffix(']').expect("the field is an array");
        *json = format!("{body},{}]", with_keys(element));
        self
    }

    fn parse(&self) -> Result<Policy, Fault> {
        let members: Vec<String> = self
            .0
            .iter()
            .map(|(field, json)| format!("\"{field}\":{json}"))
            .collect();
        let bytes = format!("{{{}}}", members.join(",")).into_bytes();
        Policy::parse(NAMESPACE, &bytes)
    }
}

/// `count` admin keys of `kind`, labelled `k1` and up, as a field of a document.
fn admin_key_array(count: u8, kind: &str) -> String {
    let keys: Vec<String> = (1..=count)
        .map(|n| {
            format!(
                r#"{{"key":{},"kind":"{kind}","label":"k{n}"}}"#,
                quoted(&generated_key(n))
            )
        })
        .collect();
    format!("[{}]", keys.join(","))
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "1 table of every refusal of rules 1 to 6, so that a plant shows every row it turns red"
)]
fn a_document_that_breaks_a_rule_is_refused_with_the_reason_of_the_rule() {
    let (admin, other, third, p256) = (
        corpus_key("ed25519"),
        corpus_key("ed25519-other"),
        generated_key(3),
        corpus_key("ecdsa-p256"),
    );
    let (admin, other, third, p256) = (
        admin.as_str(),
        other.as_str(),
        third.as_str(),
        p256.as_str(),
    );
    let seal = seal_key_of(p256);
    let (fido, fido_seal) = (fido_key(), fido_seal_key());
    let fido = fido.as_str();
    let delegation = format!(
        r#"{{"ops":{{"expires":1,"keys":[{}],"quorum":1,"scope":{{"hosts":["*"],"kinds":["cert"]}}}}}}"#,
        quoted(admin)
    );
    let over_a_cap = Reason::Document(canonical::Reason::Limit);
    let read_key_lines: Vec<String> = (1..=17).map(generated_key).collect();
    let seventeen_read_keys: Vec<(&str, &str, &str)> = read_key_lines
        .iter()
        .map(|key| (key.as_str(), "laptop", ""))
        .collect();
    let rows = [
        // The schema's cap of 16 admin keys and of 16 read keys, which the policy's own limits do not reach.
        (
            "17 admin keys",
            Draft::base().with("admin_keys", admin_key_array(17, "software")),
            over_a_cap,
        ),
        (
            "17 read keys",
            Draft::base().with("read_keys", read_keys(&seventeen_read_keys)),
            over_a_cap,
        ),
        // The cap of 1,024 revoked host keys, which the reader holds before it reads a key, so 1 key written 1,025
        // times is over it.
        (
            "1,025 revoked host keys",
            Draft::base().with("revoked_host_keys", strings(&vec![other; 1025])),
            over_a_cap,
        ),
        // Rule 1.
        (
            "a version of 0, whatever the previous",
            Draft::base()
                .with("version", "0")
                .with("previous", quoted(A_HASH)),
            Reason::Invalid,
        ),
        (
            "an expiry of 0",
            Draft::base().with("expires", "0"),
            Reason::Invalid,
        ),
        (
            "a first version that has a previous",
            Draft::base().with("previous", quoted(A_HASH)),
            Reason::Invalid,
        ),
        (
            "a later version with no previous",
            Draft::base().with("version", "2"),
            Reason::Invalid,
        ),
        (
            "a later version whose previous is no hash",
            Draft::base()
                .with("version", "2")
                .with("previous", quoted("sha256:ABC")),
            Reason::Invalid,
        ),
        // Rule 2: a key field that holds no key line, whose refusal is Key. `KeyLine::parse` has its own table.
        (
            "a key field that is no key line",
            Draft::base().with("narrowing_key", quoted("not a key")),
            Reason::Key,
        ),
        // Rule 2: the admin key, held again by each other field that holds a key.
        (
            "a read key that is an admin key",
            Draft::base().with("read_keys", read_keys(&[(admin, "laptop", "")])),
            Reason::Key,
        ),
        (
            "the routine CA that is an admin key",
            Draft::base().with("routine_ca", quoted(admin)),
            Reason::Key,
        ),
        (
            "the relay key that is an admin key",
            Draft::base()
                .with("routine_ca", quoted(other))
                .with("ca_host", ca_host("ca.example.test", admin)),
            Reason::Key,
        ),
        (
            "the narrowing key that is an admin key",
            Draft::base().with("narrowing_key", quoted(admin)),
            Reason::Key,
        ),
        (
            "a sync key that is an admin key",
            Draft::base().with("sync_keys", strings(&[admin])),
            Reason::Key,
        ),
        (
            "a break-glass key that is an admin key",
            Draft::base().with("break_glass", strings(&[admin])),
            Reason::Key,
        ),
        (
            "an agent's key that is an admin key",
            Draft::base().with(
                "agents",
                format!(r#"{{"bot":{{"key":{}}}}}"#, quoted(admin)),
            ),
            Reason::Key,
        ),
        (
            "a delegate's key that is an admin key",
            Draft::base().with("delegations", delegation),
            Reason::Key,
        ),
        (
            "a sync key that is not ed25519",
            Draft::base().with("sync_keys", strings(&[p256])),
            Reason::Key,
        ),
        // The corpus refuses a FIDO P-256 revoked host key, and this row refuses the other FIDO type.
        (
            "a revoked host key that is a FIDO Ed25519 key",
            Draft::base().with("revoked_host_keys", strings(&[&fido_twin(other)])),
            Reason::Key,
        ),
        // Rule 2: the seal keys.
        (
            "a seal key of the wrong length",
            Draft::base().with("read_keys", read_keys(&[(other, "laptop", "AAAA")])),
            Reason::Key,
        ),
        (
            "a seal key that is not canonical base64",
            Draft::base().with(
                "read_keys",
                read_keys(&[(other, "laptop", &format!("!{}", &seal[1..]))]),
            ),
            Reason::Key,
        ),
        (
            "a seal key that is not an uncompressed point",
            Draft::base().with(
                "read_keys",
                read_keys(&[(other, "laptop", &format!("C{}", &seal[1..]))]),
            ),
            Reason::Key,
        ),
        (
            "a seal key that 2 read keys hold",
            Draft::base()
                .with(
                    "admin_keys",
                    admin_keys(&[(admin, "laptop", "software"), (third, "phone", "software")]),
                )
                .with(
                    "read_keys",
                    read_keys(&[
                        (other, "laptop", &seal),
                        (&generated_key(4), "phone", &seal),
                    ]),
                ),
            Reason::Key,
        ),
        (
            "a seal key that is the point of a read key",
            Draft::base().with("read_keys", read_keys(&[(p256, "laptop", &seal)])),
            Reason::Key,
        ),
        (
            "a seal key that is the point of an agent's key",
            Draft::base()
                .with(
                    "agents",
                    format!(r#"{{"agent-m":{{"key":{}}}}}"#, quoted(p256)),
                )
                .with("read_keys", read_keys(&[(other, "laptop", &seal)])),
            Reason::Key,
        ),
        (
            "a seal key that is the point of a FIDO admin key",
            Draft::base()
                .with(
                    "admin_keys",
                    admin_keys(&[(admin, "laptop", "software"), (fido, "phone", "sk")]),
                )
                .with("read_keys", read_keys(&[(other, "laptop", &fido_seal)])),
            Reason::Key,
        ),
        // Rule 3.
        (
            "a threshold above the number of admin keys",
            Draft::base().with("admin_threshold", "2"),
            Reason::Invalid,
        ),
        (
            "a threshold above 15",
            Draft::base()
                .with("admin_keys", admin_key_array(16, "software"))
                .with("admin_threshold", "16"),
            Reason::Invalid,
        ),
        (
            "an admin label that is no account name",
            Draft::base().with("admin_keys", admin_keys(&[(admin, "Laptop", "software")])),
            Reason::Name,
        ),
        // The cap of 4 recovery keys runs after the labels, so a label that is no account name stays `Name`.
        (
            "an admin label that is no account name among 5 recovery keys",
            Draft::base().with(
                "admin_keys",
                admin_key_array(5, "recovery").replacen(r#""label":"k1"}"#, r#""label":"K1"}"#, 1),
            ),
            Reason::Name,
        ),
        (
            "2 admin keys with 1 label",
            Draft::base().with(
                "admin_keys",
                admin_keys(&[(admin, "laptop", "software"), (other, "laptop", "software")]),
            ),
            Reason::Invalid,
        ),
        (
            "an admin kind outside the 5",
            Draft::base().with("admin_keys", admin_keys(&[(admin, "laptop", "hsm")])),
            Reason::Invalid,
        ),
        (
            "a read key whose device is the label of no admin key",
            Draft::base().with("read_keys", read_keys(&[(other, "phone", "")])),
            Reason::Invalid,
        ),
        (
            "2 read keys of 1 device",
            Draft::base().with(
                "read_keys",
                read_keys(&[(other, "laptop", ""), (third, "laptop", "")]),
            ),
            Reason::Invalid,
        ),
        // Rule 4.
        (
            "routine_sync_hours over 8,784",
            Draft::base()
                .with("sync_keys", strings(&[other]))
                .with("routine_sync_hours", "8785"),
            Reason::Invalid,
        ),
        (
            "routine_sync_hours with no sync key",
            Draft::base().with("routine_sync_hours", "24"),
            Reason::Invalid,
        ),
        // Rule 5.
        (
            "an operator that is not customer",
            Draft::base().with("routine_ca_operator", quoted("vendor")),
            Reason::Invalid,
        ),
        // Rule 6.
        (
            "a ca_host with no relay key",
            Draft::base()
                .with("routine_ca", quoted(other))
                .with("ca_host", ca_host("ca.example.test", "")),
            Reason::Invalid,
        ),
        (
            "a ca_host whose name is no host name",
            Draft::base()
                .with("routine_ca", quoted(other))
                .with("ca_host", ca_host("a_b", third)),
            Reason::Name,
        ),
        (
            "a ca_host with no routine CA",
            Draft::base().with("ca_host", ca_host("ca.example.test", third)),
            Reason::Invalid,
        ),
    ];
    for (what, doc, want) in rows {
        match doc.parse() {
            Ok(_) => panic!("{what}: accepted"),
            Err(fault) => assert_eq!(fault.reason(), want, "{what}: {fault}"),
        }
    }
}

#[test]
fn a_document_at_the_edge_of_each_rule_is_accepted() {
    let (other, third, p256) = (
        corpus_key("ed25519-other"),
        generated_key(3),
        corpus_key("ecdsa-p256"),
    );
    let seal = seal_key_of(&p256);
    let rows = [
        (
            "16 admin keys and a threshold of 15",
            Draft::base()
                .with("admin_keys", admin_key_array(16, "software"))
                .with("admin_threshold", "15"),
        ),
        // The corpus holds the refusal at 5, so this is what keeps the cap from drifting down to 3.
        (
            "4 admin keys of kind recovery",
            Draft::base().with("admin_keys", admin_key_array(4, "recovery")),
        ),
        (
            "a later version with a previous",
            Draft::base()
                .with("version", "2")
                .with("previous", quoted(A_HASH)),
        ),
        (
            "8,784 hours of routine sync",
            Draft::base()
                .with("sync_keys", strings(&[&other]))
                .with("routine_sync_hours", "8784"),
        ),
        (
            "a ca_host beside a routine CA",
            Draft::base()
                .with("routine_ca", quoted(&other))
                .with("ca_host", ca_host("ca.example.test", &third)),
        ),
    ];
    for (what, doc) in rows {
        if let Err(fault) = doc.parse() {
            panic!("{what}: refused: {fault}");
        }
    }
    let sealed = Draft::base()
        .with("read_keys", read_keys(&[(&other, "laptop", &seal)]))
        .parse()
        .unwrap();
    let point = sealed.doc().read_keys[0].seal_key.as_ref().unwrap().point();
    assert_eq!((point.len(), point.first()), (65, Some(&4)));
}

/// The pin and the root of the corpus's root certificate, which is what a `ca-sha256:` pin names.
fn corpus_root() -> (String, String) {
    let document = corpus_document("policy-accept-services-with-ca-roots");
    let object = read(&document, &Limits::GRANTS, &FIELDS).unwrap();
    let services = object.optional_object("services").unwrap().unwrap();
    (
        services.string("ca_pin").unwrap().to_owned(),
        services.string("ca_root").unwrap().to_owned(),
    )
}

/// A document with a service, `ca` or `coordinator`, that has a URL, the given pin and, when `root` is set, that root.
fn with_service(service: &str, pin: &str, root: Option<&str>) -> Draft {
    let root = root.map_or_else(String::new, |root| {
        format!(r#","{service}_root":{}"#, quoted(root))
    });
    Draft::base().with(
        "services",
        format!(
            r#"{{"{service}_pin":"{pin}"{root},"{service}_url":"https://{service}.example.test"}}"#
        ),
    )
}

#[test]
fn a_services_root_is_exactly_1_pem_certificate_that_hashes_to_its_ca_pin() {
    let (pin, root) = corpus_root();
    let another = root.replacen("MIIBOjCB7aAD", "MIIBOjCB7aAE", 1);
    let rows = [
        // The text of the root, which is not exactly 1 PEM CERTIFICATE block.
        ("2 blocks", format!("{root}{root}"), "PEM"),
        ("text before the block", format!("note\n{root}"), "PEM"),
        ("text after the block", format!("{root}note"), "PEM"),
        (
            "an empty line in the block",
            root.replacen('\n', "\n\n", 1),
            "PEM",
        ),
        ("carriage returns", root.replace('\n', "\r\n"), "PEM"),
        (
            "another block type",
            root.replace("CERTIFICATE", "PUBLIC KEY"),
            "PEM",
        ),
        (
            "an end marker on the line of the base64",
            root.replace("\n-----END", "-----END"),
            "PEM",
        ),
        (
            "a character outside base64",
            root.replacen("MIIB", "MII!", 1),
            "PEM",
        ),
        (
            "no lines between the markers",
            "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n".to_owned(),
            "PEM",
        ),
        // A certificate, but not the one that the pin names.
        ("another certificate", another.clone(), "does not hash"),
    ];
    for (what, text, why) in rows {
        let fault = with_service("ca", &pin, Some(text.as_str()))
            .parse()
            .unwrap_err();
        assert_eq!(fault.reason(), Reason::Invalid, "{what}: {fault}");
        assert!(fault.detail().contains(why), "{what}: {fault}");
    }
    // The pin and the root go together, for the coordinator as for the routine CA.
    let leaf = pin.replacen("ca-sha256", "sha256", 1);
    for (what, doc, why) in [
        (
            "a coordinator root that is not the one its pin names",
            with_service("coordinator", &pin, Some(another.as_str())),
            "the coordinator: the root does not hash",
        ),
        (
            "a ca-sha256 pin with no root",
            with_service("ca", &pin, None),
            "comes with a root",
        ),
        (
            "a root beside a sha256 pin",
            with_service("ca", &leaf, Some(root.as_str())),
            "only with a ca-sha256 pin",
        ),
    ] {
        let fault = doc.parse().unwrap_err();
        assert_eq!(fault.reason(), Reason::Invalid, "{what}: {fault}");
        assert!(fault.detail().contains(why), "{what}: {fault}");
    }
    // The root as the writer writes it, and with no line feed after the end marker.
    for text in [root.as_str(), root.trim_end_matches('\n')] {
        with_service("ca", &pin, Some(text)).parse().unwrap();
    }
}

/// A document whose agent `agent-n` is limited to `from`.
fn agent_from(from: &str) -> Draft {
    Draft::full().edit(
        "agents",
        r#""agent-n":{"key""#,
        &format!(r#""agent-n":{{"from":"{from}","key""#),
    )
}

/// A document with the grant, as the JSON of 1 element, added after the grants of [`Draft::full`].
fn grant(json: &str) -> Draft {
    Draft::full().push("grants", json)
}

/// A document in which the `ops` delegation has `from` in its scope written as `to`.
fn scope(from: &str, to: &str) -> Draft {
    Draft::full().edit("delegations", from, to)
}

/// A document that adds the delegation `web1`, with 1 key, the host `host`, and the JSON arrays `hosts` and `kinds` as
/// its scope's, to [`Draft::full`].
fn host_delegation(host: &str, hosts: &str, kinds: &str) -> Draft {
    let web1 = format!(
        r#","web1":{{"expires":1900000000,"host":"{host}","keys":["<k14>"],"quorum":1,"scope":{{"hosts":{hosts},"kinds":{kinds}}}}}"#
    );
    Draft::full().edit(
        "delegations",
        r#""max_ttl_s":3600}}"#,
        &format!(r#""max_ttl_s":3600}}}}{web1}"#),
    )
}

/// A document of the vendor's routine CA, with the grants given as the JSON of an array.
fn vendor_with_grants(grants: &str) -> Draft {
    Draft::full()
        .without("routine_ca_operator")
        .with("grants", grants)
}

#[test]
fn the_document_that_the_rows_of_rules_7_to_15_change_breaks_no_rule() {
    Draft::full().parse().unwrap();
}

/// What the rules of 7 to 15 let through, at the limit of each and where a stricter reading would refuse a document
/// that Go accepts. Each row is `Draft::full` changed in 1 place.
#[test]
fn a_document_at_the_edge_of_rules_7_to_15_is_accepted() {
    let rows = [
        (
            "a host that lists its own key, and the same name twice",
            Draft::full().edit(
                "hosts",
                r#""names":["s1-alias"]"#,
                r#""names":["s1","s1-alias","s1-alias"]"#,
            ),
        ),
        (
            "a port of 65535",
            Draft::full().edit("hosts", r#""port":2222"#, r#""port":65535"#),
        ),
        (
            "a policy that expires at 9999-12-31T23:59:59Z",
            Draft::full().with("expires", "253402300799"),
        ),
        (
            "a delegation that expires at 9999-12-31T23:59:59Z",
            scope(r#""expires":1900000000"#, r#""expires":253402300799"#),
        ),
        (
            "a role that takes the target user on a host with no root account",
            Draft::full()
                .edit("hosts", r#""root_account":"admin","#, "")
                .edit("roles", r#""account":"deploy""#, r#""account":"aaraj""#),
        ),
        (
            "a host with a root account and no target, when there are no break-glass keys",
            Draft::full().without("break_glass").edit(
                "hosts",
                r#","target":"aaraj@s2.example.test""#,
                "",
            ),
        ),
        (
            "a routine grant of 60 seconds",
            grant(r#"{"as":"logs","on":"*","ttl_s":60,"who":"agent-m"}"#),
        ),
        (
            "a routine grant of a day",
            grant(r#"{"as":"logs","on":"*","ttl_s":86400,"who":"agent-m"}"#),
        ),
        (
            "an approval grant of a day",
            grant(r#"{"approval":"required","as":"root","max_s":86400,"on":"*","who":"agent-m"}"#),
        ),
        (
            "an envelope of an hour",
            grant(
                r#"{"as":"root","commands":["/usr/bin/id"],"envelope":true,"on":"s1","ttl_s":3600,"who":"agent-m"}"#,
            ),
        ),
        (
            "a delegation of both kinds, for a host by its key, that lasts a day",
            Draft::full()
                .edit("delegations", r#""hosts":["tag:web"]"#, r#""hosts":["s1"]"#)
                .edit(
                    "delegations",
                    r#""kinds":["cert"]"#,
                    r#""kinds":["cert","policy"]"#,
                )
                .edit("delegations", r#""max_ttl_s":3600"#, r#""max_ttl_s":86400"#),
        ),
        (
            "the vendor's CA with an owner grant and an approval grant of a role with sudo",
            vendor_with_grants(
                r#"[{"as":"deploy","on":"*","who":"owner"},{"approval":"required","as":"deploy","max_s":600,"on":"*","who":"agent-m"}]"#,
            ),
        ),
        (
            "the vendor's CA with a routine grant of a role with no sudo",
            vendor_with_grants(r#"[{"as":"logs","on":"tag:web","who":"agent-m"}]"#),
        ),
        (
            "the vendor's CA with a routine grant of 3,600 seconds",
            vendor_with_grants(r#"[{"as":"logs","on":"tag:web","ttl_s":3600,"who":"agent-m"}]"#),
        ),
        (
            "a routine grant of 86,400 seconds under the vendor's CA when the document names no routine CA",
            vendor_with_grants(r#"[{"as":"logs","on":"tag:web","ttl_s":86400,"who":"agent-m"}]"#)
                .without("routine_ca")
                .without("ca_host"),
        ),
    ];
    for (what, doc) in rows {
        if let Err(fault) = doc.parse() {
            panic!("{what}: refused: {fault}");
        }
    }
}

/// Each row of `pkg/policydoc`'s `TestParseDraftRefusesWhatTheFormatForbids` for rules 7 to 15 that applies to a
/// reader that holds a document alone, with the reason of its rule and a part of the sentence that names the rule, so
/// that a plant of 1 rule turns its own rows red and a row that breaks 2 rules shows it. The rows after each rule's
/// Go rows are guards that Go's table has no row for.
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "1 table of every refusal of rules 7 to 15, so that a plant shows every row it turns red"
)]
fn a_document_that_breaks_rules_7_to_15_is_refused_with_the_reason_of_the_rule() {
    let (name, invalid) = (Reason::Name, Reason::Invalid);
    let del = '\u{7f}';
    let long_command = format!("/{}", "a".repeat(200));
    let rows = [
        // Rule 7.
        (
            "a host key in upper case",
            Draft::full().edit("hosts", r#"{"s1":"#, r#"{"S3":{},"s1":"#),
            name,
            "a host's key",
        ),
        (
            "an alias that is not a host name",
            Draft::full().edit("hosts", r#""s1-alias""#, r#""-o""#),
            name,
            "a host's name",
        ),
        (
            "a host name that another host has as an alias",
            Draft::full().edit("hosts", r#""s1-alias""#, r#""s2""#),
            name,
            "belongs to 2 different hosts",
        ),
        (
            "an alias that another host has",
            Draft::full().edit(
                "hosts",
                r#""addrs":["192.0.2.11"],"#,
                r#""addrs":["192.0.2.11"],"names":["s1-alias"],"#,
            ),
            name,
            "belongs to 2 different hosts",
        ),
        (
            "an address that another host has",
            Draft::full().edit("hosts", r#"["192.0.2.10","2001:db8::10"]"#, r#"["192.0.2.11"]"#),
            name,
            "belongs to 2 different hosts",
        ),
        (
            "a host key that is another host's address in another notation",
            Draft::full().edit("hosts", r#"{"s1":"#, r#"{"192.0.2.011":{},"s1":"#),
            name,
            "a host's key",
        ),
        (
            "an alias that is another host's address in another notation",
            Draft::full().edit("hosts", r#""names":["s1-alias"]"#, r#""names":["3221225995"]"#),
            name,
            "a host's name",
        ),
        (
            "an address in 2 spellings",
            Draft::full().edit("hosts", "192.0.2.10", "192.0.2.010"),
            name,
            "a host's address",
        ),
        (
            "a tag in upper case",
            Draft::full().edit("hosts", r#""tags":["web"]"#, r#""tags":["Web"]"#),
            name,
            "a host's tag",
        ),
        (
            "an alias that is the reserved CA host name",
            Draft::full().edit(
                "hosts",
                r#""names":["s1-alias"]"#,
                r#""names":["tlmaccess-hosted-ca"]"#,
            ),
            name,
            "reserved CA host name",
        ),
        (
            "a port over 65535",
            Draft::full().edit("hosts", r#""port":2222"#, r#""port":65536"#),
            invalid,
            "a host's port",
        ),
        (
            "a target that is an option",
            Draft::full().edit("hosts", "aaraj@s1.example.test", "-n@s1.example.test"),
            name,
            "a host's target:",
        ),
        (
            "a root account that is not a name",
            Draft::full().edit("hosts", r#""root_account":"admin""#, r#""root_account":"Admin""#),
            name,
            "a host's root account",
        ),
        // Rule 8.
        (
            "a root account and no target, with break-glass keys",
            Draft::full().edit("hosts", r#","target":"aaraj@s2.example.test""#, ""),
            invalid,
            "has no target",
        ),
        (
            "a root account and a target user that is root",
            Draft::full().edit("hosts", "aaraj@s2", "root@s2"),
            invalid,
            "is root or the host's own root account",
        ),
        (
            "a root account and a target user that is a reserved name",
            Draft::full().edit("hosts", "aaraj@s2", "operator@s2"),
            name,
            "reserves",
        ),
        (
            "a root account and a target user that is the root account",
            Draft::full().edit("hosts", "aaraj@s2", "admin@s2"),
            invalid,
            "is root or the host's own root account",
        ),
        // Rule 9.
        (
            "a host role whose group is not a name",
            Draft::full().edit("hosts", r#""groups":["adm"]"#, r#""groups":["a b"]"#),
            name,
            "a role's group",
        ),
        (
            "a host role that replaces no global role",
            Draft::full().edit(
                "hosts",
                r#""logs":{"account":"logs","groups":["adm"]}"#,
                r#""ops":{"account":"ops"}"#,
            ),
            invalid,
            "replaces no global role",
        ),
        (
            "a host role that changes the account",
            Draft::full().edit("hosts", r#""account":"logs""#, r#""account":"other""#),
            invalid,
            "replaces no global role",
        ),
        // Rule 10.
        (
            "a role name that is not a name",
            Draft::full().edit("roles", r#"{"deploy":"#, r#"{"Ops":{"account":"ops"},"deploy":"#),
            name,
            "a role's name",
        ),
        (
            "a role whose account is root",
            Draft::full().edit("roles", r#""account":"deploy""#, r#""account":"root""#),
            name,
            "a role's account is a root name",
        ),
        (
            "a role whose account is toor",
            Draft::full().edit("roles", r#""account":"deploy""#, r#""account":"toor""#),
            name,
            "a role's account is a root name",
        ),
        (
            "a role whose account is a host's root account",
            Draft::full().edit("roles", r#""account":"deploy""#, r#""account":"admin""#),
            name,
            "a role's account is a root name",
        ),
        (
            "a role whose account is the owner's account on a host with a root account",
            Draft::full().edit("roles", r#""account":"deploy""#, r#""account":"aaraj""#),
            name,
            "a role's account is a root name",
        ),
        (
            "a role whose account is not a name",
            Draft::full().edit("roles", r#""account":"deploy""#, r#""account":"Deploy""#),
            name,
            "a role's account: not an account name",
        ),
        (
            "a group that is not a name",
            Draft::full().edit("roles", r#""groups":["systemd-journal"]"#, r#""groups":["a b"]"#),
            name,
            "a role's group",
        ),
        (
            "a run-as user that is not a name",
            Draft::full().edit("roles", r#""postgres":["/usr/bin/psql"]"#, r#""postgres":["/usr/bin/psql"],"z z":["/usr/bin/id"]"#),
            name,
            "a run-as user: not an account name",
        ),
        (
            "a run-as user that is root",
            Draft::full().edit("roles", r#""postgres":["/usr/bin/psql"]"#, r#""postgres":["/usr/bin/psql"],"root":["/usr/bin/id"]"#),
            name,
            "a run-as user is a root name",
        ),
        // Rule 11.
        (
            "an agent called owner",
            Draft::full().edit("agents", r#""agent-n":{"key":"<k11>"}"#, r#""agent-n":{"key":"<k11>"},"owner":{"key":"<k20>"}"#),
            name,
            "which no agent may be called",
        ),
        (
            "an agent called owner-login",
            Draft::full().edit("agents", r#""agent-n":{"key":"<k11>"}"#, r#""agent-n":{"key":"<k11>"},"owner-login":{"key":"<k20>"}"#),
            name,
            "which no agent may be called",
        ),
        (
            "an agent name that is not an account name",
            Draft::full().edit("agents", r#""agent-n":{"key":"<k11>"}"#, r#""agent-n":{"key":"<k11>"},"z z":{"key":"<k20>"}"#),
            name,
            "an agent's name",
        ),
        (
            "an agent from a prefix that is not one",
            agent_from("192.0.2.5/33"),
            name,
            "an agent's from list",
        ),
        // Rule 12.
        (
            "a grant as a name that is not one",
            grant(r#"{"as":"Deploy","on":"*","who":"owner"}"#),
            name,
            "a grant's `as`",
        ),
        (
            "a grant on a host that the document does not have",
            grant(r#"{"as":"deploy","on":"s9","who":"owner"}"#),
            invalid,
            "a grant's `on`",
        ),
        (
            "a grant on a tag that no host has",
            grant(r#"{"as":"deploy","on":"tag:gone","who":"owner"}"#),
            invalid,
            "a grant's `on`",
        ),
        (
            "a grant for an agent that is not declared",
            grant(r#"{"as":"logs","on":"*","who":"agent-x"}"#),
            invalid,
            "neither owner nor an agent",
        ),
        (
            "an owner grant with a ttl",
            grant(r#"{"as":"deploy","on":"*","ttl_s":600,"who":"owner"}"#),
            invalid,
            "an owner grant has only",
        ),
        (
            "an owner grant with a command",
            grant(r#"{"as":"deploy","command":"/usr/bin/id","on":"*","who":"owner"}"#),
            invalid,
            "an owner grant has only",
        ),
        (
            "an owner grant with an approval",
            grant(r#"{"approval":"required","as":"deploy","on":"*","who":"owner"}"#),
            invalid,
            "an owner grant has only",
        ),
        (
            "an owner grant with a max",
            grant(r#"{"as":"deploy","max_s":600,"on":"*","who":"owner"}"#),
            invalid,
            "an owner grant has only",
        ),
        (
            "an owner grant that is an envelope",
            grant(r#"{"as":"deploy","envelope":true,"on":"*","who":"owner"}"#),
            invalid,
            "an owner grant has only",
        ),
        (
            "an owner grant with commands",
            grant(r#"{"as":"deploy","commands":["/usr/bin/id"],"on":"*","who":"owner"}"#),
            invalid,
            "an owner grant has only",
        ),
        (
            "an approval that is not required",
            grant(r#"{"approval":"optional","as":"root","max_s":600,"on":"*","who":"agent-m"}"#),
            invalid,
            "`approval` is not required",
        ),
        (
            "an approval grant with no max",
            grant(r#"{"approval":"required","as":"root","on":"*","who":"agent-m"}"#),
            invalid,
            "an approval grant's max_s",
        ),
        (
            "an approval grant with a max over a day",
            grant(r#"{"approval":"required","as":"root","max_s":86401,"on":"*","who":"agent-m"}"#),
            invalid,
            "an approval grant's max_s",
        ),
        (
            "an approval grant that is also an envelope",
            grant(r#"{"approval":"required","as":"root","envelope":true,"max_s":600,"on":"*","who":"agent-m"}"#),
            invalid,
            "has only who, as, on and max_s",
        ),
        (
            "an approval grant with a ttl",
            grant(r#"{"approval":"required","as":"root","max_s":600,"on":"*","ttl_s":600,"who":"agent-m"}"#),
            invalid,
            "has only who, as, on and max_s",
        ),
        (
            "an approval grant with a command",
            grant(r#"{"approval":"required","as":"root","command":"/usr/bin/id","max_s":600,"on":"*","who":"agent-m"}"#),
            invalid,
            "has only who, as, on and max_s",
        ),
        (
            "an approval grant with commands",
            grant(r#"{"approval":"required","as":"root","commands":["/usr/bin/id"],"max_s":600,"on":"*","who":"agent-m"}"#),
            invalid,
            "has only who, as, on and max_s",
        ),
        (
            "an envelope that is not for root",
            grant(r#"{"as":"deploy","envelope":true,"on":"*","ttl_s":600,"who":"agent-m"}"#),
            invalid,
            "an envelope grant is for root",
        ),
        (
            "an envelope with a command",
            grant(r#"{"as":"root","command":"/usr/bin/id","envelope":true,"on":"*","ttl_s":600,"who":"agent-m"}"#),
            invalid,
            "an envelope grant is for root",
        ),
        (
            "an envelope with a max",
            grant(r#"{"as":"root","envelope":true,"max_s":600,"on":"*","ttl_s":600,"who":"agent-m"}"#),
            invalid,
            "an envelope grant is for root",
        ),
        (
            "an envelope over an hour",
            grant(r#"{"as":"root","envelope":true,"on":"*","ttl_s":3601,"who":"agent-m"}"#),
            invalid,
            "an envelope grant's ttl_s",
        ),
        (
            "an envelope with no ttl",
            grant(r#"{"as":"root","commands":["/usr/bin/id"],"envelope":true,"on":"*","who":"agent-m"}"#),
            invalid,
            "an envelope grant's ttl_s",
        ),
        (
            "an envelope that lists no command",
            grant(r#"{"as":"root","envelope":true,"on":"*","ttl_s":600,"who":"agent-m"}"#),
            invalid,
            "at least 1 command",
        ),
        (
            "an envelope command that is not printable",
            grant(&format!(r#"{{"as":"root","commands":["/bin/{del}"],"envelope":true,"on":"*","ttl_s":600,"who":"agent-m"}}"#)),
            name,
            "an envelope grant's command",
        ),
        (
            "a routine grant with a max",
            grant(r#"{"as":"logs","max_s":600,"on":"*","who":"agent-m"}"#),
            invalid,
            "a routine grant has no max_s",
        ),
        (
            "a routine grant with commands",
            grant(r#"{"as":"logs","commands":["/usr/bin/id"],"on":"*","who":"agent-m"}"#),
            invalid,
            "a routine grant has no max_s",
        ),
        (
            "a routine grant under a minute",
            grant(r#"{"as":"logs","on":"*","ttl_s":30,"who":"agent-m"}"#),
            invalid,
            "a routine grant's ttl_s",
        ),
        (
            "a routine grant over a day",
            grant(r#"{"as":"logs","on":"*","ttl_s":86401,"who":"agent-m"}"#),
            invalid,
            "a routine grant's ttl_s",
        ),
        (
            "a routine command over 200 bytes",
            grant(&format!(r#"{{"as":"logs","command":"{long_command}","on":"*","who":"agent-m"}}"#)),
            name,
            "a routine grant's command",
        ),
        (
            "a routine grant to a role that is not declared",
            grant(r#"{"as":"ops","on":"*","who":"agent-m"}"#),
            invalid,
            "no role of the document",
        ),
        // Rule 13.
        (
            "a delegation called routine",
            scope(r#""ops""#, r#""routine""#),
            name,
            "a delegation's ID",
        ),
        (
            "a quorum of 0",
            scope(r#""quorum":2"#, r#""quorum":0"#),
            invalid,
            "a delegation's quorum",
        ),
        (
            "a quorum over the delegate's keys",
            scope(r#""quorum":2"#, r#""quorum":3"#),
            invalid,
            "a delegation's quorum",
        ),
        (
            "a delegation that expires before 1970",
            scope(r#""expires":1900000000"#, r#""expires":0"#),
            invalid,
            "a delegation's expiry",
        ),
        (
            "a scope without hosts",
            scope(r#""hosts":["tag:web"]"#, r#""hosts":[]"#),
            invalid,
            "needs at least 1 host and 1 kind",
        ),
        (
            "a scope without kinds",
            scope(r#""kinds":["cert"]"#, r#""kinds":[]"#),
            invalid,
            "needs at least 1 host and 1 kind",
        ),
        (
            "a scope kind that does not exist",
            scope(r#""kinds":["cert"]"#, r#""kinds":["cert","admin"]"#),
            invalid,
            "neither cert nor policy",
        ),
        (
            "a scope host that the document does not have",
            scope(r#""hosts":["tag:web"]"#, r#""hosts":["s9"]"#),
            invalid,
            "a delegation's scope host",
        ),
        (
            "a scope account that is not a name",
            scope(r#""accounts":["deploy"]"#, r#""accounts":["A"]"#),
            name,
            "a delegation's scope account",
        ),
        (
            "a scope agent that is not declared",
            scope(r#""agents":["agent-m"]"#, r#""agents":["agent-x"]"#),
            invalid,
            "an agent that the document lacks",
        ),
        (
            "a scope command that is not printable",
            scope(r#""commands":["/usr/local/bin/deploy"]"#, &format!(r#""commands":["{del}"]"#)),
            name,
            "a delegation's scope command",
        ),
        (
            "a scope lifetime under a minute",
            scope(r#""max_ttl_s":3600"#, r#""max_ttl_s":30"#),
            invalid,
            "a delegation's max_ttl_s",
        ),
        (
            "a scope lifetime over a day",
            scope(r#""max_ttl_s":3600"#, r#""max_ttl_s":86401"#),
            invalid,
            "a delegation's max_ttl_s",
        ),
        // The breaches of a delegation that a host holds that the corpus (policy-refuse-host-delegation-*) does not hold.
        // The corpus changes the host and leaves the scope, so its alias and unknown-host cases are also refused for the
        // scope's hosts. These rows change both, so that the host is the only breach the lookup can find first.
        (
            "a host delegation of the alias of a host",
            host_delegation("s1-alias", r#"["s1-alias"]"#, r#"["cert"]"#),
            invalid,
            "not the key of a host",
        ),
        (
            "a host delegation of a host that the document lacks",
            host_delegation("s9", r#"["s9"]"#, r#"["cert"]"#),
            invalid,
            "not the key of a host",
        ),
        // A 1-element list of the wrong element.
        (
            "a host delegation whose kinds are only policy",
            host_delegation("s1", r#"["s1"]"#, r#"["policy"]"#),
            invalid,
            "exactly the kinds",
        ),
        (
            "a host delegation whose scope names another host",
            host_delegation("s1", r#"["s2"]"#, r#"["cert"]"#),
            invalid,
            "exactly its host",
        ),
        // Rule 14.
        (
            "a service URL without a pin",
            Draft::full().edit("services", &format!(r#""coordinator_pin":"{}","#, pin("sha256", 'a')), ""),
            invalid,
            "the coordinator: it has no pin",
        ),
        (
            "a service pin without a URL",
            Draft::full().edit("services", r#","coordinator_url":"https://coordinator.example.test""#, ""),
            invalid,
            "the coordinator: it has no URL",
        ),
        (
            "a service URL in 2 spellings",
            Draft::full().edit("services", "ca.example.test:8443", "ca.example.test:443"),
            invalid,
            "the routine CA: the URL is not a service URL",
        ),
        (
            "a service pin in no spelling of a pin",
            Draft::full().edit("services", &pin("sha256", 'b'), "sha256:xyz"),
            invalid,
            "the routine CA: the pin is not a pin",
        ),
        (
            "a CA pin without its root",
            Draft::full().edit("services", &pin("sha256", 'b'), &pin("ca-sha256", 'c')),
            invalid,
            "the routine CA: a ca-sha256 pin comes with a root",
        ),
        (
            "a console URL that writes the default port",
            Draft::full().edit(
                "services",
                r#","coordinator_pin""#,
                r#","console_url":"https://console.example.test:443","coordinator_pin""#,
            ),
            invalid,
            "the console: the URL is not a service URL",
        ),
        // Rule 15.
        (
            "an envelope under the vendor's CA",
            Draft::full().without("routine_ca_operator"),
            invalid,
            "gets no envelope grant",
        ),
        (
            "a routine grant of a role with sudo under the vendor's CA",
            vendor_with_grants(r#"[{"as":"deploy","on":"*","who":"agent-m"}]"#),
            invalid,
            "an account that has sudo",
        ),
        (
            "a routine grant of a role that has sudo on 1 host under the vendor's CA",
            vendor_with_grants(r#"[{"as":"deploy","on":"s1","who":"agent-m"}]"#)
                .edit("roles", r#""account":"deploy","sudo":["/usr/bin/systemctl restart caddy"],"#, r#""account":"deploy","#)
                .edit("hosts", r#""addrs":["192.0.2.11"],"#, r#""addrs":["192.0.2.11"],"roles":{"deploy":{"account":"deploy","sudo":["/usr/bin/id"]}},"#),
            invalid,
            "an account that has sudo",
        ),
        (
            "a routine grant of a role without sudo whose account a role with sudo has under the vendor's CA",
            vendor_with_grants(r#"[{"as":"pusher","on":"s1","who":"agent-m"}]"#).edit(
                "roles",
                r#""groups":["systemd-journal"]}"#,
                r#""groups":["systemd-journal"]},"pusher":{"account":"svc"},"restart":{"account":"svc","sudo":["/usr/bin/id"]}"#,
            ),
            invalid,
            "an account that has sudo",
        ),
        (
            "a routine grant of 3,601 seconds under the vendor's CA",
            vendor_with_grants(r#"[{"as":"logs","on":"tag:web","ttl_s":3601,"who":"agent-m"}]"#),
            invalid,
            "lifetime is over 3,600",
        ),
    ];
    // Every row runs, so that a change to 1 rule shows each row that it turns red.
    let failures: Vec<String> = rows
        .into_iter()
        .filter_map(|(what, doc, want, detail)| match doc.parse() {
            Ok(_) => Some(format!("{what}: accepted")),
            Err(fault) if fault.reason() == want && fault.detail().contains(detail) => None,
            Err(fault) => Some(format!(
                "{what}: wanted {want:?} with {detail:?}, got {fault}"
            )),
        })
        .collect();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
