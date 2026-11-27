//! `decode` of the read and call tokens (readauth.md), driven with the raw stdin bytes that the helper reads, through
//! the public entry point only.
//!
//! The corpus in `testvectors/` holds no token, so each document is built here as canonical JSON, apart from the
//! decoder. The Go-built vectors of #374 will replace these bytes.
// A table is 1 list of documents, which rustfmt spreads over several lines for each row.
#![allow(clippy::too_many_lines)]

mod common;
mod stdin;

use std::fs;

use sha2::{Digest, Sha256};
use tlmaccess_decode::canonical::Reason;
use tlmaccess_decode::{
    Context, Decoded, KeyLine, KeyRole, PolicyHead, Refusal, StoredFault, Subcommand, decode,
};

const READ: &str = "tlmaccess-read";
const CALL: &str = "tlmaccess-call";

const TENANT: &str = "01234567-89ab-cdef-0123-456789abcdef";
const SERVICE: &str = "https://coord.example.org:8443";
const LIST_RECORDS: &str = "/tilism.access.owner.v1.OwnerService/ListRecords";
const DENY_REQUEST: &str = "/tilism.access.owner.v1.OwnerService/DenyRequest";
/// 2023-11-14 22:13:20 UTC.
const ISSUED: i64 = 1_700_000_000;
/// 9999-12-31 23:59:59 UTC, the last second that the owner can be shown.
const LAST_SECOND: i64 = 253_402_300_799;

const AUDIENCE_WHY: &str = "the audience is not a tenant, a service URL and a pin";
const PROCEDURE_WHY: &str = "the procedure is not a Connect procedure name";
const BODY_WHY: &str = "the body is not a SHA-256 hash";
const LIFETIME_WHY: &str = "the lifetime is not 1 to 300 seconds";
const KEY_WHY: &str = "the key is not the fingerprint of the key of this call";
const AHEAD_WHY: &str = "the token starts more than 30 seconds from now";
const ENDED_WHY: &str = "the token has already ended";
const UNKNOWN_TENANT_WHY: &str =
    "this device knows no tenant, so the read key signs no token that it cannot bind to one";
const OTHER_TENANT_WHY: &str = "the audience is for another tenant than this device's";
const DISAGREE_WHY: &str = "the tenant ID of this device is not the tenant of the stored policy, so no token can be signed";

/// The tenant of another deployment, in the spelling of an audience.
const OTHER_TENANT: &str = "fedcba98-7654-3210-fedc-ba9876543210";
/// The tenant of the corpus's `policy-accept-base`.
const CORPUS_TENANT: &str = "0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74";
/// A host name, which no format takes as a tenant.
const HOST_NAME: &str = "a1.example.test";

fn pin() -> String {
    format!("sha256:{}", "ab".repeat(32))
}

fn body_hash() -> String {
    format!("sha256:{}", "cd".repeat(32))
}

fn key(file: &str) -> KeyLine {
    let line = fs::read_to_string(format!(
        "{}/../../../testvectors/keys/{file}.pub",
        env!("CARGO_MANIFEST_DIR")
    ))
    .expect("a corpus key");
    KeyLine::parse(line.trim()).expect("a corpus key line")
}

fn fingerprint(file: &str) -> String {
    key(file).fingerprint()
}

/// The claims of a token, which [`Token::json`] writes as the canonical JSON that a signer writes.
#[derive(Clone)]
struct Token {
    aud: String,
    body: Option<String>,
    exp: i64,
    iat: i64,
    key: String,
    proc: String,
}

impl Token {
    /// A read token that is valid for 5 minutes and names the key of the test's context.
    fn read() -> Self {
        Self {
            aud: format!("{TENANT} {SERVICE} {}", pin()),
            body: None,
            exp: ISSUED + 300,
            iat: ISSUED,
            key: fingerprint("ed25519"),
            proc: LIST_RECORDS.to_owned(),
        }
    }

    fn call() -> Self {
        Self {
            body: Some(body_hash()),
            ..Self::read()
        }
    }

    fn lasting(self, iat: i64, seconds: i64) -> Self {
        Self {
            iat,
            exp: iat + seconds,
            ..self
        }
    }

    fn json(&self) -> String {
        let body = self
            .body
            .as_ref()
            .map_or_else(String::new, |hash| format!(r#""body":"{hash}","#));
        format!(
            r#"{{"aud":"{}",{body}"exp":{},"iat":{},"key":"{}","proc":"{}"}}"#,
            self.aud, self.exp, self.iat, self.key, self.proc
        )
    }
}

/// Signs at the helper's clock `now`, on a device enrolled in `TENANT`, which the read key needs to sign any token.
fn sign_at(now: i64, role: KeyRole, namespace: &str, document: &str) -> Result<Decoded, Refusal> {
    let context = Context::new(role, &key("ed25519"), now)
        .with_tenant(TENANT)
        .expect("a tenant ID");
    decode(
        Subcommand::Sign {
            message_stdin: true,
        },
        &context,
        &stdin::stdin(namespace, document.as_bytes()),
    )
}

/// Signs at the moment that the tokens of this file are issued, which their windows contain.
fn sign(role: KeyRole, namespace: &str, document: &str) -> Result<Decoded, Refusal> {
    sign_at(ISSUED, role, namespace, document)
}

fn details(decoded: &Decoded) -> Vec<(&str, &str)> {
    decoded
        .description()
        .details()
        .iter()
        .map(|detail| (detail.label(), detail.value()))
        .collect()
}

#[test]
fn a_read_token_is_described_by_its_procedure_service_and_window_for_either_key() {
    let document = Token::read().json();
    let admin = sign(KeyRole::Admin, READ, &document).expect("the admin key signs a read token");
    let decoded = sign(KeyRole::Read, READ, &document).expect("the read key signs a read token");
    assert_eq!(admin, decoded);

    let description = decoded.description();
    assert_eq!(description.reason(), "read from your coordination service");
    assert_eq!(description.kind(), "Read token");
    assert_eq!(
        description.headlines()[0],
        format!(
            "This signs a token that lets whoever holds it call {LIST_RECORDS} at the coordination service \
             below, as a read, until 2023-11-14 22:18:20 UTC."
        )
    );
    assert_eq!(description.change(), None);
    assert_eq!(
        details(&decoded),
        [
            ("procedure", LIST_RECORDS),
            ("service", SERVICE),
            ("tenant", TENANT),
            ("pin", pin().as_str()),
            ("signed by", fingerprint("ed25519").as_str()),
            ("issued", "2023-11-14 22:13:20 UTC"),
            ("expires", "2023-11-14 22:18:20 UTC"),
            ("lifetime", "5 minutes"),
        ]
    );
    let [to_sign] = decoded.to_sign() else {
        panic!("a token signs 1 thing: {:?}", decoded.to_sign());
    };
    assert_eq!(to_sign.namespace(), Some(READ));
    assert_eq!(to_sign.bytes(), stdin::preimage(READ, document.as_bytes()));
}

#[test]
fn a_call_token_is_described_by_its_procedure_service_and_body_hash() {
    let document = Token::call().json();
    let decoded = sign(KeyRole::Read, CALL, &document).expect("a call token decodes");

    let description = decoded.description();
    assert_eq!(
        description.reason(),
        "make a call to your coordination service"
    );
    assert_eq!(description.kind(), "Call token");
    assert_eq!(
        description.headlines()[0],
        format!(
            "This signs a token that lets whoever holds it call {LIST_RECORDS} at the coordination service \
             below, with 1 request body only, until 2023-11-14 22:18:20 UTC."
        )
    );
    assert_eq!(
        description.change(),
        Some(
            format!(
                "Calls {LIST_RECORDS} with the body whose hash is {}.",
                body_hash()
            )
            .as_str()
        )
    );
    assert_eq!(
        details(&decoded),
        [
            ("procedure", LIST_RECORDS),
            ("service", SERVICE),
            ("tenant", TENANT),
            ("pin", pin().as_str()),
            ("body hash", body_hash().as_str()),
            ("signed by", fingerprint("ed25519").as_str()),
            ("issued", "2023-11-14 22:13:20 UTC"),
            ("expires", "2023-11-14 22:18:20 UTC"),
            ("lifetime", "5 minutes"),
        ]
    );
    let [to_sign] = decoded.to_sign() else {
        panic!("a token signs 1 thing: {:?}", decoded.to_sign());
    };
    assert_eq!(to_sign.namespace(), Some(CALL));
    assert_eq!(to_sign.bytes(), stdin::preimage(CALL, document.as_bytes()));
}

#[test]
fn a_denial_is_described_as_a_call_of_deny_request_with_the_hash_of_its_body() {
    let denial = Token {
        proc: DENY_REQUEST.to_owned(),
        ..Token::call()
    };
    let decoded = sign(KeyRole::Admin, CALL, &denial.json()).expect("a denial decodes");

    let description = decoded.description();
    assert_eq!(description.kind(), "Call token");
    assert_eq!(
        description.change(),
        Some(
            format!(
                "Calls {DENY_REQUEST} with the body whose hash is {}.",
                body_hash()
            )
            .as_str()
        )
    );
    assert_eq!(details(&decoded)[0], ("procedure", DENY_REQUEST));
    assert!(description.headlines()[0].contains(DENY_REQUEST));
}

#[test]
fn a_document_that_breaks_a_rule_is_refused_with_the_rule() {
    let spaced = Token::read().json().replace(r#""aud":"#, r#""aud": "#);
    let string_time = Token::read()
        .json()
        .replace(r#""exp":1700000300"#, r#""exp":"1700000300""#);
    let longest = |token: Token| Token {
        aud: "a".repeat(224),
        proc: "p".repeat(224),
        ..token
    };
    let with_aud = |aud: &str| Token {
        aud: aud.to_owned(),
        ..Token::read()
    };
    let upper_tenant = TENANT.to_uppercase();
    let cases = [
        (
            "a read document with a body",
            READ,
            Token::call().json(),
            Reason::UnknownField.text(),
        ),
        (
            "a call document with no body",
            CALL,
            Token::read().json(),
            Reason::MissingField.text(),
        ),
        (
            "a space after a colon",
            READ,
            spaced,
            Reason::NotCanonical.text(),
        ),
        (
            "a time that is a string",
            READ,
            string_time,
            Reason::FieldType.text(),
        ),
        (
            "an audience of 225 bytes",
            READ,
            with_aud(&"a".repeat(225)).json(),
            Reason::Limit.text(),
        ),
        (
            "a read document of 561 bytes",
            READ,
            longest(Token::read()).json(),
            Reason::Limit.text(),
        ),
        (
            "a call document of 642 bytes",
            CALL,
            longest(Token::call()).json(),
            Reason::Limit.text(),
        ),
        // The grammar's own rows are in names.rs. This shows that the refusal is wired.
        (
            "a tenant in upper case",
            READ,
            with_aud(&format!("{upper_tenant} {SERVICE} {}", pin())).json(),
            AUDIENCE_WHY,
        ),
        (
            "a service name with no dot in the procedure",
            READ,
            Token {
                proc: "/Service/Method".to_owned(),
                ..Token::read()
            }
            .json(),
            PROCEDURE_WHY,
        ),
        (
            "a body hash of 63 digits",
            CALL,
            Token {
                body: Some(format!("sha256:{}", "c".repeat(63))),
                ..Token::call()
            }
            .json(),
            BODY_WHY,
        ),
        (
            "a lifetime of 0",
            READ,
            Token::read().lasting(ISSUED, 0).json(),
            LIFETIME_WHY,
        ),
        (
            "a lifetime of 301 seconds",
            READ,
            Token::read().lasting(ISSUED, 301).json(),
            LIFETIME_WHY,
        ),
        (
            "an end before the start",
            READ,
            Token::read().lasting(ISSUED, -1).json(),
            LIFETIME_WHY,
        ),
        (
            "the key claim of another key",
            READ,
            Token {
                key: fingerprint("ed25519-other"),
                ..Token::read()
            }
            .json(),
            KEY_WHY,
        ),
        (
            "a key claim that is not a fingerprint",
            READ,
            Token {
                key: "SHA256:x".to_owned(),
                ..Token::read()
            }
            .json(),
            KEY_WHY,
        ),
    ];
    for (name, namespace, document, why) in cases {
        assert_eq!(
            sign(KeyRole::Read, namespace, &document),
            Err(Refusal::Malformed { namespace, why }),
            "{name}"
        );
    }
}

/// The verifier's bounds on `iat` and `exp` at its clock (readauth.md:160), which the read key's silent signature is
/// held to. Each token is issued at the clock's second `ISSUED`, so only the edges decide.
#[test]
fn a_token_that_starts_over_30_seconds_ahead_or_has_ended_is_refused_for_either_key() {
    let cases = [
        (
            "an issue time 30 seconds ahead",
            KeyRole::Read,
            Token::read().lasting(ISSUED + 30, 300),
            None,
        ),
        (
            "an issue time 31 seconds ahead",
            KeyRole::Read,
            Token::read().lasting(ISSUED + 31, 300),
            Some(AHEAD_WHY),
        ),
        (
            "an issue time a year ahead, for the admin key",
            KeyRole::Admin,
            Token::call().lasting(ISSUED + 31_536_000, 300),
            Some(AHEAD_WHY),
        ),
        (
            "an end 1 second ahead",
            KeyRole::Read,
            Token::read().lasting(ISSUED - 299, 300),
            None,
        ),
        (
            "an end at the clock",
            KeyRole::Read,
            Token::read().lasting(ISSUED - 300, 300),
            Some(ENDED_WHY),
        ),
    ];
    // Every row runs, so that a failure names all the rows that a changed comparison breaks.
    let wrong: Vec<&str> = cases
        .into_iter()
        .filter_map(|(name, role, token, refused)| {
            let namespace = if token.body.is_some() { CALL } else { READ };
            let got = sign(role, namespace, &token.json());
            let wanted = refused.map_or(got.is_ok(), |why| {
                got == Err(Refusal::Malformed { namespace, why })
            });
            (!wanted).then_some(name)
        })
        .collect();
    assert!(wrong.is_empty(), "rows that went wrong: {wrong:?}");
}

/// readauth.md gives the lifetime as the only limit on the times, so a token with a time outside the calendar of 4
/// digits decodes, and the owner reads that time as its seconds, in the details and in the headline.
#[test]
fn the_edges_of_the_lifetime_and_the_calendar_decode() {
    let cases = [
        (
            "a lifetime of 1 second",
            Token::read().lasting(ISSUED, 1),
            [
                ("expires", "2023-11-14 22:13:21 UTC"),
                ("lifetime", "1 second"),
            ],
        ),
        (
            "a lifetime of 300 seconds",
            Token::read().lasting(ISSUED, 300),
            [
                ("expires", "2023-11-14 22:18:20 UTC"),
                ("lifetime", "5 minutes"),
            ],
        ),
        (
            "an issue time at the epoch",
            Token::read().lasting(0, 300),
            [
                ("issued", "1970-01-01 00:00:00 UTC"),
                ("expires", "1970-01-01 00:05:00 UTC"),
            ],
        ),
        (
            "an end at the last second of the year 9999",
            Token::read().lasting(LAST_SECOND - 300, 300),
            [
                ("expires", "9999-12-31 23:59:59 UTC"),
                ("lifetime", "5 minutes"),
            ],
        ),
        (
            "an issue time before 1970",
            Token::read().lasting(-100, 200),
            [
                ("issued", "100 s before 1970"),
                ("expires", "1970-01-01 00:01:40 UTC"),
            ],
        ),
        (
            "an end after the year 9999",
            Token::read().lasting(LAST_SECOND - 100, 300),
            [
                ("issued", "9999-12-31 23:58:19 UTC"),
                ("expires", "253402300999 s after 1970, past the year 9999"),
            ],
        ),
    ];
    for (name, token, wanted) in cases {
        let decoded = sign_at(token.iat, KeyRole::Read, READ, &token.json())
            .unwrap_or_else(|refusal| panic!("{name}: {refusal}"));
        let rows = details(&decoded);
        for row in wanted {
            assert!(rows.contains(&row), "{name}: {row:?} is not in {rows:?}");
        }
        let (_, expires) = rows
            .iter()
            .find(|(label, _)| *label == "expires")
            .expect("every token has an end");
        let headline = decoded.description().headlines()[0];
        assert!(
            headline.ends_with(&format!("until {expires}.")),
            "{name}: {headline}"
        );
    }
}

#[test]
fn the_largest_legal_documents_decode_within_the_caps_of_each_kind() {
    let service = format!("https://{}.{}.com", "a".repeat(50), "a".repeat(52));
    let aud = format!("{TENANT} {service} {}", pin());
    let procedure = format!("/pkg.{}/{}", "s".repeat(60), "m".repeat(62));
    assert_eq!((aud.len(), procedure.len()), (224, 128));
    for (namespace, token, at_least) in [
        (READ, Token::read(), 0),
        // A call token that a read token's cap of 512 bytes would refuse.
        (CALL, Token::call(), 513),
    ] {
        let document = Token {
            aud: aud.clone(),
            proc: procedure.clone(),
            ..token
        }
        .json();
        assert!(
            document.len() >= at_least,
            "{namespace}: {}",
            document.len()
        );
        sign(KeyRole::Read, namespace, &document)
            .unwrap_or_else(|refusal| panic!("{namespace}: {refusal}"));
    }
}

/// The corpus's `policy-accept-base` with `tenant` as its tenant, which is the stored policy of the audience tests.
fn head_of_tenant(tenant: &str) -> PolicyHead {
    let path = common::corpus().join("policydoc/msg/policy-accept-base.json");
    let base = fs::read_to_string(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    assert!(
        base.contains(CORPUS_TENANT),
        "the corpus policy no longer names {CORPUS_TENANT}"
    );
    let text = base.replace(CORPUS_TENANT, tenant);
    PolicyHead::new(1, &Sha256::digest(text.as_bytes()), text.into_bytes()).expect("a 32-byte hash")
}

/// What a row of the audience table wants of a token.
enum Want {
    Signs,
    /// The `Malformed` refusal of the token's own namespace, with this sentence.
    Why(&'static str),
    Refusal(Refusal),
    /// The stored policy is refused for a name, as the policy reader refuses a tenant that is no tenant ID.
    StoredName,
}

/// A token's audience is held to the tenant of the stored policy when there is one, and otherwise to the tenant ID of
/// the device (readauth.md:158, and policydoc.md's `tenant`). Its service is never held, so every row's token names a
/// service that the stored policy does not. With neither, the read key, which signs with no prompt, signs nothing, and the
/// admin key, whose tokens the owner approves, is held to the grammar only. Every row runs, so that a failure names every
/// row that a changed guard breaks.
#[test]
fn a_token_is_signed_only_for_the_tenant_of_the_stored_policy_or_of_the_device() {
    let rows = [
        (
            "neither, the admin key: only the grammar holds, because the owner approves the token",
            KeyRole::Admin,
            None,
            None,
            OTHER_TENANT,
            Want::Signs,
        ),
        (
            "neither, the read key: a device that knows no tenant signs nothing without a prompt",
            KeyRole::Read,
            None,
            None,
            OTHER_TENANT,
            Want::Why(UNKNOWN_TENANT_WHY),
        ),
        (
            "the device's tenant ID alone: its tenant",
            KeyRole::Read,
            Some(TENANT),
            None,
            TENANT,
            Want::Signs,
        ),
        (
            "the device's tenant ID alone: another tenant",
            KeyRole::Read,
            Some(TENANT),
            None,
            OTHER_TENANT,
            Want::Why(OTHER_TENANT_WHY),
        ),
        (
            "the stored policy alone: its tenant",
            KeyRole::Read,
            None,
            Some(head_of_tenant(TENANT)),
            TENANT,
            Want::Signs,
        ),
        (
            "the stored policy alone: another tenant",
            KeyRole::Read,
            None,
            Some(head_of_tenant(TENANT)),
            OTHER_TENANT,
            Want::Why(OTHER_TENANT_WHY),
        ),
        (
            "both, the same tenant",
            KeyRole::Read,
            Some(TENANT),
            Some(head_of_tenant(TENANT)),
            TENANT,
            Want::Signs,
        ),
        (
            "both, 2 tenants: refused even for the stored policy's tenant",
            KeyRole::Read,
            Some(OTHER_TENANT),
            Some(head_of_tenant(TENANT)),
            TENANT,
            Want::Why(DISAGREE_WHY),
        ),
        (
            "a stored policy whose tenant is not a tenant ID",
            KeyRole::Read,
            None,
            Some(head_of_tenant(HOST_NAME)),
            TENANT,
            Want::StoredName,
        ),
        (
            "a stored policy that does not hash to its hash",
            KeyRole::Read,
            None,
            Some(PolicyHead::new(1, &[0; 32], b"{}".to_vec()).expect("a 32-byte hash")),
            TENANT,
            Want::Refusal(Refusal::StoredPolicy(StoredFault::HashMismatch)),
        ),
    ];
    let mut wrong = Vec::new();
    for (name, role, enrolled, head, aud_tenant, want) in rows {
        for (namespace, token) in [(READ, Token::read()), (CALL, Token::call())] {
            let mut context = Context::new(role, &key("ed25519"), ISSUED);
            if let Some(head) = head.clone() {
                context = context.with_policy(head);
            }
            if let Some(id) = enrolled {
                context = context.with_tenant(id).expect("a tenant ID");
            }
            let document = Token {
                aud: format!("{aud_tenant} {SERVICE} {}", pin()),
                ..token
            }
            .json();
            let got = decode(
                Subcommand::Sign {
                    message_stdin: true,
                },
                &context,
                &stdin::stdin(namespace, document.as_bytes()),
            )
            .map(drop);
            let held = match &want {
                Want::Signs => got == Ok(()),
                Want::Why(why) => got == Err(Refusal::Malformed { namespace, why }),
                Want::Refusal(refusal) => got == Err(refusal.clone()),
                Want::StoredName => {
                    matches!(&got, Err(Refusal::StoredPolicy(StoredFault::Document(fault)))
                    if fault.reason().name() == "Name")
                }
            };
            if !held {
                wrong.push(format!("{name} ({namespace})"));
            }
        }
    }
    assert!(wrong.is_empty(), "rows that went wrong: {wrong:#?}");
}

/// A tenant ID that is no UUID in the spelling of an audience is a refusal at the call, and is never read as no tenant,
/// which would let every token through. `tests/names.rs` holds the grammar itself.
#[test]
fn a_tenant_id_that_is_not_a_lower_case_uuid_is_refused_when_it_is_set() {
    let context = Context::new(KeyRole::Read, &key("ed25519"), ISSUED);
    assert_eq!(context.tenant(), None);
    assert_eq!(
        context.clone().with_tenant(HOST_NAME).map(drop),
        Err(Refusal::TenantId)
    );
    let set = context.with_tenant(TENANT).expect("a UUID");
    assert_eq!(set.tenant(), Some(TENANT));
}
