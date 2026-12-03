//! `decode` of the sign-in method change document (signin.md, "The sign-in method change document"), driven with the raw
//! stdin bytes that the helper reads, through the public entry point only.
//!
//! The corpus in `testvectors/` holds no method change, so the documents are built here as canonical JSON, apart from
//! the decoder, from the examples of signin.md, whose bytes the first test holds to the hashes that signin.md gives. The
//! signing key is the corpus's `ed25519` key, and the stored policy is the corpus's `policy-accept-base`, which lists it
//! as an admin key, with the examples' tenant.
// A table is 1 list of documents, which rustfmt spreads over several lines for each row.
#![allow(clippy::too_many_lines)]

mod common;
mod stdin;

use std::fs;

use sha2::{Digest, Sha256};
use tlmaccess_decode::{
    Context, Decoded, KeyLine, KeyRole, PolicyHead, Refusal, Subcommand, decode,
};

const SIGNIN_METHOD: &str = "tlmaccess-signin-method";

// The values of signin.md's examples, which are those of readauth.md's worked example.
const TENANT: &str = "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77";
/// What a screen shows of `TENANT`: its first 8 hex digits.
const ACCOUNT_NAME: &str = "0b9c7a0e";
const SERVICE: &str = "https://coordinator.example.com:8443";
const ISSUED: i64 = 1_800_000_000;
const GOOGLE_SUBJECT: &str = "110169484474386276334";
const CREDENTIAL: &str = "AAECAwQFBgcICQoLDA0ODw";
const KEY_HASH: &str = "sha256:dbe9294bd0f0c2a9d0fec4885af43d4726b4447ade7d23d9e42849542af5a881";
/// signin.md's add of a Google identity, byte for byte.
const GOOGLE_ADD: &str = r#"{"aud":"0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77 https://coordinator.example.com:8443 sha256:abababababababababababababababababababababababababababababababab","change":"5f2b8c1d9e7a4036b1c2d3e4f5a69788","email":"owner@example.com","exp":1800000300,"iat":1800000000,"op":"add","provider":"google","subject":"110169484474386276334"}"#;
const GOOGLE_ADD_SHA256: &str = "4b92d785b966ccd4f145aab3c2594c19bf4ec40104a2eafcee556191f6be7ba7";
/// signin.md's removal of a passkey, byte for byte.
const PASSKEY_REMOVE: &str = r#"{"aud":"0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77 https://coordinator.example.com:8443 sha256:abababababababababababababababababababababababababababababababab","change":"c0ffee00c0ffee00c0ffee00c0ffee00","credential":"AAECAwQFBgcICQoLDA0ODw","exp":1800000300,"iat":1800000000,"key_hash":"sha256:dbe9294bd0f0c2a9d0fec4885af43d4726b4447ade7d23d9e42849542af5a881","op":"remove","provider":"passkey"}"#;
const PASSKEY_REMOVE_SHA256: &str =
    "d2fea19f5d0f834dda11719ce38bd7e381a320a60edbfd31c308ccd1414c952b";

/// The tenant of the corpus's `policy-accept-base`, which `stored` replaces.
const CORPUS_TENANT: &str = "0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74";

const GOOGLE_LINE: &str = "Google verified this account, as your coordination service reports it.";
const APPLE_LINE: &str = "Apple verified this account, as your coordination service reports it.";
const GITHUB_LINE: &str = "GitHub verified this account, as your coordination service reports it.";
const PASSKEY_VALUES: &str = "The passkey has no email or login. Your coordination service registered this passkey and reports it.";
/// signin.md's relay line, word for word.
const RELAY_LINE: &str = "This is a relay address that hides the real one. Check it against the relay addresses in your Apple ID settings.";

fn pin() -> String {
    format!("sha256:{}", "ab".repeat(32))
}

fn key() -> KeyLine {
    KeyLine::parse(&common::corpus_key("ed25519")).expect("the corpus's ed25519 key")
}

/// The corpus's `policy-accept-base` with the examples' tenant.
fn stored() -> PolicyHead {
    let path = common::corpus().join("policydoc/msg/policy-accept-base.json");
    let base = fs::read_to_string(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    assert!(
        base.contains(CORPUS_TENANT),
        "the corpus policy no longer names {CORPUS_TENANT}"
    );
    let text = base.replace(CORPUS_TENANT, TENANT);
    PolicyHead::new(1, &Sha256::digest(text.as_bytes()), text.into_bytes()).expect("a 32-byte hash")
}

/// The claims of a document, which [`Document::json`] writes as the canonical JSON that a device writes, leaving out each
/// optional field that is `None`.
#[derive(Clone)]
struct Document {
    aud: String,
    change: String,
    credential: Option<String>,
    email: Option<String>,
    exp: i64,
    iat: i64,
    key_hash: Option<String>,
    login: Option<String>,
    op: String,
    provider: Option<String>,
    subject: Option<String>,
}

impl Document {
    /// A document of `op` with no method and the examples' audience and times.
    fn toggle(op: &str) -> Self {
        Self {
            aud: format!("{TENANT} {SERVICE} {}", pin()),
            change: "5f2b8c1d9e7a4036b1c2d3e4f5a69788".to_owned(),
            credential: None,
            email: None,
            exp: ISSUED + 300,
            iat: ISSUED,
            key_hash: None,
            login: None,
            op: op.to_owned(),
            provider: None,
            subject: None,
        }
    }

    /// An identity of `provider` with `subject`.
    fn identity(op: &str, provider: &str, subject: &str) -> Self {
        Self {
            provider: Some(provider.to_owned()),
            subject: Some(subject.to_owned()),
            ..Self::toggle(op)
        }
    }

    fn google_add() -> Self {
        Self {
            email: Some("owner@example.com".to_owned()),
            ..Self::identity("add", "google", GOOGLE_SUBJECT)
        }
    }

    fn passkey(op: &str) -> Self {
        Self {
            change: "c0ffee00c0ffee00c0ffee00c0ffee00".to_owned(),
            credential: Some(CREDENTIAL.to_owned()),
            key_hash: Some(KEY_HASH.to_owned()),
            provider: Some("passkey".to_owned()),
            ..Self::toggle(op)
        }
    }

    fn json(&self) -> String {
        let quoted = |value: &str| format!("\"{value}\"");
        let members = [
            ("aud", Some(quoted(&self.aud))),
            ("change", Some(quoted(&self.change))),
            ("credential", self.credential.as_deref().map(quoted)),
            ("email", self.email.as_deref().map(quoted)),
            ("exp", Some(self.exp.to_string())),
            ("iat", Some(self.iat.to_string())),
            ("key_hash", self.key_hash.as_deref().map(quoted)),
            ("login", self.login.as_deref().map(quoted)),
            ("op", Some(quoted(&self.op))),
            ("provider", self.provider.as_deref().map(quoted)),
            ("subject", self.subject.as_deref().map(quoted)),
        ];
        let written: Vec<String> = members
            .into_iter()
            .filter_map(|(name, value)| value.map(|value| format!("\"{name}\":{value}")))
            .collect();
        format!("{{{}}}", written.join(","))
    }
}

/// What a device holds besides its key.
#[derive(Clone, Copy)]
enum Holds {
    StoredPolicy,
    Nothing,
}

/// Signs `document` with the corpus's `ed25519` admin key at the clock `now`, on a device that `holds` what it says.
fn sign(now: i64, holds: Holds, document: &str) -> Result<Decoded, Refusal> {
    let key = key();
    let context = Context::new(KeyRole::Admin, &key, now);
    let context = match holds {
        Holds::StoredPolicy => context.with_policy(stored()),
        Holds::Nothing => context,
    };
    decode(
        Subcommand::Sign {
            message_stdin: true,
        },
        &context,
        &stdin::stdin(SIGNIN_METHOD, document.as_bytes()),
    )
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
fn the_examples_of_signin_md_are_described_by_their_method_and_their_account() {
    assert_eq!(Document::google_add().json(), GOOGLE_ADD);
    assert_eq!(Document::passkey("remove").json(), PASSKEY_REMOVE);
    for (document, hash, bytes) in [
        (GOOGLE_ADD, GOOGLE_ADD_SHA256, 326),
        (PASSKEY_REMOVE, PASSKEY_REMOVE_SHA256, 391),
    ] {
        assert_eq!(document.len(), bytes);
        assert_eq!(
            common::hash_text(document.as_bytes()),
            format!("sha256:{hash}")
        );
    }
    let fingerprint = common::fingerprint(&common::corpus_key("ed25519"));
    let pin = pin();
    let times = [
        ("signed by", fingerprint.as_str()),
        ("issued", "2027-01-15 08:00:00 UTC"),
        ("expires", "2027-01-15 08:05:00 UTC"),
        ("lifetime", "5 minutes"),
    ];
    let audience = [
        ("service", SERVICE),
        ("tenant", ACCOUNT_NAME),
        ("pin", pin.as_str()),
    ];

    let decoded = sign(ISSUED, Holds::StoredPolicy, GOOGLE_ADD).expect("the Google add decodes");
    let description = decoded.description();
    assert_eq!(
        description.reason(),
        "let a Google account sign in to your console"
    );
    assert_eq!(description.kind(), "Sign-in method change");
    assert_eq!(
        description.headlines(),
        ["Let a Google account sign in to your console"]
    );
    assert_eq!(
        description.change(),
        Some(format!("The account is owner@example.com at Google. {GOOGLE_LINE}").as_str())
    );
    let mut want = vec![
        ("provider", "Google"),
        ("subject", GOOGLE_SUBJECT),
        ("change ID", "5f2b8c1d9e7a4036b1c2d3e4f5a69788"),
    ];
    want.extend(audience);
    want.extend(times);
    assert_eq!(details(&decoded), want);
    let [to_sign] = decoded.to_sign() else {
        panic!("a change signs 1 thing: {:?}", decoded.to_sign());
    };
    assert_eq!(to_sign.namespace(), Some(SIGNIN_METHOD));
    assert_eq!(
        to_sign.bytes(),
        stdin::preimage(SIGNIN_METHOD, GOOGLE_ADD.as_bytes())
    );

    let decoded =
        sign(ISSUED, Holds::StoredPolicy, PASSKEY_REMOVE).expect("the passkey removal decodes");
    let description = decoded.description();
    assert_eq!(
        description.headlines(),
        ["Stop a passkey signing in to your console"]
    );
    assert_eq!(description.change(), Some(PASSKEY_VALUES));
    let mut want = vec![
        ("provider", "passkey"),
        ("credential ID", CREDENTIAL),
        ("key hash", KEY_HASH),
        ("change ID", "c0ffee00c0ffee00c0ffee00c0ffee00"),
    ];
    want.extend(audience);
    want.extend(times);
    assert_eq!(details(&decoded), want);
}

/// 1 row for each accepted shape that the examples are not, with its headline and its open values, and the rows of the
/// tenant that is open when nothing held it and of the relay line, which signin.md's list gives only for Apple.
#[test]
fn each_shape_of_a_change_opens_with_its_headline_and_shows_its_account() {
    let relay = "x@privaterelay.appleid.com".to_owned();
    let rows = [
        (
            "an Apple add at a relay address",
            Holds::StoredPolicy,
            Document {
                email: Some(relay.clone()),
                ..Document::identity("add", "apple", "001234.abcdef")
            },
            "Let an Apple account sign in to your console",
            Some(format!(
                "The account is x@privaterelay.appleid.com at Apple. {RELAY_LINE} {APPLE_LINE}"
            )),
        ),
        (
            "an Apple add at an address that is no relay",
            Holds::StoredPolicy,
            Document {
                email: Some("x@example.com".to_owned()),
                ..Document::identity("add", "apple", "001234.abcdef")
            },
            "Let an Apple account sign in to your console",
            Some(format!(
                "The account is x@example.com at Apple. {APPLE_LINE}"
            )),
        ),
        (
            "a GitHub add with a login",
            Holds::StoredPolicy,
            Document {
                login: Some("octo-cat".to_owned()),
                ..Document::identity("add", "github", "583231")
            },
            "Let a GitHub account sign in to your console",
            Some(format!("The account is @octo-cat at GitHub. {GITHUB_LINE}")),
        ),
        (
            "a passkey add",
            Holds::StoredPolicy,
            Document::passkey("add"),
            "Let a passkey sign in to your console",
            Some(PASSKEY_VALUES.to_owned()),
        ),
        (
            "a Google removal at Apple's relay domain, which is no relay of Google's",
            Holds::StoredPolicy,
            Document {
                email: Some(relay),
                ..Document::identity("remove", "google", GOOGLE_SUBJECT)
            },
            "Stop a Google account signing in to your console",
            Some(format!(
                "The account is x@privaterelay.appleid.com at Google. {GOOGLE_LINE}"
            )),
        ),
        (
            "an Apple removal with no email",
            Holds::StoredPolicy,
            Document::identity("remove", "apple", "001234.abcdef"),
            "Stop an Apple account signing in to your console",
            Some(format!(
                "The account at Apple has no email or login. {APPLE_LINE}"
            )),
        ),
        (
            "a GitHub removal with no login",
            Holds::StoredPolicy,
            Document::identity("remove", "github", "583231"),
            "Stop a GitHub account signing in to your console",
            Some(format!(
                "The account at GitHub has no email or login. {GITHUB_LINE}"
            )),
        ),
        (
            "the provider methods turned off",
            Holds::StoredPolicy,
            Document::toggle("disable-providers"),
            "Turn off sign-in with Google, GitHub and Apple for your console",
            None,
        ),
        (
            "the provider methods turned on",
            Holds::StoredPolicy,
            Document::toggle("enable-providers"),
            "Turn on sign-in with Google, GitHub and Apple for your console",
            None,
        ),
        (
            "a device that holds no policy and no tenant shows the tenant open",
            Holds::Nothing,
            Document::google_add(),
            "Let a Google account sign in to your console",
            Some(format!(
                "Your account's tenant is {ACCOUNT_NAME}. The account is owner@example.com at Google. {GOOGLE_LINE}"
            )),
        ),
    ];
    for (name, holds, document, headline, values) in rows {
        let decoded =
            sign(ISSUED, holds, &document.json()).unwrap_or_else(|why| panic!("{name}: {why}"));
        let description = decoded.description();
        assert_eq!(description.headlines(), [headline], "{name}");
        assert_eq!(description.change(), values.as_deref(), "{name}");
    }
}

/// 1 row for each guard of the describer: the field sets, the grammars, the size, the times and the tenant. A device
/// with a stored policy of the examples' tenant signs every row.
#[test]
fn a_change_that_breaks_a_rule_of_signin_md_is_refused_with_the_rule() {
    const FIELDS_WHY: &str =
        "the fields are not 1 of the sets that signin.md allows for its op and provider";
    let google = Document::google_add;
    // A Google add whose subject fills it to 2,048 bytes, and a byte that is no JSON after it.
    let at_limit = Document {
        subject: Some("1".repeat(2048 - GOOGLE_ADD.len() + GOOGLE_SUBJECT.len())),
        ..google()
    }
    .json();
    assert_eq!(at_limit.len(), 2048);
    let over_limit = format!("{at_limit}x");
    let rows = [
        (
            "a toggle that names a provider identity",
            ISSUED,
            Document {
                provider: Some("google".to_owned()),
                subject: Some(GOOGLE_SUBJECT.to_owned()),
                ..Document::toggle("disable-providers")
            }
            .json(),
            FIELDS_WHY,
        ),
        (
            "a Google add with a login",
            ISSUED,
            Document {
                login: Some("octo-cat".to_owned()),
                ..google()
            }
            .json(),
            FIELDS_WHY,
        ),
        (
            "a passkey add with no key_hash",
            ISSUED,
            Document {
                key_hash: None,
                ..Document::passkey("add")
            }
            .json(),
            FIELDS_WHY,
        ),
        (
            "an op that signin.md does not give",
            ISSUED,
            Document {
                op: "rename".to_owned(),
                ..google()
            }
            .json(),
            FIELDS_WHY,
        ),
        (
            "a provider that signin.md does not give",
            ISSUED,
            Document {
                provider: Some("microsoft".to_owned()),
                ..google()
            }
            .json(),
            FIELDS_WHY,
        ),
        (
            "a GitHub subject with a leading zero",
            ISSUED,
            Document::identity("add", "github", "0123").json(),
            "the subject is not a subject of its provider",
        ),
        (
            "an email with 2 @",
            ISSUED,
            Document {
                email: Some("owner@@example.com".to_owned()),
                ..google()
            }
            .json(),
            "the email is not 3 to 254 printable ASCII bytes with exactly 1 @ inside",
        ),
        (
            "a login of 40 characters",
            ISSUED,
            Document {
                login: Some("a".repeat(40)),
                ..Document::identity("add", "github", "583231")
            }
            .json(),
            "the login is not 1 to 39 ASCII letters, digits and hyphens",
        ),
        (
            "a credential ID of 1,024 bytes",
            ISSUED,
            Document {
                credential: Some("A".repeat(1366)),
                ..Document::passkey("add")
            }
            .json(),
            "the credential is not 1 to 1,023 bytes in unpadded URL-safe base64, in its 1 spelling",
        ),
        (
            "a change of 31 digits",
            ISSUED,
            Document {
                change: "5f2b8c1d9e7a4036b1c2d3e4f5a6978".to_owned(),
                ..google()
            }
            .json(),
            "the change is not 32 lower-case hexadecimal digits",
        ),
        (
            "a key hash in upper case",
            ISSUED,
            Document {
                key_hash: Some(KEY_HASH.to_uppercase().replacen("SHA256", "sha256", 1)),
                ..Document::passkey("add")
            }
            .json(),
            "the key_hash is not sha256: and 64 lower-case hexadecimal digits",
        ),
        (
            "a document of 2,049 bytes, refused for its size before its last byte is read",
            ISSUED,
            over_limit,
            "the document is over a size cap",
        ),
        (
            "an exp at the clock",
            ISSUED + 300,
            google().json(),
            "the change has already ended",
        ),
        (
            "an iat 31 seconds ahead of the clock",
            ISSUED - 31,
            google().json(),
            "the change starts more than 30 seconds from now",
        ),
        (
            "a lifetime of 301 seconds",
            ISSUED,
            Document {
                exp: ISSUED + 301,
                ..google()
            }
            .json(),
            "the lifetime is not 1 to 300 seconds",
        ),
        (
            "an audience of another tenant than the stored policy's",
            ISSUED,
            Document {
                aud: format!("fedcba98-7654-3210-fedc-ba9876543210 {SERVICE} {}", pin()),
                ..google()
            }
            .json(),
            "the audience is for another tenant than this device's",
        ),
    ];
    for (name, now, document, why) in rows {
        assert_eq!(
            sign(now, Holds::StoredPolicy, &document),
            Err(Refusal::Malformed {
                namespace: SIGNIN_METHOD,
                why
            }),
            "{name}"
        );
    }
}
