//! `decode` of the console sign-in token (signin.md, "The console sign-in token"), driven with the raw stdin bytes that
//! the helper reads, through the public entry point only.
//!
//! The corpus in `testvectors/` holds no token, so the documents are built here as canonical JSON, apart from the
//! decoder, from the example of signin.md, whose bytes the first test holds to the hash that signin.md gives. The stored
//! policy is the corpus's `policy-accept-console-url` with the tenant, the admin key and the console of that example.
// A table is 1 list of documents, which rustfmt spreads over several lines for each row.
#![allow(clippy::too_many_lines)]

mod common;
mod stdin;

use std::fs;

use sha2::{Digest, Sha256};
use tlmaccess_decode::{
    Context, Decoded, KeyLine, KeyRole, PolicyHead, Refusal, Subcommand, decode,
};

const CONSOLE: &str = "tlmaccess-console";

// The values of signin.md's example, which are those of readauth.md's worked example.
const KEY_LINE: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIM7MFQfcHd1ylZUcKQiI8JWtuQRNG3PWlubfBl1oO9T8";
const FINGERPRINT: &str = "SHA256:+7Mp32er4lydoNiApNjjbYQK0PA6q+yZEYhxADwBN3M";
const TENANT: &str = "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77";
/// What a screen shows of `TENANT`: its first 8 hex digits.
const ACCOUNT_NAME: &str = "0b9c7a0e";
const SERVICE: &str = "https://coordinator.example.com:8443";
const SITE: &str = "https://console.example.com";
const CHALLENGE: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
const ISSUED: i64 = 1_800_000_000;
/// signin.md's example document, byte for byte.
const EXAMPLE: &str = r#"{"aud":"0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77 https://coordinator.example.com:8443 sha256:abababababababababababababababababababababababababababababababab","chal":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8","exp":1800000300,"iat":1800000000,"key":"SHA256:+7Mp32er4lydoNiApNjjbYQK0PA6q+yZEYhxADwBN3M","path":"/servers","site":"https://console.example.com"}"#;
const EXAMPLE_SHA256: &str = "4e6bb8d8cf535775ad27587489e037dae487df4652c009a8bd8855fdfd5f1e00";

// What `policy-accept-console-url` holds, which `stored` replaces.
const CORPUS_TENANT: &str = "0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74";
const CORPUS_ADMIN_KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBG3c9B02GKG5KwL91+XmbQZXmD7Oidj0C2I6UMoiCqV testvectors-ed25519";
const CORPUS_CONSOLE: &str = "https://console.example.test";

fn pin() -> String {
    format!("sha256:{}", "ab".repeat(32))
}

/// `text` with its 1 `from` replaced by `to`, which fails when `from` is not there, so that an edit never passes silently.
fn edit(text: &str, from: &str, to: &str) -> String {
    assert!(
        text.contains(from),
        "the corpus policy no longer holds {from}"
    );
    text.replacen(from, to, 1)
}

/// The stored policy of the example's tenant, whose first admin key is the example's key, and whose console is
/// `console`, or none.
fn stored(console: Option<&str>) -> PolicyHead {
    let path = common::corpus().join("policydoc/msg/policy-accept-console-url.json");
    let text = fs::read_to_string(&path).expect("the corpus policy");
    let text = edit(
        &edit(&text, CORPUS_TENANT, TENANT),
        CORPUS_ADMIN_KEY,
        KEY_LINE,
    );
    let text = match console {
        Some(url) => edit(&text, CORPUS_CONSOLE, url),
        None => edit(&text, &format!(r#""console_url":"{CORPUS_CONSOLE}","#), ""),
    };
    PolicyHead::new(1, &Sha256::digest(text.as_bytes()), text.into_bytes()).expect("a 32-byte hash")
}

/// The claims of a token, which [`Token::json`] writes as the canonical JSON that a signer writes.
#[derive(Clone)]
struct Token {
    aud: String,
    chal: String,
    exp: i64,
    iat: i64,
    key: String,
    path: String,
    site: String,
}

impl Token {
    fn example() -> Self {
        Self {
            aud: format!("{TENANT} {SERVICE} {}", pin()),
            chal: CHALLENGE.to_owned(),
            exp: ISSUED + 300,
            iat: ISSUED,
            key: FINGERPRINT.to_owned(),
            path: "/servers".to_owned(),
            site: SITE.to_owned(),
        }
    }

    fn json(&self) -> String {
        format!(
            r#"{{"aud":"{}","chal":"{}","exp":{},"iat":{},"key":"{}","path":"{}","site":"{}"}}"#,
            self.aud, self.chal, self.exp, self.iat, self.key, self.path, self.site
        )
    }
}

/// Signs `document` with the example's admin key at the clock `now`, on a device that holds `policy`.
fn sign(now: i64, policy: Option<PolicyHead>, document: &str) -> Result<Decoded, Refusal> {
    let key = KeyLine::parse(KEY_LINE).expect("the example's key line");
    let context = Context::new(KeyRole::Admin, &key, now);
    let context = match policy {
        Some(head) => context.with_policy(head),
        None => context,
    };
    decode(
        Subcommand::Sign {
            message_stdin: true,
        },
        &context,
        &stdin::stdin(CONSOLE, document.as_bytes()),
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
fn the_example_of_signin_md_is_described_as_1_browser_signed_in_to_the_console_of_the_stored_policy()
 {
    let document = Token::example().json();
    assert_eq!(document, EXAMPLE);
    assert_eq!(
        common::hash_text(EXAMPLE.as_bytes()),
        format!("sha256:{EXAMPLE_SHA256}")
    );
    assert_eq!(common::fingerprint(KEY_LINE), FINGERPRINT);

    let decoded = sign(ISSUED, Some(stored(Some(SITE))), &document).expect("the example decodes");
    let description = decoded.description();
    assert_eq!(
        description.reason(),
        "sign 1 browser in to your console for 5 minutes"
    );
    assert_eq!(description.kind(), "Console sign-in");
    assert_eq!(
        description.headlines(),
        ["Sign 1 browser in to your console for 5 minutes"]
    );
    assert_eq!(
        description.change(),
        Some(
            format!(
                "Your account's tenant is {ACCOUNT_NAME}. The console is at https://console.example.com."
            )
            .as_str()
        )
    );
    assert_eq!(
        details(&decoded),
        [
            ("console", SITE),
            ("return path", "/servers"),
            ("service", SERVICE),
            ("tenant", ACCOUNT_NAME),
            ("pin", pin().as_str()),
            ("signed by", FINGERPRINT),
            ("issued", "2027-01-15 08:00:00 UTC"),
            ("expires", "2027-01-15 08:05:00 UTC"),
            ("lifetime", "5 minutes"),
        ]
    );
    let [to_sign] = decoded.to_sign() else {
        panic!("a token signs 1 thing: {:?}", decoded.to_sign());
    };
    assert_eq!(to_sign.namespace(), Some(CONSOLE));
    assert_eq!(
        to_sign.bytes(),
        stdin::preimage(CONSOLE, EXAMPLE.as_bytes())
    );
}

/// 1 row for each guard of the describer: the grammars of the claims, the times and the key, the tenant, and the console
/// that the stored policy names.
#[test]
fn a_token_that_breaks_a_rule_or_is_not_for_the_stored_console_is_refused_with_the_rule() {
    let token = Token::example;
    let with_site = Some(stored(Some(SITE)));
    let cases = [
        (
            "an audience with no pin",
            Token {
                aud: format!("{TENANT} {SERVICE}"),
                ..token()
            },
            with_site.clone(),
            "the audience is not a tenant, a service URL and a pin",
        ),
        (
            "a challenge in the standard alphabet",
            Token {
                chal: CHALLENGE.replacen('A', "+", 1),
                ..token()
            },
            with_site.clone(),
            "the challenge is not 32 bytes in unpadded URL-safe base64, in its 1 spelling",
        ),
        (
            "a challenge whose unused bits are not zero",
            Token {
                chal: CHALLENGE.replace("Hh8", "Hh9"),
                ..token()
            },
            with_site.clone(),
            "the challenge is not 32 bytes in unpadded URL-safe base64, in its 1 spelling",
        ),
        (
            "a return path to another host",
            Token {
                path: "//evil.example/servers".to_owned(),
                ..token()
            },
            with_site.clone(),
            "the return path is not a page of the console's own origin of 1 to 128 bytes",
        ),
        (
            "a lifetime of 301 seconds",
            Token {
                exp: ISSUED + 301,
                ..token()
            },
            with_site.clone(),
            "the lifetime is not 1 to 300 seconds",
        ),
        (
            "an audience of another tenant",
            Token {
                aud: format!("fedcba98-7654-3210-fedc-ba9876543210 {SERVICE} {}", pin()),
                ..token()
            },
            with_site.clone(),
            "the audience is for another tenant than this device's",
        ),
        (
            "a device with no stored policy",
            token(),
            None,
            "this device holds no policy, so it knows no console to sign a browser in to",
        ),
        (
            "a stored policy with no console",
            token(),
            Some(stored(None)),
            "the stored policy names no console, so no browser is signed in to one",
        ),
        (
            "a site that is not the stored console",
            Token {
                site: "https://console2.example.com".to_owned(),
                ..token()
            },
            with_site,
            "the site is not the console of the stored policy",
        ),
    ];
    for (name, token, policy, why) in cases {
        assert_eq!(
            sign(ISSUED, policy, &token.json()),
            Err(Refusal::Malformed {
                namespace: CONSOLE,
                why
            }),
            "{name}"
        );
    }
}

/// signin.md's largest legal document: an audience and a site of 224 bytes, a path of 128 and both times at 17 bytes,
/// which the caps of the document must let through.
#[test]
fn the_largest_legal_token_decodes_within_the_caps() {
    // 8 + 63 + 1 + 38 + 5 = 115 bytes of service URL, which with the tenant, the pin and 2 spaces is 224.
    let service = format!("https://{}.{}.test", "a".repeat(63), "b".repeat(38));
    // 8 + 3 * 64 + 19 + 5 = 224 bytes.
    let site = format!(
        "https://{0}.{0}.{0}.{1}.test",
        "c".repeat(63),
        "d".repeat(19)
    );
    // The lowest integer of canonical-form.md, -(2^53 - 1), which is a minus sign and 16 digits, as `exp` is 300 later.
    let iat = -9_007_199_254_740_991;
    let token = Token {
        aud: format!("{TENANT} {service} {}", pin()),
        iat,
        exp: iat + 300,
        path: format!("/{}", "p".repeat(127)),
        site: site.clone(),
        ..Token::example()
    };
    assert_eq!((token.aud.len(), token.site.len()), (224, 224));
    let document = token.json();
    // signin.md counts the same document as 766 bytes.
    assert_eq!(document.len(), 766);
    let decoded = sign(iat, Some(stored(Some(&site))), &document);
    assert!(decoded.is_ok(), "{decoded:?}");
}
