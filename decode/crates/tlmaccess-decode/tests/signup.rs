//! `decode` of the sign-up claims (signin.md, "The sign-up claims object"), driven with the raw stdin bytes that the
//! helper reads, through the public entry point only.
//!
//! The corpus in `testvectors/` holds no sign-up, so the claims are built here as canonical JSON, apart from the
//! decoder, from the example of signin.md, whose bytes the first test holds to the length and the hash that signin.md
//! gives. The example's keys are the corpus's, and the device signs with its `ed25519` key.
// A table is 1 list of documents, which rustfmt spreads over several lines for each row.
#![allow(clippy::too_many_lines)]

mod common;
mod stdin;

use tlmaccess_decode::{Context, Decoded, KeyLine, KeyRole, Refusal, Subcommand, decode};

const SIGNUP: &str = "tlmaccess-signup";

const SERVICE: &str = "https://coordinator.example.com:8443";
const CODE_HASH: &str = "sha256:2d6d16ecb328525103fcfd98e032ae2512337b2e5c208a603380bab8643fdd29";
/// signin.md's example of the sign-up claims, byte for byte.
const EXAMPLE: &str = r#"{"admin_keys":["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBG3c9B02GKG5KwL91+XmbQZXmD7Oidj0C2I6UMoiCqV testvectors-ed25519","ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOd9kMuRnmyQb1xZx+5oIm58d+oQrtI5kHgM+Uy/vkLP testvectors-ed25519-other"],"aud":"https://coordinator.example.com:8443 sha256:abababababababababababababababababababababababababababababababab","code_hash":"sha256:2d6d16ecb328525103fcfd98e032ae2512337b2e5c208a603380bab8643fdd29","read_keys":["ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBO0U1qK4DR5AU8bKKflWrpMMsbbt/1IvS8+WewHWwJgShLeAn6pKcVr2193+D6jUpcV9GIKAgpMfaDeRmkKDils= testvectors-ecdsa-p256"],"recovery_keys":["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOd9kMuRnmyQb1xZx+5oIm58d+oQrtI5kHgM+Uy/vkLP testvectors-ed25519-other"],"threshold":1}"#;
const EXAMPLE_SHA256: &str = "9b0165f14021b104aea44d04a6670be96579b36b58bd136cebe85d0bb9d383ee";

fn pin() -> String {
    format!("sha256:{}", "ab".repeat(32))
}

fn key(name: &str) -> String {
    common::corpus_key(name)
}

/// The claims of a sign-up, which [`Claims::json`] writes as the canonical JSON that the coordinator builds.
#[derive(Clone)]
struct Claims {
    admin_keys: Vec<String>,
    aud: String,
    code_hash: String,
    read_keys: Vec<String>,
    recovery_keys: Vec<String>,
    threshold: u64,
}

impl Claims {
    fn example() -> Self {
        Self {
            admin_keys: vec![key("ed25519"), key("ed25519-other")],
            aud: format!("{SERVICE} {}", pin()),
            code_hash: CODE_HASH.to_owned(),
            read_keys: vec![key("ecdsa-p256")],
            recovery_keys: vec![key("ed25519-other")],
            threshold: 1,
        }
    }

    fn json(&self) -> String {
        format!(
            r#"{{"admin_keys":{},"aud":"{}","code_hash":"{}","read_keys":{},"recovery_keys":{},"threshold":{}}}"#,
            common::strings(&strs(&self.admin_keys)),
            self.aud,
            self.code_hash,
            common::strings(&strs(&self.read_keys)),
            common::strings(&strs(&self.recovery_keys)),
            self.threshold
        )
    }
}

fn strs(lines: &[String]) -> Vec<&str> {
    lines.iter().map(String::as_str).collect()
}

/// Signs `claims` with the admin key `signer`, the line of a corpus key, on a device that holds no policy.
fn sign(signer: &str, claims: &str) -> Result<Decoded, Refusal> {
    let key = KeyLine::parse(signer).expect("a corpus key");
    decode(
        Subcommand::Sign {
            message_stdin: true,
        },
        &Context::new(KeyRole::Admin, &key, 1_800_000_000),
        &stdin::stdin(SIGNUP, claims.as_bytes()),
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
fn the_example_of_signin_md_is_described_as_a_new_account_with_every_key_open() {
    let document = Claims::example().json();
    assert_eq!(document, EXAMPLE);
    assert_eq!(EXAMPLE.len(), 772);
    assert_eq!(
        common::hash_text(EXAMPLE.as_bytes()),
        format!("sha256:{EXAMPLE_SHA256}")
    );
    let device = common::fingerprint(&key("ed25519"));
    let recovery = common::fingerprint(&key("ed25519-other"));
    let read = common::fingerprint(&key("ecdsa-p256"));

    let decoded = sign(&key("ed25519"), &document).expect("the example decodes");
    let description = decoded.description();
    assert_eq!(description.reason(), "make a new account with 2 admin keys");
    assert_eq!(description.kind(), "Sign-up");
    assert_eq!(
        description.headlines(),
        ["Make a new account with 2 admin keys"]
    );
    assert_eq!(
        description.change(),
        Some(
            format!(
                "Admin key {device}. Admin key {recovery}. Read key {read}. Recovery key {recovery}."
            )
            .as_str()
        )
    );
    let pin = pin();
    let device_row = format!("{device}, ssh-ed25519, testvectors-ed25519");
    let recovery_row = format!("{recovery}, ssh-ed25519, testvectors-ed25519-other");
    let read_row = format!("{read}, ecdsa-sha2-nistp256, testvectors-ecdsa-p256");
    assert_eq!(
        details(&decoded),
        [
            ("service", SERVICE),
            ("pin", pin.as_str()),
            ("code hash", CODE_HASH),
            ("threshold", "1 of 2 admin keys"),
            ("admin key", device_row.as_str()),
            ("admin key", recovery_row.as_str()),
            ("read key", read_row.as_str()),
            ("recovery key", recovery_row.as_str()),
        ]
    );
    let [to_sign] = decoded.to_sign() else {
        panic!("a sign-up signs 1 thing: {:?}", decoded.to_sign());
    };
    assert_eq!(to_sign.namespace(), Some(SIGNUP));
    assert_eq!(to_sign.bytes(), stdin::preimage(SIGNUP, EXAMPLE.as_bytes()));
}

/// The shapes of signin.md, "The anchor of a sign-up", that the example is not: a Mac's, whose 1 device key is an
/// `ecdsa-sha2-nistp256` key and whose FIDO recovery keys sign nothing, and a threshold of 2.
#[test]
fn each_shape_of_an_anchor_opens_with_the_count_of_its_admin_keys() {
    let mac = key("ecdsa-p256");
    let rows = [
        (
            "a Mac's anchor",
            mac.clone(),
            Claims {
                admin_keys: vec![mac],
                read_keys: vec![key("ed25519")],
                recovery_keys: vec![common::fido_key(), common::fido_twin(&key("ed25519-other"))],
                ..Claims::example()
            },
            "Make a new account with 1 admin key",
        ),
        (
            "a threshold of 2 with 2 admin keys",
            key("ed25519"),
            Claims {
                threshold: 2,
                ..Claims::example()
            },
            "Make a new account with 2 admin keys",
        ),
    ];
    for (name, signer, claims, headline) in rows {
        let decoded = sign(&signer, &claims.json()).unwrap_or_else(|why| panic!("{name}: {why}"));
        assert_eq!(decoded.description().headlines(), [headline], "{name}");
    }
}

/// 1 row for each guard of the describer: the signing key, the anchor's rules of its keys, the caps and lower bounds of
/// the arrays, the grammars and the size.
#[test]
fn claims_that_break_a_rule_of_signin_md_or_of_the_anchor_are_refused_with_the_rule() {
    const OVER_A_CAP: &str = "the document is over a size cap";
    let example = Claims::example;
    let device = key("ed25519");
    let other = key("ed25519-other");
    // 116 bytes of service URL, which with the pin and its space is 188.
    let long_service = format!("https://{}.{}.test", "a".repeat(63), "b".repeat(39));
    let rows = [
        (
            "the example signed by its read key",
            key("ecdsa-p256"),
            example().json(),
            "this key is not an admin key of the account that the sign-up makes",
        ),
        (
            "a read key that is an admin key",
            device.clone(),
            Claims {
                read_keys: vec![device.clone()],
                ..example()
            }
            .json(),
            "2 of the admin keys and read keys are 1 key, and a key has 1 role",
        ),
        (
            "a FIDO read key",
            device.clone(),
            Claims {
                read_keys: vec![common::fido_twin(&format!(
                    "{} k1",
                    common::generated_key(1)
                ))],
                ..example()
            }
            .json(),
            "a read key is not an ssh-ed25519 or ecdsa-sha2-nistp256 key",
        ),
        (
            "a threshold of 3 with 2 admin keys",
            device.clone(),
            Claims {
                threshold: 3,
                ..example()
            }
            .json(),
            "the threshold is not from 1 to the number of admin keys, and at most 15",
        ),
        (
            "a recovery key that is the FIDO twin of an admin key",
            device.clone(),
            Claims {
                recovery_keys: vec![common::fido_twin(&device)],
                ..example()
            }
            .json(),
            "a recovery key shares an admin key's identity and is not that admin key",
        ),
        (
            "a recovery key that is a read key",
            device.clone(),
            Claims {
                recovery_keys: example().read_keys,
                ..example()
            }
            .json(),
            "a recovery key shares a read key's identity, and a key has 1 role",
        ),
        (
            "1 recovery key twice",
            device.clone(),
            Claims {
                recovery_keys: vec![other.clone(), other.clone()],
                ..example()
            }
            .json(),
            "2 of the recovery keys are 1 key",
        ),
        (
            "17 admin keys",
            device.clone(),
            Claims {
                admin_keys: vec![device.clone(); 17],
                ..example()
            }
            .json(),
            OVER_A_CAP,
        ),
        (
            "5 read keys",
            device.clone(),
            Claims {
                read_keys: vec![key("ecdsa-p256"); 5],
                ..example()
            }
            .json(),
            OVER_A_CAP,
        ),
        (
            "5 recovery keys",
            device.clone(),
            Claims {
                recovery_keys: vec![other; 5],
                ..example()
            }
            .json(),
            OVER_A_CAP,
        ),
        (
            "no read key",
            device.clone(),
            Claims {
                read_keys: Vec::new(),
                ..example()
            }
            .json(),
            "the anchor has no read key, and it needs 1 to 4",
        ),
        (
            "no recovery key",
            device.clone(),
            Claims {
                recovery_keys: Vec::new(),
                ..example()
            }
            .json(),
            "the anchor has no recovery key, and it needs 1 to 4",
        ),
        (
            "an audience with a tenant in front, as a call token's has",
            device.clone(),
            Claims {
                aud: format!("0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77 {SERVICE} {}", pin()),
                ..example()
            }
            .json(),
            "the audience is not a service URL and a pin",
        ),
        (
            "an audience of 188 bytes",
            device.clone(),
            Claims {
                aud: format!("{long_service} {}", pin()),
                ..example()
            }
            .json(),
            "the audience is not a service URL and a pin",
        ),
        (
            "a code hash of 63 digits",
            device.clone(),
            Claims {
                code_hash: CODE_HASH[..CODE_HASH.len() - 1].to_owned(),
                ..example()
            }
            .json(),
            "the code_hash is not sha256: and 64 lower-case hexadecimal digits",
        ),
        (
            "an object of 49,153 bytes",
            device,
            format!("{EXAMPLE}{}", " ".repeat(49_153 - EXAMPLE.len())),
            OVER_A_CAP,
        ),
    ];
    assert_eq!(long_service.len() + 1 + pin().len(), 188);
    for (name, signer, claims, why) in rows {
        assert_eq!(
            sign(&signer, &claims),
            Err(Refusal::Malformed {
                namespace: SIGNUP,
                why
            }),
            "{name}"
        );
    }
}
