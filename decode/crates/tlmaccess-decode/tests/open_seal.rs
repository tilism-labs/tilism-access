//! `open-seal` (signer.md, "`seal-pub` and `open-seal`"): the open vector of agentdoc.md, "The seal", opens on each
//! recipient, and each rule that refuses a seal refuses it with its reason, with the agreement uncalled wherever the
//! step that refuses comes before it.
//!
//! The refusals start from the open vector with 1 edit each, so that a row goes red for the guard it is about and for
//! no other.
// A table is 1 list of seals, which rustfmt spreads over several lines for each row.
#![allow(clippy::too_many_lines)]

mod common;

use std::cell::Cell;

use common::{base64, hex, unbase64};
use p256::elliptic_curve::PrimeField;
use p256::elliptic_curve::point::AffineCoordinates;
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::{ProjectivePoint, PublicKey, Scalar};
use tlmaccess_decode::{AgreementFailed, SealAgreement, Secret32, open_seal};
use zeroize::Zeroizing;

/// The open vector of agentdoc.md, "Example" under "The seal", copied byte for byte, because testvectors/ does not hold
/// it. A change to the vector there must change this line too, and review sees both.
const VECTOR: &str = r#"{"invite_id":"1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f","recipients":[{"device":"laptop","key":"BFUPRxAD89+Xw99QaseX9nIfsaH7e49vg9IkSYplyI4kE2CT1wEuUJpzcVy9CwCjzA/0tcAbP/oZarH7MnA2uOY=","sealed":"BJ00aqvhRm21AGdJrlJR91kSojNrUCJUDynx29yY6jI2LBKWtwJ7tZIU1ZcXe3zJDsxyrr6icpsWGAu6ich8h1e5+cEiVxU7PT2twUXM0pKlO3FOeCepRG4am7cPFCAzkNkJpDQ8VQyAvJBnF4urJZ4="},{"device":"phone","key":"BFkat3HrvP1tnLkJTRBlKK3Rpp1EwsH2J/CJ7Fi5xhrfn05qvw0EXAxpOjxorXyXynK+ZN70om/s0mPdmKkngPA=","sealed":"BCCcMXtjeTXdPaHFT2NJXfsx+X0pPfCFcQMgWVyarLg/3eTGn8F6DHTCDMaSZi8EmJK6N6S6R9LHDNipmYY5H5t95/qwmyCqkDH+60lKUVs1IY8C1sb/gw8X+JMRfdR4vcmNgt+4oNidV9Xc6G4/RKo="}],"tenant":"0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77","version":7}"#;

/// The `invite_key` of agentdoc.md's invite example, which the open vector is sealed under.
const INVITE_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIqI4910CfGV/VLbLTy6XXLKZwm/HZQSG/N0iAG0D29c";

const INVITE_ID: &str = "1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f";
const TENANT: &str = "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77";
const LAPTOP_KEY: &str =
    "BFUPRxAD89+Xw99QaseX9nIfsaH7e49vg9IkSYplyI4kE2CT1wEuUJpzcVy9CwCjzA/0tcAbP/oZarH7MnA2uOY=";
const LAPTOP_SEALED: &str = "BJ00aqvhRm21AGdJrlJR91kSojNrUCJUDynx29yY6jI2LBKWtwJ7tZIU1ZcXe3zJDsxyrr6icpsWGAu6ich8h1e5+cEiVxU7PT2twUXM0pKlO3FOeCepRG4am7cPFCAzkNkJpDQ8VQyAvJBnF4urJZ4=";
const PHONE_KEY: &str =
    "BFkat3HrvP1tnLkJTRBlKK3Rpp1EwsH2J/CJ7Fi5xhrfn05qvw0EXAxpOjxorXyXynK+ZN70om/s0mPdmKkngPA=";

/// `x(02..02 * enc)` for the encapsulated key of `laptop`'s entry, which decode/swift-tests answers as its agreement.
const LAPTOP_AGREEMENT: &str = "c3a941f043cc44e2f3906bc5b02a09ce92b837c55dd37887e6d7ea7ad51fdacd";

/// The scalars of the vector's seal keys, 32 bytes that are each `02` for `laptop` and `03` for `phone`.
const LAPTOP_SCALAR: u8 = 0x02;
const PHONE_SCALAR: u8 = 0x03;

/// A seal key's agreement that holds its scalar in the clear, as no real one does, and counts its calls. With no
/// scalar it fails.
struct Agreement {
    scalar: Option<Scalar>,
    calls: Cell<usize>,
}

impl Agreement {
    fn of(byte: u8) -> Self {
        let scalar = Scalar::from_repr([byte; 32].into()).into_option();
        assert!(scalar.is_some(), "32 bytes of {byte:#04x} are a scalar");
        Self {
            scalar,
            calls: Cell::new(0),
        }
    }

    fn failing() -> Self {
        Self {
            scalar: None,
            calls: Cell::new(0),
        }
    }
}

impl SealAgreement for Agreement {
    fn agree(&self, ephemeral: &[u8; 65]) -> Result<Secret32, AgreementFailed> {
        self.calls.set(self.calls.get() + 1);
        let scalar = self.scalar.ok_or(AgreementFailed)?;
        let point = PublicKey::from_sec1_bytes(ephemeral).map_err(|_| AgreementFailed)?;
        let shared = (ProjectivePoint::from(*point.as_affine()) * scalar).to_affine();
        Ok(Zeroizing::new(shared.x().into()))
    }
}

/// A seal key that no entry of the vector is sealed to: 4 times the generator, spelled as a `seal_key`.
fn third_key() -> String {
    let point = (ProjectivePoint::GENERATOR * Scalar::from(4_u64)).to_affine();
    base64(point.to_sec1_point(false).as_bytes())
}

/// An uncompressed point whose coordinates are both above the prime.
fn off_curve() -> Vec<u8> {
    [[0x04].as_slice(), &[0xff; 64]].concat()
}

/// `laptop`'s `sealed` with `change` applied to its bytes, re-encoded.
fn laptop_sealed(change: impl FnOnce(&mut Vec<u8>)) -> String {
    let mut bytes = unbase64(LAPTOP_SEALED);
    change(&mut bytes);
    base64(&bytes)
}

/// The vector with `from` replaced by `to`, which must occur in it.
fn vector_with(from: &str, to: &str) -> String {
    assert!(VECTOR.contains(from), "the vector holds {from:?}");
    VECTOR.replacen(from, to, 1)
}

/// The vector's `invite_id` and `tenant` around `entries`, each a `device`, a `key` and a `sealed`, at `version`.
fn seal_of(entries: &[(String, &str, &str)], version: u64) -> String {
    let recipients: Vec<String> = entries
        .iter()
        .map(|(device, key, sealed)| {
            format!(r#"{{"device":"{device}","key":"{key}","sealed":"{sealed}"}}"#)
        })
        .collect();
    format!(
        r#"{{"invite_id":"{INVITE_ID}","recipients":[{}],"tenant":"{TENANT}","version":{version}}}"#,
        recipients.join(",")
    )
}

fn open(
    seal: &[u8],
    invite_key: &[u8],
    own: &str,
    agreement: &Agreement,
) -> Result<Vec<u8>, String> {
    open_seal(seal, invite_key, own, agreement)
        .map(|nonce| nonce.to_vec())
        .map_err(|refusal| refusal.to_string())
}

/// 1 row of the refusal table: a seal opened as `laptop` with the vector's invite key unless the row says otherwise,
/// the whole line that it answers, and the count of agreement calls.
struct Row {
    name: &'static str,
    seal: String,
    invite_key: Vec<u8>,
    own: String,
    agreement: Agreement,
    want: String,
    calls: usize,
}

impl Row {
    fn new(name: &'static str, seal: String, want: &str, calls: usize) -> Self {
        Self {
            name,
            seal,
            invite_key: INVITE_KEY.into(),
            own: LAPTOP_KEY.into(),
            agreement: Agreement::of(LAPTOP_SCALAR),
            want: want.into(),
            calls,
        }
    }

    /// A row refused with `reason`.
    fn refused(name: &'static str, seal: String, reason: &str, calls: usize) -> Self {
        Self::new(
            name,
            seal,
            &format!("refusing to open this seal: {reason}"),
            calls,
        )
    }

    fn invite_key(self, invite_key: &[u8]) -> Self {
        Self {
            invite_key: invite_key.into(),
            ..self
        }
    }

    fn own(self, own: &str) -> Self {
        Self {
            own: own.into(),
            ..self
        }
    }

    fn agreement(self, agreement: Agreement) -> Self {
        Self { agreement, ..self }
    }
}

#[test]
fn the_open_vector_opens_on_each_recipient() {
    for (own, scalar, want) in [
        (LAPTOP_KEY, LAPTOP_SCALAR, 0x11),
        (PHONE_KEY, PHONE_SCALAR, 0x22),
    ] {
        let agreement = Agreement::of(scalar);
        let nonce = open(VECTOR.as_bytes(), INVITE_KEY.as_bytes(), own, &agreement);
        assert_eq!(nonce, Ok(vec![want; 32]), "the entry under {own}");
        assert_eq!(agreement.calls.get(), 1, "the entry under {own}");
    }
}

#[test]
fn the_agreement_of_laptops_entry_is_the_constant_that_the_swift_test_answers() {
    let enc: [u8; 65] = unbase64(LAPTOP_SEALED)[..65].try_into().expect("65 bytes");
    let agreed = Agreement::of(LAPTOP_SCALAR)
        .agree(&enc)
        .expect("an agreement");
    assert_eq!(hex(&*agreed), LAPTOP_AGREEMENT);
}

#[test]
fn open_seal_refuses_each_seal_that_a_rule_refuses() {
    let reordered = {
        let (start, rest) = VECTOR.split_once("[{").expect("recipients");
        let (laptop, rest) = rest.split_once("},{").expect("2 entries");
        let (phone, end) = rest.split_once("}]").expect("the end of recipients");
        format!("{start}[{{{phone}}},{{{laptop}}}]{end}")
    };
    let seventeen: Vec<(String, &str, &str)> = (0..17)
        .map(|n| (format!("d{n:02}"), LAPTOP_KEY, LAPTOP_SEALED))
        .collect();
    let rows = [
        // The associated data binds each of its fields.
        Row::refused(
            "another version",
            vector_with(r#""version":7"#, r#""version":8"#),
            "Seal",
            1,
        ),
        Row::refused(
            "another tenant",
            vector_with("0b9c7a0e-5d41", "0b9c7a0e-5d42"),
            "Seal",
            1,
        ),
        Row::refused(
            "another invite_id",
            vector_with(INVITE_ID, &"2f".repeat(16)),
            "Seal",
            1,
        ),
        Row::refused("another invite_key", VECTOR.into(), "Seal", 1)
            .invite_key(INVITE_KEY.replace("D29c", "D29d").as_bytes()),
        Row::refused(
            "another key for the other entry",
            vector_with(PHONE_KEY, &third_key()),
            "Seal",
            1,
        ),
        Row::refused(
            "the entry under another device",
            vector_with(r#""device":"laptop""#, r#""device":"laptoq""#),
            "Seal",
            1,
        ),
        // The entry is the app's by its key, its point is checked before the agreement, and its tag is checked.
        Row::refused(
            "no entry under the app's seal key",
            VECTOR.into(),
            "Scope",
            0,
        )
        .own(&third_key()),
        Row::refused(
            "the app's seal key under 2 devices",
            vector_with(PHONE_KEY, LAPTOP_KEY),
            "Scope",
            0,
        ),
        Row::refused(
            "an encapsulated key off the curve",
            vector_with(
                LAPTOP_SEALED,
                &laptop_sealed(|bytes| bytes[..65].copy_from_slice(&off_curve())),
            ),
            "Seal",
            0,
        ),
        Row::new(
            "an agreement that fails",
            VECTOR.into(),
            "cannot open this seal: the seal key's agreement did not run",
            1,
        )
        .agreement(Agreement::failing()),
        Row::refused(
            "a tag with its last byte flipped",
            vector_with(
                LAPTOP_SEALED,
                &laptop_sealed(|bytes| *bytes.last_mut().expect("a tag") ^= 1),
            ),
            "Seal",
            1,
        ),
        // A cap inside the seal's schema, which the chunk's byte cap does not catch.
        Row::refused("17 recipients", seal_of(&seventeen, 7), "Limit", 0),
        // The rules of the seal.
        Row::refused(
            "version 0",
            vector_with(r#""version":7"#, r#""version":0"#),
            "Invalid",
            0,
        ),
        Row::refused("no recipients", seal_of(&[], 7), "Invalid", 0),
        Row::refused("recipients out of order", reordered, "Invalid", 0),
        Row::refused(
            "a device twice",
            vector_with(r#""device":"phone""#, r#""device":"laptop""#),
            "Invalid",
            0,
        ),
        Row::refused(
            "a sealed of 112 bytes",
            vector_with(LAPTOP_SEALED, &laptop_sealed(|bytes| bytes.truncate(112))),
            "Invalid",
            0,
        ),
        Row::refused(
            "an invite_id in upper case",
            vector_with(INVITE_ID, &INVITE_ID.to_uppercase()),
            "Invalid",
            0,
        ),
        Row::refused(
            "a device outside its grammar",
            vector_with(r#""device":"laptop""#, r#""device":"Laptop""#),
            "Name",
            0,
        ),
        Row::refused(
            "a tenant outside its grammar",
            vector_with("0b9c7a0e-5d41", "0B9C7A0E-5d41"),
            "Name",
            0,
        ),
        Row::refused(
            "an entry key off the curve",
            vector_with(PHONE_KEY, &base64(&off_curve())),
            "Key",
            0,
        ),
        Row::refused(
            "an unknown field",
            vector_with(r#""version":7}"#, r#""version":7,"zone":1}"#),
            "UnknownField",
            0,
        ),
        Row::refused(
            "a missing field",
            vector_with(r#","version":7"#, ""),
            "MissingField",
            0,
        ),
        Row::refused(
            "a version that is a string",
            vector_with(r#""version":7"#, r#""version":"7""#),
            "FieldType",
            0,
        ),
        Row::refused(
            "a space after the first brace",
            vector_with("{", "{ "),
            "NotCanonical",
            0,
        ),
        // The chunks that the core holds to their framing, and the app's own seal key.
        Row::new(
            "a seal of 8,193 bytes",
            format!("{VECTOR:<8193}"),
            "bad open-seal framing",
            0,
        ),
        // At the cap, the chunk passes the framing and the reader refuses the padding.
        Row::refused(
            "a seal of 8,192 bytes",
            format!("{VECTOR:<8192}"),
            "NotCanonical",
            0,
        ),
        Row::new(
            "an invite_key of 1,025 bytes",
            VECTOR.into(),
            "bad open-seal framing",
            0,
        )
        .invite_key("a".repeat(1025).as_bytes()),
        Row::new(
            "an invite_key that is not UTF-8",
            VECTOR.into(),
            "bad open-seal framing",
            0,
        )
        .invite_key(&[0xff]),
        Row::new(
            "an own seal key of 87 bytes",
            VECTOR.into(),
            "cannot open this seal: the app's own seal key is not a P-256 point in its 1 spelling",
            0,
        )
        .own(&LAPTOP_KEY[..87]),
    ];
    for row in rows {
        let answer = open(
            row.seal.as_bytes(),
            &row.invite_key,
            &row.own,
            &row.agreement,
        );
        assert_eq!(answer, Err(row.want), "{}", row.name);
        assert_eq!(
            row.agreement.calls.get(),
            row.calls,
            "{}: agreement calls",
            row.name
        );
    }
}

#[test]
fn the_largest_legal_seal_decodes_and_its_last_entry_reaches_the_open() {
    // Every entry's encapsulated key is a point, and its ciphertext is junk.
    let junk = base64(&[unbase64(LAPTOP_KEY), vec![0x5a; 48]].concat());
    let entries: Vec<(String, &str, &str)> = (10..26)
        .map(|n| {
            let key = if n == 25 { LAPTOP_KEY } else { PHONE_KEY };
            (format!("{}{n}", "a".repeat(30)), key, junk.as_str())
        })
        .collect();
    let seal = seal_of(&entries, (1 << 53) - 1);
    assert_eq!(seal.len(), 5050, "agentdoc.md gives the largest legal seal");
    let agreement = Agreement::of(LAPTOP_SCALAR);
    let answer = open(
        seal.as_bytes(),
        INVITE_KEY.as_bytes(),
        LAPTOP_KEY,
        &agreement,
    );
    assert_eq!(answer, Err("refusing to open this seal: Seal".to_owned()));
    assert_eq!(agreement.calls.get(), 1);
}
