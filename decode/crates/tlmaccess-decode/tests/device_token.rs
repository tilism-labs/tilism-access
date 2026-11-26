//! `read_device_token` (pairing.md, "The device token"), the reader of the device token that the iPhone app and the Mac
//! helper's `read-token` share. The worked token is pairing.md's, read from the spec itself, and every other line edits
//! it.
//!
//! The table of `every_line_of_gos_table_reads_as_go_reads_it` is the Go reader's own
//! (`TestDecodeDeviceTokenHoldsEachRuleOfTheTokenLine` in `internal/client/join/devicetoken_test.go`), with Go's
//! verdicts, so that a shared vector in testvectors/ can take it over and both readers run 1 table. The table of
//! `every_guard_that_gos_table_leaves_out_refuses_its_line` holds the guards of this reader that Go's table has
//! no line for.
// A table of lines is 1 list of rows, which rustfmt spreads over several lines each.
#![allow(clippy::too_many_lines)]

mod common;

use std::fs;

use common::{hex, unhex};
use tlmaccess_decode::pairing::anchor_check;
use tlmaccess_decode::{DeviceTokenError, DeviceTokenRecord, read_device_token};

const TENANT: &str = "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77";
const URL: &str = "https://coordinator.example.test";
const INVITE_HASH: &str = "b4d83ef6babedd54bd584786f5929e62c4b6db3e691f54eb7271683eb46fd396";
const HEAD: &str = "ab998269d4c3b58714867444408a0f3ace5b0d0cf57a02b8e729d719eb3c1658";
/// The other head of pairing.md's anchor check example, and the check that it gives.
const OTHER_HEAD: &str = "2f69e1c0473f581e3384a5fa3215f054c087816ec244cd93287be46a7c7e958e";
const OTHER_CHECK: &str = "9da4207bef03aec9ac75a5506d553ce5";

/// The line of pairing.md that starts with `prefix`, which is 1 of its worked examples.
fn pairing_example(prefix: &str) -> String {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../spec/pairing.md");
    let spec = fs::read_to_string(path).expect("pairing.md");
    spec.lines()
        .find(|line| line.starts_with(prefix))
        .expect("the example")
        .to_owned()
}

/// pairing.md's worked device token, whose `SECRET` is the 32 bytes that are each `01` and no real one.
fn worked_token() -> String {
    pairing_example("tlmaccess-device-v1 desktop ")
}

fn worked_words() -> Vec<String> {
    worked_token().split(' ').map(str::to_owned).collect()
}

/// The worked token with word `index` replaced by `to`, single-spaced.
fn with_word(index: usize, to: &str) -> String {
    let text = worked_token();
    let mut words: Vec<&str> = text.split(' ').collect();
    words[index] = to;
    words.join(" ")
}

/// 1 line of a table: what it is, its text, and the verdict. `Ok` is a line that must read to the worked token's record,
/// with its own words single-spaced as the line.
type Line = (&'static str, fn() -> String, Result<(), DeviceTokenError>);

/// What a record holds beside its line.
type Fields<'a> = (
    &'a str,
    &'a str,
    &'a str,
    &'a str,
    &'a str,
    &'a [u8; 32],
    u64,
    &'a [u8; 32],
    &'a str,
);

fn fields(record: &DeviceTokenRecord) -> Fields<'_> {
    (
        record.label(),
        record.tenant(),
        record.url(),
        record.pin(),
        record.invite_id(),
        record.invite_hash(),
        record.version(),
        record.hash(),
        record.anchor_check(),
    )
}

/// Runs `lines` and lists every line whose verdict differs, or whose refusal repeats a word of the line.
fn failures(lines: &[Line]) -> Vec<String> {
    let worked = read_device_token(&worked_token()).expect("the worked token");
    let mut failures = Vec::new();
    for (name, text, want) in lines {
        let text = text();
        let got = read_device_token(&text);
        let single_spaced = text.split_whitespace().collect::<Vec<_>>().join(" ");
        match (&got, want) {
            (Ok(record), Ok(()))
                if fields(record) == fields(&worked) && record.line() == single_spaced => {}
            (Err(error), Err(want)) if error == want => {
                let message = error.to_string();
                let repeated = text.split_whitespace().filter(|word| word.len() >= 8);
                if let Some(word) = repeated.into_iter().find(|word| message.contains(word)) {
                    failures.push(format!("{name}: the refusal repeats the word {word}"));
                }
            }
            _ => failures.push(format!("{name}: got {got:?}, want {want:?}")),
        }
    }
    failures
}

#[test]
fn the_worked_token_reads_to_pairing_mds_record_and_anchor_check() {
    let text = worked_token();
    let record = read_device_token(&text).expect("the worked token");
    assert_eq!(record.label(), "desktop");
    assert_eq!(record.tenant(), TENANT);
    assert_eq!(record.url(), URL);
    assert_eq!(record.pin(), format!("sha256:{}", "a".repeat(64)));
    assert_eq!(record.invite_id(), "3f".repeat(16));
    assert_eq!(hex(record.invite_hash()), INVITE_HASH);
    assert_eq!(record.version(), 7);
    assert_eq!(hex(record.hash()), HEAD);
    assert_eq!(record.anchor_check(), "0668b55b7b6def802a9fc267eb1304d3");
    assert_eq!(record.line(), text);

    // The input of the check is the 102 bytes that pairing.md prints after the token.
    let check = anchor_check(record.invite_hash(), record.hash());
    assert_eq!(
        hex(check.input()),
        pairing_example("0000001a746c6d6163636573732d6465766963652d616e63686f72")
    );
    assert_eq!(
        hex(check.hash()),
        "0668b55b7b6def802a9fc267eb1304d3c712d772813c3110bba1d9501092576f"
    );

    let other =
        read_device_token(&with_word(9, &format!("sha256:{OTHER_HEAD}"))).expect("the other head");
    assert_eq!(other.anchor_check(), OTHER_CHECK);
    assert_eq!(unhex(OTHER_HEAD).unwrap(), other.hash());

    // agentdoc.md's join token lets PIN be a `ca-sha256:` pin, which the record spells as the token does. Go's reader
    // refuses one until #980 takes its root from the handshake, so this line is in neither table.
    let ca_pin = format!("ca-sha256:{}", "a".repeat(64));
    let ca = read_device_token(&with_word(4, &ca_pin)).expect("a ca-sha256 pin");
    assert_eq!(ca.pin(), ca_pin);
}

#[test]
fn every_line_of_gos_table_reads_as_go_reads_it() {
    let lines: [Line; 19] = [
        (
            "leading white space and a trailing newline",
            || format!(" \t{}\n", worked_token()),
            Ok(()),
        ),
        (
            "words split by a tab, a newline and a no-break space",
            || {
                let words = worked_words();
                format!("{}\n{}", words[..3].join("\t"), words[3..].join("\u{a0}"))
            },
            Ok(()),
        ),
        (
            "a token padded with white space to 1,025 bytes",
            || {
                let text = worked_token();
                let pad = 1025 - text.len();
                text + &" ".repeat(pad)
            },
            Err(DeviceTokenError::NotAToken),
        ),
        (
            "another version of the format",
            || with_word(0, "tlmaccess-device-v2"),
            Err(DeviceTokenError::OtherVersion),
        ),
        (
            "a join token's first word",
            || with_word(0, "tlmaccess-join-v2"),
            Err(DeviceTokenError::NotAToken),
        ),
        (
            "9 words",
            || worked_words()[..9].join(" "),
            Err(DeviceTokenError::NotAToken),
        ),
        (
            "11 words",
            || format!("{} extra", worked_token()),
            Err(DeviceTokenError::NotAToken),
        ),
        (
            "a label that is no account name",
            || with_word(1, "Desk_Top"),
            Err(DeviceTokenError::NotAToken),
        ),
        (
            "a tenant in upper case",
            || with_word(2, &TENANT.to_uppercase()),
            Err(DeviceTokenError::NotAToken),
        ),
        (
            "a URL with a trailing slash",
            || with_word(3, &format!("{URL}/")),
            Err(DeviceTokenError::NotAToken),
        ),
        (
            "a pin of 63 digits",
            || with_word(4, &format!("sha256:{}", "a".repeat(63))),
            Err(DeviceTokenError::NotAToken),
        ),
        (
            "an invite ID of 31 digits",
            || with_word(5, &"3".repeat(31)),
            Err(DeviceTokenError::NotAToken),
        ),
        (
            "an invite hash of 66 digits",
            || with_word(6, &"b4".repeat(33)),
            Err(DeviceTokenError::NotAToken),
        ),
        (
            "a secret of 63 digits",
            || with_word(7, &"0".repeat(63)),
            Err(DeviceTokenError::NotAToken),
        ),
        (
            "a secret in upper case",
            || with_word(7, &"AB".repeat(32)),
            Err(DeviceTokenError::NotAToken),
        ),
        (
            "version 0",
            || with_word(8, "0"),
            Err(DeviceTokenError::NotAToken),
        ),
        (
            "version 07",
            || with_word(8, "07"),
            Err(DeviceTokenError::NotAToken),
        ),
        (
            "a version over 2^53-1",
            || with_word(8, "9007199254740992"),
            Err(DeviceTokenError::NotAToken),
        ),
        (
            "a hash with no sha256 prefix",
            || with_word(9, &"ab".repeat(32)),
            Err(DeviceTokenError::NotAToken),
        ),
    ];
    let failures = failures(&lines);
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn every_guard_that_gos_table_leaves_out_refuses_its_line() {
    let lines: [Line; 4] = [
        (
            "the first word of another version, with no other word",
            || "tlmaccess-device-v2".to_owned(),
            Err(DeviceTokenError::OtherVersion),
        ),
        (
            "the first word in upper case, which is no version of the format",
            || with_word(0, "TLMACCESS-DEVICE-V1"),
            Err(DeviceTokenError::NotAToken),
        ),
        (
            "2 words joined by a zero-width space, which has no White_Space property",
            || {
                let words = worked_words();
                format!("{}\u{200b}{}", words[..2].join(" "), words[2..].join(" "))
            },
            Err(DeviceTokenError::NotAToken),
        ),
        (
            "a tenant, URL and pin that are each in their grammar and together over the 224 bytes of an audience",
            || with_word(3, &format!("https://{}.{}", "a".repeat(63), "b".repeat(50))),
            Err(DeviceTokenError::NotAToken),
        ),
    ];
    let failures = failures(&lines);
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn a_records_debug_leaves_out_the_line_that_holds_the_secret() {
    let record = read_device_token(&worked_token()).expect("the worked token");
    let shown = format!("{record:?}");
    assert!(shown.contains("desktop"), "{shown}");
    assert!(!shown.contains(&"01".repeat(32)), "{shown}");
}
