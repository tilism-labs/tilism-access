//! The shared corpus in `testvectors/`, read by this crate's own reader.
//!
//! The manifests are canonical JSON, so the reader parses them itself. A case of the `bundle` family names a signed
//! document, and the verdict that the Go core reached on it. The reader decodes only what it is given, so it must
//! refuse exactly the cases whose reason is 1 of the 6 of canonical-form.md, with that reason, and accept every other
//! document, whose refusal belongs to a rule that reads the decoded fields. The `policydoc` family is read through
//! `Policy::parse` in `tests/policy.rs`.
//!
//! The schema of the sync proof is in `common`. Those of the policy, grants and revocation documents are the decoder's
//! own.

mod common;

use std::fs;

use common::{CASES, STRINGS, SYNC, SYNC_LIMITS, corpus, manifest};
use tlmaccess_decode::canonical::{Field, Limits, check_schema, read};
use tlmaccess_decode::grants::FIELDS as GRANTS;
use tlmaccess_decode::policy::FIELDS as POLICY;
use tlmaccess_decode::revocation::FIELDS as REVOCATION;

/// The 6 reasons of canonical-form.md, as the corpus names them. Any other reason belongs to a rule that reads the
/// fields of a document that decoded.
const CANONICAL_REASONS: [&str; 6] = [
    "NotCanonical",
    "DuplicateKey",
    "UnknownField",
    "MissingField",
    "FieldType",
    "Limit",
];

/// The schema and caps of the document that a case holds. `pkg/bundle` picks the type of the document by the namespace,
/// which has no type for an unknown one.
fn document_type(namespace: &str) -> Option<(&'static [Field], Limits)> {
    match namespace {
        "tlmaccess-grants" | "tlmaccess-grants-delegated" => Some((&GRANTS, Limits::GRANTS)),
        "tlmaccess-revoke-owner"
        | "tlmaccess-revoke-narrowing"
        | "tlmaccess-revoke-agent"
        | "tlmaccess-revoke-delegated" => Some((&REVOCATION, Limits::REVOCATION)),
        "tlmaccess-sync" => Some((&SYNC, SYNC_LIMITS)),
        _ => None,
    }
}

fn check_family(family: &str) {
    let cases = manifest(family, &CASES);
    let (mut accepted, mut refused) = (0, 0);
    for case in cases.list("cases").unwrap() {
        let case = case.as_object().unwrap();
        let (id, namespace, want, reason) = (
            case.string("id").unwrap(),
            case.string("namespace").unwrap(),
            case.string("want").unwrap(),
            case.string("reason").unwrap(),
        );
        let Some((fields, limits)) = document_type(namespace) else {
            continue;
        };
        let (_, path) = case
            .map("files")
            .unwrap()
            .iter()
            .find(|(role, _)| role == "msg")
            .expect("a msg file");
        let path = corpus().join(family).join(path.as_str().unwrap());
        let doc = fs::read(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
        let got = read(&doc, &limits, fields);
        if want == "refuse" && CANONICAL_REASONS.contains(&reason) {
            let err = got.expect_err(id);
            assert_eq!(err.reason().name(), reason, "{id}: {err}");
            refused += 1;
        } else {
            if let Err(err) = got {
                panic!(
                    "{id}: the reader refused a document that the Go core decodes ({want} {reason}): {err}"
                );
            }
            accepted += 1;
        }
    }
    assert!(
        refused >= 6 && accepted >= 4,
        "{family}: only {refused} refusals and {accepted} accepts were checked"
    );
}

#[test]
fn the_bundle_family_reads_as_the_go_core_reads_it() {
    check_family("bundle");
}

#[test]
fn every_schema_of_the_corpus_has_plain_unique_names_in_order_and_no_cap_of_0() {
    for (name, fields) in [
        ("grants", &GRANTS[..]),
        ("revocation", &REVOCATION[..]),
        ("sync proof", &SYNC[..]),
        ("policy", &POLICY[..]),
        ("case manifest", &CASES[..]),
        ("strings manifest", &STRINGS[..]),
    ] {
        if let Err(rule) = check_schema(fields) {
            panic!("the {name} schema, field {rule}");
        }
    }
}

#[test]
fn the_reader_parses_every_manifest_of_the_corpus_itself() {
    for family in ["bundle", "policydoc", "sshsig"] {
        assert!(
            !manifest(family, &CASES).list("cases").unwrap().is_empty(),
            "{family}"
        );
    }
    assert!(
        !manifest("strings", &STRINGS)
            .list("strings")
            .unwrap()
            .is_empty()
    );
}
