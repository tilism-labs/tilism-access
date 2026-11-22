//! `check_signature`, the second check that the app answers the Go client with, driven through the library's public
//! entry point with every case of `testvectors/sshsig` and with the inputs just either side of each bound.

// The corpus reader of the core's tests, so that this file reads the manifest with the decoder's own reader and not a
// second one.
#[path = "../../tlmaccess-decode/tests/common/mod.rs"]
mod common;

use std::fs;

use common::{CASES, corpus, manifest};
use tlmaccess_decode::canonical::Limits;
use tlmaccess_decode_ffi::{MAX_KEY_LINE, MAX_NAMESPACE, MAX_SIGNATURE, Verdict, check_signature};

/// The cases of the corpus that a verifier accepts and refuses, which `tlmaccess-decode`'s `tests/sshsig.rs` holds by
/// name. A case that is added or dropped changes these counts and fails here.
const ACCEPTED: usize = 93;
const REFUSED: usize = 45;

#[test]
fn every_case_of_the_sshsig_corpus_is_good_when_it_is_accepted_and_refused_when_it_is_not() {
    let (mut accepted, mut refused, mut wrong) = (0, 0, Vec::new());
    for case in manifest("sshsig", &CASES).list("cases").unwrap() {
        let case = case.as_object().unwrap();
        let id = case.string("id").unwrap();
        let file = |role: &str| {
            let (_, path) = case
                .map("files")
                .unwrap()
                .iter()
                .find(|(name, _)| name == role)
                .unwrap_or_else(|| panic!("{id} has no {role} file"));
            let path = corpus().join("sshsig").join(path.as_str().unwrap());
            fs::read(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
        };
        let key = String::from_utf8(file("pub")).unwrap();
        let got = check_signature(
            case.string("namespace").unwrap().to_owned(),
            file("msg"),
            file("sig"),
            key.trim_end().to_owned(),
        );
        match (case.string("want").unwrap(), got) {
            ("accept", Verdict::Good) => accepted += 1,
            ("refuse", Verdict::Refused) => refused += 1,
            (want, got) => wrong.push(format!("{id}: wanted {want}, got {got:?}")),
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert_eq!((accepted, refused), (ACCEPTED, REFUSED));
}

/// The 4 inputs of a call, which no bound row is about unless it widens the 1 that the row names.
struct Inputs {
    namespace: String,
    message: Vec<u8>,
    signature: Vec<u8>,
    key: String,
}

impl Inputs {
    /// A call that is refused for its signature, which is empty, and for nothing about its size.
    fn small() -> Self {
        Self {
            namespace: "tlmaccess-test".to_owned(),
            message: Vec::new(),
            signature: Vec::new(),
            key: common::corpus_key("ed25519"),
        }
    }

    fn verdict(self) -> Verdict {
        check_signature(self.namespace, self.message, self.signature, self.key)
    }
}

#[test]
fn an_input_over_its_bound_is_no_verdict_and_one_at_its_bound_is_checked() {
    type Widen = fn(&mut Inputs, usize);
    // The bounds are `TilismJudge`'s in cmd/tilism, which the constants are named for.
    let rows: [(&str, usize, Widen); 4] = [
        ("signature", MAX_SIGNATURE, |inputs, length| {
            inputs.signature = vec![b'x'; length];
        }),
        // The cap of a document and not `MAX_MESSAGE`, so that the row fails when the constant stops following it.
        ("message", Limits::GRANTS.max_bytes, |inputs, length| {
            inputs.message = vec![b'x'; length];
        }),
        ("namespace", MAX_NAMESPACE, |inputs, length| {
            inputs.namespace = "a".repeat(length);
        }),
        ("key line", MAX_KEY_LINE, |inputs, length| {
            inputs.key = "x".repeat(length);
        }),
    ];
    for (name, bound, widen) in rows {
        let mut at = Inputs::small();
        widen(&mut at, bound);
        assert_eq!(at.verdict(), Verdict::Refused, "{name} at {bound} bytes");
        let mut over = Inputs::small();
        widen(&mut over, bound + 1);
        assert_eq!(
            over.verdict(),
            Verdict::NoVerdict,
            "{name} at {} bytes",
            bound + 1
        );
    }
}
