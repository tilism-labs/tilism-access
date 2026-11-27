//! `decode` of `sign-move-publish` through the library's public entry point, with the corpus's accepting move publish
//! (testvectors/signer, `sign-move-publish-accept-old-key-signs`) and the app's second check, and the rule that the app
//! gives its policy and that policy's origin only together.

// The corpus reader of the core's tests, so that this file reads the corpus as the core's tests do.
#[path = "../../tlmaccess-decode/tests/common/mod.rs"]
mod common;

use std::fs;
use std::sync::Arc;

use common::{corpus, corpus_key};
use tlmaccess_decode::follow::SignatureFault;
use tlmaccess_decode::{MoveFault, PublishFault, Refusal};
use tlmaccess_decode_ffi::{
    BaselineOrigin, DecodeError, KeyRole, PolicyHead, SecondVerifier, SecondVerifierError,
    Subcommand, Verdict, decode,
};

/// The second check that the app gives, if any.
type Verifier = Option<Arc<dyn SecondVerifier>>;

/// A second check that answers each signature with its answer.
struct Answering(Result<Verdict, SecondVerifierError>);

impl SecondVerifier for Answering {
    fn verify(
        &self,
        _: String,
        _: Vec<u8>,
        _: Vec<u8>,
        _: String,
    ) -> Result<Verdict, SecondVerifierError> {
        self.0.clone()
    }
}

/// The refusal line of a move publish for `cause`, as the core writes it.
fn refused(cause: Refusal) -> DecodeError {
    DecodeError::Refused {
        message: Refusal::Batch {
            answer: "refusing to sign the move publish",
            cause: Box::new(cause),
        }
        .to_string(),
    }
}

/// The clock of the accepting move publish's context file, in Unix seconds.
const CORPUS_CLOCK: i64 = 1_700_000_000;

fn run(
    policy: Option<PolicyHead>,
    origin: Option<BaselineOrigin>,
    verifier: Verifier,
    stdin: Vec<u8>,
) -> Option<DecodeError> {
    decode(
        Subcommand::SignMovePublish,
        KeyRole::Admin,
        corpus_key("ecdsa-p256"),
        policy,
        origin,
        None,
        None,
        Vec::new(),
        None,
        verifier,
        None,
        Vec::new(),
        CORPUS_CLOCK,
        stdin,
    )
    .err()
}

/// The corpus's move publish reaches the second check only through the verifier that the app gives, and with a good
/// answer it is accepted at the corpus clock.
#[test]
fn a_move_publish_signs_only_when_the_apps_second_check_answers_good() {
    let path = corpus().join("signer/stdin/sign-move-publish-accept-old-key-signs.bin");
    let stdin = fs::read(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    let cannot_verify = refused(Refusal::Publish(PublishFault::Move(MoveFault::Signature(
        SignatureFault::CannotVerify,
    ))));
    let rows: [(&str, Verifier, Option<DecodeError>); 3] = [
        ("no verifier", None, Some(cannot_verify.clone())),
        (
            "a verifier that answers good",
            Some(Arc::new(Answering(Ok(Verdict::Good)))),
            None,
        ),
        (
            "a verifier that throws",
            Some(Arc::new(Answering(Err(SecondVerifierError::Failed)))),
            Some(cannot_verify),
        ),
    ];
    let wrong: Vec<String> = rows
        .into_iter()
        .filter_map(|(name, verifier, want)| {
            let got = run(None, None, verifier, stdin.clone());
            (got != want).then(|| format!("{name}: got {got:?}, want {want:?}"))
        })
        .collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A policy with no origin would pass the gate of an unmatched recovery or move baseline, and an origin with no policy
/// is the origin of nothing, so each refuses before the core reads anything, whatever the subcommand.
#[test]
fn a_policy_and_its_baseline_origin_cross_only_together() {
    let policy = PolicyHead {
        version: 1,
        hash: vec![0; 32],
        document: b"{}".to_vec(),
    };
    let rows = [
        (
            "a policy with no origin",
            Some(policy),
            None,
            "the app gives a policy with no baseline origin, so nothing says how this device came to hold it",
        ),
        (
            "an origin with no policy",
            None,
            Some(BaselineOrigin::Followed),
            "the app gives a baseline origin with no policy that it is the origin of",
        ),
    ];
    for (name, policy, origin, message) in rows {
        assert_eq!(
            run(policy, origin, None, Vec::new()),
            Some(DecodeError::Refused {
                message: message.to_owned()
            }),
            "{name}"
        );
    }
}
