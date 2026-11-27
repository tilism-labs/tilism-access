//! `sign-recovery-publish` through the library's public entry point with the corpus's accepting request: the app's
//! second check crosses to the core, and a check that throws is no verdict (signer.md, "`sign-recovery-publish`", step 3).

// The corpus reader of the core's tests, so that this file reads the corpus with the decoder's own reader and not a
// second one.
#[path = "../../tlmaccess-decode/tests/common/mod.rs"]
mod common;

use std::fs;
use std::sync::Arc;

use common::{corpus, corpus_key};
use tlmaccess_decode::follow::SignatureFault;
use tlmaccess_decode::{ChainFault, PublishFault, Refusal};
use tlmaccess_decode_ffi::{
    DecodeError, KeyRole, SecondVerifier, SecondVerifierError, Subcommand, Verdict, decode,
};

/// The corpus's accepting request, which the recovery key signs, and the key that it is signed for.
const ACCEPT: &str = "signer/stdin/sign-recovery-publish-accept-recovery-key-signs.bin";
const OWN_KEY: &str = "ecdsa-p256";

/// A second check that gives 1 answer to every signature.
struct Answers(Result<Verdict, SecondVerifierError>);

impl SecondVerifier for Answers {
    fn verify(
        &self,
        _namespace: String,
        _message: Vec<u8>,
        _signature: Vec<u8>,
        _allowed_key: String,
    ) -> Result<Verdict, SecondVerifierError> {
        self.0.clone()
    }
}

/// The clock of the accepting request's context file, in Unix seconds, and the second after the corpus policy's expiry.
const CORPUS_CLOCK: i64 = 1_700_000_000;
const AFTER_EXPIRY: i64 = 1_750_000_001;

/// The accepting request with no stored policy, decoded at `now` under `verifier`, and what it refused with if it did.
fn refusal_under(
    verifier: Option<Result<Verdict, SecondVerifierError>>,
    now: i64,
) -> Option<DecodeError> {
    let path = corpus().join(ACCEPT);
    let stdin = fs::read(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    let verifier = verifier.map(|answer| Arc::new(Answers(answer)) as Arc<dyn SecondVerifier>);
    decode(
        Subcommand::SignRecoveryPublish,
        KeyRole::Admin,
        corpus_key(OWN_KEY),
        None,
        None,
        None,
        None,
        Vec::new(),
        None,
        verifier,
        None,
        Vec::new(),
        now,
        stdin,
    )
    .err()
}

/// The line that the core writes for a refusal of the recovery publish with `cause`.
fn refused(cause: Refusal) -> DecodeError {
    DecodeError::Refused {
        message: Refusal::Batch {
            answer: "refusing to sign the recovery publish",
            cause: Box::new(cause),
        }
        .to_string(),
    }
}

fn cannot_verify() -> DecodeError {
    refused(Refusal::Publish(PublishFault::RecoverySignature(
        SignatureFault::CannotVerify,
    )))
}

#[test]
fn a_second_check_that_the_app_gives_reaches_the_core_and_none_is_cannot_verify() {
    assert_eq!(
        refusal_under(None, CORPUS_CLOCK),
        Some(cannot_verify()),
        "no second check"
    );
}

/// The corpus policy expires at 1,750,000,000, and the core decides that after it has verified the signatures, so the
/// clock that the app passes is the only thing that moves the accepting request between accepted and expired.
#[test]
fn the_clock_the_app_passes_decides_whether_the_corpus_policy_has_expired() {
    let accepting = || Some(Ok(Verdict::Good));
    assert_eq!(
        refusal_under(accepting(), CORPUS_CLOCK),
        None,
        "at the corpus clock"
    );
    assert_eq!(
        refusal_under(accepting(), AFTER_EXPIRY),
        Some(refused(Refusal::Chain(ChainFault::Expired))),
        "1 second after the policy expires"
    );
}

#[test]
fn a_second_check_that_throws_is_no_verdict_and_so_cannot_verify() {
    assert_eq!(
        refusal_under(Some(Err(SecondVerifierError::Failed)), CORPUS_CLOCK),
        Some(cannot_verify())
    );
}
