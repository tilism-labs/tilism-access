//! The app's second check as the tests of the calls that take one give it: 1 answer to every signature.

use tlmaccess_decode_ffi::{SecondVerifier, SecondVerifierError, Verdict};

/// A second check that answers every signature with its answer.
pub struct Answering(pub Result<Verdict, SecondVerifierError>);

impl SecondVerifier for Answering {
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
