//! The check of an entry's signatures: sshsig.md's own rules, and then the second check for each signature that they
//! accepted (sshsig.md, "The second check").
//!
//! Moving a baseline counts as acting on a signature, so `follow` owes both checks before it moves, and so does
//! `sign-publish` before it trusts who signed a dropped key's record, and `sign-recovery-publish` before it takes a
//! policy as the first baseline. The decoder runs the first itself. The app supplies the second as a [`SecondVerifier`],
//! because which check it is depends on the app: on the Mac it is `ssh-keygen -Y verify`, and on the iPhone it is
//! pkg/sshsig.

use std::fmt;
use std::sync::Arc;

use crate::KeyLine;
use crate::follow::SignatureFault;
use crate::sshsig::{self, Accepted, Reason};

/// What the second check said of 1 signature (sshsig.md, "The second check").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The check accepted the signature.
    Good,
    /// The check ran to its end and failed, which includes a key other than the one expected, a bad signature, another
    /// namespace and a signature or a key that the check cannot parse.
    Refused,
    /// The check did not run to its end, such as a crash, a resource failure, a timeout or a callback that never
    /// answered. It says nothing about the signature, and the signature is not accepted on it either.
    NoVerdict,
}

/// The second check of a signature, which the app supplies.
pub trait SecondVerifier {
    /// Asks whether `signature`, an armored SSHSIG, is a good signature in `namespace` over `message` by
    /// `allowed_key`, which is the only key that the check trusts.
    fn verify(
        &self,
        namespace: &str,
        message: &[u8],
        signature: &[u8],
        allowed_key: &KeyLine,
    ) -> Verdict;
}

/// A function is a verifier, so that a test can pass a map's lookup.
impl<F> SecondVerifier for F
where
    F: Fn(&str, &[u8], &[u8], &KeyLine) -> Verdict,
{
    fn verify(
        &self,
        namespace: &str,
        message: &[u8],
        signature: &[u8],
        allowed_key: &KeyLine,
    ) -> Verdict {
        self(namespace, message, signature, allowed_key)
    }
}

/// The second check that a [`Context`](crate::Context) holds, which a context prints without its contents.
#[derive(Clone)]
pub(crate) struct Verifier(Arc<dyn SecondVerifier>);

impl Verifier {
    pub(crate) fn new(verifier: Arc<dyn SecondVerifier>) -> Self {
        Self(verifier)
    }

    pub(crate) fn check(&self) -> &dyn SecondVerifier {
        &*self.0
    }
}

impl fmt::Debug for Verifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Verifier")
    }
}

/// What a caller needs to check the signatures of 1 entry: the second check, and the entry's bytes.
pub(crate) struct Signed<'a> {
    pub(crate) verifier: &'a dyn SecondVerifier,
    pub(crate) namespace: &'a str,
    pub(crate) message: &'a [u8],
    pub(crate) signatures: &'a [&'a [u8]],
}

impl Signed<'_> {
    /// The distinct trusted keys that made a good signature, when at least `needed` did and the second check accepts
    /// every signature that the first accepted. A list is judged by check (sshsig.md, "The second check"): the first
    /// check runs over the whole list in the order of "Verifying a list of signatures", and its refusal is the reason.
    /// Only then does the second check run on each accepted signature in list order, stopping at the first that it
    /// doesn't give `Good`.
    pub(crate) fn verified<'k>(
        &self,
        trusted: &'k [KeyLine],
        needed: usize,
    ) -> Result<Vec<&'k KeyLine>, SignatureFault> {
        Ok(keys(self.checked(trusted, needed, &[])?))
    }

    /// The places in the list of the good signatures by `trusted`, when at least 1 passes both checks as
    /// [`Self::verified`] holds them. It is the admission of a document under the keys of the head alone, before any
    /// byte of it is parsed (policydoc.md, "The chain and the quorum").
    pub(crate) fn admitted(&self, trusted: &[KeyLine]) -> Result<Vec<usize>, SignatureFault> {
        Ok(self
            .checked(trusted, 1, &[])?
            .into_iter()
            .map(|accepted| accepted.index)
            .collect())
    }

    /// [`Self::verified`] with a need of 1, after [`Self::admitted`] gave `admitted`. The first check runs over the whole
    /// list again, under `trusted`, and the second check runs only on the signatures that it has not yet seen, so that
    /// each signature costs at most 1 second check.
    pub(crate) fn verified_again<'k>(
        &self,
        trusted: &'k [KeyLine],
        admitted: &[usize],
    ) -> Result<Vec<&'k KeyLine>, SignatureFault> {
        Ok(keys(self.checked(trusted, 1, admitted)?))
    }

    /// The trusted keys whose signatures pass both checks, held as [`Self::verified`] holds them with no need: a list
    /// that holds no signature by a trusted key gives none, because a signature by any other key is ignored (sshsig.md,
    /// "Verifying a list of signatures"), and every other refusal of either check stays a refusal.
    pub(crate) fn signers<'k>(
        &self,
        trusted: &'k [KeyLine],
    ) -> Result<Vec<&'k KeyLine>, SignatureFault> {
        match self.checked(trusted, 1, &[]) {
            Err(SignatureFault::Sshsig(Reason::Quorum { .. })) => Ok(Vec::new()),
            checked => checked.map(keys),
        }
    }

    /// The good signatures by `trusted`, when at least `needed` pass the first check and the second check accepts each
    /// of them whose place is not in `seen`.
    fn checked<'k>(
        &self,
        trusted: &'k [KeyLine],
        needed: usize,
        seen: &[usize],
    ) -> Result<Vec<Accepted<'k>>, SignatureFault> {
        let accepted = sshsig::accepted_quorum(
            self.signatures,
            self.namespace,
            self.message,
            trusted,
            needed,
        )
        .map_err(SignatureFault::Sshsig)?;
        for Accepted { index, key } in &accepted {
            if !seen.contains(index) {
                self.second_check(*index, key)?;
            }
        }
        Ok(accepted)
    }

    fn second_check(&self, index: usize, key: &KeyLine) -> Result<(), SignatureFault> {
        // A signature that the list has no place for cannot be shown to the second check, so it is not accepted.
        let signature = self
            .signatures
            .get(index)
            .ok_or(SignatureFault::CannotVerify)?;
        match self
            .verifier
            .verify(self.namespace, self.message, signature, key)
        {
            Verdict::Good => Ok(()),
            Verdict::Refused => Err(SignatureFault::OpenSshRefused),
            Verdict::NoVerdict => Err(SignatureFault::CannotVerify),
        }
    }
}

/// The keys of the good signatures, in the order of the list.
fn keys(accepted: Vec<Accepted<'_>>) -> Vec<&KeyLine> {
    accepted.into_iter().map(|accepted| accepted.key).collect()
}
