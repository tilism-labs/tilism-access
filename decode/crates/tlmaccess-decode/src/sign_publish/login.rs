//! The login certificate of `sign-publish` (signer.md, "The login certificate"): the owner's login certificate of the
//! policy that is being signed.

use crate::certificate::Certificate;
use crate::certificate_rules::check_publish_login;
use crate::policy::Doc as PolicyDoc;
use crate::refusal::Refusal;
use crate::request::Context;
use crate::sshsig;

/// What the owner is told of a login certificate that passed.
pub(super) struct Login {
    /// How many seconds it is valid for.
    pub(super) lifetime: u64,
}

/// Checks `to_sign`, the bytes to sign of the login certificate of a request, against its whole profile for `policy`,
/// the policy of the same request, with the clock of `context`.
///
/// # Errors
///
/// [`Refusal::PlainSshsig`] for bytes that start as an SSHSIG preimage does, [`Refusal::Certificate`] for other bytes that
/// are no certificate that the decoder reads, and for a certificate that breaks the profile.
pub(super) fn check(
    context: &Context,
    to_sign: &[u8],
    policy: &PolicyDoc,
) -> Result<Login, Refusal> {
    sshsig::refuse_preimage(to_sign)?;
    let certificate = Certificate::parse(to_sign).map_err(Refusal::Certificate)?;
    check_publish_login(&certificate, &context.key, policy, context.now)
        .map_err(Refusal::Certificate)?;
    Ok(Login {
        lifetime: certificate.lifetime(),
    })
}
