//! `sign-host-certs` (signer.md, "`sign-host-certs`"): the host certificates of a publish, signed together under 1
//! approval that also covers the `sign-publish` that follows.
//!
//! The steps of the decoder, which run before any prompt, are:
//!
//! 1. `frame` reads the request line and then the chunks. A line of another version answers `unknown command`, and any
//!    other break of the framing answers `bad sign-host-certs framing`.
//! 2. `line` holds the expiry to the helper's clock.
//! 3. `sign_publish` holds the pair to the baseline, the host-key pairs and the bundles to the policy, exactly as it does
//!    for the publish that follows. A count n or k above the policy's servers is a fault of the framing, and is found
//!    here because the policy is read here.
//! 4. `certificates` holds each certificate to the host certificate profile, and no 2 to the same key ID.
//! 5. `ties` holds the bundles to carry no certificate, and each certificate to a server of a bundle and to that
//!    server's names in the policy.
//! 6. `describe` words the 1 description of what passed.
//!
//! A refusal of steps 2 to 5 answers `refusing to sign these host certificates`, with what it refuses for after it. The
//! decoder keeps no state, so these belong to the app: the nonce, which [`HostCerts::nonce`] returns, is refused when
//! the app has seen it before and is spent before the app shows the approval; and on yes the app records
//! [`Decoded::publish_digest`] with the time and [`HostCerts::certificates`] for 15 minutes, before it signs.
//!
//! Once the certificates are signed, [`follow_on`] gives the bytes to sign of the `sign-publish` that follows, which
//! the app signs under the same approval and keeps with the record, and the digest that its request must give
//! (step 8).

mod certificates;
mod describe;
mod fault;
mod follow_on;
mod frame;
mod line;
mod ties;

pub use fault::HostCertsFault;
pub use follow_on::{FollowOn, FollowOnFault, follow_on};

use crate::batch::SIGN_HOST_CERTS;
use crate::decoded::{Decoded, ToSign};
use crate::refusal::Refusal;
use crate::request::Context;
use crate::sign_publish::describe::Parts;
use crate::sign_publish::{bundles, host_keys, open_baseline, pair};

/// What the app keeps of a `sign-host-certs` request that decoded (signer.md, steps 3 and 7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostCerts {
    nonce: [u8; 32],
    expiry: i64,
    certificates: Vec<[u8; 32]>,
    digest_line: String,
}

impl HostCerts {
    /// The nonce of the request. The app refuses a request whose nonce it has approved before and has not yet seen
    /// expire, and spends this one before it shows the approval, so that a nonce is approved at most once even under
    /// concurrent calls. The decoder cannot do it, because it holds no state.
    #[must_use]
    pub fn nonce(&self) -> &[u8; 32] {
        &self.nonce
    }

    /// The Unix second at which the request expires, which the app keeps its nonce until.
    #[must_use]
    pub fn expiry(&self) -> i64 {
        self.expiry
    }

    /// The SHA-256 of the bytes to sign of each certificate, in the order of the signatures. The app records them for 15
    /// minutes and gives them to the `sign-publish` that follows as its certificate record
    /// ([`crate::Context::with_certificate_record`]).
    #[must_use]
    pub fn certificates(&self) -> &[[u8; 32]] {
        &self.certificates
    }

    /// The first line of the helper's answer: `digest ` and 64 lower-case hexadecimal digits.
    #[must_use]
    pub fn digest_line(&self) -> &str {
        &self.digest_line
    }
}

/// Decodes the request `stdin` of `sign-host-certs` under the context's baseline.
///
/// # Errors
///
/// [`Refusal::UnknownCommand`] for a request of another version, [`Refusal::Framing`] for a request that is not framed,
/// and [`Refusal::Batch`] for every other refusal, with the words of `sign-host-certs` before the cause.
pub(crate) fn decode(context: &Context, stdin: &[u8]) -> Result<Decoded, Refusal> {
    let refuse = |cause| Refusal::Batch {
        answer: SIGN_HOST_CERTS.refusal,
        cause: Box::new(cause),
    };
    let request = frame::read(stdin)?;
    request
        .line
        .check_window(context.now)
        .map_err(|fault| refuse(Refusal::HostCerts(fault)))?;

    let baseline = open_baseline(context).map_err(refuse)?;
    let pair = pair::check(context, &baseline, &request.publish).map_err(refuse)?;
    let doc = pair.policy.doc();
    request
        .line
        .check_counts(doc.hosts.len())
        .map_err(|fault| Refusal::Framing {
            batch: SIGN_HOST_CERTS.name,
            fault,
        })?;
    let host_keys = host_keys::check(&request.publish.host_keys, doc).map_err(refuse)?;
    let bundles = bundles::decode_all(context, &request.bundles, doc, Some(baseline.doc()))
        .map_err(refuse)?;
    let checked = certificates::check(context, &request.certificates).map_err(refuse)?;
    ties::check(doc, &bundles, &checked).map_err(|fault| refuse(Refusal::HostCerts(fault)))?;

    let parts = Parts::without_login(baseline.doc(), &pair, &bundles, &host_keys);
    let description = describe::describe(&parts, baseline.doc(), &checked)?;
    let to_sign = request
        .certificates
        .iter()
        .map(|bytes| ToSign::new(None, bytes.to_vec()))
        .collect();
    let answer = HostCerts {
        nonce: request.line.nonce,
        expiry: request.line.expiry,
        digest_line: certificates::digest_line(&checked.hashes),
        certificates: checked.hashes,
    };
    Ok(Decoded::batch(description, to_sign)
        .with_publish_digest(request.publish.approved_digest(&request.bundles))
        .with_agent_keys(pair.described.agent_keys)
        .with_host_certs(answer))
}
