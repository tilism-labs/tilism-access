//! `sign-publish` and `sign-first-publish` (signer.md, "`sign-publish`" and "`sign-first-publish`"): the documents of a
//! publish, decoded under 1 description.
//!
//! The request is the policy and its key list, a bundle for each server that the publish carries a grants document for, a
//! host key document for each server that it registers a key for, and perhaps the owner's login certificate. The steps of
//! `sign-publish`, which run before any prompt, are:
//!
//! 1. `batch` frames the request. A fault answers `bad sign-publish framing`.
//! 2. The key must be the admin key, and a listed one of the baseline (`namespaces` and `own_admin_key`). The baseline is
//!    the policy that the context holds, which this machine last signed or followed.
//! 3. `pair` holds the policy to the chain rule against the baseline, and the key list to the policy.
//! 4. `bundles` ties each bundle to the policy of the same request and holds it to the certificate record.
//! 5. `host_keys` holds each host key document to the policy.
//! 6. `login` holds the login certificate to its profile for the policy.
//! 7. `describe` words the 1 description of what passed.
//!
//! A refusal of steps 2 to 6 answers `refusing to sign this publish as a pair`, with what it refuses for after it. The
//! decoder stores nothing, and the helper's approved-publish record, its certificate record and its state are the app's:
//! [`Decoded::publish_digest`] is what the app compares with the record of an approved publish (`record` says when it
//! is `None`, and what the app does then), and [`Context::with_certificate_record`] is what it gives for the certificates that it signed.
//!
//! `first` is `sign-first-publish`, which takes steps 1 and 4 to 7 as they are. It needs no baseline and no stored head, in
//! place of step 2, holds the pair to being a tenant's first, and describes every bundle in full. It answers `refusing to
//! sign the first publish`.

pub(crate) mod bundles;
pub(crate) mod describe;
mod fault;
mod first;
pub(crate) mod host_keys;
mod login;
pub(crate) mod pair;
mod record;

pub use fault::PublishFault;
pub(crate) use first::decode as decode_first;

use self::describe::Parts;
use self::login::Login;
use crate::batch::{Batch, Publish, SIGN_PUBLISH, read_publish};
use crate::decoded::{AgentKey, Decoded, ToSign};
use crate::description::Description;
use crate::enrolment::host_key::{HostKey, NAMESPACE as HOST_KEY_NAMESPACE};
use crate::grants::Described as Bundle;
use crate::head::PolicyHead;
use crate::policy::{Doc as PolicyDoc, Stored};
use crate::refusal::{OwnKeyFault, Refusal};
use crate::request::Context;
use crate::{grants, keylist, namespaces, own_admin_key, policy};

/// Decodes the request `stdin` of `sign-publish` under the context's baseline.
///
/// # Errors
///
/// [`Refusal::Framing`] for a request that is not framed as a publish, and [`Refusal::Batch`] for every other refusal,
/// with the words of `sign-publish` before the cause.
pub(crate) fn decode(context: &Context, stdin: &[u8]) -> Result<Decoded, Refusal> {
    run(&SIGN_PUBLISH, context, stdin, check)
}

/// Frames `stdin` as the request of `batch` and decodes it with `check`, which answers with the words of `batch`.
fn run(
    batch: &Batch,
    context: &Context,
    stdin: &[u8],
    check: fn(&Context, &Publish<'_>) -> Result<Decoded, Refusal>,
) -> Result<Decoded, Refusal> {
    let request = read_publish(stdin).map_err(|fault| Refusal::Framing {
        batch: batch.name,
        fault,
    })?;
    check(context, &request).map_err(|cause| Refusal::Batch {
        answer: batch.refusal,
        cause: Box::new(cause),
    })
}

/// The baseline that a publish follows: the policy that the context holds, when the context's key signs in every
/// namespace that a publish carries and is an admin key of that policy. `sign-host-certs` opens the baseline of the
/// publish that follows it here too, so that both subcommands hold the pair to the same policy.
///
/// # Errors
///
/// [`Refusal::NotSignedByKey`] for a namespace that the key never signs in, [`PublishFault::NoBaseline`] when the context
/// holds no policy, the refusals of the stored policy, and [`Refusal::OwnKeyNotAdmin`].
pub(crate) fn open_baseline(context: &Context) -> Result<Stored<'_>, Refusal> {
    require_signers(context)?;
    let head = context
        .policy
        .as_ref()
        .ok_or(Refusal::Publish(PublishFault::NoBaseline))?;
    let baseline = Stored::open(head)?;
    own_admin_key::hold(baseline.doc(), context, OwnKeyFault::Stored)?;
    Ok(baseline)
}

fn check(context: &Context, request: &Publish<'_>) -> Result<Decoded, Refusal> {
    let baseline = open_baseline(context)?;
    require_ordered(request)?;

    let pair = pair::check(context, &baseline, request)?;
    let rest = Rest::check(context, request, pair.policy.doc())?;

    let description = describe::describe(&Parts {
        baseline: Some(baseline.doc()),
        pair: &pair,
        bundles: &rest.bundles,
        host_keys: &rest.host_keys,
        login: rest.login.as_ref(),
    })?;
    let digest = record::digest(context, request, &rest.bundles);
    let decoded = signed(
        description,
        request,
        pair.described.head,
        pair.described.agent_keys,
        rest.bundles,
    );
    Ok(match digest {
        Some(digest) => decoded.with_publish_digest(digest),
        None => decoded,
    })
}

/// Refuses a key that does not sign in each namespace that a publish carries.
fn require_signers(context: &Context) -> Result<(), Refusal> {
    [
        policy::NAMESPACE,
        keylist::NAMESPACE,
        grants::NAMESPACE,
        HOST_KEY_NAMESPACE,
    ]
    .into_iter()
    .try_for_each(|namespace| namespaces::require_signer(context, namespace))
}

/// Refuses a request that has a bundle pair after a host-key pair, which `batch` frames and leaves to the documents.
fn require_ordered(request: &Publish<'_>) -> Result<(), Refusal> {
    if request.ordered {
        Ok(())
    } else {
        Err(Refusal::Publish(PublishFault::BundleAfterHostKey))
    }
}

/// The documents of a request after its pair, once each has passed what `sign-publish` checks of its kind.
struct Rest {
    bundles: Vec<Bundle>,
    host_keys: Vec<HostKey>,
    login: Option<Login>,
}

impl Rest {
    /// Checks the bundles, the host-key pairs and the login certificate of `request` against `policy`, the policy of the
    /// same request.
    fn check(
        context: &Context,
        request: &Publish<'_>,
        policy: &PolicyDoc,
    ) -> Result<Self, Refusal> {
        Ok(Self {
            bundles: bundles::check(context, &request.bundles, policy)?,
            host_keys: host_keys::check(&request.host_keys, policy)?,
            login: request
                .login
                .map(|to_sign| login::check(context, to_sign, policy))
                .transpose()?,
        })
    }
}

/// The decoded request: `description` of what passed, every document of `request` to sign in the order of its chunks, and
/// the heads that the app stores once they are signed, which are `policy`'s and each bundle's, and the agent keys that
/// the policy brings in.
fn signed(
    description: Description,
    request: &Publish<'_>,
    policy: PolicyHead,
    agent_keys: Vec<AgentKey>,
    bundles: Vec<Bundle>,
) -> Decoded {
    let sign = |namespace, preimage: &[u8]| ToSign::new(Some(namespace), preimage.to_vec());
    let to_sign = [
        sign(policy::NAMESPACE, request.policy.preimage),
        sign(keylist::NAMESPACE, request.key_list.preimage),
    ]
    .into_iter()
    .chain(
        request
            .bundles
            .iter()
            .map(|pair| sign(grants::NAMESPACE, pair.preimage)),
    )
    .chain(
        request
            .host_keys
            .iter()
            .map(|pair| sign(HOST_KEY_NAMESPACE, pair.preimage)),
    )
    .chain(
        request
            .login
            .map(|to_sign| ToSign::new(None, to_sign.to_vec())),
    )
    .collect();
    bundles
        .into_iter()
        .fold(Decoded::batch(description, to_sign), |decoded, bundle| {
            let server = bundle.grants.doc().server.clone();
            decoded.with_bundle_head(&server, bundle.head)
        })
        .with_policy_head(policy)
        .with_agent_keys(agent_keys)
}
