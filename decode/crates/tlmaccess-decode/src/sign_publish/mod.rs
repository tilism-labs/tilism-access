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
//! 7. `records` reads the dropped keys' records and who signed each by both checks, holds them to the carry, and
//!    `carried` words them, headlines first.
//! 8. `describe` words the 1 description of what passed, and the record pairs are signed under it.
//!
//! A refusal of steps 2 to 7 answers `refusing to sign this publish as a pair`, with what it refuses for after it. The
//! decoder stores nothing, and the helper's approved-publish record, its certificate record and its state are the app's:
//! [`Decoded::publish_digest`] is what the app compares with the record of an approved publish (`record` says when it
//! is `None`, and what the app does then), and [`Context::with_certificate_record`] is what it gives for the certificates that it signed.
//!
//! `first` is `sign-first-publish`, which takes steps 1 and 4 to 7 as they are. It needs no baseline and no stored head, in
//! place of step 2, holds the pair to being a tenant's first, and describes every bundle in full. It answers `refusing to
//! sign the first publish`.
//!
//! `recovery` is `sign-recovery-publish`, which frames the pair and a chunk of the policy's signatures and nothing else,
//! may replace only an unmatched recovery baseline, holds the pair to a policy that a recovery key signed, describes the
//! recovery and signs the pair. It answers `refusing to sign the recovery publish`.
//!
//! `move_publish` is `sign-move-publish`, which frames the pair, the chunk of its head and a chunk of the policy's
//! signatures, replaces what `recovery` replaces, holds the pair to the head with only the move's change and to OLD's
//! signature, describes the move and signs the pair. It answers `refusing to sign the move publish`.

pub(crate) mod bundles;
mod carried;
pub(crate) mod describe;
mod fault;
mod first;
pub(crate) mod host_keys;
mod login;
mod move_publish;
pub(crate) mod pair;
mod record;
mod records;
mod recovery;

pub use fault::{PublishFault, RecoveryCall};
pub(crate) use first::decode as decode_first;
pub use move_publish::MoveFault;
pub(crate) use move_publish::decode as decode_move;
pub use records::RecordsFault;
pub(crate) use recovery::decode as decode_recovery;

use self::describe::Parts;
use self::login::Login;
use crate::batch::{Batch, FramingFault, Publish, SIGN_PUBLISH, read_publish};
use crate::decoded::{AgentKey, Decoded, ToSign};
use crate::description::Description;
use crate::enrolment::host_key::{HostKey, NAMESPACE as HOST_KEY_NAMESPACE};
use crate::grants::Described as Bundle;
use crate::head::PolicyHead;
use crate::policy::{Doc as PolicyDoc, Stored};
use crate::refusal::{OwnKeyFault, Refusal};
use crate::request::Context;
use crate::{grants, keylist, namespaces, own_admin_key, policy, revocation};

/// Decodes the request `stdin` of `sign-publish` under the context's baseline.
///
/// # Errors
///
/// [`Refusal::Framing`] for a request that is not framed as a publish, and [`Refusal::Batch`] for every other refusal,
/// with the words of `sign-publish` before the cause.
pub(crate) fn decode(context: &Context, stdin: &[u8]) -> Result<Decoded, Refusal> {
    run(&SIGN_PUBLISH, context, stdin, check)
}

/// Frames `stdin` as the request of `batch` and decodes it with `check`, which answers with the words of `batch`, unless
/// it answers as framing a kind of chunk that the helper does not take.
fn run(
    batch: &Batch,
    context: &Context,
    stdin: &[u8],
    check: fn(&Context, &Publish<'_>) -> Result<Decoded, Refusal>,
) -> Result<Decoded, Refusal> {
    run_framed(
        batch,
        context,
        stdin,
        |stdin| read_publish(batch, stdin),
        check,
    )
}

/// [`run`] for a batch whose request `read` frames, so that every batch answers a framing fault and a refusal alike.
fn run_framed<'a, R>(
    batch: &Batch,
    context: &Context,
    stdin: &'a [u8],
    read: impl FnOnce(&'a [u8]) -> Result<R, FramingFault>,
    check: fn(&Context, &R) -> Result<Decoded, Refusal>,
) -> Result<Decoded, Refusal> {
    let request = read(stdin).map_err(|fault| Refusal::Framing {
        batch: batch.name,
        fault,
    })?;
    check(context, &request).map_err(|cause| match cause {
        framing @ Refusal::Framing { .. } => framing,
        cause => Refusal::Batch {
            answer: batch.refusal,
            cause: Box::new(cause),
        },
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
    open_baseline_of(context, false)
}

/// [`open_baseline`] for a request that carries record pairs when `records` is set, which the key signs too.
fn open_baseline_of(context: &Context, records: bool) -> Result<Stored<'_>, Refusal> {
    require_signers(context, records)?;
    let head = context
        .policy
        .as_ref()
        .ok_or(Refusal::Publish(PublishFault::NoBaseline))?;
    let baseline = Stored::open(head)?;
    own_admin_key::hold(baseline.doc(), context, OwnKeyFault::Stored)?;
    Ok(baseline)
}

/// Step 2 of `call` (signer.md, "`sign-recovery-publish`"): this device holds no anchor, and either no policy or an
/// unmatched recovery baseline, which is the only one that `call` may replace. The held policy is never opened or
/// compared, because a replacement may be at any version of 2 or above. The app keeps the open calls, and checks again
/// in 1 step with the store that the state has not moved.
///
/// # Errors
///
/// [`PublishFault::RecoveryAnchorHeld`], [`PublishFault::RecoveryNoOrigin`] for a policy that the app gave no origin, and
/// [`PublishFault::RecoveryBaselineHeld`] for any other.
pub(super) fn hold_replaceable(context: &Context, call: RecoveryCall) -> Result<(), Refusal> {
    if context.anchor().is_some() {
        return Err(Refusal::Publish(PublishFault::RecoveryAnchorHeld { call }));
    }
    if context.policy.is_none() {
        return Ok(());
    }
    match context.baseline_origin() {
        None => Err(Refusal::Publish(PublishFault::RecoveryNoOrigin { call })),
        Some(origin) if origin.is_unmatched_recovery() => Ok(()),
        Some(_) => Err(Refusal::Publish(PublishFault::RecoveryBaselineHeld {
            call,
        })),
    }
}

fn check(context: &Context, request: &Publish<'_>) -> Result<Decoded, Refusal> {
    let mut held = records::read(&request.entries)?;
    let baseline = open_baseline_of(context, !request.record_pairs.is_empty())?;
    require_ordered(request)?;

    let pair = pair::check(context, &baseline, request)?;
    let rest = Rest::check(context, request, pair.policy.doc(), Some(baseline.doc()))?;
    let carried = if request.entries.is_empty() && request.record_pairs.is_empty() {
        None
    } else {
        let (baseline, policy) = (baseline.doc(), pair.policy.doc());
        Some(records::check(
            context,
            baseline,
            policy,
            &rest.bundles,
            &mut held,
            request,
        )?)
    };

    let description = describe::describe(&Parts {
        baseline: Some(baseline.doc()),
        pair: &pair,
        bundles: &rest.bundles,
        host_keys: &rest.host_keys,
        login: rest.login.as_ref(),
        carried: carried.as_ref(),
    })?;
    let digest = record::digest(context, request, &rest.bundles);
    let decoded = signed(
        description,
        request,
        (pair.described.head, &pair.policy.doc().tenant),
        pair.described.agent_keys,
        rest.bundles,
    );
    Ok(match digest {
        Some(digest) => decoded.with_publish_digest(digest),
        None => decoded,
    })
}

/// Refuses a key that does not sign in each namespace that a publish carries, which with `records` includes the owner
/// records of its record pairs.
fn require_signers(context: &Context, records: bool) -> Result<(), Refusal> {
    let record_pairs = records.then_some(revocation::Role::Owner.namespace());
    [
        policy::NAMESPACE,
        keylist::NAMESPACE,
        grants::NAMESPACE,
        HOST_KEY_NAMESPACE,
    ]
    .into_iter()
    .chain(record_pairs)
    .try_for_each(|namespace| namespaces::require_signer(context, namespace))
}

/// Refuses a request that has a bundle pair after a host-key pair, or that breaks the order of the dropped keys' records,
/// which `batch` frames and leaves to the documents.
fn require_ordered(request: &Publish<'_>) -> Result<(), Refusal> {
    if !request.ordered {
        Err(Refusal::Publish(PublishFault::BundleAfterHostKey))
    } else if !request.records_ordered {
        Err(records::RecordsFault::Order.into())
    } else {
        Ok(())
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
    /// same request, which follows `baseline`, or none for a first publish.
    fn check(
        context: &Context,
        request: &Publish<'_>,
        policy: &PolicyDoc,
        baseline: Option<&PolicyDoc>,
    ) -> Result<Self, Refusal> {
        Ok(Self {
            bundles: bundles::check(context, &request.bundles, policy, baseline)?,
            host_keys: host_keys::check(&request.host_keys, policy)?,
            login: request
                .login
                .map(|to_sign| login::check(context, to_sign, policy))
                .transpose()?,
        })
    }
}

/// The decoded request: `description` of what passed, every document of `request` to sign in the order of its chunks,
/// which signs the record pairs and never an entry (signer.md, "`sign-publish`"), and the heads that the app stores once
/// they are signed, which are `policy`'s, with the `tenant` of its document, and each bundle's, and the agent keys that
/// the policy brings in.
fn signed(
    description: Description,
    request: &Publish<'_>,
    (policy, tenant): (PolicyHead, &str),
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
            .record_pairs
            .iter()
            .map(|pair| sign(revocation::Role::Owner.namespace(), pair.preimage)),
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
        .with_policy_head(policy, tenant)
        .with_agent_keys(agent_keys)
}
