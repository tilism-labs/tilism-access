//! `sign-first-publish` (signer.md, "`sign-first-publish`"): the first publish of a tenant, which has no policy before
//! it. The steps are those of `sign-publish`, except that:
//!
//! - the key is the admin key and the context holds no policy, where `sign-publish` holds the key to the stored one;
//! - `pair` holds the policy to version 1 with a key list that is exactly its own, where it holds the next version to the
//!   chain rule of the baseline;
//! - no bundle has a `previous`, because a server's first grants document has none, where `sign-publish` holds a
//!   bundle's `previous` to the base that it follows;
//! - every bundle is described in full, because nothing is stored for a bundle to follow or replace.
//!
//! A refusal answers `refusing to sign the first publish`.

use super::describe::{self, Parts};
use super::{PublishFault, Rest, pair, require_ordered, require_signers, run, signed};
use crate::batch::{Publish, SIGN_FIRST_PUBLISH};
use crate::decoded::Decoded;
use crate::grants::Described as Bundle;
use crate::refusal::Refusal;
use crate::request::Context;
use crate::text::Quoted;

/// Decodes the request `stdin` of `sign-first-publish`, for a call whose context holds no policy.
///
/// # Errors
///
/// [`Refusal::Framing`] for a request that is not framed as a publish, and [`Refusal::Batch`] for every other refusal,
/// with the words of `sign-first-publish` before the cause.
pub(crate) fn decode(context: &Context, stdin: &[u8]) -> Result<Decoded, Refusal> {
    run(&SIGN_FIRST_PUBLISH, context, stdin, check)
}

fn check(context: &Context, request: &Publish<'_>) -> Result<Decoded, Refusal> {
    require_signers(context, false)?;
    if context.policy.is_some() {
        return Err(Refusal::Publish(PublishFault::BaselineHeld));
    }
    // A held anchor is refused by the policy's describer in `pair::check_first`, as for a plain `sign` of a policy.
    require_ordered(request)?;

    let pair = pair::check_first(context, request)?;
    let rest = Rest::check(&context.without_bundles(), request, pair.policy.doc(), None)?;
    hold_first_bundles(&rest.bundles)?;
    let description = describe::describe(&Parts {
        baseline: None,
        pair: &pair,
        bundles: &rest.bundles,
        host_keys: &rest.host_keys,
        login: rest.login.as_ref(),
        carried: None,
    })?;
    Ok(signed(
        description,
        request,
        (pair.described.head, &pair.policy.doc().tenant),
        pair.described.agent_keys,
        rest.bundles,
    ))
}

/// Refuses the first bundle that has a `previous` (signer.md, "`sign-first-publish`", step 2). A server's first grants
/// document has none, so a bundle with one can only follow a grants document of an account that exists already.
///
/// # Errors
///
/// [`PublishFault::FirstBundlePrevious`], naming that bundle's server.
fn hold_first_bundles(bundles: &[Bundle]) -> Result<(), Refusal> {
    match bundles
        .iter()
        .map(|bundle| bundle.grants.doc())
        .find(|doc| doc.previous.is_some())
    {
        Some(doc) => Err(Refusal::Publish(PublishFault::FirstBundlePrevious {
            server: Quoted::new(&doc.server),
        })),
        None => Ok(()),
    }
}
