//! What the audience of a read or call token is held to besides its grammar (readauth.md, "What a call holds a token to"),
//! which the console sign-in token's audience is held to as well (signin.md, step 2 of "Checking a token").
//!
//! The read key signs a token with no prompt, so the audience is what keeps the helper from signing a token for a
//! tenant that the owner never enrolled this device in. A verifier compares `aud` byte for byte with the audience that
//! it writes for its own tenant, and the tenant is the only part held here: readauth.md says that a key which 2 tenants
//! hold is kept off the other by the audience alone, and a stored policy can already name a service that the call is
//! not going to yet, during a coordinator move or a pin rotation. The service stays held to its grammar.

use crate::document::Document;
use crate::policy::Stored;
use crate::refusal::Refusal;
use crate::request::{Context, KeyRole};
use crate::show::TenantHold;

const UNKNOWN_TENANT: &str =
    "this device knows no tenant, so the read key signs no token that it cannot bind to one";
const OTHER_TENANT: &str = "the audience is for another tenant than this device's";
const DISAGREE: &str = "the tenant ID of this device is not the tenant of the stored policy, so no token can be signed";

/// Holds the tenant of an audience, `aud_tenant`, to the tenant of this device.
///
/// The tenant comes from the stored policy of `context` when it has one, because the policy's `tenant` is the
/// coordinator's tenant ID (README.md, "Terms"), and otherwise from the enrolled tenant ID of `context`. When it has
/// both, they must be the same tenant. Both are tenant IDs already, because the policy reader refuses any other tenant
/// and so does [`Context::with_tenant`]. With neither there is nothing to bind to. The read key then signs nothing,
/// because it signs with no prompt. The admin key keeps the grammar that the caller has checked as the only hold, and
/// the answer is [`TenantHold::Unheld`], because the owner approves each of its tokens at a prompt, which must then
/// show the tenant open. Otherwise it is [`TenantHold::Held`].
///
/// # Errors
///
/// [`Refusal::Malformed`] with a fixed sentence for a tenant that is not the device's, for a device whose enrolled
/// tenant and stored policy disagree, and for the read key of a device that knows no tenant. [`Refusal::StoredPolicy`]
/// for a stored policy that is not what its head says. A refusal holds nothing from the audience.
pub(crate) fn hold(
    context: &Context,
    document: &Document,
    aud_tenant: &str,
) -> Result<TenantHold, Refusal> {
    let stored = context.policy.as_ref().map(Stored::open).transpose()?;
    hold_to(context, stored.as_ref(), document, aud_tenant)
}

/// [`hold`] for a caller that has opened the stored policy of `context` already, as `stored`, so that it is read once.
pub(crate) fn hold_to(
    context: &Context,
    stored: Option<&Stored<'_>>,
    document: &Document,
    aud_tenant: &str,
) -> Result<TenantHold, Refusal> {
    let head = stored.map(|stored| stored.doc().tenant.as_str());
    let tenant = match (head, context.tenant()) {
        (None, None) if context.role == KeyRole::Read => {
            return Err(document.refuse(UNKNOWN_TENANT));
        }
        (None, None) => return Ok(TenantHold::Unheld),
        (Some(head), Some(enrolled)) if head != enrolled => {
            return Err(document.refuse(DISAGREE));
        }
        (Some(tenant), _) | (None, Some(tenant)) => tenant,
    };
    if aud_tenant == tenant {
        Ok(TenantHold::Held)
    } else {
        Err(document.refuse(OTHER_TENANT))
    }
}
