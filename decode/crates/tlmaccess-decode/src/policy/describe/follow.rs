//! Whether a policy document follows the stored one (policydoc.md, "Following the head"), and how it stands.

use super::explain::FIRST_VERSION;
use crate::head::Step;
use crate::own_admin_key::hold;
use crate::policy::{Doc, Stored};
use crate::refusal::{ChainFault, OwnKeyFault, Refusal};
use crate::request::Context;
use crate::show::TenantHold;

/// How `next` stands against `stored` ([`Followed`]), when it breaks none of the rules that need no more than the head
/// and the clock.
///
/// The rules are those of policydoc.md, "Following the head", in its order: the tenant (rule 1), the version (rule 2),
/// the `previous` (rule 3), and the expiry against the helper's clock (rule 4), which is read even with nothing stored, because a
/// document that has lapsed is one that nothing accepts. A document more than 1 version ahead is refused, because the
/// verifier checks it against a head that this machine never saw, so neither what it changes nor what it needs can be
/// known here. A document that is not ahead is the app's to refuse, because the app keeps the highest version it has seen
/// (no-downgrade), so it is described and not refused here, and its `previous` is read only when it is exactly the next
/// version.
///
/// The rule of the quorum (rule 5) is [`super::need::need`]'s, which says what the change needs and leaves the
/// signatures to the verifier.
///
/// With nothing stored, a document is also held to the tenant that `context` is enrolled in when it has one, because
/// the head that this document becomes picks the tenant of every token that the read key signs after it. That rule is the
/// decoder's own, and a `context` with no enrolled tenant leaves a first document as it is. A first document must also
/// list this device's key among its admin keys (`own_admin_key`). With nothing stored and an anchor held, every
/// document is refused, because the first baseline comes only from the anchor (signer.md, "`follow`", step 2).
pub(super) fn follow(
    stored: Option<&Stored<'_>>,
    next: &Doc,
    context: &Context,
) -> Result<Followed, Refusal> {
    let step = stored.map(|stored| standing(stored, next)).transpose()?;
    let tenant = if stored.is_some() {
        TenantHold::Held
    } else {
        if context.anchor().is_some() {
            return Err(Refusal::Chain(ChainFault::AnchorHeld));
        }
        let tenant = held_to_enrolled(next, context)?;
        held_to_own_key(next, context)?;
        tenant
    };
    if next.expires <= context.now {
        return Err(Refusal::Chain(ChainFault::Expired));
    }
    Ok(Followed { step, tenant })
}

/// How a document follows the stored policy: where it stands, or `None` when nothing is stored, and whether its tenant
/// was held to one, which [`standing`] holds to the stored policy's and [`held_to_enrolled`] to the enrolled tenant.
pub(super) struct Followed {
    pub(super) step: Option<Step>,
    pub(super) tenant: TenantHold,
}

fn held_to_enrolled(next: &Doc, context: &Context) -> Result<TenantHold, Refusal> {
    match context.tenant() {
        Some(enrolled) if enrolled != next.tenant => {
            Err(Refusal::Chain(ChainFault::EnrolledTenant))
        }
        Some(_) => Ok(TenantHold::Held),
        None => Ok(TenantHold::Unheld),
    }
}

/// A first document is checked by its own admin keys, so one that does not list this device's key would be signed by a
/// key that no verifier accepts. A later document with nothing stored is checked by a head that this machine has not
/// seen, so the document says nothing about who may sign it, and this leaves it as it is.
fn held_to_own_key(next: &Doc, context: &Context) -> Result<(), Refusal> {
    if next.version == FIRST_VERSION {
        hold(next, context, OwnKeyFault::First)
    } else {
        Ok(())
    }
}

fn standing(stored: &Stored<'_>, next: &Doc) -> Result<Step, Refusal> {
    if next.tenant != stored.doc().tenant {
        return Err(Refusal::Chain(ChainFault::Tenant));
    }
    stored.head().follow(next.version, next.previous.as_deref())
}
