//! The rule that this device's admin key signs only for a policy that lists it.
//!
//! A verifier checks an admin signature against the admin keys of a policy, so a signature by a key that the policy
//! does not list is refused by every verifier, after the owner has approved it at a prompt. This module holds that rule
//! for a device that has a stored policy, once, after the SSHSIG namespace is known and before any describer runs. The
//! first policy of a tenant has no stored policy to check against and is held to the same rule by the policy describer,
//! which reads it.
//!
//! The comparison is [`Doc::admin_key`], by wire encoding, because a verifier trusts an admin key by its encoding and
//! the FIDO twin of a listed key is not among the keys that count (policydoc.md, "The chain and the quorum").

use crate::key_check;
use crate::policy::{AdminKey, Doc, Stored};
use crate::refusal::{OwnKeyFault, Refusal};
use crate::request::{Context, KeyRole};

/// Refuses an admin sign by a key that the stored policy of `context` does not list as an admin key. `namespace` is the
/// SSHSIG namespace of the sign, or `None` for the certificate of a plain `sign`, which has none.
///
/// The check holds nothing of the read key, which signs with no prompt for the owner to approve and whose signatures
/// each verifier holds to its own policy (readauth.md, pairing.md), nothing of a context with no stored policy, and
/// nothing of a key check, which only the tool that asked for it reads and which the owner's new admin key signs before
/// any policy lists it (sshsig.md, "Namespaces").
///
/// # Errors
///
/// [`Refusal::OwnKeyNotAdmin`] for a stored policy that lacks the key. [`Refusal::StoredPolicy`] for a stored policy that
/// is not what its head says, whatever the namespace, because a store that does not match its head is a fault that the
/// owner has to see before an admin key signs anything that this check covers.
pub(crate) fn hold_to_stored(context: &Context, namespace: Option<&str>) -> Result<(), Refusal> {
    if context.role != KeyRole::Admin || namespace == Some(key_check::NAMESPACE) {
        return Ok(());
    }
    let Some(head) = &context.policy else {
        return Ok(());
    };
    hold(Stored::open(head)?.doc(), context, OwnKeyFault::Stored)
}

/// Refuses `context`'s key when it is not an admin key of `doc`, with the fault `which` for the policy that `doc` is.
pub(crate) fn hold(doc: &Doc, context: &Context, which: OwnKeyFault) -> Result<(), Refusal> {
    admin_key_of(doc, context, which).map(|_| ())
}

/// [`hold`], giving the admin key of `doc` that `context`'s key is, for a caller that names it by its label.
pub(crate) fn admin_key_of<'d>(
    doc: &'d Doc,
    context: &Context,
    which: OwnKeyFault,
) -> Result<&'d AdminKey, Refusal> {
    doc.admin_key(&context.key)
        .ok_or(Refusal::OwnKeyNotAdmin(which))
}
