//! The describer of a key list: what the owner reads before the admin key signs it.
//!
//! The helper signs a list only after it signed the policy that the list sits beside, so the stored policy is that
//! policy, and the list must be the list that it gives. A reader with no head would have to fetch the policy that the
//! list names and follow the chain from it to the head before it trusted a key of the list (policydoc.md, "The rules of
//! the key list"), which the helper cannot do, so a list is refused when no policy is stored. The steps, in order:
//!
//! 1. The message is read with [`KeyList::parse`], so that every rule of the list that needs nothing else holds.
//! 2. The stored policy is held to what its head says (`Stored`), as for a policy document.
//! 3. The list is built from the stored policy ([`KeyList::of`] and [`KeyList::encode`]) and its bytes are compared with
//!    the message. That 1 comparison covers the tenant, the version, the policy hash and the keys with their order.
//!
//! The owner approved the policy and what it changes when the helper signed it, so the list is described by what it
//! confirms and not as a change. A list that differs from the stored policy in a key is refused in step 3, so a
//! description never has a key to show that the owner has not seen.

use super::{KeyList, NAMESPACE};
use crate::decoded::Decoded;
use crate::description::{Description, Detail};
use crate::document::decoded;
use crate::names::hash_text;
use crate::policy::{Doc, Stored};
use crate::refusal::{Refusal, TieFault, TiedPolicy};
use crate::request::Context;
use crate::sshsig::Request;
use crate::text::{Text, escape};

/// Describes the key list of `request` against the stored policy of `context`.
///
/// # Errors
///
/// [`Refusal::KeyList`] for a message that is not a key list that the reader accepts, [`Refusal::KeyListTie`] for a call
/// with no stored policy and for a list that is not the one that the stored policy gives, and [`Refusal::StoredPolicy`]
/// for a stored policy that is not what its head says.
pub(crate) fn describe(context: &Context, request: &Request<'_>) -> Result<Decoded, Refusal> {
    let list = read(request)?;
    let head = context
        .policy
        .as_ref()
        .ok_or(Refusal::KeyListTie(TiedPolicy::Stored, TieFault::NoPolicy))?;
    let stored = Stored::open(head)?;
    tie(
        stored.doc(),
        head.hash(),
        request.message,
        TiedPolicy::Stored,
    )?;
    let description = description(&list)?;
    Ok(decoded(NAMESPACE, request, description))
}

/// Reads the message of `request` as a key list, which refuses a namespace other than `tlmaccess-keylist`.
///
/// # Errors
///
/// [`Refusal::KeyList`] for a message that is not a key list that the reader accepts.
pub(crate) fn read(request: &Request<'_>) -> Result<KeyList, Refusal> {
    KeyList::parse(request.namespace, request.message)
        .map_err(|fault| Refusal::of_fault(NAMESPACE, fault, Refusal::KeyList))
}

/// Holds `message`, a key list, to being the list of the policy `doc` whose bytes hash to `policy_hash`: the list that
/// the policy gives, in 1 comparison of bytes, which covers the tenant, the version, the hash and the keys with their
/// order. `tied` says which policy `doc` is, for the refusal.
///
/// # Errors
///
/// [`Refusal::KeyListTie`] for a list that differs.
pub(crate) fn tie(
    doc: &Doc,
    policy_hash: &[u8; 32],
    message: &[u8],
    tied: TiedPolicy,
) -> Result<(), Refusal> {
    if KeyList::of(doc, &hash_text(policy_hash)).encode() == message {
        Ok(())
    } else {
        Err(Refusal::KeyListTie(tied, TieFault::Differs))
    }
}

/// The description of `list`, which confirms the keys of a policy that the owner already approved.
fn description(list: &KeyList) -> Result<Description, Refusal> {
    let count = |keys: usize| escape(&keys.to_string());
    let version = escape(&list.version.to_string());
    Description::new(
        Text::join([
            Text::fixed("confirm the key list of policy version "),
            version.clone(),
        ]),
        Text::fixed("Key list"),
        Text::fixed(
            "A device that you add or recover later learns from this list which keys you hold. It lists the keys of the policy that you already approved, and no others.",
        ),
        None,
        vec![
            Detail::labelled("policy version", version),
            Detail::labelled("admin keys", count(list.admin_keys.len())),
            Detail::labelled("read keys", count(list.read_keys.len())),
        ],
    )
}
