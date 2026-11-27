//! The stored policy that a policy document or a key list is described against, checked before anything is described
//! against it.

use std::borrow::Cow;

use super::{Doc, NAMESPACE, Policy};
use crate::head::PolicyHead;
use crate::refusal::{Refusal, StoredFault};

/// The `tenant` of the policy that `head` holds, which the app reads to add the tenant of a baseline that it has stored
/// to its held tenants (signer.md, "Notation") and parses no policy for.
///
/// The head is opened as a baseline is ([`Stored::open`]): its document is no longer than a document may be, hashes to
/// its hash, is a policy that the reader accepts and is at its version. The tenant of a document that is none of those
/// is not the tenant of the baseline that the app holds.
///
/// # Errors
///
/// [`Refusal::StoredPolicy`], which is never an empty tenant.
pub fn tenant_of(head: &PolicyHead) -> Result<String, Refusal> {
    Ok(Stored::open(head)?.doc().tenant.clone())
}

/// A stored policy that has been held to what the head says it is. It borrows the head the app gave, or owns the head of
/// a policy that the decoder verified itself (see [`Stored::verified`]).
pub(crate) struct Stored<'a> {
    head: Cow<'a, PolicyHead>,
    policy: Policy,
}

impl<'a> Stored<'a> {
    /// Opens `head` as a baseline: its document must be no longer than a document may be, hash to its hash, be a policy
    /// that the reader accepts, and be at its version. A baseline that is not those would describe the wrong change, so
    /// there is no description in full to fall back to.
    pub(crate) fn open(head: &'a PolicyHead) -> Result<Self, Refusal> {
        head.check_document().map_err(Refusal::StoredPolicy)?;
        let policy = Policy::parse(NAMESPACE, head.document()).map_err(|fault| {
            Refusal::of_policy_fault(fault, |fault| {
                Refusal::StoredPolicy(StoredFault::Document(fault))
            })
        })?;
        head.check_version(policy.doc().version)
            .map_err(Refusal::StoredPolicy)?;
        Ok(Self {
            head: Cow::Borrowed(head),
            policy,
        })
    }

    /// A policy that the decoder read and verified itself, with the head that it made of the bytes. Nothing is checked
    /// again, because the head was made from the same bytes that `policy` was read from.
    pub(crate) fn verified(head: PolicyHead, policy: Policy) -> Stored<'static> {
        Stored {
            head: Cow::Owned(head),
            policy,
        }
    }

    pub(crate) fn doc(&self) -> &Doc {
        self.policy.doc()
    }

    pub(crate) fn head(&self) -> &PolicyHead {
        &self.head
    }

    /// The head, owned.
    pub(crate) fn into_head(self) -> PolicyHead {
        self.head.into_owned()
    }
}
