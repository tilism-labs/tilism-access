//! The stored policy that a policy document or a key list is described against, checked before anything is described
//! against it.

use std::borrow::Cow;

use super::{Doc, NAMESPACE, Policy, Service};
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

/// What a policy says about the account that it is the policy of: its tenant, and the coordinator that holds its chain.
/// Two policies with the same `Account` are of the same account at the same coordinator.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Account {
    /// The policy's `tenant`.
    pub tenant: String,
    /// The policy's `services.coordinator_url`, in the spelling that rule 14 holds it to.
    pub coordinator_url: String,
    /// The policy's `services.coordinator_pin`.
    pub coordinator_pin: String,
}

/// The [`Account`] of the policy that `document` is, which the app reads from its own stored copy of a policy so that
/// it parses no policy.
///
/// This reads no signature and no hash, and so the caller must trust where `document` came from. It is meant for the
/// app's data-protection keychain item, which only the app's signed binary can write, and it is no check of a document
/// that anyone else gave.
///
/// # Errors
///
/// [`Refusal::Policy`] for bytes that the policy reader refuses, and [`Refusal::NoCoordinator`] for a policy that
/// writes no services object or no coordinator in it. It is never an `Account` with an empty field, because rule 14
/// gives a coordinator a URL and a pin.
pub fn account_of(document: &[u8]) -> Result<Account, Refusal> {
    let policy = Policy::parse(NAMESPACE, document)?;
    let doc = policy.doc();
    let coordinator = doc
        .services
        .as_ref()
        .and_then(|services| services.coordinator.as_ref());
    let Some(Service {
        url: Some(url),
        pin: Some(pin),
        ..
    }) = coordinator
    else {
        return Err(Refusal::NoCoordinator);
    };
    Ok(Account {
        tenant: doc.tenant.clone(),
        coordinator_url: url.clone(),
        coordinator_pin: pin.clone(),
    })
}

/// The servers that the policy `document` names: the key of each host, which is the name that a bundle is stored and
/// signed under and that [`crate::who_can_log_in`] is asked about. The names are in the key order of the document with
/// none twice, because the policy reader holds the hosts to that and to the grammar of a server name.
///
/// The app compares the list with the bundles it holds, to drop the bundle of a server that a newer policy no longer
/// names. It is a list of names and grants nothing: it says nothing about who may log in to a server.
///
/// This reads no signature and no hash, as [`account_of`] does, and the caller must trust where `document` came from. It
/// is meant for the app's data-protection keychain item, which only the app's signed binary can write.
///
/// # Errors
///
/// [`Refusal::Policy`] for bytes that the policy reader refuses. A policy that names no server is no refusal: the list
/// is empty.
pub fn servers_of(document: &[u8]) -> Result<Vec<String>, Refusal> {
    let policy = Policy::parse(NAMESPACE, document)?;
    Ok(policy
        .doc()
        .hosts
        .members()
        .map(|(name, _)| name.to_owned())
        .collect())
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
