//! What the stored policy lets a role revoke (revocation.md, "What each role may revoke"), as sets built once, so that
//! each entry of a record is judged by lookup.
//!
//! The helper has no grants document, which the table of that section reads. The stored policy stands in for it, because
//! the grants document of a server copies the keys, the CA and the break-glass keys from it, and revocation.md's
//! "Admission by the policy" judges a record by the policy in the same way. The policy says nothing of the admin
//! principals of a server's accounts, so a record can need more signatures at a host than [`Authority::need`] says.
//!
//! A key is held by identity, so a key and its FIDO twin are 1 key. A CA is held by its encoding, because sshd trusts a
//! CA by its encoding and so does the key revocation list: the twin of the routine CA is another CA.

use std::collections::{HashMap, HashSet};

use super::document::{Entry, Record, Shape};
use crate::document::{CERT_KIND, Fault};
use crate::policy::describe::need::Need;
use crate::policy::{Doc, RootNames};
use crate::{KeyIdentity, KeyLine};

/// What the stored policy makes of a CA key. A key that it does not hold as a CA has no class, and a host that holds
/// the stored policy's grants document does not act on an entry under it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CaClass<'a> {
    Routine,
    /// An admin key, which signs admin certificates.
    Admin,
    /// A key of the delegation with this ID.
    Delegate(&'a str),
}

/// What the stored policy says of 1 entry of a record.
#[derive(Clone, Copy, Debug)]
pub(super) struct Judged<'a> {
    /// For an entry under a CA, the class of that CA. For a key entry, the class that the key itself is when it is the
    /// routine CA or a key of a delegation, because revoking it takes down everything that the CA signs.
    pub(super) class: Option<CaClass<'a>>,
    /// Whether the entry touches admin access, so that the record needs `admin_threshold` signatures.
    pub(super) admin: bool,
}

/// The keys and names of the stored policy that a record is judged against.
/// Unlike [`crate::carry::Judge`], which ports Go's account-free projection, it reads the policy's root accounts.
pub(super) struct Authority<'a> {
    doc: &'a Doc,
    admin_keys: HashSet<&'a KeyIdentity>,
    break_glass: HashSet<&'a KeyIdentity>,
    /// The name of the agent that holds each agent key.
    agent_keys: HashMap<&'a KeyIdentity, &'a str>,
    agent_names: HashSet<&'a str>,
    routine_ca: Option<&'a KeyLine>,
    admin_cas: HashSet<&'a [u8]>,
    /// The ID of the delegation that holds each key that signs certificates.
    delegate_cas: HashMap<&'a [u8], &'a str>,
    /// The ID of the delegation that holds each of its keys, whatever the delegation signs.
    delegation_keys: HashMap<&'a KeyIdentity, &'a str>,
    /// The accounts that are root by name, which the account of a principal may be.
    root_names: RootNames<'a>,
}

impl<'a> Authority<'a> {
    /// Builds the sets in 1 pass over what the policy holds: its agents, its admin keys and the keys of its delegations.
    pub(super) fn of(doc: &'a Doc) -> Self {
        let delegates = doc
            .delegations
            .members()
            .filter(|(_, delegation)| delegation.scope.kinds.iter().any(|kind| kind == CERT_KIND));
        let delegation_keys = doc.delegations.members().flat_map(|(id, delegation)| {
            delegation.keys.iter().map(move |key| (key.identity(), id))
        });
        Self {
            doc,
            admin_keys: doc
                .admin_keys
                .iter()
                .map(|admin| admin.key.identity())
                .collect(),
            break_glass: doc.break_glass.iter().map(KeyLine::identity).collect(),
            agent_keys: doc
                .agents
                .members()
                .map(|(name, agent)| (agent.key.identity(), name))
                .collect(),
            agent_names: doc.agents.members().map(|(name, _)| name).collect(),
            routine_ca: doc.routine_ca.as_ref(),
            admin_cas: doc
                .admin_keys
                .iter()
                .map(|admin| admin.key.wire())
                .collect(),
            delegate_cas: delegates
                .flat_map(|(id, delegation)| {
                    delegation.keys.iter().map(move |key| (key.wire(), id))
                })
                .collect(),
            delegation_keys: delegation_keys.collect(),
            root_names: RootNames::of(doc),
        }
    }

    /// The stored policy that it judges by, which names the keys in a description.
    pub(super) const fn doc(&self) -> &'a Doc {
        self.doc
    }

    /// Holds the record to the stored policy's tenant, which both roles are held to so that a record cannot be replayed
    /// into another tenant.
    pub(super) fn check_tenant(&self, record: &Record) -> Result<(), Fault> {
        if record.tenant == self.doc.tenant {
            Ok(())
        } else {
            Err(Fault::scope(
                "the record is for another tenant than the stored policy",
            ))
        }
    }

    /// The class of `ca` as the CA of a certificate, by the first of these that holds: the routine CA, an admin key, a
    /// key of a delegation that signs certificates. It is `None` for a CA that the stored policy does not hold.
    pub(super) fn class(&self, ca: &KeyLine) -> Option<CaClass<'a>> {
        let wire = ca.wire();
        if self
            .routine_ca
            .is_some_and(|routine| routine.wire() == wire)
        {
            Some(CaClass::Routine)
        } else if self.admin_cas.contains(wire) {
            Some(CaClass::Admin)
        } else {
            self.delegate_cas.get(wire).copied().map(CaClass::Delegate)
        }
    }

    /// The class of `key` as a key to revoke: the routine CA or a key of any delegation, matched by identity because a
    /// host removes a revoked key with its FIDO twin. `None` for any other key.
    fn key_class(&self, key: &KeyLine) -> Option<CaClass<'a>> {
        let identity = key.identity();
        if self
            .routine_ca
            .is_some_and(|routine| routine.identity() == identity)
        {
            Some(CaClass::Routine)
        } else {
            self.delegation_keys
                .get(identity)
                .copied()
                .map(CaClass::Delegate)
        }
    }

    /// Judges an entry of an owner record and refuses what a host on the stored policy's grants document does not act
    /// on, because that host keeps a record that holds such an entry unsupported and its clears and retires never act,
    /// so the owner would approve a give-back that does not happen there. A host on an older document may judge
    /// differently, so the refusal speaks of the stored policy and not of every host. Those are an admin key or a
    /// break-glass key (they leave only through a grants document that meets the quorum), an entry under a CA that the
    /// stored policy does not hold, and a line under an admin key (which has no bounded line). Any other entry is judged
    /// for what it needs.
    pub(super) fn judge_owner(&self, entry: &Entry) -> Result<Judged<'a>, Fault> {
        let shape = &entry.shape;
        if let Shape::Key(key) = shape {
            return self.judge_owner_key(key);
        }
        let class = shape.ca().and_then(|ca| self.class(ca)).ok_or_else(|| {
            Fault::scope(
                "an owner entry under a CA that the stored policy does not hold, so hosts on the stored policy keep the record unsupported",
            )
        })?;
        if class == CaClass::Admin && matches!(shape, Shape::Line { .. }) {
            return Err(Fault::scope(
                "an owner line under an admin key, which has no bounded line, so hosts on the stored policy keep the record unsupported",
            ));
        }
        let on_root_account = shape.principal().is_some_and(|principal| {
            principal
                .split_once('@')
                .is_some_and(|(account, _)| self.root_names.contains(account))
        });
        Ok(Judged {
            class: Some(class),
            admin: class == CaClass::Admin || on_root_account,
        })
    }

    /// Judges a key entry of an owner record: an admin key or a break-glass key is refused, and the routine CA's key or a
    /// delegation's key keeps its class so that the owner is told what it is.
    fn judge_owner_key(&self, key: &KeyLine) -> Result<Judged<'a>, Fault> {
        let identity = key.identity();
        if self.admin_keys.contains(identity) || self.break_glass.contains(identity) {
            return Err(Fault::scope(
                "an owner record may not revoke an admin key or a break-glass key, which only a grants document under quorum removes",
            ));
        }
        Ok(Judged {
            class: self.key_class(key),
            admin: false,
        })
    }

    /// Judges an entry of an agent record, which the read key signs with no prompt, so it is held to exactly the `agent`
    /// row of the table: the key of an agent, or the ID that is an agent's name under the routine CA or the CA of a
    /// delegation that signs certificates. It returns the name of that agent. An agent's name is the owner's choice and
    /// can equal the ID of an admin certificate, so the CA decides, and a read key never reaches an admin CA.
    pub(super) fn judge_agent(&self, entry: &Entry) -> Result<&'a str, Fault> {
        let agent = match &entry.shape {
            Shape::Key(key) => self.agent_keys.get(key.identity()).copied(),
            Shape::Id { ca, id, .. }
                if matches!(
                    self.class(ca),
                    Some(CaClass::Routine | CaClass::Delegate(_))
                ) =>
            {
                self.agent_names.get(id.as_str()).copied()
            }
            _ => None,
        };
        agent.ok_or_else(|| {
            Fault::scope(
                "a read key revokes an agent's own key and the certificate IDs of that agent only",
            )
        })
    }

    /// What an owner record needs: `admin_threshold` when an entry touches admin access, and 1 otherwise.
    pub(super) fn need(&self, touches_admin: bool) -> Need {
        Need::of_stored(
            if touches_admin {
                self.doc.admin_threshold
            } else {
                1
            },
            self.doc.admin_keys.len(),
        )
    }

    /// The admin threshold of the stored policy, which a retire may need.
    pub(super) fn threshold(&self) -> u64 {
        self.doc.admin_threshold
    }
}
