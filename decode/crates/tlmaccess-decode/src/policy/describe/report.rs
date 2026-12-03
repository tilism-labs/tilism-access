//! What a policy document differs in from the one it is described against: the kinds of change in the order that the owner
//! reads them, and the comparison that makes the report of them (`change::Report` holds the rows and the clauses).

use super::{agents, delegations, grants, hosts, keys, owner, roles, services};
use crate::change::{ChangeKind, Report as Changes, push_operator};
use crate::decoded::AgentKey;
use crate::policy::{Doc, Entries};

pub(super) use crate::change::Action;

/// The kinds of change, in the order that the owner reads them: what lets someone take over a server first, and what
/// needs the owner's attention least last. The order is the derived one, so it is this list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Kind {
    AdminKeys,
    /// The recovery keys, which are admin keys and are counted apart from them, so that a change that only moves a
    /// designation is not shown as a change of the admin keys, or as no change (policydoc.md, "Recovery keys").
    RecoveryKeys,
    Threshold,
    ReadKeys,
    BreakGlass,
    RevokedHostKeys,
    OwnerGrants,
    RoutineCa,
    CoordinatorKeys,
    Agents,
    Roles,
    Grants,
    Hosts,
    Delegations,
    Services,
}

impl ChangeKind for Kind {
    fn noun(self) -> &'static str {
        match self {
            Self::AdminKeys => "the admin keys",
            Self::RecoveryKeys => "the recovery keys",
            Self::Threshold => "the admin threshold",
            Self::ReadKeys => "the read keys and seal keys",
            Self::BreakGlass => "the break-glass keys",
            Self::RevokedHostKeys => "the revoked host keys",
            Self::OwnerGrants => "which servers the owner's grants cover",
            Self::RoutineCa => "the routine CA",
            Self::CoordinatorKeys => "the narrowing key and the sync keys",
            Self::Agents => "the agents",
            Self::Roles => "the roles",
            Self::Grants => "the grants",
            Self::Hosts => "the hosts",
            Self::Delegations => "the delegations",
            Self::Services => "the services",
        }
    }

    /// A key that comes in under the admin keys, the read keys, the break-glass keys, the routine CA, the agents or the
    /// delegations is named in the change sentence: it can sign for the tenant, read what it keeps, open the way back in
    /// after the owner locked it out, mint certificates, or log in to the servers that the agent's grants cover. A
    /// revoked host key is named too, because no v0.2 device adds one, so a co-signer has to see what another device
    /// did (policydoc.md, "Fields that are read before they are written").
    fn names_added_keys(self) -> bool {
        matches!(
            self,
            Self::AdminKeys
                | Self::ReadKeys
                | Self::BreakGlass
                | Self::RevokedHostKeys
                | Self::RoutineCa
                | Self::Agents
                | Self::Delegations
        )
    }
}

/// The rows and the notes of a policy comparison.
pub(super) type Report = Changes<Kind>;

impl Report {
    /// Compares `new` with `old`, or with nothing when no policy is stored, which makes every item of `new` an addition.
    /// It gives back the keys of the agents that `new` adds or whose key it replaces (see `agents::compare`).
    pub(super) fn between(old: Option<&Doc>, new: &Doc) -> (Self, Vec<AgentKey>) {
        let nothing = nothing();
        let mut report = Self::default();
        if let Some(old) = old {
            push_operator(
                &mut report,
                Kind::RoutineCa,
                old.vendor_operated(),
                new.vendor_operated(),
            );
        }
        keys::revoked_host_keys(&mut report, old, new);
        let old = old.unwrap_or(&nothing);
        keys::compare(&mut report, old, new);
        owner::compare(&mut report, old, new);
        let agent_keys = agents::compare(&mut report, old, new);
        roles::compare(&mut report, old, new);
        grants::compare(&mut report, old, new);
        hosts::compare(&mut report, old, new);
        delegations::compare(&mut report, old, new);
        services::compare(&mut report, old, new);
        (report.sorted(), agent_keys)
    }
}

/// A document with nothing in it, which is what a policy with no stored one is compared with. It is no document that
/// the reader accepts, and no part of it is shown.
pub(super) fn nothing() -> Doc {
    Doc {
        tenant: String::new(),
        version: 0,
        previous: None,
        expires: 0,
        admin_keys: Vec::new(),
        admin_threshold: 0,
        read_keys: Vec::new(),
        routine_ca: None,
        routine_ca_operator: None,
        ca_host: None,
        narrowing_key: None,
        sync_keys: Vec::new(),
        routine_sync_hours: None,
        break_glass: Vec::new(),
        revoked_host_keys: Vec::new(),
        hosts: Entries(Vec::new()),
        agents: Entries(Vec::new()),
        roles: Entries(Vec::new()),
        grants: Vec::new(),
        delegations: Entries(Vec::new()),
        services: None,
    }
}
