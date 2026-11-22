//! What the rules from 7 on look up by name, built once for the document.
//!
//! [`Entries::get`](super::Entries::get) scans its members, so a rule that asks about every grant, host role or scope
//! agent reads these sets and does not scan.

use std::collections::{HashMap, HashSet};

use super::document::Doc;
use super::targets::Targets;

pub(super) struct Lookups<'a> {
    /// The names of the document's agents.
    pub(super) agents: HashSet<&'a str>,
    /// The account of each global role, by role name.
    pub(super) role_accounts: HashMap<&'a str, &'a str>,
    /// The hosts and tags that a grant or a scope may name.
    pub(super) targets: Targets<'a>,
}

impl<'a> Lookups<'a> {
    pub(super) fn of(doc: &'a Doc) -> Self {
        Self {
            agents: doc.agents.members().map(|(name, _)| name).collect(),
            role_accounts: doc
                .roles
                .members()
                .map(|(name, role)| (name, role.account.as_str()))
                .collect(),
            targets: Targets::of(doc),
        }
    }
}
