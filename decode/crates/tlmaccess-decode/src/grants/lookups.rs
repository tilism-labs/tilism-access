//! What the rules look up by name, built once for the document, so that no rule scans a list for each line it holds.
//!
//! Every set is built in 1 pass over what it covers, and a rule asks it in constant time. The most that a document
//! holds is 64 delegations, 128 roles with 16 run-as users each, and 256 accounts with 128 bounded lines each, so the
//! rules that ask the sets about every line cost the number of lines.

use std::collections::{HashMap, HashSet};

use super::document::{Delegation, Doc, Role};
use crate::names::{BSD_ROOT_ACCOUNT, ROOT_ACCOUNT};

pub(super) struct Lookups<'a> {
    /// What each delegation of the document may sign for this server, by ID.
    pub(super) delegates: HashMap<&'a str, Delegate<'a>>,
    /// The accounts that reach root.
    pub(super) reach: Reach<'a>,
}

impl<'a> Lookups<'a> {
    pub(super) fn of(doc: &'a Doc) -> Self {
        Self {
            delegates: doc
                .delegations
                .members()
                .map(|(id, delegation)| (id, Delegate::of(delegation, &doc.server)))
                .collect(),
            reach: Reach::of(doc),
        }
    }
}

/// What a delegation may do on the server of the document.
pub(super) struct Delegate<'a> {
    pub(super) signs_certificates: bool,
    pub(super) signs_documents: bool,
    /// Whether its scope names the server of the document.
    pub(super) covers_server: bool,
    accounts: HashSet<&'a str>,
}

impl<'a> Delegate<'a> {
    fn of(delegation: &'a Delegation, server: &str) -> Self {
        let scope = &delegation.scope;
        Self {
            signs_certificates: scope.signs_certificates(),
            signs_documents: scope.signs_documents(),
            covers_server: scope.hosts.iter().any(|host| host == server),
            accounts: scope.accounts.iter().map(String::as_str).collect(),
        }
    }

    /// Whether its scope names `account`.
    pub(super) fn names_account(&self, account: &str) -> bool {
        self.accounts.contains(account)
    }
}

/// The accounts that reach root (bundle.md, "Accounts that reach root"), computed from the document alone.
///
/// An account reaches root when it is `root` or `toor`, the root account or the break-glass account, the account of a
/// role with any sudo command, or the account of a role that runs commands as an account that reaches root, however
/// many steps that takes. The set is the seeds and a walk back along the run-as edges, which visits each account once,
/// so it costs the number of roles and run-as users.
///
/// `toor` is in the set because the definition lists it, but no rule can ask about it: `toor` is reserved, and every
/// place that asks has refused a reserved name before it asks.
pub(crate) struct Reach<'a>(HashSet<&'a str>);

impl<'a> Reach<'a> {
    fn of(doc: &'a Doc) -> Self {
        Self::over(
            doc.roles.members().map(|(_, role)| role),
            [
                doc.root_account.as_deref(),
                doc.break_glass_account.as_deref(),
            ]
            .into_iter()
            .flatten(),
        )
    }

    /// The accounts that reach root among `roles` with `named` as the root account and the break-glass account, which is
    /// what a server's grants document holds of them, so that a policy judges a server by the roles and the accounts
    /// that it compiles there (bundle.md, "Accounts that reach root").
    pub(crate) fn over(
        roles: impl Iterator<Item = &'a Role>,
        named: impl IntoIterator<Item = &'a str>,
    ) -> Self {
        let mut reached: HashSet<&str> = HashSet::from([ROOT_ACCOUNT, BSD_ROOT_ACCOUNT]);
        reached.extend(named);
        let mut walk: Vec<&str> = reached.iter().copied().collect();
        // The accounts of the roles that run commands as a user, by that user.
        let mut runners: HashMap<&str, Vec<&str>> = HashMap::new();
        for role in roles {
            let account = role.account.as_str();
            if !role.sudo.is_empty() && reached.insert(account) {
                walk.push(account);
            }
            for (user, commands) in role.sudo_as.members() {
                if !commands.is_empty() {
                    runners.entry(user).or_default().push(account);
                }
            }
        }
        while let Some(user) = walk.pop() {
            for account in runners.get(user).into_iter().flatten().copied() {
                if reached.insert(account) {
                    walk.push(account);
                }
            }
        }
        Self(reached)
    }

    pub(crate) fn contains(&self, account: &str) -> bool {
        self.0.contains(account)
    }
}
