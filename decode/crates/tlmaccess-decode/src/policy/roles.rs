//! Rule 10 of policydoc.md, "Rules a document satisfies on its own", and the checks of a role's body that rule 9 shares
//! for the roles of a host.

use std::collections::HashSet;

use super::document::{Doc, Role};
use crate::document::{Fault, Reason};
use crate::names::{BSD_ROOT_ACCOUNT, ROOT_ACCOUNT, check_account_name};

type Outcome = Result<(), Fault>;

/// The accounts that are root by name: `root`, `toor`, the `root_account` of any host, and the account that a host
/// with a root account takes as its owner account. A role gives none of them to anyone, because root is reached by a
/// sudo command and by approval, so a routine certificate for one of them would be root.
///
/// The root names are those of the whole document, so that a role is checked against the root accounts of the hosts
/// that come after it as well as those before.
pub(crate) struct RootNames<'a>(HashSet<&'a str>);

impl<'a> RootNames<'a> {
    pub(crate) fn of(doc: &'a Doc) -> Self {
        let mut names = HashSet::from([ROOT_ACCOUNT, BSD_ROOT_ACCOUNT]);
        for (_, host) in doc.hosts.members() {
            names.extend(host.root_account.as_deref());
            names.extend(host.owner_account());
        }
        Self(names)
    }

    pub(crate) fn contains(&self, name: &str) -> bool {
        self.0.contains(name)
    }
}

/// Rule 10. Each role name, account and group is an account name, and no account or run-as user is a root name.
pub(super) fn check(doc: &Doc) -> Outcome {
    let root = RootNames::of(doc);
    doc.roles
        .members()
        .try_for_each(|(name, role)| check_body(name, role, &root))
}

/// Holds a role's name, account, groups and run-as users to their grammars, and its account and run-as users out of
/// the root names. The sudo commands are not read here (policydoc.md, "The role object").
pub(super) fn check_body(name: &str, role: &Role, root: &RootNames<'_>) -> Outcome {
    let account = |what: &str, candidate: &str| {
        check_account_name(candidate).map_err(|fault| Fault::name(what, fault))?;
        if root.contains(candidate) {
            return Err(Fault::new(
                Reason::Name,
                &format!("{what} is a root name, and root is reached by sudo and by approval"),
            ));
        }
        Ok(())
    };
    check_account_name(name).map_err(|fault| Fault::name("a role's name", fault))?;
    account("a role's account", &role.account)?;
    for group in &role.groups {
        check_account_name(group).map_err(|fault| Fault::name("a role's group", fault))?;
    }
    role.sudo_as
        .members()
        .try_for_each(|(user, _)| account("a run-as user", user))
}
