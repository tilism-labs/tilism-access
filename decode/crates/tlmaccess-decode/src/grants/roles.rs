//! The rules of bundle.md on roles.
//!
//! A role's account and its run-as users are not `root`, the root account or the break-glass account, because a role on
//! one of them would give it to the role's sudo list. The policy document holds a role to a different set, the root
//! names of its hosts (`policy::roles`), so the 2 documents share the role object (`document::Role`) and no rule on it.

use super::document::Doc;
use super::places::account_name;
use crate::document::{Fault, Role};
use crate::names::{ROOT_ACCOUNT, check_sudo_command};

type Outcome = Result<(), Fault>;

/// Each role name, account, group and run-as user is an account name that is not reserved, the account and the run-as
/// users are not an account that is root by name, and each command is a sudo command.
pub(super) fn check(doc: &Doc) -> Outcome {
    for (name, role) in doc.roles.members() {
        account_name("a role's name", name)?;
        check_body(doc, role)?;
    }
    Ok(())
}

fn check_body(doc: &Doc, role: &Role) -> Outcome {
    account_name("a role's account", &role.account)?;
    not_root(doc, "a role's account", &role.account)?;
    for group in &role.groups {
        account_name("a role's group", group)?;
    }
    check_commands(&role.sudo)?;
    for (user, commands) in role.sudo_as.members() {
        account_name("a run-as user", user)?;
        not_root(doc, "a run-as user", user)?;
        check_commands(commands)?;
    }
    Ok(())
}

fn check_commands(commands: &[String]) -> Outcome {
    commands.iter().try_for_each(|command| {
        check_sudo_command(command).map_err(|fault| Fault::name("a sudo command", fault))
    })
}

/// Refuses `account`, which `what` names, when it is `root`, the root account or the break-glass account. `toor` is
/// reserved, so [`account_name`] has refused it.
fn not_root(doc: &Doc, what: &str, account: &str) -> Outcome {
    let is_root = account == ROOT_ACCOUNT
        || doc.root_account.as_deref() == Some(account)
        || doc.break_glass_account.as_deref() == Some(account);
    if is_root {
        return Err(Fault::invalid(&format!(
            "{what} is root, the root account or the break-glass account"
        )));
    }
    Ok(())
}
