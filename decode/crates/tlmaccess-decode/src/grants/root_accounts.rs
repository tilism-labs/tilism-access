//! The rules of bundle.md on the root account and the break-glass account.
//!
//! The root account is a real, named account other than `root`, which only a certificate from an admin key or a delegate
//! key reaches. The break-glass account is the owner's own account, and carries the emergency keys on a host that has a
//! root account.

use super::document::Doc;
use super::places::account_name;
use crate::document::Fault;
use crate::names::ROOT_ACCOUNT;

type Outcome = Result<(), Fault>;

/// The root account and the break-glass account go together, differ, are account names that are not reserved and not
/// `root`, and when the document holds them under `accounts`, have no routine principal and no routine bounded line.
pub(super) fn check(doc: &Doc) -> Outcome {
    let (root, break_glass) = (
        doc.root_account.as_deref(),
        doc.break_glass_account.as_deref(),
    );
    match (root, break_glass) {
        (None, Some(_)) => {
            return Err(Fault::invalid(
                "break_glass_account is set without a root_account",
            ));
        }
        (Some(_), None) if !doc.break_glass.is_empty() => {
            return Err(Fault::invalid(
                "emergency keys on a host with a root account need a break_glass_account, since root cannot log in there",
            ));
        }
        (Some(root), Some(break_glass)) if root == break_glass => {
            return Err(Fault::invalid("break_glass_account is the root account"));
        }
        _ => {}
    }
    for (what, account) in [
        ("the root account", root),
        ("the break-glass account", break_glass),
    ] {
        if let Some(account) = account {
            check_account(doc, what, account)?;
        }
    }
    Ok(())
}

fn check_account(doc: &Doc, what: &str, account: &str) -> Outcome {
    account_name(what, account)?;
    if account == ROOT_ACCOUNT {
        return Err(Fault::invalid(&format!(
            "{what} is root, and it is another account"
        )));
    }
    if doc
        .accounts
        .get(account)
        .is_some_and(super::document::Account::trusts_routine_ca)
    {
        return Err(Fault::invalid(&format!(
            "{what} has a routine principal or a routine bounded line, and it takes certificates from an admin or delegate key only"
        )));
    }
    Ok(())
}
