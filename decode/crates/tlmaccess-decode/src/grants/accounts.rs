//! The rules of bundle.md on agents, accounts, the principals that delegates added, and bounded lines.

use super::document::{BoundedLine, Doc};
use super::lookups::Lookups;
use super::places::{account_name, principal};
use crate::document::Fault;
use crate::names::{ROOT_ACCOUNT, ROUTINE, check_line_command, check_line_from};

type Outcome = Result<(), Fault>;

/// Each agent name and each account name is an account name that is not reserved, each admin principal and each routine
/// principal is a principal, and a document that has any routine principal has a routine CA, because such a principal
/// renders nothing without one.
pub(super) fn check(doc: &Doc) -> Outcome {
    for (name, _) in doc.agents.members() {
        account_name("an agent's name", name)?;
    }
    for (name, account) in doc.accounts.members() {
        account_name("an account's name", name)?;
        for admin in &account.admin_principals {
            principal("an admin principal", admin)?;
        }
        for routine in &account.routine_principals {
            principal("a routine principal", routine)?;
        }
        if !account.routine_principals.is_empty() && doc.routine_ca.is_none() {
            return Err(Fault::invalid(
                "an account has a routine principal, and the document has no routine CA",
            ));
        }
    }
    Ok(())
}

/// Every list in an account's `delegated` map is under the ID of a delegation that the document holds, which has the
/// `policy` kind, names the account in its scope and names the document's server in its scope, and every principal in it
/// is a principal. Such a principal needs a routine CA as a routine one does. An owner who narrows a delegation has to
/// drop what it granted, because a document that keeps the principals is refused.
pub(super) fn check_delegated(doc: &Doc, lookups: &Lookups<'_>) -> Outcome {
    for (name, account) in doc.accounts.members() {
        for (id, principals) in account.delegated.members() {
            let delegate = lookups.delegates.get(id).ok_or_else(|| {
                Fault::invalid(
                    "an account has principals under a delegation that the document lacks",
                )
            })?;
            if !delegate.signs_documents || !delegate.names_account(name) || !delegate.covers_server
            {
                return Err(Fault::invalid(
                    "an account has principals under a delegation that does not sign documents for that account on this server",
                ));
            }
            for delegated in principals {
                principal("a delegated principal", delegated)?;
            }
            if !principals.is_empty() && doc.routine_ca.is_none() {
                return Err(Fault::invalid(
                    "an account has a delegated principal, and the document has no routine CA",
                ));
            }
        }
    }
    Ok(())
}

/// The principal of a bounded line is a principal, its command and its `from` satisfy their grammars, and the CA it
/// trusts is a CA that the document has. A line of the routine CA needs a routine CA, and on `root` a command. A line of a
/// delegation needs a delegation that signs certificates, names the account and names the server, and on an account that
/// reaches root a command, so that 1 stolen delegate key cannot open a root shell.
pub(super) fn check_bounded(doc: &Doc, lookups: &Lookups<'_>) -> Outcome {
    for (name, account) in doc.accounts.members() {
        for line in &account.bounded {
            principal("a bounded line's principal", &line.principal)?;
            if let Some(command) = &line.command {
                check_line_command(command)
                    .map_err(|fault| Fault::name("a bounded line's command", fault))?;
            }
            if let Some(from) = &line.from {
                check_line_from(from)
                    .map_err(|fault| Fault::name("a bounded line's from", fault))?;
            }
            if line.ca == ROUTINE {
                check_routine_line(doc, name, line)?;
            } else {
                check_delegated_line(lookups, name, line)?;
            }
        }
    }
    Ok(())
}

fn check_routine_line(doc: &Doc, account: &str, line: &BoundedLine) -> Outcome {
    if doc.routine_ca.is_none() {
        return Err(Fault::invalid(
            "a bounded line trusts the routine CA, and the document has none",
        ));
    }
    if account == ROOT_ACCOUNT && line.command.is_none() {
        return Err(Fault::invalid(
            "a bounded line of the routine CA on root has no command",
        ));
    }
    Ok(())
}

fn check_delegated_line(lookups: &Lookups<'_>, account: &str, line: &BoundedLine) -> Outcome {
    if line.command.is_none() && lookups.reach.contains(account) {
        return Err(Fault::invalid(
            "a bounded line of a delegation has no command, and its account reaches root",
        ));
    }
    let delegate = lookups
        .delegates
        .get(line.ca.as_str())
        .filter(|delegate| delegate.signs_certificates)
        .ok_or_else(|| {
            Fault::invalid(
                "a bounded line trusts a CA that is no delegation that signs certificates",
            )
        })?;
    if !delegate.names_account(account) || !delegate.covers_server {
        return Err(Fault::invalid(
            "a bounded line trusts a delegation whose scope does not name its account and this server",
        ));
    }
    Ok(())
}
