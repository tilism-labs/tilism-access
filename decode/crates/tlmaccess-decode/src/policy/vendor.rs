//! Rule 15 of policydoc.md, "Rules a document satisfies on its own": the vendor-run routine CA.

use std::collections::HashSet;

use super::document::{Doc, GrantKind};
use super::lookups::Lookups;
use crate::document::Fault;

/// Rule 15. When the vendor holds the routine CA it could mint any certificate, so root comes only from a per-request
/// approval under a key that the owner holds. The document then has no envelope grant, and no routine grant of a role
/// whose account is the account of a role that has any sudo command, in the global role or in any host's version of it.
/// The rule compares accounts, as the request lookup does, because a host gives an account the sudo of every role of
/// that account. Owner grants and approval grants are not restricted.
pub(super) fn check(doc: &Doc, lookups: &Lookups<'_>) -> Result<(), Fault> {
    if !doc.vendor_operated() {
        return Ok(());
    }
    let with_sudo: HashSet<&str> = doc
        .roles
        .members()
        .chain(
            doc.hosts
                .members()
                .flat_map(|(_, host)| host.roles.members()),
        )
        .filter(|(_, role)| !role.sudo.is_empty())
        .map(|(_, role)| role.account.as_str())
        .collect();
    for grant in &doc.grants {
        match grant.kind() {
            GrantKind::Owner | GrantKind::Approval => {}
            GrantKind::Envelope => {
                return Err(Fault::invalid(
                    "the routine CA is run by the vendor, which gets no envelope grant",
                ));
            }
            // A role that the document lacks, which rule 12 refuses, has no account and so no sudo.
            GrantKind::Routine => {
                if lookups
                    .role_accounts
                    .get(grant.as_name.as_str())
                    .is_some_and(|account| with_sudo.contains(account))
                {
                    return Err(Fault::invalid(
                        "the routine CA is run by the vendor, and a routine grant gives an account that has sudo",
                    ));
                }
            }
        }
    }
    Ok(())
}
