//! Rule 15 of policydoc.md, "Rules a document satisfies on its own": the vendor-run routine CA.

use std::collections::HashSet;

use super::document::{Doc, GrantKind};
use super::lookups::Lookups;
use crate::document::Fault;

/// The longest certificate that a routine grant may allow when the vendor holds a routine CA that the document names,
/// 1 hour, and the lifetime that a routine grant with no `ttl_s` has.
const MAX_VENDOR_ROUTINE_TTL: u64 = 3600;

/// Rule 15. When the vendor holds the routine CA it could mint any certificate, so root comes only from a per-request
/// approval under a key that the owner holds. The document then has no envelope grant, and no routine grant of a role
/// whose account is the account of a role that has any sudo command, in the global role or in any host's version of it.
/// The rule compares accounts, as the request lookup does, because a host gives an account the sudo of every role of
/// that account. Owner grants and approval grants are not restricted. When the document also names a `routine_ca`,
/// every routine grant's lifetime, its `ttl_s` or 3,600 when it has none, is at most 3,600 seconds, so that a
/// certificate stolen from the vendor's CA lives at most an hour. A document with no `routine_ca` issues no routine
/// certificate, so that bound does not read it.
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
                if doc.routine_ca.is_some()
                    && grant.ttl_s.unwrap_or(MAX_VENDOR_ROUTINE_TTL) > MAX_VENDOR_ROUTINE_TTL
                {
                    return Err(Fault::invalid(
                        "the routine CA is run by the vendor, and a routine grant's lifetime is over 3,600 seconds",
                    ));
                }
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
