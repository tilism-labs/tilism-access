//! The rules of bundle.md on delegations and the scopes that bound them.

use super::document::{Doc, Scope};
use super::lookups::{Lookups, Reach};
use super::places::account_name;
use crate::document::{DELEGATION_KINDS, Fault, check_expiry, threshold_fits};
use crate::names::{check_host_name, check_unreserved_delegation_id};

type Outcome = Result<(), Fault>;

/// Each ID is a delegation ID that is not reserved, the quorum is from 1 to the number of keys and at most 15, and the
/// delegation lapses after 1970. Each scope has at least 1 host and 1 kind, every kind is `cert` or `policy`, every
/// host is a host name, and every account is an account name that is not reserved. A scope with the `policy` kind names
/// no account that reaches root, because a policy delegate holds a quorum of its own and no admin threshold, so root
/// would otherwise be 1 quorum away. A scope with only the `cert` kind may name one, for the bounded lines of its own
/// CA, which only the owner writes.
pub(super) fn check(doc: &Doc, lookups: &Lookups<'_>) -> Outcome {
    for (id, delegation) in doc.delegations.members() {
        check_unreserved_delegation_id(id)
            .map_err(|fault| Fault::name("a delegation's ID", fault))?;
        if !threshold_fits(delegation.quorum, delegation.keys.len()) {
            return Err(Fault::invalid(
                "a delegation's quorum is not from 1 to the number of its keys, and at most 15",
            ));
        }
        check_expiry(delegation.expires, "a delegation's expiry")?;
        check_scope(&lookups.reach, &delegation.scope)?;
    }
    Ok(())
}

fn check_scope(reach: &Reach<'_>, scope: &Scope) -> Outcome {
    if scope.hosts.is_empty() || scope.kinds.is_empty() {
        return Err(Fault::invalid(
            "a delegation's scope needs at least 1 host and 1 kind",
        ));
    }
    if scope
        .kinds
        .iter()
        .any(|kind| !DELEGATION_KINDS.contains(&kind.as_str()))
    {
        return Err(Fault::invalid(
            "a delegation's scope has a kind that is neither cert nor policy",
        ));
    }
    for host in &scope.hosts {
        check_host_name(host).map_err(|fault| Fault::name("a delegation's scope host", fault))?;
    }
    for account in &scope.accounts {
        account_name("a delegation's scope account", account)?;
        if scope.signs_documents() && reach.contains(account) {
            return Err(Fault::invalid(
                "a delegation that signs documents names an account that reaches root",
            ));
        }
    }
    Ok(())
}
