//! Rule 13 of policydoc.md, "Rules a document satisfies on its own": each delegation and the scope that bounds it.

use std::collections::HashSet;

use super::document::{Delegation, Doc, Scope};
use super::limits::{MAX_TTL, check_policy_expiry, in_ttl_range};
use super::lookups::Lookups;
use crate::document::{CERT_KIND, DELEGATION_KINDS, Fault, threshold_fits};
use crate::names::{check_account_name, check_command, check_delegation_id, check_server_name};

type Outcome = Result<(), Fault>;

/// Rule 13. Each ID is a delegation ID, the quorum and the expiry are in range, and each scope names at least 1 host
/// and 1 kind from the 2, hosts that exist, accounts, agents of the document and commands that are what they should
/// be, and a `max_ttl_s` that is absent or from 60 to 86,400. A delegation that names its `host` is held to
/// [`check_host`] before its scope, which is the order of the reference reader.
pub(super) fn check(doc: &Doc, lookups: &Lookups<'_>) -> Outcome {
    let mut taken = HashSet::new();
    for (id, delegation) in doc.delegations.members() {
        check_delegation_id(id).map_err(|fault| Fault::name("a delegation's ID", fault))?;
        check_limits(delegation)?;
        if let Some(host) = delegation.host.as_deref() {
            check_host(lookups, &mut taken, delegation, host)?;
        }
        check_scope(lookups, &delegation.scope)?;
    }
    Ok(())
}

/// What rule 13 asks of a delegation that `host` holds, in the order of the reference reader: `host` is a lower-case
/// host name (`Name`) and the key of a host of the document, never one of its `names` or a tag, the delegation has
/// exactly 1 key, its kinds are exactly `["cert"]`, its hosts are exactly `[host]`, and no earlier delegation named the
/// host, which `taken` holds. The quorum needs no check here, because [`check_limits`] allows only 1 for 1 key.
fn check_host<'a>(
    lookups: &Lookups<'_>,
    taken: &mut HashSet<&'a str>,
    delegation: &Delegation,
    host: &'a str,
) -> Outcome {
    check_server_name(host).map_err(|fault| Fault::name("a delegation's host", fault))?;
    if !lookups.targets.has_host(host) {
        return Err(Fault::invalid(
            "a delegation's host is not the key of a host of the document",
        ));
    }
    if delegation.keys.len() != 1 {
        return Err(Fault::invalid("a delegation with a host has exactly 1 key"));
    }
    if delegation.scope.kinds != [CERT_KIND] {
        return Err(Fault::invalid(
            "a delegation with a host has exactly the kinds [\"cert\"]",
        ));
    }
    if delegation.scope.hosts != [host] {
        return Err(Fault::invalid(
            "a delegation with a host has exactly its host as the scope's hosts",
        ));
    }
    if !taken.insert(host) {
        return Err(Fault::invalid(
            "2 delegations have the same host, and a host holds 1",
        ));
    }
    Ok(())
}

/// The quorum is from 1 to the number of keys and at most 15, and the delegation lapses after 1970 and at most
/// 9999-12-31T23:59:59Z.
fn check_limits(delegation: &Delegation) -> Outcome {
    if !threshold_fits(delegation.quorum, delegation.keys.len()) {
        return Err(Fault::invalid(
            "a delegation's quorum is not from 1 to the number of its keys, and at most 15",
        ));
    }
    check_policy_expiry(delegation.expires, "a delegation's expiry")
}

fn check_scope(lookups: &Lookups<'_>, scope: &Scope) -> Outcome {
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
        lookups.targets.check("a delegation's scope host", host)?;
    }
    for account in &scope.accounts {
        check_account_name(account)
            .map_err(|fault| Fault::name("a delegation's scope account", fault))?;
    }
    if scope
        .agents
        .iter()
        .any(|agent| !lookups.agents.contains(agent.as_str()))
    {
        return Err(Fault::invalid(
            "a delegation's scope names an agent that the document lacks",
        ));
    }
    for command in &scope.commands {
        check_command(command)
            .map_err(|fault| Fault::name("a delegation's scope command", fault))?;
    }
    if scope
        .max_ttl_s
        .is_some_and(|ttl| !in_ttl_range(ttl, MAX_TTL))
    {
        return Err(Fault::invalid(
            "a delegation's max_ttl_s is not from 60 to 86,400",
        ));
    }
    Ok(())
}
