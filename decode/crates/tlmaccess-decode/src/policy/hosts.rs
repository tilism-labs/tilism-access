//! Rules 7 to 9 of policydoc.md, "Rules a document satisfies on its own": the fields of each host, the break-glass
//! account of a host with a root account, and the roles that a host replaces.
//!
//! The 3 rules run together, 1 host at a time, after the root names of the whole document are collected.

use std::collections::HashMap;

use super::document::{Doc, Host};
use super::lookups::Lookups;
use super::roles::{self, RootNames};
use crate::document::{Fault, Reason};
use crate::names::{
    ROOT_ACCOUNT, check_account_name, check_address, check_not_reserved, check_server_name,
    check_target,
};

type Outcome = Result<(), Fault>;

const MAX_PORT: u64 = 65_535;

/// The reserved CA host name of hostedca.md. A `ca_host` of that name is the vendor's hosted CA, so no host of the
/// document takes it for a key or a name.
const HOSTED_CA_HOST: &str = "tlmaccess-hosted-ca";

/// The host that holds each name and address of the document. A host's key, its `names` and its `addrs` are 1
/// namespace, because the owner signs each host's certificate with the principals that the document gives it, so a
/// host that listed another's name would be accepted as that host.
#[derive(Default)]
struct Claimed<'a>(HashMap<&'a str, &'a str>);

impl<'a> Claimed<'a> {
    /// Gives `name` to `host`, and refuses the reserved CA host name for every host. A host may claim a name twice, its
    /// own key included.
    fn claim(&mut self, host: &'a str, name: &'a str) -> Outcome {
        if name == HOSTED_CA_HOST {
            return Err(Fault::new(
                Reason::Name,
                "a host takes the reserved CA host name of the hosted CA",
            ));
        }
        match self.0.insert(name, host) {
            Some(owner) if owner != host => Err(Fault::new(
                Reason::Name,
                "a name or an address belongs to 2 different hosts",
            )),
            _ => Ok(()),
        }
    }
}

/// Rules 7 to 9, for each host in the order of the document.
pub(super) fn check(doc: &Doc, lookups: &Lookups<'_>) -> Outcome {
    let root = RootNames::of(doc);
    let mut claimed = Claimed::default();
    for (key, host) in doc.hosts.members() {
        check_fields(&mut claimed, key, host)?;
        check_break_glass(doc, host)?;
        check_roles(lookups, &root, host)?;
    }
    Ok(())
}

/// Rule 7. The key, each name and each tag is a lower-case host name, each address is an address, no name or address
/// belongs to 2 hosts, the port is at most 65,535, the root account is an account name, and a target is a target, whose
/// user is the text before its `@`.
fn check_fields<'a>(claimed: &mut Claimed<'a>, key: &'a str, host: &'a Host) -> Outcome {
    check_server_name(key).map_err(|fault| Fault::name("a host's key", fault))?;
    claimed.claim(key, key)?;
    for name in &host.names {
        check_server_name(name).map_err(|fault| Fault::name("a host's name", fault))?;
        claimed.claim(key, name)?;
    }
    for address in &host.addrs {
        check_address(address).map_err(|fault| Fault::name("a host's address", fault))?;
        claimed.claim(key, address)?;
    }
    for tag in &host.tags {
        check_server_name(tag).map_err(|fault| Fault::name("a host's tag", fault))?;
    }
    if host.port.is_some_and(|port| port > MAX_PORT) {
        return Err(Fault::invalid("a host's port is over 65,535"));
    }
    if let Some(target) = &host.target {
        check_target(target).map_err(|fault| Fault::name("a host's target", fault))?;
    }
    if let Some(account) = &host.root_account {
        check_account_name(account).map_err(|fault| Fault::name("a host's root account", fault))?;
    }
    Ok(())
}

/// Rule 8. The owner's tool sets the grants document's break-glass account to the user of the host's target, so a host
/// with a `root_account` has a target when the document has `break_glass` keys, and the target's user is an account
/// name that is not reserved, is not `root` and is not the host's own root account. Without that the grants document
/// never renders, and the host loses its emergency keys until the owner publishes again. A host with no root account
/// has no such account.
fn check_break_glass(doc: &Doc, host: &Host) -> Outcome {
    let Some(root_account) = host.root_account.as_deref() else {
        return Ok(());
    };
    let Some(user) = host.target_user() else {
        return if doc.break_glass.is_empty() {
            Ok(())
        } else {
            Err(Fault::invalid(
                "a host with a root account has no target, and the break-glass account is the target's user",
            ))
        };
    };
    check_not_reserved(user)
        .map_err(|fault| Fault::name("the break-glass account of a host", fault))?;
    if user == ROOT_ACCOUNT || user == root_account {
        return Err(Fault::invalid(
            "the break-glass account of a host is root or the host's own root account",
        ));
    }
    Ok(())
}

/// Rule 9. Each role of the host meets the rules of a role, and replaces the global role of its name that has its
/// account.
fn check_roles(lookups: &Lookups<'_>, root: &RootNames<'_>, host: &Host) -> Outcome {
    for (name, role) in host.roles.members() {
        roles::check_body(name, role, root)?;
        if lookups
            .role_accounts
            .get(name)
            .is_none_or(|global| *global != role.account)
        {
            return Err(Fault::invalid(
                "a host's role replaces no global role of its account",
            ));
        }
    }
    Ok(())
}
