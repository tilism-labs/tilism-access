//! The tie of a grants document to the policy (signer.md, "The bundle tie"), which `internal/signer`'s `CheckBundleTie`
//! holds the Go signer to.
//!
//! A grants document names no policy hash or version, so its tie is its tenant, its server and what the compile copies
//! from the policy: the fields, the root and break-glass accounts, and the delegations, roles and agents that reach the
//! server. A bundle signed under the policy's approval is what a host takes as its quorum, its revocation keys, its CA,
//! its emergency keys and the keys that its delegates and agents sign in with, so a value that the policy does not name
//! is 1 that the owner never approved.
//!
//! [`check`] is a function of the 2 documents, so that a caller can pass the policy of the same request as the
//! document. The bundle's `accounts` are tied only through the command of a bounded line, because the describer shows
//! them in words against the bundle's base, or in full. They are also what the account of each role must be reached by.

use std::collections::{BTreeMap, BTreeSet};

use crate::KeyLine;
use crate::document::{Entries, Role};
use crate::grants::{self, Doc};
use crate::names::ROUTINE;
use crate::policy::{self, Doc as Policy, Host};
use crate::refusal::{BundleTieFault, EntryFault, TiedEntry, TiedField};
use crate::text::Quoted;

/// Refuses `doc` unless its tenant is `policy`'s, its server is a server of `policy`, the fields of [`tied`] are
/// `policy`'s, and each delegation, role and agent of `doc` is 1 that `policy` has for the server, with the same
/// values. A document may hold fewer of each than `policy` has, because the compile copies only what reaches the
/// server. The fault does not say which policy `policy` is, which is for the caller to say.
pub(super) fn check(doc: &Doc, policy: &Policy) -> Result<(), BundleTieFault> {
    if doc.tenant != policy.tenant {
        return Err(BundleTieFault::Tenant);
    }
    let Some(host) = policy.hosts.get(&doc.server) else {
        return Err(BundleTieFault::Server);
    };
    if let Some(field) = first_difference(tied(doc, policy, host)) {
        return Err(BundleTieFault::Field(field));
    }
    delegations(doc, policy)?;
    roles(doc, policy, host)?;
    agents(doc, policy)?;
    bounded_commands(doc, policy)
}

/// The first of `rows` that is not the policy's, each a name and whether the document's value is the policy's.
fn first_difference<T: Copy, const N: usize>(rows: [(T, bool); N]) -> Option<T> {
    rows.into_iter()
        .find_map(|(name, same)| (!same).then_some(name))
}

/// The 1 list of the fields that a grants document copies from the policy, each with whether it is the policy's. A key
/// is compared by its line, as Go compares the strings, and the lists of keys are compared as sets, because the compile
/// and the policy order them their own ways. `admin_keys` and `read_keys` are compared with the keys of the policy's
/// entries. `recovery_keys` is compared by encoding with the policy's admin keys of kind `recovery`, and an absent list is
/// empty, so a bundle that leaves the backup out is refused. The accounts are the server's: its `root_account`, and its
/// owner account when the policy has emergency keys and none otherwise.
fn tied(doc: &Doc, policy: &Policy, host: &Host) -> [(TiedField, bool); 13] {
    let break_glass_account = if policy.break_glass.is_empty() {
        None
    } else {
        host.owner_account()
    };
    [
        (
            TiedField::AdminKeys,
            same_keys(
                &doc.admin_keys,
                policy.admin_keys.iter().map(|admin| &admin.key),
            ),
        ),
        (
            TiedField::AdminThreshold,
            doc.admin_threshold == policy.admin_threshold,
        ),
        (
            TiedField::RecoveryKeys,
            encodings(&doc.recovery_keys) == encodings(policy.recovery_keys()),
        ),
        (
            TiedField::ReadKeys,
            same_keys(
                &doc.read_keys,
                policy.read_keys.iter().map(|read| &read.key),
            ),
        ),
        (
            TiedField::RoutineCa,
            same_key(doc.routine_ca.as_ref(), policy.routine_ca.as_ref()),
        ),
        (
            TiedField::RoutineCaOperator,
            doc.routine_ca_operator == policy.routine_ca_operator,
        ),
        (
            TiedField::NarrowingKey,
            same_key(doc.narrowing_key.as_ref(), policy.narrowing_key.as_ref()),
        ),
        (
            TiedField::SyncKeys,
            same_keys(&doc.sync_keys, &policy.sync_keys),
        ),
        (
            TiedField::RoutineSyncHours,
            doc.routine_sync_hours == policy.routine_sync_hours,
        ),
        (
            TiedField::BreakGlass,
            same_keys(&doc.break_glass, &policy.break_glass),
        ),
        (TiedField::Expires, doc.expires == policy.expires),
        (
            TiedField::RootAccount,
            doc.root_account == host.root_account,
        ),
        (
            TiedField::BreakGlassAccount,
            doc.break_glass_account.as_deref() == break_glass_account,
        ),
    ]
}

/// Each delegation of `doc` is the policy's delegation of its ID, at least 1 of whose `hosts` covers the server
/// (policydoc.md, "Which servers a target covers"). Its keys, kinds and accounts are the policy's as sets, its quorum
/// and expiry are the policy's, and its `hosts` is the server alone, because the compile writes the server and nothing
/// else there.
fn delegations(doc: &Doc, policy: &Policy) -> Result<(), BundleTieFault> {
    for (id, ours) in doc.delegations.members() {
        let theirs = known(&policy.delegations, TiedEntry::Delegation, id)?;
        if !policy.covers(&theirs.scope.hosts, &doc.server) {
            return Err(entry_fault(
                TiedEntry::Delegation,
                id,
                EntryFault::NotOnServer,
            ));
        }
        if let Some(field) = first_difference(delegation_rows(&doc.server, ours, theirs)) {
            return Err(entry_fault(
                TiedEntry::Delegation,
                id,
                EntryFault::Differs(field),
            ));
        }
    }
    Ok(())
}

fn delegation_rows(
    server: &str,
    ours: &grants::Delegation,
    theirs: &policy::Delegation,
) -> [(&'static str, bool); 6] {
    [
        ("keys", same_keys(&ours.keys, &theirs.keys)),
        ("kinds", same_set(&ours.scope.kinds, &theirs.scope.kinds)),
        (
            "accounts",
            same_set(&ours.scope.accounts, &theirs.scope.accounts),
        ),
        ("quorum", ours.quorum == theirs.quorum),
        ("expires", ours.expires == theirs.expires),
        ("hosts", ours.scope.hosts == [server]),
    ]
}

/// Each role of `doc` is the role of its name in the version that the server uses (`Policy::role_on`). Its account is
/// the policy's, and its groups, its sudo commands and the commands of each run-as user are the policy's as sets, with
/// the same run-as users. Its account must also be 1 that the document reaches (`reaches`).
fn roles(doc: &Doc, policy: &Policy, host: &Host) -> Result<(), BundleTieFault> {
    for (name, ours) in doc.roles.members() {
        let theirs = policy
            .role_on(host, name)
            .ok_or_else(|| entry_fault(TiedEntry::Role, name, EntryFault::Unknown))?;
        if let Some(field) = first_difference(role_rows(ours, theirs)) {
            return Err(entry_fault(
                TiedEntry::Role,
                name,
                EntryFault::Differs(field),
            ));
        }
        if !reaches(doc, &ours.account) {
            return Err(entry_fault(TiedEntry::Role, name, EntryFault::Unreached));
        }
    }
    Ok(())
}

/// Whether `doc` names `account` in its `accounts` or in the `accounts` of 1 of its delegations. The compile copies a
/// role only for a routine grant or a delegation that names its account, so a role that nothing reaches would make a host
/// create an account, with its groups and sudo, that no change the owner sees explains.
fn reaches(doc: &Doc, account: &str) -> bool {
    doc.accounts.get(account).is_some()
        || doc.delegations.members().any(|(_, delegation)| {
            delegation
                .scope
                .accounts
                .iter()
                .any(|named| named == account)
        })
}

fn role_rows(ours: &Role, theirs: &Role) -> [(&'static str, bool); 4] {
    [
        ("account", ours.account == theirs.account),
        ("groups", same_set(&ours.groups, &theirs.groups)),
        ("sudo", same_set(&ours.sudo, &theirs.sudo)),
        ("sudo_as", run_as(&ours.sudo_as) == run_as(&theirs.sudo_as)),
    ]
}

/// What each run-as user may run, as sets. A user with no commands is still a user, so a role that lists 1 differs from
/// a role that does not.
fn run_as(sudo_as: &Entries<Vec<String>>) -> BTreeMap<&str, BTreeSet<&String>> {
    sudo_as
        .members()
        .map(|(user, commands)| (user, commands.iter().collect()))
        .collect()
}

/// Each agent of `doc` is the policy's agent of its name, and its `keys` hold exactly that agent's `key`.
fn agents(doc: &Doc, policy: &Policy) -> Result<(), BundleTieFault> {
    for (name, ours) in doc.agents.members() {
        let theirs = known(&policy.agents, TiedEntry::Agent, name)?;
        if ours.keys.len() != 1 || !same_key(ours.keys.first(), Some(&theirs.key)) {
            return Err(entry_fault(
                TiedEntry::Agent,
                name,
                EntryFault::Differs("keys"),
            ));
        }
    }
    Ok(())
}

/// A bounded line under a delegation's CA has a command among that delegation's `commands` when the policy lists any,
/// because the bundle carries no `commands` of its own and the host holds the delegate to them through these lines.
fn bounded_commands(doc: &Doc, policy: &Policy) -> Result<(), BundleTieFault> {
    let lines = doc
        .accounts
        .members()
        .flat_map(|(_, account)| &account.bounded)
        .filter(|line| line.ca != ROUTINE);
    for line in lines {
        let commands = &known(&policy.delegations, TiedEntry::Delegation, &line.ca)?
            .scope
            .commands;
        let allowed = commands.is_empty()
            || line
                .command
                .as_ref()
                .is_some_and(|command| commands.contains(command));
        if !allowed {
            return Err(BundleTieFault::LineCommand {
                delegation: Quoted::new(&line.ca),
            });
        }
    }
    Ok(())
}

/// The entry of `entries` that the document's `id` names, or the fault that the policy has none.
fn known<'a, T>(
    entries: &'a Entries<T>,
    entry: TiedEntry,
    id: &str,
) -> Result<&'a T, BundleTieFault> {
    entries
        .get(id)
        .ok_or_else(|| entry_fault(entry, id, EntryFault::Unknown))
}

fn entry_fault(entry: TiedEntry, id: &str, fault: EntryFault) -> BundleTieFault {
    BundleTieFault::Entry {
        entry,
        id: Quoted::new(id),
        fault,
    }
}

fn same_key(ours: Option<&KeyLine>, theirs: Option<&KeyLine>) -> bool {
    ours.map(KeyLine::line) == theirs.map(KeyLine::line)
}

fn same_keys<'a>(
    ours: impl IntoIterator<Item = &'a KeyLine>,
    theirs: impl IntoIterator<Item = &'a KeyLine>,
) -> bool {
    lines(ours) == lines(theirs)
}

fn lines<'a>(keys: impl IntoIterator<Item = &'a KeyLine>) -> BTreeSet<String> {
    keys.into_iter().map(KeyLine::line).collect()
}

fn encodings<'a>(keys: impl IntoIterator<Item = &'a KeyLine>) -> BTreeSet<&'a [u8]> {
    keys.into_iter().map(KeyLine::wire).collect()
}

fn same_set(ours: &[String], theirs: &[String]) -> bool {
    ours.iter().collect::<BTreeSet<_>>() == theirs.iter().collect::<BTreeSet<_>>()
}
