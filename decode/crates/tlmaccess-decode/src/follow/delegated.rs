//! A delegated entry of a run, held to the document before it as bundle.md holds a walk over documents that were applied
//! in the past: the chain rules of "Version, chain and hash" and the rules of "Delegated documents", without the clock.
//! A grants document carries no signing time, so a delegation that has lapsed since must not fail a step that was
//! lawful when it applied. This is the Rust twin of `CheckStep` in `pkg/bundle`.
//!
//! A step that fails is `None`, and the run that holds it gives no base. The reason is not kept, because no caller shows
//! it.

use super::bases::Document;
use super::frame::Entry;
use crate::KeyLine;
use crate::grants::{Account, BoundedLine, DELEGATED_NAMESPACE, Delegation, Doc, Entries};
use crate::signed_entry::{SecondVerifier, Signed};

/// The fields of a grants document that a delegate may change. `version` and `previous` are the chain rules' own.
const DELEGATE_MAY_CHANGE: [&str; 3] = ["accounts", "version", "previous"];

/// The fields that the comparison with the applied document leaves out although a delegate may not change them. A
/// delegated document never has `confirm_by` (`grants::check_delegated`), and the applied document that it follows may.
const NOT_COMPARED: [&str; 1] = ["confirm_by"];

/// The account that a document without that account is compared with.
static NO_ACCOUNT: Account = Account {
    admin_principals: Vec::new(),
    routine_principals: Vec::new(),
    bounded: Vec::new(),
    delegated: Entries(Vec::new()),
};

/// `Some` when `rule` holds, so that a step reads as a list of rules that each end in `?`.
fn ensure(rule: bool) -> Option<()> {
    rule.then_some(())
}

/// The document of `entry`, which a delegation of `was` signed, when `entry` is a lawful successor of `was`.
pub(super) fn step(
    was: &Document,
    entry: &Entry<'_>,
    verifier: &dyn SecondVerifier,
) -> Option<Document> {
    let applied = was.doc();
    let keys: Vec<KeyLine> = signing(applied)
        .flat_map(|(_, delegation)| delegation.keys.iter().cloned())
        .collect();
    let signers = Signed {
        verifier,
        namespace: DELEGATED_NAMESPACE,
        message: entry.document,
        signatures: &entry.signatures,
    }
    .verified(&keys, 1)
    .ok()?;
    let (id, delegation) = signing_delegation(applied, &signers)?;
    let next = Document::read(entry.document, true)?;
    follows(was, &next)?;
    held_to_scope(was, &next, id, delegation)?;
    Some(next)
}

/// The delegations of `applied` that may sign documents, with their IDs.
fn signing(applied: &Doc) -> impl Iterator<Item = (&str, &Delegation)> {
    applied
        .delegations
        .members()
        .filter(|(_, delegation)| delegation.scope.signs_documents())
}

/// The delegation whose keys all of `signers` are, when they meet its quorum. `signers` are distinct keys, which
/// `Signed::verified` gives, and a key is compared by its encoding, as the signature check names it.
fn signing_delegation<'d>(
    applied: &'d Doc,
    signers: &[&KeyLine],
) -> Option<(&'d str, &'d Delegation)> {
    let delegation_of = |signer: &KeyLine| {
        signing(applied).find(|(_, delegation)| {
            delegation
                .keys
                .iter()
                .any(|key| key.wire() == signer.wire())
        })
    };
    let (id, delegation) = delegation_of(signers.first()?)?;
    ensure(
        signers
            .iter()
            .all(|signer| delegation_of(signer).is_some_and(|(found, _)| found == id)),
    )?;
    ensure(usize::try_from(delegation.quorum).is_ok_and(|quorum| signers.len() >= quorum))?;
    Some((id, delegation))
}

/// The chain rules for a delegated document: a version exactly 1 above the document before it, and the hash of it as
/// `previous`. The tenant and the server are held by `held_to_scope`, because they are fields that a delegate may not
/// change.
fn follows(was: &Document, next: &Document) -> Option<()> {
    ensure(was.doc().version.checked_add(1) == Some(next.doc().version))?;
    ensure(was.head.is_named_by(next.doc().previous.as_deref()))
}

/// What delegation `id` may change in `was`: only the accounts, in the accounts that its scope names, and only on a
/// server that its scope covers.
fn held_to_scope(was: &Document, next: &Document, id: &str, delegation: &Delegation) -> Option<()> {
    let (applied, doc) = (was.doc(), next.doc());
    ensure(delegation.scope.hosts.contains(&doc.server))?;
    let except = [DELEGATE_MAY_CHANGE.as_slice(), NOT_COMPARED.as_slice()].concat();
    ensure(next.object.equals_but(&was.object, &except))?;
    accounts_changed(applied, doc, id, &delegation.scope.accounts)
}

/// Holds the accounts of `next` to what delegation `id` may do to those of `applied`, within `scope_accounts`.
fn accounts_changed(applied: &Doc, next: &Doc, id: &str, scope_accounts: &[String]) -> Option<()> {
    for (name, now) in next.accounts.members() {
        let old = applied.accounts.get(name);
        let was = old.unwrap_or(&NO_ACCOUNT);
        ensure(was.admin_principals == now.admin_principals)?;
        if old.is_some() && same_access(was, now) {
            continue;
        }
        ensure(scope_accounts.iter().any(|account| account == name))?;
        ensure(now.bounded.iter().all(|line| has_line(&was.bounded, line)))?;
        ensure(
            was.bounded
                .iter()
                .all(|line| line.ca == id || has_line(&now.bounded, line)),
        )?;
        ensure(
            now.routine_principals
                .iter()
                .all(|principal| was.routine_principals.contains(principal)),
        )?;
        delegated_lists(was, now, name, id, &next.server)?;
    }
    for (name, old) in applied.accounts.members() {
        if next.accounts.get(name).is_some() {
            continue;
        }
        ensure(scope_accounts.iter().any(|account| account == name))?;
        ensure(old.admin_principals.is_empty())?;
        ensure(old.bounded.iter().all(|line| line.ca == id))?;
        ensure(old.delegated.members().all(|(by, _)| by == id))?;
    }
    Some(())
}

/// Holds the delegated principals of an account of the next document to what delegation `id` may do: leave the lists of
/// every other delegation as they are, and in its own list remove any principal and add `<account>@<server>`.
fn delegated_lists(
    was: &Account,
    now: &Account,
    account: &str,
    id: &str,
    server: &str,
) -> Option<()> {
    let added = format!("{account}@{server}");
    for (by, principals) in now.delegated.members() {
        let before = was.delegated.get(by);
        if by == id {
            ensure(principals.iter().all(|principal| {
                *principal == added || before.is_some_and(|list| list.contains(principal))
            }))?;
        } else {
            ensure(before == Some(principals))?;
        }
    }
    ensure(
        was.delegated
            .members()
            .all(|(by, _)| by == id || now.delegated.get(by).is_some()),
    )
}

/// Whether `was` and `now` give the same access besides their admin principals, which are held apart: the routine
/// principals, the bounded lines and the delegated principals, entry for entry.
fn same_access(was: &Account, now: &Account) -> bool {
    was.routine_principals == now.routine_principals
        && was.bounded.len() == now.bounded.len()
        && was
            .bounded
            .iter()
            .zip(&now.bounded)
            .all(|(old, new)| same_line(old, new))
        && was.delegated.len() == now.delegated.len()
        && was
            .delegated
            .members()
            .zip(now.delegated.members())
            .all(|(old, new)| old == new)
}

/// Whether `lines` has `line`.
fn has_line(lines: &[BoundedLine], line: &BoundedLine) -> bool {
    lines.iter().any(|held| same_line(held, line))
}

/// Whether 2 bounded lines are the same in every field.
fn same_line(a: &BoundedLine, b: &BoundedLine) -> bool {
    a.ca == b.ca && a.principal == b.principal && a.command == b.command && a.from == b.from
}
