//! Rule 12 of policydoc.md, "Rules a document satisfies on its own", and the grant object it holds.
//!
//! A grant is 1 of 4 kinds, told apart by its fields, and a field that its kind does not use is refused and not
//! ignored, so that a document has 1 spelling for each meaning.

use super::document::{APPROVAL_REQUIRED, Doc, Grant, GrantKind};
use super::limits::{MAX_TTL, in_ttl_range};
use super::lookups::Lookups;
use crate::document::Fault;
use crate::names::{ROOT_ACCOUNT, check_account_name, check_command};

type Outcome = Result<(), Fault>;

/// The longest certificate of an envelope grant, 1 hour.
const MAX_ENVELOPE_TTL: u64 = 3600;

/// Rule 12. Each `as` is an account name, each `on` is `*`, a host of the document, or a tag that a host carries, each
/// `who` is `owner` or an agent of the document, each grant fits 1 kind with the limits of that kind, each routine
/// grant names a role of the document, and each command is a command.
pub(super) fn check(doc: &Doc, lookups: &Lookups<'_>) -> Outcome {
    for grant in &doc.grants {
        check_account_name(&grant.as_name).map_err(|fault| Fault::name("a grant's `as`", fault))?;
        lookups.targets.check("a grant's `on`", &grant.on)?;
        check_kind(lookups, grant)?;
    }
    Ok(())
}

/// Holds `grant` to the shape of its kind.
fn check_kind(lookups: &Lookups<'_>, grant: &Grant) -> Outcome {
    match grant.kind() {
        GrantKind::Owner => check_owner(grant),
        GrantKind::Approval => check_agent(lookups, grant).and_then(|()| check_approval(grant)),
        GrantKind::Envelope => check_agent(lookups, grant).and_then(|()| check_envelope(grant)),
        GrantKind::Routine => {
            check_agent(lookups, grant).and_then(|()| check_routine(lookups, grant))
        }
    }
}

/// What every grant that is not the owner's has: an agent of the document for `who`, and no `approval` other than
/// `required`.
fn check_agent(lookups: &Lookups<'_>, grant: &Grant) -> Outcome {
    if !lookups.agents.contains(grant.who.as_str()) {
        return Err(Fault::invalid(
            "a grant's `who` is neither owner nor an agent of the document",
        ));
    }
    if grant
        .approval
        .as_deref()
        .is_some_and(|approval| approval != APPROVAL_REQUIRED)
    {
        return Err(Fault::invalid("a grant's `approval` is not required"));
    }
    Ok(())
}

/// The owner's grant has `who`, `as` and `on`, and no other field.
fn check_owner(grant: &Grant) -> Outcome {
    if grant.ttl_s.is_some()
        || grant.command.is_some()
        || grant.approval.is_some()
        || grant.max_s.is_some()
        || grant.envelope
        || !grant.commands.is_empty()
    {
        return Err(Fault::invalid("an owner grant has only who, as and on"));
    }
    Ok(())
}

/// An approval grant has `max_s` from 60 to 86,400, and none of `ttl_s`, `command`, `commands` and `envelope`.
fn check_approval(grant: &Grant) -> Outcome {
    if grant.envelope
        || grant.ttl_s.is_some()
        || grant.command.is_some()
        || !grant.commands.is_empty()
    {
        return Err(Fault::invalid(
            "an approval grant has only who, as, on and max_s",
        ));
    }
    if !grant.max_s.is_some_and(|max| in_ttl_range(max, MAX_TTL)) {
        return Err(Fault::invalid(
            "an approval grant's max_s is not from 60 to 86,400",
        ));
    }
    Ok(())
}

/// An envelope grant is for `root`, has `ttl_s` from 60 to 3,600 and at least 1 command, and has no `max_s` and no
/// `command`. A routine CA line on root with no command would be a root shell for whoever holds the CA key.
fn check_envelope(grant: &Grant) -> Outcome {
    if grant.as_name != ROOT_ACCOUNT || grant.max_s.is_some() || grant.command.is_some() {
        return Err(Fault::invalid(
            "an envelope grant is for root, and has no command or max_s",
        ));
    }
    if !grant
        .ttl_s
        .is_some_and(|ttl| in_ttl_range(ttl, MAX_ENVELOPE_TTL))
    {
        return Err(Fault::invalid(
            "an envelope grant's ttl_s is not from 60 to 3,600",
        ));
    }
    if grant.commands.is_empty() {
        return Err(Fault::invalid("an envelope grant lists at least 1 command"));
    }
    grant.commands.iter().try_for_each(|command| {
        check_command(command).map_err(|fault| Fault::name("an envelope grant's command", fault))
    })
}

/// A routine grant has no `max_s` and no `commands`, a `ttl_s` from 60 to 86,400 when it has one, a `command` that is a
/// command, and a role of the document in `as`.
fn check_routine(lookups: &Lookups<'_>, grant: &Grant) -> Outcome {
    if grant.max_s.is_some() || !grant.commands.is_empty() {
        return Err(Fault::invalid(
            "a routine grant has no max_s and no commands",
        ));
    }
    if grant.ttl_s.is_some_and(|ttl| !in_ttl_range(ttl, MAX_TTL)) {
        return Err(Fault::invalid(
            "a routine grant's ttl_s is not from 60 to 86,400",
        ));
    }
    if let Some(command) = &grant.command {
        check_command(command).map_err(|fault| Fault::name("a routine grant's command", fault))?;
    }
    if !lookups.role_accounts.contains_key(grant.as_name.as_str()) {
        return Err(Fault::invalid(
            "a routine grant's `as` is no role of the document",
        ));
    }
    Ok(())
}
