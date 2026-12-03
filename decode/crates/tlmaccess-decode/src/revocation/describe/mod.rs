//! The describers of the 2 revocation records that the helper signs: the owner's, which the admin key signs after the
//! owner approves it, and the agent's, which the read key signs with no prompt.
//!
//! The steps, in order:
//!
//! 1. The message is read with [`Record::read`], so that every rule of revocation.md that needs nothing else holds.
//! 2. The stored policy, if there is one, is held to what its head says (`Stored::open`), and the record is judged
//!    against it (`authority`): its tenant, and what its role may revoke. An owner record with no stored policy is
//!    described with its tenant shown and nothing judged, because the owner reads the record and approves it. An agent
//!    record with no stored policy is refused, because the read key signs with no prompt and the helper cannot bound what
//!    it signs without knowing which keys and names are agents.
//!
//! No rule of the record's times is judged here: revocation.md's "Expiry and the clock" reads the host's high-water
//! mark and never a signer's clock, and it lets an entry past its `not_after` stay in a record, so a refusal by the
//! helper's clock would turn away a record that every host keeps.
//!
//! A fault of the record is a [`Refusal::Revocation`]. A `?` on a [`Fault`] in a function that returns a [`Refusal`]
//! compiles and reports the fault as the policy's, because the policy reader has the same fault type, so every
//! conversion here goes through [`refuse`] and the functions that judge return a [`Fault`].

mod agent;
mod ends;
mod entry;
mod owner;

pub(crate) use ends::{Headlines, Namer, Place, RETIRE_LEAD, Reach, Scope, retire_sentence};
pub(crate) use entry::named as named_entry;

use super::authority::Authority;
use super::document::{Record, Role};
use crate::canonical;
use crate::carry::Held;
use crate::decoded::Decoded;
use crate::description::Detail;
use crate::document::{Fault, Reason, decoded};
use crate::headline::{Line, Name};
use crate::names::RevocationScope;
use crate::policy::Stored;
use crate::refusal::Refusal;
use crate::request::Context;
use crate::show::account_name;
use crate::sshsig::Request;
use crate::text::{Text, escape};
use crate::utc::moment;

/// Describes the owner record of `sign --message-stdin`, which holds none of the records that a retire names and so
/// refuses a record with a retire.
pub(crate) fn describe_owner(context: &Context, request: &Request<'_>) -> Result<Decoded, Refusal> {
    let record = read_owner(request)?;
    describe(Role::Owner, context, request, &record, None)
}

/// Describes `record`, the owner record that [`read_owner`] read from `request`, with what each retire in it ends.
/// `targets` are the records that the retire names, 1 for each distinct ID in the order of first naming, which the
/// caller has held to their IDs by their hash.
pub(crate) fn describe_owner_ending(
    context: &Context,
    request: &Request<'_>,
    record: &Record,
    targets: &[Held],
) -> Result<Decoded, Refusal> {
    describe(Role::Owner, context, request, record, Some(targets))
}

pub(crate) fn describe_agent(context: &Context, request: &Request<'_>) -> Result<Decoded, Refusal> {
    let record = read(Role::Agent, request)?;
    describe(Role::Agent, context, request, &record, None)
}

/// Reads the message of `request` as a record of `role`, which is signed in the namespace of `role`, and holds it to
/// what an owner device signs: no `add` beside a `retire` (`Record::unsigned`), whatever the role, so that the read key
/// signs none either.
fn read(role: Role, request: &Request<'_>) -> Result<Record, Refusal> {
    let record = Record::read(role, request.message).map_err(refuse(role))?;
    record
        .unsigned()
        .map_or(Ok(record), |unsigned| Err(Refusal::Record(unsigned.into())))
}

/// Reads the message of `request` as an owner record that an owner device signs.
pub(crate) fn read_owner(request: &Request<'_>) -> Result<Record, Refusal> {
    read(Role::Owner, request)
}

/// Describes `record`, which is the message of `request` read as a record of `role`, against the stored policy of
/// `context` when it has one. It signs exactly the preimage of the message that it read. `targets` are the records that
/// an owner record's retire names, which only an owner record has.
fn describe(
    role: Role,
    context: &Context,
    request: &Request<'_>,
    record: &Record,
    targets: Option<&[Held]>,
) -> Result<Decoded, Refusal> {
    let stored = context.policy.as_ref().map(Stored::open).transpose()?;
    let authority = stored.as_ref().map(|stored| Authority::of(stored.doc()));
    let description = match role {
        Role::Owner => owner::describe(record, authority.as_ref(), targets)?,
        Role::Agent => agent::describe(record, authority.as_ref())?,
    };
    Ok(decoded(role.namespace(), request, description))
}

/// The refusal that a fault of a record of `role` is. A fault of the reader's own use of its schema is a bug of the
/// decoder and no property of any record, so it is [`Refusal::SchemaMisuse`] for the record's namespace.
fn refuse(role: Role) -> impl Fn(Fault) -> Refusal + Copy {
    move |fault| {
        if fault.reason() == Reason::Document(canonical::Reason::SchemaMisuse) {
            Refusal::SchemaMisuse {
                namespace: role.namespace(),
            }
        } else {
            Refusal::Revocation(fault)
        }
    }
}

/// How a scope of the tenant reads, and the words before the server of a scope of 1 server.
const TENANT_SCOPE: &str = "every server of the tenant";
const SERVER_SCOPE: &str = "the server ";

/// Where the record applies, as the owner reads it.
fn scope_text(scope: &RevocationScope) -> Text {
    match scope {
        RevocationScope::Tenant => Text::fixed(TENANT_SCOPE),
        RevocationScope::Server(name) => Text::join([Text::fixed(SERVER_SCOPE), escape(name)]),
    }
}

/// [`scope_text`] for a headline.
///
/// # Errors
///
/// [`Refusal::Description`] for a server that is not a server name, which the record's reader refused already.
fn scope_line(scope: &RevocationScope) -> Result<Line, Refusal> {
    Ok(match scope {
        RevocationScope::Tenant => Line::fixed(TENANT_SCOPE),
        RevocationScope::Server(name) => {
            Line::join([Line::fixed(SERVER_SCOPE), Line::name(&Name::server(name)?)])
        }
    })
}

/// The rows that every record of the 2 roles starts its details with.
fn record_details(record: &Record) -> Vec<Detail> {
    vec![
        Detail::labelled("tenant", account_name(&record.tenant)),
        Detail::labelled("scope", scope_text(&record.scope)),
        Detail::labelled("written at", moment(record.ts)),
    ]
}
