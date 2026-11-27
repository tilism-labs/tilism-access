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

pub(crate) use ends::{Headlines, RETIRE_LEAD, Reach, Scope, retire_sentence, who_and_what};
pub(crate) use entry::named as named_entry;

use super::authority::Authority;
use super::document::{Record, Role};
use crate::canonical;
use crate::decoded::Decoded;
use crate::description::Detail;
use crate::document::{Fault, Reason, decoded};
use crate::names::RevocationScope;
use crate::policy::Stored;
use crate::refusal::Refusal;
use crate::request::Context;
use crate::sshsig::Request;
use crate::text::{Text, escape};
use crate::utc::moment;

pub(crate) fn describe_owner(context: &Context, request: &Request<'_>) -> Result<Decoded, Refusal> {
    describe(Role::Owner, context, request)
}

pub(crate) fn describe_agent(context: &Context, request: &Request<'_>) -> Result<Decoded, Refusal> {
    describe(Role::Agent, context, request)
}

/// Describes the record of `request`, which is signed in the namespace of `role`, against the stored policy of `context`
/// when it has one. It signs exactly the preimage of the message that it read.
fn describe(role: Role, context: &Context, request: &Request<'_>) -> Result<Decoded, Refusal> {
    let record = Record::read(role, request.message).map_err(refuse(role))?;
    let stored = context.policy.as_ref().map(Stored::open).transpose()?;
    let authority = stored.as_ref().map(|stored| Authority::of(stored.doc()));
    let description = match role {
        Role::Owner => owner::describe(&record, authority.as_ref())?,
        Role::Agent => agent::describe(&record, authority.as_ref())?,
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

/// Where the record applies, as the owner reads it.
fn scope_text(scope: &RevocationScope) -> Text {
    match scope {
        RevocationScope::Tenant => Text::fixed("every server of the tenant"),
        RevocationScope::Server(name) => Text::join([Text::fixed("the server "), escape(name)]),
    }
}

/// The rows that every record of the 2 roles starts its details with.
fn record_details(record: &Record) -> Vec<Detail> {
    vec![
        Detail::labelled("tenant", escape(&record.tenant)),
        Detail::labelled("scope", scope_text(&record.scope)),
        Detail::labelled("written at", moment(record.ts)),
    ]
}
