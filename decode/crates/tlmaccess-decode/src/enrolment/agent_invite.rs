//! The agent invite (agentdoc.md, "The invite"): the owner's statement that the holder of a join token may bring 1 new
//! agent key to the coordinator.

use super::invite::{COMMITS, Invite, LIMITS, NameRule, commits_detail};
use crate::canonical::{Field, Schema};
use crate::decoded::Decoded;
use crate::description::{Description, Detail};
use crate::document::{Document, decoded};
use crate::names::check_agent_name;
use crate::refusal::Refusal;
use crate::request::Context;
use crate::sshsig::Request;
use crate::text::{Text, escape};
use crate::utc::{self, moment};

pub(crate) const NAMESPACE: &str = "tlmaccess-agent-invite";

/// The fields in UTF-16 order, as agentdoc.md lists them. `commits` is required from v0.2, so a v0.1 invite is refused
/// as missing it.
pub(super) static FIELDS: [Field; 7] = [
    Field::required("agent", Schema::Str),
    Field::required("commits", COMMITS),
    Field::required("expires", Schema::Uint),
    Field::required("invite_id", Schema::Str),
    Field::required("invite_key", Schema::Str),
    Field::required("tenant", Schema::Str),
    Field::required("ts", Schema::Uint),
];

const AGENT: NameRule = NameRule {
    field: "agent",
    check: check_agent_name,
    why: "the agent is not an account name other than owner and owner-login",
};

/// Describes an invite by the fingerprint of the key it admits and how long it lives. The headline names the agent and
/// says when the invite starts and ends, because an invite signed with a `ts` in the future must not read as one that is
/// open now. The agent is not in the reason, whose cap a name of 32 bytes next to a fingerprint and a life could pass.
pub(crate) fn describe(_context: &Context, request: &Request<'_>) -> Result<Decoded, Refusal> {
    let document = Document::read(NAMESPACE, request.message, &LIMITS, &FIELDS)?;
    let invite = Invite::read(&document, &AGENT)?;
    let commits = commits_detail(&document)?;
    let agent = escape(invite.name);
    let description = Description::new(
        Text::join([
            Text::fixed("invite a new agent to join (key "),
            escape(&invite.key.fingerprint()),
            Text::fixed(", valid for "),
            escape(&utc::duration(invite.life)),
            Text::fixed(")"),
        ]),
        Text::fixed("Agent invite"),
        vec![Text::join([
            Text::fixed("Whoever holds the join token can bring 1 new agent key named "),
            agent.clone(),
            Text::fixed(" to the coordinator from "),
            moment(invite.signed_at),
            Text::fixed(" until "),
            moment(invite.expires),
            Text::fixed(", and the agent exists only once you apply a policy that adds its key."),
        ])],
        None,
        [Detail::labelled("agent", agent), commits]
            .into_iter()
            .chain(invite.details())
            .collect(),
    )?;
    Ok(decoded(NAMESPACE, request, description))
}
