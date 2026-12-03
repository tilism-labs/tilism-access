//! The agent invite (agentdoc.md, "The invite"): the owner's statement that the holder of a join token may bring 1 new
//! agent key to the coordinator.

use super::invite::{COMMITS, Invite, LIMITS, NameRule, commits_detail};
use crate::canonical::{Field, Schema};
use crate::decoded::Decoded;
use crate::description::{Description, Detail};
use crate::document::{Document, decoded};
use crate::headline::{Name, reason_from};
use crate::names::check_agent_name;
use crate::refusal::Refusal;
use crate::request::Context;
use crate::sshsig::Request;
use crate::text::{Text, escape};
use crate::utc;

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

/// Describes an invite by the agent that whoever holds the join token may add and the time that the invite ends. The
/// agent exists only once the owner applies a policy that adds its key, and the details say when the invite starts, so
/// that an invite signed with a `ts` in the future shows it.
///
/// # Errors
///
/// The refusals of agentdoc.md's rules of the invite and of `commits`, each with a sentence that says which.
pub(crate) fn describe(_context: &Context, request: &Request<'_>) -> Result<Decoded, Refusal> {
    let document = Document::read(NAMESPACE, request.message, &LIMITS, &FIELDS)?;
    let invite = Invite::read(&document, &AGENT)?;
    let commits = commits_detail(&document)?;
    let headlines = invite.headlines(
        "agent",
        "Let whoever holds the join token add agent ",
        Name::agent(invite.name)?,
    );
    let description = Description::new(
        reason_from(&headlines),
        Text::fixed("Agent invite"),
        headlines,
        None,
        [
            Detail::labelled("agent", escape(invite.name)),
            Detail::labelled("valid for", escape(&utc::duration(invite.life))),
            commits,
        ]
        .into_iter()
        .chain(invite.details())
        .collect(),
    )?;
    Ok(decoded(NAMESPACE, request, description))
}
