//! The agent invite (agentdoc.md, "The invite"): the owner's statement that the holder of a join token may bring 1 new
//! agent key to the coordinator.

use crate::canonical::{Field, Limits, Schema};
use crate::decoded::Decoded;
use crate::description::{Description, Detail};
use crate::document::{Document, decoded};
use crate::key_line::KeyType;
use crate::names::{check_agent_name, check_hex16, check_tenant_uuid};
use crate::refusal::Refusal;
use crate::request::Context;
use crate::sshsig::Request;
use crate::text::{Text, escape};
use crate::utc::{self, moment};

pub(crate) const NAMESPACE: &str = "tlmaccess-agent-invite";

/// The most seconds from `ts` to `expires`, which is the life of the server token.
const MAX_LIFE: u64 = 3600;

/// The fields in UTF-16 order, as agentdoc.md lists them.
pub(super) static FIELDS: [Field; 6] = [
    Field::required("agent", Schema::Str),
    Field::required("expires", Schema::Uint),
    Field::required("invite_id", Schema::Str),
    Field::required("invite_key", Schema::Str),
    Field::required("tenant", Schema::Str),
    Field::required("ts", Schema::Uint),
];

/// 2,048 bytes (agentdoc.md). A string is at most the 1,024 bytes of a key line as written, which is the reference
/// reader's cap and which the longest text of an invite, its key line, fills. The memory bound is a few times what the
/// largest legal document costs, and `tests/enrolment.rs` decodes that document.
const LIMITS: Limits = Limits {
    max_bytes: 2 << 10,
    max_depth: 1,
    max_key: 10,
    max_string: 1024,
    max_entries: 6,
    max_values: 7,
    max_held: 16 << 10,
};

/// Describes an invite by the fingerprint of the key it admits and how long it lives. The headline names the agent and
/// says when the invite starts and ends, because an invite signed with a `ts` in the future must not read as one that is
/// open now. The agent is not in the reason, whose cap a name of 32 bytes next to a fingerprint and a life could pass.
pub(crate) fn describe(_context: &Context, request: &Request<'_>) -> Result<Decoded, Refusal> {
    let document = Document::read(NAMESPACE, request.message, &LIMITS, &FIELDS)?;
    let tenant = document.name(
        "tenant",
        check_tenant_uuid,
        "the tenant is not a UUID in its 1 spelling",
    )?;
    let invite_id = document.name(
        "invite_id",
        check_hex16,
        "the invite_id is not 32 lower-case hexadecimal digits",
    )?;
    let agent = document.name(
        "agent",
        check_agent_name,
        "the agent is not an account name other than owner and owner-login",
    )?;
    let (signed_at, expires) = (document.uint("ts")?, document.uint("expires")?);
    let life = expires
        .checked_sub(signed_at)
        .filter(|life| (1..=MAX_LIFE).contains(life))
        .ok_or_else(|| document.refuse("expires is not 1 to 3,600 seconds after ts"))?;
    let key = document.key_line(
        "invite_key",
        "the invite_key is not exactly 1 public key in its 1 spelling",
    )?;
    if key.key_type() != KeyType::Ed25519 {
        return Err(document.refuse("the invite_key is not an ssh-ed25519 key"));
    }

    let fingerprint = escape(&key.fingerprint());
    let description = Description::new(
        Text::join([
            Text::fixed("invite a new agent to join (key "),
            fingerprint.clone(),
            Text::fixed(", valid for "),
            escape(&utc::duration(life)),
            Text::fixed(")"),
        ]),
        Text::fixed("Agent invite"),
        Text::join([
            Text::fixed("Whoever holds the join token can bring 1 new agent key named "),
            escape(agent),
            Text::fixed(" to the coordinator from "),
            moment(signed_at),
            Text::fixed(" until "),
            moment(expires),
            Text::fixed(", and the agent exists only once you publish a policy that adds its key."),
        ]),
        None,
        vec![
            Detail::labelled("agent", escape(agent)),
            Detail::labelled("expires", moment(expires)),
            Detail::labelled("invite id", escape(invite_id)),
            Detail::labelled("invite key fingerprint", fingerprint),
            Detail::labelled("tenant", escape(tenant)),
            Detail::labelled("signed at", moment(signed_at)),
        ],
    )?;
    Ok(decoded(NAMESPACE, request, description))
}
