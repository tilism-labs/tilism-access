//! Who can log in to 1 server, for the Servers tab of the apps, from the policy that `follow` verified and the grants
//! document that `follow` verified as the server's base (signer.md, "Bundles").
//!
//! The owner's and the agents' logins are the policy's, by the lookups of policydoc.md ("The owner's login principals",
//! "What a request for access may get" and "Which accounts the routine CA may issue for"), and the delegates' are the
//! base's, because only a grants document names the principals that a delegate added (bundle.md, "The account
//! object"). With no base the decoder says so and lists nothing, since a policy alone does not show what the server
//! applies.

use crate::BundleStore;
use crate::grants;
use crate::head::PolicyHead;
use crate::names::OWNER;
use crate::policy::{self, Stored};
use crate::refusal::Refusal;
use crate::text::{Quoted, Text, escape};
use crate::texts::{self, fill};
use crate::utc::end_time;

/// What the login is for, in the order that [`Logins::lines`] lists them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LoginSource {
    /// A grant of the owner.
    Owner,
    /// A grant of an agent.
    Agent,
    /// A principal that a delegate added to the server's grants document.
    Delegated,
}

/// 1 way to log in to the server.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct LoginLine {
    /// The account that the login is as, and nothing else of the principal.
    pub principal: String,
    /// `owner`, the agent's name, or the delegation's ID.
    pub who: String,
    /// Whose grant the login is.
    pub source: LoginSource,
    /// The Unix time at which the login ends, which only a delegated login has: the end of its delegation or of the base,
    /// whichever is first. The owner's and the agents' logins follow the policy, whose grants state no end.
    pub until: Option<i64>,
    /// The line as the owner reads it, from the client strings.
    pub sentence: Text,
}

/// Who can log in to 1 server.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Logins {
    /// The logins, the owner's first, then the agents', then the delegates', each by account and then by name.
    pub lines: Vec<LoginLine>,
    /// The sentence that says this device cannot show the logins yet, when it holds no verified base for the server. Then
    /// `lines` is empty.
    pub none_held: Option<Text>,
}

/// Who can log in to `server`, from `policy` and the base that `bundles` holds for the server.
///
/// `policy` is opened as a baseline is (see [`crate::policy::tenant_of`]), and the base as the base of a grants document
/// is, against `policy`'s tenant and `server`. The agents' logins are those that policydoc.md's lookups of a request and
/// of what the routine CA may issue cover, which an approval, a routine or an envelope grant gives, and root has none
/// on a server with a `root_account`, for the owner or an agent. The lines hold no time check: a delegate's `until` is
/// for the app to read against its clock.
///
/// # Errors
///
/// [`Refusal::StoredPolicy`] for a `policy` that does not open, [`Refusal::UnlistedServer`] for a `server` that it does
/// not list, the refusal of the `bundles` when it fails, and [`Refusal::StoredBundle`] for a base that is not what its
/// head says or is of another tenant or server. A server with no base is no refusal: the answer has none held.
pub fn who_can_log_in(
    policy: &PolicyHead,
    server: &str,
    bundles: &dyn BundleStore,
) -> Result<Logins, Refusal> {
    let stored = Stored::open(policy)?;
    let doc = stored.doc();
    if doc.hosts.get(server).is_none() {
        return Err(Refusal::UnlistedServer(Quoted::new(server)));
    }
    let Some(head) = bundles.stored(server)? else {
        return Ok(Logins {
            lines: Vec::new(),
            none_held: Some(fill(texts::LOGINS_NONE_HELD, &[("host", escape(server))])),
        });
    };
    let base = grants::open_base(&head, &doc.tenant, server)?;
    let mut lines = owner_lines(doc, server);
    lines.extend(agent_lines(doc, server));
    lines.extend(delegate_lines(base.doc()));
    lines.sort_by(|a, b| (a.source, &a.principal, &a.who).cmp(&(b.source, &b.principal, &b.who)));
    Ok(Logins {
        lines,
        none_held: None,
    })
}

fn owner_lines(doc: &policy::Doc, server: &str) -> Vec<LoginLine> {
    doc.owner_logins()
        .into_iter()
        .filter(|(_, on)| *on == server)
        .map(|(account, _)| LoginLine {
            principal: account.to_owned(),
            who: OWNER.to_owned(),
            source: LoginSource::Owner,
            until: None,
            sentence: fill(texts::LOGINS_OWNER, &[("account", escape(account))]),
        })
        .collect()
}

fn agent_lines(doc: &policy::Doc, server: &str) -> Vec<LoginLine> {
    doc.agent_logins(server)
        .into_iter()
        .map(|(account, agent)| LoginLine {
            principal: account.to_owned(),
            who: agent.to_owned(),
            source: LoginSource::Agent,
            until: None,
            sentence: fill(
                texts::LOGINS_AGENT,
                &[("agent", escape(agent)), ("account", escape(account))],
            ),
        })
        .collect()
}

/// A login for each principal list that an account holds under a delegation, which ends at the smaller of the
/// delegation's `expires` and the document's own, as a host ends it (bundle.md, "What a delegate's principals grant").
/// The reader holds every such list to a delegation of the document, so walking the delegations misses none.
fn delegate_lines(base: &grants::Doc) -> Vec<LoginLine> {
    let mut lines = Vec::new();
    for (id, delegation) in base.delegations.members() {
        let until = delegation.expires.min(base.expires);
        for (account, held) in base.accounts.members() {
            if held
                .delegated
                .get(id)
                .is_some_and(|added| !added.is_empty())
            {
                lines.push(LoginLine {
                    principal: account.to_owned(),
                    who: id.to_owned(),
                    source: LoginSource::Delegated,
                    until: Some(until),
                    sentence: fill(
                        texts::LOGINS_DELEGATE,
                        &[
                            ("delegation", escape(id)),
                            ("account", escape(account)),
                            ("expires", end_time(until)),
                        ],
                    ),
                });
            }
        }
    }
    lines
}
