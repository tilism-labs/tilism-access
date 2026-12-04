//! The headlines of a policy's access fields (signer.md, "Approval headlines"): the agents, the delegations, the grants,
//! the hosts and the roles, each change in the class of that section's 4 steps and with its whole reach, every absent
//! field named as what its absence means.
//!
//! Each field tells what its own change does, and what that gives or takes through another field. So the grants are
//! judged over the hosts of the new document, which leaves a server that a grant reaches because a host gained a tag to
//! the host's headline, and the hosts are judged by the grants and the delegations of the new document, which leaves a
//! grant that the change adds to the grant's headline. A headline names its servers by [`Reach::policy`], the 1 owner of
//! the forms of <servers>.

mod agents;
mod delegations;
mod grants;
mod hosts;
mod roles;

use std::collections::{BTreeSet, HashMap};

use crate::grants::lookups::Reach as RootReach;
use crate::headline::{Class, Line, Name};
use crate::names::OWNER;
use crate::policy::targets::Target;
use crate::policy::{Doc, Host};
use crate::refusal::Refusal;
use crate::revocation::Reach;

/// 1 headline of an access field, before the policy's headlines mark the ones that the threshold holds.
pub(super) struct Change {
    pub(super) field: &'static str,
    pub(super) subject: Line,
    pub(super) class: Option<Class>,
    pub(super) line: Line,
}

/// The headlines of the access fields of `new` against `old`.
///
/// # Errors
///
/// [`Refusal::Description`] for a name of either document outside its grammar, which their reader refused already, so
/// it is a bug of the caller.
pub(super) fn changes(old: &Doc, new: &Doc) -> Result<Vec<Change>, Refusal> {
    let mut out = Vec::new();
    agents::changes(old, new, &mut out)?;
    delegations::changes(old, new, &mut out)?;
    grants::changes(old, new, &mut out)?;
    hosts::changes(old, new, &mut out)?;
    roles::changes(old, new, &mut out)?;
    Ok(out)
}

/// The servers where a subject gains or loses, with whether it reaches every server enrolled later by `*`, and the
/// values of `on` or of a scope's `hosts` through which it reaches them.
#[derive(Default)]
struct Servers<'a> {
    named: BTreeSet<&'a str>,
    later: bool,
    through: BTreeSet<&'a str>,
}

impl<'a> Servers<'a> {
    fn is_empty(&self) -> bool {
        self.named.is_empty() && !self.later
    }

    /// Takes in `server`, which the subject reaches through `on`.
    fn add(&mut self, server: &'a str, on: &'a str) {
        self.named.insert(server);
        self.through.insert(on);
    }

    /// Takes in every server enrolled later, which the subject reaches through `*`.
    fn add_later(&mut self, on: &'a str) {
        self.later = true;
        self.through.insert(on);
    }

    /// The servers as a headline names them, with every server of `doc` as the scope's servers.
    fn line(&self, doc: &Doc) -> Result<Line, Refusal> {
        let all = server_names(doc);
        let named: Vec<&str> = self.named.iter().copied().collect();
        let through: Vec<&str> = self.through.iter().copied().collect();
        Reach::policy(&named, self.later, &all, &through).line()
    }
}

/// The servers of `doc`, by the name that is each host's key, in name order.
fn server_names(doc: &Doc) -> Vec<&str> {
    let mut names: Vec<&str> = doc.hosts.members().map(|(name, _)| name).collect();
    names.sort_unstable();
    names
}

/// `who` of a grant as a subject: "you" for the owner, and the agent otherwise.
fn who(who: &str) -> Result<Line, Refusal> {
    if who == OWNER {
        return Ok(Line::fixed("you"));
    }
    Ok(Line::name(&Name::agent(who)?))
}

/// `who` of a grant as an owner: "your" for the owner, and "<agent>'s" otherwise.
fn whose(who: &str) -> Result<Line, Refusal> {
    if who == OWNER {
        return Ok(Line::fixed("your"));
    }
    Ok(Line::join([
        Line::name(&Name::agent(who)?),
        Line::fixed("'s"),
    ]))
}

/// The accounts that reach root on each server of a policy (bundle.md, "Accounts that reach root"), judged by what the
/// server's grants document holds of them: the global roles with the server's own replacing them, its `root_account`,
/// and its owner account when the policy has emergency keys, which is then its break-glass account. Each server is
/// judged once, when a headline first asks of it.
struct Root<'a> {
    doc: &'a Doc,
    by_server: HashMap<&'a str, RootReach<'a>>,
}

impl<'a> Root<'a> {
    fn of(doc: &'a Doc) -> Self {
        Self {
            doc,
            by_server: HashMap::new(),
        }
    }

    /// Whether `account` reaches root on `server`, whose host object is `host`.
    fn reaches(&mut self, server: &'a str, host: &'a Host, account: &str) -> bool {
        let doc = self.doc;
        self.by_server
            .entry(server)
            .or_insert_with(|| {
                let roles = doc
                    .roles
                    .members()
                    .map(move |(name, global)| host.roles.get(name).unwrap_or(global));
                let break_glass = (!doc.break_glass.is_empty())
                    .then(|| host.owner_account())
                    .flatten();
                RootReach::over(
                    roles,
                    host.root_account.as_deref().into_iter().chain(break_glass),
                )
            })
            .contains(account)
    }
}

/// Whether `on`, a grant's `on` or a value of a scope's `hosts`, is `*`, which also reaches every server enrolled later.
fn is_any(on: &str) -> bool {
    matches!(Target::of(on), Target::Any)
}

/// The servers of `doc` that `on` covers.
fn covered<'a>(doc: &'a Doc, on: &str) -> impl Iterator<Item = (&'a str, &'a Host)> {
    let target = Target::of(on);
    doc.hosts
        .members()
        .filter(move |(name, host)| target.covers(name, host))
}

/// `items` as a sentence's list, or nothing when there are none.
fn listed(items: Vec<Line>) -> Option<Line> {
    (!items.is_empty()).then(|| Line::sentence_list(items))
}
