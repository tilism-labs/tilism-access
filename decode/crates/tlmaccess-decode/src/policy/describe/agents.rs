//! The agents of a policy: what the owner's agents sign in with, and from where.

use std::collections::{BTreeMap, BTreeSet};

use super::report::{Action, Kind, Report};
use crate::KeyLine;
use crate::change::{Delta, Shown, by_name, push_named, which_differ};
use crate::decoded::AgentKey;
use crate::policy::document::GrantKind;
use crate::policy::{Agent, Doc};
use crate::show::{addresses, fields, joined, key, sentence_list, target};
use crate::text::{Text, escape};
use crate::texts;

/// What a grant of an approval or of an envelope is called after its target, in the words of the grants' own rows
/// (`approval required`, `envelope`), so that the sentence says no more than the grant gives.
const APPROVAL: &str = " (approval required)";
const ENVELOPE: &str = " (envelope)";

/// An agent whose key the owner's device must pair: one that the policy adds, or one whose key it replaces.
struct Arrival<'a> {
    name: &'a str,
    agent: &'a Agent,
    replaces: bool,
}

impl Arrival<'_> {
    /// The sentence of the change sentence that names the agent, its key and what its grants in `doc` give it, which is
    /// the form of signer.md's "An agent's key". It is a sentence of its own, so that the commas and "and"s of 1 agent
    /// stay inside its own words. An agent that the policy adds with routine grants of 1 role is the client string
    /// `agent-adds`, which the CLI shows too. A key that replaces another says so, because the owner then pairs with a
    /// new holder of a name that is already trusted.
    fn sentence(&self, doc: &Doc) -> Text {
        let name = escape(self.name);
        let key = escape(&self.agent.key.fingerprint());
        let on = grants_of(doc, self.name);
        if let (false, [((role, None), targets)]) = (self.replaces, on.as_slice()) {
            return texts::fill(
                texts::AGENT_ADDS,
                &[
                    ("agent", name),
                    ("key", key),
                    ("role", escape(role)),
                    ("targets", on_targets(targets)),
                ],
            );
        }
        let (start, middle) = if self.replaces {
            ("It gives agent ", " a new key, ")
        } else {
            ("It adds agent ", ", key ")
        };
        Text::join([
            Text::fixed(start),
            name,
            Text::fixed(middle),
            key,
            Text::fixed(", "),
            access(&on),
            Text::fixed("."),
        ])
    }
}

/// A role that grants give an agent, with the kind of grant when that is not a routine one, and the targets it is on.
type RoleOn<'a> = ((&'a str, Option<&'static str>), BTreeSet<&'a str>);

/// The roles that the grants of `doc` give the agent `name`, in order, each with the targets it is on and the kind of
/// grant when that is not a routine one.
fn grants_of<'a>(doc: &'a Doc, name: &str) -> Vec<RoleOn<'a>> {
    let mut on: BTreeMap<(&str, Option<&str>), BTreeSet<&str>> = BTreeMap::new();
    for grant in doc.grants.iter().filter(|grant| grant.who == name) {
        let kind = match grant.kind() {
            GrantKind::Approval => Some(APPROVAL),
            GrantKind::Envelope => Some(ENVELOPE),
            GrantKind::Owner | GrantKind::Routine => None,
        };
        on.entry((&grant.as_name, kind))
            .or_default()
            .insert(&grant.on);
    }
    on.into_iter().collect()
}

/// The targets of a role as a sentence's list, the `{targets}` of the client strings.
fn on_targets(targets: &BTreeSet<&str>) -> Text {
    sentence_list(targets.iter().copied().map(target).collect())
}

/// What the roles `on` give an agent. A grant of the agent's own is the only way its key opens a login on a server,
/// except that a delegation whose scope names no agent may sign for any agent of the document (policydoc.md, "What a
/// delegate may sign", checks 6 and 7), which the delegation's own note names, so an agent with no grant says so and no
/// more.
fn access(on: &[RoleOn<'_>]) -> Text {
    if on.is_empty() {
        return Text::fixed("with no grants of its own");
    }
    joined(
        " and ",
        on.iter().map(|((role, kind), targets)| {
            Text::join([
                Text::fixed("to role "),
                escape(role),
                Text::fixed(" on "),
                on_targets(targets),
                Text::fixed(kind.unwrap_or_default()),
            ])
        }),
    )
}

/// Writes a row for each agent that is added, removed, or has another key or `from`, names each kept agent whose `from`
/// widens, and gives back the keys that the owner's device must pair: the key of each agent that is added and the new key
/// of each agent whose key is replaced, by agent name. The rows, the keys and the change sentence's naming of those agents
/// all come from the 1 comparison of the agents, so they cannot disagree.
pub(super) fn compare(report: &mut Report, old: &Doc, new: &Doc) -> Vec<AgentKey> {
    let delta = Delta::between(&by_name(&old.agents), &by_name(&new.agents));
    let arrivals = arriving(&delta);
    name_arrivals(report, new, &arrivals);
    name_widening(report, &delta);
    let keys = arrivals
        .iter()
        .map(|arrival| AgentKey::new(arrival.name, &arrival.agent.key))
        .collect();
    push_named(report, Kind::Agents, "agent", delta);
    keys
}

/// The agents that `delta` adds and the kept ones whose key is replaced, by name.
fn arriving<'a>(delta: &'a Delta<'a, String, Agent>) -> Vec<Arrival<'a>> {
    let added = delta.added.iter().map(|(name, agent)| Arrival {
        name,
        agent,
        replaces: false,
    });
    let replaced = delta
        .kept
        .iter()
        .filter(|(_, was, now)| replaces(&was.key, &now.key))
        .map(|(name, _, now)| Arrival {
            name,
            agent: now,
            replaces: true,
        });
    let mut arrivals: Vec<Arrival<'a>> = added.chain(replaced).collect();
    arrivals.sort_by(|a, b| a.name.cmp(b.name));
    arrivals
}

/// Names every agent of `arrivals` in the change sentence, with no cap: the owner reads that sentence and not the
/// details, a hostile `tilism` can ask for any key under any name (signer.md, "An agent's key"), and an agent past a
/// cap would be a key that the owner approves unnamed.
fn name_arrivals(report: &mut Report, doc: &Doc, arrivals: &[Arrival<'_>]) {
    for arrival in arrivals {
        report.tell_key(Kind::Agents, arrival.sentence(doc));
    }
}

/// Names in the change sentence each kept agent whose `from` lets its certificates be used from more addresses, with the
/// addresses it now has. The row of the agent says only that it differs in `from`, which reads the same for a narrowing.
fn name_widening(report: &mut Report, delta: &Delta<'_, String, Agent>) {
    for (name, was, now) in &delta.kept {
        if from_widens(was.from.as_deref(), now.from.as_deref()) {
            report.note(
                Kind::Agents,
                Action::Changed,
                Text::join([
                    Text::fixed("agent "),
                    escape(name),
                    Text::fixed(" (from, now "),
                    addresses(now.from.as_deref()),
                    Text::fixed(")"),
                ]),
            );
        }
    }
}

/// Whether the from list `new` allows an address that `old` did not. An absent `from` means any address (policydoc.md,
/// "The agent object"), so removing it widens, and a list widens when it has an item that `old` lacks. Each address
/// and prefix has 1 spelling, so the items compare as text. A list that trades a prefix for a host inside it counts as
/// wider, which says more than the change does and never less.
pub(super) fn from_widens(old: Option<&str>, new: Option<&str>) -> bool {
    match (old, new) {
        (None, _) => false,
        (Some(_), None) => true,
        (Some(old), Some(new)) => new
            .split(',')
            .any(|item| !old.split(',').any(|was| was == item)),
    }
}

/// Whether `new` is another key than `old`, which `Shown::differing` and the keys that need pairing both ask. Keys are
/// compared by identity because the pairing code binds the key that the join carries, and a FIDO twin of a key is the
/// same holder, so swapping a key for its twin brings in nobody for the owner to pair with.
fn replaces(old: &KeyLine, new: &KeyLine) -> bool {
    old.identity() != new.identity()
}

impl Shown for Agent {
    fn show(&self) -> Text {
        fields([
            ("key", key(&self.key)),
            ("from", addresses(self.from.as_deref())),
        ])
    }

    fn differing(&self, old: &Self) -> Vec<&'static str> {
        let Self { key, from } = self;
        which_differ([
            ("key", replaces(&old.key, key)),
            ("from", *from != old.from),
        ])
    }
}
