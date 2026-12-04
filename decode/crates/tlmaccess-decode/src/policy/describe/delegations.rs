//! The delegations of a policy: keys that sign within a scope until a time.

use std::collections::BTreeMap;

use super::report::{Action, Kind, Report};
use crate::change::{Delta, Shown, by_name, identities, push_named, which_differ};
use crate::policy::{Delegation, Doc, Scope};
use crate::show::{
    fields, forced_commands, joined, key, names, number, optional, or_absent, sentence_list,
    targets,
};
use crate::text::{Text, escape};
use crate::utc::signed_moment;
use crate::{KeyIdentity, KeyLine};

/// What the change sentence calls a delegate's key.
const KEY_LABEL: &str = "delegate key";

/// What the change sentence calls the keys of 1 delegation that it names together.
const KEYS_LABEL: &str = "delegate keys";

/// What an absent or empty `agents` and `commands` of a scope allow (policydoc.md, "The scope object").
const ANY_AGENT: &str = "any agent";
const ANY_COMMAND: &str = "any command";

/// The names of a delegation's fields. A row of the details says that a delegation "differs in" a field, and the change
/// sentence says that it widens one, so the owner finds the 1 from the other by the same words.
pub(super) mod label {
    pub(in crate::policy::describe) const KEYS: &str = "keys";
    pub(in crate::policy::describe) const QUORUM: &str = "quorum";
    pub(in crate::policy::describe) const EXPIRES: &str = "expires";
    pub(in crate::policy::describe) const HOST: &str = "held by host";
    pub(in crate::policy::describe) const HOSTS: &str = "hosts";
    pub(in crate::policy::describe) const KINDS: &str = "kinds";
    pub(in crate::policy::describe) const ACCOUNTS: &str = "accounts";
    pub(in crate::policy::describe) const AGENTS: &str = "agents";
    pub(in crate::policy::describe) const COMMANDS: &str = "commands";
    pub(in crate::policy::describe) const LONGEST_CERTIFICATE: &str = "longest certificate";
}

/// The keys that hosts hold as their delegates, each by its host and its identity, so that a key that moves to another
/// host is 1 key that goes out and 1 that comes in.
type Held<'a> = BTreeMap<(&'a str, &'a KeyIdentity), &'a KeyLine>;

/// The delegation of the stored policy that holds a key, and the ID that the delegation has there.
struct Holder<'a> {
    id: &'a str,
    delegation: &'a Delegation,
}

/// The stored policy, and who held each of its delegate keys.
///
/// The sentence tells the owner what happens to a key, and a key and its FIDO twin are 1 key to the owner, so the key is
/// found by [`KeyLine::identity`] and not by the delegation that held it. A key appears in 1 place of a document
/// (policydoc.md, rule 2), so each identity has 1 holder.
struct Before<'a> {
    doc: &'a Doc,
    holders: BTreeMap<&'a KeyIdentity, Holder<'a>>,
}

impl<'a> Before<'a> {
    fn of(doc: &'a Doc) -> Self {
        let holders = doc
            .delegations
            .members()
            .flat_map(|(id, delegation)| {
                delegation
                    .keys
                    .iter()
                    .map(move |key| (key.identity(), Holder { id, delegation }))
            })
            .collect();
        Self { doc, holders }
    }
}

/// Writes a row for each delegation that is added, removed or differs, and names in the change sentence what the owner
/// must see, since a delegate's key mints certificates within the scope:
///
/// - each key of each delegation, by what it had before ([`name_incoming_keys`]), whether a host holds the delegation
///   or not;
/// - a key that a host holds, with its host, and a host's key that goes out or moves to another host, because a
///   co-signing device has no hosts.json to say which host a key signs for;
/// - a kept delegation that widens ([`Delegation::widened`]).
pub(super) fn compare(report: &mut Report, old: &Doc, new: &Doc) {
    let (old_named, new_named) = (by_name(&old.delegations), by_name(&new.delegations));
    let (held_before, held_now) = (held(&old_named), held(&new_named));
    let before = Before::of(old);
    name_held_keys(report, &held_before, &held_now);
    for (id, delegation) in &new_named {
        name_incoming_keys(report, &before, new, id, delegation);
    }
    let delta = Delta::between(&old_named, &new_named);
    for (id, was, delegation) in &delta.kept {
        name_widening(report, id, &delegation.widened(new, was, old));
    }
    push_named(report, Kind::Delegations, "delegation", delta);
}

fn held<'a>(delegations: &BTreeMap<String, &'a Delegation>) -> Held<'a> {
    delegations
        .values()
        .copied()
        .filter_map(|delegation| Some((delegation.host.as_deref()?, delegation)))
        .flat_map(|(host, delegation)| {
            delegation
                .keys
                .iter()
                .map(move |key| ((host, key.identity()), key))
        })
        .collect()
}

/// Names each key that a host holds in `new` and did not in `old` as coming in, and each that it held in `old` and does
/// not in `new` as going out.
fn name_held_keys(report: &mut Report, old: &Held<'_>, new: &Held<'_>) {
    for (action, from, against) in [(Action::Added, new, old), (Action::Removed, old, new)] {
        for ((host, identity), key) in from {
            if !against.contains_key(&(*host, *identity)) {
                report.name_held_key(Kind::Delegations, action, KEY_LABEL, host, key);
            }
        }
    }
}

/// Names each key of `delegation`, which is called `id` in `new`, that comes in, by what the key was in the stored
/// policy, whether a host holds `delegation` or not:
///
/// - Held by none, and `id` is a new delegation: it comes in with what the delegation signs for ([`reach`]), so that a
///   new wide delegation does not read like a narrow one. All such keys of 1 delegation are named together, so the
///   reach is written once for the delegation and not once for each of its keys ([`name_new_keys`]).
/// - Held by none, and `id` is kept: it comes in plainly, unless a host holds `delegation`, whose key is named by
///   [`name_held_keys`] already.
/// - Held by another delegation: see [`moved_remark`].
fn name_incoming_keys(
    report: &mut Report,
    before: &Before<'_>,
    new: &Doc,
    id: &str,
    delegation: &Delegation,
) {
    let added = before.doc.delegations.get(id).is_none();
    let mut unheld = Vec::new();
    for delegate in &delegation.keys {
        let remark = match before.holders.get(delegate.identity()) {
            Some(holder) => moved_remark(before, new, id, delegation, holder),
            None if added => {
                unheld.push(delegate);
                None
            }
            None if delegation.host.is_some() => None,
            None => {
                report.name_key(Kind::Delegations, Action::Added, KEY_LABEL, delegate);
                None
            }
        };
        if let Some(remark) = remark {
            report.name_key_with(Kind::Delegations, KEY_LABEL, delegate, &remark);
        }
    }
    name_new_keys(report, &unheld, delegation);
}

/// Names `keys`, which no delegation held and which come in with the new delegation `delegation`, together with what the
/// delegation signs for ([`reach`]). The reach is long, a delegation holds up to 16 keys, and a decoy delegation must not
/// push the notes after it many screens down, so it is written once.
fn name_new_keys(report: &mut Report, keys: &[&KeyLine], delegation: &Delegation) {
    if keys.is_empty() {
        return;
    }
    let label = if keys.len() == 1 {
        KEY_LABEL
    } else {
        KEYS_LABEL
    };
    let fingerprints = keys.iter().map(|key| escape(&key.fingerprint())).collect();
    report.note_keys(
        Kind::Delegations,
        Action::Added,
        keys.len(),
        Text::join([
            Text::fixed(label),
            Text::fixed(" "),
            sentence_list(fingerprints),
            Text::fixed(" (in a new delegation with "),
            reach(delegation),
            Text::fixed(")"),
        ]),
    );
}

/// What the sentence says of a key of `delegation` (called `id` in `new`) that `holder` held in the stored policy, or
/// nothing when it has nothing to add:
///
/// - A host's key that no host holds any more is named with everything that it now signs for ([`reach`]), since a
///   host's key signed for that host alone.
/// - Any other key that `holder` held under another ID is named with the fields in which `delegation` widens
///   `holder`'s ([`Delegation::widened`]), and a key that moves to less has nothing to say.
/// - A key that stays in a delegation that is kept is covered by the delegation's own widening.
fn moved_remark(
    before: &Before<'_>,
    new: &Doc,
    id: &str,
    delegation: &Delegation,
    holder: &Holder<'_>,
) -> Option<Text> {
    if let (Some(host), None) = (holder.delegation.host.as_deref(), &delegation.host) {
        return Some(Text::join([
            Text::fixed("no longer held by host "),
            escape(host),
            Text::fixed(", now with "),
            reach(delegation),
        ]));
    }
    if holder.id == id {
        return None;
    }
    let widened = delegation.widened(new, holder.delegation, before.doc);
    (!widened.is_empty()).then(|| {
        Text::join([
            Text::fixed("moved from delegation "),
            escape(holder.id),
            Text::fixed(", widening "),
            field_names(&widened),
        ])
    })
}

/// Everything that `delegation` lets its delegate do, under the labels that [`Delegation::widened`] names its fields by,
/// so that the owner reads what a new delegation gives in full. An empty list of agents or commands allows every one,
/// and it says so.
fn reach(delegation: &Delegation) -> Text {
    let Delegation {
        keys: _,
        quorum,
        expires,
        scope,
        host: _,
    } = delegation;
    let Scope {
        hosts,
        kinds,
        accounts,
        agents,
        commands,
        max_ttl_s: _,
    } = scope;
    joined(
        ", ",
        [
            labelled(label::HOSTS, targets(hosts)),
            labelled(label::KINDS, names(kinds)),
            labelled(label::ACCOUNTS, names(accounts)),
            or_any(label::AGENTS, agents, ANY_AGENT, names),
            or_any(label::COMMANDS, commands, ANY_COMMAND, forced_commands),
            labelled(label::QUORUM, number(quorum)),
            longest_certificate(scope),
            labelled(label::EXPIRES, signed_moment(*expires)),
        ],
    )
}

/// The longest certificate that the scope lets its delegate sign, which is 86,400 seconds when the scope leaves
/// `max_ttl_s` out (policydoc.md, "The scope object"), and says so.
fn longest_certificate(scope: &Scope) -> Text {
    let seconds = Text::join([
        number(scope.longest_certificate_s()),
        Text::fixed(" seconds"),
    ]);
    let value = if scope.max_ttl_s.is_some() {
        seconds
    } else {
        Text::join([seconds, Text::fixed(" (the default)")])
    };
    labelled(label::LONGEST_CERTIFICATE, value)
}

fn labelled(label: &'static str, value: Text) -> Text {
    fields([(label, value)])
}

/// `items` under `label`, or `any` alone when there are none, which is how an empty list of agents or commands reads.
fn or_any(
    label: &'static str,
    items: &[String],
    any: &'static str,
    show: fn(&[String]) -> Text,
) -> Text {
    or_absent(label, (!items.is_empty()).then(|| show(items)), any)
}

fn field_names(fields: &[&'static str]) -> Text {
    joined(", ", fields.iter().copied().map(Text::fixed))
}

/// Names the delegation `id`, which is kept, as one that widens in `fields`, when it does.
fn name_widening(report: &mut Report, id: &str, fields: &[&'static str]) {
    if fields.is_empty() {
        return;
    }
    report.note(
        Kind::Delegations,
        Action::Changed,
        Text::join([
            Text::fixed("delegation "),
            escape(id),
            Text::fixed(" ("),
            field_names(fields),
            Text::fixed(")"),
        ]),
    );
}

impl Delegation {
    /// The fields in which `self`, a delegation of `doc`, lets its delegate do more than `old`, a delegation of `old_doc`,
    /// did, which are the ones that the change sentence names. This is the 1 place that decides what is wider, for a
    /// delegation that is kept and for a key that moves to another.
    ///
    /// Hosts and agents are compared by what each document gives the scope, and not by what the scope writes, since a
    /// host that gains a tag that the scope names, a host that is added under `*`, and an agent that is added under an
    /// empty list of agents all give a delegate a server or an agent without a word of the scope changing. The hosts
    /// are the document's hosts that the scope covers ([`Doc::covers`]), and the agents are the document's agents that
    /// it allows, which are all of them when it names none (policydoc.md, "What a delegate may sign"). A kind or an
    /// account that `old` lacks is more, and so is a later expiry. An empty list of commands allows every one, so it is
    /// more than any list, and a list is never more than an empty one. A lower quorum lets fewer of the keys sign a
    /// delegated grants document, and a longer certificate limit lets the delegate sign longer certificates, where an
    /// absent limit is 86,400 ([`Scope::longest_certificate_s`]).
    ///
    /// The keys and the host are not compared: a key that comes in is named by [`name_incoming_keys`], and a host that
    /// is dropped is named with the key that it held.
    pub(super) fn widened(&self, doc: &Doc, old: &Self, old_doc: &Doc) -> Vec<&'static str> {
        let Self {
            keys: _,
            quorum,
            expires,
            scope,
            host: _,
        } = self;
        let Scope {
            hosts,
            kinds,
            accounts,
            agents,
            commands,
            max_ttl_s: _,
        } = scope;
        let was = &old.scope;
        which_differ([
            (
                label::HOSTS,
                gains(
                    &reached_hosts(old_doc, &was.hosts),
                    &reached_hosts(doc, hosts),
                ),
            ),
            (label::KINDS, gains(&was.kinds, kinds)),
            (label::ACCOUNTS, gains(&was.accounts, accounts)),
            (
                label::AGENTS,
                gains(
                    &allowed_agents(old_doc, &was.agents),
                    &allowed_agents(doc, agents),
                ),
            ),
            (label::COMMANDS, loosens(&was.commands, commands)),
            (label::EXPIRES, *expires > old.expires),
            (label::QUORUM, *quorum < old.quorum),
            (
                label::LONGEST_CERTIFICATE,
                scope.longest_certificate_s() > was.longest_certificate_s(),
            ),
        ])
    }
}

/// The hosts of `doc` that a scope with `targets` as its hosts covers.
fn reached_hosts<'a>(doc: &'a Doc, targets: &[String]) -> Vec<&'a str> {
    doc.hosts
        .members()
        .map(|(name, _)| name)
        .filter(|name| doc.covers(targets, name))
        .collect()
}

/// The agents of `doc` that a scope with `agents` as its agents allows, which are all of them when it names none.
fn allowed_agents<'a>(doc: &'a Doc, agents: &[String]) -> Vec<&'a str> {
    doc.agents
        .members()
        .map(|(name, _)| name)
        .filter(|name| agents.is_empty() || agents.iter().any(|allowed| allowed == name))
        .collect()
}

/// Whether `new` has an item that `old` lacks.
fn gains<T: PartialEq>(old: &[T], new: &[T]) -> bool {
    new.iter().any(|item| !old.contains(item))
}

/// Whether `new` allows more than `old`, for a list that restricts when it has members and allows everything when it is
/// empty.
fn loosens(old: &[String], new: &[String]) -> bool {
    !old.is_empty() && (new.is_empty() || gains(old, new))
}

impl Shown for Delegation {
    fn show(&self) -> Text {
        let scope = &self.scope;
        joined(
            ", ",
            [
                labelled(label::KEYS, joined(", ", self.keys.iter().map(key))),
                labelled(label::HOST, optional(self.host.as_deref())),
                labelled(label::QUORUM, number(self.quorum)),
                labelled(label::EXPIRES, signed_moment(self.expires)),
                labelled(label::HOSTS, targets(&scope.hosts)),
                labelled(label::KINDS, names(&scope.kinds)),
                labelled(label::ACCOUNTS, names(&scope.accounts)),
                or_any(label::AGENTS, &scope.agents, ANY_AGENT, names),
                or_any(
                    label::COMMANDS,
                    &scope.commands,
                    ANY_COMMAND,
                    forced_commands,
                ),
                longest_certificate(scope),
            ],
        )
    }

    fn differing(&self, old: &Self) -> Vec<&'static str> {
        let Self {
            keys,
            quorum,
            expires,
            scope,
            host,
        } = self;
        let Scope {
            hosts,
            kinds,
            accounts,
            agents,
            commands,
            max_ttl_s,
        } = scope;
        which_differ([
            (label::KEYS, identities(keys) != identities(&old.keys)),
            (label::QUORUM, *quorum != old.quorum),
            (label::EXPIRES, *expires != old.expires),
            (label::HOST, *host != old.host),
            (label::HOSTS, *hosts != old.scope.hosts),
            (label::KINDS, *kinds != old.scope.kinds),
            (label::ACCOUNTS, *accounts != old.scope.accounts),
            (label::AGENTS, *agents != old.scope.agents),
            (label::COMMANDS, *commands != old.scope.commands),
            (
                label::LONGEST_CERTIFICATE,
                *max_ttl_s != old.scope.max_ttl_s,
            ),
        ])
    }
}
