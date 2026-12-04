//! The headlines of the delegations. A delegation that comes in, or that a change lets do more, is told with its whole
//! reach, which is its keys, its quorum, its servers, its kinds, its accounts, its agents, its commands and its lifetime,
//! each absent field as what its absence means (signer.md, "Approval headlines", and policydoc.md, "The scope object").
//!
//! Whether a kept delegation lets its delegate do more is [`Delegation::widened`]'s rule, which the change sentence
//! reads too. A server or an agent that a scope reaches because a host gained a tag or an agent came in, with no word of
//! the scope changed, is the host's or the agent's headline, so the scope's own words decide those 2 fields here.

use std::collections::BTreeSet;

use super::super::delegations::label;
use super::super::headlines::{field, opened};
use super::{Change, Servers, covered, is_any, listed};
use crate::KeyLine;
use crate::change::{Delta, Shown, by_name};
use crate::document::{CERT_KIND, POLICY_KIND};
use crate::headline::{Class, KeyName, Line, Name};
use crate::policy::{Delegation, Doc};
use crate::refusal::Refusal;

/// Pushes the headlines of every delegation that `new` adds, removes or changes against `old`.
pub(super) fn changes(old: &Doc, new: &Doc, out: &mut Vec<Change>) -> Result<(), Refusal> {
    let delta = Delta::between(&by_name(&old.delegations), &by_name(&new.delegations));
    for (id, delegation) in &delta.added {
        out.push(reach(
            new,
            id,
            delegation,
            &delegation.keys.iter().collect::<Vec<_>>(),
        )?);
    }
    for (id, _) in &delta.removed {
        let name = Line::name(&Name::delegation(id)?);
        let line = Line::join([Line::fixed("Remove delegation "), name.clone()]);
        out.push(change(name, Class::Narrows, line));
    }
    for (id, was, now) in &delta.kept {
        let had: BTreeSet<_> = was.keys.iter().map(KeyLine::identity).collect();
        let added: Vec<_> = now
            .keys
            .iter()
            .filter(|key| !had.contains(key.identity()))
            .collect();
        let (scope, was_scope) = (&now.scope, &was.scope);
        let widened: Vec<&str> = now
            .widened(new, was, old)
            .into_iter()
            .filter(|label| match *label {
                label::HOSTS => scope.hosts != was_scope.hosts,
                label::AGENTS => scope.agents != was_scope.agents,
                _ => true,
            })
            .collect();
        // A host's key that no host holds any more, or that another host holds, signs for more than that host alone.
        let unheld = was.host.is_some() && now.host != was.host;
        if !widened.is_empty() || !added.is_empty() || unheld {
            out.push(reach(new, id, now, &added)?);
            continue;
        }
        let differing = now.differing(was);
        if !differing.is_empty() {
            let name = Line::name(&Name::delegation(id)?);
            let line = Line::join([
                Line::fixed("Narrow what delegation "),
                name.clone(),
                Line::fixed(" may sign, in "),
                Line::sentence_list(differing.into_iter().map(Line::fixed).collect()),
            ]);
            out.push(change(name, Class::Narrows, line));
        }
    }
    Ok(())
}

fn change(subject: Line, class: Class, line: Line) -> Change {
    Change {
        field: field::DELEGATIONS,
        subject,
        class: Some(class),
        line,
    }
}

/// The widening headline of the delegation `id` of `doc`, which names everything that it lets its delegate do, with the
/// fingerprints of `keys`, the keys that the change adds to it, open beside it.
fn reach(
    doc: &Doc,
    id: &str,
    delegation: &Delegation,
    keys: &[&KeyLine],
) -> Result<Change, Refusal> {
    let name = Line::name(&Name::delegation(id)?);
    let scope = &delegation.scope;
    let mut servers = Servers::default();
    for on in &scope.hosts {
        for (server, _) in covered(doc, on) {
            servers.add(server, on);
        }
        if is_any(on) {
            servers.add_later(on);
        }
    }
    let kinds = scope
        .kinds
        .iter()
        .map(|kind| {
            Line::fixed(if kind == CERT_KIND {
                "certificates"
            } else if kind == POLICY_KIND {
                "access rules"
            } else {
                "another kind of document"
            })
        })
        .collect();
    let accounts = scope
        .accounts
        .iter()
        .map(|account| Name::account(account).map(|account| Line::name(&account)))
        .collect::<Result<Vec<_>, _>>()?;
    let agents = scope
        .agents
        .iter()
        .map(|agent| Name::agent(agent).map(|agent| Line::name(&agent)))
        .collect::<Result<Vec<_>, _>>()?;
    let mut parts = vec![
        Line::fixed("Let delegation "),
        name.clone(),
        Line::fixed(" sign "),
        Line::sentence_list(kinds),
        Line::fixed(" for "),
        servers.line(doc)?,
        listed(accounts).map_or_else(
            || Line::fixed(", for no account"),
            |accounts| Line::join([Line::fixed(", as "), accounts]),
        ),
        listed(agents).map_or_else(
            || Line::fixed(", for any agent"),
            |agents| Line::join([Line::fixed(", for "), agents]),
        ),
        if scope.commands.is_empty() {
            Line::fixed(", with any command")
        } else {
            Line::join([
                Line::fixed(", with "),
                Line::counted(scope.commands.len(), "forced command", "forced commands"),
            ])
        },
        Line::fixed(", up to "),
        Line::duration(scope.longest_certificate_s()),
        Line::fixed(" a certificate, until "),
        Line::signed_time(delegation.expires),
        Line::fixed(", with a quorum of "),
        Line::number(delegation.quorum),
        Line::fixed(" of "),
        Line::counted(delegation.keys.len(), "key", "keys"),
    ];
    if let Some(host) = &delegation.host {
        parts.push(Line::fixed(", held by server "));
        parts.push(Line::name(&Name::server(host)?));
    }
    let line = Line::join(parts);
    let line = if keys.is_empty() {
        line
    } else {
        let keys = keys
            .iter()
            .map(|key| KeyName::of(key, Some(doc)).map(|key| Line::key(&key)))
            .collect::<Result<Vec<_>, _>>()?;
        opened(line, keys)
    };
    Ok(change(name, Class::Widens, line))
}
