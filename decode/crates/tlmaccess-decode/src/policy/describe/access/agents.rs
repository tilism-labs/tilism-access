//! The headlines of the agents: an agent that comes in or goes out, a new key, and the addresses that it signs in from.
//!
//! An agent's grants are the grants' headlines. What an agent that comes in gets beyond them is the delegations that may
//! sign certificates for it, because a scope that names no agent allows every agent of the document (policydoc.md,
//! "The scope object").

use super::super::agents::from_widens;
use super::super::headlines::{field, opened};
use super::{Change, listed};
use crate::change::{Delta, by_name};
use crate::document::CERT_KIND;
use crate::headline::{Class, Line, Name};
use crate::policy::{Agent, Doc};
use crate::refusal::Refusal;

/// Pushes the headlines of every agent that `new` adds, removes or changes against `old`.
pub(super) fn changes(old: &Doc, new: &Doc, out: &mut Vec<Change>) -> Result<(), Refusal> {
    let delta = Delta::between(&by_name(&old.agents), &by_name(&new.agents));
    for (name, agent) in &delta.added {
        let agent_name = Line::name(&Name::agent(name)?);
        let mut parts = vec![
            Line::fixed("Add agent "),
            agent_name.clone(),
            Line::fixed(", signing in "),
            Line::from_addresses(agent.from.as_deref())?,
        ];
        parts.extend(signed_for(new, name)?);
        let line = opened(Line::join(parts), vec![key(agent)]);
        out.push(change(agent_name, Some(Class::Widens), line));
    }
    for (name, _) in &delta.removed {
        let agent_name = Line::name(&Name::agent(name)?);
        let line = Line::join([Line::fixed("Remove agent "), agent_name.clone()]);
        out.push(change(agent_name, Some(Class::Narrows), line));
    }
    for (name, was, now) in &delta.kept {
        let agent_name = Line::name(&Name::agent(name)?);
        if was.key.identity() != now.key.identity() {
            let line = opened(
                Line::join([
                    Line::fixed("Replace agent "),
                    agent_name.clone(),
                    Line::fixed("'s key"),
                ]),
                vec![key(now)],
            );
            out.push(change(agent_name.clone(), Some(Class::Widens), line));
        }
        if was.from != now.from {
            let (verb, sign_in, class) = if from_widens(was.from.as_deref(), now.from.as_deref()) {
                ("Let agent ", " sign in ", Class::Widens)
            } else {
                ("Limit agent ", " to signing in ", Class::Narrows)
            };
            let line = Line::join([
                Line::fixed(verb),
                agent_name.clone(),
                Line::fixed(sign_in),
                Line::from_addresses(now.from.as_deref())?,
            ]);
            out.push(change(agent_name, Some(class), line));
        }
    }
    Ok(())
}

fn change(subject: Line, class: Option<Class>, line: Line) -> Change {
    Change {
        field: field::AGENTS,
        subject,
        class,
        line,
    }
}

/// The agent's key, as the fingerprint that the owner compares beside its headline.
fn key(agent: &Agent) -> Line {
    Line::join([Line::fixed("key "), Line::fingerprint(&agent.key)])
}

/// ", which delegation <ID> may sign certificates for", for the delegations of `doc` whose scope allows the agent
/// `name`, or nothing when none does.
fn signed_for(doc: &Doc, name: &str) -> Result<Option<Line>, Refusal> {
    let ids = doc
        .delegations
        .members()
        .filter(|(_, delegation)| {
            let scope = &delegation.scope;
            scope.kinds.iter().any(|kind| kind == CERT_KIND)
                && (scope.agents.is_empty() || scope.agents.iter().any(|agent| agent == name))
        })
        .map(|(id, _)| Name::delegation(id).map(|id| Line::name(&id)))
        .collect::<Result<Vec<_>, _>>()?;
    let count = ids.len();
    Ok(listed(ids).map(|ids| {
        Line::join([
            Line::fixed(if count == 1 {
                ", which delegation "
            } else {
                ", which delegations "
            }),
            ids,
            Line::fixed(" may sign certificates for"),
        ])
    }))
}
