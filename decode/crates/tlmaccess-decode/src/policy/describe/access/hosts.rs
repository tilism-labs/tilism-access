//! The headlines of the hosts: a server that comes in or goes out, and what a kept server's own fields change.
//!
//! A server's tags decide which grants and delegations reach it, so a server that comes in, or a tag that a server
//! gains or loses, is told as the grants and the delegations of the new document that it brings or takes (signer.md,
//! "Approval headlines"). Its other fields name where the owner's tool reaches it and the names that its host
//! certificate vouches for.

use std::collections::BTreeSet;

use super::super::headlines::field;
use super::{Change, listed, who, whose};
use crate::change::{Delta, by_name};
use crate::headline::{Class, Line, Name};
use crate::policy::targets::Target;
use crate::policy::{Doc, Host};
use crate::refusal::Refusal;

/// The port that a host with no `port` is reached on.
const DEFAULT_PORT: u64 = 22;

/// Pushes the headlines of every server that `new` adds, removes or changes against `old`.
pub(super) fn changes(old: &Doc, new: &Doc, out: &mut Vec<Change>) -> Result<(), Refusal> {
    let delta = Delta::between(&by_name(&old.hosts), &by_name(&new.hosts));
    for (name, host) in &delta.added {
        let server = Line::name(&Name::server(name)?);
        let mut parts = vec![Line::fixed("Add server "), server.clone()];
        let names = answers_to(host.names.iter().chain(&host.addrs).map(String::as_str))?;
        parts.extend(names.map(|names| Line::join([Line::fixed(", answering to "), names])));
        if let Some(target) = &host.target {
            parts.push(Line::fixed(", reached as "));
            parts.push(Line::name(&Name::target(target)?));
        }
        if let Some(account) = &host.root_account {
            parts.push(Line::fixed(", with root through "));
            parts.push(Line::name(&Name::account(account)?));
        }
        let tags = tags(host.tags.iter().map(String::as_str))?;
        parts.extend(tags.map(|tags| Line::join([Line::fixed(", tagged "), tags])));
        let brought = Reaching::of(new, name, host);
        parts.extend(brought.gives()?);
        out.push(change(server, None, Line::join(parts)));
    }
    for (name, _) in &delta.removed {
        let server = Line::name(&Name::server(name)?);
        let line = Line::join([Line::fixed("Remove server "), server.clone()]);
        out.push(change(server, Some(Class::Narrows), line));
    }
    for (name, was, now) in &delta.kept {
        kept(new, name, was, now, out)?;
    }
    Ok(())
}

/// The headlines of a server that both documents have.
fn kept(
    doc: &Doc,
    name: &str,
    was: &Host,
    now: &Host,
    out: &mut Vec<Change>,
) -> Result<(), Refusal> {
    let server = Line::name(&Name::server(name)?);
    let (before, after) = (Reaching::of(doc, name, was), Reaching::of(doc, name, now));
    let gained_tags = tags(gained(&was.tags, &now.tags))?;
    if let Some(tags) = gained_tags {
        let gives = after.without(&before).gives()?;
        // A tag that no grant or delegation names lets nothing do more or less.
        let class = if gives.is_some() {
            Class::Widens
        } else {
            Class::Neutral
        };
        let mut parts = vec![
            Line::fixed("Tag server "),
            server.clone(),
            Line::fixed(" "),
            tags,
        ];
        parts.push(gives.unwrap_or_else(|| Line::fixed(", which no grant or delegation names")));
        out.push(change(server.clone(), Some(class), Line::join(parts)));
    }
    if let Some(tags) = tags(gained(&now.tags, &was.tags))? {
        let takes = before.without(&after).takes()?;
        let class = if takes.is_some() {
            Class::Narrows
        } else {
            Class::Neutral
        };
        let mut parts = vec![
            Line::fixed("Untag server "),
            server.clone(),
            Line::fixed(" "),
            tags,
        ];
        parts.push(takes.unwrap_or_else(|| Line::fixed(", which no grant or delegation names")));
        out.push(change(server.clone(), Some(class), Line::join(parts)));
    }
    let names =
        |host: &Host| -> Vec<String> { host.names.iter().chain(&host.addrs).cloned().collect() };
    let (old_names, new_names) = (names(was), names(now));
    if let Some(names) = answers_to(gained(&old_names, &new_names))? {
        let line = Line::join([
            Line::fixed("Let server "),
            server.clone(),
            Line::fixed(" answer to "),
            names,
        ]);
        out.push(change(server.clone(), Some(Class::Widens), line));
    }
    if let Some(names) = answers_to(gained(&new_names, &old_names))? {
        let line = Line::join([
            Line::fixed("Stop server "),
            server.clone(),
            Line::fixed(" answering to "),
            names,
        ]);
        out.push(change(server.clone(), Some(Class::Narrows), line));
    }
    let reach_moves = was.port != now.port
        || was.target != now.target
        || was.root_account != now.root_account
        || was.strict != now.strict
        || was.sudo != now.sudo;
    if reach_moves {
        // Where the owner's tool reaches a server and how root logs in there is no step that signer.md's classes name,
        // so it widens by step 4.
        let line = Line::join([
            Line::fixed("Reach server "),
            server.clone(),
            Line::fixed(" "),
            reached(now)?,
        ]);
        out.push(change(server, None, line));
    }
    Ok(())
}

fn change(subject: Line, class: Option<Class>, line: Line) -> Change {
    Change {
        field: field::HOSTS,
        subject,
        class,
        line,
    }
}

/// The values of `new` that `old` lacks, in byte order.
fn gained<'a>(old: &[String], new: &'a [String]) -> impl Iterator<Item = &'a str> {
    let old: BTreeSet<&str> = old.iter().map(String::as_str).collect();
    let new: BTreeSet<&'a str> = new.iter().map(String::as_str).collect();
    new.into_iter().filter(move |value| !old.contains(value))
}

/// The tags, each held to its grammar, which is a server name's.
fn tags<'a>(tags: impl Iterator<Item = &'a str>) -> Result<Option<Line>, Refusal> {
    let tags = tags
        .map(|tag| Name::server(tag).map(|name| Line::name(&name)))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(listed(tags))
}

/// The names and addresses that a server answers to, each held to its grammar.
fn answers_to<'a>(values: impl Iterator<Item = &'a str>) -> Result<Option<Line>, Refusal> {
    let values = values
        .map(|value| {
            Name::host(value)
                .or_else(|_| Name::address(value))
                .map(|name| Line::name(&name))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(listed(values))
}

/// How the owner's tool reaches `host` and how root logs in there.
fn reached(host: &Host) -> Result<Line, Refusal> {
    let target = match &host.target {
        Some(target) => Line::join([Line::fixed("as "), Line::name(&Name::target(target)?)]),
        None => Line::fixed("by no ssh destination"),
    };
    let root = match &host.root_account {
        Some(account) => Line::join([
            Line::fixed(", with root through "),
            Line::name(&Name::account(account)?),
        ]),
        None => Line::fixed(", with root logging in directly"),
    };
    Ok(Line::join([
        target,
        Line::fixed(" on port "),
        Line::number(host.port.unwrap_or(DEFAULT_PORT)),
        root,
        Line::fixed(if host.strict {
            ", checking its host key strictly"
        } else {
            ", without strict host key checking"
        }),
        Line::fixed(if host.sudo {
            ", running commands through sudo"
        } else {
            ", running commands without sudo"
        }),
    ]))
}

/// The grants and the delegations of a document that reach 1 server, by the (`who`, `as`) pairs of the grants and the
/// IDs of the delegations.
struct Reaching<'a> {
    grants: BTreeSet<(&'a str, &'a str)>,
    delegations: BTreeSet<&'a str>,
}

impl<'a> Reaching<'a> {
    /// What reaches the server `name` of `doc` when its host object is `host`.
    fn of(doc: &'a Doc, name: &str, host: &Host) -> Self {
        let covers = |on: &str| Target::of(on).covers(name, host);
        Self {
            grants: doc
                .grants
                .iter()
                .filter(|grant| covers(&grant.on))
                .map(|grant| (grant.who.as_str(), grant.as_name.as_str()))
                .collect(),
            delegations: doc
                .delegations
                .members()
                .filter(|(_, delegation)| delegation.scope.hosts.iter().any(|on| covers(on)))
                .map(|(id, _)| id)
                .collect(),
        }
    }

    /// What reaches the server here and not in `other`.
    fn without(&self, other: &Self) -> Self {
        Self {
            grants: self.grants.difference(&other.grants).copied().collect(),
            delegations: self
                .delegations
                .difference(&other.delegations)
                .copied()
                .collect(),
        }
    }

    /// ", which gives <who> access as <as>, and which delegation <ID> may sign for", or nothing when nothing reaches.
    fn gives(&self) -> Result<Option<Line>, Refusal> {
        let grants = self
            .grants
            .iter()
            .map(|(by, as_name)| {
                Ok(Line::join([
                    who(by)?,
                    Line::fixed(" access as "),
                    Line::name(&Name::account(as_name)?),
                ]))
            })
            .collect::<Result<Vec<_>, Refusal>>()?;
        self.tell(", which gives ", grants, " may sign for")
    }

    /// ", which takes <whose> access as <as>, and which delegation <ID> may sign for", or nothing when nothing reaches.
    fn takes(&self) -> Result<Option<Line>, Refusal> {
        let grants = self
            .grants
            .iter()
            .map(|(by, as_name)| {
                Ok(Line::join([
                    whose(by)?,
                    Line::fixed(" access as "),
                    Line::name(&Name::account(as_name)?),
                ]))
            })
            .collect::<Result<Vec<_>, Refusal>>()?;
        self.tell(", which takes ", grants, " may no longer sign for")
    }

    fn tell(
        &self,
        verb: &'static str,
        grants: Vec<Line>,
        sign: &'static str,
    ) -> Result<Option<Line>, Refusal> {
        let delegations = self
            .delegations
            .iter()
            .map(|id| Name::delegation(id).map(|id| Line::name(&id)))
            .collect::<Result<Vec<_>, _>>()?;
        let mut parts = Vec::new();
        if let Some(grants) = listed(grants) {
            parts.push(Line::join([Line::fixed(verb), grants]));
        }
        if let Some(delegations) = listed(delegations) {
            let lead = if parts.is_empty() {
                ", which "
            } else {
                ", and which "
            };
            parts.push(Line::join([
                Line::fixed(lead),
                Line::fixed(if self.delegations.len() == 1 {
                    "delegation "
                } else {
                    "delegations "
                }),
                delegations,
                Line::fixed(sign),
            ]));
        }
        Ok((!parts.is_empty()).then(|| Line::join(parts)))
    }
}
