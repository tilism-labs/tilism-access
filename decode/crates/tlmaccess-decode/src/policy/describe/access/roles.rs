//! The headlines of the roles, global and of each host: a role that comes in or goes out, and what a kept role gains
//! and loses. A role's headline names its sudo commands, and a role whose account reaches root says where, so a role
//! that reaches root keeps a headline of its own (signer.md, "Approval headlines").

use std::collections::{BTreeMap, BTreeSet};

use super::super::headlines::field;
use super::super::roles::{Place, definitions};
use super::grants::command;
use super::{Change, Root, Servers, listed};
use crate::change::Delta;
use crate::headline::{Class, Line, Name};
use crate::policy::{Doc, Role};
use crate::refusal::Refusal;

/// The roles of a document by name and by the host that replaces it, or `None` for a global one.
type Defined<'a> = BTreeMap<(&'a str, Place<'a>), &'a Role>;

/// Pushes the headlines of every role definition that `new` adds, removes or changes against `old`.
pub(super) fn changes(old: &Doc, new: &Doc, out: &mut Vec<Change>) -> Result<(), Refusal> {
    let defined = |doc| -> Defined<'_> {
        definitions(doc)
            .map(|(name, place, role)| ((name, place), role))
            .collect()
    };
    let delta = Delta::between(&defined(old), &defined(new));
    let mut root = Root::of(new);
    for ((name, place), role) in &delta.added {
        let title = title(name, *place)?;
        let mut parts = vec![
            Line::fixed("Add role "),
            title.clone(),
            Line::fixed(" for the account "),
            Line::name(&Name::account(&role.account)?),
        ];
        let gains = gains(&empty(), role)?;
        parts.extend(listed(gains).map(|gains| Line::join([Line::fixed(", with "), gains])));
        parts.extend(reaches_root(new, &mut root, name, *place, &role.account)?);
        out.push(change(title, Some(Class::Widens), Line::join(parts)));
    }
    for ((name, place), _) in &delta.removed {
        let title = title(name, *place)?;
        let line = Line::join([Line::fixed("Remove role "), title.clone()]);
        out.push(change(title, Some(Class::Narrows), line));
    }
    for ((name, place), was, now) in &delta.kept {
        let title = title(name, *place)?;
        let mut gained = gains(was, now)?;
        if was.account != now.account {
            gained.push(Line::join([
                Line::fixed("the account "),
                Line::name(&Name::account(&now.account)?),
            ]));
        }
        if was.groups != now.groups {
            // A group can restrict on a host that matches by group, as well as widen, so no step of signer.md's classes
            // judges a change of the groups, and it widens by step 4.
            let groups = now
                .groups
                .iter()
                .map(|group| Name::account(group).map(|group| Line::name(&group)))
                .collect::<Result<Vec<_>, _>>()?;
            gained.push(listed(groups).map_or_else(
                || Line::fixed("no groups"),
                |groups| Line::join([Line::fixed("the groups "), groups]),
            ));
        }
        if let Some(gained) = listed(gained) {
            let mut parts = vec![
                Line::fixed("Give role "),
                title.clone(),
                Line::fixed(" "),
                gained,
            ];
            parts.extend(reaches_root(new, &mut root, name, *place, &now.account)?);
            out.push(change(
                title.clone(),
                Some(Class::Widens),
                Line::join(parts),
            ));
        }
        if let Some(lost) = listed(gains(now, was)?) {
            let line = Line::join([
                Line::fixed("Take "),
                lost,
                Line::fixed(" from role "),
                title.clone(),
            ]);
            out.push(change(title, Some(Class::Narrows), line));
        }
    }
    Ok(())
}

fn change(subject: Line, class: Option<Class>, line: Line) -> Change {
    Change {
        field: field::ROLES,
        subject,
        class,
        line,
    }
}

/// A role as a headline names it: its name, and the server that replaces it when it is not global.
fn title(name: &str, place: Place<'_>) -> Result<Line, Refusal> {
    let name = Line::name(&Name::account(name)?);
    Ok(match place {
        None => name,
        Some(host) => Line::join([
            name,
            Line::fixed(" on server "),
            Line::name(&Name::server(host)?),
        ]),
    })
}

/// A role with nothing in it, which a role that comes in is compared with.
fn empty() -> Role {
    Role {
        account: String::new(),
        groups: Vec::new(),
        sudo: Vec::new(),
        sudo_as: crate::policy::Entries(Vec::new()),
    }
}

/// The sudo commands that `now` lets its account run and `was` did not, as root and as each other user.
///
/// # Errors
///
/// [`Refusal::Description`] for a run-as user outside the account grammar, which the reader refused already.
fn gains(was: &Role, now: &Role) -> Result<Vec<Line>, Refusal> {
    let had: BTreeSet<&str> = was.sudo.iter().map(String::as_str).collect();
    let as_root: BTreeSet<&str> = now
        .sudo
        .iter()
        .map(String::as_str)
        .filter(|sudo| !had.contains(sudo))
        .collect();
    let mut lines = Vec::new();
    if let Some(commands) = listed(as_root.into_iter().map(command).collect()) {
        lines.push(Line::join([Line::fixed("sudo "), commands]));
    }
    for (user, commands) in now.sudo_as.members() {
        let had: BTreeSet<&str> = was
            .sudo_as
            .get(user)
            .into_iter()
            .flatten()
            .map(String::as_str)
            .collect();
        let gained: BTreeSet<&str> = commands
            .iter()
            .map(String::as_str)
            .filter(|sudo| !had.contains(sudo))
            .collect();
        if let Some(commands) = listed(gained.into_iter().map(command).collect()) {
            lines.push(Line::join([
                Line::fixed("sudo as "),
                Line::name(&Name::account(user)?),
                Line::fixed(" "),
                commands,
            ]));
        }
    }
    Ok(lines)
}

/// ", which reaches root on <servers>", for the servers of `doc` where the role `name` defined at `place` is the one in
/// force and its `account` reaches root there, or nothing when there are none.
fn reaches_root<'a>(
    doc: &'a Doc,
    root: &mut Root<'a>,
    name: &str,
    place: Place<'_>,
    account: &str,
) -> Result<Option<Line>, Refusal> {
    let mut reached = Servers::default();
    for (server, host) in doc.hosts.members() {
        let in_force = match place {
            Some(at) => at == server,
            None => host.roles.get(name).is_none(),
        };
        if in_force && root.reaches(server, host, account) {
            reached.named.insert(server);
        }
    }
    if reached.is_empty() {
        return Ok(None);
    }
    Ok(Some(Line::join([
        Line::fixed(", which reaches root on "),
        reached.line(doc)?,
    ])))
}
