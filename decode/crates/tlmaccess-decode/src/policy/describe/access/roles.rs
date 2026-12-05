//! The headlines of the roles, global and of each host: a role that comes in or goes out, and what a kept role gains
//! and loses. A role's headline names its sudo commands, and a role whose account reaches root says where, so a role
//! that reaches root keeps a headline of its own (signer.md, "Approval headlines").
//!
//! A host's role replaces the global role of its name whole on that server (policydoc.md, "The host object"), so a
//! definition that comes or goes is judged by the role that applies where it is defined before and after the change
//! ([`applied`]), never by its kind. A host's role that goes puts the global one back, which can give its account
//! more than the host's role did, and a host's role that comes in can take away what the global one gave.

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

/// What happens to a role definition, which words its headlines.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Verb {
    Add,
    Change,
    Remove,
}

/// Pushes the headlines of every role definition that `new` adds, removes or changes against `old`.
pub(super) fn changes(old: &Doc, new: &Doc, out: &mut Vec<Change>) -> Result<(), Refusal> {
    let defined = |doc| -> Defined<'_> {
        definitions(doc)
            .map(|(name, place, role)| ((name, place), role))
            .collect()
    };
    let delta = Delta::between(&defined(old), &defined(new));
    let mut root = Root::of(new);
    let mut judged = delta
        .added
        .iter()
        .map(|(key, _)| (*key, Verb::Add))
        .chain(delta.removed.iter().map(|(key, _)| (*key, Verb::Remove)))
        .chain(delta.kept.iter().map(|(key, _, _)| (*key, Verb::Change)));
    judged.try_for_each(|((name, place), verb)| {
        let moved = Moved {
            name,
            place,
            before: applied(old, name, place),
            after: applied(new, name, place),
        };
        moved.push(verb, new, &mut root, out)
    })
}

/// The role called `name` that applies where a definition at `place` would: the global role for `None`, and for a
/// server the role that it uses ([`Doc::role_on`]). `None` when there is none, such as on a server that `doc` lacks.
fn applied<'a>(doc: &'a Doc, name: &str, place: Place<'_>) -> Option<&'a Role> {
    match place {
        None => doc.roles.get(name),
        Some(server) => doc
            .hosts
            .get(server)
            .and_then(|host| doc.role_on(host, name)),
    }
}

/// A role definition that the change adds, removes or changes, with the role that applies where it is defined before
/// and after the change.
struct Moved<'a> {
    name: &'a str,
    place: Place<'a>,
    before: Option<&'a Role>,
    after: Option<&'a Role>,
}

impl Moved<'_> {
    /// Pushes a widening headline when the account gains anything where the role applies, and a narrowing one when it
    /// loses anything. A definition that comes in with neither widens, by step 4 of signer.md's classes. One that goes
    /// with neither is neutral when a role still applies in its place, because that role gives the same, such as a
    /// host's role identical to the global one, and narrows when none does, because the account then loses the role.
    fn push<'d>(
        &self,
        verb: Verb,
        doc: &'d Doc,
        root: &mut Root<'d>,
        out: &mut Vec<Change>,
    ) -> Result<(), Refusal> {
        let title = title(self.name, self.place)?;
        let (gained, lost) = (listed(self.gained()?), listed(self.lost()?));
        let gains_any = gained.is_some();
        if verb == Verb::Remove && !gains_any && lost.is_none() && self.after.is_some() {
            let line = Line::join([
                Line::fixed("Remove role "),
                title.clone(),
                Line::fixed(
                    ", which puts back the global role and changes nothing that anyone can do",
                ),
            ]);
            out.push(change(title, Some(Class::Neutral), line));
            return Ok(());
        }
        if gains_any || (verb == Verb::Add && lost.is_none()) {
            let account = self.after.map_or("", |role| role.account.as_str());
            let mut parts = match verb {
                Verb::Add => vec![
                    Line::fixed("Add role "),
                    title.clone(),
                    Line::fixed(" for the account "),
                    Line::name(&Name::account(account)?),
                ],
                Verb::Change | Verb::Remove => vec![Line::fixed("Give role "), title.clone()],
            };
            // What the account gains comes right after the role, because the OS prompt's reason keeps the first 120
            // characters of the line, and a long server name or command list must not push the gain out of them.
            if let Some(gained) = gained {
                parts.push(Line::fixed(if verb == Verb::Add { ", with " } else { " " }));
                parts.push(gained);
            }
            parts.extend(reaches_root(doc, root, self.name, self.place, account)?);
            if verb == Verb::Remove {
                parts.push(Line::fixed(", by putting the global role back"));
            }
            out.push(change(
                title.clone(),
                Some(Class::Widens),
                Line::join(parts),
            ));
        }
        if lost.is_some() || (verb == Verb::Remove && !gains_any) {
            // A removal that gives nothing back has nothing else to say but that the role goes. One that also widens
            // names what the account loses, so the owner doesn't read the removal twice.
            let line = match lost {
                Some(lost) if gains_any || verb != Verb::Remove => Line::join([
                    Line::fixed("Take "),
                    lost,
                    Line::fixed(" from role "),
                    title.clone(),
                ]),
                _ => Line::join([Line::fixed("Remove role "), title.clone()]),
            };
            out.push(change(title, Some(Class::Narrows), line));
        }
        Ok(())
    }

    /// What the account gains where the role applies: its new sudo commands, and its account and its groups when they
    /// move. A role that applies nowhere after the change gives nothing, its groups included.
    fn gained(&self) -> Result<Vec<Line>, Refusal> {
        let none = empty();
        let (was, now) = (self.before.unwrap_or(&none), self.after.unwrap_or(&none));
        let mut gained = gains(was, now)?;
        let Some(now) = self.after else {
            return Ok(gained);
        };
        if self.before.is_some() && was.account != now.account {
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
        Ok(gained)
    }

    /// The sudo commands that the account loses where the role applies.
    fn lost(&self) -> Result<Vec<Line>, Refusal> {
        let none = empty();
        gains(self.after.unwrap_or(&none), self.before.unwrap_or(&none))
    }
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

/// ", which reaches root on <servers>", for the servers of `doc` that `place` covers where the role `name` that applies
/// at `place` is the one that the server uses, and its `account` reaches root there, or nothing when there are none.
fn reaches_root<'a>(
    doc: &'a Doc,
    root: &mut Root<'a>,
    name: &str,
    place: Place<'_>,
    account: &str,
) -> Result<Option<Line>, Refusal> {
    let defined = applied(doc, name, place);
    let mut reached = Servers::default();
    for (server, host) in doc.hosts.members() {
        let in_force = place.is_none_or(|at| at == server)
            && applied(doc, name, Some(server))
                .zip(defined)
                .is_some_and(|(used, defined)| std::ptr::eq(used, defined));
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
