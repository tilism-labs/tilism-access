//! The headlines of the grants: what each subject, the (`who`, `as`) pair of a grant, gains and loses.
//!
//! A subject's grants are compared by what they give ([`Content::effective`]), so a default that is written out is no
//! change. A grant that the change adds gains the servers that it covers where no grant of the subject that the change
//! keeps or removes gave the same terms, and the subject loses the servers that its old grants covered and its new ones
//! don't. Both are judged over the hosts of the new document, so that a host's change is the host's headline. Grants only
//! add to each other, so a subject whose grants only go loses and never gains.

use std::collections::{BTreeMap, BTreeSet};

use super::super::grants::{Content, ROUTINE_TTL_S};
use super::super::headlines::field;
use super::{Change, Root, Servers, covered, is_any, listed, who, whose};
use crate::headline::{Class, Line, Name};
use crate::policy::document::GrantKind;
use crate::policy::targets::Target;
use crate::policy::{Doc, Grant, Host};
use crate::refusal::Refusal;

/// The grants of 1 subject, by what each gives.
type Granted<'a> = BTreeMap<Content<'a>, &'a Grant>;

/// Pushes the headlines of every subject whose grants give other access in `new` than in `old`.
pub(super) fn changes(old: &Doc, new: &Doc, out: &mut Vec<Change>) -> Result<(), Refusal> {
    let (was, now) = (by_subject(old), by_subject(new));
    let subjects: BTreeSet<&(&str, &str)> = was.keys().chain(now.keys()).collect();
    let empty = Granted::new();
    let mut root = Root::of(new);
    for subject in subjects {
        let (was, now) = (
            was.get(subject).unwrap_or(&empty),
            now.get(subject).unwrap_or(&empty),
        );
        if was.keys().eq(now.keys()) {
            continue;
        }
        Subject {
            who: subject.0,
            as_name: subject.1,
            was,
            now,
            doc: new,
        }
        .push(&mut root, out)?;
    }
    Ok(())
}

/// The grants of `doc` by subject.
fn by_subject(doc: &Doc) -> BTreeMap<(&str, &str), Granted<'_>> {
    let mut subjects: BTreeMap<(&str, &str), Granted<'_>> = BTreeMap::new();
    for grant in &doc.grants {
        subjects
            .entry((grant.who.as_str(), grant.as_name.as_str()))
            .or_default()
            .insert(Content::effective(grant), grant);
    }
    subjects
}

/// The grants of 1 subject before and after the change, judged over the hosts of `doc`, the new document.
struct Subject<'s, 'a> {
    who: &'a str,
    as_name: &'a str,
    was: &'s Granted<'a>,
    now: &'s Granted<'a>,
    doc: &'a Doc,
}

impl<'a> Subject<'_, 'a> {
    fn push(&self, root: &mut Root<'a>, out: &mut Vec<Change>) -> Result<(), Refusal> {
        let as_name = Line::name(&Name::account(self.as_name)?);
        let subject = Line::join([who(self.who)?, Line::fixed(" as "), as_name.clone()]);
        let mut clauses = Vec::new();
        let mut again = Servers::default();
        for (content, grant) in self
            .now
            .iter()
            .filter(|(content, _)| !self.was.contains_key(*content))
        {
            let gained = self.gained(content, grant);
            if gained.is_empty() {
                for (server, _) in covered(self.doc, &grant.on) {
                    again.add(server, &grant.on);
                }
            } else {
                clauses.push(self.clause(grant, &gained, root)?);
            }
        }
        let start = |verb: &'static str| -> Result<Line, Refusal> {
            Ok(Line::join([Line::fixed(verb), whose(self.who)?]))
        };
        let lost = self.lost();
        let (taken, removed) = self.taken(&lost);
        let gives = !clauses.is_empty();
        if gives {
            let line = Line::join([
                Line::fixed("Give "),
                who(self.who)?,
                Line::fixed(" access to "),
                Line::joined("; and to ", clauses),
            ]);
            out.push(change(subject.clone(), Class::Widens, line));
        }
        if !lost.is_empty() {
            let line = Line::join([
                start("Take ")?,
                Line::fixed(" access as "),
                as_name.clone(),
                Line::fixed(" on "),
                lost.line(self.doc)?,
            ]);
            out.push(change(subject.clone(), Class::Narrows, line));
        }
        if removed > 0 {
            // A grant that goes takes its terms from the servers that its subject keeps, which is a change of its own
            // beside the widening of a grant that comes in there with other terms.
            let line = Line::join([
                Line::fixed("Take "),
                Line::number(removed),
                start(" of ")?,
                Line::fixed(" grants as "),
                as_name.clone(),
                Line::fixed(" on "),
                taken.line(self.doc)?,
                Line::fixed(", which leaves other access as "),
                as_name,
                Line::fixed(" there"),
            ]);
            out.push(change(subject, Class::Narrows, line));
        } else if !gives && lost.is_empty() && !again.is_empty() {
            // A grant that gives what the subject's other grants give already lets nothing do more or less.
            let line = Line::join([
                start("Add a grant of ")?,
                Line::fixed(" access as "),
                as_name,
                Line::fixed(" on "),
                again.line(self.doc)?,
                Line::fixed(", which its other grants give already"),
            ]);
            out.push(change(subject, Class::Neutral, line));
        }
        Ok(())
    }

    /// The servers where `grant`, which the change adds, gives what no old grant of the subject with its terms gave.
    fn gained(&self, content: &Content<'a>, grant: &'a Grant) -> Servers<'a> {
        self.unmatched(content, grant, self.was)
    }

    /// The servers that the subject keeps but where a grant that the change removes gave terms that no new grant of the
    /// subject gives, and how many removed grants did so. `lost`, the servers that the subject loses, are told apart.
    fn taken(&self, lost: &Servers<'a>) -> (Servers<'a>, usize) {
        let mut taken = Servers::default();
        let mut removed = 0;
        for (content, grant) in self
            .was
            .iter()
            .filter(|(content, _)| !self.now.contains_key(*content))
        {
            let mut gone = self.unmatched(content, grant, self.now);
            gone.named.retain(|server| !lost.named.contains(server));
            gone.later &= !lost.later;
            if gone.is_empty() {
                continue;
            }
            removed += 1;
            taken.named.extend(gone.named);
            taken.later |= gone.later;
            taken.through.extend(gone.through);
        }
        (taken, removed)
    }

    /// The servers of the new document that `grant` covers and where no grant of `others` with its terms does, with
    /// every server enrolled later when it is on `*` and none of those is.
    fn unmatched(
        &self,
        content: &Content<'a>,
        grant: &'a Grant,
        others: &Granted<'a>,
    ) -> Servers<'a> {
        let terms = content.terms();
        let same: Vec<&Grant> = others
            .iter()
            .filter(|(other, _)| other.terms() == terms)
            .map(|(_, other)| *other)
            .collect();
        let mut unmatched = Servers::default();
        for (server, host) in covered(self.doc, &grant.on) {
            if !same
                .iter()
                .any(|other| Target::of(&other.on).covers(server, host))
            {
                unmatched.add(server, &grant.on);
            }
        }
        if is_any(&grant.on) && !same.iter().any(|other| is_any(&other.on)) {
            unmatched.add_later(&grant.on);
        }
        unmatched
    }

    /// The servers that the old grants of the subject covered and its new ones don't.
    fn lost(&self) -> Servers<'a> {
        let mut lost = Servers::default();
        let covers = |grants: &Granted<'a>, server: &str, host: &Host| -> Option<&'a Grant> {
            grants
                .values()
                .copied()
                .find(|grant| Target::of(&grant.on).covers(server, host))
        };
        for (server, host) in self.doc.hosts.members() {
            if let (None, Some(old)) = (
                covers(self.now, server, host),
                covers(self.was, server, host),
            ) {
                lost.add(server, &old.on);
            }
        }
        let any = |grants: &Granted<'a>| -> Option<&'a Grant> {
            grants.values().copied().find(|grant| is_any(&grant.on))
        };
        if let (Some(old), None) = (any(self.was), any(self.now)) {
            lost.add_later(&old.on);
        }
        lost
    }

    /// What `grant` gives on `gained`: the servers, the account, its terms, and the servers where its account reaches
    /// root.
    fn clause(
        &self,
        grant: &'a Grant,
        gained: &Servers<'a>,
        root: &mut Root<'a>,
    ) -> Result<Line, Refusal> {
        let mut parts = vec![
            gained.line(self.doc)?,
            Line::fixed(" as "),
            Line::name(&Name::account(self.as_name)?),
        ];
        parts.extend(terms(grant));
        let hosts: Vec<(&'a str, &'a Host)> = self
            .doc
            .hosts
            .members()
            .filter(|(server, _)| gained.named.contains(server))
            .collect();
        if grant.kind() == GrantKind::Routine {
            parts.extend(sudo(self.doc, &hosts, &grant.as_name)?);
        }
        let mut reached = Servers::default();
        for (server, host) in hosts {
            let account = match grant.kind() {
                GrantKind::Routine => self
                    .doc
                    .role_on(host, &grant.as_name)
                    .map(|role| role.account.as_str()),
                GrantKind::Owner | GrantKind::Approval | GrantKind::Envelope => {
                    Some(grant.as_name.as_str())
                }
            };
            if account.is_some_and(|account| root.reaches(server, host, account)) {
                reached.named.insert(server);
            }
        }
        if !reached.is_empty() {
            parts.push(Line::join([
                Line::fixed(", which reaches root on "),
                reached.line(self.doc)?,
            ]));
        }
        Ok(Line::join(parts))
    }
}

fn change(subject: Line, class: Class, line: Line) -> Change {
    Change {
        field: field::GRANTS,
        subject,
        class: Some(class),
        line,
    }
}

/// What a grant of an agent lets its certificates do, with each absent field as what its absence means (signer.md,
/// "Approval headlines"). An owner grant writes none of these fields, because the owner's devices sign the owner's
/// certificates.
fn terms(grant: &Grant) -> Vec<Line> {
    let up_to = |seconds: u64| {
        Line::join([
            Line::fixed(", up to "),
            Line::duration(seconds),
            Line::fixed(" a login"),
        ])
    };
    let no_approval = || Line::fixed(", with no approval");
    let no_envelope = || Line::fixed(", without an envelope");
    match grant.kind() {
        GrantKind::Owner => Vec::new(),
        GrantKind::Routine => vec![
            up_to(grant.ttl_s.unwrap_or(ROUTINE_TTL_S)),
            Line::fixed(if grant.command.is_some() {
                ", with a forced command"
            } else {
                ", with any command"
            }),
            no_approval(),
            no_envelope(),
        ],
        GrantKind::Approval => vec![
            up_to(grant.max_s.unwrap_or_default()),
            Line::fixed(", with any command, once you approve each login"),
            no_envelope(),
        ],
        GrantKind::Envelope => vec![
            up_to(grant.ttl_s.unwrap_or_default()),
            Line::join([
                Line::fixed(", with "),
                Line::counted(grant.commands.len(), "forced command", "forced commands"),
            ]),
            no_approval(),
        ],
    }
}

/// The sudo commands of the role `name` on `hosts`, each host's own role in place of the global one, as the commands
/// that the account may run as root and as each other user (signer.md, "Approval headlines", which lets a headline hold
/// a sudo command).
///
/// # Errors
///
/// [`Refusal::Description`] for a run-as user outside the account grammar, which the reader refused already.
fn sudo(doc: &Doc, hosts: &[(&str, &Host)], name: &str) -> Result<Vec<Line>, Refusal> {
    let mut as_root = BTreeSet::new();
    let mut as_user: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for (_, host) in hosts {
        let Some(role) = doc.role_on(host, name) else {
            continue;
        };
        as_root.extend(role.sudo.iter().map(String::as_str));
        for (user, commands) in role.sudo_as.members() {
            as_user
                .entry(user)
                .or_default()
                .extend(commands.iter().map(String::as_str));
        }
    }
    let mut lines = Vec::new();
    if let Some(commands) = listed(as_root.into_iter().map(command).collect()) {
        lines.push(Line::join([Line::fixed(", with sudo "), commands]));
    }
    for (user, commands) in as_user {
        if let Some(commands) = listed(commands.into_iter().map(command).collect()) {
            lines.push(Line::join([
                Line::fixed(", with sudo as "),
                Line::name(&Name::account(user)?),
                Line::fixed(" "),
                commands,
            ]));
        }
    }
    Ok(lines)
}

/// A sudo command as a headline names it, which is the command itself when it is in the sudo grammar of `bundle.md`'s
/// "Grammars", and fixed words otherwise, because the policy's reader doesn't hold its sudo strings to that grammar and a
/// headline holds no string outside one.
pub(super) fn command(text: &str) -> Line {
    Name::sudo_command(text).map_or_else(
        |_| Line::fixed("a command outside the sudo grammar"),
        |name| Line::name(&name),
    )
}
