//! The grants of a policy: who may get what, where. A grant has no name, so it is its whole content, and a grant that
//! differs in any field is another grant.

use std::borrow::Cow;
use std::collections::BTreeMap;

use super::report::{Action, Kind, Report};
use crate::change::Delta;
use crate::policy::document::GrantKind;
use crate::policy::{Doc, Grant};
use crate::show::{fields, flag, forced_command, forced_commands, number, target};
use crate::text::{Text, escape};

/// The longest certificate of a routine grant that writes no `ttl_s` (policydoc.md, "The grant object").
pub(super) const ROUTINE_TTL_S: u64 = 3600;

/// Every field of a grant, which orders and compares the grants of a document.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Content<'a> {
    who: &'a str,
    as_name: &'a str,
    on: &'a str,
    ttl_s: Option<u64>,
    command: Option<&'a str>,
    approval: Option<&'a str>,
    max_s: Option<u64>,
    envelope: bool,
    commands: Cow<'a, [String]>,
}

impl<'a> Content<'a> {
    fn of(grant: &'a Grant) -> Self {
        let Grant {
            who,
            as_name,
            on,
            ttl_s,
            command,
            approval,
            max_s,
            envelope,
            commands,
        } = grant;
        Self {
            who,
            as_name,
            on,
            ttl_s: *ttl_s,
            command: command.as_deref(),
            approval: approval.as_deref(),
            max_s: *max_s,
            envelope: *envelope,
            commands: Cow::Borrowed(commands),
        }
    }

    /// The grant as the owner reads it. A field that the grant leaves out is left out.
    fn show(&self) -> Text {
        let mut parts = vec![
            ("who", escape(self.who)),
            ("as", escape(self.as_name)),
            ("on", target(self.on)),
        ];
        if let Some(ttl) = self.ttl_s {
            parts.push(("lifetime in seconds", number(ttl)));
        }
        if let Some(forced) = self.command {
            parts.push(("command", forced_command(forced)));
        }
        if let Some(approval) = self.approval {
            parts.push(("approval", escape(approval)));
        }
        if let Some(max) = self.max_s {
            parts.push(("most seconds", number(max)));
        }
        if self.envelope {
            parts.push(("envelope", flag(true)));
        }
        if !self.commands.is_empty() {
            parts.push(("commands", forced_commands(&self.commands)));
        }
        fields(parts)
    }
}

impl<'a> Content<'a> {
    /// `grant` with each default written out, as policydoc.md's "Grants that give the same access" compares 2 grants:
    /// an absent `ttl_s` of a routine grant is the 3,600 that it means, and the `commands` of an envelope grant are a set,
    /// sorted and each once. The rows compare the grants as written, and the headlines by what they give, so that
    /// rewriting a default or reordering the commands never reads as access that comes and goes.
    pub(super) fn effective(grant: &'a Grant) -> Self {
        let mut content = Self::of(grant);
        if grant.kind() == GrantKind::Routine {
            content.ttl_s.get_or_insert(ROUTINE_TTL_S);
        }
        let commands = content.commands.to_mut();
        commands.sort_unstable();
        commands.dedup();
        content
    }

    /// The grant's terms, which are every field but `on`, so that 2 grants with the same terms give the same access on
    /// every server that both cover.
    pub(super) fn terms(&self) -> Self {
        Self {
            on: "",
            ..self.clone()
        }
    }
}

fn by_content(doc: &Doc) -> BTreeMap<Content<'_>, &Grant> {
    doc.grants
        .iter()
        .map(|grant| (Content::of(grant), grant))
        .collect()
}

/// Writes a row for each grant that is added or removed.
pub(super) fn compare(report: &mut Report, old: &Doc, new: &Doc) {
    let delta = Delta::between(&by_content(old), &by_content(new));
    for (content, _) in delta.added {
        report.push(Kind::Grants, Action::Added, "grant", content.show());
    }
    for (content, _) in delta.removed {
        report.push(Kind::Grants, Action::Removed, "grant", content.show());
    }
}
