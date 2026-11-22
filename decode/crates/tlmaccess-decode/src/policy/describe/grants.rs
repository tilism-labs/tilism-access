//! The grants of a policy: who may get what, where. A grant has no name, so it is its whole content, and a grant that
//! differs in any field is another grant.

use std::collections::BTreeMap;

use super::report::{Action, Kind, Report};
use crate::change::Delta;
use crate::policy::{Doc, Grant};
use crate::show::{fields, flag, forced_command, forced_commands, number, target};
use crate::text::{Text, escape};

/// Every field of a grant, which orders and compares the grants of a document.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Content<'a> {
    who: &'a str,
    as_name: &'a str,
    on: &'a str,
    ttl_s: Option<u64>,
    command: Option<&'a str>,
    approval: Option<&'a str>,
    max_s: Option<u64>,
    envelope: bool,
    commands: &'a [String],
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
            commands,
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
            parts.push(("commands", forced_commands(self.commands)));
        }
        fields(parts)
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
