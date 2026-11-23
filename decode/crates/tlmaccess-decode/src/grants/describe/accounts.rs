//! The accounts of a grants document: who may log in to each, and how. The ways into an account that reaches root are
//! also named by `root`, which reads the same fields for the change sentence.

use super::report::{Kind, Report};
use crate::change::{Delta, Shown, by_name, push_named, which_differ};
use crate::grants::{Account, BoundedLine, Doc};
use crate::show::{addresses, fields, forced_command, joined, names, or_absent};
use crate::text::{Text, escape};

/// Writes a row for each account that is added, removed or differs.
pub(super) fn compare(report: &mut Report, old: &Doc, new: &Doc) {
    let delta = Delta::between(&by_name(&old.accounts), &by_name(&new.accounts));
    push_named(report, Kind::Accounts, "account", delta);
}

/// A bounded line as the owner reads it. Its command is what sshd forces, so it is shown as a forced command, and an
/// absent `command` and `from` read as what they mean (bundle.md, "The bounded line object").
fn show_line(line: &BoundedLine) -> Text {
    joined(
        ", ",
        [
            fields([
                ("ca", escape(&line.ca)),
                ("principal", escape(&line.principal)),
            ]),
            or_absent(
                "command",
                line.command.as_deref().map(forced_command),
                "no forced command",
            ),
            fields([("from", addresses(line.from.as_deref()))]),
        ],
    )
}

/// The comparison of a bounded line: every field of it.
fn bounded_content(line: &BoundedLine) -> (&str, &str, Option<&str>, Option<&str>) {
    let BoundedLine {
        ca,
        principal,
        command,
        from,
    } = line;
    (
        ca.as_str(),
        principal.as_str(),
        command.as_deref(),
        from.as_deref(),
    )
}

impl Shown for Account {
    fn show(&self) -> Text {
        let delegated = joined(
            "; ",
            self.delegated.members().map(|(id, principals)| {
                Text::join([escape(id), Text::fixed(": "), names(principals)])
            }),
        );
        fields([
            ("admin principals", names(&self.admin_principals)),
            ("routine principals", names(&self.routine_principals)),
            (
                "bounded lines",
                if self.bounded.is_empty() {
                    Text::fixed("none")
                } else {
                    joined("; ", self.bounded.iter().map(show_line))
                },
            ),
            (
                "delegated principals",
                if self.delegated.is_empty() {
                    Text::fixed("none")
                } else {
                    delegated
                },
            ),
        ])
    }

    fn differing(&self, old: &Self) -> Vec<&'static str> {
        let Self {
            admin_principals,
            routine_principals,
            bounded,
            delegated,
        } = self;
        which_differ([
            (
                "admin principals",
                *admin_principals != old.admin_principals,
            ),
            (
                "routine principals",
                *routine_principals != old.routine_principals,
            ),
            (
                "bounded lines",
                bounded
                    .iter()
                    .map(bounded_content)
                    .ne(old.bounded.iter().map(bounded_content)),
            ),
            (
                "delegated principals",
                delegated.members().ne(old.delegated.members()),
            ),
        ])
    }
}
