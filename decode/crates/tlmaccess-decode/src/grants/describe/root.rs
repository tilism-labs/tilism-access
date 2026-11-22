//! The ways into root: each way that a certificate or a bounded line logs in to an account that reaches root (bundle.md,
//! "Accounts that reach root"), and the root account and the break-glass account that the document names.
//!
//! A way in is the whole of what it is, so a way that differs in any field is another way. The owner reads the account,
//! the server and the principal of each way that comes in, in the change sentence, because a document that gives a login
//! to an account that reaches root is the strongest thing it can do after it changes who signs for the tenant.

use std::collections::BTreeSet;

use super::report::{Kind, Report};
use crate::change::Action;
use crate::grants::Doc;
use crate::grants::lookups::Lookups;
use crate::names::ROUTINE;
use crate::show::{forced_command, joined};
use crate::text::{Text, escape};

/// How a certificate or a line gets in.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Way<'a> {
    /// A certificate that an admin key signs.
    Admin,
    /// A certificate that the routine CA signs.
    Routine,
    /// A certificate of the delegation with this ID.
    Delegated(&'a str),
    /// A bounded line of the CA that this names: `routine`, or the ID of a delegation.
    Bounded(&'a str),
}

/// 1 way into an account that reaches root.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Route<'a> {
    account: &'a str,
    way: Way<'a>,
    principal: &'a str,
    /// The command that a bounded line forces, or `None` for a line that forces none and for every other way.
    command: Option<&'a str>,
    /// The addresses that a bounded line accepts, or `None` for any address and for every other way.
    from: Option<&'a str>,
}

impl<'a> Route<'a> {
    /// A way that forces no command and limits no address, which is every way but a bounded line's.
    fn certificate(account: &'a str, way: Way<'a>, principal: &'a str) -> Self {
        Self {
            account,
            way,
            principal,
            command: None,
            from: None,
        }
    }

    /// The way as the owner reads it, on `server`.
    fn show(&self, server: &str) -> Text {
        let mut parts = vec![
            Text::fixed("account "),
            escape(self.account),
            Text::fixed(" on server "),
            escape(server),
            Text::fixed(", through "),
            self.way.show(),
            Text::fixed(" for the principal "),
            escape(self.principal),
        ];
        if matches!(self.way, Way::Bounded(_)) {
            parts.extend(self.line());
        }
        Text::join(parts)
    }

    /// What a bounded line forces and accepts, which is what limits it.
    fn line(&self) -> [Text; 2] {
        [
            self.command.map_or_else(
                || Text::fixed(", with no forced command"),
                |command| {
                    Text::join([
                        Text::fixed(", forcing the command "),
                        forced_command(command),
                    ])
                },
            ),
            self.from.map_or_else(
                || Text::fixed(", from any address"),
                |from| Text::join([Text::fixed(", from "), escape(from)]),
            ),
        ]
    }
}

impl Way<'_> {
    fn show(&self) -> Text {
        match self {
            Self::Admin => Text::fixed("an admin certificate"),
            Self::Routine => Text::fixed("a routine certificate"),
            Self::Delegated(id) => {
                Text::join([Text::fixed("a certificate of the delegation "), escape(id)])
            }
            Self::Bounded(ca) if *ca == ROUTINE => Text::fixed("a bounded line of the routine CA"),
            Self::Bounded(ca) => {
                Text::join([Text::fixed("a bounded line of the delegation "), escape(ca)])
            }
        }
    }
}

/// Every way into an account of `doc` that reaches root.
fn routes(doc: &Doc) -> BTreeSet<Route<'_>> {
    let reach = Lookups::of(doc).reach;
    let mut routes = BTreeSet::new();
    for (account, entry) in doc.accounts.members() {
        if !reach.contains(account) {
            continue;
        }
        routes.extend(
            entry
                .admin_principals
                .iter()
                .map(|principal| Route::certificate(account, Way::Admin, principal)),
        );
        routes.extend(
            entry
                .routine_principals
                .iter()
                .map(|principal| Route::certificate(account, Way::Routine, principal)),
        );
        for (id, principals) in entry.delegated.members() {
            routes.extend(
                principals
                    .iter()
                    .map(|principal| Route::certificate(account, Way::Delegated(id), principal)),
            );
        }
        routes.extend(entry.bounded.iter().map(|line| Route {
            command: line.command.as_deref(),
            from: line.from.as_deref(),
            ..Route::certificate(account, Way::Bounded(&line.ca), &line.principal)
        }));
    }
    routes
}

/// Writes a row for each way into root that `new` has and `old` lacks, and flags it, and for each that `old` has and
/// `new` lacks. Then it writes a row when the root account or the break-glass account changes.
pub(super) fn compare(report: &mut Report, old: &Doc, new: &Doc) {
    let (was, now) = (routes(old), routes(new));
    for route in now.difference(&was) {
        report.push(
            Kind::RootAccess,
            Action::Added,
            "root access",
            route.show(&new.server),
        );
        report.note(Kind::RootAccess, Action::Flagged, route.show(&new.server));
    }
    for route in was.difference(&now) {
        report.push(
            Kind::RootAccess,
            Action::Removed,
            "root access",
            route.show(&old.server),
        );
    }
    push_account(
        report,
        "root account",
        old.root_account.as_deref(),
        new.root_account.as_deref(),
    );
    push_account(
        report,
        "break-glass account",
        old.break_glass_account.as_deref(),
        new.break_glass_account.as_deref(),
    );
}

/// An account that the document names for root, which is an addition, a removal or a change.
fn push_account(report: &mut Report, label: &'static str, old: Option<&str>, new: Option<&str>) {
    let (action, value) = match (old, new) {
        (Some(was), Some(now)) if was != now => {
            (Action::Changed, joined(" to ", [escape(was), escape(now)]))
        }
        (None, Some(now)) => (Action::Added, escape(now)),
        (Some(was), None) => (Action::Removed, escape(was)),
        _ => return,
    };
    report.push(Kind::RootAccess, action, label, value);
}
