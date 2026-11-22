//! What 1 entry of a record takes away and where, in words. Every value of the record reaches the text through
//! `escape` or `quote`, and a key through `show::key`, which clips and quotes the comment.

use crate::KeyLine;
use crate::revocation::authority::{CaClass, Judged};
use crate::revocation::document::{Entry, Shape};
use crate::show::{forced_command, key, number, quote};
use crate::text::{Text, escape};
use crate::utc::moment;

/// The kinds of entry, in the order of how much each takes away: a key goes wherever a host uses it, a principal goes
/// from every line of its CA on every account, a line goes from the lines that give 1 command, and a certificate goes
/// alone. The entries that touch admin access come before all of these (see `owner`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Kind {
    Key,
    Principal,
    Line,
    Id,
    Serial,
}

impl Kind {
    pub(super) const fn of(shape: &Shape) -> Self {
        match shape {
            Shape::Key(_) => Self::Key,
            Shape::Principal { .. } => Self::Principal,
            Shape::Line { .. } => Self::Line,
            Shape::Id { .. } => Self::Id,
            Shape::Serial { .. } => Self::Serial,
        }
    }

    /// The noun in the singular and the plural, each with the space that goes before it.
    const fn nouns(self) -> (&'static str, &'static str) {
        match self {
            Self::Key => (" key", " keys"),
            Self::Principal => (" principal", " principals"),
            Self::Line => (" line", " lines"),
            Self::Id => (" certificate ID", " certificate IDs"),
            Self::Serial => (" certificate serial", " certificate serials"),
        }
    }

    /// `count` of this kind, such as `1 key` or `3 certificate IDs`.
    pub(super) fn counted(self, count: usize) -> Text {
        let (one, many) = self.nouns();
        counted(count, one, many)
    }

    /// The kind in the plural alone, such as `certificate IDs`.
    pub(super) fn plural(self) -> Text {
        Text::fixed(self.nouns().1.trim_start())
    }
}

/// `count` and its noun, which starts with a space, in the form that `count` takes: `1 entry`, `3 entries`.
pub(super) fn counted(count: usize, one: &'static str, many: &'static str) -> Text {
    Text::join([
        number(count),
        Text::fixed(if count == 1 { one } else { many }),
    ])
}

/// The entry as the owner reads it: what it revokes, where it was first added when it consolidates another, and what the
/// stored policy says of it when there is a stored policy.
pub(super) fn text(entry: &Entry, judged: Option<&Judged<'_>>) -> Text {
    let class = judged.and_then(|judged| judged.class);
    let mut parts = vec![what(&entry.shape, class)];
    if let Some(of) = &entry.of {
        parts.extend([
            Text::fixed(", copied from entry "),
            number(of.index),
            Text::fixed(" of the record "),
            escape(&of.record),
        ]);
    }
    if judged.is_some_and(|judged| judged.admin) {
        parts.push(Text::fixed(", which touches admin access"));
    }
    Text::join(parts)
}

fn what(shape: &Shape, class: Option<CaClass<'_>>) -> Text {
    match shape {
        Shape::Key(line) => Text::join([
            Text::fixed("the key "),
            key(line),
            classed(class),
            Text::fixed(", wherever a host uses it"),
        ]),
        Shape::Serial {
            ca,
            serial,
            not_after,
        } => Text::join([
            Text::fixed("the certificate with serial "),
            number(serial),
            Text::fixed(" under "),
            ca_text(ca, class),
            ending(*not_after),
        ]),
        Shape::Id { ca, id, not_after } => Text::join([
            Text::fixed("every certificate with the key ID "),
            quote(id),
            Text::fixed(" under "),
            ca_text(ca, class),
            ending(*not_after),
        ]),
        Shape::Principal { ca, principal } => Text::join([
            Text::fixed("the principal "),
            escape(principal),
            Text::fixed(" from every line of "),
            ca_text(ca, class),
        ]),
        Shape::Line {
            ca,
            principal,
            command,
        } => Text::join([
            Text::fixed("the lines of "),
            ca_text(ca, class),
            Text::fixed(" that give the principal "),
            escape(principal),
            Text::fixed(" the forced command "),
            forced_command(command),
        ]),
    }
}

/// `the CA` and its key, and what the stored policy says that CA is, in square brackets.
fn ca_text(ca: &KeyLine, class: Option<CaClass<'_>>) -> Text {
    Text::join([Text::fixed("the CA "), key(ca), classed(class)])
}

/// What the stored policy makes of a key, in square brackets after it, or nothing when it says nothing.
fn classed(class: Option<CaClass<'_>>) -> Text {
    let bracketed =
        class.map(|class| Text::join([Text::fixed(" ["), class_text(class), Text::fixed("]")]));
    Text::join(bracketed)
}

fn class_text(class: CaClass<'_>) -> Text {
    match class {
        CaClass::Routine => Text::fixed("the routine CA"),
        CaClass::Admin => Text::fixed("an admin key"),
        CaClass::Delegate(id) => Text::join([Text::fixed("a key of the delegation "), escape(id)]),
    }
}

/// When the certificate ends, for the entries that carry it.
fn ending(not_after: Option<u64>) -> Text {
    let ends =
        not_after.map(|time| Text::join([Text::fixed(", the certificate ending "), moment(time)]));
    Text::join(ends)
}
