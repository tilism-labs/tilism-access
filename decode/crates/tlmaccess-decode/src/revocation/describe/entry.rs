//! What 1 entry of a record takes away and where, in words. Every value of the record reaches the text through
//! `escape` or `quote`, and a key through `show::key`, which clips and quotes the comment. These are the words of the
//! listings and the details, which keep every field of the entry, and they name a key or a CA in square brackets as a
//! headline names it ([`KeyName`]), so that the 2 agree on what the verified head holds it as.

use crate::KeyLine;
use crate::headline::{KeyName, Line};
use crate::policy::Doc;
use crate::refusal::Refusal;
use crate::revocation::authority::Judged;
use crate::revocation::document::{Entry, Shape};
use crate::show::{counted, forced_command, key, number, quote};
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

    /// The noun in the singular and the plural.
    const fn nouns(self) -> (&'static str, &'static str) {
        match self {
            Self::Key => ("key", "keys"),
            Self::Principal => ("principal", "principals"),
            Self::Line => ("line", "lines"),
            Self::Id => ("certificate ID", "certificate IDs"),
            Self::Serial => ("certificate serial", "certificate serials"),
        }
    }

    /// `count` of this kind, such as `1 key` or `3 certificate IDs`.
    pub(super) fn counted(self, count: usize) -> Text {
        let (one, many) = self.nouns();
        counted(count, one, many)
    }

    /// The kind in the plural alone, such as `certificate IDs`.
    pub(super) fn plural(self) -> Line {
        Line::fixed(self.nouns().1)
    }
}

/// The entry as the owner reads it: what it revokes, with its keys named by `head`, the verified policy head when the
/// describer holds one, and whether it touches admin access when the stored policy judged it.
///
/// # Errors
///
/// [`Refusal::Description`] when `head` holds a name of a key outside its grammar, which [`KeyName::of`] refuses.
pub(super) fn text(
    entry: &Entry,
    judged: Option<&Judged<'_>>,
    head: Option<&Doc>,
) -> Result<Text, Refusal> {
    let mut parts = vec![what(&entry.shape, head)?];
    if judged.is_some_and(|judged| judged.admin) {
        parts.push(Text::fixed(", which touches admin access"));
    }
    Ok(Text::join(parts))
}

/// The entry as [`text`] names it with nothing judged, for a describer outside this module that names an entry, so
/// that every description names an entry 1 way (revocation.md, "Describing a record").
///
/// # Errors
///
/// As [`text`].
pub(crate) fn named(entry: &Entry, head: Option<&Doc>) -> Result<Text, Refusal> {
    text(entry, None, head)
}

fn what(shape: &Shape, head: Option<&Doc>) -> Result<Text, Refusal> {
    Ok(match shape {
        Shape::Key(line) => Text::join([
            Text::fixed("the key "),
            key(line),
            held_as(line, head)?,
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
            ca_text(ca, head)?,
            ending(*not_after),
        ]),
        Shape::Id { ca, id, not_after } => Text::join([
            Text::fixed("every certificate with the key ID "),
            quote(id),
            Text::fixed(" under "),
            ca_text(ca, head)?,
            ending(*not_after),
        ]),
        Shape::Principal { ca, principal } => Text::join([
            Text::fixed("the principal "),
            escape(principal),
            Text::fixed(" from every line of "),
            ca_text(ca, head)?,
        ]),
        Shape::Line {
            ca,
            principal,
            command,
        } => Text::join([
            Text::fixed("the lines of "),
            ca_text(ca, head)?,
            Text::fixed(" that give the principal "),
            escape(principal),
            Text::fixed(" the forced command "),
            forced_command(command),
        ]),
    })
}

/// `the CA` and its key, and what `head` holds it as, in square brackets.
fn ca_text(ca: &KeyLine, head: Option<&Doc>) -> Result<Text, Refusal> {
    Ok(Text::join([
        Text::fixed("the CA "),
        key(ca),
        held_as(ca, head)?,
    ]))
}

/// What `head` holds `key` as, in square brackets after it as [`KeyName`] names it, or nothing when the describer holds
/// no head or the head holds the key as nothing that has a name. A name of the head outside its grammar, which the
/// head's reader refused already, is [`KeyName::of`]'s refusal, as it is for every headline that names a key.
fn held_as(key: &KeyLine, head: Option<&Doc>) -> Result<Text, Refusal> {
    let name = Some(KeyName::of(key, head)?).filter(|name| !matches!(name, KeyName::Other(_)));
    let bracketed =
        name.map(|name| Text::join([Text::fixed(" ["), Line::key(&name).text(), Text::fixed("]")]));
    Ok(Text::join(bracketed))
}

/// When the certificate ends, for the entries that carry it.
fn ending(not_after: Option<u64>) -> Text {
    let ends =
        not_after.map(|time| Text::join([Text::fixed(", the certificate ending "), moment(time)]));
    Text::join(ends)
}
