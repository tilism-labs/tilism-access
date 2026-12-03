//! [`Line`], the 1 type of a headline.

use std::fmt::Display;

use super::{KeyName, Name};
use crate::key_line::KeyLine;
use crate::refusal::Refusal;
use crate::seal_key::SealKey;
use crate::show::by_count;
use crate::text::{Text, escape};
use crate::utc;

/// 1 headline, or a piece of one, built only from values that signer.md's "Approval headlines" lets a headline hold:
/// the describer's own words, a [`Name`], a [`KeyName`], a number, a duration, a time or a fingerprint.
///
/// No other value converts into a `Line`, so a headline can't hold escaped free text, a key's comment or a value that
/// a requester or the coordinator writes. [`Text`] has the doctests that the compiler refuses a `Text` as a `Line`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line(Text);

/// The integers that a headline may show, which are the fixed-type numbers of the documents and the describer's own
/// counts. The trait is sealed, so no type that prints text of its own can pass for one.
pub trait Number: Display + Copy + sealed::Sealed {}

mod sealed {
    pub trait Sealed {}
}

macro_rules! numbers {
    ($($kind:ty),*) => {
        $(
            impl sealed::Sealed for $kind {}
            impl Number for $kind {}
        )*
    };
}

numbers!(u8, u16, u32, u64, usize, i64);

impl Line {
    /// A phrase of the describer's own, which a `&'static str` holds so that no document can fill it.
    #[must_use]
    pub fn fixed(phrase: &'static str) -> Self {
        Self(Text::fixed(phrase))
    }

    /// A name that passed its grammar.
    #[must_use]
    pub fn name(name: &Name<'_>) -> Self {
        Self(escape(name.as_str()))
    }

    /// A key in the fixed words of signer.md, by what the verified head holds it as.
    #[must_use]
    pub fn key(name: &KeyName<'_>) -> Self {
        name.line()
    }

    /// An integer in decimal.
    #[must_use]
    pub fn number(value: impl Number) -> Self {
        Self(escape(&value.to_string()))
    }

    /// `count` and its noun in the form that `count` takes, such as `3 servers` or `1 server`.
    #[must_use]
    pub fn counted<N: Number + PartialEq + From<u8>>(
        count: N,
        singular: &'static str,
        plural: &'static str,
    ) -> Self {
        let noun = by_count(&count, singular, plural);
        Self::join([Self::number(count), Self::fixed(" "), Self::fixed(noun)])
    }

    /// A length of time in whole units, such as `1 day 2 hours`.
    #[must_use]
    pub fn duration(seconds: u64) -> Self {
        Self(escape(&utc::duration(seconds)))
    }

    /// A time of a document, as `YYYY-MM-DD HH:MM:SS UTC`.
    #[must_use]
    pub fn time(seconds: u64) -> Self {
        Self(utc::moment(seconds))
    }

    /// A time that a document may write below 0, such as a token's.
    #[must_use]
    pub fn signed_time(seconds: i64) -> Self {
        Self(utc::signed_moment(seconds))
    }

    /// An end time of a document, as `YYYY-MM-DD HH:MM UTC`.
    #[must_use]
    pub fn end_time(seconds: i64) -> Self {
        Self(utc::end_time(seconds))
    }

    /// A key's fingerprint, as `ssh-keygen -l` writes it.
    #[must_use]
    pub fn fingerprint(key: &KeyLine) -> Self {
        Self(escape(&key.fingerprint()))
    }

    /// A seal key's fingerprint, in the form of a key's (signer.md, "Approval headlines", item 2 of the open values).
    #[must_use]
    pub fn seal_fingerprint(key: &SealKey) -> Self {
        Self(escape(&key.fingerprint()))
    }

    /// The pieces one after another.
    #[must_use]
    pub fn join(parts: impl IntoIterator<Item = Self>) -> Self {
        Self(Text::join(parts.into_iter().map(|part| part.0)))
    }

    /// The pieces one after another, with `separator` between them.
    #[must_use]
    pub fn joined(separator: &'static str, items: impl IntoIterator<Item = Self>) -> Self {
        let mut parts = Vec::new();
        for item in items {
            if !parts.is_empty() {
                parts.push(Self::fixed(separator));
            }
            parts.push(item);
        }
        Self::join(parts)
    }

    /// Server names, comma-separated, or `none` for none.
    ///
    /// # Errors
    ///
    /// [`Refusal::Description`] for a name that is not a server name.
    pub fn server_list<'s>(servers: impl IntoIterator<Item = &'s str>) -> Result<Self, Refusal> {
        let lines = servers
            .into_iter()
            .map(|server| Name::server(server).map(|name| Self::name(&name)))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(if lines.is_empty() {
            Self::fixed("none")
        } else {
            Self::joined(", ", lines)
        })
    }

    /// Where a login may come from, after the words that it limits: `from` and the items of the From list `list`, each
    /// address or prefix by itself and a prefix of length 0 as `any address`, or `from any address` when there is no
    /// list, which is what an absent `from` or `source-address` means. So a list that admits every address never reads
    /// as a limit, and an absent one never reads as none (signer.md, "Approval headlines", and `README.md`,
    /// "Conventions").
    ///
    /// # Errors
    ///
    /// [`Refusal::Description`] for an item that is not a From list.
    pub fn from_addresses(list: Option<&str>) -> Result<Self, Refusal> {
        let Some(list) = list else {
            return Ok(Self::fixed("from any address"));
        };
        let items = list
            .split(',')
            .map(|item| {
                let name = Name::from_list(item)?;
                Ok(if item.ends_with("/0") {
                    Self::fixed("any address")
                } else {
                    Self::name(&name)
                })
            })
            .collect::<Result<Vec<_>, Refusal>>()?;
        Ok(Self::join([
            Self::fixed("from "),
            Self::sentence_list(items),
        ]))
    }

    /// The phrases as a sentence's list: `a`, `a and b`, `a, b and c`, or `none` for no phrase.
    #[must_use]
    pub fn sentence_list(mut items: Vec<Self>) -> Self {
        match items.pop() {
            None => Self::fixed("none"),
            Some(last) if items.is_empty() => last,
            Some(last) => Self::join([Self::joined(", ", items), Self::fixed(" and "), last]),
        }
    }

    /// The line as the owner reads it.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// The line as [`Text`], for a describer that also shows it in its open values or its details, which take any
    /// escaped text.
    pub(crate) fn text(&self) -> Text {
        self.0.clone()
    }
}
