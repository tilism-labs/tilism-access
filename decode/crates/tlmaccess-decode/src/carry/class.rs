//! The classes of a record's entries: entries that every judge of a run reads alike, so that what a judge says of 1
//! entry of a class it says of all of them.
//!
//! A [`Judge`] reads of an entry only its shape, its CA's wire form and identity, its key's identity, its principal and
//! that principal's account, its ID, and whether a serial entry lacks `not_after`, and each value only by asking whether
//! a set of its document holds it. [`Universe`] is the union of those sets over every judge of a run, so a value that the
//! universe lacks is one that no judge holds, and a class keeps of each value only the value that the universe holds,
//! or nothing. 2 entries of 1 class get the same answer from every judge of the run, so they get the same verdict on
//! every server, and a record's cost on a server grows with its classes and not with its entries.

use std::collections::{HashMap, HashSet};
use std::mem::{Discriminant, discriminant};

use super::Judge;
use crate::revocation::{Entry, Shape};
use crate::{KeyIdentity, KeyLine};

/// Every value of an entry that some judge of a run holds in a set it reads, by kind of value.
#[derive(Default)]
pub(super) struct Universe<'a> {
    pub(super) cas: HashSet<&'a [u8]>,
    pub(super) keys: HashSet<&'a KeyIdentity>,
    pub(super) principals: HashSet<&'a str>,
    pub(super) accounts: HashSet<&'a str>,
    pub(super) ids: HashSet<&'a str>,
}

/// What every judge of a run reads of 1 entry.
#[derive(PartialEq, Eq, Hash)]
struct Class<'s> {
    shape: Discriminant<Shape>,
    ca: Option<&'s [u8]>,
    /// The CA's identity, which render's skips match an admin key by.
    ca_identity: Option<&'s KeyIdentity>,
    key: Option<&'s KeyIdentity>,
    principal: Option<&'s str>,
    account: Option<&'s str>,
    id: Option<&'s str>,
    /// A serial entry with no `not_after`, which the narrowing key may not write.
    open_serial: bool,
}

/// The classes of a record's entries: 1 entry of each class, in the order of their first entries, and the class of each
/// entry by position.
#[derive(Debug)]
pub(super) struct Classes<'s> {
    pub(super) shapes: Vec<&'s Shape>,
    pub(super) of_entry: Vec<usize>,
}

impl<'a> Universe<'a> {
    /// The universe of `judges`, which are every judge that reads an entry in 1 run.
    pub(super) fn of<'j>(judges: impl IntoIterator<Item = &'j Judge<'a>>) -> Self
    where
        'a: 'j,
    {
        let mut universe = Self::default();
        for judge in judges {
            judge.widen(&mut universe);
        }
        universe
    }

    /// The classes of `entries`, which reads each entry once.
    pub(super) fn classes<'s>(&self, entries: &'s [Entry]) -> Classes<'s> {
        let mut index: HashMap<Class<'s>, usize> = HashMap::new();
        let mut shapes = Vec::new();
        let of_entry = entries
            .iter()
            .map(|entry| {
                *index.entry(self.class(&entry.shape)).or_insert_with(|| {
                    shapes.push(&entry.shape);
                    shapes.len() - 1
                })
            })
            .collect();
        Classes { shapes, of_entry }
    }

    fn class<'s>(&self, shape: &'s Shape) -> Class<'s> {
        let principal = shape.principal();
        let account = principal.map(|principal| {
            principal
                .split_once('@')
                .map_or(principal, |(account, _)| account)
        });
        Class {
            shape: discriminant(shape),
            ca: shape
                .ca()
                .map(KeyLine::wire)
                .filter(|wire| self.cas.contains(wire)),
            ca_identity: shape
                .ca()
                .map(KeyLine::identity)
                .filter(|identity| self.keys.contains(identity)),
            key: match shape {
                Shape::Key(key) => Some(key.identity()).filter(|key| self.keys.contains(key)),
                _ => None,
            },
            principal: principal.filter(|principal| self.principals.contains(principal)),
            account: account.filter(|account| self.accounts.contains(account)),
            id: match shape {
                Shape::Id { id, .. } => Some(id.as_str()).filter(|id| self.ids.contains(id)),
                _ => None,
            },
            open_serial: matches!(
                shape,
                Shape::Serial {
                    not_after: None,
                    ..
                }
            ),
        }
    }
}
