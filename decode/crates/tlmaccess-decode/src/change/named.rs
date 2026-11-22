//! What the comparisons of a document share: finding what was added, removed and kept between 2 sets of things that have a
//! name or an identity, and writing the rows for them.

use std::collections::{BTreeMap, BTreeSet};

use super::{Action, ChangeKind, Report};
use crate::KeyLine;
use crate::document::Entries;
use crate::show::joined;
use crate::text::{Text, escape};

/// What 2 maps have apart and in common.
pub(crate) struct Delta<'a, K, T> {
    pub(crate) added: Vec<(K, &'a T)>,
    pub(crate) removed: Vec<(K, &'a T)>,
    pub(crate) kept: Vec<(K, &'a T, &'a T)>,
}

impl<'a, K: Ord + Clone, T> Delta<'a, K, T> {
    /// What `new` has that `old` lacks, what `old` has that `new` lacks, and what both have, each in the order of the
    /// keys.
    pub(crate) fn between(old: &BTreeMap<K, &'a T>, new: &BTreeMap<K, &'a T>) -> Self {
        let mut delta = Self {
            added: Vec::new(),
            removed: Vec::new(),
            kept: Vec::new(),
        };
        for (key, item) in new {
            match old.get(key) {
                Some(was) => delta.kept.push((key.clone(), was, item)),
                None => delta.added.push((key.clone(), item)),
            }
        }
        for (key, item) in old {
            if !new.contains_key(key) {
                delta.removed.push((key.clone(), item));
            }
        }
        delta
    }
}

/// The members of an object keyed by name, by name.
pub(crate) fn by_name<T>(entries: &Entries<T>) -> BTreeMap<String, &T> {
    entries
        .members()
        .map(|(name, item)| (name.to_owned(), item))
        .collect()
}

/// Names the keys that come in and go out of the items that 2 comparisons of things by name hold, item by item, so a key
/// that moves from 1 item to another is named as going out of the 1 and coming in to the other. `keys_of` is the keys that
/// an item holds. An item that only 1 side has is compared with no keys.
pub(crate) fn name_keys_by_name<'a, K: ChangeKind, T>(
    report: &mut Report<K>,
    kind: K,
    label: &'static str,
    old: &BTreeMap<String, &'a T>,
    new: &BTreeMap<String, &'a T>,
    keys_of: fn(&'a T) -> &'a [KeyLine],
) {
    let held = |items: &BTreeMap<String, &'a T>, name: &str| -> &'a [KeyLine] {
        items.get(name).map_or(&[][..], |item| keys_of(*item))
    };
    let names: BTreeSet<&String> = old.keys().chain(new.keys()).collect();
    for name in names {
        report.name_key_changes(kind, label, held(old, name), held(new, name));
    }
}

/// The names of the fields that differ, from the pairs of a field's name and whether it differs.
pub(crate) fn which_differ<const N: usize>(fields: [(&'static str, bool); N]) -> Vec<&'static str> {
    fields
        .into_iter()
        .filter_map(|(name, differs)| differs.then_some(name))
        .collect()
}

/// An item that the description shows, and compares field by field when it is kept.
pub(crate) trait Shown {
    /// The item as the owner reads it: every field that the item has.
    fn show(&self) -> Text;

    /// The names of the fields in which `self` differs from `old`. Each field is compared as the spec compares it,
    /// which is by identity for a key and by the certificate for a root, and the impl names every field of its type
    /// so that a field added to the type is a compile error here.
    fn differing(&self, old: &Self) -> Vec<&'static str>;
}

/// Writes the rows of a comparison of things by name: an addition shows the new item, a removal names the old one, and a
/// kept item that differs shows its new state and the fields that differ.
pub(crate) fn push_named<K: ChangeKind, T: Shown>(
    report: &mut Report<K>,
    kind: K,
    label: &'static str,
    delta: Delta<'_, String, T>,
) {
    for (name, item) in delta.added {
        let value = Text::join([escape(&name), Text::fixed(": "), item.show()]);
        report.push(kind, Action::Added, label, value);
    }
    for (name, _) in delta.removed {
        report.push(kind, Action::Removed, label, escape(&name));
    }
    for (name, was, item) in delta.kept {
        if let Some(now) = now_differing(item, was) {
            let value = Text::join([escape(&name), Text::fixed(" is now "), now]);
            report.push(kind, Action::Changed, label, value);
        }
    }
}

/// What a kept item is now and the fields in which it differs from `was`, or `None` when it differs in none.
pub(crate) fn now_differing<T: Shown>(item: &T, was: &T) -> Option<Text> {
    let differing = item.differing(was);
    (!differing.is_empty()).then(|| {
        Text::join([
            item.show(),
            Text::fixed(", and differs in "),
            joined(", ", differing.into_iter().map(Text::fixed)),
        ])
    })
}

/// Writes the row of 1 thing that a document has once, or not at all: the routine CA's key, the narrowing key, the
/// CA host. It is an addition, a removal, or a change that shows both states, and nothing when the thing is kept as it
/// was.
pub(crate) fn push_single<K: ChangeKind, T: Shown>(
    report: &mut Report<K>,
    kind: K,
    label: &'static str,
    old: Option<&T>,
    new: Option<&T>,
) {
    match (old, new) {
        (None, Some(item)) => report.push(kind, Action::Added, label, item.show()),
        (Some(was), None) => report.push(kind, Action::Removed, label, was.show()),
        (Some(was), Some(item)) if !item.differing(was).is_empty() => report.push(
            kind,
            Action::Changed,
            label,
            Text::join([
                Text::fixed("now "),
                item.show(),
                Text::fixed(", and was "),
                was.show(),
            ]),
        ),
        _ => {}
    }
}
