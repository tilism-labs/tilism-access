//! What the describers of the policy and of the grants document share: the comparison of 2 documents of 1 kind, as the
//! rows that the details view lists and the clauses that the change sentence is made of, both in the order of the kinds
//! of change, strongest first.
//!
//! A describer has an enum of the kinds of change that its document has, in the order that the owner reads them, and
//! makes a [`Report`] of it. The words of the sentences around it are the describer's own.

mod keys;
mod named;

use std::collections::{BTreeMap, BTreeSet};

use crate::description::Detail;
use crate::show::{self, joined, sentence_list};
use crate::text::{Text, escape};
use crate::{KeyIdentity, KeyLine};

pub(crate) use keys::{
    identities, identity_view, operator_name, push_identities, push_identities_apart,
    push_operator, push_recovery_keys, push_sync_hours, push_threshold, recovery_delta,
};
pub(crate) use named::{
    Delta, Shown, by_name, name_keys_by_name, now_differing, push_named, push_single, which_differ,
};

/// The kinds of change that a describer compares, in the order that the owner reads them. The order is the derived one,
/// so it is the order of the enum's variants.
pub(crate) trait ChangeKind: Copy + Ord {
    /// What the change sentence calls the kind, after "changes".
    fn noun(self) -> &'static str;

    /// Whether a key that comes in under this kind is named in the change sentence: a key that can sign for the tenant,
    /// mint its certificates, read what it keeps or open the way back in after the owner locked it out.
    fn names_added_keys(self) -> bool;

    /// Whether a key that goes out under this kind is named in the change sentence. A describer that names none leaves
    /// it as it is.
    fn names_removed_keys(self) -> bool {
        false
    }
}

/// What a row says happened to its subject.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Action {
    Added,
    Removed,
    /// A row for an item that is kept and differs. A note under it names a kept item whose change the owner must see in
    /// the change sentence, such as a delegation that gives its delegate more.
    Changed,
    /// Not a change but a property of the new document that the owner has to see: a role that hosts will refuse, or a
    /// route to root. A document that differs in nothing else still changes nothing.
    Flagged,
}

impl Action {
    /// The actions that are changes, whose counts the change sentence gives.
    const CHANGES: [Self; 3] = [Self::Added, Self::Removed, Self::Changed];

    const fn word(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Removed => "removed",
            Self::Changed => "changed",
            Self::Flagged => "flagged",
        }
    }
}

struct Row<K> {
    kind: K,
    action: Action,
    label: &'static str,
    value: Text,
}

impl<K> Row<K> {
    fn is_change(&self) -> bool {
        self.action != Action::Flagged
    }
}

/// A thing that the change sentence names: a key that comes in (an addition), a key that goes out (a removal) or a way
/// into root (flagged). It is kept apart from the rows because 1 row can bring in several keys, and a row that is kept
/// can bring in a key. The sentence lists the notes of 1 action in the order of their kinds, like the rows.
struct Note<K> {
    kind: K,
    action: Action,
    /// How many keys the note names in a list: 1, except for a note of the keys of a new delegation, which names them
    /// together, and 0 for a sentence of its own, which no count includes.
    keys: usize,
    text: Text,
    place: Place,
}

/// Where the change sentence writes a note.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    /// An item of the list that [`Report::naming`] writes.
    List,
    /// A whole sentence that [`Report::told`] gives.
    Sentence,
    /// A recovery key that [`Report::recovery`] names in a comparison, and that a description in full names among the
    /// keys that come in ([`Report::noted`]). The admin keys' rows leave out a recovery key that comes in or goes out, so
    /// each key is named and counted once, under the kind that it has.
    Recovery,
}

impl Place {
    /// Whether a description in full lists the note among what comes in, where a recovery key has no sentence of its
    /// own because nothing is compared.
    fn in_full_list(self) -> bool {
        matches!(self, Self::List | Self::Recovery)
    }
}

/// The rows and the notes of 1 comparison.
pub(crate) struct Report<K> {
    rows: Vec<Row<K>>,
    notes: Vec<Note<K>>,
}

impl<K> Default for Report<K> {
    fn default() -> Self {
        Self {
            rows: Vec::new(),
            notes: Vec::new(),
        }
    }
}

impl<K: ChangeKind> Report<K> {
    /// The report with its rows and its notes in the order of their kinds. The comparisons run in no particular order,
    /// and the sort is stable, so each kind keeps the order of its rows and of its notes.
    pub(crate) fn sorted(mut self) -> Self {
        self.rows.sort_by_key(|row| row.kind);
        self.notes.sort_by_key(|note| note.kind);
        self
    }

    pub(crate) fn push(&mut self, kind: K, action: Action, label: &'static str, value: Text) {
        self.rows.push(Row {
            kind,
            action,
            label,
            value,
        });
    }

    /// A row that the change sentence names as `note`.
    pub(crate) fn push_noted(
        &mut self,
        kind: K,
        action: Action,
        label: &'static str,
        value: Text,
        note: Text,
    ) {
        self.push(kind, action, label, value);
        self.note(kind, action, note);
    }

    /// Names `text` in the change sentence under `action`, with no row of its own.
    pub(crate) fn note(&mut self, kind: K, action: Action, text: Text) {
        self.note_keys(kind, action, 1, text);
    }

    /// Names `keys` keys at once in the change sentence under `action`, in 1 note that `text` writes.
    pub(crate) fn note_keys(&mut self, kind: K, action: Action, keys: usize, text: Text) {
        self.notes.push(Note {
            kind,
            action,
            keys,
            text,
            place: Place::List,
        });
    }

    /// How many keys the items that [`Self::noted`] gives under `action` name, which is more than the number of items
    /// when 1 names several. A key that [`Self::tell_key`] gives a sentence of its own is not among them, so it is not
    /// in the count.
    pub(crate) fn noted_keys(&self, action: Action) -> usize {
        self.notes
            .iter()
            .filter(|note| note.action == action && note.place.in_full_list())
            .map(|note| note.keys)
            .sum()
    }

    /// An addition of `key`, which the change sentence names by its fingerprint when the kind is one of those that it
    /// names keys of.
    pub(crate) fn push_added_key(
        &mut self,
        kind: K,
        label: &'static str,
        key: &KeyLine,
        value: Text,
    ) {
        self.push(kind, Action::Added, label, value);
        self.name_key(kind, Action::Added, label, key);
    }

    /// A removal of `key`, which the change sentence names by its fingerprint when the kind is one of those that it
    /// names removed keys of.
    pub(crate) fn push_removed_key(
        &mut self,
        kind: K,
        label: &'static str,
        key: &KeyLine,
        value: Text,
    ) {
        self.push(kind, Action::Removed, label, value);
        self.name_key(kind, Action::Removed, label, key);
    }

    /// Names `key` in the change sentence as a key that comes in (`action` is an addition) or goes out (a removal), under
    /// `label`, when the kind is one of those that it names keys of for that action.
    pub(crate) fn name_key(&mut self, kind: K, action: Action, label: &'static str, key: &KeyLine) {
        let named = match action {
            Action::Added => kind.names_added_keys(),
            Action::Removed => kind.names_removed_keys(),
            Action::Changed | Action::Flagged => false,
        };
        if named {
            self.note(kind, action, named_key(label, key));
        }
    }

    /// Names 1 key that comes in in a sentence of its own, which `sentence` writes whole, when the kind is one of those
    /// that it names added keys of. It is for a key whose wording holds commas and "and", which a list of keys would
    /// run into each other.
    pub(crate) fn tell_key(&mut self, kind: K, sentence: Text) {
        if kind.names_added_keys() {
            self.tell(kind, Action::Added, sentence);
        }
    }

    /// Gives `sentence`, which it writes whole, to the change sentence under `action`, apart from any list. It is for a
    /// change that the owner must read and that no list of keys or items can say, such as a value shown as it was and
    /// as it is.
    pub(crate) fn tell(&mut self, kind: K, action: Action, sentence: Text) {
        self.notes.push(Note {
            kind,
            action,
            keys: 0,
            text: sentence,
            place: Place::Sentence,
        });
    }

    /// A recovery key that comes in (`action` is an addition) or goes out (a removal), as a row under `kind` and as a
    /// key that [`Self::recovery`] names.
    pub(crate) fn push_recovery_key(&mut self, kind: K, action: Action, key: &KeyLine) {
        let label = "recovery key";
        self.push(kind, action, label, show::key(key));
        self.notes.push(Note {
            kind,
            action,
            keys: 1,
            text: named_key(label, key),
            place: Place::Recovery,
        });
    }

    /// Names `key` in the change sentence under `label`, with the host that holds it, as a key that a host starts to hold
    /// (an addition) or stops holding (a removal). It is for a delegate's key, which signs for that host alone.
    pub(crate) fn name_held_key(
        &mut self,
        kind: K,
        action: Action,
        label: &'static str,
        host: &str,
        key: &KeyLine,
    ) {
        self.note(
            kind,
            action,
            Text::join([
                named_key(label, key),
                Text::fixed(" held by host "),
                escape(host),
            ]),
        );
    }

    /// Names `key` in the change sentence under `label` as a key that comes in, followed by `remark` in
    /// parentheses. It is for a delegate's key that something about its coming in changes what it can do.
    pub(crate) fn name_key_with(
        &mut self,
        kind: K,
        label: &'static str,
        key: &KeyLine,
        remark: &Text,
    ) {
        self.note(
            kind,
            Action::Added,
            Text::join([
                named_key(label, key),
                Text::fixed(" ("),
                remark.clone(),
                Text::fixed(")"),
            ]),
        );
    }

    /// Names each key of `new` that `old` lacks as coming in, and each key of `old` that `new` lacks as going out, by
    /// identity, under `label`. It is for keys that move without a row of their own: a routine CA key that replaces
    /// another, and a key that joins or leaves a delegation that is kept.
    pub(crate) fn name_key_changes(
        &mut self,
        kind: K,
        label: &'static str,
        old: &[KeyLine],
        new: &[KeyLine],
    ) {
        for (action, from, against) in [(Action::Added, new, old), (Action::Removed, old, new)] {
            let mut known: BTreeSet<&KeyIdentity> = against.iter().map(KeyLine::identity).collect();
            for key in from {
                if known.insert(key.identity()) {
                    self.name_key(kind, action, label, key);
                }
            }
        }
    }

    fn changes(&self) -> impl Iterator<Item = &Row<K>> {
        self.rows.iter().filter(|row| row.is_change())
    }

    /// Whether nothing differs. A flagged row is no difference.
    pub(crate) fn is_empty(&self) -> bool {
        self.changes().next().is_none()
    }

    /// The strongest kind that changed.
    pub(crate) fn strongest(&self) -> Option<K> {
        self.changes().next().map(|row| row.kind)
    }

    /// Every kind that changed, strongest first.
    pub(crate) fn changed_kinds(&self) -> BTreeSet<K> {
        self.changes().map(|row| row.kind).collect()
    }

    /// The items under `action` that a description in full lists, in the order of their kinds: those of the list that
    /// [`Self::naming`] writes and the recovery keys.
    pub(crate) fn noted(&self, action: Action) -> Vec<Text> {
        self.notes
            .iter()
            .filter(|note| note.action == action && note.place.in_full_list())
            .map(|note| note.text.clone())
            .collect()
    }

    /// The sentences of their own under `action` ([`Self::tell_key`]), each after a space, or nothing when it has none.
    pub(crate) fn told(&self, action: Action) -> Option<Text> {
        let sentences = self.texts(action, Place::Sentence);
        (!sentences.is_empty()).then(|| {
            Text::join(
                sentences
                    .into_iter()
                    .flat_map(|sentence| [Text::fixed(" "), sentence]),
            )
        })
    }

    /// The texts that [`Self::tell`] was given for `kind` under `action`, in the order that they were written. The caller
    /// finishes each into a sentence, which is for a sentence that needs a fact that the comparison does not hold.
    pub(crate) fn told_of(&self, kind: K, action: Action) -> Vec<Text> {
        self.notes
            .iter()
            .filter(|note| {
                note.kind == kind && note.action == action && note.place == Place::Sentence
            })
            .map(|note| note.text.clone())
            .collect()
    }

    fn texts(&self, action: Action, place: Place) -> Vec<Text> {
        self.notes
            .iter()
            .filter(|note| note.action == action && note.place == place)
            .map(|note| note.text.clone())
            .collect()
    }

    /// The sentence, after a space, that names each recovery key that comes in and goes out
    /// ([`Self::push_recovery_key`]) and says that the change needs a recovery key's signature, or nothing when it
    /// changes no recovery key (policydoc.md, "Recovery keys"). A thief must not hide such a change, so it has a
    /// sentence of its own and is not 1 of the keys that the list names. The sentence is the same whether or not the
    /// stored document has a recovery key: with none, no recovery key can sign the change, which the checks refuse,
    /// because no change after a tenant's first document designates the first.
    pub(crate) fn recovery(&self) -> Option<Text> {
        let clauses: Vec<Text> = [(Action::Added, "adds "), (Action::Removed, "removes ")]
            .into_iter()
            .filter_map(|(action, verb)| {
                let keys = self.texts(action, Place::Recovery);
                (!keys.is_empty()).then(|| Text::join([Text::fixed(verb), sentence_list(keys)]))
            })
            .collect();
        (!clauses.is_empty()).then(|| {
            Text::join([
                Text::fixed(
                    " This change of the recovery keys needs a recovery key's signature: it ",
                ),
                sentence_list(clauses),
                Text::fixed("."),
            ])
        })
    }

    /// A sentence for what the report names under `action`, `start`, the items as a list and `end`, or nothing when it
    /// names none.
    pub(crate) fn naming(
        &self,
        action: Action,
        start: &'static str,
        end: &'static str,
    ) -> Option<Text> {
        let items = self.texts(action, Place::List);
        (!items.is_empty())
            .then(|| Text::join([Text::fixed(start), sentence_list(items), Text::fixed(end)]))
    }

    /// 1 clause for each kind that changed, strongest first, such as `the admin keys (1 added, 1 removed)`.
    pub(crate) fn clauses(&self) -> Vec<Text> {
        let mut counts: BTreeMap<K, [usize; Action::CHANGES.len()]> = BTreeMap::new();
        for row in self.changes() {
            if let Some(count) = counts
                .entry(row.kind)
                .or_default()
                .get_mut(row.action as usize)
            {
                *count += 1;
            }
        }
        counts
            .into_iter()
            .map(|(kind, counts)| {
                let parts = Action::CHANGES
                    .into_iter()
                    .zip(counts)
                    .filter(|(_, count)| *count > 0)
                    .map(|(action, count)| escape(&format!("{count} {}", action.word())));
                Text::join([
                    Text::fixed(kind.noun()),
                    Text::fixed(" ("),
                    joined(", ", parts),
                    Text::fixed(")"),
                ])
            })
            .collect()
    }

    /// The rows for the details view: the label of the subject, and what happened to it.
    pub(crate) fn details(&self) -> impl Iterator<Item = Detail> {
        self.rows.iter().map(|row| {
            Detail::labelled(
                row.label,
                Text::join([
                    Text::fixed(row.action.word()),
                    Text::fixed(" "),
                    row.value.clone(),
                ]),
            )
        })
    }
}

/// A key as the change sentence names it: `label` and the key's fingerprint, such as `admin key SHA256:...`.
fn named_key(label: &'static str, key: &KeyLine) -> Text {
    Text::join([
        Text::fixed(label),
        Text::fixed(" "),
        escape(&key.fingerprint()),
    ])
}
