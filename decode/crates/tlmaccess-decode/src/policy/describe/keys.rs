//! The keys of a policy and what a change of them is: the views that the quorum rule compares (policydoc.md, "How many
//! signatures a change needs"), and the rows for the admin keys, the threshold, the read keys, the break-glass keys, the
//! revoked host keys, the routine CA and the keys of the coordinator.
//!
//! Every set of keys is compared by [`KeyLine::identity`], so a key and its FIDO twin are 1 key and a key with another
//! comment is the same key. An admin key that is rewritten as its twin is still 1 key, and it is a key that changed,
//! because the quorum rule compares admin keys by encoding.

use std::collections::BTreeMap;

use super::report::{Action, Kind, Report};
use crate::change::{
    Delta, Shown, identity_view, now_differing, push_identities, push_recovery_keys, push_single,
    push_sync_hours, push_threshold, which_differ,
};
use crate::policy::{AdminKey, CaHost, Doc, ReadKey};
use crate::show::{fields, joined, key, optional, sentence_list};
use crate::text::{Text, escape};
use crate::{KeyIdentity, KeyLine, SealKey};

/// A read key as the quorum rule compares it: its key, its device and its seal key, with an absent seal key as `None`.
pub(super) type ReadId<'a> = (&'a KeyIdentity, &'a str, Option<&'a [u8]>);

pub(super) fn read_view(doc: &Doc) -> BTreeMap<ReadId<'_>, &ReadKey> {
    doc.read_keys
        .iter()
        .map(|read| {
            (
                (read.key.identity(), read.device.as_str(), seal_point(read)),
                read,
            )
        })
        .collect()
}

/// The point of a read key's seal key, which is what 2 seal keys are compared by.
fn seal_point(read: &ReadKey) -> Option<&[u8]> {
    read.seal_key.as_ref().map(SealKey::point)
}

/// What `new` has apart from `old`, and in common with it, for keys that are 1 key by identity whatever else they say. A
/// key whose label, kind, device or seal key differs is therefore kept and changed, and never removed and added.
pub(super) fn by_identity<'a, T>(
    old: &'a [T],
    new: &'a [T],
    key_of: fn(&T) -> &KeyLine,
) -> Delta<'a, &'a KeyIdentity, T> {
    let held = |items: &'a [T]| -> BTreeMap<&'a KeyIdentity, &'a T> {
        items
            .iter()
            .map(|item| (key_of(item).identity(), item))
            .collect()
    };
    Delta::between(&held(old), &held(new))
}

/// The keys of a key list that differ from the stored policy's, each as the sentence names it.
#[derive(Default)]
struct KeyMoves {
    came_in: Vec<Text>,
    went_out: Vec<Text>,
    changed: Vec<Text>,
}

impl KeyMoves {
    /// Adds what `new` does to `old`, which are keys of 1 `label`: a key that only `new` has comes in, a key that only
    /// `old` has goes out, and a key that both have, by identity, is changed in the fields that [`Shown::differing`]
    /// names. A key whose label, kind, device or seal key differs is therefore 1 key that changed, and not 1 that went
    /// out and another that came in with the same fingerprint.
    fn add<T: Shown>(
        &mut self,
        label: &'static str,
        old: &[T],
        new: &[T],
        key_of: fn(&T) -> &KeyLine,
    ) {
        let delta = by_identity(old, new, key_of);
        let named = |item: &T| {
            Text::join([
                Text::fixed(label),
                Text::fixed(" "),
                escape(&key_of(item).fingerprint()),
            ])
        };
        self.came_in
            .extend(delta.added.into_iter().map(|(_, item)| named(item)));
        self.went_out
            .extend(delta.removed.into_iter().map(|(_, item)| named(item)));
        self.changed
            .extend(delta.kept.into_iter().filter_map(|(_, was, now)| {
                let fields = now.differing(was);
                (!fields.is_empty()).then(|| {
                    Text::join([
                        named(now),
                        Text::fixed(" ("),
                        joined(", ", fields.into_iter().map(Text::fixed)),
                        Text::fixed(")"),
                    ])
                })
            }));
    }
}

/// What the key list that is signed beside `new` confirms against `old`, the policy before it: that the admin keys and
/// the read keys are unchanged, or which keys it adds, removes and changes, each named by its fingerprint.
pub(crate) fn confirmed(old: &Doc, new: &Doc) -> Text {
    let mut moves = KeyMoves::default();
    moves.add("admin key", &old.admin_keys, &new.admin_keys, |admin| {
        &admin.key
    });
    moves.add("read key", &old.read_keys, &new.read_keys, |read| &read.key);
    let clauses: Vec<Text> = [
        ("adds", moves.came_in),
        ("removes", moves.went_out),
        ("changes", moves.changed),
    ]
    .into_iter()
    .filter(|(_, keys)| !keys.is_empty())
    .map(|(verb, keys)| Text::join([Text::fixed(verb), Text::fixed(" "), sentence_list(keys)]))
    .collect();
    if clauses.is_empty() {
        return Text::fixed(
            "The key list confirms the admin keys and the read keys of the stored policy, unchanged.",
        );
    }
    Text::join([
        Text::fixed("The key list confirms the keys of the new policy: it "),
        sentence_list(clauses),
        Text::fixed("."),
    ])
}

/// Writes the rows of the admin keys, the threshold, the read keys, the break-glass keys, the routine CA and the keys of
/// the coordinator.
pub(super) fn compare(report: &mut Report, old: &Doc, new: &Doc) {
    admin_keys(report, old, new);
    push_threshold(
        report,
        Kind::Threshold,
        old.admin_threshold,
        new.admin_threshold,
    );
    read_keys(report, old, new);
    push_identities(
        report,
        Kind::BreakGlass,
        "break-glass key",
        &old.break_glass,
        &new.break_glass,
    );
    push_single(
        report,
        Kind::RoutineCa,
        "routine CA key",
        old.routine_ca.as_ref(),
        new.routine_ca.as_ref(),
    );
    report.name_key_changes(
        Kind::RoutineCa,
        "routine CA key",
        old.routine_ca.as_slice(),
        new.routine_ca.as_slice(),
    );
    push_single(
        report,
        Kind::RoutineCa,
        "CA host",
        old.ca_host.as_ref(),
        new.ca_host.as_ref(),
    );
    push_single(
        report,
        Kind::CoordinatorKeys,
        "narrowing key",
        old.narrowing_key.as_ref(),
        new.narrowing_key.as_ref(),
    );
    push_identities(
        report,
        Kind::CoordinatorKeys,
        "sync key",
        &old.sync_keys,
        &new.sync_keys,
    );
    push_sync_hours(
        report,
        Kind::CoordinatorKeys,
        old.routine_sync_hours,
        new.routine_sync_hours,
    );
}

/// Writes a row for each revoked host key that `new` adds or drops against `old`, by identity. The change sentence names
/// each of them only against a stored policy: with none stored, every key of `new` is new, and a list of the keys that
/// the document brings in would count a key that no device trusts.
pub(super) fn revoked_host_keys(report: &mut Report, old: Option<&Doc>, new: &Doc) {
    const LABEL: &str = "revoked host key";
    let held = old.map_or(&[][..], |old| old.revoked_host_keys.as_slice());
    let delta = Delta::between(&identity_view(held), &identity_view(&new.revoked_host_keys));
    for (action, lines) in [
        (Action::Added, delta.added),
        (Action::Removed, delta.removed),
    ] {
        for (_, line) in lines {
            report.push(Kind::RevokedHostKeys, action, LABEL, key(line));
            if old.is_some() {
                if action == Action::Removed {
                    // The sentence names the key, so no list of removed keys does. The describer finishes it with the
                    // threshold that the drop needs, which only it knows.
                    report.tell(
                        Kind::RevokedHostKeys,
                        action,
                        Text::join([
                            Text::fixed("It stops revoking host key "),
                            escape(&line.fingerprint()),
                        ]),
                    );
                } else {
                    report.name_key(Kind::RevokedHostKeys, action, LABEL, line);
                }
            }
        }
    }
}

/// Writes the rows of the admin keys, and those of the recovery keys under their own kind. A kind that moves to or from
/// `recovery` is a change of the recovery keys alone, so the admin key's row does not count it, and a recovery key that
/// comes in or goes out is tallied under the recovery keys alone, so that each key is counted once, under the kind
/// that it has (policydoc.md, "Recovery keys").
fn admin_keys(report: &mut Report, old: &Doc, new: &Doc) {
    let (old_rows, new_rows) = (AdminRow::of(old), AdminRow::of(new));
    let mut delta = by_identity(&old_rows, &new_rows, |row| &row.0.key);
    for side in [&mut delta.added, &mut delta.removed] {
        side.retain(|(_, row)| !row.0.is_recovery());
    }
    push_keys(report, Kind::AdminKeys, "admin key", delta, |row| {
        &row.0.key
    });
    push_recovery_keys(
        report,
        Kind::RecoveryKeys,
        old.recovery_keys(),
        new.recovery_keys(),
    );
}

/// An admin key as its row compares it: in every field, except a kind that a designation moves, which is the recovery
/// keys' row.
struct AdminRow<'a>(&'a AdminKey);

impl<'a> AdminRow<'a> {
    fn of(doc: &'a Doc) -> Vec<Self> {
        doc.admin_keys.iter().map(AdminRow).collect()
    }
}

impl Shown for AdminRow<'_> {
    fn show(&self) -> Text {
        self.0.show()
    }

    fn differing(&self, old: &Self) -> Vec<&'static str> {
        let designation = self.0.is_recovery() || old.0.is_recovery();
        let mut fields = self.0.differing(old.0);
        fields.retain(|field| !(designation && *field == "kind"));
        fields
    }
}

fn read_keys(report: &mut Report, old: &Doc, new: &Doc) {
    let key_of: fn(&ReadKey) -> &KeyLine = |read| &read.key;
    let delta = by_identity(&old.read_keys, &new.read_keys, key_of);
    push_keys(report, Kind::ReadKeys, "read key", delta, key_of);
}

/// Writes the rows of the keys of 1 role, from `delta`, their comparison by identity: a key that only the new document
/// has comes in, a key that only the old one has goes out, and a key that both have is changed when a field of it
/// differs. The quorum rule counts such a change as the key leaving and another coming in, which `need` says, so the
/// rows say what the key is now. The change sentence also names a kept key whose change is strong ([`STRONG_FIELDS`]).
fn push_keys<T: Shown>(
    report: &mut Report,
    kind: Kind,
    label: &'static str,
    delta: Delta<'_, &KeyIdentity, T>,
    key_of: fn(&T) -> &KeyLine,
) {
    for (_, item) in delta.added {
        report.push_added_key(kind, label, key_of(item), item.show());
    }
    for (_, item) in delta.removed {
        report.push(kind, Action::Removed, label, item.show());
    }
    for (_, was, now) in delta.kept {
        if let Some(value) = now_differing(now, was) {
            report.push(kind, Action::Changed, label, value);
            if let Some(remark) = strong_remark(&now.differing(was)) {
                report.name_key_with(kind, label, key_of(now), &remark);
            }
        }
    }
}

/// The fields of a kept key whose change the change sentence names, and not only the details: a read key's seal key hands
/// every later invite's secret to whoever holds its private half (policydoc.md, "How many signatures a change
/// needs"). A change of any other field, such as a label, stays a quiet row.
const STRONG_FIELDS: [&str; 1] = ["seal key"];

/// What the change sentence says about a key whose `differing` fields include a strong one, or `None` when they include
/// none.
fn strong_remark(differing: &[&'static str]) -> Option<Text> {
    let strong: Vec<Text> = differing
        .iter()
        .copied()
        .filter(|field| STRONG_FIELDS.contains(field))
        .map(Text::fixed)
        .collect();
    (!strong.is_empty()).then(|| {
        Text::join([
            Text::fixed("its "),
            joined(" and ", strong),
            Text::fixed(" changes"),
        ])
    })
}

/// What the key list of a policy that gives this device its first baseline names (signer.md, step 3 of
/// "`sign-first-publish`" and step 4 of "`sign-recovery-publish`" and "`sign-move-publish`"): the sentence of
/// [`listed_where`] over every admin key that is not a recovery key, and then, when the policy has a recovery key, the
/// sentence of [`recovery_listed`] with `mark`. The owner compares each key with the device that holds it, and each
/// recovery key with its own record, so the 2 are apart.
pub(crate) fn listed_apart(
    doc: &Doc,
    mark: impl Fn(&AdminKey) -> Option<&'static str>,
) -> Vec<Text> {
    let keys = listed_where(doc, |admin| !admin.is_recovery());
    let recovery = doc
        .recovery_keys()
        .next()
        .map(|_| recovery_listed(doc, mark));
    [keys].into_iter().chain(recovery).collect()
}

/// What a key list names of `doc`: each admin key that `shown` admits by its label and each read key by the device
/// that it belongs to, with the fingerprint of the key and, for a read key, that of its seal key, because nothing is
/// stored to say which keys the owner already holds and a seal key is where every later invite's secret goes.
fn listed_where(doc: &Doc, shown: impl Fn(&AdminKey) -> bool) -> Text {
    let admins = doc
        .admin_keys
        .iter()
        .filter(|admin| shown(admin))
        .map(|admin| named(&admin.label, fingerprint(&admin.key)));
    let readers = doc.read_keys.iter().map(|read| {
        let seal = read.seal_key.as_ref().map_or_else(
            || Text::fixed("no seal key"),
            |seal| Text::join([Text::fixed("seal key "), escape(&seal.fingerprint())]),
        );
        named(
            &read.device,
            Text::join([fingerprint(&read.key), Text::fixed(", "), seal]),
        )
    });
    let mut sentence = vec![
        Text::fixed("The key list names the admin keys "),
        sentence_list(admins.collect()),
    ];
    if !doc.read_keys.is_empty() {
        sentence.extend([
            Text::fixed(" and the read keys of the devices "),
            sentence_list(readers.collect()),
        ]);
    }
    sentence.push(Text::fixed("."));
    Text::join(sentence)
}

/// The recovery keys of `doc`, each by its label and fingerprint as [`listed_where`] names a key, with `mark` of it
/// after the fingerprint when it gives one, such as `It also names the recovery keys r1 (SHA256:..., signed this
/// policy).` It follows the sentence of [`listed_where`] that names the other keys of the key list.
fn recovery_listed(doc: &Doc, mark: impl Fn(&AdminKey) -> Option<&'static str>) -> Text {
    let keys = doc
        .admin_keys
        .iter()
        .filter(|admin| admin.is_recovery())
        .map(|admin| {
            let marked = mark(admin).map(|mark| Text::join([Text::fixed(", "), Text::fixed(mark)]));
            named(
                &admin.label,
                Text::join([fingerprint(&admin.key)].into_iter().chain(marked)),
            )
        });
    Text::join([
        Text::fixed("It also names the recovery keys "),
        sentence_list(keys.collect()),
        Text::fixed("."),
    ])
}

/// A key as a key list names it: `name`, the key's label or its device, and then in brackets what the owner compares it
/// by, such as its fingerprint.
fn named(name: &str, held: Text) -> Text {
    Text::join([escape(name), Text::fixed(" ("), held, Text::fixed(")")])
}

/// The fingerprint of `key` as `ssh-keygen -l` writes it.
fn fingerprint(key: &KeyLine) -> Text {
    escape(&key.fingerprint())
}

impl Shown for AdminKey {
    fn show(&self) -> Text {
        fields([
            ("key", key(&self.key)),
            ("label", escape(&self.label)),
            ("kind", escape(&self.kind)),
        ])
    }

    fn differing(&self, old: &Self) -> Vec<&'static str> {
        let Self { key, label, kind } = self;
        // By encoding, as `need` compares admin keys, so a key rewritten as its FIDO twin is shown as what it is now.
        which_differ([
            ("key", key.wire() != old.key.wire()),
            ("label", *label != old.label),
            ("kind", *kind != old.kind),
        ])
    }
}

impl Shown for ReadKey {
    fn show(&self) -> Text {
        fields([
            ("key", key(&self.key)),
            ("device", escape(&self.device)),
            (
                "seal key",
                optional(self.seal_key.as_ref().map(SealKey::fingerprint).as_deref()),
            ),
        ])
    }

    fn differing(&self, old: &Self) -> Vec<&'static str> {
        let Self {
            key,
            device,
            seal_key: _,
        } = self;
        which_differ([
            ("key", key.identity() != old.key.identity()),
            ("device", *device != old.device),
            ("seal key", seal_point(self) != seal_point(old)),
        ])
    }
}

impl Shown for KeyLine {
    fn show(&self) -> Text {
        key(self)
    }

    fn differing(&self, old: &Self) -> Vec<&'static str> {
        which_differ([("key", self.identity() != old.identity())])
    }
}

impl Shown for CaHost {
    fn show(&self) -> Text {
        fields([
            ("name", escape(&self.name)),
            ("relay key", key(&self.relay_key)),
        ])
    }

    fn differing(&self, old: &Self) -> Vec<&'static str> {
        let Self { name, relay_key } = self;
        which_differ([
            ("name", *name != old.name),
            (
                "relay key",
                relay_key.identity() != old.relay_key.identity(),
            ),
        ])
    }
}
