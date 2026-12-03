//! The comparisons of the keys and the numbers that the policy and the grants document write in the same way: sets of
//! keys, the admin threshold, the sync hours and who runs the routine CA.
//!
//! Every set of keys is compared by [`KeyLine::identity`], so a key and its FIDO twin are 1 key and a key with another
//! comment is the same key.

use std::collections::{BTreeMap, BTreeSet};

use super::{Action, ChangeKind, Delta, Report};
use crate::show::{key, number};
use crate::text::Text;
use crate::{KeyIdentity, KeyLine};

/// The keys as a set of identities, since the order of a list of keys means nothing.
pub(crate) fn identities(keys: &[KeyLine]) -> BTreeSet<&KeyIdentity> {
    keys.iter().map(KeyLine::identity).collect()
}

/// A list of keys that are held by identity, such as the break-glass keys and the sync keys.
pub(crate) fn identity_view(keys: &[KeyLine]) -> BTreeMap<&KeyIdentity, &KeyLine> {
    keys.iter().map(|line| (line.identity(), line)).collect()
}

/// Writes an addition for each key of `new` that `old` lacks, and a removal for each key of `old` that `new` lacks.
pub(crate) fn push_identities<K: ChangeKind>(
    report: &mut Report<K>,
    kind: K,
    label: &'static str,
    old: &[KeyLine],
    new: &[KeyLine],
) {
    push_identities_apart(report, kind, label, old, new, |_| false);
}

/// [`push_identities`], except for each key that comes in or goes out for which `apart` holds, which another kind
/// tallies. It is for the admin keys of a grants document, whose recovery keys are the recovery keys' own
/// ([`push_recovery_keys`]), so that a key is counted once.
pub(crate) fn push_identities_apart<K: ChangeKind>(
    report: &mut Report<K>,
    kind: K,
    label: &'static str,
    old: &[KeyLine],
    new: &[KeyLine],
    apart: impl Fn(&KeyLine) -> bool,
) {
    let delta = Delta::between(&identity_view(old), &identity_view(new));
    for (_, line) in delta.added.into_iter().filter(|(_, line)| !apart(line)) {
        report.push_added_key(kind, label, line, key(line));
    }
    for (_, line) in delta.removed.into_iter().filter(|(_, line)| !apart(line)) {
        report.push_removed_key(kind, label, line, key(line));
    }
}

/// Writes a recovery key that comes in for each of `new` that `old` lacks, and 1 that goes out for each of `old` that
/// `new` lacks, under `kind`, which is the recovery keys' own and never the admin keys' (policydoc.md, "Recovery
/// keys"). They are compared by encoding, as the chain rule compares them, so a recovery key rewritten as its FIDO twin
/// is 1 that goes out and 1 that comes in.
pub(crate) fn push_recovery_keys<'a, K: ChangeKind>(
    report: &mut Report<K>,
    kind: K,
    old: impl IntoIterator<Item = &'a KeyLine>,
    new: impl IntoIterator<Item = &'a KeyLine>,
) {
    let delta = recovery_delta(old, new);
    for (action, lines) in [
        (Action::Added, delta.added),
        (Action::Removed, delta.removed),
    ] {
        for (_, line) in lines {
            report.push_recovery_key(kind, action, line);
        }
    }
}

/// The recovery keys that `new` has apart from `old` and `old` apart from `new`, by encoding, which is how the chain rule
/// and [`push_recovery_keys`] compare them, so the rows and the headlines of a policy read 1 comparison.
pub(crate) fn recovery_delta<'a>(
    old: impl IntoIterator<Item = &'a KeyLine>,
    new: impl IntoIterator<Item = &'a KeyLine>,
) -> Delta<'a, &'a [u8], KeyLine> {
    Delta::between(&by_encoding(old), &by_encoding(new))
}

fn by_encoding<'a>(keys: impl IntoIterator<Item = &'a KeyLine>) -> BTreeMap<&'a [u8], &'a KeyLine> {
    keys.into_iter().map(|line| (line.wire(), line)).collect()
}

/// Who holds the routine CA's private half, which decides whether the vendor could mint any certificate.
pub(crate) fn operator_name(vendor_operated: bool) -> Text {
    Text::fixed(if vendor_operated {
        "the vendor"
    } else {
        "the customer"
    })
}

/// Writes a row when the routine CA's operator changes. A comparison with nothing has no operator to change from, and the
/// details always say who runs the CA.
pub(crate) fn push_operator<K: ChangeKind>(
    report: &mut Report<K>,
    kind: K,
    old_vendor_operated: bool,
    new_vendor_operated: bool,
) {
    if old_vendor_operated != new_vendor_operated {
        report.push(
            kind,
            Action::Changed,
            "routine CA operator",
            Text::join([
                Text::fixed("from "),
                operator_name(old_vendor_operated),
                Text::fixed(" to "),
                operator_name(new_vendor_operated),
            ]),
        );
    }
}

/// A threshold of 0 is no threshold, which is what a comparison with nothing has, so it is an addition.
pub(crate) fn push_threshold<K: ChangeKind>(report: &mut Report<K>, kind: K, old: u64, new: u64) {
    let label = "admin threshold";
    match (old, new) {
        (was, now) if was == now => {}
        (0, now) => report.push(kind, Action::Added, label, number(now)),
        (was, now) => report.push(
            kind,
            Action::Changed,
            label,
            Text::join([number(was), Text::fixed(" to "), number(now)]),
        ),
    }
}

pub(crate) fn push_sync_hours<K: ChangeKind>(
    report: &mut Report<K>,
    kind: K,
    old: Option<u64>,
    new: Option<u64>,
) {
    let label = "sync hours";
    match (old, new) {
        (Some(was), Some(now)) if was != now => report.push(
            kind,
            Action::Changed,
            label,
            Text::join([number(was), Text::fixed(" to "), number(now)]),
        ),
        (None, Some(now)) => report.push(kind, Action::Added, label, number(now)),
        (Some(was), None) => report.push(kind, Action::Removed, label, number(was)),
        _ => {}
    }
}
