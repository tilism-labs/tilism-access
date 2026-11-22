//! The numeric limits of policydoc.md that more than 1 rule holds a document to.

/// The shortest certificate lifetime that a grant or a delegation may name, in seconds.
const MIN_TTL: u64 = 60;
/// The longest, 24 hours.
pub(super) const MAX_TTL: u64 = 24 * 3600;

/// Whether `seconds` is from the shortest certificate lifetime, 60, to `most`.
pub(super) fn in_ttl_range(seconds: u64, most: u64) -> bool {
    (MIN_TTL..=most).contains(&seconds)
}
