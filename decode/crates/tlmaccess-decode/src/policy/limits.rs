//! The numeric limits of policydoc.md that more than 1 rule holds a document to.

use crate::document::{Fault, check_expiry};

/// The shortest certificate lifetime that a grant or a delegation may name, in seconds.
const MIN_TTL: u64 = 60;
/// The longest, 24 hours.
pub(super) const MAX_TTL: u64 = 24 * 3600;
/// The latest `expires` of a policy or a delegation, 9999-12-31T23:59:59Z, which is the last second that the RFC 3339
/// spelling of `policy.yaml` can write with its 4 digits of year. The grants document's own `expires` has no such cap, so
/// this is not in [`check_expiry`].
const MAX_EXPIRES: i64 = 253_402_300_799;

/// A policy's or a delegation's `expires` is after 1970 and at most [`MAX_EXPIRES`]. `what` names the field in a refusal.
pub(super) fn check_policy_expiry(expires: i64, what: &str) -> Result<(), Fault> {
    check_expiry(expires, what)?;
    if expires > MAX_EXPIRES {
        return Err(Fault::invalid(&format!(
            "{what} is past 9999-12-31T23:59:59Z"
        )));
    }
    Ok(())
}

/// Whether `seconds` is from the shortest certificate lifetime, 60, to `most`.
pub(super) fn in_ttl_range(seconds: u64, most: u64) -> bool {
    (MIN_TTL..=most).contains(&seconds)
}
