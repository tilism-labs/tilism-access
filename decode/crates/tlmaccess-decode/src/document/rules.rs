//! The limits and rules that policydoc.md and bundle.md state in the same words, so that the policy reader and the
//! grants reader hold a document to them through 1 function each.

use super::Fault;
use crate::names::check_tenant_uuid;

type Outcome = Result<(), Fault>;

/// The most keys that a threshold or a quorum may ask for, because a signed object carries at most 16 signatures.
const MAX_THRESHOLD: u64 = 15;
/// A year of 366 days, since a longer window is the same as never dropping routine access.
const MAX_SYNC_HOURS: u64 = 24 * 366;

/// The `routine_ca_operator` of a routine CA that its customer runs. An absent operator is the vendor.
const OPERATOR_CUSTOMER: &str = "customer";

/// What a delegate may sign for the certificates of its own CA.
pub(crate) const CERT_KIND: &str = "cert";
/// What a delegate may sign for delegated documents.
pub(crate) const POLICY_KIND: &str = "policy";
/// The kinds of what a delegate may sign.
pub(crate) const DELEGATION_KINDS: [&str; 2] = [CERT_KIND, POLICY_KIND];

/// Whether `threshold` is from 1 to the number of `keys` and at most 15, as the threshold of the admin keys and the
/// quorum of a delegation are.
pub(crate) fn threshold_fits(threshold: u64, keys: usize) -> bool {
    let keys = u64::try_from(keys).unwrap_or(u64::MAX);
    (1..=keys.min(MAX_THRESHOLD)).contains(&threshold)
}

/// The tenant is a tenant ID, the lower-case UUID of spec/README.md "Terms".
pub(crate) fn check_tenant(tenant: &str) -> Outcome {
    check_tenant_uuid(tenant).map_err(|fault| Fault::name("the tenant", fault))
}

/// The first version is 1.
pub(crate) fn check_version(version: u64) -> Outcome {
    if version == 0 {
        return Err(Fault::invalid(
            "the version is 0, and the first version is 1",
        ));
    }
    Ok(())
}

/// A Unix time that a document or a delegation lapses at is after 1970. `what` names the field in a refusal.
pub(crate) fn check_expiry(expires: i64, what: &str) -> Outcome {
    if expires <= 0 {
        return Err(Fault::invalid(&format!(
            "{what} is not a Unix time after 1970"
        )));
    }
    Ok(())
}

/// `routine_sync_hours` is at most 8,784 and is present only with at least 1 sync key.
pub(crate) fn check_sync(hours: Option<u64>, sync_keys: usize) -> Outcome {
    match hours {
        Some(hours) if hours > MAX_SYNC_HOURS => {
            Err(Fault::invalid("routine_sync_hours is over a year"))
        }
        Some(_) if sync_keys == 0 => Err(Fault::invalid(
            "routine_sync_hours needs sync keys, since without one no host can verify a sync",
        )),
        _ => Ok(()),
    }
}

/// `routine_ca_operator` is absent or `customer`.
pub(crate) fn check_operator(operator: Option<&str>) -> Outcome {
    match operator {
        None | Some(OPERATOR_CUSTOMER) => Ok(()),
        Some(_) => Err(Fault::invalid(
            "routine_ca_operator is absent, for the vendor, or customer",
        )),
    }
}

/// Whether the vendor holds the private half of the routine CA, which is what an absent operator means.
pub(crate) fn vendor_operated(operator: Option<&str>) -> bool {
    operator != Some(OPERATOR_CUSTOMER)
}
