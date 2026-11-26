//! What the carry reads of a change of policy: the keys that it drops and that sign records, and the 2 policies. It is
//! the port of `pkg/policydoc`'s `DroppedSigningKeys` and `CarryFor` (pkg/policydoc/carry.go).

use super::{CarryFault, Held};
use crate::KeyLine;
use crate::names::check_tenant_uuid;
use crate::policy::Doc;
use crate::revocation::HeldRole;

/// The highest `admin_threshold` that a document holds (Go's `MaxThreshold`).
const MAX_THRESHOLD: u64 = 15;

/// A key of the policy head that the next policy drops, with the role whose records it signs: [`HeldRole::Owner`] for an
/// admin key, [`HeldRole::Agent`] for a read key and [`HeldRole::Narrowing`] for the narrowing key. It is never
/// [`HeldRole::Delegated`], since no step carries a delegate's records (revocation.md, "Removing a key that signs
/// records").
#[derive(Clone, Debug)]
pub struct DroppedKey<'a> {
    pub role: HeldRole,
    pub key: &'a KeyLine,
}

/// What the carry reads of a change of policy from head to next.
#[derive(Debug)]
#[non_exhaustive]
pub struct CarryChange<'a> {
    /// Head's tenant.
    pub tenant: &'a str,
    /// [`dropped_signing_keys`] of the change.
    pub dropped: Vec<DroppedKey<'a>>,
    /// The 2 policies. The carry judges a record by either only through Go's projection of a policy (`HeadKeys` and
    /// `NextKeys`), which holds no account.
    pub head: &'a Doc,
    pub next: &'a Doc,
}

impl<'a> CarryChange<'a> {
    /// The change from `head` to `next` (Go's `CarryFor`). It judges neither against the other: a change of tenant is
    /// the plan's to refuse.
    #[must_use]
    pub fn of(head: &'a Doc, next: &'a Doc) -> Self {
        Self {
            tenant: &head.tenant,
            dropped: dropped_signing_keys(head, next),
            head,
            next,
        }
    }

    /// Whether either policy has an `admin_threshold` above 1, where the tool carries nothing (revocation.md, "What the
    /// owner's tool does").
    #[must_use]
    pub const fn threshold_above_1(&self) -> bool {
        self.head.admin_threshold > 1 || self.next.admin_threshold > 1
    }

    /// Whether a key that the change drops and that signs records of `held`'s own role is among its signers (Go's
    /// `signedByDropped`), which is what makes a record one that the change may list.
    pub(crate) fn signed_by_dropped(&self, held: &Held) -> bool {
        self.dropped.iter().any(|dropped| {
            let wire = dropped.key.wire();
            dropped.role == held.record.role
                && held.signers.iter().any(|signer| signer.wire() == wire)
        })
    }

    /// Refuses a change that no pair of policies could have made, since a caller can edit the fields of 1 that
    /// [`CarryChange::of`] built (Go's `CarryChange.check`): a tenant that is no tenant ID (`Name`), no dropped key, a
    /// dropped key of a delegate, a policy of another tenant (`Scope`) and a threshold that no document holds.
    pub(super) fn check(&self) -> Result<(), CarryFault> {
        let policy = |doc: &Doc| match doc.admin_threshold {
            _ if doc.tenant != self.tenant => Some(CarryFault::Scope("a policy of another tenant")),
            1..=MAX_THRESHOLD => None,
            _ => Some(CarryFault::Invalid(
                "an admin_threshold that no document holds",
            )),
        };
        let delegate = |key: &DroppedKey| matches!(key.role, HeldRole::Delegated(_));
        let fault = if check_tenant_uuid(self.tenant).is_err() {
            CarryFault::Name("a tenant that is no tenant ID")
        } else if self.dropped.is_empty() {
            CarryFault::Invalid("the change drops no key that signs records")
        } else if self.dropped.iter().any(delegate) {
            CarryFault::Invalid("a dropped key of a delegate, whose records no step carries")
        } else if let Some(fault) = [self.head, self.next].into_iter().find_map(policy) {
            fault
        } else {
            return Ok(());
        };
        Err(fault)
    }
}

/// The keys that the change from `head` to `next` drops and that sign records: a key that head lists in `admin_keys`,
/// `read_keys` or `narrowing_key` and that next does not list in the same field in the same wire form (revocation.md:243).
/// They come in that order of fields, and in head's order within a field.
///
/// The comparison is by wire form, field by field, because a verifier trusts a key by its encoding (sshsig.md,
/// "Verifying 1 signature", step 4). So a key that next rewrites as its FIDO twin is dropped, a key whose label, kind,
/// device or comment changes is not, and a key that moves from 1 field to another is dropped from the field that it
/// left. It does not compare by identity as the policy describer's key changes do (`change/keys.rs`).
#[must_use]
pub fn dropped_signing_keys<'a>(head: &'a Doc, next: &Doc) -> Vec<DroppedKey<'a>> {
    signing_fields(head)
        .into_iter()
        .zip(signing_fields(next))
        .flat_map(|((role, head), (_, next))| {
            head.into_iter()
                .filter(move |key| !next.iter().any(|kept| kept.wire() == key.wire()))
                .map(move |key| DroppedKey {
                    role: role.clone(),
                    key,
                })
        })
        .collect()
}

/// The 3 fields of `doc` whose keys sign records, each with the role of those records.
fn signing_fields(doc: &Doc) -> [(HeldRole, Vec<&KeyLine>); 3] {
    [
        (
            HeldRole::Owner,
            doc.admin_keys.iter().map(|admin| &admin.key).collect(),
        ),
        (
            HeldRole::Agent,
            doc.read_keys.iter().map(|read| &read.key).collect(),
        ),
        (HeldRole::Narrowing, doc.narrowing_key.iter().collect()),
    ]
}
